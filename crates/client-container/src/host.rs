//! Common, UI-independent startup. Both native Android and desktop launchers
//! enter here before loading a product runtime or opening protected records.
use crate::host_updater::HostUpdater;
pub use crate::host_updater::{
    HostUpdateStatusV1, UpdateCheckReason, UpdateRequestV2, UpdateStatusV2,
};
use crate::ipc::{
    LaunchBinding, OwnerService, PrivateBackgroundDispatcher, PrivateError, RemoteOwner,
    AUTH_REPLY_MARGIN,
};
use crate::switch::SwitchPhase;
use crate::{
    AuthBroker, BrokerAuthState, BrokerError, LocalAuthStop, LocalStopReceiptV1,
    RuntimeCleanupHandoff, RuntimeClientProfile, RuntimeForceStop, RuntimeSwitchControl,
    SelectionRecovery, SwitchCoordinator, TransitionSourceSnapshot,
};
use crate::{InstalledRuntimeSelection, SelectionStartupError};
use nelomai_client_api::{AccessSnapshot, ClientApi, RuntimeTarget};
use nelomai_client_storage::{
    CompletedRuntimeLogoutV1, ProtectedRecordStore, ProtectedRuntimeStore, RuntimeAuthScope,
    RuntimeCleanupSnapshotV1, RuntimeRecordOwner, RuntimeStateStore,
};
use nelomai_client_storage::{ContainerOwnerLock, PreparedRuntimeStorage, ProtectedRecordFactory};
use nelomai_contracts::RuntimeSlot;
use serde::{Deserialize, Serialize};
use std::{path::Path, sync::Arc};
use std::{path::PathBuf, sync::Mutex};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::time::{timeout_at, Instant};

/// Startup transfers the prepared runtime records to their runtime owner; the
/// common broker retains only auth and its owner lock. This value is not Clone.
pub struct PreparedHost<F: ProtectedRecordFactory> {
    pub owner: Arc<ContainerOwnerLock>,
    pub selection: InstalledRuntimeSelection,
    pub storage: PreparedRuntimeStorage<F::Record>,
    pub records: F,
    resource_root: PathBuf,
}

pub fn prepare_host<F: ProtectedRecordFactory>(
    data_root: &Path,
    resource_root: &Path,
    pinned_key: Option<&[u8]>,
    platform: &str,
    architecture: &str,
    create_records: impl FnOnce() -> F,
) -> Result<PreparedHost<F>, SelectionStartupError> {
    crate::startup_diagnostics::stage("host.owner_lock");
    let owner = Arc::new(ContainerOwnerLock::try_acquire(data_root)?);
    crate::startup_diagnostics::stage("host.runtime_selection");
    let prepared = InstalledRuntimeSelection::prepare(
        resource_root,
        owner.as_ref(),
        pinned_key,
        platform,
        architecture,
    )?;
    // The factory itself may initialize native keychain/keystore context, so it
    // must not run until both exclusivity and manifest trust are established.
    crate::startup_diagnostics::stage("host.record_factory");
    let records = create_records();
    crate::startup_diagnostics::stage("host.prepare_storage");
    let (selection, storage) = prepared.prepare_runtime_storage(owner.as_ref(), &records)?;
    crate::startup_diagnostics::stage("host.storage_ready");
    Ok(PreparedHost {
        owner,
        selection,
        storage,
        records,
        resource_root: resource_root.to_owned(),
    })
}

#[cfg(target_os = "macos")]
pub fn prepare_macos_host(
    data_root: &Path,
    resource_root: &Path,
    pinned_key: &[u8],
) -> Result<PreparedHost<nelomai_client_storage::MacosRecordFactory>, SelectionStartupError> {
    use nelomai_client_storage::MacosRecordFactory;
    crate::startup_diagnostics::stage("host.owner_lock");
    let owner = Arc::new(ContainerOwnerLock::try_acquire_for_macos_vault(data_root)?);
    crate::startup_diagnostics::stage("host.runtime_selection");
    let prepared = InstalledRuntimeSelection::prepare(
        resource_root,
        &owner,
        Some(pinned_key),
        "macos",
        std::env::consts::ARCH,
    )?;
    prepared.check_owner(&owner)?;
    crate::startup_diagnostics::stage("host.prepare_storage");
    let (records, storage) =
        MacosRecordFactory::prepare(&owner, prepared.manifest(), prepared.storage_slot())?;
    let selection = prepared.commit(&owner)?;
    crate::startup_diagnostics::stage("host.storage_ready");
    Ok(PreparedHost {
        owner,
        selection,
        storage,
        records,
        resource_root: resource_root.to_owned(),
    })
}

pub struct HostNativePorts {
    pub stop: Arc<dyn LocalAuthStop>,
    pub force: Arc<dyn RuntimeForceStop>,
    pub background: Arc<dyn PrivateBackgroundDispatcher>,
    pub updater: Option<Arc<dyn nelomai_client_updater::UpdateBackend>>,
    pub storage: Option<Arc<dyn NativeRuntimeStorage>>,
    pub relaunch: Option<Arc<dyn NativeRuntimeRelaunch>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ShutdownAction {
    RuntimeSwitch,
    Update,
}

#[async_trait::async_trait]
pub trait ShutdownConsent: Send + Sync {
    async fn confirm(
        &self,
        action: ShutdownAction,
        runtime_pid: Option<u32>,
        deadline: Option<Instant>,
    ) -> bool;

    fn runtime_switch_failed(&self) {}

    // A confirmed Android selection already returned a pollable V1 status.
    fn delayed_runtime_switch_failed(&self, _runtime_pid: u32) {}
}

#[async_trait::async_trait]
pub trait NativeRuntimeRelaunch: Send + Sync {
    async fn relaunch_runtime(&self, runtime_pid: u32) -> Result<(), BrokerError>;
    async fn release_owner_reload(
        &self,
        runtime_pid: u32,
        success: bool,
    ) -> Result<(), BrokerError>;
}

pub trait NativeRuntimeStorage: Send + Sync {
    fn prepare(
        &self,
        slot: RuntimeSlot,
        runtime_version: &str,
        legacy_migration: bool,
        migration_complete: bool,
    ) -> Result<(), BrokerError>;
    fn acknowledge(&self) -> Result<(), BrokerError>;
}

trait MigrationCompletion: Send + Sync {
    fn acknowledge(&self) -> Result<(), BrokerError>;
}
struct HostMigration<F: ProtectedRecordFactory> {
    records: Mutex<F>,
    root: PathBuf,
    paths: nelomai_client_storage::RuntimePaths,
    native: Option<Arc<dyn NativeRuntimeStorage>>,
}
impl<F: ProtectedRecordFactory + Send> MigrationCompletion for HostMigration<F> {
    fn acknowledge(&self) -> Result<(), BrokerError> {
        use nelomai_client_storage::*;
        let records = self
            .records
            .lock()
            .map_err(|_| BrokerError::RecoveryRequired)?;
        let auth = ProtectedAuthStore::new(records.record("auth-v1"));
        let runtime =
            ProtectedRuntimeStore::new(records.record(self.paths.namespace()), self.paths.clone());
        let split = FileSplitTunnelStore::new(&self.root);
        let journal = FileMigrationJournal::new(self.root.join("common/auth-migration-v1.json"));
        #[cfg(windows)]
        let backup = records.record(FileMigrationJournal::BACKUP_NAMESPACE);
        #[cfg(windows)]
        let journal = journal.with_protected_backup(&backup, records.legacy(), &split);
        acknowledge_migration_bootstrap(
            &LegacyMigrationSource::new(records.legacy(), &split),
            &auth,
            &runtime,
            &journal,
        )?;
        if let Some(native) = &self.native {
            native.acknowledge()?;
        }
        Ok(())
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeAttachRequest {
    pub target: RuntimeTarget,
    pub session_generation: Option<u64>,
    pub incarnation: String,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeBootstrapV1 {
    pub target: RuntimeTarget,
    pub session_generation: Option<u64>,
    pub incarnation: String,
    pub data_root: PathBuf,
    pub runtime_namespaces: Vec<String>,
    pub pending_slot: Option<RuntimeSlot>,
}

/// Android Binder selection metadata, separate from the runtime attach contract.
#[derive(Serialize)]
pub struct AndroidVpnAuthorization {
    scope: Option<String>,
    blocked: bool,
    start_blocked: bool,
    logout_epoch: Option<u64>,
    #[cfg(target_os = "android")]
    stable_reentry: bool,
    #[cfg(target_os = "android")]
    stable_auth_epoch: Option<u64>,
    #[cfg(target_os = "android")]
    stable_auth_device_id: Option<String>,
    #[cfg(target_os = "android")]
    stable_cancel_resume_id: Option<String>,
    #[cfg(target_os = "android")]
    stable_local_stop_confirmed: bool,
}

impl AndroidVpnAuthorization {
    fn from_observation(
        state: BrokerAuthState,
        scope: Option<RuntimeAuthScope>,
        confirmed_vpn_scope: bool,
        logout_epoch: Option<u64>,
        switch_phase: Option<SwitchPhase>,
    ) -> Self {
        let blocked = logout_epoch.is_some()
            || matches!(
                switch_phase,
                Some(
                    SwitchPhase::RuntimeStopping
                        | SwitchPhase::LocalStopped
                        | SwitchPhase::ServerReconciling
                        | SwitchPhase::AuthResuming
                )
            )
            || matches!(
                state,
                BrokerAuthState::LogoutPending
                    | BrokerAuthState::LoggedOut
                    | BrokerAuthState::AuthenticationOutcomeUnknown
            );
        Self {
            scope: if confirmed_vpn_scope && !blocked {
                scope.and_then(|scope| crate::auth_broker::digest_json(&scope).ok())
            } else {
                None
            },
            blocked,
            // Cancel can project the old slot before local Stop. Preserve its
            // scope and retained VPN owner while fencing new starts.
            start_blocked: matches!(
                switch_phase,
                Some(SwitchPhase::Requested | SwitchPhase::CleanupHandedOff)
            ),
            logout_epoch,
            #[cfg(target_os = "android")]
            stable_reentry: false,
            #[cfg(target_os = "android")]
            stable_auth_epoch: None,
            #[cfg(target_os = "android")]
            stable_auth_device_id: None,
            #[cfg(target_os = "android")]
            stable_cancel_resume_id: None,
            #[cfg(target_os = "android")]
            stable_local_stop_confirmed: false,
        }
    }
}

#[cfg(test)]
mod android_vpn_authorization_tests {
    use super::*;

    #[test]
    fn vpn_proof_tracks_auth_scope_and_pending_logout_blocks_admission() {
        let scope = RuntimeAuthScope {
            auth_epoch: 4,
            family: "test-family".into(),
            identity: nelomai_contracts::RuntimeIdentity {
                slot: RuntimeSlot::Latest,
                runtime_version: "0.3.14".into(),
                runtime_contract_version: 1,
                container_version: "0.3.14".into(),
                session_generation: Some(7),
            },
        };
        let active = AndroidVpnAuthorization::from_observation(
            BrokerAuthState::Active,
            Some(scope.clone()),
            true,
            None,
            None,
        );
        let reopened = AndroidVpnAuthorization::from_observation(
            BrokerAuthState::Active,
            Some(scope.clone()),
            true,
            None,
            Some(SwitchPhase::Complete),
        );
        assert!(active.scope.is_some() && !active.blocked);
        assert_eq!(active.scope, reopened.scope);
        let refreshing = AndroidVpnAuthorization::from_observation(
            BrokerAuthState::RecoveryRequired,
            Some(scope.clone()),
            true,
            None,
            None,
        );
        assert_eq!(active.scope, refreshing.scope);

        let mut changed = scope;
        changed.auth_epoch += 1;
        let pending = AndroidVpnAuthorization::from_observation(
            BrokerAuthState::LogoutPending,
            Some(changed.clone()),
            true,
            Some(changed.auth_epoch),
            None,
        );
        assert!(pending.scope.is_none() && pending.blocked);
        let authenticated = AndroidVpnAuthorization::from_observation(
            BrokerAuthState::Active,
            Some(changed),
            true,
            None,
            None,
        );
        assert_ne!(active.scope, authenticated.scope);
    }

    #[test]
    fn same_slot_update_journal_blocks_vpn_during_local_stop() {
        let authority = AndroidVpnAuthorization::from_observation(
            BrokerAuthState::Active,
            None,
            true,
            None,
            Some(SwitchPhase::RuntimeStopping),
        );
        assert!(authority.blocked);
        assert_eq!(authority.logout_epoch, None);
    }
}

impl RuntimeBootstrapV1 {
    /// Derive only the protected runtime records admitted by the common host.
    /// The common auth namespace must never be opened in a product process.
    pub fn runtime_paths(&self) -> Result<Vec<nelomai_client_storage::RuntimePaths>, HostError> {
        use nelomai_client_storage::RuntimePaths;
        if self.runtime_namespaces.is_empty() || self.runtime_namespaces.len() > 64 {
            return Err(HostError::RecoveryRequired);
        }
        let selected = RuntimePaths::new(
            &self.data_root,
            self.target.runtime_slot,
            &self.target.runtime_version,
        )
        .map_err(|_| HostError::RecoveryRequired)?;
        let mut seen = std::collections::HashSet::new();
        let paths = self
            .runtime_namespaces
            .iter()
            .map(|namespace| {
                if !seen.insert(namespace.as_str()) {
                    return Err(HostError::RecoveryRequired);
                }
                let parts: Vec<_> = namespace.split('/').collect();
                if parts.len() != 5
                    || parts[0] != "runtime"
                    || parts[2] != "state"
                    || parts[4] != "state-v1.json"
                {
                    return Err(HostError::RecoveryRequired);
                }
                let slot = match parts[1] {
                    "latest" => RuntimeSlot::Latest,
                    "stable" => RuntimeSlot::Stable,
                    _ => return Err(HostError::RecoveryRequired),
                };
                let path = RuntimePaths::new(&self.data_root, slot, parts[3])
                    .map_err(|_| HostError::RecoveryRequired)?;
                if path.namespace() != namespace {
                    return Err(HostError::RecoveryRequired);
                }
                Ok(path)
            })
            .collect::<Result<Vec<_>, _>>()?;
        if !paths.contains(&selected) {
            return Err(HostError::RecoveryRequired);
        }
        Ok(paths)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case", deny_unknown_fields)]
pub enum HostRequestV1 {
    RuntimeReady,
    AuthRefreshDiagnostics,
    PushCleanup,
    RuntimeStatus,
    RuntimeSelect { slot: RuntimeSlot },
    RuntimeCancel,
    RuntimeRestart,
    BeforeTunnelStart,
    UpdateStatus,
    UpdateRefresh,
    UpdateSetAutomatic { enabled: bool },
    UpdateInstall,
    UpdateV2 { request: UpdateRequestV2 },
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case", deny_unknown_fields)]
pub enum HostResponseV1 {
    AuthRefreshDiagnostics {
        events: Vec<crate::auth_broker::RefreshDiagnosticV1>,
    },
    UpdateStatus {
        status: HostUpdateStatusV1,
    },
    UpdateV2 {
        status: UpdateStatusV2,
    },
    RuntimeStatus {
        status: crate::RuntimeSwitchStatusV1,
    },
    Done,
}
#[async_trait::async_trait]
pub trait PrivateOwnerCommands: Send + Sync {
    fn check_fenced_login(&self) -> Result<(), PrivateError> {
        Ok(())
    }

    async fn dispatch(
        &self,
        target: &RuntimeTarget,
        request: HostRequestV1,
        deadline: Instant,
    ) -> Result<HostResponseV1, PrivateError>;
}
fn switch_in_progress(gate: &tokio::sync::Semaphore) -> bool {
    gate.available_permits() == 0
}

struct HostCommands {
    target: RuntimeTarget,
    coordinator: Arc<SwitchCoordinator>,
    updater: Arc<HostUpdater>,
    bridge: std::sync::Weak<HostBridge>,
    ready_gate: Arc<tokio::sync::Mutex<()>>,
    migration: Option<Arc<dyn MigrationCompletion>>,
    runtime_pid: Option<u32>,
    ui_generation: u64,
    switch_task: Arc<tokio::sync::Semaphore>,
}
impl HostCommands {
    async fn start_desktop_switch(
        &self,
        slot: RuntimeSlot,
        current: crate::RuntimeSwitchStatusV1,
    ) -> Result<bool, PrivateError> {
        let bridge = self.bridge.upgrade().ok_or(PrivateError::Closed)?;
        let Some(consent) = bridge.shutdown_consent.get().cloned() else {
            return Ok(false);
        };
        let waiting = self.try_switch_gate()?;
        let broker = bridge
            .broker
            .get()
            .and_then(std::sync::Weak::upgrade)
            .ok_or(PrivateError::Closed)?;
        let generation = self.ui_generation;
        let bridge = self.bridge.clone();
        let admitted = move || {
            bridge
                .upgrade()
                .is_some_and(|bridge| bridge.ui_peer(generation).is_some())
        };
        if !admitted() {
            return Err(PrivateError::Cancelled);
        }
        let (scope, _) = broker
            .observe_stamped()
            .await
            .map_err(|_| PrivateError::RecoveryRequired)?;
        if !admitted() {
            return Err(PrivateError::Cancelled);
        }
        let coordinator = Arc::downgrade(&self.coordinator);
        let target = self.target.clone();
        tokio::spawn(async move {
            let _waiting = waiting;
            if !admitted()
                || !consent
                    .confirm(ShutdownAction::RuntimeSwitch, None, None)
                    .await
            {
                return;
            }
            if let Some(coordinator) = coordinator.upgrade() {
                let result = coordinator
                    .stop_after_confirmation(&target, slot, &current, Some(&scope), &admitted)
                    .await;
                if result.is_err()
                    && admitted()
                    && !coordinator.status_for(&target).is_ok_and(|status| {
                        status.restart_required() && status.local_stop_confirmed()
                    })
                {
                    consent.runtime_switch_failed();
                }
            }
        });
        Ok(true)
    }

    async fn queue_stopped_cancel(
        &self,
        target: &RuntimeTarget,
        operation_id: String,
        deadline: Instant,
    ) -> Result<(), PrivateError> {
        let bridge = self.bridge.upgrade().ok_or(PrivateError::Closed)?;
        let running = bridge
            .stopped_cancel
            .lock()
            .map_err(|_| PrivateError::Closed)?
            .contains(&operation_id);
        if !running {
            self.coordinator
                .record_stopped_cancel(target, &operation_id, deadline - AUTH_REPLY_MARGIN)
                .await
                .map_err(|_| PrivateError::RecoveryRequired)?;
            if !bridge
                .stopped_cancel
                .lock()
                .map_err(|_| PrivateError::Closed)?
                .insert(operation_id.clone())
            {
                return Ok(());
            }
            let coordinator = Arc::downgrade(&self.coordinator);
            let generation = self.ui_generation;
            let bridge = Arc::downgrade(&bridge);
            tokio::spawn(async move {
                let mut delay = 1u64;
                let mut retried_local_completion = false;
                while let Some(owner) = coordinator.upgrade() {
                    let progress = owner.recover_stopped_cancel(&operation_id).await;
                    drop(owner);
                    let seconds = match progress {
                        Ok(crate::SwitchProgress::Pending {
                            retry_after_seconds,
                        }) => u64::from(retry_after_seconds),
                        // Re-read the same stopped journal once if the
                        // local receiver rejected a cleanup acknowledgement.
                        Err(crate::SwitchError::Broker(BrokerError::RecoveryRequired))
                            if !retried_local_completion =>
                        {
                            retried_local_completion = true;
                            1
                        }
                        Err(error) => match error.network_retry_delay(delay) {
                            Some(seconds) => seconds,
                            None => {
                                if let Some(bridge) = bridge.upgrade() {
                                    if bridge.ui_peer(generation).is_some() {
                                        if let Some(consent) = bridge.shutdown_consent.get() {
                                            consent.runtime_switch_failed();
                                        }
                                    }
                                }
                                break;
                            }
                        },
                        Ok(crate::SwitchProgress::Ready) => break,
                    };
                    tokio::time::sleep(std::time::Duration::from_secs(seconds)).await;
                    delay = (delay * 2).min(30);
                }
                if let Some(bridge) = bridge.upgrade() {
                    if let Ok(mut worker) = bridge.stopped_cancel.lock() {
                        worker.remove(&operation_id);
                    }
                }
            });
        }
        Ok(())
    }

    fn runtime_status(&self) -> Result<crate::RuntimeSwitchStatusV1, PrivateError> {
        // Observe the task before the journal so completion cannot be missed
        // between a stale journal read and releasing the in-memory wait marker.
        // Polls must never take the permit: Restart, Select and Cancel use
        // nonblocking admission and would reject a click racing a reader.
        let waiting = switch_in_progress(&self.switch_task);
        let mut status = self
            .coordinator
            .status_for(&self.target)
            .map_err(|_| PrivateError::RecoveryRequired)?;
        if waiting || (status.restart_required() && !status.local_stop_confirmed()) {
            // Retained V1 offers Restart as soon as the slot differs. Keep
            // polling active but expose Restart only after a durable local Stop.
            status.selected_slot = status.active_slot;
            status.pending_slot = None;
            if waiting && matches!(status.phase, None | Some(SwitchPhase::Complete)) {
                status.phase = Some(SwitchPhase::Requested);
                status.switch_id = None;
            }
        }
        Ok(status)
    }

    fn try_switch_gate(&self) -> Result<tokio::sync::OwnedSemaphorePermit, PrivateError> {
        self.switch_task
            .clone()
            .try_acquire_owned()
            .map_err(|_| PrivateError::RecoveryRequired)
    }

    async fn confirm_shutdown(
        &self,
        action: ShutdownAction,
        deadline: Instant,
    ) -> Result<Option<bool>, PrivateError> {
        if self.runtime_pid.is_some() && action == ShutdownAction::Update {
            // Android updates retain their own offer and install consent flow.
            return Ok(None);
        }
        let bridge = self.bridge.upgrade().ok_or(PrivateError::Closed)?;
        let Some(consent) = bridge.shutdown_consent.get() else {
            // A retained Android runtime cannot supply its own warning.
            return Ok(
                (self.runtime_pid.is_some() && action == ShutdownAction::RuntimeSwitch)
                    .then_some(false),
            );
        };
        if bridge.ui_peer(self.ui_generation).is_none() {
            return Err(PrivateError::Cancelled);
        }
        // A retained V1 runtime closes IPC at its original deadline.
        // Leave time to send its unchanged state if a dialog is left open.
        let confirmation_deadline = deadline - AUTH_REPLY_MARGIN;
        let approved = timeout_at(
            confirmation_deadline,
            consent.confirm(action, self.runtime_pid, Some(confirmation_deadline)),
        )
        .await
        .unwrap_or(false);
        if bridge.ui_peer(self.ui_generation).is_none() {
            return Err(PrivateError::Cancelled);
        }
        Ok(Some(approved))
    }

    fn android_switch_admission(&self, deadline: Instant) -> impl Fn() -> bool + Send + 'static {
        let bridge = self.bridge.clone();
        let generation = self.ui_generation;
        move || {
            Instant::now() < deadline
                && bridge
                    .upgrade()
                    .is_some_and(|bridge| bridge.ui_peer(generation).is_some())
        }
    }
}
#[async_trait::async_trait]
impl PrivateOwnerCommands for HostCommands {
    fn check_fenced_login(&self) -> Result<(), PrivateError> {
        self.coordinator
            .check_fenced_login()
            .map_err(|_| PrivateError::RecoveryRequired)
    }

    async fn dispatch(
        &self,
        target: &RuntimeTarget,
        request: HostRequestV1,
        deadline: Instant,
    ) -> Result<HostResponseV1, PrivateError> {
        if target != &self.target {
            return Err(PrivateError::Cancelled);
        }
        match request {
            HostRequestV1::AuthRefreshDiagnostics => {
                let bridge = self.bridge.upgrade().ok_or(PrivateError::Closed)?;
                let broker = bridge
                    .broker
                    .get()
                    .and_then(std::sync::Weak::upgrade)
                    .ok_or(PrivateError::Closed)?;
                return Ok(HostResponseV1::AuthRefreshDiagnostics {
                    events: broker.take_refresh_events(),
                });
            }
            HostRequestV1::PushCleanup => {
                self.bridge
                    .upgrade()
                    .ok_or(PrivateError::Closed)?
                    .replay_push_cleanup()
                    .await
                    .map_err(|_| PrivateError::RecoveryRequired)?;
                return Ok(HostResponseV1::Done);
            }
            HostRequestV1::RuntimeReady => {
                // Reuse the caller's budget. Pending HTTP must leave time to
                // reply without closing IPC; admission still needs its own proof.
                let recovery_deadline = deadline - AUTH_REPLY_MARGIN;

                let _ready = timeout_at(recovery_deadline, self.ready_gate.lock())
                    .await
                    .map_err(|_| PrivateError::RecoveryRequired)?;
                let bridge = self.bridge.upgrade().ok_or(PrivateError::Closed)?;
                let broker = bridge
                    .broker
                    .get()
                    .and_then(std::sync::Weak::upgrade)
                    .ok_or(PrivateError::Closed)?;
                let peer = bridge.peer().map_err(|_| PrivateError::Closed)?;
                peer.recover_logout(
                    &broker,
                    &self.coordinator,
                    bridge.legacy_records.as_deref(),
                    deadline,
                )
                .await?;
                if Instant::now() >= recovery_deadline {
                    return Err(PrivateError::RecoveryRequired);
                }
                timeout_at(recovery_deadline, async {
                    #[cfg(target_os = "android")]
                    if self.coordinator.startup_transition_pending()? {
                        broker
                            .recover_interrupted_native_auth(
                                bridge.native.background.as_ref(),
                                recovery_deadline,
                            )
                            .await
                            .map_err(crate::SwitchError::from)
                    } else {
                        Ok(())
                    }
                    #[cfg(not(target_os = "android"))]
                    self.coordinator.recover_refresh_for(Some(target)).await
                })
                .await
                .map_err(|_| PrivateError::RefreshPending)?
                .map_err(|error| match error {
                    crate::SwitchError::Broker(crate::BrokerError::RefreshPending) => {
                        PrivateError::RefreshPending
                    }
                    crate::SwitchError::Broker(crate::BrokerError::RefreshRejected) => {
                        PrivateError::RefreshRejected
                    }
                    crate::SwitchError::Broker(
                        crate::BrokerError::AuthenticationOutcomeUnknown,
                    ) => PrivateError::OutcomeUnknown,
                    _ => PrivateError::RecoveryRequired,
                })?;
                self.updater.recover(Some(recovery_deadline)).await?;
                self.coordinator
                    .before_tunnel_start_until(Some(target), recovery_deadline)
                    .await
                    .map_err(|error| match error {
                        crate::SwitchError::Broker(crate::BrokerError::RefreshRejected) => {
                            PrivateError::RefreshRejected
                        }
                        _ => PrivateError::RecoveryRequired,
                    })?;
                let _admission = self
                    .coordinator
                    .lock_runtime_admission(target, recovery_deadline)
                    .await
                    .map_err(|_| PrivateError::RecoveryRequired)?;
                let active = timeout_at(deadline, broker.observe())
                    .await
                    .map_err(|_| PrivateError::RecoveryRequired)?
                    .map_err(|_| PrivateError::RecoveryRequired)?
                    .state
                    == crate::BrokerAuthState::Active;
                if active {
                    #[cfg(target_os = "android")]
                    if target.runtime_slot == RuntimeSlot::Stable {
                        // The retained UI starts maintenance commands as soon as
                        // RuntimeReady returns. Rebind the older Stable storage
                        // locally before that UI can instantiate its VPN engine.
                        let preparation_deadline = recovery_deadline
                            .min(Instant::now() + std::time::Duration::from_secs(2));
                        timeout_at(
                            preparation_deadline,
                            broker.prepare_stable_reentry(
                                bridge.native.background.as_ref(),
                                target,
                                preparation_deadline,
                            ),
                        )
                        .await
                        .map_err(|_| PrivateError::RefreshPending)?
                        .map_err(|_| PrivateError::RefreshPending)?;
                    }
                    peer.admit_current_after(&broker, deadline, || {
                        if let Some(migration) = &self.migration {
                            migration
                                .acknowledge()
                                .map_err(|_| PrivateError::RecoveryRequired)?;
                        }
                        Ok(())
                    })
                    .await?;
                    if let Some(queue) = &bridge.inactive_stops {
                        queue.start(
                            Arc::downgrade(&broker),
                            target.clone(),
                            &bridge.inactive_upload_wake,
                            Arc::downgrade(&bridge.native.background),
                        );
                    }
                }
                #[cfg(not(target_os = "android"))]
                if active {
                    let _ = self.updater.check(UpdateCheckReason::Startup);
                }
                return Ok(HostResponseV1::Done);
            }
            HostRequestV1::UpdateV2 { request } => {
                if matches!(request, UpdateRequestV2::Confirm { .. })
                    && self
                        .confirm_shutdown(ShutdownAction::Update, deadline)
                        .await?
                        == Some(false)
                {
                    return Ok(HostResponseV1::UpdateV2 {
                        status: self.updater.status_v2()?,
                    });
                }
                return Ok(HostResponseV1::UpdateV2 {
                    status: self
                        .updater
                        .request_v2_for(Some(self.ui_generation), request)
                        .await?,
                });
            }
            HostRequestV1::UpdateStatus => {
                return Ok(HostResponseV1::UpdateStatus {
                    status: self.updater.status()?,
                });
            }
            HostRequestV1::UpdateRefresh => {
                return Ok(HostResponseV1::UpdateStatus {
                    status: self.updater.start_refresh()?,
                });
            }
            HostRequestV1::UpdateSetAutomatic { enabled } => {
                let status = self.updater.set_automatic(enabled)?;
                return Ok(HostResponseV1::UpdateStatus { status });
            }
            HostRequestV1::UpdateInstall => {
                return Ok(HostResponseV1::UpdateStatus {
                    status: self.updater.install(false)?,
                });
            }
            HostRequestV1::RuntimeStatus => {}
            HostRequestV1::RuntimeSelect { slot } => {
                let current = self
                    .coordinator
                    .status_for(target)
                    .map_err(|_| PrivateError::RecoveryRequired)?;
                if let Some(operation_id) = self
                    .coordinator
                    .stopped_cancel_for(target)
                    .map_err(|_| PrivateError::RecoveryRequired)?
                {
                    // V1 already shows the original slot after Cancel. A new
                    // click can resume that exact unfinished restoration.
                    self.queue_stopped_cancel(target, operation_id, deadline)
                        .await?;
                    return Ok(HostResponseV1::RuntimeStatus {
                        status: self.runtime_status()?,
                    });
                }
                if current.active_slot == slot
                    && (!current.restart_required() || !current.local_stop_confirmed())
                {
                    return Ok(HostResponseV1::RuntimeStatus {
                        status: self.runtime_status()?,
                    });
                }
                if self.runtime_pid.is_none()
                    && self.start_desktop_switch(slot, current.clone()).await?
                {
                    return Ok(HostResponseV1::RuntimeStatus {
                        status: self.runtime_status()?,
                    });
                }
                let (waiting, scope) = if self.runtime_pid.is_some() {
                    let Ok(waiting) = self.try_switch_gate() else {
                        return Ok(HostResponseV1::RuntimeStatus {
                            status: self.runtime_status()?,
                        });
                    };
                    let bridge = self.bridge.upgrade().ok_or(PrivateError::Closed)?;
                    let broker = bridge
                        .broker
                        .get()
                        .and_then(std::sync::Weak::upgrade)
                        .ok_or(PrivateError::Closed)?;
                    let (scope, _) =
                        timeout_at(deadline - AUTH_REPLY_MARGIN, broker.observe_stamped())
                            .await
                            .map_err(|_| PrivateError::RecoveryRequired)?
                            .map_err(|_| PrivateError::RecoveryRequired)?;
                    (Some(waiting), Some(scope))
                } else {
                    (None, None)
                };
                let consent = self
                    .confirm_shutdown(ShutdownAction::RuntimeSwitch, deadline)
                    .await?;
                let complete = match consent {
                    Some(false) => true,
                    None => self.coordinator.request(slot).await.is_ok(),
                    Some(true) => {
                        // The native Stop and its fallback may outlive the
                        // remaining V1 budget after the user responds. Common
                        // owns the confirmed operation through its durable result.
                        let coordinator = self.coordinator.clone();
                        let target = target.clone();
                        let admission = self
                            .runtime_pid
                            .map(|_| self.android_switch_admission(deadline));
                        let mut request = tokio::spawn(async move {
                            let result = if let Some(admission) = admission {
                                coordinator
                                    .stop_after_confirmation(
                                        &target,
                                        slot,
                                        &current,
                                        scope.as_ref(),
                                        admission,
                                    )
                                    .await
                            } else {
                                coordinator.request(slot).await.map(|_| ())
                            };
                            // Keep the gate until the receiver has chosen either
                            // the synchronous error or the late notification.
                            result.map_err(|_| (waiting, scope, current))
                        });
                        match timeout_at(deadline - AUTH_REPLY_MARGIN, &mut request).await {
                            Ok(result) => matches!(result, Ok(Ok(()))),
                            Err(_) => {
                                let pid = self.runtime_pid.ok_or(PrivateError::RecoveryRequired)?;
                                let status = self.runtime_status()?;
                                let switch_id = status.switch_id.clone();
                                let bridge = self.bridge.clone();
                                let generation = self.ui_generation;
                                let target = self.target.clone();
                                let coordinator = self.coordinator.clone();
                                // Await the *same* handle even when completion
                                // races the reply deadline. Only the early reply
                                // needs a separate way to report failure.
                                tokio::spawn(async move {
                                    let Ok(Err((Some(_waiting), Some(scope), previous))) =
                                        request.await
                                    else {
                                        return;
                                    };
                                    let Some(bridge) = bridge.upgrade() else {
                                        return;
                                    };
                                    let relevant =
                                        coordinator.status_for(&target).is_ok_and(|now| {
                                            // Failure before begin_requested leaves the old
                                            // selection intact. A failed Stop leaves the same
                                            // journal pending and must never authorize Restart.
                                            (now == previous && !now.restart_required())
                                                || (now.pending_slot == Some(slot)
                                                    && !now.local_stop_confirmed()
                                                    && (switch_id.is_none()
                                                        || now.switch_id == switch_id))
                                        });
                                    if relevant {
                                        bridge
                                            .delayed_switch_failure(generation, pid, &scope)
                                            .await;
                                    }
                                });
                                return Ok(HostResponseV1::RuntimeStatus { status });
                            }
                        }
                    }
                };
                if !complete {
                    let status = self
                        .coordinator
                        .status_for(target)
                        .map_err(|_| PrivateError::RecoveryRequired)?;
                    if !status.restart_required() || !status.local_stop_confirmed() {
                        return Err(PrivateError::RecoveryRequired);
                    }
                }
            }
            HostRequestV1::RuntimeCancel => {
                let _switch = self.try_switch_gate()?;
                let reverse = self
                    .coordinator
                    .completed_reverse_for(target)
                    .map_err(|_| PrivateError::RecoveryRequired)?;
                let current = self
                    .coordinator
                    .status_for(target)
                    .map_err(|_| PrivateError::RecoveryRequired)?;
                if current.local_stop_confirmed()
                    && reverse.is_none()
                    && current.phase != Some(SwitchPhase::Complete)
                {
                    let operation_id = current.switch_id.ok_or(PrivateError::RecoveryRequired)?;
                    self.queue_stopped_cancel(target, operation_id, deadline)
                        .await?;
                } else if self.runtime_pid.is_none() {
                    return Err(PrivateError::RecoveryRequired);
                } else if let Some(reverse_id) = reverse {
                    if self
                        .confirm_shutdown(ShutdownAction::RuntimeSwitch, deadline)
                        .await?
                        == Some(true)
                    {
                        let coordinator = self.coordinator.clone();
                        let active = target.clone();
                        let confirmed = reverse_id.clone();
                        let admission = self.android_switch_admission(deadline);
                        let work = tokio::spawn(async move {
                            coordinator
                                .cancel_pending_for_if(&active, Some(&confirmed), admission)
                                .await
                        });
                        if !matches!(
                            timeout_at(deadline - AUTH_REPLY_MARGIN / 2, work).await,
                            Ok(Ok(Ok(_)))
                        ) {
                            let status = self
                                .coordinator
                                .status_for(target)
                                .map_err(|_| PrivateError::RecoveryRequired)?;
                            if status.switch_id.as_deref() == Some(reverse_id.as_str())
                                || !status.local_stop_confirmed()
                            {
                                return Err(PrivateError::RecoveryRequired);
                            }
                        }
                    }
                } else {
                    self.coordinator
                        .cancel_pending_for_if(target, None, || false)
                        .await
                        .map_err(|_| PrivateError::RecoveryRequired)?;
                }
            }
            HostRequestV1::RuntimeRestart => {
                let _switch = self.try_switch_gate()?;
                let admission = self.android_switch_admission(deadline);
                let status = if self.runtime_pid.is_some() {
                    let current = self
                        .coordinator
                        .status_for(target)
                        .map_err(|_| PrivateError::RecoveryRequired)?;
                    if !current.restart_required() || !admission() {
                        return Err(PrivateError::RecoveryRequired);
                    }
                    if current.local_stop_confirmed() {
                        self.coordinator
                            .prepare_runtime_restart_if(target, |status| {
                                admission()
                                    && status.switch_id == current.switch_id
                                    && status.local_stop_confirmed()
                            })
                            .await
                    } else {
                        if self
                            .confirm_shutdown(ShutdownAction::RuntimeSwitch, deadline)
                            .await?
                            != Some(true)
                        {
                            // Old runtimes exit after *any* successful restart reply.
                            return Err(PrivateError::Cancelled);
                        }
                        let coordinator = self.coordinator.clone();
                        let active = target.clone();
                        let prepare_admission = self.android_switch_admission(deadline);
                        let work = tokio::spawn(async move {
                            coordinator
                                .prepare_runtime_restart_if(&active, |status| {
                                    prepare_admission() && status.switch_id == current.switch_id
                                })
                                .await
                        });
                        // Keep the V1 reply budget while Common finishes the
                        // confirmed Stop. Relaunch stays explicit on retry.
                        timeout_at(deadline - AUTH_REPLY_MARGIN / 2, work)
                            .await
                            .map_err(|_| PrivateError::RecoveryRequired)?
                            .map_err(|_| PrivateError::RecoveryRequired)?
                    }
                } else {
                    self.coordinator
                        .prepare_runtime_restart_if(target, |status| status.local_stop_confirmed())
                        .await
                }
                .map_err(|_| PrivateError::RecoveryRequired)?;
                if let Some(runtime_pid) = self.runtime_pid {
                    if !admission() {
                        return Err(PrivateError::Cancelled);
                    }
                    let bridge = self.bridge.upgrade().ok_or(PrivateError::Closed)?;
                    let relaunch = bridge
                        .native
                        .relaunch
                        .as_ref()
                        .ok_or(PrivateError::RecoveryRequired)?
                        .clone();
                    let peer = bridge
                        .ui_peer(self.ui_generation)
                        .ok_or(PrivateError::Cancelled)?;
                    let (native_result, wait_for_native) = tokio::sync::oneshot::channel();
                    tokio::spawn(async move {
                        if !admission() {
                            let _ = native_result.send(Err(PrivateError::Cancelled));
                            return;
                        }
                        if relaunch.relaunch_runtime(runtime_pid).await.is_err() {
                            let _ = native_result.send(Err(PrivateError::RecoveryRequired));
                            return;
                        }
                        let _ = native_result.send(Ok(()));
                        // Native relaunch closes the old private peer. Its
                        // continuation still owns successor release on EOF.
                        let release_deadline = Instant::now() + std::time::Duration::from_secs(2);
                        while peer.is_connected() && Instant::now() < release_deadline {
                            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
                        }
                        let _ = relaunch
                            .release_owner_reload(runtime_pid, !peer.is_connected())
                            .await;
                    });
                    timeout_at(deadline - AUTH_REPLY_MARGIN / 2, wait_for_native)
                        .await
                        .map_err(|_| PrivateError::RecoveryRequired)?
                        .map_err(|_| PrivateError::RecoveryRequired)??;
                }
                return Ok(HostResponseV1::RuntimeStatus { status });
            }
            HostRequestV1::BeforeTunnelStart => {
                // A dialog alone is not a switch. Once the handoff is durable,
                // refuse preflight without waiting behind Stop. A racing
                // foreground request still has to leave time for its V1 reply.
                let status = self
                    .coordinator
                    .status_for(target)
                    .map_err(|_| PrivateError::RecoveryRequired)?;
                if status.restart_required() {
                    return Err(PrivateError::RecoveryRequired);
                }
                let recovery_deadline = deadline - AUTH_REPLY_MARGIN;
                self.updater.recover(Some(recovery_deadline)).await?;
                self.coordinator
                    .before_tunnel_start_until(Some(target), recovery_deadline)
                    .await
                    .map_err(|error| match error {
                        crate::SwitchError::Broker(BrokerError::Timeout) => PrivateError::Service,
                        _ => PrivateError::RecoveryRequired,
                    })?;
                return Ok(HostResponseV1::Done);
            }
        }
        Ok(HostResponseV1::RuntimeStatus {
            status: self.runtime_status()?,
        })
    }
}

#[derive(Debug, thiserror::Error)]
pub enum HostError {
    #[error(transparent)]
    Startup(#[from] SelectionStartupError),
    #[error(transparent)]
    Broker(#[from] BrokerError),
    #[error("common runtime owner requires recovery")]
    RecoveryRequired,
}

struct HostPeer {
    owner: Arc<RemoteOwner>,
    _service: OwnerService,
    ui_generation: u64,
}
pub(crate) trait LegacyRuntimeRecords: Send + Sync {
    fn snapshot(&self, scope: &RuntimeAuthScope) -> Result<RuntimeCleanupSnapshotV1, BrokerError>;
    fn check_unscoped_source(
        &self,
        covered: Option<&RuntimeCleanupSnapshotV1>,
    ) -> Result<(), BrokerError>;
    fn prepare_retained_cleanup(
        &self,
        snapshot: &RuntimeCleanupSnapshotV1,
        scope: &RuntimeAuthScope,
    ) -> Result<RuntimeCleanupSnapshotV1, BrokerError>;
    fn complete_cleanup(&self, snapshot: &RuntimeCleanupSnapshotV1) -> Result<(), BrokerError>;
    fn prepare_logout(
        &self,
        receipt: &CompletedRuntimeLogoutV1,
        interrupted: Option<&RuntimeCleanupSnapshotV1>,
    ) -> Result<LegacyLogout, BrokerError>;
}

pub(crate) enum LegacyLogoutChild {
    Complete(CompletedRuntimeLogoutV1),
    Verify(RuntimeCleanupSnapshotV1),
}

pub(crate) struct LegacyLogout {
    pub(crate) child: LegacyLogoutChild,
    pub(crate) retained: Vec<RuntimeCleanupSnapshotV1>,
}

pub(crate) struct LegacyRecords<R: ProtectedRecordStore> {
    pub(crate) stable: Arc<RuntimeRecordOwner<ProtectedRuntimeStore<R>>>,
    pub(crate) retained: Vec<Arc<RuntimeRecordOwner<ProtectedRuntimeStore<R>>>>,
}

impl<R: ProtectedRecordStore> LegacyRecords<R> {
    fn source(
        &self,
        slot: RuntimeSlot,
        version: &str,
    ) -> Result<&RuntimeRecordOwner<ProtectedRuntimeStore<R>>, BrokerError> {
        let mut matching = self.retained.iter().filter(|owner| {
            owner.paths().slot() == slot && owner.paths().runtime_version() == version
        });
        let source = matching.next().ok_or(BrokerError::RecoveryRequired)?;
        if matching.next().is_some() {
            return Err(BrokerError::RecoveryRequired);
        }
        Ok(source)
    }

    fn check_retained_cleanup(
        &self,
        snapshot: &RuntimeCleanupSnapshotV1,
    ) -> Result<(), BrokerError> {
        let source = self.source(snapshot.slot, &snapshot.runtime_version)?;
        if source.cleanup_snapshot()? != *snapshot {
            source.check_completed_cleanup(None)?;
        }
        Ok(())
    }
}

impl<R: ProtectedRecordStore> LegacyRuntimeRecords for LegacyRecords<R> {
    fn snapshot(&self, scope: &RuntimeAuthScope) -> Result<RuntimeCleanupSnapshotV1, BrokerError> {
        let snapshot = self
            .source(scope.identity.slot, &scope.identity.runtime_version)?
            .cleanup_snapshot()?;
        if snapshot.auth_scope.as_ref() != Some(scope) {
            return Err(BrokerError::RecoveryRequired);
        }
        Ok(snapshot)
    }

    fn check_unscoped_source(
        &self,
        covered: Option<&RuntimeCleanupSnapshotV1>,
    ) -> Result<(), BrokerError> {
        for owner in &self.retained {
            if covered.is_some_and(|snapshot| {
                owner.paths().slot() == snapshot.slot
                    && owner.paths().runtime_version() == snapshot.runtime_version
            }) {
                continue;
            }
            let state = owner
                .operational()
                .load()?
                .ok_or(BrokerError::RecoveryRequired)?;
            // The old child cannot see these records. No unscoped snapshot
            // can prove that a different record's outstanding work is covered.
            if state.auth_scope.is_none() && !state.operationally_empty() {
                return Err(BrokerError::RecoveryRequired);
            }
        }
        Ok(())
    }

    fn prepare_retained_cleanup(
        &self,
        snapshot: &RuntimeCleanupSnapshotV1,
        scope: &RuntimeAuthScope,
    ) -> Result<RuntimeCleanupSnapshotV1, BrokerError> {
        self.check_retained_cleanup(snapshot)?;
        let target = self
            .stable
            .operational()
            .load()?
            .ok_or(BrokerError::RecoveryRequired)?;
        if !target.operationally_empty()
            || target
                .auth_scope
                .as_ref()
                .is_some_and(|current| current != scope)
        {
            return Err(BrokerError::RecoveryRequired);
        }
        Ok(target.cleanup_snapshot())
    }

    fn complete_cleanup(&self, snapshot: &RuntimeCleanupSnapshotV1) -> Result<(), BrokerError> {
        let source = self.source(snapshot.slot, &snapshot.runtime_version)?;
        // Only Common owns this namespace. Replay still requires it to be
        // empty and unbound if the frozen cleanup was already applied.
        source
            .complete_cleanup(snapshot)
            .or_else(|error| source.check_completed_cleanup(None).map_err(|_| error))?;
        Ok(())
    }

    fn prepare_logout(
        &self,
        receipt: &CompletedRuntimeLogoutV1,
        interrupted: Option<&RuntimeCleanupSnapshotV1>,
    ) -> Result<LegacyLogout, BrokerError> {
        let target = self
            .stable
            .operational()
            .load()?
            .ok_or(BrokerError::RecoveryRequired)?;
        let is_selected =
            |slot, version: &str| slot == target.slot && version == target.runtime_version;
        let mut retained = Vec::new();
        if let Some(snapshot) =
            interrupted.filter(|state| !is_selected(state.slot, &state.runtime_version))
        {
            self.check_retained_cleanup(snapshot)?;
            retained.push(snapshot.clone());
        }
        let identity = receipt.source.identity.as_ref();
        let retained_receipt =
            identity.filter(|identity| !is_selected(identity.slot, &identity.runtime_version));
        if let Some(identity) = retained_receipt.filter(|identity| {
            !retained.iter().any(|snapshot| {
                snapshot.slot == identity.slot
                    && snapshot.runtime_version == identity.runtime_version
            })
        }) {
            let owner = self.source(identity.slot, &identity.runtime_version)?;
            let snapshot = owner.cleanup_snapshot()?;
            if snapshot.auth_scope.as_ref().is_some_and(|scope| {
                &scope.identity == identity
                    && scope.auth_epoch == receipt.source.auth_epoch
                    && scope.family == receipt.source.family
            }) {
                retained.push(snapshot);
            } else {
                owner.check_completed_cleanup(None)?;
            }
        }
        if target.cleanup_only || interrupted.is_some() {
            // A pending journal can be the only fence after a lost child ACK.
            // Preserve it if another namespace still owns operational work.
            for owner in &self.retained {
                if !retained.iter().any(|snapshot| {
                    owner.paths().slot() == snapshot.slot
                        && owner.paths().runtime_version() == snapshot.runtime_version
                }) && !owner
                    .operational()
                    .load()?
                    .ok_or(BrokerError::RecoveryRequired)?
                    .operationally_empty()
                {
                    return Err(BrokerError::RecoveryRequired);
                }
            }
        }
        let target_snapshot = target.cleanup_snapshot();
        let mut wire = receipt.clone();
        if target.auth_scope.is_none() && !target.operationally_empty() {
            return Err(BrokerError::RecoveryRequired);
        }
        if target.cleanup_only && target.auth_scope.is_none() {
            // 0.3.11 accepts a legacy receipt for its empty startup fence.
            wire.source.identity = None;
        } else if Some(&target_snapshot) == interrupted {
            if let Some(scope) = &target.auth_scope {
                if scope.family != receipt.source.family
                    || scope.auth_epoch != receipt.source.auth_epoch
                {
                    return Err(BrokerError::RecoveryRequired);
                }
                // A cancelled switch can advance the generation before local
                // binding. Project its covered old scope on this IPC only.
                wire.source.identity = Some(scope.identity.clone());
            }
        } else if retained_receipt.is_some() {
            if target.cleanup_only || (interrupted.is_some() && !target.operationally_empty()) {
                return Err(BrokerError::RecoveryRequired);
            }
            // Still validate the child's lease, without mutating a different
            // selected scope for a receipt that only covers retained state.
            return Ok(LegacyLogout {
                child: LegacyLogoutChild::Verify(target_snapshot),
                retained,
            });
        }
        Ok(LegacyLogout {
            child: LegacyLogoutChild::Complete(wire),
            retained,
        })
    }
}

struct HostBridge {
    inactive_stops: Option<crate::refresh_diagnostics::queued_stops::Queue>,
    inactive_upload_wake: crate::refresh_diagnostics::queued_stops::UploadWake,
    peer: Mutex<Option<HostPeer>>,
    native: HostNativePorts,
    shutdown_consent: std::sync::OnceLock<Arc<dyn ShutdownConsent>>,
    broker: std::sync::OnceLock<std::sync::Weak<AuthBroker>>,
    updater: std::sync::OnceLock<std::sync::Weak<HostUpdater>>,
    push_gate: Arc<tokio::sync::Mutex<()>>,
    stopped_cancel: Mutex<std::collections::HashSet<String>>,
    #[cfg(not(target_os = "android"))]
    desktop_switch: Arc<tokio::sync::Semaphore>,
    legacy_records: Option<Box<dyn LegacyRuntimeRecords>>,
}
impl HostBridge {
    async fn replay_push_cleanup(&self) -> Result<(), BrokerError> {
        let _gate = self.push_gate.lock().await;
        let broker = self
            .broker
            .get()
            .and_then(std::sync::Weak::upgrade)
            .ok_or(BrokerError::RecoveryRequired)?;
        if let Some(epoch) = broker.pending_push_cleanup().await? {
            if broker.push_cleanup_is_current(epoch).await? {
                self.native.background.cleanup_push().await?;
                broker.finish_push_cleanup(epoch).await?;
            }
        }
        Ok(())
    }
    fn peer(&self) -> Result<Arc<RemoteOwner>, BrokerError> {
        self.peer
            .lock()
            .map_err(|_| BrokerError::RecoveryRequired)?
            .as_ref()
            .map(|peer| peer.owner.clone())
            .ok_or(BrokerError::RecoveryRequired)
    }
    fn ui_peer(&self, generation: u64) -> Option<Arc<RemoteOwner>> {
        self.peer
            .lock()
            .ok()?
            .as_ref()
            .filter(|peer| peer.ui_generation == generation && peer.owner.is_connected())
            .map(|peer| peer.owner.clone())
    }
    async fn delayed_switch_failure(&self, generation: u64, pid: u32, scope: &crate::ScopeStamp) {
        let Some(broker) = self.broker.get().and_then(std::sync::Weak::upgrade) else {
            return;
        };
        let check = broker.with_current_scope(scope, || ());
        if matches!(
            tokio::time::timeout(AUTH_REPLY_MARGIN, check).await,
            Ok(Ok(()))
        ) && self.ui_peer(generation).is_some()
        {
            if let Some(consent) = self.shutdown_consent.get() {
                consent.delayed_runtime_switch_failed(pid);
            }
        }
    }
    fn close(&self) {
        if let Ok(mut peer) = self.peer.lock() {
            if let Some(old) = peer.take() {
                old.owner.revoke_peer();
            }
        }
    }
}
#[async_trait::async_trait]
impl LocalAuthStop for HostBridge {
    fn completes_logout_locally(&self) -> bool {
        cfg!(not(target_os = "android"))
    }

    fn revoke_runtime(&self) {
        if let Some(updater) = self.updater.get().and_then(std::sync::Weak::upgrade) {
            updater.auth_revoked();
        }
        if let Ok(peer) = self.peer() {
            peer.revoke_runtime();
        }
        self.native.stop.revoke_runtime();
    }
    async fn prepare_revocation(&self, epoch: u64) -> Result<(), BrokerError> {
        self.native.background.prepare_revocation(epoch).await?;
        let broker = self
            .broker
            .get()
            .and_then(std::sync::Weak::upgrade)
            .ok_or(BrokerError::RecoveryRequired)?;
        broker.stage_push_cleanup(epoch).await?;
        let background = self.native.background.clone();
        let gate = self.push_gate.clone();
        // Completion remains in the common owner even if the UI waiter exits.
        // Failure leaves the protected marker for startup/registration replay.
        tokio::spawn(async move {
            let _gate = gate.lock().await;
            if broker.push_cleanup_is_current(epoch).await.unwrap_or(false)
                && background.cleanup_push().await.is_ok()
            {
                let _ = broker.finish_push_cleanup(epoch).await;
            }
        });
        Ok(())
    }
    async fn stop_local(&self) -> Result<(), BrokerError> {
        // Native stop is independent: channel EOF is never a VPN stop receipt.
        let runtime = match self.peer() {
            Ok(peer) => peer.stop_local().await,
            Err(_) => Ok(()),
        };
        let native = self.native.stop.stop_local().await;
        runtime.and(native)
    }
    async fn stop_local_until(&self, deadline: Instant) -> Result<(), BrokerError> {
        let runtime = match self.peer() {
            Ok(peer) => peer.stop_local_until(deadline - AUTH_REPLY_MARGIN).await,
            Err(_) => Ok(()),
        };
        let native = self.native.stop.stop_local_until(deadline).await;
        runtime.and(native)
    }
    async fn stop_local_for_logout(&self) -> Result<(), BrokerError> {
        // Keep the existing private runtime frame compatible with older
        // runtimes. The Common native owner independently releases protection.
        let runtime = match self.peer() {
            Ok(peer) => peer.stop_local().await,
            Err(_) => Ok(()),
        };
        let native = self.native.stop.stop_local_for_logout().await;
        runtime.and(native)
    }
}
struct StableStopWindow<'a>(&'a dyn RuntimeForceStop);

impl Drop for StableStopWindow<'_> {
    fn drop(&mut self) {
        self.0.stable_stop_window(std::time::Duration::ZERO);
    }
}

#[async_trait::async_trait]
impl RuntimeSwitchControl for HostBridge {
    async fn handoff_cleanup(
        &self,
        source: &TransitionSourceSnapshot,
    ) -> Result<RuntimeCleanupHandoff, BrokerError> {
        self.peer()?
            .runtime_cleanup_handoff(source, self.legacy_records.as_deref())
            .await
            .map_err(|_| BrokerError::RecoveryRequired)
    }
    async fn graceful_stop(
        &self,
        _: &str,
        _: &RuntimeCleanupSnapshotV1,
    ) -> Result<(), BrokerError> {
        // Runtime transition/update stops preserve the authenticated UI state;
        // logout uses LocalAuthStop::stop_local and remains signed out.
        let runtime = match self.peer() {
            Ok(peer) => {
                // A reversed switch can hand off a different slot's records.
                // The live V1 recipient determines the stop deadline hint.
                let _window = peer.is_android_stable().then(|| {
                    self.native
                        .force
                        .stable_stop_window(crate::ipc::REQUEST_BUDGET);
                    StableStopWindow(self.native.force.as_ref())
                });
                peer.stop_local_for_transition().await
            }
            Err(_) => Ok(()),
        };
        let native = self.native.stop.stop_local_for_transition().await;
        runtime.and(native)
    }
    async fn force_stop(
        &self,
        operation: &str,
        _: &RuntimeCleanupSnapshotV1,
    ) -> Result<(), BrokerError> {
        self.native.force.force_stop(operation).await
    }
    async fn complete_cleanup_and_admit(
        &self,
        snapshot: &RuntimeCleanupSnapshotV1,
        receipt: &LocalStopReceiptV1,
        access: &AccessSnapshot,
    ) -> Result<(), BrokerError> {
        if receipt.runtime_slot != snapshot.slot
            || receipt.runtime_version != snapshot.runtime_version
        {
            return Err(BrokerError::IdentityMismatch);
        }
        let broker = self
            .broker
            .get()
            .and_then(std::sync::Weak::upgrade)
            .ok_or(BrokerError::RecoveryRequired)?;
        #[cfg(target_os = "android")]
        if snapshot.slot == RuntimeSlot::Stable && access.identity().slot == RuntimeSlot::Stable {
            // A stopped cancel returns to the retained UI without RuntimeReady.
            let deadline = Instant::now() + std::time::Duration::from_secs(2);
            timeout_at(
                deadline,
                broker.prepare_stable_reentry(
                    self.native.background.as_ref(),
                    &RuntimeTarget::from_identity(access.identity()),
                    deadline,
                ),
            )
            .await
            .map_err(|_| BrokerError::RecoveryRequired)??;
        }
        self.peer()?
            .complete_runtime_cleanup(&broker, snapshot, access, self.legacy_records.as_deref())
            .await
            .map_err(|_| BrokerError::RecoveryRequired)
    }
}

/// UI-independent common owner. The selected child writes runtime state.
/// Legacy rollback can also complete a stopped, retained source in Common.
pub struct CommonHost {
    owner: Arc<ContainerOwnerLock>,
    installed: InstalledRuntimeSelection,
    resources: PathBuf,
    broker: Arc<AuthBroker>,
    coordinator: Arc<SwitchCoordinator>,
    updater: Arc<HostUpdater>,
    bridge: Arc<HostBridge>,
    profile: RuntimeClientProfile,
    incarnation: String,
    namespaces: Vec<String>,
    attach_gate: tokio::sync::Mutex<()>,
    ready_gate: Arc<tokio::sync::Mutex<()>>,
    migration: Option<Arc<dyn MigrationCompletion>>,
}
impl Drop for CommonHost {
    fn drop(&mut self) {
        self.bridge.close();
    }
}
impl CommonHost {
    #[allow(clippy::too_many_arguments)]
    pub fn open<F: ProtectedRecordFactory + Send + 'static>(
        data_root: &Path,
        resource_root: &Path,
        pinned_key: Option<&[u8]>,
        platform: &str,
        architecture: &str,
        create_records: impl FnOnce() -> F,
        api: ClientApi,
        profile: RuntimeClientProfile,
        native: HostNativePorts,
    ) -> Result<Self, HostError>
    where
        F::Record: 'static,
    {
        let prepared = prepare_host(
            data_root,
            resource_root,
            pinned_key,
            platform,
            architecture,
            create_records,
        )?;
        Self::from_prepared(prepared, api, profile, native)
    }

    /// Continue startup with the same verified resources and owner lock.
    pub fn from_prepared<F: ProtectedRecordFactory + Send + 'static>(
        prepared: PreparedHost<F>,
        api: ClientApi,
        profile: RuntimeClientProfile,
        native: HostNativePorts,
    ) -> Result<Self, HostError>
    where
        F::Record: 'static,
    {
        let PreparedHost {
            owner,
            selection,
            storage,
            records,
            resource_root,
        } = prepared;
        let selected_state = storage.runtime.load().map_err(BrokerError::from)?;
        let requires_transition = matches!(
            selection.recovery(),
            Some(SelectionRecovery::ContainerVersionChanged)
        ) || selected_state
            .as_ref()
            .is_some_and(|state| state.cleanup_only);
        if let Some(native_storage) = &native.storage {
            // Native migration adapters are runtime classes too. Verify their
            // selected payload before a JNI callback can load any such class.
            #[cfg(unix)]
            verify_android_payload(
                &resource_root,
                selection.manifest(),
                selection.target().runtime_slot,
                unsafe { libc::geteuid() },
            )?;
            #[cfg(not(unix))]
            return Err(HostError::RecoveryRequired);
            use nelomai_client_storage::MigrationOutcome;
            native_storage.prepare(
                selection.target().runtime_slot,
                &selection.target().runtime_version,
                matches!(storage.migration, Some(MigrationOutcome::AwaitingBootstrap)),
                matches!(storage.migration, Some(MigrationOutcome::Complete)),
            )?;
            if matches!(storage.migration, Some(MigrationOutcome::Complete)) {
                native_storage.acknowledge()?;
            }
        }
        let legacy_records =
            RemoteOwner::legacy_cleanup_target(profile.platform, selection.target()).then(|| {
                let open = |store: &ProtectedRuntimeStore<F::Record>| {
                    let paths = store.paths().clone();
                    RuntimeRecordOwner::new(ProtectedRuntimeStore::new(
                        records.record(paths.namespace()),
                        paths,
                    ))
                };
                Box::new(LegacyRecords {
                    stable: open(&storage.runtime),
                    retained: storage.retained.iter().map(open).collect(),
                }) as Box<dyn LegacyRuntimeRecords>
            });
        let migration = matches!(
            storage.migration,
            Some(nelomai_client_storage::MigrationOutcome::AwaitingBootstrap)
        )
        .then(|| {
            Arc::new(HostMigration {
                records: Mutex::new(records),
                root: owner.root().into(),
                paths: storage.runtime.paths().clone(),
                native: native.storage.clone(),
            }) as Arc<dyn MigrationCompletion>
        });
        // 0.3.11 cannot decode newer retained records. Give the verified
        // child only its selected namespace. Common owns the remaining
        // namespaces under the container owner and switch execution locks.
        let namespaces = std::iter::once(&storage.runtime)
            .chain(storage.retained.iter().filter(|_| legacy_records.is_none()))
            .map(|record| record.paths().namespace().to_owned())
            .collect();
        let bridge = Arc::new(HostBridge {
            inactive_stops: crate::refresh_diagnostics::queued_stops::Queue::inactive(
                owner.root(),
                selection.manifest(),
                selection.target().runtime_slot,
            ),
            inactive_upload_wake: Default::default(),
            peer: Mutex::new(None),
            native,
            shutdown_consent: std::sync::OnceLock::new(),
            broker: std::sync::OnceLock::new(),
            updater: std::sync::OnceLock::new(),
            push_gate: Arc::new(tokio::sync::Mutex::new(())),
            stopped_cancel: Default::default(),
            #[cfg(not(target_os = "android"))]
            desktop_switch: Arc::new(tokio::sync::Semaphore::new(1)),
            legacy_records,
        });
        let api = api
            .with_app_version(&selection.target().container_version)
            .map_err(|_| HostError::RecoveryRequired)?;
        crate::startup_diagnostics::stage("host.auth_broker");
        let refresh_diagnostics_directory = storage
            .runtime
            .paths()
            .operational_state
            .parent()
            .ok_or(HostError::RecoveryRequired)?
            .join("diagnostics");
        let broker = AuthBroker::new(api.clone(), Arc::new(storage.auth), bridge.clone())?
            .with_refresh_diagnostics(refresh_diagnostics_directory);
        let broker = if cfg!(not(target_os = "android"))
            && selection.target().runtime_slot == nelomai_contracts::RuntimeSlot::Latest
        {
            if let Some(queue) = crate::refresh_diagnostics::queued_stops::Queue::for_slot(
                owner.root(),
                selection.manifest(),
                selection.target().runtime_slot,
            ) {
                broker.with_logout_reports(queue, Arc::downgrade(&bridge.native.background))
            } else {
                broker
            }
        } else {
            broker
        };
        let broker = Arc::new(broker);
        bridge
            .broker
            .set(Arc::downgrade(&broker))
            .map_err(|_| HostError::RecoveryRequired)?;
        crate::startup_diagnostics::stage("host.switch_coordinator");
        let mut coordinator = SwitchCoordinator::open(owner.clone(), selection.manifest().clone())
            .map_err(|_| HostError::RecoveryRequired)?
            .attach(broker.clone(), bridge.clone());
        if matches!(
            profile.platform,
            nelomai_contracts::Platform::Windows | nelomai_contracts::Platform::Linux
        ) {
            coordinator = coordinator
                .preserve_startup_runtime()
                .map_err(|_| HostError::RecoveryRequired)?;
        }
        if requires_transition
            && storage.can_admit_signed_out_android
            && !crate::update_barrier_pending(&owner).map_err(|_| HostError::RecoveryRequired)?
            && coordinator
                .snapshot()
                .map_err(|_| HostError::RecoveryRequired)?
                .is_none_or(|journal| journal.phase() == SwitchPhase::Complete)
        {
            // The committed Android inventory is already signed out and empty.
            let mut state = selected_state.ok_or(HostError::RecoveryRequired)?;
            if state.cleanup_only {
                state.cleanup_only = false;
                storage.runtime.save(&state).map_err(BrokerError::from)?;
            }
        } else if requires_transition {
            // Before launching the child, the owner can prepare an empty
            // runtime for sign-in if there is no pending runtime work.
            let selected_empty = selected_state
                .as_ref()
                .is_some_and(|state| state.auth_scope.is_none() && state.operationally_empty());
            let desktop = profile.platform != nelomai_contracts::Platform::Android;
            let slot = selection.state().selected_slot;
            let can_prepare_empty_runtime = desktop
                && selection.state().pending_slot.is_none()
                && selected_empty
                && broker.can_prepare_empty_runtime_at_startup()?
                && coordinator
                    .snapshot()
                    .map_err(|_| HostError::RecoveryRequired)?
                    .is_none_or(|journal| journal.phase() == SwitchPhase::Complete)
                && matches!(crate::update_barrier_pending(&owner), Ok(false))
                && storage.retained.iter().all(|record| {
                    matches!(record.load(), Ok(Some(state)) if state.operationally_empty())
                });
            if can_prepare_empty_runtime {
                if let Some(mut state) = selected_state.filter(|state| state.cleanup_only) {
                    state.complete_legacy_cleanup();
                    storage.runtime.save(&state).map_err(BrokerError::from)?;
                }
            } else if desktop
                && slot == RuntimeSlot::Latest
                && selected_state.is_some_and(|state| state.cleanup_only)
            {
                coordinator = coordinator
                    .require_fenced_initial_transition(slot)
                    .map_err(|_| HostError::RecoveryRequired)?;
            } else {
                coordinator = coordinator.require_initial_transition(slot);
            }
        }
        let coordinator = Arc::new(coordinator);
        crate::startup_diagnostics::stage("host.updater");
        let updater = Arc::new(
            HostUpdater::new(
                owner.root(),
                api,
                broker.clone(),
                coordinator.clone(),
                selection.target().container_version.clone(),
                bridge.native.updater.clone(),
            )
            .map_err(|_| HostError::RecoveryRequired)?,
        );
        let _ = bridge.updater.set(Arc::downgrade(&updater));
        let ui_bridge = Arc::downgrade(&bridge);
        updater.set_ui_connection_probe(Arc::new(move || {
            ui_bridge
                .upgrade()
                .and_then(|bridge| bridge.peer().ok())
                .is_some_and(|peer| peer.is_connected())
        }));
        Ok(Self {
            owner,
            installed: selection,
            resources: resource_root,
            broker,
            coordinator,
            updater,
            bridge,
            profile,
            incarnation: uuid::Uuid::new_v4().to_string(),
            namespaces,
            attach_gate: tokio::sync::Mutex::new(()),
            ready_gate: Arc::new(tokio::sync::Mutex::new(())),
            migration,
        })
    }
    pub fn broker(&self) -> &Arc<AuthBroker> {
        &self.broker
    }

    pub fn set_shutdown_consent(&self, consent: Arc<dyn ShutdownConsent>) -> Result<(), HostError> {
        self.bridge
            .shutdown_consent
            .set(consent)
            .map_err(|_| HostError::RecoveryRequired)
    }
    /// The admitted target of this common incarnation, never pending preference.
    pub fn native_target(&self) -> &RuntimeTarget {
        self.installed.target()
    }
    pub fn coordinator(&self) -> &Arc<SwitchCoordinator> {
        &self.coordinator
    }
    #[cfg(not(target_os = "android"))]
    pub fn start_update_scheduler(&self) {
        self.updater.start_desktop_scheduler();
    }
    pub fn updater_status_v2(&self) -> Result<UpdateStatusV2, HostError> {
        self.updater
            .status_v2()
            .map_err(|_| HostError::RecoveryRequired)
    }
    #[cfg(not(target_os = "android"))]
    pub fn take_update_notification(&self) -> Option<nelomai_client_updater::UpdateOffer> {
        self.updater.take_notification()
    }
    pub fn update_ui_foreground(&self) -> bool {
        self.updater.ui_foreground()
    }
    pub fn update_ui_disconnected(&self) {
        self.updater.ui_disconnected();
    }

    pub fn updater_status(&self) -> Result<HostUpdateStatusV1, HostError> {
        self.updater
            .status()
            .map_err(|_| HostError::RecoveryRequired)
    }
    #[cfg(not(target_os = "android"))]
    pub fn update_stop_proof(
        &self,
        target: &str,
        phase: crate::UpdateJournalPhase,
    ) -> Result<crate::UpdateStopProof, HostError> {
        self.updater
            .stop_proof(target, phase)
            .map_err(|_| HostError::RecoveryRequired)
    }
    #[cfg(not(target_os = "android"))]
    pub fn native_start_blocked(&self) -> Result<bool, HostError> {
        self.updater
            .native_start_blocked()
            .map_err(|_| HostError::RecoveryRequired)
    }

    #[cfg(not(target_os = "android"))]
    pub fn desktop_switch_in_progress(&self) -> bool {
        switch_in_progress(&self.bridge.desktop_switch)
    }

    #[cfg(not(target_os = "android"))]
    pub fn runtime_switch_blocks_native_start(&self, version: bool) -> Result<bool, HostError> {
        let status = self
            .coordinator
            .status_for(self.installed.target())
            .map_err(|_| HostError::RecoveryRequired)?;
        // A runtime with a cold capability cache needs Version to release
        // Kill Switch and acknowledge Stop. Keep actual tunnel starts fenced.
        if version && status.phase == Some(SwitchPhase::RuntimeStopping) {
            return Ok(false);
        }
        Ok(status.restart_required()
            || status
                .phase
                .is_some_and(|phase| phase != SwitchPhase::Complete))
    }

    #[cfg(not(target_os = "android"))]
    pub async fn before_native_tunnel_start(&self) -> Result<(), HostError> {
        self.coordinator
            .before_tunnel_start_for(self.installed.target())
            .await
            .map_err(|_| HostError::RecoveryRequired)
    }

    #[cfg(not(target_os = "android"))]
    pub async fn prepare_runtime_restart(&self) -> Result<crate::RuntimeSwitchStatusV1, HostError> {
        self.coordinator
            .prepare_runtime_restart(self.installed.target())
            .await
            .map_err(|_| HostError::RecoveryRequired)
    }

    #[cfg(target_os = "macos")]
    pub fn record_switch_storage_failure(&self) {
        if self
            .runtime_switch_blocks_native_start(false)
            .unwrap_or(false)
        {
            self.broker.record_switch_failure("storage_backend");
        }
    }

    #[cfg(target_os = "macos")]
    pub fn claim_admission_restart<R>(
        &self,
        storage_closed: bool,
        prepare: impl FnOnce() -> std::io::Result<R>,
    ) -> Result<Option<(crate::AdmissionRestart, R)>, HostError> {
        if !storage_closed && !self.coordinator.repeated_admission_failure() {
            return Ok(None);
        }
        if self.native_start_blocked()? || !self.bridge.peer()?.is_connected() {
            return Ok(None);
        }
        self.coordinator
            .claim_admission_restart(storage_closed, prepare)
            .map_err(|_| HostError::RecoveryRequired)
    }

    #[cfg(not(target_os = "android"))]
    pub fn runtime_restart_ready(&self) -> Result<bool, HostError> {
        if self
            .updater
            .native_start_blocked()
            .map_err(|_| HostError::RecoveryRequired)?
        {
            return Ok(false);
        }
        let status = self
            .coordinator
            .status_for(self.installed.target())
            .map_err(|_| HostError::RecoveryRequired)?;
        Ok(status.restart_required() && status.local_stop_confirmed())
    }
    /// Only this verified launch path creates desktop auth admission. A PID or
    /// manifest claimed by a connecting client is never accepted as authority.
    #[cfg(not(target_os = "android"))]
    pub async fn launch_desktop(
        &self,
        payload_owner: u32,
    ) -> Result<crate::desktop::VerifiedChild, HostError> {
        let _gate = self.attach_gate.lock().await;
        let selected = self.selection().await?;
        if self
            .bridge
            .peer
            .lock()
            .map_err(|_| HostError::RecoveryRequired)?
            .as_ref()
            .is_some_and(|peer| peer.owner.is_connected())
        {
            return Err(HostError::RecoveryRequired);
        }
        crate::startup_diagnostics::stage("runtime.verify_selected");
        let runtime = crate::desktop::VerifiedRuntime::from_verified(
            &self.resources,
            self.installed.manifest().clone(),
            selected.target.runtime_slot,
            payload_owner,
        )
        .inspect_err(|error| crate::startup_diagnostics::error("runtime.verify_selected", error))
        .map_err(|_| HostError::RecoveryRequired)?;
        let mut child = tokio::task::spawn_blocking(move || {
            runtime
                .spawn()
                .inspect_err(|error| crate::startup_diagnostics::error("runtime.spawn", error))
        })
        .await
        .map_err(|_| HostError::RecoveryRequired)?
        .map_err(|_| HostError::RecoveryRequired)?;
        child
            .verify_alive()
            .map_err(|_| HostError::RecoveryRequired)?;
        if child.target != selected.target {
            return Err(HostError::RecoveryRequired);
        }
        let stream = child.take_auth().map_err(|_| HostError::RecoveryRequired)?;
        let bytes = serde_json::to_vec(&selected).map_err(|_| HostError::RecoveryRequired)?;
        if bytes.len() > 65536 {
            return Err(HostError::RecoveryRequired);
        }
        #[cfg(unix)]
        {
            stream
                .set_nonblocking(true)
                .map_err(|_| HostError::RecoveryRequired)?;
        }
        #[cfg(unix)]
        let mut stream =
            tokio::net::UnixStream::from_std(stream).map_err(|_| HostError::RecoveryRequired)?;
        #[cfg(windows)]
        let mut stream = stream;
        {
            use tokio::io::AsyncWriteExt;
            tokio::time::timeout(std::time::Duration::from_secs(10), async {
                stream.write_u32_le(bytes.len() as u32).await?;
                stream.write_all(&bytes).await
            })
            .await
            .map_err(|_| HostError::RecoveryRequired)?
            .map_err(|_| HostError::RecoveryRequired)?;
        }
        self.attach_verified(stream, &selected)?;
        Ok(child)
    }
    #[cfg(not(target_os = "android"))]
    fn attach_verified<S>(&self, stream: S, selected: &RuntimeBootstrapV1) -> Result<(), HostError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let mut current = self
            .bridge
            .peer
            .lock()
            .map_err(|_| HostError::RecoveryRequired)?;
        if current
            .as_ref()
            .is_some_and(|peer| peer.owner.is_connected())
        {
            return Err(HostError::RecoveryRequired);
        }
        let ui_generation = self.updater.attach_ui();
        let peer = RemoteOwner::new_with_owner(
            stream,
            LaunchBinding::from_common_host(selected.target.clone(), selected.incarnation.clone()),
            self.profile.clone(),
            Some(self.bridge.native.background.clone()),
            Some(Arc::new(HostCommands {
                target: selected.target.clone(),
                coordinator: self.coordinator.clone(),
                updater: self.updater.clone(),
                bridge: Arc::downgrade(&self.bridge),
                ready_gate: self.ready_gate.clone(),
                migration: self.migration.clone(),
                runtime_pid: None,
                ui_generation,
                switch_task: self.bridge.desktop_switch.clone(),
            })),
        )
        .map_err(|_| HostError::RecoveryRequired)?;
        let service = peer
            .serve(self.broker.clone())
            .map_err(|_| HostError::RecoveryRequired)?;
        *current = Some(HostPeer {
            owner: peer,
            _service: service,
            ui_generation,
        });
        Ok(())
    }
    pub async fn selection(&self) -> Result<RuntimeBootstrapV1, HostError> {
        let (stamp, _) = self.broker.observe_stamped().await?;
        self.selection_for_generation(stamp.session_generation())
            .map(|(selection, _)| selection)
    }

    /// Recheck a failed restart after Android has finally reaped the
    /// runtime. The Binder owner fences replacement attachments on its
    /// side until this same host is closed.
    pub fn android_runtime_disconnected(&self) -> bool {
        self.profile.platform == nelomai_contracts::Platform::Android
            && self.bridge.peer().is_ok_and(|peer| !peer.is_connected())
    }

    pub async fn android_selection(
        &self,
    ) -> Result<(RuntimeBootstrapV1, AndroidVpnAuthorization), HostError> {
        let (stamp, observation) = self.broker.observe_stamped().await?;
        let scope = stamp.runtime_scope().ok().filter(|scope| {
            RuntimeTarget::from_identity(&scope.identity) == *self.installed.target()
        });
        let (selection, switch_phase) =
            self.selection_for_generation(stamp.session_generation())?;
        #[cfg(target_os = "android")]
        let stable_auth_epoch = scope
            .as_ref()
            .filter(|scope| {
                scope.identity.slot == RuntimeSlot::Stable && observation.confirmed_vpn_scope
            })
            .map(|scope| scope.auth_epoch);
        let authorization = AndroidVpnAuthorization::from_observation(
            observation.state,
            scope,
            observation.confirmed_vpn_scope,
            observation.logout_epoch,
            switch_phase,
        );
        #[cfg(target_os = "android")]
        let authorization = {
            let stable_local_stop_confirmed = selection.target.runtime_slot == RuntimeSlot::Stable
                && matches!(
                    switch_phase,
                    Some(
                        SwitchPhase::LocalStopped
                            | SwitchPhase::ServerReconciling
                            | SwitchPhase::AuthResuming
                    )
                );
            let stable_cancel_resume_id = match observation.stable_resume_id.as_deref() {
                Some(id)
                    if stable_local_stop_confirmed
                        && switch_phase == Some(SwitchPhase::AuthResuming)
                        && self
                            .coordinator
                            .is_resuming_stable_cancel(id)
                            .map_err(|_| HostError::RecoveryRequired)? =>
                {
                    Some(id.to_owned())
                }
                _ => None,
            };
            AndroidVpnAuthorization {
                stable_reentry: observation.stable_resume_id.is_some(),
                stable_auth_epoch,
                stable_auth_device_id: stable_auth_epoch.and(observation.confirmed_device_id),
                stable_cancel_resume_id,
                stable_local_stop_confirmed,
                ..authorization
            }
        };
        Ok((selection, authorization))
    }

    fn selection_for_generation(
        &self,
        generation: Option<u64>,
    ) -> Result<(RuntimeBootstrapV1, Option<SwitchPhase>), HostError> {
        let status = self
            .coordinator
            .status()
            .map_err(|_| HostError::RecoveryRequired)?;
        Ok((
            RuntimeBootstrapV1 {
                target: self.installed.target().clone(),
                session_generation: generation,
                incarnation: self.incarnation.clone(),
                data_root: self.owner.root().to_owned(),
                runtime_namespaces: self.namespaces.clone(),
                pending_slot: status.pending_slot,
            },
            status.phase,
        ))
    }
    /// Caller UID/PID are supplied by the common non-exported Binder service,
    /// never decoded from the runtime's request. It transfers the endpoint to
    /// that exact caller only after this admission succeeds.
    pub async fn attach_android<S>(
        &self,
        stream: S,
        caller_pid: u32,
        caller_uid: u32,
        own_uid: u32,
        request: &RuntimeAttachRequest,
    ) -> Result<RuntimeBootstrapV1, HostError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let _gate = self.attach_gate.lock().await;
        if caller_pid == 0
            || caller_uid != own_uid
            || self.profile.platform != nelomai_contracts::Platform::Android
        {
            return Err(HostError::RecoveryRequired);
        }
        let selected = self.selection().await?;
        if request.target != selected.target
            || request.session_generation != selected.session_generation
            || request.incarnation != selected.incarnation
        {
            return Err(HostError::RecoveryRequired);
        }
        verify_android_payload(
            &self.resources,
            self.installed.manifest(),
            selected.target.runtime_slot,
            own_uid,
        )?;
        let mut current = self
            .bridge
            .peer
            .lock()
            .map_err(|_| HostError::RecoveryRequired)?;
        if current
            .as_ref()
            .is_some_and(|peer| peer.owner.is_connected())
        {
            return Err(HostError::RecoveryRequired);
        }
        let ui_generation = self.updater.attach_ui();
        let peer = RemoteOwner::new_with_owner(
            stream,
            LaunchBinding::from_common_host(selected.target.clone(), selected.incarnation.clone()),
            self.profile.clone(),
            Some(self.bridge.native.background.clone()),
            Some(Arc::new(HostCommands {
                target: selected.target.clone(),
                coordinator: self.coordinator.clone(),
                updater: self.updater.clone(),
                bridge: Arc::downgrade(&self.bridge),
                ready_gate: self.ready_gate.clone(),
                migration: self.migration.clone(),
                runtime_pid: Some(caller_pid),
                ui_generation,
                switch_task: Arc::new(tokio::sync::Semaphore::new(1)),
            })),
        )
        .map_err(|_| HostError::RecoveryRequired)?;
        let service = peer
            .serve(self.broker.clone())
            .map_err(|_| HostError::RecoveryRequired)?;
        *current = Some(HostPeer {
            owner: peer,
            _service: service,
            ui_generation,
        });
        Ok(selected)
    }
}

fn verify_android_payload(
    resources: &Path,
    manifest: &nelomai_contracts::VerifiedContainerManifest,
    selected: RuntimeSlot,
    uid: u32,
) -> Result<(), HostError> {
    let runtime = manifest
        .selected(selected)
        .ok_or(HostError::RecoveryRequired)?;
    let slot = match selected {
        RuntimeSlot::Latest => "latest",
        RuntimeSlot::Stable => "stable",
    };
    let mut root = resources.to_owned();
    for part in [
        None,
        Some("engines"),
        Some(slot),
        Some(runtime.runtime_version.as_str()),
    ] {
        if let Some(part) = part {
            root.push(part);
        }
        nelomai_contracts::dispatcher::trusted(&root, uid)
            .map_err(|_| HostError::RecoveryRequired)?;
    }
    for entry in &runtime.files {
        let mut path = root.clone();
        for component in Path::new(&entry.path).components() {
            path.push(component);
            nelomai_contracts::dispatcher::trusted(&path, uid)
                .map_err(|_| HostError::RecoveryRequired)?;
        }
        let metadata = std::fs::metadata(&path).map_err(|_| HostError::RecoveryRequired)?;
        if !metadata.is_file()
            || metadata.len() != entry.size_bytes
            || nelomai_contracts::dispatcher::file_digest(&path)
                .map_err(|_| HostError::RecoveryRequired)?
                != entry.sha256
        {
            return Err(HostError::RecoveryRequired);
        }
    }
    Ok(())
}

#[cfg(all(test, not(target_os = "android")))]
#[path = "host_desktop_consent_tests.rs"]
mod desktop_consent_tests;
