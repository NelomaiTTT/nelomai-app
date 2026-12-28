//! Installed desktop owner. This process owns protected auth, update/selection
//! journals, tray and privileged dispatch; it never constructs product core/UI.
use crate::{
    desktop, platform,
    runtime::{NativeControl, NativeExitReason, NativeReply, RuntimeAction, TraySnapshot},
    PANEL_BASE,
};
use nelomai_client_api::RuntimeTarget;
#[cfg(target_os = "macos")]
use nelomai_client_container::desktop::{NATIVE_STALL_REBIND, NATIVE_WAKE_MUTATION};
#[cfg(not(target_os = "macos"))]
use nelomai_client_container::host::prepare_host;
#[cfg(target_os = "macos")]
use nelomai_client_container::host::prepare_macos_host;
use nelomai_client_container::startup_diagnostics as startup;
use nelomai_client_container::{
    host::{CommonHost, HostError, HostNativePorts, ShutdownAction, ShutdownConsent},
    ipc::{BackgroundAction, PrivateBackgroundDispatcher},
    BrokerError, LocalAuthStop, NativeAuthFailure, NativeAuthRequest, RuntimeClientProfile,
    RuntimeForceStop,
};
use nelomai_client_tunnel::TunnelController;
#[cfg(target_os = "macos")]
use nelomai_client_tunnel::{StallRebindGuard, WakeDispatchGuard, WAKE_DISPATCH_DEFERRED};
#[cfg(any(target_os = "linux", target_os = "macos"))]
use nelomai_unix_service::{Request, Response as NativeEngineResponse, ServiceTransport};
#[cfg(windows)]
use nelomai_windows_service::{Request, Response as NativeEngineResponse, ServiceTransport};
#[cfg(windows)]
#[path = "windows_restart.rs"]
mod windows_restart;
use std::{
    collections::VecDeque,
    io,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex, OnceLock,
    },
    time::Instant,
};
use tauri::Manager;

#[cfg(any(target_os = "linux", target_os = "macos"))]
type NativeController = platform::unix::PlatformTunnelController;
#[cfg(windows)]
type NativeController = platform::windows::PlatformTunnelController;
#[cfg(unix)]
type NativeStream = std::os::unix::net::UnixStream;
#[cfg(windows)]
type NativeStream = nelomai_client_container::desktop::NativeStream;
type Child = nelomai_client_container::desktop::VerifiedChild;

#[derive(Debug, PartialEq, Eq)]
pub enum InstallationAction {
    Continue,
    LaunchInstalled,
    RepairInstalled,
    #[cfg(target_os = "macos")]
    RepairDownloadMetadata,
    InstallCandidate,
}
/// Version ordering is evaluated only after both candidate manifests verify.
/// An old outer shortcut must never overwrite a newer protected installation.
pub fn installation_action(
    candidate: &str,
    installed: Option<&str>,
    protected: bool,
    running_installed: bool,
) -> io::Result<InstallationAction> {
    let candidate = semver::Version::parse(candidate)
        .map_err(|_| io::Error::other("invalid candidate version"))?;
    let installed = installed
        .map(semver::Version::parse)
        .transpose()
        .map_err(|_| io::Error::other("invalid installed version"))?;
    Ok(match installed {
        None => InstallationAction::InstallCandidate,
        Some(installed) if candidate > installed => InstallationAction::InstallCandidate,
        Some(_) if !protected => InstallationAction::RepairInstalled,
        Some(_) if running_installed => InstallationAction::Continue,
        Some(_) => InstallationAction::LaunchInstalled,
    })
}

#[cfg(target_os = "macos")]
fn macos_installation_action(
    candidate: &nelomai_contracts::VerifiedContainerManifest,
    installed: Option<&nelomai_contracts::VerifiedContainerManifest>,
    protected: bool,
    executable: &Path,
    installed_bundle: &Path,
) -> io::Result<InstallationAction> {
    let running_installed = executable == installed_bundle.join("Contents/MacOS/nelomai-app");
    let candidate = candidate.manifest();
    let installed = installed.map(|manifest| manifest.manifest());
    let action = installation_action(
        &candidate.container_version,
        installed.map(|manifest| manifest.container_version.as_str()),
        protected,
        running_installed,
    )?;
    // Different signed candidates can share a version during acceptance. Use
    // their authenticated contents, including stable, to distinguish them.
    // An identical copy remains an idempotent launch; lower versions still
    // cannot replace a newer installation, and an admitted owner continues.
    if matches!(
        action,
        InstallationAction::LaunchInstalled | InstallationAction::RepairInstalled
    ) && installed.is_some_and(|installed| {
        candidate.container_version == installed.container_version && candidate != installed
    }) {
        return Ok(InstallationAction::InstallCandidate);
    }
    // Repair a quarantined handoff target, never an already admitted owner:
    // reopening that same live process before returning would lose the launch.
    if action == InstallationAction::LaunchInstalled
        && crate::macos_installation::requires_installation_repair(installed_bundle)?
    {
        Ok(InstallationAction::RepairDownloadMetadata)
    } else {
        Ok(action)
    }
}

#[cfg(target_os = "macos")]
fn macos_installer_command(
    action: InstallationAction,
    source: &Path,
    installed: &Path,
    uid: u32,
) -> std::process::Command {
    let selected = if matches!(
        action,
        InstallationAction::RepairInstalled | InstallationAction::RepairDownloadMetadata
    ) {
        installed
    } else {
        source
    };
    // The executing candidate defines the protocol, even when repairing a newer
    // protected version. Metadata repair never replaces that version's bytes.
    let resources = source.join("Contents/Resources");
    let mut command = std::process::Command::new("/usr/bin/osascript");
    command
        .arg(resources.join("install-common-macos.applescript"))
        .arg(resources.join("install-common-macos.sh"))
        .arg(uid.to_string())
        .arg(selected);
    if action == InstallationAction::RepairDownloadMetadata {
        command.arg("--repair-download-metadata");
    }
    command
}

#[cfg(target_os = "macos")]
fn run_macos_pre_auth_installer(command: &mut std::process::Command) -> io::Result<bool> {
    use std::io::{Read, Seek, SeekFrom};

    let mut stderr = tempfile::tempfile()?;
    command.stderr(stderr.try_clone()?);
    let status = platform::unix::installer_status(command)
        .map_err(|_| io::Error::other("common installation failed"))?;
    if status.success() {
        return Ok(true);
    }
    if status.code() == Some(1) {
        // osascript uses exit 1 for both cancellation and script failures.
        // Its final numeric error is stable across locales. Keep stderr private.
        const TAIL_BYTES: u64 = 128;
        let size = stderr.metadata()?.len();
        stderr.seek(SeekFrom::Start(size.saturating_sub(TAIL_BYTES)))?;
        let mut tail = Vec::new();
        stderr.take(TAIL_BYTES).read_to_end(&mut tail)?;
        if tail.trim_ascii_end().ends_with(b" (-128)") {
            return Ok(false);
        }
    }
    Err(io::Error::other("common installation failed"))
}

#[cfg(all(test, target_os = "macos"))]
#[path = "macos_installation_tests.rs"]
mod macos_installation_tests;

#[cfg(any(target_os = "linux", all(test, unix)))]
#[path = "linux_installation.rs"]
mod linux_installation;

struct NativeStop {
    child: Mutex<Option<Child>>,
    exit_owner: nelomai_client_container::desktop::RuntimeExitOwner,
    tunnel: Arc<NativeController>,
    operation: Arc<tokio::sync::Mutex<NativeOperationState>>,
    killswitch_preference: Option<PathBuf>,
}
impl NativeStop {
    async fn runtime_operation(
        &self,
    ) -> io::Result<tokio::sync::MutexGuard<'_, NativeOperationState>> {
        // macOS authorization may keep the installer here for 120s. Native IPC
        // has a shorter deadline: reject contention without closing its stream
        // or allowing any command to bypass the held installation/stop gate.
        #[cfg(target_os = "macos")]
        return self
            .operation
            .try_lock()
            .map_err(|_| io::Error::new(io::ErrorKind::WouldBlock, "native operation busy"));
        #[cfg(not(target_os = "macos"))]
        Ok(self.operation.lock().await)
    }

    #[cfg(target_os = "macos")]
    async fn exchange_wake_mutation(
        &self,
        request: Request,
        guard: WakeDispatchGuard,
        start_blocked: impl FnOnce() -> io::Result<bool>,
        killswitch_capability: &OnceLock<bool>,
        target: &RuntimeTarget,
    ) -> io::Result<Vec<u8>> {
        let mut operation = match self.runtime_operation().await {
            Ok(operation) => operation,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                return wake_dispatch_deferred()
            }
            Err(error) => return Err(error),
        };
        operation
            .exchange_wake_mutation(
                self.tunnel.transport(),
                request,
                guard,
                start_blocked()?,
                KillSwitchAdmission {
                    enabled: killswitch_preference_enabled(self.killswitch_preference.as_deref()),
                    capability: killswitch_capability,
                    target,
                },
            )
            .await
    }
}
struct KillSwitchAdmission<'a> {
    enabled: io::Result<bool>,
    capability: &'a OnceLock<bool>,
    target: &'a RuntimeTarget,
}

#[derive(Default)]
struct NativeOperationState {
    replacement: Option<(nelomai_client_container::UpdateStopProof, bool)>,
    observed_helper_stop: bool,
    #[cfg(target_os = "linux")]
    stable_probe: crate::linux_stable_probe::StableProbe,
    #[cfg(target_os = "macos")]
    broker_replaced: bool,
    #[cfg(target_os = "macos")]
    exit_requested: bool,
}
impl NativeOperationState {
    fn check_start(&self, update_pending: bool) -> io::Result<()> {
        if update_pending || self.replacement.is_some() {
            Err(io::Error::other("native start fenced by update"))
        } else {
            Ok(())
        }
    }
    #[cfg(any(target_os = "macos", test))]
    fn begin_start(&mut self, update_pending: bool) -> io::Result<()> {
        self.check_start(update_pending)?;
        self.observed_helper_stop = false;
        Ok(())
    }
    async fn start_killswitch_refusal(
        &mut self,
        request: &Request,
        check: KillSwitchAdmission<'_>,
        transport: &impl ServiceTransport,
    ) -> io::Result<Option<NativeEngineResponse>> {
        let KillSwitchAdmission {
            enabled,
            capability,
            target,
        } = check;
        if !native_tunnel_start(request) || !enabled? {
            return Ok(None);
        }
        // Older runtimes can send Start before querying the selected engine.
        // A bound Version can start the engine, which invalidates the stop receipt.
        if capability.get().is_none() {
            self.observed_helper_stop = false;
            if let Ok(response) = transport.exchange(Request::version()).await {
                if response.protocol_version == request.protocol_version() && !response.ok {
                    return Ok(Some(response));
                }
                record_killswitch_capability(capability, &response, target);
            }
        }
        // The user confirmed the switch before this signed Stable runtime
        // became active. Stable 0.5.2 still uses the 0.5.0 desktop engine,
        // which predates Kill Switch.
        if capability.get() == Some(&true)
            || (capability.get() == Some(&false)
                && target.runtime_slot == nelomai_contracts::RuntimeSlot::Stable
                && matches!(target.runtime_version.as_str(), "0.5.0" | "0.5.2")
                && target.runtime_contract_version == 1)
        {
            return Ok(None);
        }
        Ok(Some(NativeEngineResponse::failure(
            "desktop_killswitch_unavailable",
        )))
    }
    #[cfg(target_os = "macos")]
    fn check_request(&self) -> io::Result<()> {
        if self.broker_replaced || self.exit_requested {
            return Err(io::Error::other("native broker was replaced by update"));
        }
        Ok(())
    }
    #[cfg(target_os = "macos")]
    async fn exchange_request(
        &self,
        transport: &impl ServiceTransport,
        request: Request,
    ) -> io::Result<Vec<u8>> {
        self.check_request()?;
        let response = transport
            .exchange(request)
            .await
            .map_err(|_| io::Error::other("engine unavailable"))?;
        serde_json::to_vec(&response).map_err(Into::into)
    }
    #[cfg(target_os = "macos")]
    async fn exchange_stall_rebind(
        &mut self,
        transport: &impl ServiceTransport,
        guard: StallRebindGuard,
        start_blocked: bool,
    ) -> io::Result<Vec<u8>> {
        self.check_request()?;
        if !guard.is_current() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        self.begin_start(start_blocked)?;
        let response = transport
            .exchange_stall_rebind(guard)
            .await
            .map_err(|_| io::Error::other("engine unavailable"))?;
        serde_json::to_vec(&response).map_err(Into::into)
    }
    #[cfg(target_os = "macos")]
    async fn exchange_wake_mutation(
        &mut self,
        transport: &impl ServiceTransport,
        request: Request,
        guard: WakeDispatchGuard,
        start_blocked: bool,
        killswitch_admission: KillSwitchAdmission<'_>,
    ) -> io::Result<Vec<u8>> {
        self.check_request()?;
        if !guard.is_current() {
            return wake_dispatch_deferred();
        }
        self.check_start(start_blocked)?;
        let refusal = self
            .start_killswitch_refusal(&request, killswitch_admission, transport)
            .await?;
        if !guard.is_current() {
            return wake_dispatch_deferred();
        }
        if let Some(refusal) = refusal {
            return serde_json::to_vec(&refusal).map_err(Into::into);
        }
        if !matches!(
            request,
            Request::UpdateBlockedSplit { .. } | Request::UpdateLiveSplit { .. }
        ) {
            self.observed_helper_stop = false;
        }
        match transport.exchange_wake_mutation(request, guard).await {
            Ok(response) => serde_json::to_vec(&response).map_err(Into::into),
            Err(nelomai_unix_service::ServiceError::WakeDispatchDeferred) => {
                wake_dispatch_deferred()
            }
            Err(_) => Err(io::Error::other("engine unavailable")),
        }
    }
    fn restart_proof(&self, host: &CommonHost) -> io::Result<()> {
        if !self.observed_helper_stop {
            return Err(io::Error::other("live helper stop receipt unavailable"));
        }
        let (proof, true) = self
            .replacement
            .as_ref()
            .ok_or_else(|| io::Error::other("installed update receipt unavailable"))?
        else {
            return Err(io::Error::other("installed update receipt unavailable"));
        };
        let current = host.update_stop_proof(
            proof.target(),
            nelomai_client_container::UpdateJournalPhase::InstallerOpened,
        );
        // A successful native replacement can finish before the async updater
        // writes InstallerOpened. The same exact durable stop proof still applies.
        #[cfg(target_os = "macos")]
        let current = current.or_else(|_| {
            host.update_stop_proof(
                proof.target(),
                nelomai_client_container::UpdateJournalPhase::LocalStopped,
            )
        });
        let current = current.map_err(|_| io::Error::other("installed update receipt changed"))?;
        if &current != proof {
            return Err(io::Error::other("installed update receipt changed"));
        }
        Ok(())
    }
}
async fn wait_for_runtime_exit(
    deadline: Instant,
    request: impl FnOnce() -> bool + Send + 'static,
    mut exited: impl FnMut() -> bool,
) {
    // The request and the child event loop share one grace period. A refusal,
    // hung UI or timeout falls through to the existing verified reap and Stop.
    if Instant::now() >= deadline {
        return;
    }
    let _ = tokio::time::timeout_at(deadline.into(), async {
        if matches!(tokio::task::spawn_blocking(request).await, Ok(true)) {
            while !exited() {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        }
    })
    .await;
}

#[cfg(target_os = "macos")]
impl NativeStop {
    fn request_macos_exit(&self, deadline: Instant) -> bool {
        use objc2_app_kit::NSRunningApplication;
        let Some(pid) = self
            .child
            .try_lock()
            .ok()
            .and_then(|child| child.as_ref().map(Child::id))
        else {
            return false;
        };
        // Pin an application instance, then recheck the original unreaped
        // process and verified executable. Never hold the mutex across AppKit.
        let Some(app) = NSRunningApplication::runningApplicationWithProcessIdentifier(pid as i32)
        else {
            return false;
        };
        let verified = self.child.try_lock().is_ok_and(|mut child| {
            child
                .as_mut()
                .is_some_and(|child| child.id() == pid && child.verify_alive().is_ok())
        });
        verified && Instant::now() < deadline && app.terminate()
    }

    async fn stop_after_installation(&self) -> io::Result<()> {
        // The caller holds the native gate and verified the installed stop proof.
        // Reuse normal common teardown, including when unsolicited EOF already
        // requested finish; that earlier EOF is not a competing update operation.
        nelomai_client_container::desktop::stop_runtime_before_helper(&self.child, async { Ok(()) })
            .await
    }
}
fn verified_native_engine(
    installation: &nelomai_contracts::dispatcher::Installation,
    resources: &Path,
    target: &nelomai_client_api::RuntimeTarget,
) -> io::Result<nelomai_contracts::dispatcher::EngineIdentity> {
    let engine = installation.manifest_identity_for(resources, target.runtime_slot)?;
    if engine.runtime_version != target.runtime_version
        || engine.runtime_contract_version != target.runtime_contract_version
        || engine.container_version != target.container_version
    {
        return Err(io::Error::other("common native identity mismatch"));
    }
    Ok(engine)
}

#[cfg(any(windows, target_os = "linux", test))]
fn retire_startup_engine(
    source: &nelomai_contracts::dispatcher::EngineIdentity,
    target: &nelomai_contracts::dispatcher::EngineIdentity,
    mut exchange: impl FnMut(
        &nelomai_contracts::dispatcher::DispatcherRequest,
    ) -> io::Result<nelomai_contracts::dispatcher::DispatcherResponse>,
) -> io::Result<()> {
    const MAX_RETRIES: usize = 2;
    // Each retry rechecks the dispatcher identity. Version itself retries an
    // outstanding cleanup, including a Stop whose reply was lost.
    for _ in 0..MAX_RETRIES {
        match retire_startup_engine_once(source, target, &mut exchange) {
            Err(error) if error.kind() == io::ErrorKind::TimedOut => {}
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(std::time::Duration::from_millis(250));
            }
            result => return result,
        }
    }
    retire_startup_engine_once(source, target, exchange)
}

#[cfg(any(windows, target_os = "linux", test))]
fn retire_startup_engine_once(
    source: &nelomai_contracts::dispatcher::EngineIdentity,
    target: &nelomai_contracts::dispatcher::EngineIdentity,
    mut exchange: impl FnMut(
        &nelomai_contracts::dispatcher::DispatcherRequest,
    ) -> io::Result<nelomai_contracts::dispatcher::DispatcherResponse>,
) -> io::Result<()> {
    use nelomai_contracts::dispatcher::{DispatcherRequest, DISPATCHER_RECOVERY_PENDING};
    if source.manifest_sha256 != target.manifest_sha256 {
        return Err(io::Error::other("native switch manifest changed"));
    }
    let observed = exchange(&DispatcherRequest::Version {
        contract_version: 1,
    })?;
    let cleanup_pending = observed.is_recovery_pending();
    if observed.contract_version != 1 || (!observed.ok && !cleanup_pending) {
        return Err(io::Error::other("native switch identity unavailable"));
    }
    if observed.identity.as_ref() == Some(target) {
        return Ok(());
    }
    if observed.identity.as_ref() != Some(source) {
        return Err(io::Error::other("native switch identity mismatch"));
    }
    if cleanup_pending {
        return Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            DISPATCHER_RECOVERY_PENDING,
        ));
    }

    // Even a non-running source can have pending dispatcher cleanup.
    let stopped = exchange(&DispatcherRequest::Stop {
        contract_version: 1,
        identity: source.clone(),
    })?;
    if stopped.ok
        && !stopped.running
        && stopped.contract_version == 1
        && stopped.identity.as_ref() == Some(source)
    {
        Ok(())
    } else if stopped.contract_version == 1
        && !stopped.ok
        && !stopped.running
        && stopped
            .identity
            .as_ref()
            .is_none_or(|identity| identity == source)
    {
        // A refused Stop may have left the source in recovery. Obtain a fresh
        // Version before sending another Stop. The negative reply is no receipt.
        Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "native switch stop receipt unavailable",
        ))
    } else {
        Err(io::Error::other("native switch stop receipt unavailable"))
    }
}

// Only the installed Common owner calls this under its native operation gate.
async fn stop_helper_for_exit(
    tunnel: &NativeController,
) -> Result<(), nelomai_client_tunnel::TunnelError> {
    #[cfg(any(windows, target_os = "linux"))]
    {
        // Dispatcher Stop cleans the owned pair and waits for the engine to
        // exit. A scoped Stop alone leaves a reusable engine in the old slot.
        tunnel.retire_engine().await
    }
    #[cfg(target_os = "macos")]
    {
        tunnel.stop().await?;
        tunnel.retire_engine().await?;
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum NativeStopMode {
    Ordinary,
    Logout,
    Transition,
    UserFallback(Option<bool>),
}

impl NativeStopMode {
    async fn protection_to_release(
        self,
        preference: Option<&Path>,
        capability: impl std::future::Future<Output = Result<bool, BrokerError>>,
    ) -> Result<bool, BrokerError> {
        match self {
            Self::Ordinary => Ok(false),
            Self::UserFallback(Some(supported)) => Ok(supported),
            // Fallback retires the engine before asking the current dispatcher
            // to release the guard. A preflight Version can fail while native
            // cleanup is pending, or launch an engine after it has stopped.
            Self::UserFallback(None) => {
                killswitch_preference_enabled(preference).map_err(|_| BrokerError::RecoveryRequired)
            }
            Self::Logout | Self::Transition => capability.await,
        }
    }
}

impl NativeStop {
    async fn stop_native(&self, mode: NativeStopMode) -> Result<(), BrokerError> {
        self.stop_native_if(mode, || Ok(true)).await
    }

    async fn stop_native_if(
        &self,
        mode: NativeStopMode,
        should_stop: impl FnOnce() -> Result<bool, BrokerError>,
    ) -> Result<(), BrokerError> {
        let mut operation = self.operation.clone().lock_owned().await;
        if !should_stop()? {
            return Ok(());
        }
        let tunnel = self.tunnel.clone();
        let preference = self.killswitch_preference.clone();
        tokio::spawn(async move {
            #[cfg(target_os = "macos")]
            if operation.check_request().is_err() {
                return Err(BrokerError::RecoveryRequired);
            }
            operation.observed_helper_stop = false;
            #[cfg(target_os = "linux")]
            operation.stable_probe.cancel();
            let protection = mode
                .protection_to_release(
                    preference.as_deref(),
                    protection_release_supported(&tunnel, preference.as_deref()),
                )
                .await;
            #[cfg(windows)]
            let deadline =
                tokio::time::Instant::now() + nelomai_windows_service::USER_STOP_DRAIN_TIMEOUT;
            let result = match mode {
                #[cfg(windows)]
                NativeStopMode::UserFallback(_) => tunnel.retire_engine_for_user_stop().await,
                #[cfg(not(windows))]
                NativeStopMode::UserFallback(_) => tunnel.retire_engine().await,
                NativeStopMode::Transition => stop_helper_for_exit(&tunnel).await,
                _ if cfg!(target_os = "macos") => stop_helper_for_exit(&tunnel).await,
                _ => tunnel.stop().await,
            };
            result.map_err(|_| BrokerError::RecoveryRequired)?;
            if protection? {
                #[cfg(windows)]
                if matches!(mode, NativeStopMode::UserFallback(_)) {
                    tunnel
                        .release_after_user_stop(deadline)
                        .await
                        .map_err(|_| BrokerError::RecoveryRequired)?;
                } else {
                    release_native_protection(&tunnel).await?;
                }
                #[cfg(not(windows))]
                release_native_protection(&tunnel).await?;
            }
            operation.observed_helper_stop = true;
            Ok(())
        })
        .await
        .map_err(|_| BrokerError::RecoveryRequired)?
    }
}

async fn protection_release_supported(
    tunnel: &NativeController,
    preference: Option<&Path>,
) -> Result<bool, BrokerError> {
    if !killswitch_preference_enabled(preference).map_err(|_| BrokerError::RecoveryRequired)? {
        return Ok(false);
    }
    tunnel
        .desktop_killswitch_supported()
        .await
        .map_err(|_| BrokerError::RecoveryRequired)
}

fn killswitch_preference_enabled(preference: Option<&Path>) -> io::Result<bool> {
    preference
        .map(|path| crate::preferences::KillSwitchStore::open(path.to_owned()))
        .transpose()
        .map(|store| store.is_some_and(|store| store.get().enabled))
}

async fn release_native_protection(tunnel: &NativeController) -> Result<(), BrokerError> {
    use nelomai_client_tunnel::{KillSwitchAction, KillSwitchState};
    // Send through the bound broker without a capability query that would
    // reopen a retired engine.
    let request = Request::killswitch(KillSwitchAction::Release);
    let protocol = request.protocol_version();
    let response = tunnel
        .transport()
        .exchange(request)
        .await
        .map_err(|_| BrokerError::RecoveryRequired)?;
    if response.ok
        && response.protocol_version == protocol
        && response.killswitch == Some(KillSwitchState::Off)
    {
        Ok(())
    } else {
        Err(BrokerError::RecoveryRequired)
    }
}

#[async_trait::async_trait]
impl LocalAuthStop for NativeStop {
    async fn stop_local(&self) -> Result<(), BrokerError> {
        self.stop_native(NativeStopMode::Ordinary).await
    }

    async fn stop_local_for_logout(&self) -> Result<(), BrokerError> {
        self.stop_native(NativeStopMode::Logout).await
    }

    async fn stop_local_for_transition(&self) -> Result<(), BrokerError> {
        self.stop_native(NativeStopMode::Transition).await
    }
}
#[async_trait::async_trait]
impl RuntimeForceStop for NativeStop {
    async fn force_stop(&self, _: &str) -> Result<(), BrokerError> {
        // The switch journal fences native mutations. Stop the helper here
        // and keep the runtime available to report the result and request Restart.
        self.stop_local_for_transition().await
    }
}

struct DesktopShutdownPrompt {
    app: tauri::AppHandle,
    active: Arc<tokio::sync::Mutex<()>>,
}

#[async_trait::async_trait]
impl ShutdownConsent for DesktopShutdownPrompt {
    async fn confirm(
        &self,
        action: ShutdownAction,
        _runtime_pid: Option<u32>,
        _deadline: Option<tokio::time::Instant>,
    ) -> bool {
        let Ok(dialog) = self.active.clone().try_lock_owned() else {
            return false;
        };
        let (title, message) = match action {
            ShutdownAction::RuntimeSwitch => (
                "Смена версии runtime",
                "При смене версии VPN и Kill Switch отключатся. Трафик сможет идти напрямую, даже если на экране ещё видно «Интернет защищён». В выбранной версии защита может быть недоступна. Продолжить?",
            ),
            // An update can still be downloading when the user confirms.
            // The tunnel may start before the installation takes its stop gate.
            ShutdownAction::Update => (
                "Установка обновления",
                "Если к началу установки VPN или Kill Switch будут включены, они отключатся и трафик сможет идти напрямую. Продолжить?",
            ),
        };
        let (respond, answer) = tokio::sync::oneshot::channel();
        crate::desktop::show_shutdown_confirmation(&self.app, title, message, move |confirmed| {
            let _dialog = dialog;
            let _ = respond.send(confirmed);
        });
        answer.await.unwrap_or(false)
    }

    fn runtime_switch_failed(&self) {
        use tauri_plugin_dialog::{DialogExt, MessageDialogKind};
        self.app
            .dialog()
            .message("Не удалось сменить runtime. Проверьте текущее состояние и повторите выбор.")
            .title("Смена версии runtime")
            .kind(MessageDialogKind::Warning)
            .show(|_| {});
    }
}

struct DesktopBackground;
#[async_trait::async_trait]
impl PrivateBackgroundDispatcher for DesktopBackground {
    #[cfg(target_os = "macos")]
    async fn stop_report_attachment(
        &self,
        report: &nelomai_client_api::DiagnosticUploadRequest,
    ) -> Option<String> {
        let section = crate::support_diagnostics::automatic_kill_switch_log(None, report).await?;
        crate::diagnostics::append_kill_switch_log(report, &section)
    }

    async fn cleanup_push(&self) -> Result<(), BrokerError> {
        Ok(())
    }
    async fn prepare_revocation(&self, _: u64) -> Result<(), BrokerError> {
        Ok(())
    }
    async fn dispatch(
        &self,
        _: NativeAuthRequest,
        _: BackgroundAction,
    ) -> Result<Option<nelomai_client_api::TokenResponse>, NativeAuthFailure> {
        Err(NativeAuthFailure::NotIssued)
    }
}
pub(crate) struct CommonState {
    host: Arc<CommonHost>,
    api: nelomai_client_api::ClientApi,
    killswitch_capability: OnceLock<bool>,
    #[cfg(target_os = "linux")]
    stable_probe_directory: Option<PathBuf>,
    #[cfg(target_os = "macos")]
    records: nelomai_client_storage::MacosRecordFactory,
    stop: Arc<NativeStop>,
    presentation: Mutex<(TraySnapshot, Option<Instant>)>,
    actions: Mutex<VecDeque<RuntimeAction>>,
    finishing: AtomicBool,
    // Set after unexpected EOF cleanup is attempted. The native pump has gone,
    // and a successful stop receipt remains valid through the window's Close.
    runtime_failure_cleanup: OnceLock<bool>,
}
enum CommonFinish {
    #[cfg(target_os = "macos")]
    AdmissionRestart(
        Box<nelomai_client_container::AdmissionRestart>,
        crate::macos_launch::Relaunch,
    ),
    Quit,
    Restart,
    RuntimeFailure,
}
impl CommonState {
    async fn wait_for_child(&self, child_exit_acknowledged: bool) {
        // A runtime awaiting Done calls app.exit itself. A guarded tray Quit
        // or recovery of the lost storage channel originates in Common.
        let deadline = Instant::now() + std::time::Duration::from_secs(1);
        #[cfg(target_os = "macos")]
        let request = {
            let stop = self.stop.clone();
            move || child_exit_acknowledged || stop.request_macos_exit(deadline)
        };
        #[cfg(not(target_os = "macos"))]
        let request = move || child_exit_acknowledged;
        wait_for_runtime_exit(deadline, request, || {
            self.stop.child.try_lock().is_ok_and(|mut child| {
                child
                    .as_mut()
                    .is_none_or(|child| child.exited().unwrap_or(false))
            })
        })
        .await;
    }

    async fn finish(
        self: Arc<Self>,
        app: tauri::AppHandle,
        reason: CommonFinish,
        child_exit_acknowledged: bool,
    ) {
        if self.finishing.swap(true, Ordering::AcqRel) {
            return;
        }
        // A full process exit is acknowledged only after actual runtime exit
        // and independent helper stop; a closed window never enters here.
        let operation = self.stop.operation.lock().await;
        #[cfg(target_os = "linux")]
        let operation = {
            let mut operation = operation;
            operation.stable_probe.cancel();
            operation
        };
        #[cfg(target_os = "macos")]
        if operation.exit_requested {
            return;
        }
        let protection = if matches!(reason, CommonFinish::Quit) {
            protection_release_supported(
                &self.stop.tunnel,
                self.stop.killswitch_preference.as_deref(),
            )
            .await
        } else {
            Ok(false)
        };
        if !matches!(reason, CommonFinish::RuntimeFailure)
            && self.runtime_failure_cleanup.get().is_none()
            && (child_exit_acknowledged || cfg!(target_os = "macos"))
        {
            self.wait_for_child(child_exit_acknowledged).await;
        }
        let mut stopped_for_replacement = false;
        let stopped = self.runtime_failure_cleanup.get() == Some(&true)
            || nelomai_client_container::desktop::stop_runtime_before_helper(
                &self.stop.child,
                async {
                    if operation.restart_proof(&self.host).is_ok() {
                        stopped_for_replacement = true;
                        return Ok(());
                    }
                    #[cfg(target_os = "macos")]
                    operation.check_request()?;
                    stop_helper_for_exit(&self.stop.tunnel)
                        .await
                        .map_err(|_| io::Error::other("helper stop receipt unavailable"))
                },
            )
            .await
            .is_ok();
        let stopped = stopped
            && match protection {
                Ok(true) => release_native_protection(&self.stop.tunnel).await.is_ok(),
                Ok(false) => true,
                Err(_) => false,
            };
        if !stopped {
            if let Ok(mut presentation) = self.presentation.lock() {
                let (snapshot, received_at) = &mut *presentation;
                snapshot.disconnect = true;
                snapshot.traffic = "Остановка VPN требует повторной попытки".into();
                *received_at = None;
            }
        }
        if matches!(reason, CommonFinish::RuntimeFailure) && !stopped_for_replacement {
            let _ = self.runtime_failure_cleanup.set(stopped);
            self.finishing.store(false, Ordering::Release);
            drop(operation);
            present_runtime_failure(&app);
            return;
        }
        if !stopped {
            self.finishing.store(false, Ordering::Release);
            drop(operation);
            present_runtime_failure(&app);
            return;
        }
        // Restart handoff follows confirmed child and helper shutdown.
        #[cfg(target_os = "macos")]
        if let CommonFinish::AdmissionRestart(restart, armed) = reason {
            match restart.commit(|| armed.commit_admission()) {
                Ok(()) => app.exit(0),
                Err(error) => {
                    startup::error("common.restart_handoff", &error);
                    let _ = self.runtime_failure_cleanup.set(true);
                    self.finishing.store(false, Ordering::Release);
                    drop(operation);
                    present_runtime_failure(&app);
                }
            }
            return;
        }
        if matches!(reason, CommonFinish::Restart) {
            #[cfg(target_os = "macos")]
            {
                if crate::macos_launch::restart_after_exit(Path::new(
                    "/Library/Application Support/Nelomai/common/Nelomai.app",
                ))
                .is_ok()
                {
                    app.exit(0);
                } else {
                    self.finishing.store(false, Ordering::Release);
                }
            }
            #[cfg(target_os = "linux")]
            {
                use std::os::unix::process::CommandExt;
                let mut command = {
                    let mut command = std::process::Command::new(
                        "/usr/local/libexec/nelomai/common/AppDir/AppRun",
                    );
                    command
                        .env(
                            "APPIMAGE",
                            "/usr/local/libexec/nelomai/common/Nelomai.AppImage",
                        )
                        .env("APPDIR", "/usr/local/libexec/nelomai/common/AppDir");
                    command
                };
                // exec releases CLOEXEC owner locks before the new image opens
                // auth; a spawned restart could race its still-living owner.
                let _ = command.exec();
                self.finishing.store(false, Ordering::Release);
            }
            #[cfg(windows)]
            match windows_restart::spawn_after_exit() {
                Ok(()) => app.exit(0),
                Err(error) => {
                    startup::error("common.restart_handoff", &error);
                    self.finishing.store(false, Ordering::Release);
                    let _ = show_startup_failure(
                        &app,
                        "common.restart_handoff",
                        Some("restart_spawn_failed"),
                    );
                }
            }
        } else {
            app.exit(0);
        }
    }
}
pub(crate) fn queue_tray_stop(app: &tauri::AppHandle) -> bool {
    queue_action(app, RuntimeAction::Stop)
}

pub(crate) fn queue_action(app: &tauri::AppHandle, action: RuntimeAction) -> bool {
    if matches!(action, RuntimeAction::Show) {
        if let Some(window) = app.get_webview_window("startup-failure") {
            let _ = window.unminimize();
            let _ = window.set_focus();
            return true;
        }
    }
    let Some(state) = app.try_state::<Arc<CommonState>>() else {
        return false;
    };
    let state = state.inner().clone();
    let alive = || {
        state
            .stop
            .child
            .lock()
            .ok()
            .and_then(|mut child| child.as_mut().map(|child| !child.exited().unwrap_or(true)))
            .unwrap_or(false)
    };
    // The failure window may belong to Common while its child is still alive
    // and unable to poll. Its Quit must go straight to guarded shutdown.
    if matches!(action, RuntimeAction::Quit)
        && (app
            .try_state::<crate::support_diagnostics::CommonFailureStage>()
            .is_some()
            || state.runtime_failure_cleanup.get().is_some()
            || !alive()
            || runtime_switch_owns_quit(&state))
    {
        confirm_common_quit(app.clone(), state);
        return true;
    }
    if let Ok(mut queue) = state.actions.lock() {
        if queue.len() < 16 {
            queue.push_back(action);
        }
    }
    true
}
fn runtime_switch_owns_quit(state: &CommonState) -> bool {
    // Runtime Quit must not update a pending Start already frozen into the
    // switch journal. Common can exit using the independent native Stop path.
    state
        .host
        .runtime_switch_blocks_native_start(false)
        .unwrap_or(true)
}

fn confirm_common_quit(app: tauri::AppHandle, state: Arc<CommonState>) {
    tauri::async_runtime::spawn(async move {
        if crate::desktop::confirm_application_quit(&app).await {
            state.finish(app, CommonFinish::Quit, false).await;
        }
    });
}

pub(crate) fn tray_snapshot(app: &tauri::AppHandle) -> Option<TraySnapshot> {
    let state = app.try_state::<Arc<CommonState>>()?;
    let (snapshot, received_at) = state.presentation.lock().ok()?.clone();
    let mut snapshot = desktop::tray_snapshot_for_display(
        snapshot,
        state.host.native_target().runtime_slot,
        received_at,
        Instant::now(),
    );
    if matches!(
        killswitch_preference_enabled(state.stop.killswitch_preference.as_deref()),
        Ok(true)
    ) {
        match state.killswitch_capability.get() {
            Some(false) => snapshot.traffic = "Kill Switch недоступен в текущем runtime".into(),
            None => snapshot.traffic = "Поддержка Kill Switch не подтверждена".into(),
            Some(true) => (),
        }
    }
    Some(snapshot)
}

pub(crate) fn diagnostic_runtime_identity(
    app: &tauri::AppHandle,
) -> Option<nelomai_contracts::RuntimeIdentity> {
    let state = app.try_state::<Arc<CommonState>>()?;
    let child = state.stop.child.try_lock().ok()?;
    child.as_ref()?;
    // launch_desktop verifies the child's target against this frozen identity.
    state.host.native_target().identity(None).ok()
}

pub(crate) fn update_presentation(app: &tauri::AppHandle) -> bool {
    let Some(state) = app.try_state::<Arc<CommonState>>() else {
        return false;
    };
    if let Some(offer) = state.host.take_update_notification() {
        desktop::notify_update(app, offer.version);
    }
    state
        .host
        .updater_status_v2()
        .map(|s| s.update_available)
        .unwrap_or(false)
}
pub fn run() {
    const PRE_AUTH_STAGE: &str = "common.pre_auth_handoff";
    startup::stage("common.entry");
    if std::env::args().nth(1).as_deref() == Some("--verify-runtime-layout") {
        let result = (|| -> io::Result<()> {
            if !matches!(std::env::args().count(), 3 | 4) {
                return Err(io::Error::other("invalid verification arguments"));
            }
            let path = PathBuf::from(
                std::env::args_os()
                    .nth(2)
                    .ok_or_else(|| io::Error::other("missing runtime layout"))?,
            );
            let runtime = verify_layout(&path)?;
            if runtime.container_version() != env!("CARGO_PKG_VERSION") {
                return Err(io::Error::other("container executable version mismatch"));
            }
            if let Some(previous) = std::env::args_os().nth(3) {
                let previous = verify_layout(Path::new(&previous))?;
                let old = semver::Version::parse(previous.container_version())
                    .map_err(|_| io::Error::other("invalid previous version"))?;
                let new = semver::Version::parse(runtime.container_version())
                    .map_err(|_| io::Error::other("invalid candidate version"))?;
                if new < old {
                    return Err(io::Error::other("container rollback rejected"));
                }
            }
            Ok(())
        })();
        std::process::exit(if result.is_ok() { 0 } else { 1 });
    }
    startup::stage(PRE_AUTH_STAGE);
    #[cfg(unix)]
    if unsafe { libc::geteuid() } == 0 {
        startup::error(
            PRE_AUTH_STAGE,
            &io::Error::other("product cannot run as root"),
        );
        std::process::exit(1);
    }
    let pre_auth_reason = match pre_auth_handoff() {
        Ok(PreAuthHandoff::Continue) => None,
        #[cfg(target_os = "macos")]
        Ok(PreAuthHandoff::Complete) => return,
        #[cfg(unix)]
        Ok(PreAuthHandoff::Declined(error)) => {
            startup::error(PRE_AUTH_STAGE, &error);
            std::process::exit(1);
        }
        Err(failure) => {
            let reason = failure.code();
            startup::error(PRE_AUTH_STAGE, &io::Error::other(reason));
            Some(reason)
        }
    };
    #[cfg(windows)]
    let pre_auth_reason = pre_auth_reason.or_else(|| {
        // The predecessor owns both the single-instance endpoint and the
        // protected storage lock until exit. Wait before either is opened.
        windows_restart::wait_for_restart_owner()
            .err()
            .map(|error| {
                startup::error("common.restart_handoff", &error);
                "restart_owner_wait_failed"
            })
    });
    let diagnostics_only = pre_auth_reason.is_some();
    let builder = tauri::Builder::default();
    let builder = if diagnostics_only {
        builder
    } else {
        #[cfg(windows)]
        let builder = builder.plugin(tauri_plugin_single_instance::init(|app, _, _| {
            queue_action(app, RuntimeAction::Show);
        }));
        builder
            .plugin(tauri_plugin_updater::Builder::new().build())
            .plugin(tauri_plugin_notification::init())
    };
    let builder = builder
        .plugin(tauri_plugin_dialog::init())
        .manage(crate::support_diagnostics::SupportReportState::default())
        .invoke_handler(tauri::generate_handler![
            crate::support_diagnostics::app_collect_support_diagnostics,
            crate::support_diagnostics::app_save_support_diagnostics,
            crate::support_diagnostics::app_send_support_diagnostics,
        ])
        .setup(move |app| {
            let mut stage = PRE_AUTH_STAGE;
            let result = startup::setup(|| {
                if diagnostics_only {
                    return Ok(());
                }
                use base64::Engine;
                stage = "common.resources";
                startup::stage(stage);
                let resources = installed_resources(app)?;
                let data = app.path().app_data_dir()?;
                // Establish the installed dispatcher identity before protected auth is
                // initialized. This also gives shutdown an actual native stop peer on
                // the first launch, before the user ever connects a tunnel.
                stage = "native.prepare";
                startup::stage(stage);
                tauri::async_runtime::block_on(prepare_native(app.handle().clone(), true))?;
                stage = "common.public_key";
                startup::stage(stage);
                let key = option_env!("NELOMAI_RELEASE_MANIFEST_PUBLIC_KEY_B64")
                    .map(|value| base64::engine::general_purpose::STANDARD.decode(value))
                    .transpose()?
                    .ok_or_else(|| io::Error::other("pinned runtime manifest key unavailable"))?;
                let native_binding = nelomai_contracts::dispatcher::CommonEngineBinding::default();
                #[cfg(any(target_os = "linux", target_os = "macos"))]
                let tunnel = Arc::new(platform::unix::common_tunnel_controller(
                    native_binding.clone(),
                ));
                #[cfg(windows)]
                let tunnel = Arc::new(platform::windows::common_tunnel_controller(
                    native_binding.clone(),
                ));
                #[cfg(target_os = "linux")]
                let fallback = Some(data.join("credentials"));
                #[cfg(windows)]
                let fallback = None;
                let api = nelomai_client_api::ClientApi::new(PANEL_BASE)?;
                stage = "common.open_host";
                startup::stage(stage);
                #[cfg(not(target_os = "macos"))]
                let prepared = prepare_host(
                    &data,
                    &resources.join("runtime"),
                    Some(&key),
                    std::env::consts::OS,
                    std::env::consts::ARCH,
                    || nelomai_client_storage::SystemRecordFactory::new("primary", fallback),
                )
                .map_err(HostError::from)?;
                #[cfg(target_os = "macos")]
                let prepared = prepare_macos_host(&data, &resources.join("runtime"), &key)
                    .map_err(HostError::from)?;
                #[cfg(target_os = "macos")]
                let records = prepared.records.clone();
                let preference = prepared.owner.root().join("killswitch.json");
                let stop = Arc::new(NativeStop {
                    child: Mutex::new(None),
                    exit_owner: Default::default(),
                    tunnel,
                    operation: Arc::new(tokio::sync::Mutex::new(NativeOperationState::default())),
                    killswitch_preference: Some(preference.clone()),
                });
                if let Ok(preference) = crate::preferences::KillSwitchStore::open(preference) {
                    api.set_killswitch_recovery(preference.get().enabled);
                }
                app.manage(crate::support_diagnostics::SupportDataRoot(
                    prepared.owner.root().to_owned(),
                ));
                #[cfg(target_os = "linux")]
                let probe_directory = prepared.owner.root().join("common");
                // Updater cache recovery assumes this process is the only owner.
                let updater = platform::updater::DesktopUpdateBackend::from_build(
                    app.handle().clone(),
                    api.clone(),
                )
                .ok()
                .map(|backend| Arc::new(backend) as Arc<dyn nelomai_client_updater::UpdateBackend>);
                let host = Arc::new(CommonHost::from_prepared(
                    prepared,
                    api.clone(),
                    RuntimeClientProfile {
                        platform: crate::commands::current_platform(),
                        platform_version: None,
                        architecture: std::env::consts::ARCH.into(),
                    },
                    HostNativePorts {
                        stop: stop.clone(),
                        force: stop.clone(),
                        background: Arc::new(DesktopBackground),
                        updater,
                        storage: None,
                        relaunch: None,
                    },
                )?);
                host.set_shutdown_consent(Arc::new(DesktopShutdownPrompt {
                    app: app.handle().clone(),
                    active: Arc::new(tokio::sync::Mutex::new(())),
                }))?;
                stage = "native.bind_identity";
                startup::stage(stage);
                let target = host.native_target();
                let runtime_resources = resources.join("runtime");
                let installation =
                    nelomai_contracts::dispatcher::Installation::production(Path::new("/unused"))?;
                let engine = verified_native_engine(&installation, &runtime_resources, target)?;
                #[cfg(any(windows, target_os = "linux"))]
                if let Some(source) = host.coordinator().startup_engine_source(target)? {
                    let source =
                        verified_native_engine(&installation, &runtime_resources, &source)?;
                    #[cfg(windows)]
                    let exchange = nelomai_windows_service::windows::dispatcher_exchange;
                    #[cfg(target_os = "linux")]
                    let exchange = nelomai_unix_service::dispatcher_exchange;
                    retire_startup_engine(&source, &engine, |request| {
                        exchange(request).map_err(|error| {
                            #[cfg(target_os = "linux")]
                            match error {
                                nelomai_unix_service::ServiceError::DispatcherTimeout => {
                                    return io::Error::new(io::ErrorKind::TimedOut, error);
                                }
                                nelomai_unix_service::ServiceError::DispatcherBusy => {
                                    return io::Error::new(io::ErrorKind::WouldBlock, error);
                                }
                                _ => {}
                            }
                            io::Error::other(error)
                        })
                    })?;
                }
                native_binding.bind(engine)?;
                stage = "runtime.launch";
                startup::stage(stage);
                let mut child = tauri::async_runtime::block_on(host.launch_desktop(0))?;
                stage = "runtime.native_channel";
                startup::stage(stage);
                let native = child.take_native()?;
                stop.exit_owner.runtime_launched();
                *stop
                    .child
                    .lock()
                    .map_err(|_| io::Error::other("common process state unavailable"))? =
                    Some(child);
                let state = Arc::new(CommonState {
                    #[cfg(target_os = "linux")]
                    stable_probe_directory: crate::linux_stable_probe::StableProbe::supports(
                        host.native_target(),
                    )
                    .then_some(probe_directory),
                    host,
                    api,
                    killswitch_capability: OnceLock::new(),
                    #[cfg(target_os = "macos")]
                    records,
                    stop,
                    presentation: Mutex::default(),
                    actions: Mutex::new(VecDeque::new()),
                    finishing: AtomicBool::new(false),
                    runtime_failure_cleanup: OnceLock::new(),
                });
                app.manage(state.clone());
                let protection = state.clone();
                tauri::async_runtime::spawn(async move {
                    if let Ok(true) = killswitch_preference_enabled(
                        protection.stop.killswitch_preference.as_deref(),
                    ) {
                        if let Ok(request) = serde_json::to_vec(&Request::version()) {
                            let _ = engine_exchange(&protection, &request).await;
                        }
                    }
                });
                let scheduler = state.host.clone();
                tauri::async_runtime::spawn(async move {
                    scheduler.start_update_scheduler();
                });
                let handle = app.handle().clone();
                tauri::async_runtime::spawn_blocking(move || serve_native(handle, state, native));
                // Let the child finish native bootstrap while the tray starts.
                stage = "common.tray";
                startup::stage(stage);
                desktop::setup_tray(app)?;
                Ok(())
            });
            if diagnostics_only || result.is_err() {
                // Tauri panics on setup Err inside macOS didFinishLaunching;
                // unwinding across that Objective-C callback aborts the process.
                // Keep protected records intact and show a separate, inert UI.
                if let Err(error) = show_startup_failure(app.handle(), stage, pre_auth_reason) {
                    startup::error("common.failure_window", &error);
                    std::process::exit(1);
                }
            }
            Ok(())
        });
    let mut context = crate::app_context();
    context.config_mut().app.windows.clear();
    startup::stage("common.build");
    let app = builder.build(context).unwrap_or_else(|error| {
        startup::error("common.build", &error);
        std::process::exit(1);
    });
    #[cfg(target_os = "macos")]
    let app = {
        let mut app = app;
        // App::set_activation_policy configures the event loop's initial policy.
        // In setup the loop has already launched, so the common host kept a
        // second Dock tile. Set it before run; only the runtime owns a window.
        app.set_activation_policy(tauri::ActivationPolicy::Accessory);
        app
    };
    startup::stage("common.event_loop");
    app.run(|app, event| {
        #[cfg(target_os = "macos")]
        if let tauri::RunEvent::Reopen { .. } = event {
            queue_action(app, RuntimeAction::Show);
        }
        if let tauri::RunEvent::ExitRequested { api, .. } = event {
            if let Some(state) = app.try_state::<Arc<CommonState>>() {
                if !state.finishing.load(Ordering::Acquire) {
                    api.prevent_exit();
                    queue_action(app, RuntimeAction::Quit);
                }
            }
        }
    });
}

fn show_startup_failure(
    app: &tauri::AppHandle,
    stage: &'static str,
    reason: Option<&'static str>,
) -> tauri::Result<()> {
    if !app.manage(crate::support_diagnostics::CommonFailureStage(
        stage, reason,
    )) {
        return Ok(());
    }
    let handle = app.clone();
    let (asset, title) = if stage == "runtime.native_exit" {
        (
            "startup-failure.html#interrupted",
            "Работа Nelomai прервана",
        )
    } else {
        ("startup-failure.html", "Nelomai — ошибка запуска")
    };
    let window = tauri::WebviewWindowBuilder::new(
        app,
        "startup-failure",
        tauri::WebviewUrl::App(asset.into()),
    )
    .title(title)
    .inner_size(560.0, 320.0)
    .resizable(false)
    .build()?;
    window.on_window_event(move |event| {
        if let tauri::WindowEvent::CloseRequested { api, .. } = event {
            // Keep the retry window while guarded child/helper cleanup is
            // pending or failed; only its successful app.exit may close it.
            api.prevent_close();
            if !queue_action(&handle, RuntimeAction::Quit) {
                handle.exit(0);
            }
        }
    });
    Ok(())
}

fn present_runtime_failure(app: &tauri::AppHandle) {
    startup::error(
        "runtime.native_exit",
        &io::Error::other("runtime native channel closed unexpectedly"),
    );
    // Tauri dispatches the build to its UI thread from this blocking worker.
    // Creating WebView2 in an event handler can deadlock on Windows.
    if let Err(error) = show_startup_failure(app, "runtime.native_exit", None) {
        startup::error("common.failure_window", &error);
        queue_action(app, RuntimeAction::Quit);
    }
}

pub(crate) fn show_support_diagnostics(app: tauri::AppHandle) {
    const LABEL: &str = "support-diagnostics";
    static OPENING: Mutex<()> = Mutex::new(());

    // The tray callback must return before creating a WebView2 window.
    tauri::async_runtime::spawn_blocking(move || {
        let Ok(_opening) = OPENING.try_lock() else {
            return;
        };
        let window = match app.get_webview_window(LABEL) {
            Some(window) => window,
            None => {
                let built = tauri::WebviewWindowBuilder::new(
                    &app,
                    LABEL,
                    tauri::WebviewUrl::App("startup-failure.html#support".into()),
                )
                .title("Nelomai — диагностика")
                .inner_size(560.0, 380.0)
                .visible(false)
                .build();
                let window = match built {
                    Ok(window) => window,
                    Err(error) => {
                        startup::error("common.support_window", &error);
                        return;
                    }
                };
                let handle = window.clone();
                window.on_window_event(move |event| {
                    if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                        // Closing Common's last window would ask the runtime to quit.
                        api.prevent_close();
                        let _ = handle.hide();
                    }
                });
                window
            }
        };
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    });
}

fn serve_native(app: tauri::AppHandle, state: Arc<CommonState>, mut stream: NativeStream) {
    use nelomai_client_container::desktop::read_native_frame;
    #[cfg(target_os = "macos")]
    let mut storage_worker: Option<std::thread::JoinHandle<()>> = None;
    #[cfg(target_os = "macos")]
    let storage_failure = Arc::new(AtomicBool::new(false));
    #[cfg(target_os = "macos")]
    let mut restart_retry_after = Instant::now();
    loop {
        let Ok((tag, body)) = read_native_frame(&mut stream) else {
            break;
        };
        #[cfg(target_os = "macos")]
        if matches!(tag, NATIVE_STALL_REBIND | NATIVE_WAKE_MUTATION) {
            let Ok(peer) = receive_native_guard_peer(&mut stream) else {
                // A missing ancillary byte leaves the framing uncertain.
                break;
            };
            let reply = if tag == NATIVE_WAKE_MUTATION {
                tauri::async_runtime::block_on(engine_wake_mutation(&state, &body, peer))
            } else {
                tauri::async_runtime::block_on(engine_stall_rebind(&state, &body, peer))
            };
            if write_native_reply(&mut stream, tag, reply).is_err() {
                break;
            }
            continue;
        }
        let mut exit = None;
        #[cfg(target_os = "macos")]
        let mut idle_storage_poll = false;
        #[cfg(target_os = "macos")]
        let mut storage_endpoint = None;
        let reply = if tag == 1 {
            tauri::async_runtime::block_on(engine_exchange(&state, &body))
        } else if tag == 2 {
            serde_json::from_slice::<NativeControl>(&body)
                .map_err(io::Error::from)
                .and_then(|request| {
                    let reply = match request {
                        #[cfg(target_os = "macos")]
                        NativeControl::OpenStorage => {
                            use nelomai_client_storage::ProtectedRecordFactory;
                            if storage_worker.is_some() {
                                return Err(io::Error::other("storage already opened"));
                            }
                            let selection = tauri::async_runtime::block_on(state.host.selection())
                                .map_err(|_| io::Error::other("storage selection unavailable"))?;
                            let paths = selection
                                .runtime_paths()
                                .map_err(|_| io::Error::other("storage selection invalid"))?;
                            let records: Vec<_> = paths
                                .iter()
                                .map(|path| state.records.record(path.namespace()))
                                .collect();
                            let (server, client) = std::os::unix::net::UnixStream::pair()?;
                            let failed = storage_failure.clone();
                            storage_worker = Some(std::thread::Builder::new()
                                .name("runtime-storage".into())
                                .spawn(move || crate::macos_storage::serve(server, records, &failed))?);
                            storage_endpoint = Some(client);
                            NativeReply::Done
                        }
                        NativeControl::Prepare => {
                            let operation =
                                tauri::async_runtime::block_on(state.stop.runtime_operation())?;
                            #[cfg(target_os = "macos")]
                            operation.check_request()?;
                            // Never reinstall/rebind through a replaced common
                            // image. Stop may still contact the existing helper;
                            // all Start/Rebind requests remain fenced separately.
                            if operation.replacement.is_none() {
                                if state
                                    .host
                                    .native_start_blocked()
                                    .map_err(|_| io::Error::other("update state unavailable"))?
                                {
                                    return Err(io::Error::other(
                                        "native preparation fenced by update",
                                    ));
                                }
                                tauri::async_runtime::block_on(prepare_native(app.clone(), false))?;
                            }
                            NativeReply::Done
                        }
                        NativeControl::Poll { presentation } => {
                            if presentation.traffic.len() > 1024 {
                                return Err(io::Error::other("tray presentation too large"));
                            }
                            let disconnect = presentation.disconnect;
                            *state
                                .presentation
                                .lock()
                                .map_err(|_| io::Error::other("tray unavailable"))? =
                                (presentation, Some(Instant::now()));
                            let mut actions: Vec<_> = state
                                .actions
                                .lock()
                                .map_err(|_| io::Error::other("tray unavailable"))?
                                .drain(..)
                                .collect();
                            #[cfg(target_os = "macos")]
                            { idle_storage_poll = actions.is_empty(); }
                            if actions.iter().any(|action| matches!(action, RuntimeAction::Quit)) {
                                if runtime_switch_owns_quit(&state) {
                                    actions.retain(|action| !matches!(action, RuntimeAction::Quit));
                                    confirm_common_quit(app.clone(), state.clone());
                                } else if state.host.desktop_switch_in_progress() {
                                    // With no durable handoff yet, ordinary Quit still
                                    // owns panel cleanup. Wait for the consent result.
                                    actions.retain(|action| !matches!(action, RuntimeAction::Quit));
                                    state.actions.lock().map_err(|_| io::Error::other("tray unavailable"))?.push_front(RuntimeAction::Quit);
                                }
                            }
                            if state
                                .host
                                .runtime_switch_blocks_native_start(false)
                                .unwrap_or(true)
                            {
                                if actions
                                    .iter()
                                    .any(|action| matches!(action, RuntimeAction::Stop))
                                {
                                    let state = state.clone();
                                    let app = app.clone();
                                    tauri::async_runtime::spawn(async move {
                                        let result = state.stop.stop_native_if(NativeStopMode::Transition, || {
                                            state.host.runtime_switch_blocks_native_start(false)
                                                .map_err(|_| BrokerError::RecoveryRequired)
                                        }).await;
                                        if result.is_err() {
                                            use tauri_plugin_dialog::{DialogExt, MessageDialogKind};
                                            app.dialog().message("Не удалось подтвердить отключение VPN и блокировки.")
                                                .title("Отключение VPN").kind(MessageDialogKind::Warning).show(|_| {});
                                        }
                                    });
                                }
                                actions.retain(|action| {
                                    !matches!(action, RuntimeAction::Stop | RuntimeAction::Toggle)
                                });
                            }
                            let slot = state.host.native_target().runtime_slot;
                            // An open tray menu can still show the previous action.
                            // Discard stale clicks before adapting Stop for Stable.
                            actions.retain(|action| match action {
                                RuntimeAction::Toggle => !disconnect,
                                RuntimeAction::Stop => disconnect,
                                _ => true,
                            });
                            NativeReply::Actions {
                                actions: actions
                                    .into_iter()
                                    .map(|action| action.for_runtime_slot(slot))
                                    .collect(),
                            }
                        }
                        NativeControl::ForceTunnelStop => {
                            let capability = state.killswitch_capability.get().copied();
                            tauri::async_runtime::block_on(
                                state
                                    .stop
                                    .stop_native(NativeStopMode::UserFallback(capability)),
                            )
                            .map_err(|_| io::Error::other("native Stop not confirmed"))?;
                            NativeReply::Done
                        }
                        NativeControl::Exit { reason } => {
                            exit = Some(match reason {
                                NativeExitReason::Shutdown => CommonFinish::Quit,
                                NativeExitReason::Update => {
                                    if state
                                        .host
                                        .updater_status()
                                        .map_err(|_| io::Error::other("updater unavailable"))?
                                        .phase
                                        != "ready_to_restart"
                                    {
                                        return Err(io::Error::other("update not ready"));
                                    }
                                    tauri::async_runtime::block_on(state.stop.runtime_operation())?
                                        .restart_proof(&state.host)?;
                                    CommonFinish::Restart
                                }
                                NativeExitReason::RuntimeSwitch => {
                                    if !state.host.runtime_restart_ready().map_err(|_| {
                                        io::Error::other("runtime switch unavailable")
                                    })? {
                                        return Err(io::Error::other("runtime switch not ready"));
                                    }
                                    CommonFinish::Restart
                                }
                            });
                            NativeReply::Done
                        }
                        #[cfg(windows)]
                        NativeControl::DefenderStatus { refresh } => {
                            let status = tauri::async_runtime::block_on(async {
                                if refresh {
                                    platform::windows::refresh_defender_status(&state.stop.tunnel)
                                        .await
                                } else {
                                    platform::windows::defender_status(&state.stop.tunnel).await
                                }
                            })
                            .map_err(|_| io::Error::other("defender status unavailable"))?;
                            NativeReply::Defender { status }
                        }
                        #[cfg(windows)]
                        NativeControl::DefenderRepair => {
                            let status = tauri::async_runtime::block_on(
                                platform::windows::repair_defender_exclusion(&state.stop.tunnel),
                            )
                            .map_err(|_| io::Error::other("defender repair failed"))?;
                            NativeReply::Defender { status }
                        }
                    };
                    serde_json::to_vec(&reply).map_err(Into::into)
                })
        } else {
            Err(io::Error::other("native command rejected"))
        };
        let sent = write_native_reply(&mut stream, tag, reply);
        #[cfg(target_os = "macos")]
        if idle_storage_poll
            && sent.is_ok()
            && !state.finishing.load(Ordering::Acquire)
            && Instant::now() >= restart_retry_after
        {
            // Complete the poll reply before any protected-storage I/O. Only
            // the owner can verify a stopped, applied switch and claim a retry.
            let closed = storage_worker
                .as_ref()
                .is_some_and(|worker| worker.is_finished());
            let restart = tauri::async_runtime::block_on(async {
                if storage_failure.swap(false, Ordering::AcqRel) {
                    state.host.record_switch_storage_failure();
                }
                state.host.claim_admission_restart(closed, || {
                    crate::macos_launch::prepare_admission_restart(Path::new(
                        "/Library/Application Support/Nelomai/common/Nelomai.app",
                    ))
                    .inspect_err(|error| startup::error("common.restart_handoff", error))
                })
            });
            match restart {
                Ok(Some((restart, armed))) => {
                    tauri::async_runtime::block_on(state.finish(
                        app,
                        CommonFinish::AdmissionRestart(Box::new(restart), armed),
                        false,
                    ));
                    return;
                }
                Ok(None) => {}
                Err(_) => restart_retry_after = Instant::now() + std::time::Duration::from_secs(5),
            }
        }
        // Once validated, explicit shutdown/restart still owns a closed reply.
        if let Some(reason) = exit {
            tauri::async_runtime::block_on(state.finish(app, reason, sent.is_ok()));
            return;
        }
        if sent.is_err() {
            break;
        }
        #[cfg(target_os = "macos")]
        if let Some(endpoint) = storage_endpoint {
            if crate::macos_storage::send_endpoint(&mut stream, &endpoint).is_err() {
                break;
            }
        }
    }
    // Intentional termination leaves the active transition in control through
    // helper acknowledgement and durable journal completion. Unsolicited EOF
    // still needs ordered finish; neither kind of EOF is a helper stop receipt.
    if state.stop.exit_owner.finish_on_native_eof() {
        tauri::async_runtime::block_on(state.finish(app, CommonFinish::RuntimeFailure, false));
    }
}

fn write_native_reply(
    stream: &mut NativeStream,
    tag: u8,
    reply: io::Result<Vec<u8>>,
) -> io::Result<()> {
    use nelomai_client_container::desktop::write_native_frame;

    match reply {
        Ok(body) => write_native_frame(stream, tag, &body),
        Err(_) => write_native_frame(stream, 255, b"common operation failed"),
    }
}

#[cfg(target_os = "macos")]
fn receive_native_guard_peer(stream: &mut NativeStream) -> io::Result<NativeStream> {
    // Bound the extra read even if the child sends a frame without the fd.
    stream.set_read_timeout(Some(std::time::Duration::from_secs(10)))?;
    let peer = crate::macos_storage::receive_endpoint(stream);
    stream.set_read_timeout(None)?;
    peer
}

#[cfg(target_os = "macos")]
async fn engine_stall_rebind(
    state: &CommonState,
    body: &[u8],
    peer: NativeStream,
) -> io::Result<Vec<u8>> {
    let guard = crate::runtime::stall_rebind_guard(body, peer)?;
    let mut operation = state.stop.runtime_operation().await?;
    operation
        .exchange_stall_rebind(
            state.stop.tunnel.transport(),
            guard,
            native_start_blocked(state, false)?,
        )
        .await
}

#[cfg(target_os = "macos")]
fn wake_dispatch_deferred() -> io::Result<Vec<u8>> {
    serde_json::to_vec(&nelomai_unix_service::Response::failure(
        WAKE_DISPATCH_DEFERRED,
    ))
    .map_err(Into::into)
}

#[cfg(target_os = "macos")]
async fn engine_wake_mutation(
    state: &CommonState,
    body: &[u8],
    peer: NativeStream,
) -> io::Result<Vec<u8>> {
    let (request, guard) = crate::runtime::wake_mutation_request(body, peer)?;
    if !guard.is_current() {
        return wake_dispatch_deferred();
    }
    let admission = admit_native_start(&request, state.host.before_native_tunnel_start()).await;
    if !guard.is_current() {
        return wake_dispatch_deferred();
    }
    admission?;
    state
        .stop
        .exchange_wake_mutation(
            request,
            guard,
            || native_start_blocked(state, false),
            &state.killswitch_capability,
            state.host.native_target(),
        )
        .await
}

fn native_start_blocked(state: &CommonState, version: bool) -> io::Result<bool> {
    Ok(state
        .host
        .native_start_blocked()
        .map_err(|_| io::Error::other("update state unavailable"))?
        // A newly launched macOS runtime may need Version to release the
        // guard during inherited Stop. It cannot start a tunnel via Version.
        || (!(cfg!(target_os = "macos") && version)
            && state
                .host
                .runtime_switch_blocks_native_start(version)
                .map_err(|_| io::Error::other("runtime switch state unavailable"))?)
        || !runtime_is_alive(state))
}

async fn admit_native_start(
    request: &Request,
    admission: impl std::future::Future<Output = Result<(), HostError>>,
) -> io::Result<()> {
    if matches!(
        request,
        Request::Start { .. }
            | Request::UpdateBlockedSplit { .. }
            | Request::UpdateLiveSplit { .. }
            | Request::KillSwitch {
                action: nelomai_client_tunnel::KillSwitchAction::Arm,
                ..
            }
    ) || cfg!(target_os = "macos")
        && matches!(request, Request::Redundant { request, .. } if request.is_start())
    {
        admission
            .await
            .map_err(|_| io::Error::other("common start rejected"))?;
    }
    Ok(())
}

fn native_tunnel_start(request: &Request) -> bool {
    matches!(request, Request::Start { .. })
        || matches!(request, Request::Redundant { request, .. } if request.is_start())
}

fn record_killswitch_capability(
    capability: &OnceLock<bool>,
    response: &NativeEngineResponse,
    target: &RuntimeTarget,
) {
    if response.protocol_version == Request::version().protocol_version()
        && response.ok
        && response.service_version.as_deref() == Some(target.runtime_version.as_str())
    {
        let _ = capability.set(response.desktop_killswitch_v1);
    }
}

async fn engine_exchange(state: &CommonState, body: &[u8]) -> io::Result<Vec<u8>> {
    let request: Request = serde_json::from_slice(body)?;
    let version = matches!(request, Request::Version { .. });
    admit_native_start(&request, state.host.before_native_tunnel_start()).await?;
    let mut operation = state.stop.runtime_operation().await?;
    let enabled = killswitch_preference_enabled(state.stop.killswitch_preference.as_deref());
    if let Ok(enabled) = &enabled {
        state.api.set_killswitch_recovery(*enabled);
    }
    // A bound capability query can create an engine.
    // It must share the start fence and cannot reuse an earlier stop receipt.
    let arms_killswitch = matches!(
        request,
        Request::KillSwitch {
            action: nelomai_client_tunnel::KillSwitchAction::Arm,
            ..
        }
    );
    let starts_engine = arms_killswitch
        || native_tunnel_start(&request)
        || matches!(request, Request::RebindUdp { .. } | Request::Version { .. });
    if starts_engine
        || matches!(
            request,
            Request::UpdateBlockedSplit { .. } | Request::UpdateLiveSplit { .. }
        )
    {
        operation.check_start(native_start_blocked(state, version)?)?;
    }
    #[cfg(target_os = "macos")]
    operation.check_request()?;
    let transport = state.stop.tunnel.transport();
    if let Some(refusal) = operation
        .start_killswitch_refusal(
            &request,
            KillSwitchAdmission {
                enabled,
                capability: &state.killswitch_capability,
                target: state.host.native_target(),
            },
            transport,
        )
        .await?
    {
        return serde_json::to_vec(&refusal).map_err(Into::into);
    }
    if starts_engine {
        operation.observed_helper_stop = false;
    }
    #[cfg(target_os = "macos")]
    let reply = operation.exchange_request(transport, request).await?;
    #[cfg(not(target_os = "macos"))]
    let reply = {
        #[cfg(target_os = "linux")]
        let response = match &state.stable_probe_directory {
            Some(directory) => {
                operation
                    .stable_probe
                    .exchange(transport, request, directory, PANEL_BASE)
                    .await
            }
            None => transport.exchange(request).await,
        };
        #[cfg(not(target_os = "linux"))]
        let response = transport.exchange(request).await;
        let response = response.map_err(|_| io::Error::other("engine unavailable"))?;
        serde_json::to_vec(&response)?
    };
    if version {
        if let Ok(response) = serde_json::from_slice::<NativeEngineResponse>(&reply) {
            record_killswitch_capability(
                &state.killswitch_capability,
                &response,
                state.host.native_target(),
            );
        }
    }
    Ok(reply)
}
fn runtime_is_alive(state: &CommonState) -> bool {
    state
        .stop
        .child
        .lock()
        .ok()
        .and_then(|mut child| child.as_mut().map(|child| !child.exited().unwrap_or(true)))
        .unwrap_or(false)
}
pub(crate) async fn begin_installation<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    target: &str,
) -> io::Result<nelomai_client_container::UpdateStopProof> {
    let state = app
        .try_state::<Arc<CommonState>>()
        .ok_or_else(|| io::Error::other("common owner unavailable"))?
        .inner()
        .clone();
    let mut operation = state.stop.operation.lock().await;
    if !operation.observed_helper_stop {
        return Err(io::Error::other("live helper stop receipt unavailable"));
    }
    let proof = state
        .host
        .update_stop_proof(
            target,
            nelomai_client_container::UpdateJournalPhase::LocalStopped,
        )
        .map_err(|_| io::Error::other("update stop proof unavailable"))?;
    if operation
        .replacement
        .as_ref()
        .is_some_and(|(previous, _)| previous != &proof)
    {
        return Err(io::Error::other("update operation changed"));
    }
    operation.replacement = Some((proof.clone(), false));
    Ok(proof)
}
#[cfg(target_os = "linux")]
pub(crate) async fn installation_succeeded<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    proof: nelomai_client_container::UpdateStopProof,
) -> io::Result<()> {
    let state = app
        .try_state::<Arc<CommonState>>()
        .ok_or_else(|| io::Error::other("common owner unavailable"))?
        .inner()
        .clone();
    let mut operation = state.stop.operation.lock().await;
    let current = state
        .host
        .update_stop_proof(
            proof.target(),
            nelomai_client_container::UpdateJournalPhase::LocalStopped,
        )
        .map_err(|_| io::Error::other("update operation changed"))?;
    if current != proof
        || operation
            .replacement
            .as_ref()
            .is_none_or(|(expected, _)| expected != &proof)
    {
        return Err(io::Error::other("update operation changed"));
    }
    operation.replacement = Some((proof, true));
    Ok(())
}
#[cfg(target_os = "macos")]
pub(crate) async fn handoff_macos_installation<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    proof: nelomai_client_container::UpdateStopProof,
    install: impl std::future::Future<Output = Result<(), nelomai_client_updater::UpdateBackendError>>
        + Send
        + 'static,
) -> Result<(), nelomai_client_updater::UpdateBackendError> {
    use nelomai_client_updater::UpdateBackendError;
    let state = app
        .try_state::<Arc<CommonState>>()
        .ok_or_else(|| UpdateBackendError::new("update_stop_proof_unavailable"))?
        .inner()
        .clone();
    let app = app.clone();
    let mut operation = state.stop.operation.clone().lock_owned().await;
    // Retain ordering even if the request waiter disappears during authorization.
    // No old runtime command may invalidate the stop receipt while its bundle moves.
    crate::macos_launch::run_update(async move {
        let validate = |operation: &NativeOperationState| {
            let current = state.host.update_stop_proof(
                proof.target(),
                nelomai_client_container::UpdateJournalPhase::LocalStopped,
            );
            if !operation.observed_helper_stop
                || operation.replacement.as_ref() != Some(&(proof.clone(), false))
                || current.as_ref().ok() != Some(&proof)
            {
                return Err(UpdateBackendError::new("update_stop_proof_changed"));
            }
            Ok(())
        };
        validate(&operation)?;
        install
            .await
            .map_err(|_| UpdateBackendError::new("update_install_failed"))?;
        // OS replacement and its validated journal receipt are separate facts:
        // even a later proof error must never send the old broker to the new helper.
        operation.broker_replaced = true;
        validate(&operation)?;
        operation.replacement = Some((proof, true));
        // The exact LocalStopped proof is durable and no Start can pass the held
        // native gate. Reap only our owned runtime; do not ask the new dispatcher
        // to authenticate a broker whose bundle has just been moved away.
        let mut was_finishing = None;
        let finish = crate::macos_launch::finish_update(
            async {
                was_finishing = Some(state.finishing.swap(true, Ordering::AcqRel));
                state.stop.stop_after_installation().await
            },
            || {
                crate::macos_launch::prepare_restart_after_exit(Path::new(
                    "/Library/Application Support/Nelomai/common/Nelomai.app",
                ))
            },
            || {
                operation.exit_requested = true;
                state.finishing.store(true, Ordering::Release);
                app.exit(0);
            },
        )
        .await;
        if finish.is_err() {
            if let Some(previous) = was_finishing {
                state.finishing.store(previous, Ordering::Release);
            }
        }
        // If arming the relaunch or reaping the child failed, keep the installed
        // result for existing manual Restart/EOF handling. Never reinterpret a
        // completed replacement as installer failure/cancellation.
        Ok(())
    })
    .await
}
#[cfg(windows)]
pub(crate) async fn handoff_windows_installer<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    proof: nelomai_client_container::UpdateStopProof,
    launch: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    let state = app
        .try_state::<Arc<CommonState>>()
        .ok_or_else(|| io::Error::other("common owner unavailable"))?
        .inner()
        .clone();
    // Keep the same native operation guard until the non-returning installer
    // takes over. Queued Start/Rebind cannot invalidate this stop acknowledgement.
    let operation = state.stop.operation.lock().await;
    state
        .stop
        .exit_owner
        .handoff_installer(
            &state.stop.child,
            async {
                if !operation.observed_helper_stop
                    || operation.replacement.as_ref() != Some(&(proof.clone(), false))
                    || state
                        .host
                        .update_stop_proof(
                            proof.target(),
                            nelomai_client_container::UpdateJournalPhase::LocalStopped,
                        )
                        .map_err(|_| io::Error::other("pending update authority unavailable"))?
                        != proof
                {
                    return Err(io::Error::other("pending update authority changed"));
                }
                // LocalStopped is already fsync'd by the existing barrier and linked to
                // the exact operation/source/target/helper receipt. It remains pending:
                // ShellExecute (whose result stock updater ignores) is not installation.
                Ok(())
            },
            launch,
        )
        .await
}
async fn prepare_native(app: tauri::AppHandle, allow_install: bool) -> io::Result<()> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let result = platform::unix::prepare_tunnel(app, allow_install).await;
    #[cfg(windows)]
    let result = {
        let _ = (app, allow_install);
        platform::windows::prepare_tunnel().await
    };
    result
        .inspect_err(|error| startup::error("native.prepare", error))
        .map_err(|_| io::Error::other("common preparation failed"))
}
fn installed_resources(app: &tauri::App) -> io::Result<PathBuf> {
    app.path()
        .resource_dir()
        .map_err(|_| io::Error::other("common resources unavailable"))
}
fn verify_layout(path: &Path) -> io::Result<nelomai_client_container::desktop::VerifiedRuntime> {
    use base64::Engine;
    #[cfg(unix)]
    let owner = {
        use std::os::unix::fs::MetadataExt;
        std::fs::symlink_metadata(path)?.uid()
    };
    #[cfg(windows)]
    let owner = 0;
    let key = option_env!("NELOMAI_RELEASE_MANIFEST_PUBLIC_KEY_B64")
        .and_then(|value| base64::engine::general_purpose::STANDARD.decode(value).ok())
        .ok_or_else(|| io::Error::other("pinned runtime manifest key unavailable"))?;
    nelomai_client_container::desktop::VerifiedRuntime::open(
        path,
        &key,
        nelomai_contracts::RuntimeSlot::Latest,
        std::env::consts::OS,
        std::env::consts::ARCH,
        owner,
    )
}
#[cfg(unix)]
fn protected_executable(path: &Path) -> bool {
    path.ancestors()
        .all(|path| nelomai_contracts::dispatcher::trusted(path, 0).is_ok())
}
enum PreAuthHandoff {
    Continue,
    #[cfg(target_os = "macos")]
    Complete,
    #[cfg(unix)]
    Declined(io::Error),
}

enum PreAuthFailure {
    CommonExecutableUnavailable,
    #[cfg(windows)]
    CommonExecutableUntrusted,
    #[cfg(unix)]
    CandidateLayoutRejected,
    #[cfg(unix)]
    InstalledLayoutRejected,
    #[cfg(unix)]
    InstallationPlanUnavailable,
    #[cfg(target_os = "linux")]
    InstallerInputUnavailable,
    #[cfg(unix)]
    InstallationFailed,
    #[cfg(unix)]
    InstalledCommonUntrusted,
    #[cfg(unix)]
    RelaunchFailed,
}

impl PreAuthFailure {
    fn code(self) -> &'static str {
        match self {
            Self::CommonExecutableUnavailable => "common_executable_unavailable",
            #[cfg(windows)]
            Self::CommonExecutableUntrusted => "common_executable_untrusted",
            #[cfg(unix)]
            Self::CandidateLayoutRejected => "candidate_layout_rejected",
            #[cfg(unix)]
            Self::InstalledLayoutRejected => "installed_layout_rejected",
            #[cfg(unix)]
            Self::InstallationPlanUnavailable => "installation_plan_unavailable",
            #[cfg(target_os = "linux")]
            Self::InstallerInputUnavailable => "installer_input_unavailable",
            #[cfg(unix)]
            Self::InstallationFailed => "installation_failed",
            #[cfg(unix)]
            Self::InstalledCommonUntrusted => "installed_common_untrusted",
            #[cfg(unix)]
            Self::RelaunchFailed => "relaunch_failed",
        }
    }
}

fn pre_auth_handoff() -> Result<PreAuthHandoff, PreAuthFailure> {
    use PreAuthFailure as Failure;

    let original = std::env::current_exe().map_err(|_| Failure::CommonExecutableUnavailable)?;
    #[cfg(windows)]
    nelomai_client_container::desktop::verify_protected_path(&original)
        .map_err(|_| Failure::CommonExecutableUntrusted)?;
    #[cfg(unix)]
    let executable =
        std::fs::canonicalize(original).map_err(|_| Failure::CommonExecutableUnavailable)?;
    #[cfg(target_os = "macos")]
    {
        let source = executable
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
            .ok_or(Failure::CandidateLayoutRejected)?;
        let installed = Path::new("/Library/Application Support/Nelomai/common/Nelomai.app");
        let installed_exe = installed.join("Contents/MacOS/nelomai-app");
        let candidate = verify_layout(&source.join("Contents/Resources/runtime"))
            .map_err(|_| Failure::CandidateLayoutRejected)?;
        let existing = if installed.exists() {
            Some(
                verify_layout(&installed.join("Contents/Resources/runtime"))
                    .map_err(|_| Failure::InstalledLayoutRejected)?,
            )
        } else {
            None
        };
        let protected = protected_executable(&installed_exe)
            && existing
                .as_ref()
                .is_some_and(|runtime| protected_executable(runtime.executable()));
        let action = macos_installation_action(
            candidate.manifest(),
            existing.as_ref().map(|runtime| runtime.manifest()),
            protected,
            &executable,
            installed,
        )
        .map_err(|_| Failure::InstallationPlanUnavailable)?;
        if action == InstallationAction::Continue {
            return Ok(PreAuthHandoff::Continue);
        }
        if action != InstallationAction::LaunchInstalled {
            if action == InstallationAction::InstallCandidate && existing.is_some() {
                if let Err(error) =
                    crate::macos_launch::require_closed_before_replacement(installed)
                {
                    if error.kind() == io::ErrorKind::WouldBlock {
                        let error = crate::macos_launch::show_replacement_notice()
                            .err()
                            .unwrap_or(error);
                        return Ok(PreAuthHandoff::Declined(error));
                    }
                    return Err(Failure::InstallationPlanUnavailable);
                }
            }
            if !run_macos_pre_auth_installer(&mut macos_installer_command(
                action,
                source,
                installed,
                unsafe { libc::getuid() },
            ))
            .map_err(|_| Failure::InstallationFailed)?
            {
                return Ok(PreAuthHandoff::Declined(io::Error::other(
                    "common installation cancelled",
                )));
            }
        }
        if !protected_executable(&installed_exe) {
            return Err(Failure::InstalledCommonUntrusted);
        }
        verify_layout(&installed.join("Contents/Resources/runtime"))
            .map_err(|_| Failure::InstalledLayoutRejected)?;
        crate::macos_launch::launch_application(installed).map_err(|_| Failure::RelaunchFailed)?;
        Ok(PreAuthHandoff::Complete)
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::process::CommandExt;
        let installed = Path::new("/usr/local/libexec/nelomai/common");
        let installed_exe = installed.join("AppDir/usr/bin/nelomai-app");
        let installed_resources = installed.join("AppDir/usr/lib/Nelomai");
        let source_dir = executable
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
            .ok_or(Failure::CandidateLayoutRejected)?;
        let source_resources = source_dir.join("usr/lib/Nelomai");
        let candidate = verify_layout(&source_resources.join("runtime"))
            .map_err(|_| Failure::CandidateLayoutRejected)?;
        let existing = if installed_resources.join("runtime").exists() {
            Some(
                verify_layout(&installed_resources.join("runtime"))
                    .map_err(|_| Failure::InstalledLayoutRejected)?,
            )
        } else {
            None
        };
        let protected = protected_executable(&installed_exe)
            && existing
                .as_ref()
                .is_some_and(|runtime| protected_executable(runtime.executable()));
        let action = installation_action(
            candidate.container_version(),
            existing.as_ref().map(|runtime| runtime.container_version()),
            protected,
            executable == installed_exe,
        )
        .map_err(|_| Failure::InstallationPlanUnavailable)?;
        if action == InstallationAction::Continue {
            return Ok(PreAuthHandoff::Continue);
        }
        if action != InstallationAction::LaunchInstalled {
            let archive = if action == InstallationAction::RepairInstalled {
                installed.join("Nelomai.AppImage")
            } else {
                PathBuf::from(
                    std::env::var_os("APPIMAGE").ok_or(Failure::InstallerInputUnavailable)?,
                )
            };
            let installed_script = installed.join("install-common-linux.sh");
            let candidate_script = source_resources.join("install-common-linux.sh");
            let sha = nelomai_contracts::dispatcher::file_digest(&archive)
                .map_err(|_| Failure::InstallerInputUnavailable)?;
            if !linux_installation::run(
                &installed_script,
                &candidate_script,
                &archive,
                &sha,
                |command| {
                    platform::unix::installer_status(command)
                        .map_err(|_| io::Error::other("common installation failed"))
                },
            )
            .map_err(|_| Failure::InstallationFailed)?
            {
                return Ok(PreAuthHandoff::Declined(io::Error::other(
                    "common installation cancelled",
                )));
            }
        }
        if !protected_executable(&installed_exe) {
            return Err(Failure::InstalledCommonUntrusted);
        }
        verify_layout(&installed_resources.join("runtime"))
            .map_err(|_| Failure::InstalledLayoutRejected)?;
        let _ = std::process::Command::new(installed.join("AppDir/AppRun"))
            .env("APPIMAGE", installed.join("Nelomai.AppImage"))
            .env("APPDIR", installed.join("AppDir"))
            .exec();
        Err(Failure::RelaunchFailed)
    }
    #[cfg(windows)]
    Ok(PreAuthHandoff::Continue)
}

#[cfg(test)]
mod lifecycle_tests {

    #[tokio::test]
    async fn exit_wait_handles_normal_exit_refusal_and_unresponsive_runtime() {
        use std::time::{Duration, Instant};
        let mut checks = 0;
        super::wait_for_runtime_exit(
            Instant::now() + Duration::from_secs(1),
            || true,
            || {
                checks += 1;
                checks == 2
            },
        )
        .await;
        assert_eq!(checks, 2);
        super::wait_for_runtime_exit(
            Instant::now() + Duration::from_secs(1),
            || false,
            || panic!("refused request must go straight to reap"),
        )
        .await;

        let deadline = Instant::now() + Duration::from_millis(25);
        tokio::time::timeout(
            Duration::from_secs(1),
            super::wait_for_runtime_exit(deadline, || true, || false),
        )
        .await
        .expect("unresponsive child cannot extend the grace period");
        assert!(Instant::now() >= deadline);

        let (release, stalled) = std::sync::mpsc::channel::<()>();
        let bounded = tokio::time::timeout(
            Duration::from_secs(1),
            super::wait_for_runtime_exit(
                Instant::now() + Duration::from_millis(25),
                move || stalled.recv().is_ok(),
                || panic!("a stalled request must not start another wait"),
            ),
        )
        .await;
        drop(release);
        bounded.expect("a blocked AppKit call must share the same deadline");
    }

    fn startup_switch_identities() -> (
        nelomai_contracts::dispatcher::EngineIdentity,
        nelomai_contracts::dispatcher::EngineIdentity,
    ) {
        use nelomai_contracts::{dispatcher as d, RuntimeSlot};

        let target = d::EngineIdentity {
            slot: RuntimeSlot::Latest,
            runtime_version: "0.4.2".into(),
            runtime_contract_version: 1,
            container_version: "0.4.2".into(),
            manifest_sha256: "a".repeat(64),
        };
        let source = d::EngineIdentity {
            slot: RuntimeSlot::Stable,
            runtime_version: "0.3.11".into(),
            ..target.clone()
        };
        (source, target)
    }

    #[test]
    fn startup_retires_only_the_verified_source_and_requires_its_stop_ack() {
        use nelomai_contracts::dispatcher as d;
        let (source, target) = startup_switch_identities();
        let mut foreign = source.clone();
        foreign.manifest_sha256 = "b".repeat(64);
        for (reported, running, ack, expected_stop, succeeds) in [
            (
                &source,
                true,
                d::DispatcherResponse::success(source.clone(), false),
                true,
                true,
            ),
            (
                &source,
                false,
                d::DispatcherResponse::success(source.clone(), false),
                true,
                true,
            ),
            (
                &source,
                true,
                d::DispatcherResponse::success(source.clone(), true),
                true,
                false,
            ),
            (
                &source,
                true,
                d::DispatcherResponse::success(target.clone(), false),
                true,
                false,
            ),
            (&target, true, d::DispatcherResponse::failure(), false, true),
            (
                &foreign,
                true,
                d::DispatcherResponse::failure(),
                false,
                false,
            ),
        ] {
            let mut calls = 0;
            let result = retire_startup_engine(&source, &target, |request| {
                calls += 1;
                match (calls, request) {
                    (
                        1,
                        d::DispatcherRequest::Version {
                            contract_version: 1,
                        },
                    ) => Ok(d::DispatcherResponse::success(reported.clone(), running)),
                    (
                        2,
                        d::DispatcherRequest::Stop {
                            contract_version: 1,
                            identity,
                        },
                    ) => {
                        assert_eq!(identity, &source);
                        Ok(ack.clone())
                    }
                    _ => panic!("unexpected dispatcher request"),
                }
            });
            assert_eq!(result.is_ok(), succeeds);
            assert_eq!(calls, 1 + usize::from(expected_stop));
        }
    }

    #[test]
    fn startup_stop_rechecks_identity_after_temporary_error() {
        use nelomai_contracts::dispatcher as d;
        let (source, target) = startup_switch_identities();
        let mut foreign = source.clone();
        foreign.manifest_sha256 = "b".repeat(64);

        for (temporary_error, observed, expected_calls, succeeds) in [
            (io::ErrorKind::TimedOut, &source, 4, true),
            (io::ErrorKind::TimedOut, &target, 3, true),
            (io::ErrorKind::TimedOut, &foreign, 3, false),
            (io::ErrorKind::WouldBlock, &source, 4, true),
        ] {
            let mut calls = 0;
            let result = retire_startup_engine(&source, &target, |request| {
                calls += 1;
                match (calls, request) {
                    (1, d::DispatcherRequest::Version { .. }) => {
                        Ok(d::DispatcherResponse::success(source.clone(), true))
                    }
                    (2, d::DispatcherRequest::Stop { identity, .. }) => {
                        assert_eq!(identity, &source);
                        Err(temporary_error.into())
                    }
                    (3, d::DispatcherRequest::Version { .. }) => {
                        Ok(d::DispatcherResponse::success(observed.clone(), false))
                    }
                    (4, d::DispatcherRequest::Stop { identity, .. }) => {
                        assert_eq!(observed, &source);
                        assert_eq!(identity, &source);
                        Ok(d::DispatcherResponse::success(source.clone(), false))
                    }
                    _ => panic!("unexpected dispatcher request after timeout"),
                }
            });
            assert_eq!(result.is_ok(), succeeds);
            assert_eq!(calls, expected_calls);
        }
    }

    #[test]
    fn startup_stop_retries_end_after_repeated_timeouts() {
        use nelomai_contracts::dispatcher as d;
        let (source, target) = startup_switch_identities();
        let mut calls = 0;
        let error = retire_startup_engine(&source, &target, |request| {
            calls += 1;
            match (calls, request) {
                (1, d::DispatcherRequest::Version { .. }) => {
                    Ok(d::DispatcherResponse::success(source.clone(), true))
                }
                (2, d::DispatcherRequest::Stop { .. })
                | (3..=4, d::DispatcherRequest::Version { .. }) => {
                    Err(io::ErrorKind::TimedOut.into())
                }
                _ => panic!("startup retry exceeded its request budget"),
            }
        })
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(calls, 4);
    }

    #[test]
    fn startup_switch_retries_verified_retirement_pending() {
        use nelomai_contracts::dispatcher as d;
        let (source, target) = startup_switch_identities();
        let pending = |identity| d::DispatcherResponse {
            contract_version: 1,
            ok: false,
            identity: Some(identity),
            running: false,
            error: Some(d::DISPATCHER_RECOVERY_PENDING.into()),
        };
        let mut calls = Vec::new();
        let mut versions = 0;
        retire_startup_engine(&source, &target, |request| match request {
            d::DispatcherRequest::Version { .. } => {
                calls.push("version");
                versions += 1;
                Ok(if versions == 1 {
                    pending(source.clone())
                } else {
                    d::DispatcherResponse::success(source.clone(), false)
                })
            }
            d::DispatcherRequest::Stop { identity, .. } => {
                assert_eq!(identity, &source);
                calls.push("stop");
                Ok(d::DispatcherResponse::success(source.clone(), false))
            }
            _ => panic!("unexpected dispatcher request"),
        })
        .unwrap();
        assert_eq!(calls, ["version", "version", "stop"]);

        let mut versions = 0;
        let persistent = retire_startup_engine(&source, &target, |request| {
            assert!(matches!(request, d::DispatcherRequest::Version { .. }));
            versions += 1;
            Ok(pending(source.clone()))
        });
        assert_eq!(persistent.unwrap_err().kind(), io::ErrorKind::WouldBlock);
        assert_eq!(versions, 3);

        let mut unrelated = source.clone();
        unrelated.runtime_version = "unknown".into();
        let mut versions = 0;
        let mismatch = retire_startup_engine(&source, &target, |request| {
            assert!(matches!(request, d::DispatcherRequest::Version { .. }));
            versions += 1;
            Ok(pending(unrelated.clone()))
        });
        assert_eq!(mismatch.unwrap_err().kind(), io::ErrorKind::Other);
        assert_eq!(versions, 1);

        let mut versions = 0;
        retire_startup_engine(&source, &target, |request| {
            assert!(matches!(request, d::DispatcherRequest::Version { .. }));
            versions += 1;
            Ok(pending(target.clone()))
        })
        .unwrap();
        assert_eq!(versions, 1);
    }

    #[test]
    fn startup_switch_rechecks_verified_source_after_stop_refusal() {
        use nelomai_contracts::dispatcher as d;
        let (source, target) = startup_switch_identities();
        let mut calls = 0;
        retire_startup_engine(&source, &target, |request| {
            calls += 1;
            match (calls, request) {
                (1 | 3, d::DispatcherRequest::Version { .. }) => {
                    Ok(d::DispatcherResponse::success(source.clone(), calls == 1))
                }
                (2 | 4, d::DispatcherRequest::Stop { identity, .. }) => {
                    assert_eq!(identity, &source);
                    Ok(if calls == 2 {
                        d::DispatcherResponse::failure()
                    } else {
                        d::DispatcherResponse::success(source.clone(), false)
                    })
                }
                _ => panic!("expected a fresh Version before retrying Stop"),
            }
        })
        .unwrap();
        assert_eq!(calls, 4);
    }

    #[tokio::test]
    async fn explicit_fallback_stop_releases_enabled_protection_without_live_capability() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("killswitch.json");
        std::fs::write(&path, br#"{"enabled":true,"disclosed":true}"#).unwrap();
        let capability = std::cell::Cell::new(false);
        let consulted_capability = async {
            capability.set(true);
            Err(BrokerError::RecoveryRequired)
        };
        let result = NativeStopMode::UserFallback(None)
            .protection_to_release(Some(&path), consulted_capability)
            .await;
        assert!(matches!(result, Ok(true)));
        assert!(!capability.get());

        for (mode, preference) in [
            (
                NativeStopMode::UserFallback(Some(false)),
                Some(path.as_path()),
            ),
            (NativeStopMode::UserFallback(None), None),
        ] {
            let result = mode
                .protection_to_release(preference, async { panic!("unexpected capability query") })
                .await;
            assert!(matches!(result, Ok(false)));
        }
    }

    use super::*;

    fn desktop_target(
        runtime_slot: nelomai_contracts::RuntimeSlot,
        runtime_version: &str,
    ) -> RuntimeTarget {
        RuntimeTarget {
            container_version: env!("CARGO_PKG_VERSION").into(),
            runtime_version: runtime_version.into(),
            runtime_contract_version: 1,
            runtime_slot,
        }
    }

    #[tokio::test]
    async fn common_checks_cold_engine_capability_before_legacy_start() {
        use nelomai_client_tunnel::redundancy::{protocol::Command, SessionScope};
        #[cfg(not(windows))]
        use nelomai_unix_service::ServiceError;
        #[cfg(windows)]
        use nelomai_windows_service::ServiceError;
        use std::sync::atomic::AtomicUsize;

        struct Transport {
            version: NativeEngineResponse,
            queries: AtomicUsize,
        }
        #[async_trait::async_trait]
        impl ServiceTransport for Transport {
            async fn exchange(
                &self,
                request: Request,
            ) -> Result<NativeEngineResponse, ServiceError> {
                assert!(matches!(request, Request::Version { .. }));
                self.queries.fetch_add(1, Ordering::SeqCst);
                Ok(self.version.clone())
            }
        }

        let ordinary_start = Request::start(String::new());
        let pair_start = Request::Redundant {
            protocol_version: ordinary_start.protocol_version(),
            request: Command::Start {
                scope: SessionScope {
                    runtime: nelomai_contracts::RuntimeSlot::Stable,
                    runtime_generation: 1,
                    connection_generation: 1,
                    session_id: "11111111-1111-4111-8111-111111111111".into(),
                },
                primary: nelomai_client_tunnel::redundancy::protocol::Member {
                    slot: nelomai_client_tunnel::redundancy::Slot::A,
                    lease_id: "22222222-2222-4222-8222-222222222222".into(),
                    configuration: nelomai_client_tunnel::TunnelConfiguration::new("test".into()),
                    probe: nelomai_contracts::RedundantHealthProbe {
                        kind: nelomai_contracts::HealthProbeKind::DnsA,
                        target_ipv4: [192, 0, 2, 1].into(),
                        query_name: "test.example".into(),
                        timeout_ms: 2000,
                    },
                },
                role_generation: 1,
                membership_generation: 1,
                warm_stop_v1: false,
                options: Default::default(),
            },
        };
        let mut transport = Transport {
            version: NativeEngineResponse::success(None),
            queries: AtomicUsize::new(0),
        };
        transport.version.service_version = Some("0.3.11".into());
        let legacy = desktop_target(nelomai_contracts::RuntimeSlot::Stable, "0.3.11");
        let capability = OnceLock::new();
        let mut operation = NativeOperationState {
            observed_helper_stop: true,
            ..Default::default()
        };
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("killswitch.json");
        std::fs::write(&path, br#"{"enabled":true,"disclosed":true}"#).unwrap();
        for request in [&ordinary_start, &pair_start] {
            let reply = operation
                .start_killswitch_refusal(
                    request,
                    KillSwitchAdmission {
                        enabled: killswitch_preference_enabled(Some(&path)),
                        capability: &capability,
                        target: &legacy,
                    },
                    &transport,
                )
                .await
                .unwrap()
                .unwrap();
            assert!(!reply.ok);
            assert_eq!(
                reply.error_code.as_deref(),
                Some("desktop_killswitch_unavailable")
            );
        }
        assert_eq!(capability.get(), Some(&false));
        assert_eq!(transport.queries.load(Ordering::SeqCst), 1);
        assert!(!operation.observed_helper_stop);

        assert!(operation
            .start_killswitch_refusal(
                &Request::stop(),
                KillSwitchAdmission {
                    enabled: Ok(true),
                    capability: &capability,
                    target: &legacy,
                },
                &transport,
            )
            .await
            .unwrap()
            .is_none());
        std::fs::write(&path, br#"{"enabled":false,"disclosed":true}"#).unwrap();
        assert!(operation
            .start_killswitch_refusal(
                &ordinary_start,
                KillSwitchAdmission {
                    enabled: killswitch_preference_enabled(Some(&path)),
                    capability: &capability,
                    target: &legacy,
                },
                &transport,
            )
            .await
            .unwrap()
            .is_none());
        assert_eq!(transport.queries.load(Ordering::SeqCst), 1);

        transport.version.desktop_killswitch_v1 = true;
        let capability = OnceLock::new();
        assert!(operation
            .start_killswitch_refusal(
                &ordinary_start,
                KillSwitchAdmission {
                    enabled: Ok(true),
                    capability: &capability,
                    target: &legacy,
                },
                &transport,
            )
            .await
            .unwrap()
            .is_none());
        assert_eq!(capability.get(), Some(&true));
        assert_eq!(transport.queries.load(Ordering::SeqCst), 2);

        transport.version.desktop_killswitch_v1 = false;
        std::fs::write(&path, br#"{"enabled":true,"disclosed":true}"#).unwrap();
        for version in ["0.5.0", "0.5.2"] {
            transport.version.service_version = Some(version.into());
            let stable = desktop_target(nelomai_contracts::RuntimeSlot::Stable, version);
            let capability = OnceLock::new();
            let queries_before = transport.queries.load(Ordering::SeqCst);
            for request in [&ordinary_start, &pair_start] {
                assert!(
                    operation
                        .start_killswitch_refusal(
                            request,
                            KillSwitchAdmission {
                                enabled: killswitch_preference_enabled(Some(&path)),
                                capability: &capability,
                                target: &stable,
                            },
                            &transport,
                        )
                        .await
                        .unwrap()
                        .is_none(),
                    "blocked legacy Stable {version}"
                );
            }
            assert_eq!(capability.get(), Some(&false));
            assert_eq!(transport.queries.load(Ordering::SeqCst), queries_before + 1);
            assert!(killswitch_preference_enabled(Some(&path)).unwrap());
        }

        let stable = desktop_target(nelomai_contracts::RuntimeSlot::Stable, "0.5.2");
        let mut wrong_contract = stable.clone();
        wrong_contract.runtime_contract_version = 2;
        for (target, version, cached) in [
            (
                desktop_target(nelomai_contracts::RuntimeSlot::Latest, "0.5.2"),
                "0.5.2",
                Some(&false),
            ),
            (
                desktop_target(nelomai_contracts::RuntimeSlot::Stable, "0.5.1"),
                "0.5.1",
                Some(&false),
            ),
            (wrong_contract, "0.5.2", Some(&false)),
            (stable.clone(), "0.5.0", None),
        ] {
            transport.version.service_version = Some(version.into());
            let capability = OnceLock::new();
            let reply = operation
                .start_killswitch_refusal(
                    &pair_start,
                    KillSwitchAdmission {
                        enabled: killswitch_preference_enabled(Some(&path)),
                        capability: &capability,
                        target: &target,
                    },
                    &transport,
                )
                .await
                .unwrap()
                .unwrap();
            assert_eq!(capability.get(), cached);
            assert_eq!(
                reply.error_code.as_deref(),
                Some("desktop_killswitch_unavailable")
            );
        }
        transport.version = NativeEngineResponse::failure("service_unavailable");
        let capability = OnceLock::new();
        let reply = operation
            .start_killswitch_refusal(
                &ordinary_start,
                KillSwitchAdmission {
                    enabled: Ok(true),
                    capability: &capability,
                    target: &stable,
                },
                &transport,
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply.error_code.as_deref(), Some("service_unavailable"));
        assert!(capability.get().is_none());
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn common_requires_runtime_admission_for_both_kinds_of_start() {
        use nelomai_client_tunnel::redundancy::{
            protocol::{Command, Member},
            SessionScope, Slot,
        };
        let scope = SessionScope {
            runtime: nelomai_contracts::RuntimeSlot::Latest,
            runtime_generation: 1,
            connection_generation: 1,
            session_id: "11111111-1111-4111-8111-111111111111".into(),
        };
        let pair = |request| Request::Redundant {
            protocol_version: nelomai_unix_service::PROTOCOL_VERSION,
            request,
        };
        let primary = Member {
            slot: Slot::A,
            lease_id: "22222222-2222-4222-8222-222222222222".into(),
            configuration: nelomai_client_tunnel::TunnelConfiguration::new("test".into()),
            probe: nelomai_contracts::RedundantHealthProbe {
                kind: nelomai_contracts::HealthProbeKind::DnsA,
                target_ipv4: [192, 0, 2, 1].into(),
                query_name: "test.example".into(),
                timeout_ms: 2000,
            },
        };
        let start = pair(Command::Start {
            scope: scope.clone(),
            primary,
            role_generation: 1,
            membership_generation: 1,
            warm_stop_v1: true,
            options: Default::default(),
        });
        for request in [Request::start("test".into()), start] {
            assert!(
                admit_native_start(&request, async { Err(HostError::RecoveryRequired) })
                    .await
                    .is_err()
            );
            admit_native_start(&request, async { Ok(()) })
                .await
                .unwrap();
        }
        admit_native_start(&pair(Command::PrepareStop { scope }), async {
            panic!("Stop must remain available during runtime recovery")
        })
        .await
        .unwrap();
    }
    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn pending_installer_rejects_native_frames_without_losing_channel_after_cancel() {
        use nelomai_client_container::desktop::{read_native_frame, write_native_frame};
        use std::{sync::atomic::AtomicUsize, time::Duration};
        struct Transport(AtomicUsize);
        #[async_trait::async_trait]
        impl ServiceTransport for Transport {
            async fn exchange(
                &self,
                _: Request,
            ) -> Result<nelomai_unix_service::Response, nelomai_unix_service::ServiceError>
            {
                self.0.fetch_add(1, Ordering::SeqCst);
                Ok(nelomai_unix_service::Response::success(None))
            }
        }
        let operation = Arc::new(tokio::sync::Mutex::new(NativeOperationState::default()));
        let stop = Arc::new(stop_fixture(operation.clone()));
        // Authorization is still pending: the installer owns the actual gate.
        let installation = operation.lock_owned().await;
        let transport = Arc::new(Transport(AtomicUsize::new(0)));
        let (stream, mut peer) = NativeStream::pair().unwrap();
        let client = Arc::new(crate::runtime::NativeClient::new(stream).unwrap());
        let worker = {
            let transport = transport.clone();
            std::thread::spawn(move || {
                // Real framed channel and native request boundary; only the
                // privileged service response is synthetic, with counted calls.
                for _ in 0..2 {
                    let (tag, body) = read_native_frame(&mut peer).unwrap();
                    assert_eq!(tag, 1);
                    let request = serde_json::from_slice(&body).unwrap();
                    let reply = tauri::async_runtime::block_on(async {
                        stop.runtime_operation()
                            .await?
                            .exchange_request(&*transport, request)
                            .await
                    });
                    match reply {
                        Ok(body) => write_native_frame(&mut peer, tag, &body).unwrap(),
                        Err(_) => {
                            write_native_frame(&mut peer, 255, b"common operation failed").unwrap()
                        }
                    }
                }
            })
        };
        let pending = {
            let client = client.clone();
            tokio::spawn(async move {
                client
                    .exchange(1, serde_json::to_vec(&Request::status()).unwrap())
                    .await
            })
        };
        let mut pending = pending;
        let while_authorizing =
            tokio::time::timeout(Duration::from_millis(500), &mut pending).await;
        assert_eq!(transport.0.load(Ordering::SeqCst), 0);
        // User cancels; release the unchanged broker, even on the RED path.
        drop(installation);
        if while_authorizing.is_err() {
            let _ = pending.await;
        }
        let after_cancel = client
            .exchange(1, serde_json::to_vec(&Request::status()).unwrap())
            .await;
        worker.join().unwrap();
        assert!(
            matches!(while_authorizing, Ok(Ok(Err(_)))),
            "native IPC must reject promptly while installer owns the gate"
        );
        assert!(
            after_cancel.is_ok(),
            "Cancel must leave the same native channel usable"
        );
        assert_eq!(transport.0.load(Ordering::SeqCst), 1);
    }

    #[cfg(target_os = "macos")]
    fn stop_fixture(operation: Arc<tokio::sync::Mutex<NativeOperationState>>) -> NativeStop {
        let root = tempfile::tempdir().unwrap();
        NativeStop {
            child: Mutex::new(None),
            exit_owner: Default::default(),
            tunnel: Arc::new(nelomai_unix_service::UnixTunnelController::new(
                nelomai_unix_service::UnixSocketTransport::new(
                    root.path().join("old-update-helper.sock"),
                ),
            )),
            operation,
            killswitch_preference: None,
        }
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn failed_transition_fallback_preserves_runtime_exit_ownership() {
        let operation = Arc::new(tokio::sync::Mutex::new(NativeOperationState {
            exit_requested: true,
            ..Default::default()
        }));
        let stop = stop_fixture(Arc::clone(&operation));
        assert!(matches!(
            stop.force_stop("switch-operation").await,
            Err(BrokerError::RecoveryRequired)
        ));
        assert!(!operation.lock().await.observed_helper_stop);
        assert!(
            stop.exit_owner.finish_on_native_eof(),
            "a failed local Stop must not consume the runtime's EOF handler"
        );
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn common_stall_rebind_uses_guarded_transport_after_native_fences() {
        use nelomai_unix_service::{Response, ServiceError};
        use std::{
            sync::atomic::AtomicUsize,
            time::{Duration, Instant},
        };

        #[derive(Default)]
        struct Transport(AtomicUsize);
        #[async_trait::async_trait]
        impl ServiceTransport for Transport {
            async fn exchange(&self, _: Request) -> Result<Response, ServiceError> {
                panic!("stall rebind must use the guarded exchange")
            }

            async fn exchange_stall_rebind(
                &self,
                guard: StallRebindGuard,
            ) -> Result<Response, ServiceError> {
                assert!(guard.is_current());
                self.0.fetch_add(1, Ordering::SeqCst);
                Ok(Response::success(None))
            }
        }

        let transport = Transport::default();
        for (start_blocked, broker_replaced, exit_requested, expired) in [
            (true, false, false, false),
            (false, true, false, false),
            (false, false, true, false),
            (false, false, false, true),
        ] {
            let mut operation = NativeOperationState {
                observed_helper_stop: true,
                broker_replaced,
                exit_requested,
                ..Default::default()
            };
            let deadline = if expired {
                Instant::now()
            } else {
                Instant::now() + Duration::from_secs(3)
            };
            let guard = StallRebindGuard::new(deadline, || true);
            assert!(operation
                .exchange_stall_rebind(&transport, guard, start_blocked)
                .await
                .is_err());
            assert!(operation.observed_helper_stop);
        }
        assert_eq!(transport.0.load(Ordering::SeqCst), 0);

        let mut operation = NativeOperationState {
            observed_helper_stop: true,
            ..Default::default()
        };
        let guard = StallRebindGuard::new(Instant::now() + Duration::from_secs(3), || true);
        let response = operation
            .exchange_stall_rebind(&transport, guard, false)
            .await
            .unwrap();
        let response: Response = serde_json::from_slice(&response).unwrap();
        assert!(response.error_code.is_none());
        assert!(!operation.observed_helper_stop);
        assert_eq!(transport.0.load(Ordering::SeqCst), 1);
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn common_stall_start_preserves_native_fences_and_relays_dispatch_refusal() {
        use nelomai_unix_service::{Response, ServiceError};
        use std::sync::atomic::AtomicUsize;

        #[derive(Default)]
        struct Transport(AtomicUsize);
        #[async_trait::async_trait]
        impl ServiceTransport for Transport {
            async fn exchange(&self, _: Request) -> Result<Response, ServiceError> {
                panic!("ordinary recovery must use the guarded exchange")
            }

            async fn exchange_wake_mutation(
                &self,
                request: Request,
                guard: WakeDispatchGuard,
            ) -> Result<Response, ServiceError> {
                assert!(matches!(
                    request,
                    Request::Start { .. }
                        | Request::UpdateBlockedSplit { .. }
                        | Request::UpdateLiveSplit { .. }
                ));
                assert!(guard.is_current());
                self.0.fetch_add(1, Ordering::SeqCst);
                Err(ServiceError::WakeDispatchDeferred)
            }
        }

        let transport = Transport::default();
        let target = desktop_target(nelomai_contracts::RuntimeSlot::Latest, "0.5.1");
        let capability = OnceLock::new();
        let disabled = || KillSwitchAdmission {
            enabled: Ok(false),
            capability: &capability,
            target: &target,
        };
        let mut operation = NativeOperationState {
            observed_helper_stop: true,
            ..Default::default()
        };
        let error = operation
            .exchange_wake_mutation(
                &transport,
                Request::start(String::new()),
                WakeDispatchGuard::new(None, || true),
                true,
                disabled(),
            )
            .await;
        assert!(error.is_err());
        let deferred = operation
            .exchange_wake_mutation(
                &transport,
                Request::start(String::new()),
                WakeDispatchGuard::new(None, || false),
                false,
                disabled(),
            )
            .await
            .unwrap();
        let deferred: Response = serde_json::from_slice(&deferred).unwrap();
        assert_eq!(deferred.error_code.as_deref(), Some(WAKE_DISPATCH_DEFERRED));
        assert!(operation.observed_helper_stop);
        assert_eq!(transport.0.load(Ordering::SeqCst), 0);

        let refused = operation
            .exchange_wake_mutation(
                &transport,
                Request::start(String::new()),
                WakeDispatchGuard::new(None, || true),
                false,
                KillSwitchAdmission {
                    enabled: Ok(true),
                    capability: &OnceLock::from(false),
                    target: &target,
                },
            )
            .await
            .unwrap();
        let refused: Response = serde_json::from_slice(&refused).unwrap();
        assert_eq!(
            refused.error_code.as_deref(),
            Some("desktop_killswitch_unavailable")
        );
        assert!(operation.observed_helper_stop);
        assert_eq!(transport.0.load(Ordering::SeqCst), 0);

        for (request, start_blocked) in [
            (Request::update_blocked_split(Default::default()), true),
            (Request::update_blocked_split(Default::default()), false),
            (Request::update_live_split(Default::default()), true),
            (Request::update_live_split(Default::default()), false),
        ] {
            let result = operation
                .exchange_wake_mutation(
                    &transport,
                    request,
                    WakeDispatchGuard::new(None, || true),
                    start_blocked,
                    disabled(),
                )
                .await;
            assert_eq!(result.is_err(), start_blocked);
            assert!(operation.observed_helper_stop);
        }
        let deferred = operation
            .exchange_wake_mutation(
                &transport,
                Request::start(String::new()),
                WakeDispatchGuard::new(None, || true),
                false,
                disabled(),
            )
            .await
            .unwrap();
        let deferred: Response = serde_json::from_slice(&deferred).unwrap();
        assert_eq!(deferred.error_code.as_deref(), Some(WAKE_DISPATCH_DEFERRED));
        assert_eq!(transport.0.load(Ordering::SeqCst), 3);
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn busy_common_tunnel_operation_defers_stall_start_before_admission() {
        let operation = Arc::new(tokio::sync::Mutex::new(NativeOperationState::default()));
        let stop = stop_fixture(Arc::clone(&operation));
        let held = operation.lock().await;
        let body = stop
            .exchange_wake_mutation(
                Request::start(String::new()),
                WakeDispatchGuard::new(None, || true),
                || panic!("start must not pass a held native-operation gate"),
                &OnceLock::new(),
                &desktop_target(nelomai_contracts::RuntimeSlot::Latest, "0.5.1"),
            )
            .await
            .unwrap();
        let response: nelomai_unix_service::Response = serde_json::from_slice(&body).unwrap();
        assert_eq!(response.error_code.as_deref(), Some(WAKE_DISPATCH_DEFERRED));
        drop(held);
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn failed_relaunch_keeps_stop_receipt_sealed_against_late_logout() {
        let operation = Arc::new(tokio::sync::Mutex::new(NativeOperationState {
            broker_replaced: true,
            observed_helper_stop: true,
            exit_requested: false,
            ..Default::default()
        }));
        let stop = stop_fixture(operation.clone());
        assert!(matches!(
            stop.stop_local().await,
            Err(BrokerError::RecoveryRequired)
        ));
        assert!(
            operation.lock().await.observed_helper_stop,
            "installed receipt must survive Stop even when auto relaunch was not armed"
        );
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn completed_update_can_finish_after_native_eof_already_claimed_shutdown() {
        let operation = Arc::new(tokio::sync::Mutex::new(NativeOperationState {
            broker_replaced: true,
            observed_helper_stop: true,
            ..Default::default()
        }));
        let stop = stop_fixture(operation);
        assert!(stop.exit_owner.finish_on_native_eof());
        stop.stop_after_installation()
            .await
            .expect("verified update must finish despite earlier EOF ownership");
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn queued_engine_requests_never_reach_replacement_helper() {
        use std::sync::atomic::AtomicUsize;
        struct Transport(AtomicUsize);
        #[async_trait::async_trait]
        impl ServiceTransport for Transport {
            async fn exchange(
                &self,
                _: Request,
            ) -> Result<nelomai_unix_service::Response, nelomai_unix_service::ServiceError>
            {
                self.0.fetch_add(1, Ordering::SeqCst);
                Ok(nelomai_unix_service::Response::success(None))
            }
        }
        for request in [Request::stop(), Request::status(), Request::version()] {
            let transport = Arc::new(Transport(AtomicUsize::new(0)));
            let operation = Arc::new(tokio::sync::Mutex::new(NativeOperationState::default()));
            let mut installation = operation.lock().await;
            let queued = {
                let operation = operation.clone();
                let transport = transport.clone();
                tokio::spawn(async move {
                    operation
                        .lock()
                        .await
                        .exchange_request(&*transport, request)
                        .await
                })
            };
            tokio::task::yield_now().await;
            assert!(!queued.is_finished());
            installation.broker_replaced = true;
            drop(installation);
            assert!(
                queued.await.unwrap().is_err(),
                "old request must be rejected after replacement"
            );
            assert_eq!(transport.0.load(Ordering::SeqCst), 0);
        }
        let transport = Transport(AtomicUsize::new(0));
        NativeOperationState::default()
            .exchange_request(&transport, Request::status())
            .await
            .unwrap();
        assert_eq!(
            transport.0.load(Ordering::SeqCst),
            1,
            "ordinary helper requests remain available"
        );
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn queued_stop_cannot_invalidate_receipt_after_update_exit_is_requested() {
        let root = tempfile::tempdir().unwrap();
        let operation = Arc::new(tokio::sync::Mutex::new(NativeOperationState {
            observed_helper_stop: true,
            ..Default::default()
        }));
        let stop = Arc::new(NativeStop {
            child: Mutex::new(None),
            exit_owner: Default::default(),
            tunnel: Arc::new(nelomai_unix_service::UnixTunnelController::new(
                nelomai_unix_service::UnixSocketTransport::new(root.path().join("replaced.sock")),
            )),
            operation: operation.clone(),
            killswitch_preference: None,
        });
        let mut installation = operation.lock().await;
        let waiter = tokio::spawn(async move { stop.stop_local().await });
        tokio::task::yield_now().await;
        assert!(
            !waiter.is_finished(),
            "installer must retain native ordering"
        );
        installation.exit_requested = true;
        drop(installation);
        assert!(matches!(
            waiter.await.unwrap(),
            Err(BrokerError::RecoveryRequired)
        ));
        assert!(
            operation.lock().await.observed_helper_stop,
            "a late Stop must not erase the verified update stop receipt"
        );
    }

    #[tokio::test]
    async fn common_stop_receipt_and_queued_native_start_require_completed_native_operations() {
        #[cfg(target_os = "macos")]
        for fault in [
            "unbound",
            "pending",
            "scoped_error",
            "stale_scope",
            "final_error",
            "none",
            "cancel_waiter",
        ] {
            use nelomai_client_tunnel::redundancy::{
                protocol::Snapshot,
                session::{SessionPhase, SessionState},
                SessionScope, Slot,
            };
            use nelomai_contracts::{dispatcher as d, RuntimeSlot};
            use nelomai_unix_service::{Response, ServiceTunnelState};
            use std::{
                io::Write,
                os::unix::net::{UnixListener, UnixStream},
            };

            let root = tempfile::tempdir().unwrap();
            let paths = [
                root.path().join("lifecycle.sock"),
                root.path().join("private.sock"),
            ];
            let identity = d::EngineIdentity {
                slot: RuntimeSlot::Latest,
                runtime_version: "test".into(),
                runtime_contract_version: 1,
                container_version: "test".into(),
                manifest_sha256: "ab".repeat(32),
            };
            let scope = SessionScope {
                runtime: RuntimeSlot::Latest,
                runtime_generation: 10,
                session_id: "11111111-1111-4111-8111-111111111111".into(),
                connection_generation: 3,
            };
            let mut native = Snapshot {
                session: SessionState::new(scope, Slot::A, 1, 1).unwrap().snapshot(),
                leases: [None, None],
                current_leases: [None, None],
                primary_ready: false,
                standby_ready: false,
                standby_failed: false,
                stalled: false,
                cleanup_pending: false,
                retirement_pending: false,
                warm_stop_v1: false,
            };
            native.session.phase = SessionPhase::Stopped;
            let calls = Arc::new(Mutex::new(Vec::new()));
            let done = Arc::new(AtomicBool::new(false));
            let mut threads = Vec::new();
            let entered = Arc::new(tokio::sync::Notify::new());
            let release = Arc::new((Mutex::new(false), std::sync::Condvar::new()));
            for (index, path) in paths.iter().enumerate() {
                let listener = UnixListener::bind(path).unwrap();
                let calls = calls.clone();
                let done = done.clone();
                let identity = identity.clone();
                let native = native.clone();
                let entered = entered.clone();
                let release = release.clone();
                threads.push(std::thread::spawn(move || {
                    for stream in listener.incoming() {
                        if done.load(Ordering::Acquire) {
                            break;
                        }
                        let mut stream = stream.unwrap();
                        stream
                            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                            .unwrap();
                        let input = d::read_frame(&mut stream, d::MAX_ENGINE_FRAME).unwrap();
                        let value: serde_json::Value = serde_json::from_slice(
                            d::frame_body(&input, d::MAX_ENGINE_FRAME).unwrap(),
                        )
                        .unwrap();
                        let output = if index == 0 {
                            let label = value["command"].as_str().unwrap();
                            calls.lock().unwrap().push(format!("dispatcher:{label}"));
                            let reply = if label == "stop" && fault == "final_error" {
                                d::DispatcherResponse::failure()
                            } else {
                                d::DispatcherResponse::success(identity.clone(), label != "stop")
                            };
                            d::encode_frame(&reply).unwrap()
                        } else {
                            let label = value["request"]["action"]
                                .as_str()
                                .or_else(|| value["command"].as_str())
                                .unwrap();
                            calls.lock().unwrap().push(format!("engine:{label}"));
                            if label == "status" && fault == "cancel_waiter" {
                                entered.notify_one();
                                let (lock, wake) = &*release;
                                let guard = lock.lock().unwrap();
                                let _guard = wake
                                    .wait_timeout_while(
                                        guard,
                                        std::time::Duration::from_secs(3),
                                        |released| !*released,
                                    )
                                    .unwrap();
                            }
                            let mut reply = Response::success(Some(ServiceTunnelState::Stopped));
                            let mut snapshot = native.clone();
                            if label == "stop" {
                                if fault == "scoped_error" {
                                    reply = Response::failure("scoped_stop_failed");
                                } else if fault == "stale_scope" {
                                    snapshot.session.scope.connection_generation += 1;
                                } else if fault == "pending" {
                                    snapshot.cleanup_pending = true;
                                }
                            }
                            reply.redundancy = Some(snapshot);
                            nelomai_unix_service::encode_response(&reply).unwrap()
                        };
                        stream.write_all(&output).unwrap();
                    }
                }));
            }
            let binding = d::CommonEngineBinding::default();
            if fault != "unbound" {
                binding.bind(identity).unwrap();
            }
            let stop = Arc::new(NativeStop {
                child: Mutex::new(None),
                exit_owner: Default::default(),
                tunnel: Arc::new(nelomai_unix_service::UnixTunnelController::new(
                    nelomai_unix_service::UnixSocketTransport::with_dispatcher(
                        &paths[1], &paths[0],
                    )
                    .for_common(binding),
                )),
                operation: Arc::new(tokio::sync::Mutex::new(NativeOperationState {
                    observed_helper_stop: true,
                    ..Default::default()
                })),
                killswitch_preference: None,
            });
            let result = if fault == "cancel_waiter" {
                let worker = {
                    let stop = stop.clone();
                    tokio::spawn(async move { stop.stop_local().await })
                };
                tokio::time::timeout(std::time::Duration::from_secs(2), entered.notified())
                    .await
                    .unwrap();
                worker.abort();
                assert!(worker.await.unwrap_err().is_cancelled());
                assert!(
                    stop.operation.try_lock().is_err(),
                    "cancelled waiter must not release native ordering"
                );
                *release.0.lock().unwrap() = true;
                release.1.notify_all();
                let operation =
                    tokio::time::timeout(std::time::Duration::from_secs(2), stop.operation.lock())
                        .await
                        .unwrap();
                assert!(operation.observed_helper_stop);
                Ok(())
            } else {
                stop.stop_local().await
            };
            done.store(true, Ordering::Release);
            for path in paths {
                let _ = UnixStream::connect(path);
            }
            for thread in threads {
                thread.join().unwrap();
            }
            assert_eq!(
                result.is_ok(),
                matches!(fault, "none" | "cancel_waiter"),
                "{fault}"
            );
            assert_eq!(
                stop.operation.lock().await.observed_helper_stop,
                matches!(fault, "none" | "cancel_waiter"),
                "{fault}"
            );
            let mut expected = vec!["dispatcher:version", "engine:status"];
            if fault != "unbound" {
                expected.extend(["dispatcher:version", "engine:stop"]);
                if matches!(fault, "none" | "cancel_waiter") || fault == "final_error" {
                    expected.extend(["dispatcher:version", "dispatcher:stop"]);
                }
            }
            assert_eq!(*calls.lock().unwrap(), expected, "{fault}");
        }
        let operation = Arc::new(tokio::sync::Mutex::new(NativeOperationState::default()));
        let pending = Arc::new(AtomicBool::new(false));
        let inflight = operation.lock().await;
        assert!(inflight.check_start(false).is_ok());
        let queued = {
            let operation = operation.clone();
            let pending = pending.clone();
            tokio::spawn(async move {
                operation
                    .lock()
                    .await
                    .begin_start(pending.load(Ordering::Acquire))
            })
        };
        tokio::task::yield_now().await;
        pending.store(true, Ordering::Release);
        drop(inflight);
        assert!(
            queued.await.unwrap().is_err(),
            "a queued native Start must not use a pre-barrier decision"
        );
        assert!(operation.lock().await.check_start(true).is_err());
        let mut guard = operation.lock().await;
        guard.observed_helper_stop = true;
        assert!(guard.begin_start(true).is_err());
        assert!(
            guard.observed_helper_stop,
            "denied Start preserves quiescence"
        );
        guard.begin_start(false).unwrap();
        assert!(
            !guard.observed_helper_stop,
            "any admitted Start invalidates previous stop proof before native effects"
        );
    }
}
