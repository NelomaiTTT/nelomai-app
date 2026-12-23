use super::routes::WindowsRouteManager;
use super::{platform_error, wide};
use crate::redundancy::{
    execute_slot_primitive, slot_config_filename, slot_service_name, slot_service_spec,
    SlotServiceControl,
};
use crate::{
    manager_service_spec, pipe_security_descriptor, private_directory_security_descriptor,
    tunnel_service_spec, ServiceError, ServiceSpec, ServiceStartMode,
    AMNEZIAWG_TUNNEL_SERVICE_NAME, MANAGER_SERVICE_NAME, TUNNEL_SERVICE_NAME,
};
use nelomai_client_tunnel::TunnelTransport;
use nelomai_contracts::dispatcher::TunnelSlot;
use std::cell::{Cell, RefCell};
use std::env;
use std::ffi::OsString;
use std::fs;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use windows_service::service::{
    Service, ServiceAccess, ServiceAction, ServiceActionType, ServiceDependency,
    ServiceErrorControl, ServiceFailureActions, ServiceFailureResetPeriod, ServiceInfo,
    ServiceSidType, ServiceStartType, ServiceState, ServiceType,
};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Foundation::{
    ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_MARKED_FOR_DELETE,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    SetFileSecurityW, DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
};

const TUNNEL_CONFIG_FILE: &str = "nelomai.conf";
const DIAGNOSTIC_LOG_FILE: &str = "service-diagnostics.log";
const MAX_DIAGNOSTIC_LOG_SIZE: u64 = 64 * 1024;
const MANAGER_RECOVERY_TIMEOUT: Duration = Duration::from_secs(45);

#[derive(Debug, Clone)]
pub struct InstallOptions {
    pub owner_sid: String,
    pub installed_client_path: PathBuf,
}

/// Copy hooks receive only already signature/hash-verified source entries.
/// Prepare exact staging/final DLL exceptions before the first file write;
/// regular signed-copy validation and activation remain unchanged.
struct DefenderInstallIo<'a> {
    root: &'a Path,
    broker: &'a Path,
    stages: RefCell<Vec<PathBuf>>,
    finals: RefCell<Vec<PathBuf>>,
    published: Cell<bool>,
}
impl nelomai_contracts::dispatcher::InstallIo for DefenderInstallIo<'_> {
    fn copy(&self, source: &Path, destination: &Path) -> std::io::Result<()> {
        if let Some((stage, final_path)) =
            super::defender_layout::copy_exclusion_paths(self.root, destination)?
        {
            self.stages.borrow_mut().push(stage.clone());
            self.finals.borrow_mut().push(final_path.clone());
            for path in [&stage, &final_path] {
                if super::defender::managed_exclusion(self.broker, path, "add").is_err() {
                    // Defender may be disabled/not installed (another AV).
                    // No signature/hash checks are skipped on this path.
                    record_service_message("installer", "defender_exclusion_prepare_failed");
                }
            }
        }
        nelomai_contracts::dispatcher::RealInstallIo.copy(source, destination)
    }
    fn publish(&self, source: &Path, destination: &Path) -> std::io::Result<()> {
        nelomai_contracts::dispatcher::RealInstallIo.publish(source, destination)
    }
}
impl Drop for DefenderInstallIo<'_> {
    fn drop(&mut self) {
        let paths = self.stages.get_mut().iter().chain(
            self.finals
                .get_mut()
                .iter()
                .filter(|_| !self.published.get()),
        );
        for path in paths {
            if super::defender::managed_exclusion(self.broker, path, "remove").is_err() {
                record_service_message("installer", "defender_exclusion_cleanup_pending");
            }
        }
    }
}

pub fn install(options: InstallOptions) -> Result<(), ServiceError> {
    let executable =
        env::current_exe().map_err(|error| platform_error("resolve service executable", error))?;
    let installed_client_path =
        validate_install_location(&executable, &options.installed_client_path)?;
    // Task 9 installs the common container and its signed runtime tree together.
    // The elevated installer derives the source from that trusted container,
    // never from a runtime IPC request or an update-supplied verification key.
    let source = installed_client_path
        .parent()
        .ok_or(ServiceError::UnsafePath)?
        .join("runtime");
    let install_root = installation_directory()?;
    // Do not repair an existing recovery root's ACL before validating it.
    let _recovery_root = if install_root
        .join(nelomai_contracts::dispatcher::ACTIVE_ENGINE_NAME)
        .try_exists()
        .map_err(|error| platform_error("inspect recovery root", error))?
    {
        Some(
            super::member_files::pin_private_directory(&install_root)
                .map_err(|_| ServiceError::UnauthorizedClient)?,
        )
    } else {
        None
    };
    fs::create_dir_all(&install_root)
        .map_err(|error| platform_error("create privileged layout", error))?;
    apply_private_acl(&install_root)?;
    let installation = nelomai_contracts::dispatcher::Installation::production(&install_root)
        .map_err(|_| ServiceError::UnauthorizedClient)?;
    let previous =
        match fs::read_to_string(install_root.join(nelomai_contracts::dispatcher::POINTER_NAME)) {
            Ok(value) => Some(value),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => return Err(platform_error("read previous dispatcher pointer", error)),
        };
    if install_root
        .join(nelomai_contracts::dispatcher::ACTIVE_ENGINE_NAME)
        .try_exists()
        .map_err(|error| platform_error("inspect ordinary repair marker", error))?
    {
        recover_same_layout_via_manager(
            &installation,
            &source,
            &executable,
            &installed_client_path,
            &options.owner_sid,
        )?;
    }
    // Retain the registration across recovery/preflight failure. The prior
    // manager remains explicitly stopped and can be repaired/retried; only
    // activation below replaces its registration under the rollback path.
    // Resolve OLD layout only if a manager actually exists. After a successful
    // PREINSTALL cleanup the old broker has been replaced by the new UI and
    // its manager is absent; absence permits no SCM effect or identity fallback.
    stop_manager_for_recovery(
        || {
            installation
                .load()
                .map(|layout| recovery_dispatcher_payload(&layout))
                .map_err(|_| ServiceError::UnauthorizedClient)
        },
        false,
    )?;
    recover_stale_engine(
        &installation,
        crate::install_recovery::RecoveryExecutable::Installer {
            source: source.clone(),
        },
    )?;
    let operations = DefenderInstallIo {
        root: &install_root,
        broker: &installed_client_path,
        stages: RefCell::new(Vec::new()),
        finals: RefCell::new(Vec::new()),
        published: Cell::new(false),
    };
    let layout = installation
        .install(
            &source,
            &installed_client_path,
            &options.owner_sid,
            &operations,
        )
        .map_err(|_| ServiceError::Backend("dispatcher_install_preflight_failed; previous manager registration retained, stopped".into()))?;
    // Published generations stay recoverable on service activation rollback;
    // their exact owned exceptions are retained until full uninstall.
    operations.published.set(true);
    let activation = (|| {
        pipe_security_descriptor(&options.owner_sid)?;
        let root = state_directory()?;
        fs::create_dir_all(&root)
            .map_err(|error| platform_error("create service state directory", error))?;
        apply_private_acl(&root)?;
        let _ = fs::remove_file(root.join(DIAGNOSTIC_LOG_FILE));
        remove_service(MANAGER_SERVICE_NAME)?;
        let spec = manager_service_spec(&layout.dispatcher_path())?;
        let manager =
            service_manager(ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE)?;
        let service = create_service(&manager, &spec)?;
        service
            .set_description("Controls Nelomai WireGuard tunnels for the installed desktop client.")
            .map_err(|error| platform_error("set manager service description", error))?;
        configure_manager_recovery(&service)?;
        service
            .start(&[] as &[&str])
            .map_err(|error| platform_error("start manager service", error))?;
        wait_until_running(&service)
    })();
    if let Err(error) = activation {
        remove_service(MANAGER_SERVICE_NAME)?;
        let published = layout
            .directory
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or(ServiceError::UnsafePath)?;
        installation
            .rollback_activation(published, previous.as_deref())
            .map_err(|_| ServiceError::Backend("dispatcher_activation_rollback_failed".into()))?;
        if let Some(previous) = previous {
            let executable = install_root
                .join("releases")
                .join(previous)
                .join("dispatcher/1/nelomai-windows-service.exe");
            let spec = manager_service_spec(&executable)?;
            let manager = service_manager(
                ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
            )?;
            let service = create_service(&manager, &spec)?;
            configure_manager_recovery(&service)?;
            service.start(&[] as &[&str]).map_err(|failure| {
                platform_error("restore previous dispatcher service", failure)
            })?;
            wait_until_running(&service)?;
        }
        return Err(error);
    }
    Ok(())
}

fn configure_manager_recovery(service: &Service) -> Result<(), ServiceError> {
    // Modern SCM defaults to 10s. Leave room for the manager's bounded 40s
    // cleanup watchdog before Windows terminates it during preshutdown.
    service
        .set_preshutdown_timeout(MANAGER_RECOVERY_TIMEOUT)
        .map_err(|error| platform_error("configure manager preshutdown timeout", error))?;
    service
        .update_failure_actions(ServiceFailureActions {
            reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(24 * 60 * 60)),
            reboot_msg: None,
            command: None,
            actions: Some(vec![
                ServiceAction {
                    action_type: ServiceActionType::Restart,
                    delay: Duration::from_secs(1),
                },
                ServiceAction {
                    action_type: ServiceActionType::Restart,
                    delay: Duration::from_secs(5),
                },
                ServiceAction {
                    action_type: ServiceActionType::Restart,
                    delay: Duration::from_secs(30),
                },
                ServiceAction {
                    action_type: ServiceActionType::None,
                    delay: Duration::default(),
                },
            ]),
        })
        .map_err(|error| platform_error("configure manager service recovery", error))?;
    service
        .set_failure_actions_on_non_crash_failures(true)
        .map_err(|error| platform_error("enable manager service recovery", error))
}

pub fn uninstall() -> Result<(), ServiceError> {
    let executable = fs::canonicalize(
        env::current_exe()
            .map_err(|error| platform_error("resolve uninstall executable", error))?,
    )
    .map_err(|error| platform_error("verify uninstall executable path", error))?;
    let source = executable
        .parent()
        .ok_or(ServiceError::UnsafePath)?
        .join("runtime");
    uninstall_with_role(crate::install_recovery::RecoveryExecutable::Installer { source })
}

/// Dedicated role: never inferred by filename, cancellation or failed auth.
pub fn uninstall_staged() -> Result<(), ServiceError> {
    uninstall_with_role(crate::install_recovery::RecoveryExecutable::StagedInstaller)
}

/// The NSIS temporary process verifies/copies DATA only. Its protected child
/// authenticates the cleanup-only role; no DLL/service/route/journal IO here.
pub fn uninstall_from_bundle(manifest: &Path, signature: &Path) -> Result<(), ServiceError> {
    use nelomai_contracts::dispatcher as d;
    let root = installation_directory()?;
    let installation =
        d::Installation::production(&root).map_err(|_| ServiceError::UnauthorizedClient)?;
    let executable = fs::canonicalize(env::current_exe().map_err(|_| ServiceError::UnsafePath)?)
        .map_err(|_| ServiceError::UnsafePath)?;
    let payload = installation
        .update_helper_payload(
            &d::read_bounded(manifest, 1024 * 1024)
                .map_err(|_| ServiceError::UnauthorizedClient)?,
            &d::read_bounded(signature, 64).map_err(|_| ServiceError::UnauthorizedClient)?,
            &executable,
        )
        .map_err(|_| ServiceError::UnauthorizedClient)?;
    let parent = super::member_files::pin_private_directory(&root)
        .map_err(|_| ServiceError::UnauthorizedClient)?;
    let staging_root = root.join("update-recovery");
    let staging_parent = if staging_root
        .try_exists()
        .map_err(|_| ServiceError::UnsafePath)?
    {
        super::member_files::pin_private_directory(&staging_root)
    } else {
        super::member_files::create_private_child(&parent, &staging_root)
    }
    .map_err(|_| ServiceError::UnauthorizedClient)?;
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| ServiceError::UnsafePath)?
        .as_nanos();
    let stage = staging_root.join(format!("stage-{:08x}{nonce:032x}", std::process::id()));
    let stage_pin = super::member_files::create_private_child(&staging_parent, &stage)
        .map_err(|_| ServiceError::UnauthorizedClient)?;
    let child_executable = payload
        .write_stage(&stage)
        .map_err(|_| ServiceError::UnsafePath)?;
    let child_pin = super::member_files::pin_runtime_payload(
        &child_executable,
        fs::metadata(&child_executable)
            .map_err(|_| ServiceError::UnsafePath)?
            .len(),
        &d::file_digest(&child_executable).map_err(|_| ServiceError::UnsafePath)?,
    )
    .map_err(|_| ServiceError::UnauthorizedClient)?;
    installation
        .load_staged_installer_recovery(
            &fs::canonicalize(&child_executable).map_err(|_| ServiceError::UnsafePath)?,
            nelomai_contracts::RuntimeSlot::Latest,
        )
        .map_err(|_| ServiceError::UnauthorizedClient)?;
    parent
        .verify()
        .map_err(|_| ServiceError::UnauthorizedClient)?;
    staging_parent
        .verify()
        .map_err(|_| ServiceError::UnauthorizedClient)?;
    stage_pin
        .verify()
        .map_err(|_| ServiceError::UnauthorizedClient)?;
    child_pin
        .verify()
        .map_err(|_| ServiceError::UnauthorizedClient)?;
    // Retain the exact new child process. A timeout kills only this child and
    // preserves stage/old journals; never retries or adopts another process.
    let mut child = std::process::Command::new(&child_executable)
        .arg("uninstall-staged")
        .current_dir(&stage)
        .spawn()
        .map_err(|error| platform_error("launch protected update helper", error))?;
    let deadline = Instant::now() + Duration::from_secs(60);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(100)),
            Ok(None) | Err(_) => {
                let _ = child.kill();
                // No unbounded wait after a failed/slow termination. Unknown
                // child rundown remains an error, never cleanup acceptance.
                let rundown = Instant::now() + Duration::from_secs(2);
                while Instant::now() < rundown {
                    if matches!(child.try_wait(), Ok(Some(_))) {
                        break;
                    }
                    thread::sleep(Duration::from_millis(50));
                }
                return Err(ServiceError::Backend("update_helper_pending".into()));
            }
        }
    };
    parent
        .verify()
        .map_err(|_| ServiceError::UnauthorizedClient)?;
    stage_pin
        .verify()
        .map_err(|_| ServiceError::UnauthorizedClient)?;
    child_pin
        .verify()
        .map_err(|_| ServiceError::UnauthorizedClient)?;
    if !status.success() {
        return Err(ServiceError::Backend("update_helper_pending".into()));
    }
    Ok(())
}

fn uninstall_with_role(
    execution: crate::install_recovery::RecoveryExecutable,
) -> Result<(), ServiceError> {
    let preserve_update_records = matches!(
        execution,
        crate::install_recovery::RecoveryExecutable::StagedInstaller
    );
    let install_root = installation_directory()?;
    let pinned = super::member_files::pin_private_directory(&install_root)
        .map_err(|_| ServiceError::UnauthorizedClient)?;
    let installation = nelomai_contracts::dispatcher::Installation::production(&install_root)
        .map_err(|_| ServiceError::UnauthorizedClient)?;
    let executable = fs::canonicalize(env::current_exe().map_err(|_| ServiceError::UnsafePath)?)
        .map_err(|_| ServiceError::UnsafePath)?;
    // Authenticate the child and FULL old layout before the first SCM effect,
    // even when no stale active marker remains.
    let old_layout = execution
        .load(
            &installation,
            &executable,
            nelomai_contracts::RuntimeSlot::Latest,
        )
        .map_err(|_| ServiceError::UnauthorizedClient)?;
    let executable_pin = super::member_files::pin_runtime_payload(
        &executable,
        fs::metadata(&executable)
            .map_err(|_| ServiceError::UnsafePath)?
            .len(),
        &nelomai_contracts::dispatcher::file_digest(&executable)
            .map_err(|_| ServiceError::UnsafePath)?,
    )
    .map_err(|_| ServiceError::UnauthorizedClient)?;
    pinned
        .verify()
        .map_err(|_| ServiceError::UnauthorizedClient)?;
    executable_pin
        .verify()
        .map_err(|_| ServiceError::UnauthorizedClient)?;
    let rechecked = execution
        .load(
            &installation,
            &executable,
            nelomai_contracts::RuntimeSlot::Latest,
        )
        .map_err(|_| ServiceError::UnauthorizedClient)?;
    if rechecked.identity != old_layout.identity
        || rechecked.directory != old_layout.directory
        || rechecked.broker != old_layout.broker
    {
        return Err(ServiceError::UnauthorizedClient);
    }
    stop_manager_for_recovery(|| Ok(recovery_dispatcher_payload(&old_layout)), false)?;
    recover_stale_engine(&installation, execution)?;
    stop_manager_for_recovery(|| Ok(recovery_dispatcher_payload(&old_layout)), true)?;
    remove_all_owned_tunnel_services()?;
    WindowsRouteManager::new()?.cleanup()?;
    // Both authenticated installer roles own local teardown. Release the
    // static policy before removing the protected owner or installing a new one.
    super::killswitch::release().map_err(super::killswitch::service_error)?;
    let root = state_directory()?;
    // Updating must retain the old authenticated journals/completed records.
    // Only an explicit full uninstall retains the pre-existing state removal.
    if !preserve_update_records && root.exists() {
        fs::remove_dir_all(&root)
            .map_err(|error| platform_error("remove service state directory", error))?;
    }
    Ok(())
}

fn recover_stale_engine(
    installation: &nelomai_contracts::dispatcher::Installation,
    execution: crate::install_recovery::RecoveryExecutable,
) -> Result<(), ServiceError> {
    use nelomai_contracts::dispatcher as d;
    if !installation
        .root
        .join(d::ACTIVE_ENGINE_NAME)
        .try_exists()
        .map_err(|error| platform_error("inspect engine recovery marker", error))?
    {
        return Ok(());
    }
    // The same bounded process watchdog used by dispatcher exchanges prevents
    // stalled native cleanup from stranding an installer. Failure preserves the
    // marker and journals; no retry, engine launch, or installation bypass.
    let watchdog = super::service::RequestWatchdog::arm()?;
    let result = (|| {
        let pinned = super::member_files::pin_private_directory(&installation.root)
            .map_err(|_| d::blocked())?;
        let _marker = super::member_files::pin_recovery_marker(
            &installation.root.join(d::ACTIVE_ENGINE_NAME),
        )
        .map_err(|_| d::blocked())?;
        crate::install_recovery::recover_with_owner(installation, |layout, owner| {
            use crate::member_actor::PairFactory;
            pinned.verify().map_err(|_| d::blocked())?;
            let engine = layout.engine_path();
            // Existing scoped cleanup validates durable owner identities,
            // interface proofs, ACLs, routes, DNS and WFP before retirement.
            let mut pair = super::member_pair::NativePairFactory::from_installer_cleanup(
                &installation.root,
                layout.identity.clone(),
                &engine,
                owner,
                execution.clone(),
            )?
            .into_worker_factory();
            super::member_session::prepare_worker_for_slot(layout.identity.slot)?;
            pair.recover(layout.identity.slot)
                .map_err(|_| d::blocked())?;
            cleanup_legacy_services(&engine).map_err(|_| d::blocked())?;
            WindowsRouteManager::new()
                .and_then(|mut routes| routes.cleanup())
                .map_err(|_| d::blocked())?;
            pinned.verify().map_err(|_| d::blocked())
        })
    })();
    watchdog.complete();
    result.map_err(|_| ServiceError::Backend("dispatcher_recovery_pending".into()))
}

/// The colocated installer remains unable to perform worker cleanup. Its
/// same-layout repair starts the signed, precisely owned installed dispatcher,
/// which already has the supported Engine recovery path, then stops it cleanly.
fn recover_same_layout_via_manager(
    installation: &nelomai_contracts::dispatcher::Installation,
    source: &Path,
    executable: &Path,
    broker: &Path,
    owner: &str,
) -> Result<(), ServiceError> {
    use nelomai_contracts::dispatcher as d;
    let executable = fs::canonicalize(executable)
        .map_err(|error| platform_error("resolve ordinary repair helper", error))?;
    // Protect the actual incoming helper/manifest and old broker against
    // replacement across every authentication and SCM edge. Full signed trees
    // are independently authenticated by the portable routing helper below.
    let incoming = super::member_files::pin_installed_files(&[
        (executable.clone(), None),
        (source.join(d::MANIFEST_NAME), None),
        (source.join(d::SIGNATURE_NAME), Some(64)),
        (broker.to_owned(), None),
    ])
    .map_err(|_| ServiceError::UnauthorizedClient)?;
    crate::install_recovery::recover_same_layout_with_manager(
        installation,
        source,
        &executable,
        broker,
        owner,
        |layout| {
            incoming.verify().map_err(|_| d::blocked())?;
            manager_for_recovery(
                || Ok(recovery_dispatcher_payload(layout)),
                ManagerRecovery::Start,
            )
            .map_err(|_| d::blocked())?;
            incoming.verify().map_err(|_| d::blocked())
        },
        |layout| {
            incoming.verify().map_err(|_| d::blocked())?;
            stop_manager_for_recovery(|| Ok(recovery_dispatcher_payload(layout)), false)
                .map_err(|_| d::blocked())?;
            incoming.verify().map_err(|_| d::blocked())
        },
    )
    .map_err(|_| ServiceError::Backend("dispatcher_recovery_pending".into()))
}

fn recovery_dispatcher_payload(
    layout: &nelomai_contracts::dispatcher::VerifiedLayout,
) -> (PathBuf, u64, String) {
    let (size, hash) = layout.dispatcher_payload_identity();
    (layout.dispatcher_path(), size, hash.to_owned())
}

fn stop_manager_for_recovery(
    expected: impl FnOnce() -> Result<(PathBuf, u64, String), ServiceError>,
    delete: bool,
) -> Result<(), ServiceError> {
    manager_for_recovery(
        expected,
        if delete {
            ManagerRecovery::Delete
        } else {
            ManagerRecovery::Stop
        },
    )
}

#[derive(Clone, Copy)]
enum ManagerRecovery {
    Start,
    Stop,
    Delete,
}

fn manager_for_recovery(
    expected: impl FnOnce() -> Result<(PathBuf, u64, String), ServiceError>,
    action: ManagerRecovery,
) -> Result<(), ServiceError> {
    let manager = service_manager(ServiceManagerAccess::CONNECT)?;
    let service = match manager.open_service(
        MANAGER_SERVICE_NAME,
        ServiceAccess::QUERY_STATUS
            | ServiceAccess::QUERY_CONFIG
            | match action {
                ManagerRecovery::Start => ServiceAccess::START,
                ManagerRecovery::Stop => ServiceAccess::STOP,
                ManagerRecovery::Delete => ServiceAccess::STOP | ServiceAccess::DELETE,
            },
    ) {
        Ok(service) => service,
        Err(windows_service::Error::Winapi(error))
            if error.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32)
                && !matches!(action, ManagerRecovery::Start) =>
        {
            return Ok(())
        }
        Err(error) => return Err(platform_error("open manager for recovery", error)),
    };
    let (expected, size, hash) = expected()?;
    // The expected hash comes from the independently verified signed OLD
    // layout. Hold its exact private file/ancestry across every SCM effect;
    // never learn an authorization digest from current untrusted file bytes.
    let native_expected: PathBuf = expected.components().collect();
    let payload = super::member_files::pin_runtime_payload(&native_expected, size, &hash)
        .map_err(|_| ServiceError::UnauthorizedClient)?;
    let verify = || -> Result<(), ServiceError> {
        payload
            .verify()
            .map_err(|_| ServiceError::UnauthorizedClient)?;
        let actual = service
            .query_config()
            .map_err(|error| platform_error("inspect manager recovery configuration", error))?;
        crate::install_recovery::require_owned_manager_command(
            &super::member_owner::command_arguments(actual.executable_path.as_os_str())
                .map_err(|_| ServiceError::UnauthorizedClient)?,
            Some(&expected),
            actual.service_type == ServiceType::OWN_PROCESS,
            actual.account_name.as_deref(),
        )
        .map_err(|_| ServiceError::UnauthorizedClient)?;
        payload
            .verify()
            .map_err(|_| ServiceError::UnauthorizedClient)
    };
    verify()?;
    // One absolute SCM phase deadline includes the action and all status polls.
    // Ordinary tunnel-service waits retain their separate, shorter budget.
    let deadline = Instant::now() + MANAGER_RECOVERY_TIMEOUT;
    let status = service
        .query_status()
        .map_err(|error| platform_error("inspect manager for recovery", error))?;
    match action {
        ManagerRecovery::Start => {
            if status.current_state == ServiceState::Stopped {
                service
                    .start(&[] as &[&str])
                    .map_err(|error| platform_error("start owned recovery manager", error))?;
            }
            wait_until_running_until(&service, deadline)?;
        }
        ManagerRecovery::Stop | ManagerRecovery::Delete => {
            if status.current_state != ServiceState::Stopped {
                let _ = service.stop();
                wait_until_stopped_until(&service, deadline)?;
            }
        }
    }
    verify()?;
    if matches!(action, ManagerRecovery::Delete) {
        service
            .delete()
            .map_err(|error| platform_error("delete owned manager", error))?;
        drop(service);
        let deadline = Instant::now() + Duration::from_secs(15);
        while Instant::now() < deadline {
            match manager.open_service(MANAGER_SERVICE_NAME, ServiceAccess::QUERY_STATUS) {
                Err(windows_service::Error::Winapi(error))
                    if error.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32) =>
                {
                    return Ok(())
                }
                Err(windows_service::Error::Winapi(error))
                    if error.raw_os_error() == Some(ERROR_SERVICE_MARKED_FOR_DELETE as i32) => {}
                Ok(service) => drop(service),
                Err(error) => return Err(platform_error("verify owned manager deletion", error)),
            }
            thread::sleep(Duration::from_millis(100));
        }
        return Err(ServiceError::Backend("owned_manager_delete_pending".into()));
    }
    Ok(())
}

/// Recovery has an exact verified old engine identity, so a matching service
/// name alone is insufficient authority to stop/delete an ordinary tunnel.
fn cleanup_legacy_services(engine: &Path) -> Result<(), ServiceError> {
    let manager = service_manager(ServiceManagerAccess::CONNECT)?;
    let configuration = tunnel_config_path()?;
    for transport in [TunnelTransport::WireGuard, TunnelTransport::AmneziaWg3] {
        let spec = tunnel_service_spec(engine, &configuration, transport)?;
        let service = match manager.open_service(
            &spec.name,
            ServiceAccess::QUERY_STATUS
                | ServiceAccess::QUERY_CONFIG
                | ServiceAccess::STOP
                | ServiceAccess::DELETE,
        ) {
            Ok(service) => service,
            Err(windows_service::Error::Winapi(error))
                if error.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32) =>
            {
                continue
            }
            Err(error) => return Err(platform_error("open owned recovery service", error)),
        };
        let actual = service
            .query_config()
            .map_err(|error| platform_error("inspect recovery service", error))?;
        let mut expected = vec![engine.as_os_str().to_owned()];
        expected.extend(spec.arguments.iter().map(OsString::from));
        if super::member_owner::command_arguments(actual.executable_path.as_os_str())
            .map_err(|_| ServiceError::UnauthorizedClient)?
            != expected
            || actual.service_type != ServiceType::OWN_PROCESS
            || actual.account_name.as_deref() != Some(std::ffi::OsStr::new("LocalSystem"))
        {
            return Err(ServiceError::UnauthorizedClient);
        }
        let status = service
            .query_status()
            .map_err(|error| platform_error("inspect recovery service state", error))?;
        if status.current_state != ServiceState::Stopped {
            service
                .stop()
                .map_err(|error| platform_error("stop owned recovery service", error))?;
            wait_until_stopped(&service)?;
        }
        service
            .delete()
            .map_err(|error| platform_error("delete owned recovery service", error))?;
    }
    Ok(())
}

pub(crate) fn tunnel_config_path() -> Result<PathBuf, ServiceError> {
    Ok(state_directory()?.join(TUNNEL_CONFIG_FILE))
}

pub(crate) fn slot_config_path(slot: TunnelSlot) -> Result<PathBuf, ServiceError> {
    Ok(state_directory()?.join(slot_config_filename(slot)))
}

pub(crate) fn record_service_diagnostic(context: &str, error: &ServiceError) {
    match error {
        ServiceError::BrokerRejected(reason) => {
            record_service_message(context, &format!("broker rejected: {}", reason.code()))
        }
        _ => record_service_message(context, &error.to_string()),
    }
}

pub(crate) fn read_service_diagnostics() -> Result<String, ServiceError> {
    let path = state_directory()?.join(DIAGNOSTIC_LOG_FILE);
    match fs::read_to_string(path) {
        Ok(value) => Ok(value.trim_start_matches('\u{feff}').to_string()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(error) => Err(platform_error("read service diagnostics", error)),
    }
}

pub(crate) fn record_service_message(context: &str, message: &str) {
    record_service_message_at(context, message, diagnostic_timestamp());
}

fn diagnostic_timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub(crate) fn record_service_message_at(context: &str, message: &str, timestamp: u64) {
    let Ok(root) = state_directory() else {
        return;
    };
    append_service_message(&root, context, message, timestamp);
}

fn append_service_message(root: &Path, context: &str, message: &str, timestamp: u64) {
    let path = root.join(DIAGNOSTIC_LOG_FILE);
    let truncate = fs::metadata(&path)
        .map(|metadata| metadata.len() >= MAX_DIAGNOSTIC_LOG_SIZE)
        .unwrap_or(false);
    let write_bom = truncate || !path.exists();
    let Ok(mut log) = OpenOptions::new()
        .create(true)
        .write(true)
        .append(!truncate)
        .truncate(truncate)
        .open(path)
    else {
        return;
    };
    let message = message.replace(['\r', '\n'], " ");
    // Keep an individual record together when the manager and engine both
    // append to the protected journal.
    let bom = if write_bom { "\u{feff}" } else { "" };
    let line = format!("{bom}{timestamp} {context}: {message}\n");
    let _ = log.write_all(line.as_bytes());
}

pub(crate) fn create_or_replace_tunnel_service(
    executable: &Path,
    configuration: &Path,
    transport: TunnelTransport,
) -> Result<Service, ServiceError> {
    remove_tunnel_service()?;
    let spec = tunnel_service_spec(executable, configuration, transport)?;
    let manager =
        service_manager(ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE)?;
    let service = create_service(&manager, &spec)?;
    service
        .set_config_service_sid_info(ServiceSidType::Unrestricted)
        .map_err(|error| platform_error("set WireGuard service SID", error))?;
    Ok(service)
}

pub(crate) fn engine_primitive(
    action: nelomai_contracts::dispatcher::EnginePrimitive,
    engine: &Path,
) -> std::io::Result<()> {
    use nelomai_contracts::dispatcher::EnginePrimitive;
    if execute_slot_primitive(&mut NativeSlotServices { engine }, action)
        .map_err(|_| nelomai_contracts::dispatcher::blocked())?
    {
        return Ok(());
    }
    let result = (|| match action {
        EnginePrimitive::StartWireguard | EnginePrimitive::StartAmneziawg => {
            let transport = if matches!(action, EnginePrimitive::StartWireguard) {
                TunnelTransport::WireGuard
            } else {
                TunnelTransport::AmneziaWg3
            };
            let service =
                create_or_replace_tunnel_service(engine, &tunnel_config_path()?, transport)?;
            service
                .start(&[] as &[&str])
                .map_err(|error| platform_error("start versioned tunnel", error))?;
            wait_for_tunnel(&service, Instant::now() + crate::SCM_START_TIMEOUT)
        }
        EnginePrimitive::StopServices => remove_all_owned_tunnel_services(),
        EnginePrimitive::RebindService => {
            let service = open_tunnel_service()?.ok_or(ServiceError::InvalidRequest)?;
            let deadline = Instant::now() + Duration::from_secs(3);
            service
                .stop()
                .map_err(|error| platform_error("stop tunnel for rebind", error))?;
            wait_until_stopped_until(&service, deadline)?;
            service
                .start(&[] as &[&str])
                .map_err(|error| platform_error("restart tunnel for rebind", error))?;
            wait_for_tunnel(&service, deadline)
        }
        _ => Err(ServiceError::InvalidRequest),
    })();
    result.map_err(|_| nelomai_contracts::dispatcher::blocked())
}

struct NativeSlotServices<'a> {
    engine: &'a Path,
}

impl SlotServiceControl for NativeSlotServices<'_> {
    type Error = ServiceError;

    fn stop(&mut self, slot: TunnelSlot, transport: TunnelTransport) -> Result<(), ServiceError> {
        remove_service(slot_service_name(slot, transport))
    }

    fn start(&mut self, slot: TunnelSlot, transport: TunnelTransport) -> Result<(), ServiceError> {
        let service = create_fresh_slot_service(self.engine, slot, transport)?;
        finish_created_slot_service(&service)
    }

    fn rebind(&mut self, slot: TunnelSlot, transport: TunnelTransport) -> Result<(), ServiceError> {
        let manager = service_manager(ServiceManagerAccess::CONNECT)?;
        let service = manager
            .open_service(
                slot_service_name(slot, transport),
                ServiceAccess::QUERY_STATUS | ServiceAccess::START | ServiceAccess::STOP,
            )
            .map_err(|error| platform_error("open slot for rebind", error))?;
        let deadline = Instant::now() + Duration::from_secs(3);
        service
            .stop()
            .map_err(|error| platform_error("stop slot for rebind", error))?;
        wait_until_stopped_until(&service, deadline)?;
        service
            .start(&[] as &[&str])
            .map_err(|error| platform_error("restart slot", error))?;
        wait_for_tunnel(&service, deadline)
    }
}

/// Returns the actual NEW CreateService handle before SID/start/wait or any
/// post-create fallible work. The scoped owner stores it immediately; failures
/// leave Prepared/native cleanup obligations, never implicit stop or deletion.
pub(super) fn create_fresh_slot_service(
    engine: &Path,
    slot: TunnelSlot,
    transport: TunnelTransport,
) -> Result<Service, ServiceError> {
    // Never replace/adopt either transport by name. The scoped owner has
    // already journaled Prepared; CreateService also refuses a raced name.
    for candidate in [TunnelTransport::WireGuard, TunnelTransport::AmneziaWg3] {
        if open_slot_service(slot, candidate, ServiceAccess::QUERY_STATUS)?.is_some() {
            return Err(ServiceError::InvalidRequest);
        }
    }
    let path = slot_config_path(slot)?;
    let metadata = fs::symlink_metadata(&path)
        .map_err(|error| platform_error("inspect slot configuration", error))?;
    if !metadata.is_file()
        || metadata.file_type().is_symlink()
        || metadata.len() > crate::MAX_FRAME_SIZE as u64
    {
        return Err(ServiceError::UnsafePath);
    }
    let configuration = zeroize::Zeroizing::new(
        fs::read_to_string(&path)
            .map_err(|error| platform_error("read slot configuration", error))?,
    );
    if crate::redundancy::slot_configuration(&configuration)?.as_str() != configuration.as_str()
        || nelomai_client_tunnel::detect_configuration_transport(&configuration) != transport
    {
        return Err(ServiceError::InvalidRequest);
    }
    let spec = slot_service_spec(engine, &path, slot, transport)?;
    let manager =
        service_manager(ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE)?;
    // Keep QUERY_CONFIG local to fresh slot creation. Ordinary/global
    // service creation and teardown retain their existing access/behavior.
    let info = ServiceInfo {
        name: OsString::from(&spec.name),
        display_name: OsString::from(&spec.display_name),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::OnDemand,
        error_control: ServiceErrorControl::Normal,
        executable_path: spec.executable_path,
        launch_arguments: spec.arguments.iter().map(OsString::from).collect(),
        dependencies: spec
            .dependencies
            .iter()
            .map(|dependency| ServiceDependency::Service(OsString::from(dependency)))
            .collect(),
        account_name: None,
        account_password: None,
    };
    manager
        .create_service(
            &info,
            ServiceAccess::QUERY_CONFIG
                | ServiceAccess::QUERY_STATUS
                | ServiceAccess::START
                | ServiceAccess::STOP
                | ServiceAccess::DELETE
                | ServiceAccess::CHANGE_CONFIG,
        )
        .map_err(|error| platform_error("create Windows service", error))
}

pub(super) fn finish_created_slot_service(service: &Service) -> Result<(), ServiceError> {
    service
        .set_config_service_sid_info(ServiceSidType::Unrestricted)
        .map_err(|error| platform_error("set slot service SID", error))?;
    service
        .start(&[] as &[&str])
        .map_err(|error| platform_error("start slot service", error))?;
    wait_for_tunnel(service, Instant::now() + crate::SCM_START_TIMEOUT)
}

pub(crate) fn installation_directory() -> Result<PathBuf, ServiceError> {
    let program_files = env::var_os("ProgramFiles").ok_or(ServiceError::UnsafePath)?;
    Ok(PathBuf::from(program_files)
        .join("Nelomai")
        .join("privileged"))
}

pub(super) fn open_slot_service(
    slot: TunnelSlot,
    transport: TunnelTransport,
    access: ServiceAccess,
) -> Result<Option<Service>, ServiceError> {
    let manager = service_manager(ServiceManagerAccess::CONNECT)?;
    match manager.open_service(slot_service_name(slot, transport), access) {
        Ok(service) => Ok(Some(service)),
        Err(windows_service::Error::Winapi(error))
            if error.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32) =>
        {
            Ok(None)
        }
        Err(_) => Err(ServiceError::Backend(
            "member_owner_native_unavailable".into(),
        )),
    }
}

pub(crate) fn open_tunnel_service() -> Result<Option<Service>, ServiceError> {
    let manager = service_manager(ServiceManagerAccess::CONNECT)?;
    let mut active = None;
    for name in [TUNNEL_SERVICE_NAME, AMNEZIAWG_TUNNEL_SERVICE_NAME] {
        match manager.open_service(
            name,
            ServiceAccess::QUERY_STATUS
                | ServiceAccess::START
                | ServiceAccess::STOP
                | ServiceAccess::DELETE,
        ) {
            Ok(service) if active.is_none() => active = Some(service),
            Ok(_) => {
                return Err(ServiceError::Backend(
                    "multiple_tunnel_services_detected".to_string(),
                ));
            }
            Err(windows_service::Error::Winapi(error))
                if error.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32) => {}
            Err(error) => return Err(platform_error("open tunnel service", error)),
        }
    }
    Ok(active)
}

pub(crate) fn remove_tunnel_service() -> Result<(), ServiceError> {
    let mut first_error = None;
    for name in [TUNNEL_SERVICE_NAME, AMNEZIAWG_TUNNEL_SERVICE_NAME] {
        if let Err(error) = remove_service(name) {
            first_error.get_or_insert(error);
        }
    }
    first_error.map_or(Ok(()), Err)
}

fn managed_tunnel_service_names() -> [&'static str; 6] {
    [
        TUNNEL_SERVICE_NAME,
        AMNEZIAWG_TUNNEL_SERVICE_NAME,
        slot_service_name(TunnelSlot::A, TunnelTransport::WireGuard),
        slot_service_name(TunnelSlot::A, TunnelTransport::AmneziaWg3),
        slot_service_name(TunnelSlot::B, TunnelTransport::WireGuard),
        slot_service_name(TunnelSlot::B, TunnelTransport::AmneziaWg3),
    ]
}

fn remove_all_owned_tunnel_services() -> Result<(), ServiceError> {
    let mut first_error = None;
    for name in managed_tunnel_service_names() {
        if let Err(error) = remove_service(name) {
            first_error.get_or_insert(error);
        }
    }
    first_error.map_or(Ok(()), Err)
}

pub(super) fn verify_all_tunnel_services_stopped() -> Result<(), ServiceError> {
    let manager = service_manager(ServiceManagerAccess::CONNECT)?;
    for name in managed_tunnel_service_names() {
        let service = match manager.open_service(name, ServiceAccess::QUERY_STATUS) {
            Ok(service) => service,
            Err(windows_service::Error::Winapi(error))
                if error.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32) =>
            {
                continue;
            }
            Err(error) => return Err(platform_error("open tunnel for stopped readback", error)),
        };
        let status = service
            .query_status()
            .map_err(|error| platform_error("read stopped tunnel state", error))?;
        if status.current_state != ServiceState::Stopped {
            return Err(ServiceError::Backend(
                "desktop_killswitch_unconfirmed".into(),
            ));
        }
    }
    Ok(())
}

fn create_service(manager: &ServiceManager, spec: &ServiceSpec) -> Result<Service, ServiceError> {
    let service_info = ServiceInfo {
        name: OsString::from(&spec.name),
        display_name: OsString::from(&spec.display_name),
        service_type: ServiceType::OWN_PROCESS,
        start_type: match spec.start_mode {
            ServiceStartMode::Automatic => ServiceStartType::AutoStart,
            ServiceStartMode::OnDemand => ServiceStartType::OnDemand,
        },
        error_control: ServiceErrorControl::Normal,
        executable_path: spec.executable_path.clone(),
        launch_arguments: spec.arguments.iter().map(OsString::from).collect(),
        dependencies: spec
            .dependencies
            .iter()
            .map(|dependency| ServiceDependency::Service(OsString::from(dependency)))
            .collect(),
        account_name: None,
        account_password: None,
    };
    manager
        .create_service(
            &service_info,
            ServiceAccess::QUERY_STATUS
                | ServiceAccess::START
                | ServiceAccess::STOP
                | ServiceAccess::DELETE
                | ServiceAccess::CHANGE_CONFIG,
        )
        .map_err(|error| platform_error("create Windows service", error))
}

fn remove_service(name: &str) -> Result<(), ServiceError> {
    let manager = service_manager(ServiceManagerAccess::CONNECT)?;
    let service = match manager.open_service(
        name,
        ServiceAccess::QUERY_STATUS | ServiceAccess::STOP | ServiceAccess::DELETE,
    ) {
        Ok(service) => service,
        Err(windows_service::Error::Winapi(error))
            if error.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32) =>
        {
            return Ok(());
        }
        Err(error) => return Err(platform_error("open Windows service", error)),
    };

    let status = service
        .query_status()
        .map_err(|error| platform_error("query Windows service", error))?;
    if status.current_state != ServiceState::Stopped {
        let _ = service.stop();
        wait_until_stopped(&service)?;
    }
    if let Err(error) = service.delete() {
        match error {
            windows_service::Error::Winapi(ref source)
                if source.raw_os_error() == Some(ERROR_SERVICE_MARKED_FOR_DELETE as i32) => {}
            _ => return Err(platform_error("delete Windows service", error)),
        }
    }
    drop(service);

    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        match manager.open_service(name, ServiceAccess::QUERY_STATUS) {
            Err(windows_service::Error::Winapi(error))
                if error.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32) =>
            {
                return Ok(());
            }
            Err(error) => return Err(platform_error("wait for Windows service deletion", error)),
            Ok(service) => drop(service),
        }
        thread::sleep(Duration::from_millis(100));
    }
    Err(ServiceError::Backend(
        "Windows service deletion did not finish within 15 seconds".to_string(),
    ))
}

pub(crate) fn wait_until_stopped(service: &Service) -> Result<(), ServiceError> {
    let deadline = Instant::now() + Duration::from_secs(15);
    wait_until_stopped_until(service, deadline)
}

pub(crate) fn wait_until_stopped_until(
    service: &Service,
    deadline: Instant,
) -> Result<(), ServiceError> {
    while Instant::now() < deadline {
        if service
            .query_status()
            .map_err(|error| platform_error("query stopping Windows service", error))?
            .current_state
            == ServiceState::Stopped
        {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(100));
    }
    Err(ServiceError::Backend(
        "Windows service did not stop before the deadline".to_string(),
    ))
}

pub(super) fn wait_for_tunnel(service: &Service, deadline: Instant) -> Result<(), ServiceError> {
    wait_until_running_until(service, deadline)?;
    observe_tunnel_exit(service, None);
    Ok(())
}

pub(super) fn observe_tunnel_exit(service: &Service, expected_pid: Option<u32>) {
    // SCM can report STOPPED before the service process actually exits.
    // Observe the exact process, without adding a wait to the Stop path.
    if start_exit_observer(service, expected_pid).is_none() {
        record_service_message("tunnel process", "exit observation unavailable");
    }
}

static OBSERVERS: std::sync::Mutex<usize> = std::sync::Mutex::new(0);
static OBSERVERS_IDLE: std::sync::Condvar = std::sync::Condvar::new();
struct ExitObserver;

impl Drop for ExitObserver {
    fn drop(&mut self) {
        let mut active = OBSERVERS.lock().unwrap_or_else(|e| e.into_inner());
        *active -= 1;
        if *active == 0 {
            OBSERVERS_IDLE.notify_all();
        }
    }
}

// Scoped observers live in the engine, which exits as soon as the manager
// closes its pipe. Give all pending writes one shared budget after cleanup.
// Neither a surviving process nor a stalled diagnostic sink can block Stop.
pub(super) fn finish_exit_observers() {
    let active = OBSERVERS.lock().unwrap_or_else(|e| e.into_inner());
    let _outcome =
        OBSERVERS_IDLE.wait_timeout_while(active, Duration::from_millis(150), |n| *n != 0);
}

fn start_exit_observer(service: &Service, expected_pid: Option<u32>) -> Option<()> {
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, OpenProcess, WaitForSingleObject, INFINITE,
        PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
    };

    let running_pid = || {
        let status = service.query_status().ok()?;
        status
            .process_id
            .filter(|pid| *pid != 0 && status.current_state == ServiceState::Running)
    };
    let pid = running_pid()?;
    if expected_pid.is_some_and(|expected| expected != pid) {
        return None;
    }
    let raw = unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
            0,
            pid,
        )
    };
    if raw.is_null() {
        return None;
    }
    // SAFETY: OpenProcess returned a new, non-null handle. Revalidate the
    // service association before transferring ownership to the observer.
    let process = unsafe { OwnedHandle::from_raw_handle(raw) };
    if running_pid()? != pid {
        return None;
    }
    // A native fixture's private state root is local to the launching thread.
    let root = state_directory().ok()?;
    // Register before spawning so shutdown also covers a thread that has
    // not run yet. On spawn failure dropping the closure releases the slot.
    *OBSERVERS.lock().unwrap_or_else(|e| e.into_inner()) += 1;
    let observer = ExitObserver;
    thread::Builder::new()
        .name("nelomai-tunnel-exit".into())
        .spawn(move || {
            let _observer = observer;
            let mut code = 0;
            if unsafe { WaitForSingleObject(process.as_raw_handle(), INFINITE) } != WAIT_OBJECT_0
                || unsafe { GetExitCodeProcess(process.as_raw_handle(), &mut code) } == 0
            {
                append_service_message(
                    &root,
                    "tunnel process",
                    "exit observation failed",
                    diagnostic_timestamp(),
                );
            } else if code != 0 {
                if let Some(ms) = process_exit_ms(&process) {
                    append_service_message(
                        &root,
                        "tunnel process exit",
                        &format!("pid={pid} code={code} exit_ms={ms}"),
                        ms / 1000,
                    );
                } else {
                    append_service_message(
                        &root,
                        "tunnel process",
                        &format!("pid={pid} code={code} exit time unavailable"),
                        diagnostic_timestamp(),
                    );
                }
            }
        })
        .ok()?;
    Some(())
}

// A delayed observer can run during the next session. Timestamp the exit
// from the signalled process handle, never from the observer's wall clock.
fn process_exit_ms(process: &std::os::windows::io::OwnedHandle) -> Option<u64> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::{Foundation::FILETIME, System::Threading::GetProcessTimes};

    let [mut created, mut exited, mut kernel, mut user] = [FILETIME::default(); 4];
    if unsafe {
        GetProcessTimes(
            process.as_raw_handle(),
            &mut created,
            &mut exited,
            &mut kernel,
            &mut user,
        )
    } == 0
    {
        return None;
    }
    let ticks = (u64::from(exited.dwHighDateTime) << 32) | u64::from(exited.dwLowDateTime);
    Some(ticks.checked_sub(116_444_736_000_000_000)? / 10_000)
}

pub(crate) fn wait_until_running(service: &Service) -> Result<(), ServiceError> {
    let deadline = Instant::now() + crate::SCM_START_TIMEOUT;
    wait_until_running_until(service, deadline)
}

pub(crate) fn wait_until_running_until(
    service: &Service,
    deadline: Instant,
) -> Result<(), ServiceError> {
    while Instant::now() < deadline {
        match service
            .query_status()
            .map_err(|error| platform_error("query starting Windows service", error))?
            .current_state
        {
            ServiceState::Running => return Ok(()),
            ServiceState::Stopped | ServiceState::StopPending => {
                return Err(ServiceError::Backend(
                    "WireGuard tunnel service stopped during startup".to_string(),
                ));
            }
            _ => thread::sleep(Duration::from_millis(100)),
        }
    }
    Err(ServiceError::Backend(
        "WireGuard tunnel service did not start before the deadline".to_string(),
    ))
}

fn service_manager(access: ServiceManagerAccess) -> Result<ServiceManager, ServiceError> {
    ServiceManager::local_computer(None::<&str>, access)
        .map_err(|error| platform_error("open Windows service manager", error))
}

pub(crate) fn state_directory() -> Result<PathBuf, ServiceError> {
    #[cfg(test)]
    if let Some(path) = super::member_carrier_factory_test_os::state() {
        return Ok(path);
    }
    let program_data = env::var_os("ProgramData")
        .ok_or_else(|| ServiceError::Backend("ProgramData is unavailable".to_string()))?;
    Ok(PathBuf::from(program_data).join("Nelomai").join("Tunnel"))
}

pub(crate) fn validate_install_location(
    service_executable: &Path,
    installed_client_path: &Path,
) -> Result<PathBuf, ServiceError> {
    let program_files = env::var_os("ProgramFiles")
        .ok_or_else(|| ServiceError::Backend("ProgramFiles is unavailable".to_string()))?;
    let program_files = fs::canonicalize(program_files)
        .map_err(|error| platform_error("resolve Program Files", error))?;
    let service_executable = fs::canonicalize(service_executable)
        .map_err(|error| platform_error("resolve service executable", error))?;
    let installed_client_path = fs::canonicalize(installed_client_path)
        .map_err(|error| platform_error("resolve installed client", error))?;
    if !service_executable.starts_with(&program_files)
        || !installed_client_path.starts_with(&program_files)
        || service_executable.parent() != installed_client_path.parent()
    {
        return Err(ServiceError::UnauthorizedClient);
    }
    Ok(installed_client_path)
}

fn apply_private_acl(path: &Path) -> Result<(), ServiceError> {
    let sddl = wide(private_directory_security_descriptor());
    let mut descriptor = std::ptr::null_mut();
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            std::ptr::null_mut(),
        )
    } == 0
    {
        return Err(platform_error(
            "create private directory security descriptor",
            std::io::Error::last_os_error(),
        ));
    }
    let path = wide(path.as_os_str());
    let result = unsafe {
        SetFileSecurityW(
            path.as_ptr(),
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            descriptor,
        )
    };
    unsafe {
        LocalFree(descriptor);
    }
    if result == 0 {
        Err(platform_error(
            "apply private directory ACL",
            std::io::Error::last_os_error(),
        ))
    } else {
        Ok(())
    }
}
