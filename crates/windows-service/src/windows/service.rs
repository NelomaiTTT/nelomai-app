use super::backend::{resolve_endpoint, WindowsServiceBackend};
use super::install::{record_service_diagnostic, record_service_message};
use super::ipc::{finish_frame, wake_server, PipeServer, DISPATCHER_PIPE_NAME};
use super::lan_watch::LanWatch;
use super::routes::WindowsRouteManager;
use super::{platform_error, wide};
use crate::kill_switch_diagnostics::{self as diagnostics, Operation, Outcome, Stage};
use crate::service_lifecycle::DispatcherOwner;
use crate::{
    ServiceError, TunnelRequestHandler, AMNEZIAWG_TUNNEL_SERVICE_NAME, MANAGER_SERVICE_NAME,
    MAX_FRAME_SIZE,
};
use std::ffi::OsString;
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};
use windows_service::define_windows_service;
use windows_service::service::{
    ServiceAccess, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_dispatcher;
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_sys::Win32::Foundation::FreeLibrary;
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_DEFAULT_DIRS,
    LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR,
};

#[path = "../engine_channel.rs"]
mod engine_channel;

define_windows_service!(manager_service_main, manager_service_entry);

const REQUEST_WATCHDOG_TIMEOUT: Duration = Duration::from_secs(40);

/// Call only after authenticating the removal and its outstanding interface.
/// A start request is not evidence that Windows retired the interface.
pub(super) fn wake_network_setup() -> io::Result<()> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(io::Error::other)?;
    let service = manager
        .open_service(
            "NetSetupSvc",
            ServiceAccess::START | ServiceAccess::QUERY_STATUS,
        )
        .map_err(io::Error::other)?;
    match service
        .query_status()
        .map_err(io::Error::other)?
        .current_state
    {
        ServiceState::Running | ServiceState::StartPending => Ok(()),
        ServiceState::Stopped => match service.start::<&str>(&[]) {
            Ok(()) => {
                #[cfg(test)]
                super::member_carrier_factory_test_os::trace_step(
                    "NetSetupSvc started for an exact retired interface",
                );
                Ok(())
            }
            Err(windows_service::Error::Winapi(error))
                if error.raw_os_error()
                    == Some(
                        windows_sys::Win32::Foundation::ERROR_SERVICE_ALREADY_RUNNING as i32,
                    ) =>
            {
                Ok(())
            }
            Err(error) => Err(io::Error::other(error)),
        },
        _ => Err(io::Error::other(
            "network setup service is not ready to start",
        )),
    }
}

pub(crate) struct RequestWatchdog {
    completed: Arc<(Mutex<bool>, Condvar)>,
}

impl RequestWatchdog {
    pub(crate) fn arm() -> Result<Self, ServiceError> {
        Self::arm_with_wakeup(None)
    }
    fn arm_stop() -> Result<Self, ServiceError> {
        Self::arm_with_wakeup(Some(wake_server))
    }
    fn arm_with_wakeup(wake: Option<fn()>) -> Result<Self, ServiceError> {
        let completed = Arc::new((Mutex::new(false), Condvar::new()));
        let completed_for_thread = Arc::clone(&completed);
        std::thread::Builder::new()
            .name("nelomai-service-watchdog".to_string())
            .spawn(move || {
                if !crate::service_lifecycle::wait_for_completion(
                    &completed_for_thread,
                    REQUEST_WATCHDOG_TIMEOUT,
                    wake,
                ) {
                    record_service_diagnostic(
                        "manager request watchdog",
                        &ServiceError::Backend("service_timeout".to_string()),
                    );
                    // Recovery actions restart the manager service. The WireGuard tunnel
                    // itself runs in a separate service and is not interrupted here.
                    std::process::exit(1);
                }
            })
            .map_err(|error| platform_error("start manager request watchdog", error))?;
        Ok(Self { completed })
    }

    pub(crate) fn complete(&self) {
        let (lock, condition) = &*self.completed;
        let mut completed = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        *completed = true;
        condition.notify_one();
    }
}

/// One broker wakeup loop for the existing manager, sharing the same serialized
/// dispatcher owner as GUI exchanges. No engine launch or server/API scheduling.
struct IdleBroker {
    stopping: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl IdleBroker {
    fn start(
        owner: Arc<DispatcherOwner<nelomai_contracts::dispatcher::ProcessDispatcher>>,
        stopping: Arc<AtomicBool>,
    ) -> Result<Self, ServiceError> {
        let thread_stopping = Arc::clone(&stopping);
        let thread = std::thread::Builder::new()
            .name("nelomai-idle-engine-broker".into())
            .spawn(move || {
                let mut failure_reported = false;
                let mut lan_failure_reported = false;
                let watch = LanWatch::start();
                let period = Duration::from_secs(1);
                let mut next_tick = Instant::now();
                while !thread_stopping.load(Ordering::Acquire) {
                    std::thread::park_timeout(next_tick.saturating_duration_since(Instant::now()));
                    if thread_stopping.load(Ordering::Acquire) {
                        break;
                    }
                    let now = Instant::now();
                    let periodic = now >= next_tick;
                    if periodic {
                        next_tick = now + period;
                    }
                    let lan_changed = watch.needs_readback(periodic);
                    if !periodic && !lan_changed {
                        continue;
                    }
                    // An active GUI exchange already services primitives. Never
                    // queue a competing exchange behind it or spawn a child.
                    let Some(mut dispatcher) = owner.try_idle() else {
                        continue;
                    };
                    if thread_stopping.load(Ordering::Acquire) {
                        continue;
                    }
                    let Ok(watchdog) = RequestWatchdog::arm() else {
                        continue;
                    };
                    if lan_changed {
                        watch.begin_readback();
                        let mut scans = 0;
                        let updated = refresh_owned_lan(&dispatcher, || {
                            crate::split_bypasses::watched_lan_scopes(
                                || {
                                    scans += 1;
                                    watch.begin_readback();
                                },
                                crate::split_bypasses::live_lan_scopes,
                                || watch.changed_during_readback(),
                            )
                        });
                        if scans == 2 && updated.is_ok() {
                            record_service_message(
                                "killswitch LAN path",
                                "confirmed after route change",
                            );
                        }
                        if updated.is_err() {
                            let _ = refresh_owned_lan(&dispatcher, || Ok(Vec::new()));
                            watch.retry();
                            if !lan_failure_reported {
                                record_service_message(
                                    "killswitch LAN path",
                                    "revalidation pending",
                                );
                            }
                        }
                        lan_failure_reported = updated.is_err();
                    }
                    let result = if periodic && dispatcher.supports_idle_tick() {
                        dispatcher.idle_tick(&mut |action, engine| {
                            super::install::engine_primitive(action, engine)
                        })
                    } else {
                        Ok(())
                    };
                    watchdog.complete();
                    if result.is_err() && !failure_reported {
                        // A failed exchange fences the channel. A transient
                        // ownership-lock failure is logged once until recovery.
                        record_service_diagnostic(
                            "idle engine broker",
                            &ServiceError::Backend("engine_idle_tick_failed".into()),
                        );
                    }
                    failure_reported = result.is_err();
                }
            })
            .map_err(|error| platform_error("start idle engine broker", error))?;
        Ok(Self {
            stopping,
            thread: Some(thread),
        })
    }
}

fn refresh_owned_lan(
    dispatcher: &nelomai_contracts::dispatcher::ProcessDispatcher,
    discover: impl FnOnce() -> io::Result<Vec<crate::split_bypasses::LanScope>>,
) -> io::Result<()> {
    let _guard =
        nelomai_contracts::dispatcher::MutationGuard::acquire(&dispatcher.installation.root)?;
    super::killswitch::revalidate_automatic_lan(discover)
}

impl Drop for IdleBroker {
    fn drop(&mut self) {
        self.stopping.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            thread.thread().unpark();
            // A live exchange is covered by the existing 40s process watchdog.
            let _ = thread.join();
        }
    }
}

pub fn run_manager_service() -> Result<(), ServiceError> {
    service_dispatcher::start(MANAGER_SERVICE_NAME, manager_service_main)
        .map_err(|error| platform_error("start manager service dispatcher", error))
}

fn manager_service_entry(_arguments: Vec<OsString>) {
    crate::broker_diagnostics::start();
    record_service_message(
        "manager lifecycle",
        &format!(
            "started pid={} version={}",
            std::process::id(),
            env!("CARGO_PKG_VERSION")
        ),
    );
    if let Err(error) = manager_service_loop() {
        record_service_diagnostic("manager service stopped", &error);
    } else {
        record_service_message("manager lifecycle", "stopped cleanly");
    }
}

fn manager_service_loop() -> Result<(), ServiceError> {
    let stopping = Arc::new(AtomicBool::new(false));
    let stop = Arc::new(crate::service_lifecycle::StopRequest::new(Arc::clone(
        &stopping,
    )));
    let stop_for_handler = Arc::clone(&stop);
    let status_handle = service_control_handler::register(MANAGER_SERVICE_NAME, move |event| {
        // Start one overall deadline before waking the service loop: a
        // current GUI/idle exchange cannot add another full cleanup budget.
        if stop_for_handler.handle(
            event.raw_service_control_type(),
            RequestWatchdog::arm_stop,
            wake_server,
        ) {
            ServiceControlHandlerResult::NoError
        } else {
            ServiceControlHandlerResult::NotImplemented
        }
    })
    .map_err(|error| platform_error("register manager service control handler", error))?;
    let result = crate::service_lifecycle::run(
        |status| set_status(&status_handle, status),
        |report| serve_manager(stopping, report).and(stop.arm_result()),
    );
    // Keep the deadline armed through the final SCM status publication.
    result.and(stop.finish(RequestWatchdog::complete))
}

fn serve_manager(
    stopping: Arc<AtomicBool>,
    report: &mut dyn FnMut(crate::service_lifecycle::Status) -> Result<(), ServiceError>,
) -> Result<(), ServiceError> {
    use nelomai_contracts::dispatcher as d;
    let installation = d::Installation::production(&super::install::installation_directory()?)
        .map_err(|_| ServiceError::UnauthorizedClient)?;
    let dispatcher = d::ProcessDispatcher::new(installation)
        .map_err(|_| ServiceError::UnauthorizedClient)?
        .with_cold_start_preflight(super::member_session::prepare_worker_for_slot);
    let broker = dispatcher.layout.broker.clone();
    let policy = crate::ClientPolicy {
        owner_sid: broker.owner.clone(),
        installed_client_path: broker.executable.clone(),
    };
    let server = PipeServer::new(policy.clone(), broker.clone(), DISPATCHER_PIPE_NAME);
    let private = PipeServer::new(policy, broker, crate::PIPE_NAME);
    let owner = Arc::new(DispatcherOwner::new(dispatcher));
    // The last manager may have exited without observing route changes.
    // Withdraw its automatic permits before recovering an engine. The dirty
    // watcher will publish a fresh projection once monitoring is installed.
    let watchdog = RequestWatchdog::arm()?;
    let withdrawal = owner
        .lock()
        .map_err(|_| ServiceError::InvalidRequest)
        .map(|dispatcher| refresh_owned_lan(&dispatcher, || Ok(Vec::new())));
    watchdog.complete();
    if withdrawal?.is_err() {
        record_service_message("killswitch LAN path", "startup withdrawal pending");
    }
    let recovery_identity = owner
        .lock()
        .map_err(|_| ServiceError::InvalidRequest)?
        .layout
        .identity
        .clone();
    if owner
        .lock()
        .map_err(|_| ServiceError::InvalidRequest)?
        .installation
        .root
        .join(d::ACTIVE_ENGINE_NAME)
        .exists()
    {
        // Version retries Stop for the retained owner and distinguishes a
        // refused cleanup from verified absence. Keep the manager available
        // for authenticated recovery and Kill Switch Release.
        let frame = d::encode_frame(&d::DispatcherRequest::Version {
            contract_version: 1,
        })
        .map_err(|_| ServiceError::InvalidRequest)?;
        let result = serve_owned_frame(&owner, &frame, false);
        let response: d::DispatcherResponse = serde_json::from_slice(
            d::frame_body(&result, d::MAX_DISPATCHER_FRAME)
                .map_err(|_| ServiceError::InvalidRequest)?,
        )
        .map_err(|_| ServiceError::InvalidRequest)?;
        let recovery_pending = response.is_recovery_pending();
        if response.contract_version != 1
            || response.running
            || response.identity.as_ref() != Some(&recovery_identity)
            || (!response.ok && !recovery_pending)
        {
            return Err(ServiceError::Backend("dispatcher_recovery_pending".into()));
        }
        if recovery_pending {
            record_service_message("dispatcher recovery", "owned cleanup remains pending");
        }
    }
    let idle_broker = IdleBroker::start(Arc::clone(&owner), Arc::clone(&stopping))?;
    let private_owner = Arc::clone(&owner);
    std::thread::spawn(move || {
        let mut failures = 0_u64;
        loop {
            match private.accept() {
                Ok(Some((frame, pipe))) => {
                    failures = 0;
                    let output = serve_owned_frame(&private_owner, &frame, true);
                    let _ = finish_frame(pipe, &output);
                }
                Ok(None) => failures = 0,
                Err(error) => {
                    failures = failures.saturating_add(1);
                    if failures == 1 || failures % 100 == 0 {
                        record_service_diagnostic("accept private pipe request", &error);
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
        }
    });
    report(crate::service_lifecycle::Status::Running)?;
    record_service_message("manager lifecycle", "running");
    let mut accept_failures = 0_u64;
    while !stopping.load(Ordering::Acquire) {
        match server.accept() {
            Ok(Some((frame, pipe))) => {
                accept_failures = 0;
                if stopping.load(Ordering::Acquire) {
                    let _ = finish_frame(
                        pipe,
                        &d::encode_frame(&d::DispatcherResponse::failure())
                            .map_err(|_| ServiceError::InvalidRequest)?,
                    );
                    break;
                }
                let response = serve_owned_frame(&owner, &frame, false);
                if let Err(error) = finish_frame(pipe, &response) {
                    record_service_diagnostic("send pipe response", &error);
                }
            }
            Ok(None) => accept_failures = 0,
            Err(_) if stopping.load(Ordering::Acquire) => break,
            Err(error) => {
                accept_failures = accept_failures.saturating_add(1);
                if accept_failures == 1 || accept_failures % 100 == 0 {
                    record_service_diagnostic("accept pipe request", &error);
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }
    crate::service_lifecycle::stop(report, || {
        // STOP_PENDING is visible before joining an in-flight idle exchange or
        // taking the shared dispatcher lock. The first control's watchdog bounds
        // all of these operations and the existing identity-checked Stop.
        drop(idle_broker);
        record_service_message("manager lifecycle", "SCM stop requested");
        if let Ok(mut dispatcher) = owner.lock() {
            // Withdraw before waiting for a potentially slow engine Stop.
            // Retry afterward so a transient BFE failure cannot skip Stop.
            let _ = refresh_owned_lan(&dispatcher, || Ok(Vec::new()));
            let identity = dispatcher.layout.identity.clone();
            let response = dispatcher.handle(
                d::DispatcherRequest::Stop {
                    contract_version: 1,
                    identity,
                },
                &mut |action, engine| super::install::engine_primitive(action, engine),
            );
            // Withdraw automatic permits while no route observer is running.
            if let Err(error) = refresh_owned_lan(&dispatcher, || Ok(Vec::new())) {
                diagnostics::record_io(Operation::Stop, Stage::LanRoutes, &error);
                record_service_message("killswitch LAN path", "stop revalidation pending");
                return Err(ServiceError::Backend(
                    "desktop_killswitch_unconfirmed".into(),
                ));
            }
            if !response.ok {
                record_service_message("dispatcher stop", "cleanup remains pending");
                return Err(ServiceError::Backend("dispatcher_recovery_pending".into()));
            }
        } else {
            return Err(ServiceError::Backend("dispatcher_recovery_pending".into()));
        }
        Ok(())
    })
}

fn serve_owned_frame(
    owner: &Arc<DispatcherOwner<nelomai_contracts::dispatcher::ProcessDispatcher>>,
    frame: &[u8],
    private: bool,
) -> Vec<u8> {
    use nelomai_contracts::dispatcher as d;
    let failure = || d::encode_frame(&d::DispatcherResponse::failure()).unwrap_or_default();
    let Ok(watchdog) = RequestWatchdog::arm() else {
        return failure();
    };
    let output = (|| {
        let mut dispatcher = owner.lock().map_err(|_| d::blocked())?;
        if private {
            let request = crate::decode_request(frame).map_err(|_| d::blocked())?;
            if let crate::Request::UpdateBlockedSplit {
                protocol_version,
                ref options,
                ref identity,
            } = request
            {
                let identity = identity.as_ref().ok_or_else(d::blocked)?;
                if protocol_version != crate::PROTOCOL_VERSION || options.validate().is_err() {
                    return Err(d::blocked());
                }
                let ready = dispatcher.handle(
                    d::DispatcherRequest::Version {
                        contract_version: 1,
                    },
                    &mut |action, engine| super::install::engine_primitive(action, engine),
                );
                if !ready.ok || ready.running && ready.identity.as_ref() != Some(identity) {
                    return Err(d::blocked());
                }
                if ready.running {
                    // The running actor knows whether any retained tunnel or
                    // pending route cleanup still owns the data plane.
                    return dispatcher.relay(frame, &mut |action, engine| {
                        super::install::engine_primitive(action, engine)
                    });
                }
                // Independent direct cold cases must exclude another engine
                // start or installer mutation until the WFP transaction commits.
                let _guard = d::MutationGuard::acquire(&dispatcher.installation.root)?;
                dispatcher
                    .installation
                    .load_slot(identity.slot)?
                    .authorize(identity)?;
                let result = if dispatcher
                    .installation
                    .root
                    .join(d::ACTIVE_ENGINE_NAME)
                    .try_exists()?
                {
                    Err(ServiceError::Backend(
                        "desktop_killswitch_split_busy".into(),
                    ))
                } else {
                    super::backend::update_blocked_split_without_engine(options)
                };
                let response = killswitch_response(result);
                return crate::encode_response(&response).map_err(|_| d::blocked());
            }
            if let crate::Request::KillSwitch {
                protocol_version,
                action:
                    action @ (nelomai_client_tunnel::KillSwitchAction::Status
                    | nelomai_client_tunnel::KillSwitchAction::Release),
                identity: Some(ref identity),
            } = request
            {
                use nelomai_client_tunnel::KillSwitchAction;
                if protocol_version != crate::PROTOCOL_VERSION {
                    return Err(d::blocked());
                }
                let ready = dispatcher.handle(
                    d::DispatcherRequest::Version {
                        contract_version: 1,
                    },
                    &mut |action, engine| super::install::engine_primitive(action, engine),
                );
                if (!ready.ok && !ready.is_recovery_pending())
                    || (ready.running || ready.is_recovery_pending())
                        && ready.identity.as_ref() != Some(identity)
                {
                    return Err(d::blocked());
                }
                // Broker authorization and selected identity both precede
                // access to the whole-boot policy. Serialize with engine RPCs.
                let _guard = d::MutationGuard::acquire(&dispatcher.installation.root)?;
                dispatcher
                    .installation
                    .load_slot(identity.slot)?
                    .authorize(identity)?;
                let result = if action == KillSwitchAction::Release {
                    super::killswitch::release()
                } else {
                    super::killswitch::status()
                };
                let response = killswitch_response(result.map_err(|error| {
                    if action == KillSwitchAction::Release {
                        release_error(error)
                    } else {
                        super::killswitch::service_error(error)
                    }
                }));
                return crate::encode_response(&response).map_err(|_| d::blocked());
            }
            if matches!(
                request,
                crate::Request::KillSwitch {
                    action: nelomai_client_tunnel::KillSwitchAction::Status
                        | nelomai_client_tunnel::KillSwitchAction::Release,
                    ..
                }
            ) {
                return Err(d::blocked());
            }
            if let crate::Request::ReleaseStoppedKillSwitch {
                protocol_version,
                ref identity,
            } = request
            {
                let identity = identity.as_ref().ok_or_else(d::blocked)?;
                if protocol_version != crate::PROTOCOL_VERSION
                    || identity != &dispatcher.layout.identity
                {
                    return Err(d::blocked());
                }
                let ready = dispatcher.handle(
                    d::DispatcherRequest::Version {
                        contract_version: 1,
                    },
                    &mut |action, engine| super::install::engine_primitive(action, engine),
                );
                if ready.running
                    || (!ready.ok && !ready.is_recovery_pending())
                    || ready.identity.as_ref() != Some(identity)
                {
                    return Err(d::blocked());
                }
                let _guard = d::MutationGuard::acquire(&dispatcher.installation.root)?;
                dispatcher
                    .installation
                    .load_slot(identity.slot)?
                    .authorize(identity)?;
                return crate::encode_response(&killswitch_response(release_stopped_killswitch()))
                    .map_err(|_| d::blocked());
            }
            if let crate::Request::DefenderStatus {
                protocol_version,
                identity: Some(identity),
            } = request
            {
                if protocol_version != crate::PROTOCOL_VERSION {
                    return Err(d::blocked());
                }
                let ready = dispatcher.handle(
                    d::DispatcherRequest::Version {
                        contract_version: 1,
                    },
                    &mut |_, _| Err(d::blocked()),
                );
                if !ready.ok || ready.running && ready.identity.as_ref() != Some(&identity) {
                    return Err(d::blocked());
                }
                let selected = dispatcher.installation.load_slot(identity.slot)?;
                selected.authorize(&identity)?;
                let mut response = crate::Response::success(None);
                response.defender_status = Some(super::defender::exclusion_status(Some(&selected)));
                return crate::encode_response(&response).map_err(|_| d::blocked());
            }
            if matches!(request, crate::Request::Diagnostics { protocol_version }
                if protocol_version == crate::PROTOCOL_VERSION)
            {
                let relay = dispatcher.relay(frame, &mut |action, engine| {
                    super::install::engine_primitive(action, engine)
                });
                if let Ok(bytes) = &relay {
                    if let Ok(mut response) = crate::decode_response(bytes) {
                        if response.ok {
                            if let Some(log) = &mut response.diagnostics {
                                *log = crate::kill_switch_diagnostics::merge_pending(log);
                                return crate::encode_response(&response).map_err(|_| d::blocked());
                            }
                        }
                    }
                }
                // The private pipe has already authenticated the installed
                // broker. A stopped or paired engine need not start for this
                // read-only fallback. Return only fixed, device-wide facts.
                {
                    let log = super::install::read_service_diagnostics().unwrap_or_default();
                    let projection = crate::kill_switch_diagnostics::projected_log(
                        &crate::kill_switch_diagnostics::merge_pending(&log),
                    );
                    if !projection.is_empty() {
                        let mut response = crate::Response::success(None);
                        response.diagnostics = Some(projection);
                        return crate::encode_response(&response).map_err(|_| d::blocked());
                    }
                }
                return relay;
            }
            dispatcher.relay(frame, &mut |action, engine| {
                super::install::engine_primitive(action, engine)
            })
        } else {
            let response = dispatcher.handle(d::decode_request(frame)?, &mut |action, engine| {
                super::install::engine_primitive(action, engine)
            });
            d::encode_frame(&response)
        }
    })()
    .unwrap_or_else(|_: std::io::Error| failure());
    watchdog.complete();
    output
}

pub(super) fn release_stopped_killswitch(
) -> Result<nelomai_client_tunnel::KillSwitchState, ServiceError> {
    // Stop can close the transports before route cleanup fails.
    super::install::verify_all_tunnel_services_stopped().map_err(|error| {
        diagnostics::record(Operation::Release, Stage::TunnelReadiness, Outcome::Failed);
        record_service_diagnostic("killswitch stopped readback", &error);
        ServiceError::Backend("desktop_killswitch_unconfirmed".into())
    })?;
    // The Wintun member worker is an engine child rather than an SCM service.
    super::member_session::verify_stopped_worker_ownership().map_err(|error| {
        diagnostics::record_io(Operation::Release, Stage::WorkerIdentity, &error);
        record_service_message("killswitch stopped worker readback", "unconfirmed");
        ServiceError::Backend("desktop_killswitch_unconfirmed".into())
    })?;
    super::killswitch::release().map_err(release_error)
}

fn release_error(error: io::Error) -> ServiceError {
    let busy = error.raw_os_error() == Some(crate::member_diagnostic::FWP_E_TIMEOUT as i32);
    let recorded = super::killswitch::service_error(error);
    if busy {
        ServiceError::Backend(crate::WFP_RELEASE_BUSY.into())
    } else {
        recorded
    }
}

fn killswitch_response(
    result: Result<nelomai_client_tunnel::KillSwitchState, ServiceError>,
) -> crate::Response {
    match result {
        Ok(state) => {
            let mut response = crate::Response::success(None);
            response.killswitch = Some(state);
            response
        }
        Err(error) => crate::Response::failure(error.code()),
    }
}

pub fn run_engine_mode(root: &Path) -> Result<(), ServiceError> {
    use nelomai_contracts::dispatcher as d;
    let installation =
        d::Installation::production(root).map_err(|_| ServiceError::UnauthorizedClient)?;
    let layout = installation
        .load_engine(
            &std::fs::canonicalize(std::env::current_exe().map_err(|_| ServiceError::UnsafePath)?)
                .map_err(|_| ServiceError::UnsafePath)?,
        )
        .map_err(|_| ServiceError::UnauthorizedClient)?;
    let lease = std::sync::Arc::new(
        d::MutationGuard::at(&root.join("engine-owner.lock"))
            .map_err(|_| ServiceError::UnauthorizedClient)?,
    );
    // One actual reader/owner cancellation origin, created before the native
    // factory. EOF/poison during construction cannot leave a fresh false token.
    let (frames, client) =
        engine_channel::spawn_input(std::io::stdin()).map_err(|_| ServiceError::InvalidRequest)?;
    let images = super::killswitch::Images::from_layout(&layout).ok();
    let factory = super::member_worker_factory::WorkerPairFactory::from_service(
        root,
        layout.identity.clone(),
        &layout.engine_path(),
        lease,
        client.cancellation(),
    )
    .map_err(|_| ServiceError::Backend("member_runtime_factory_failed".into()))?
    .with_killswitch_images(images.clone());
    let backend = crate::member_actor::CompositeBackend::new(
        layout.identity.slot,
        WindowsServiceBackend::new(images)?,
        factory,
    )?;
    let handler = TunnelRequestHandler::new(backend, layout.identity.runtime_version);
    let mut owner = EngineHandler {
        handler,
        shutting_down: false,
        stopped: false,
    };
    // This function returns directly to engine main, which must exit: the sole
    // detached reader may remain blocked in the process-owned input pipe.
    engine_channel::with_owner(client, || {
        nelomai_client_tunnel::redundancy::engine_channel::run_receiver(
            frames,
            &mut std::io::stdout(),
            &mut owner,
        )
    })
    .map_err(|_| ServiceError::InvalidRequest)?
    .map_err(|_| ServiceError::Backend("engine_channel_failed".into()))
}

struct EngineHandler<B> {
    handler: TunnelRequestHandler<B>,
    shutting_down: bool,
    stopped: bool,
}

impl<B: crate::ServiceTunnelBackend> nelomai_client_tunnel::redundancy::engine_channel::Handler
    for EngineHandler<B>
{
    fn handle(&mut self, frame: &[u8]) -> std::io::Result<Vec<u8>> {
        use nelomai_contracts::dispatcher as d;
        engine_channel::ensure_healthy()?;
        let value: serde_json::Value =
            serde_json::from_slice(d::frame_body(frame, MAX_FRAME_SIZE)?)
                .map_err(|_| d::blocked())?;
        match value
            .get("dispatcher_control")
            .and_then(|value| value.as_str())
        {
            Some("stop") => {
                let stopped = self.shutdown().is_ok();
                d::encode_frame(&serde_json::json!({"engine_stopped":stopped}))
            }
            _ if self.shutting_down => {
                d::encode_frame(&crate::Response::failure("engine_stopping"))
            }
            Some("ready") => {
                d::encode_frame(&serde_json::json!({"engine_ready":true,"supports_idle_tick":true}))
            }
            Some("tick") => d::encode_frame(&serde_json::json!({"engine_tick":true})),
            _ => {
                let response = match crate::decode_request(frame) {
                    Ok(request) => self.handler.handle(request),
                    Err(error) => {
                        let _ = self.shutdown();
                        crate::Response::failure(error.code())
                    }
                };
                d::encode_frame(&response)
            }
        }
    }

    fn tick(&mut self, now: u64) -> std::io::Result<()> {
        engine_channel::ensure_healthy()?;
        if self.shutting_down {
            return Ok(());
        }
        self.handler
            .tick(now)
            .map_err(|error| std::io::Error::other(error.code().to_owned()))
    }

    fn shutdown(&mut self) -> std::io::Result<()> {
        self.shutting_down = true;
        if self.stopped {
            return Ok(());
        }
        let state = self
            .handler
            .shutdown()
            .map_err(|error| std::io::Error::other(error.code().to_owned()))?;
        if state != crate::ServiceTunnelState::Stopped {
            return Err(std::io::Error::other("engine_cleanup_pending"));
        }
        self.stopped = true;
        Ok(())
    }
}

pub(crate) fn request_primitive(
    action: nelomai_contracts::dispatcher::EnginePrimitive,
) -> Result<(), ServiceError> {
    engine_channel::request_primitive(action, &mut std::io::stdout())
        .map_err(|_| ServiceError::Backend("dispatcher_primitive_failed".into()))
}

fn set_status(
    handle: &service_control_handler::ServiceStatusHandle,
    status: crate::service_lifecycle::Status,
) -> Result<(), ServiceError> {
    use crate::service_lifecycle::Status;
    let (state, accepted, exit_code, checkpoint, wait_hint) = match status {
        Status::StartPending => (
            ServiceState::StartPending,
            ServiceControlAccept::empty(),
            ServiceExitCode::Win32(0),
            1,
            REQUEST_WATCHDOG_TIMEOUT,
        ),
        Status::Running => (
            ServiceState::Running,
            // Preshutdown precedes normal service shutdown, preserving the
            // native cleanup window configured for this service at install.
            ServiceControlAccept::STOP | ServiceControlAccept::PRESHUTDOWN,
            ServiceExitCode::Win32(0),
            0,
            Duration::ZERO,
        ),
        Status::StopPending => (
            ServiceState::StopPending,
            ServiceControlAccept::empty(),
            ServiceExitCode::Win32(0),
            1,
            REQUEST_WATCHDOG_TIMEOUT,
        ),
        Status::Stopped { failed } => (
            ServiceState::Stopped,
            ServiceControlAccept::empty(),
            if failed {
                ServiceExitCode::ServiceSpecific(1)
            } else {
                ServiceExitCode::Win32(0)
            },
            0,
            Duration::ZERO,
        ),
    };
    handle
        .set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: accepted,
            exit_code,
            checkpoint,
            wait_hint,
            process_id: None,
        })
        .map_err(|error| platform_error("update manager service status", error))
}

pub fn run_wireguard_service(configuration: &Path) -> Result<(), ServiceError> {
    record_service_message(
        "WireGuard tunnel lifecycle",
        &format!("started pid={}", std::process::id()),
    );
    let tunnel_dll = std::env::current_exe()
        .map_err(|error| platform_error("resolve tunnel service executable", error))?
        .with_file_name("tunnel.dll");
    let tunnel_dll = wide(tunnel_dll.as_os_str());
    let module = unsafe {
        LoadLibraryExW(
            tunnel_dll.as_ptr(),
            std::ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS,
        )
    };
    if module.is_null() {
        return Err(platform_error(
            "load tunnel.dll",
            std::io::Error::last_os_error(),
        ));
    }
    let procedure = unsafe { GetProcAddress(module, c"WireGuardTunnelService".as_ptr().cast()) };
    let Some(procedure) = procedure else {
        unsafe {
            FreeLibrary(module);
        }
        return Err(platform_error(
            "resolve WireGuardTunnelService",
            std::io::Error::last_os_error(),
        ));
    };
    type WireGuardTunnelService = unsafe extern "C" fn(*const u16) -> bool;
    let service: WireGuardTunnelService =
        unsafe { std::mem::transmute::<unsafe extern "system" fn() -> isize, _>(procedure) };
    let configuration = wide(configuration.as_os_str());
    let succeeded = unsafe { service(configuration.as_ptr()) };
    unsafe {
        FreeLibrary(module);
    }
    if succeeded {
        record_service_message(
            "WireGuard tunnel lifecycle",
            "service function returned success",
        );
        Ok(())
    } else {
        record_service_message(
            "WireGuard tunnel lifecycle",
            "service function returned failure",
        );
        Err(ServiceError::Backend(
            "WireGuardTunnelService returned failure".to_string(),
        ))
    }
}

pub fn run_amneziawg_service(configuration: &Path) -> Result<(), ServiceError> {
    run_named_amneziawg_service(configuration, AMNEZIAWG_TUNNEL_SERVICE_NAME)
}

pub fn run_amneziawg_slot_service(
    configuration: &Path,
    slot: nelomai_contracts::dispatcher::TunnelSlot,
) -> Result<(), ServiceError> {
    if configuration != super::install::slot_config_path(slot)? {
        return Err(ServiceError::UnsafePath);
    }
    run_named_amneziawg_service(
        configuration,
        crate::redundancy::slot_service_name(
            slot,
            nelomai_client_tunnel::TunnelTransport::AmneziaWg3,
        ),
    )
}

fn run_named_amneziawg_service(
    configuration: &Path,
    service_name: &str,
) -> Result<(), ServiceError> {
    record_service_message(
        "AmneziaWG tunnel lifecycle",
        &format!("started pid={}", std::process::id()),
    );
    let metadata = std::fs::metadata(configuration)
        .map_err(|error| platform_error("read AmneziaWG configuration metadata", error))?;
    if metadata.len() as usize > MAX_FRAME_SIZE {
        return Err(ServiceError::FrameTooLarge);
    }
    let configuration_text = zeroize::Zeroizing::new(
        std::fs::read_to_string(configuration)
            .map_err(|error| platform_error("read AmneziaWG configuration", error))?,
    );
    let endpoint = resolve_endpoint(configuration_text.as_str())
        .filter(std::net::IpAddr::is_ipv4)
        .ok_or_else(|| ServiceError::Backend("endpoint_route_unavailable".to_string()))?;
    crate::redundancy::prepare_awg_route_supervision(service_name, || {
        start_amneziawg_endpoint_route_watchdog(endpoint)
    })?;
    let tunnel_dll = std::env::current_exe()
        .map_err(|error| platform_error("resolve tunnel service executable", error))?
        .with_file_name("amneziawg-tunnel.dll");
    let tunnel_dll = wide(tunnel_dll.as_os_str());
    let module = unsafe {
        LoadLibraryExW(
            tunnel_dll.as_ptr(),
            std::ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS,
        )
    };
    if module.is_null() {
        return Err(platform_error(
            "load amneziawg-tunnel.dll",
            std::io::Error::last_os_error(),
        ));
    }
    let procedure = unsafe { GetProcAddress(module, c"WireGuardTunnelService".as_ptr().cast()) };
    let Some(procedure) = procedure else {
        unsafe {
            FreeLibrary(module);
        }
        return Err(platform_error(
            "resolve AmneziaWG tunnel service",
            std::io::Error::last_os_error(),
        ));
    };
    type AmneziaWgTunnelService = unsafe extern "C" fn(*const u16, *const u16) -> bool;
    let service: AmneziaWgTunnelService =
        unsafe { std::mem::transmute::<unsafe extern "system" fn() -> isize, _>(procedure) };
    let configuration_text =
        zeroize::Zeroizing::new(wide(std::ffi::OsStr::new(configuration_text.as_str())));
    let service_name = wide(std::ffi::OsStr::new(service_name));
    let succeeded = unsafe { service(configuration_text.as_ptr(), service_name.as_ptr()) };
    unsafe {
        FreeLibrary(module);
    }
    if succeeded {
        record_service_message(
            "AmneziaWG tunnel lifecycle",
            "service function returned success",
        );
        Ok(())
    } else {
        record_service_message(
            "AmneziaWG tunnel lifecycle",
            "service function returned failure",
        );
        Err(ServiceError::Backend(
            "AmneziaWG tunnel service returned failure".to_string(),
        ))
    }
}

fn start_amneziawg_endpoint_route_watchdog(endpoint: std::net::IpAddr) -> Result<(), ServiceError> {
    std::thread::Builder::new()
        .name("nelomai-awg-endpoint-route-watchdog".to_string())
        .spawn(move || loop {
            let result = WindowsRouteManager::new()
                .and_then(|routes| routes.verify_protected_endpoint(Some(endpoint)));
            if let Err(error) = result {
                record_service_diagnostic("AmneziaWG endpoint route watchdog", &error);
                std::process::exit(1);
            }
            std::thread::sleep(Duration::from_secs(1));
        })
        .map(|_| ())
        .map_err(|error| platform_error("start AmneziaWG endpoint route watchdog", error))
}

#[cfg(test)]
mod dispatcher_owner_tests {
    use super::*;
    use nelomai_contracts::dispatcher as d;
    use std::sync::mpsc;

    #[test]
    #[ignore = "requires elevated Windows for the existing signed private fixture"]
    fn foreground_request_waits_for_idle_owner_and_keeps_dispatcher_identity() {
        let fixture = super::super::member_carrier_factory_test_os::Fixture::new().unwrap();
        let installation =
            super::super::member_carrier_factory_test_os::installation(fixture.original_root())
                .unwrap();
        let owner = Arc::new(DispatcherOwner::new(
            d::ProcessDispatcher::new(installation).unwrap(),
        ));
        // Hold the same owner that IdleBroker keeps throughout its exchange.
        let idle = owner.lock().unwrap();
        let identity = idle.layout.identity.clone();
        let foreground_owner = Arc::clone(&owner);
        let (entered, ready) = mpsc::channel();
        let (completed, response) = mpsc::channel();
        let foreground = std::thread::spawn(move || {
            let frame = d::encode_frame(&d::DispatcherRequest::Version {
                contract_version: 1,
            })
            .unwrap();
            entered.send(()).unwrap();
            completed
                .send(serve_owned_frame(&foreground_owner, &frame, false))
                .unwrap();
        });
        ready.recv_timeout(Duration::from_secs(5)).unwrap();
        let early = response.recv_timeout(Duration::from_secs(1));
        drop(idle);
        let queued = early.is_err();
        let frame =
            early.unwrap_or_else(|_| response.recv_timeout(Duration::from_secs(5)).unwrap());
        foreground.join().unwrap();
        let response: d::DispatcherResponse =
            serde_json::from_slice(d::frame_body(&frame, d::MAX_DISPATCHER_FRAME).unwrap())
                .unwrap();
        assert!(queued, "foreground request rejected an occupied idle owner");
        assert!(
            response.ok,
            "foreground request failed after the idle exchange"
        );
        assert_eq!(response.identity, Some(identity));
        assert!(!response.running, "Version launched a synthetic engine");
        assert!(!fixture.original_root().join(d::ACTIVE_ENGINE_NAME).exists());
    }
}
