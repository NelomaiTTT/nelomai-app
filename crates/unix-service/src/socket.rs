use crate::{
    authorize_peer, decode_request, decode_response, encode_request, encode_response,
    ClientIdentity, ClientPolicy, Request, Response, ServiceError, ServiceTransport,
    ServiceTunnelBackend, TunnelRequestHandler, MAX_FRAME_SIZE,
};
use async_trait::async_trait;
#[cfg(target_os = "macos")]
use nelomai_client_tunnel::{StallRebindGuard, WakeDispatchGuard};
use nelomai_contracts::dispatcher::{BrokerPolicy, ProcessDispatcher};
use std::fs;
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

const IO_TIMEOUT: Duration = Duration::from_secs(5);
// A macOS Start or a Linux pair can still be installing routes after the
// regular socket timeout. Keep a single reply budget below the watchdog.
const START_REPLY_TIMEOUT: Duration = Duration::from_secs(15);
const DISPATCHER_BUSY: &str = "dispatcher_busy";
const REQUEST_WATCHDOG_TIMEOUT: Duration = Duration::from_secs(40);

struct RequestWatchdog {
    completed: Arc<(Mutex<bool>, Condvar)>,
}

impl RequestWatchdog {
    fn arm() -> Result<Self, ServiceError> {
        let completed = Arc::new((Mutex::new(false), Condvar::new()));
        let completed_for_thread = Arc::clone(&completed);
        std::thread::Builder::new()
            .name("nelomai-helper-watchdog".to_string())
            .spawn(move || {
                let (lock, condition) = &*completed_for_thread;
                let guard = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
                let (guard, timeout) = condition
                    .wait_timeout_while(guard, REQUEST_WATCHDOG_TIMEOUT, |completed| !*completed)
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if timeout.timed_out() && !*guard {
                    eprintln!("nelomai tunnel helper request watchdog expired");
                    std::process::exit(1);
                }
            })
            .map_err(transport_error)?;
        Ok(Self { completed })
    }

    fn complete(self) {
        let (lock, condition) = &*self.completed;
        let mut completed = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        *completed = true;
        condition.notify_one();
    }
}

#[derive(Clone)]
pub struct UnixSocketTransport {
    path: PathBuf,
    dispatcher_path: Option<PathBuf>,
    common: Option<nelomai_contracts::dispatcher::CommonEngineBinding>,
}

pub fn prepare_runtime_directory(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if !metadata.is_dir()
                || metadata.file_type().is_symlink()
                || metadata.uid() != unsafe { libc::geteuid() }
            {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "runtime directory is not trusted",
                ));
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            fs::create_dir(path)?;
        }
        Err(error) => return Err(error),
    }
    fs::set_permissions(path, fs::Permissions::from_mode(0o755))
}

impl UnixSocketTransport {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        let dispatcher_path = (path == Path::new(crate::DEFAULT_SOCKET_PATH))
            .then(|| PathBuf::from(crate::DISPATCHER_SOCKET_PATH));
        Self {
            path,
            dispatcher_path,
            common: None,
        }
    }

    pub fn with_dispatcher(path: impl Into<PathBuf>, dispatcher_path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            dispatcher_path: Some(dispatcher_path.into()),
            common: None,
        }
    }

    pub fn for_common(
        mut self,
        binding: nelomai_contracts::dispatcher::CommonEngineBinding,
    ) -> Self {
        self.common = Some(binding);
        self
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn exchange_blocking(
        &self,
        request: Request,
        check_dispatch: impl Fn() -> Result<(), ServiceError>,
    ) -> Result<Response, ServiceError> {
        check_dispatch()?;
        if let Some(binding) = &self.common {
            return binding
                .with_identity(
                    matches!(
                        request,
                        Request::Stop { .. }
                            | Request::StopIfUnowned { .. }
                            | Request::Status { .. }
                            | Request::Version { .. }
                    ),
                    |expected| Ok(self.exchange_bound(request, expected, &check_dispatch)),
                )
                .map_err(|_| ServiceError::UnauthorizedClient)?;
        }
        self.exchange_bound(request, None, &check_dispatch)
    }

    #[cfg(target_os = "macos")]
    async fn exchange_guarded(
        &self,
        request: Request,
        can_dispatch: impl Fn() -> bool + Send + 'static,
        cancelled: ServiceError,
    ) -> Result<Response, ServiceError> {
        let transport = self.clone();
        let (worker, _lifetime) = tokio::sync::oneshot::channel::<()>();
        tokio::task::spawn_blocking(move || {
            transport.exchange_blocking(request, || {
                if can_dispatch() && !worker.is_closed() {
                    Ok(())
                } else {
                    Err(cancelled.clone())
                }
            })
        })
        .await
        .map_err(|_| ServiceError::Backend("helper_task_failed".into()))?
    }

    fn exchange_bound(
        &self,
        mut request: Request,
        expected: Option<&nelomai_contracts::dispatcher::EngineIdentity>,
        check_dispatch: &impl Fn() -> Result<(), ServiceError>,
    ) -> Result<Response, ServiceError> {
        if request.protocol_version() != crate::PROTOCOL_VERSION {
            return Err(ServiceError::UnsupportedProtocol);
        }
        if let Request::Redundant { request, .. } = &request {
            // Reject malformed Start before giving it lifecycle authority. The
            // native session owner still authenticates the actual runtime.
            request
                .validate(request.scope().runtime)
                .map_err(|_| ServiceError::InvalidRequest)?;
        }
        if let Some(dispatcher_path) = &self.dispatcher_path {
            use nelomai_contracts::dispatcher as d;
            let dispatcher_exchange =
                |request: &d::DispatcherRequest| dispatcher_exchange_at(dispatcher_path, request);
            let version = dispatcher_exchange(&d::DispatcherRequest::Version {
                contract_version: 1,
            })?;
            let recovery_pending = version.is_recovery_pending();
            let reported = version
                .identity
                .filter(|_| (version.ok || recovery_pending) && version.contract_version == 1)
                .ok_or(ServiceError::UnauthorizedClient)?;
            if expected.is_some_and(|expected| {
                expected.manifest_sha256 != reported.manifest_sha256
                    || expected.container_version != reported.container_version
                    || (version.running || recovery_pending) && expected != &reported
            }) {
                return Err(ServiceError::UnauthorizedClient);
            }
            if recovery_pending {
                // Version already attempted cleanup on the retained engine.
                return Ok(Response::failure(d::DISPATCHER_RECOVERY_PENDING));
            }
            let identity = expected.unwrap_or(&reported).clone();
            if matches!(request, Request::Stop { .. }) {
                let stopped = dispatcher_exchange(&d::DispatcherRequest::Stop {
                    contract_version: 1,
                    identity: identity.clone(),
                })?;
                return if stopped.ok
                    && !stopped.running
                    && stopped.contract_version == 1
                    && stopped.identity.as_ref() == Some(&identity)
                {
                    Ok(Response::success(Some(crate::ServiceTunnelState::Stopped)))
                } else {
                    Err(ServiceError::Backend("dispatcher_stop_failed".into()))
                };
            }
            // Version may bring up a verified engine to discover its private
            // capabilities, but never starts a tunnel. Unbound Common queries
            // retain their passive pre-auth behavior; only a bound runtime may
            // acquire lifecycle authority. Status/Stop/Attach remain passive.
            let starts_engine = is_tunnel_start(&request)
                || (matches!(&request, Request::Version { .. })
                    && !version.running
                    && (self.common.is_none() || expected.is_some()));
            if !starts_engine {
                if !version.running {
                    match request {
                        Request::Status { .. } | Request::StopIfUnowned { .. } => {
                            return Ok(Response::success(Some(crate::ServiceTunnelState::Stopped)));
                        }
                        Request::Version { .. } => {
                            let mut response = Response::success(None);
                            response.service_version = Some(identity.runtime_version);
                            return Ok(response);
                        }
                        // Linux's authenticated private endpoint can read persisted
                        // diagnostics without creating a tunnel engine.
                        #[cfg(any(target_os = "linux", test))]
                        Request::Diagnostics { .. } => {}
                        #[cfg(any(target_os = "linux", target_os = "macos"))]
                        Request::KillSwitch {
                            action:
                                nelomai_client_tunnel::KillSwitchAction::Status
                                | nelomai_client_tunnel::KillSwitchAction::Release,
                            ..
                        } => {}
                        Request::UpdateBlockedSplit { .. } => {}
                        Request::UpdateLiveSplit { .. } => {
                            return Ok(Response::failure("desktop_live_split_busy"));
                        }
                        _ => return Err(ServiceError::Backend("engine_not_running".into())),
                    }
                }
            } else {
                check_dispatch()?;
                let started = dispatcher_exchange_at_guarded(
                    dispatcher_path,
                    &d::DispatcherRequest::Start {
                        contract_version: 1,
                        identity: identity.clone(),
                    },
                    check_dispatch,
                )?;
                if !started.ok
                    || !started.running
                    || started.contract_version != 1
                    || started.identity.as_ref() != Some(&identity)
                {
                    return Err(ServiceError::Backend("dispatcher_start_failed".into()));
                }
            }
        }
        // Keep protocol v5 engines (including embedded Stable) compatible.
        // This translation happens AFTER the lifecycle Stop interception, so
        // the engine's ordinary Stop retains its pair ownership guard.
        if matches!(request, Request::StopIfUnowned { .. }) {
            request = Request::stop();
        }
        check_dispatch()?;
        let mut stream = UnixStream::connect(&self.path).map_err(transport_error)?;
        configure_stream(&stream)?;
        let frame = encode_request(&request)?;
        // A cancellation may have arrived while connecting to the private
        // engine. A request that has already started writing can finish.
        check_dispatch()?;
        stream.write_all(&frame).map_err(transport_error)?;
        let deadline = (is_tunnel_start(&request)
            && (cfg!(target_os = "macos")
                || (cfg!(target_os = "linux") && matches!(request, Request::Redundant { .. }))))
        .then(|| Instant::now() + START_REPLY_TIMEOUT);
        match read_frame(&mut stream, deadline) {
            Ok(response) => decode_response(&response),
            // Common propagates product codes, but collapses transport errors
            // into a generic failed exchange. Leave compensation to the exact
            // owner recorded before dispatch. Never replay a possibly live Start.
            Err(error @ ServiceError::StartReply(_)) => Ok(Response::failure(error.code())),
            Err(error) => Err(error),
        }
    }
}

pub fn dispatcher_exchange(
    request: &nelomai_contracts::dispatcher::DispatcherRequest,
) -> Result<nelomai_contracts::dispatcher::DispatcherResponse, ServiceError> {
    dispatcher_exchange_at(Path::new(crate::DISPATCHER_SOCKET_PATH), request)
}

fn dispatcher_exchange_at(
    path: &Path,
    request: &nelomai_contracts::dispatcher::DispatcherRequest,
) -> Result<nelomai_contracts::dispatcher::DispatcherResponse, ServiceError> {
    dispatcher_exchange_at_guarded(path, request, || Ok(()))
}

fn dispatcher_exchange_at_guarded(
    path: &Path,
    request: &nelomai_contracts::dispatcher::DispatcherRequest,
    check_dispatch: impl FnOnce() -> Result<(), ServiceError>,
) -> Result<nelomai_contracts::dispatcher::DispatcherResponse, ServiceError> {
    use nelomai_contracts::dispatcher as d;
    let mut stream = UnixStream::connect(path).map_err(dispatcher_transport_error)?;
    configure_stream(&stream)?;
    let frame = d::encode_frame(request).map_err(transport_error)?;
    check_dispatch()?;
    stream
        .write_all(&frame)
        .map_err(dispatcher_transport_error)?;
    let frame =
        d::read_frame(&mut stream, d::MAX_DISPATCHER_FRAME).map_err(dispatcher_transport_error)?;
    let response: d::DispatcherResponse = serde_json::from_slice(
        d::frame_body(&frame, d::MAX_DISPATCHER_FRAME).map_err(transport_error)?,
    )
    .map_err(|_| ServiceError::InvalidRequest)?;
    if response.contract_version == 1
        && !response.ok
        && !response.running
        && response.identity.is_none()
        && response.error.as_deref() == Some(DISPATCHER_BUSY)
    {
        return Err(ServiceError::DispatcherBusy);
    }
    Ok(response)
}

#[async_trait]
impl ServiceTransport for UnixSocketTransport {
    async fn exchange(&self, request: Request) -> Result<Response, ServiceError> {
        let transport = self.clone();
        tokio::task::spawn_blocking(move || transport.exchange_blocking(request, || Ok(())))
            .await
            .map_err(|_| ServiceError::Backend("helper_task_failed".to_string()))?
    }

    #[cfg(target_os = "macos")]
    async fn exchange_wake_mutation(
        &self,
        request: Request,
        guard: WakeDispatchGuard,
    ) -> Result<Response, ServiceError> {
        if !request.allows_wake_dispatch() {
            return Err(ServiceError::InvalidRequest);
        }
        self.exchange_guarded(
            request,
            move || guard.is_current(),
            ServiceError::WakeDispatchDeferred,
        )
        .await
    }

    #[cfg(target_os = "macos")]
    async fn exchange_stall_rebind(
        &self,
        guard: StallRebindGuard,
    ) -> Result<Response, ServiceError> {
        self.exchange_guarded(
            Request::rebind_udp(),
            move || guard.is_current(),
            ServiceError::Backend("udp_rebind_cancelled".into()),
        )
        .await
    }
}

pub fn bind_listener(path: &Path, socket_owner_uid: u32) -> io::Result<UnixListener> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "socket has no parent"))?;
    validate_parent_directory(parent)?;

    if let Ok(metadata) = fs::symlink_metadata(path) {
        let trusted_owner =
            metadata.uid() == unsafe { libc::geteuid() } || metadata.uid() == socket_owner_uid;
        if !metadata.file_type().is_socket() || !trusted_owner {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "refusing to replace an untrusted socket path",
            ));
        }
        fs::remove_file(path)?;
    }

    let listener = UnixListener::bind(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    if unsafe { libc::chown(path_to_c_string(path)?.as_ptr(), socket_owner_uid, u32::MAX) } != 0 {
        let error = io::Error::last_os_error();
        let _ = fs::remove_file(path);
        return Err(error);
    }
    Ok(listener)
}

pub fn serve_one<B: ServiceTunnelBackend>(
    listener: &UnixListener,
    policy: &ClientPolicy,
    handler: &mut TunnelRequestHandler<B>,
) -> Result<(), ServiceError> {
    let (mut stream, _) = listener.accept().map_err(transport_error)?;
    configure_stream(&stream)?;
    let identity = peer_identity(&stream).map_err(transport_error)?;
    authorize_peer(policy, &identity)?;

    let response = match read_frame(&mut stream, None).and_then(|frame| decode_request(&frame)) {
        Ok(request) => {
            let watchdog = RequestWatchdog::arm()?;
            let response = handler.handle(request);
            watchdog.complete();
            response
        }
        Err(error) => Response::failure(error.code()),
    };
    let frame = encode_response(&response)?;
    stream.write_all(&frame).map_err(transport_error)?;
    stream.flush().map_err(transport_error)
}

/// Credentials and executable identity come from the connected kernel peer,
/// never from request fields. Failure to resolve the process is fail-closed.
pub fn peer_identity(stream: &UnixStream) -> io::Result<ClientIdentity> {
    let uid = peer_uid(stream)?;
    #[cfg(target_os = "linux")]
    let process_path = {
        let mut credentials: libc::ucred = unsafe { std::mem::zeroed() };
        let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let result = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut credentials as *mut libc::ucred).cast(),
                &mut length,
            )
        };
        if result != 0
            || length as usize != std::mem::size_of::<libc::ucred>()
            || credentials.pid <= 0
            || credentials.uid != uid
        {
            return Err(io::Error::other("peer identity unavailable"));
        }
        fs::read_link(format!("/proc/{}/exe", credentials.pid))?
    };
    #[cfg(target_os = "macos")]
    let process_path = {
        let mut pid: libc::pid_t = 0;
        let mut length = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
        let result = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                0,
                libc::LOCAL_PEERPID,
                (&mut pid as *mut libc::pid_t).cast(),
                &mut length,
            )
        };
        if result != 0 || length as usize != std::mem::size_of::<libc::pid_t>() || pid <= 0 {
            return Err(io::Error::other("peer process unavailable"));
        }
        let mut path = vec![0u8; 4096];
        let count = unsafe { libc::proc_pidpath(pid, path.as_mut_ptr().cast(), path.len() as u32) };
        if count <= 0 {
            return Err(io::Error::last_os_error());
        }
        let end = path
            .iter()
            .position(|byte| *byte == 0)
            .ok_or_else(|| io::Error::other("invalid peer path"))?;
        use std::os::unix::ffi::OsStringExt;
        PathBuf::from(std::ffi::OsString::from_vec(path[..end].to_vec()))
    };
    Ok(ClientIdentity { uid, process_path })
}

#[cfg(target_os = "macos")]
pub fn peer_uid(stream: &UnixStream) -> io::Result<u32> {
    let mut uid = 0;
    let mut gid = 0;
    // SAFETY: getpeereid writes to two correctly sized values and retains no pointers.
    let result = unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) };
    if result == 0 {
        Ok(uid)
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(target_os = "linux")]
pub fn peer_uid(stream: &UnixStream) -> io::Result<u32> {
    let mut credentials = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: getsockopt writes one ucred into a correctly sized buffer.
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut credentials as *mut libc::ucred as *mut libc::c_void,
            &mut length,
        )
    };
    if result == 0 && length as usize == std::mem::size_of::<libc::ucred>() {
        Ok(credentials.uid)
    } else if result == 0 {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid peer credentials",
        ))
    } else {
        Err(io::Error::last_os_error())
    }
}

fn validate_parent_directory(path: &Path) -> io::Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    let mode = metadata.permissions().mode();
    if !metadata.is_dir()
        || metadata.file_type().is_symlink()
        || metadata.uid() != unsafe { libc::geteuid() }
        || mode & 0o022 != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "socket directory is not trusted",
        ));
    }
    Ok(())
}

pub fn serve_dispatcher_one(
    listener: &UnixListener,
    owner: &Arc<Mutex<ProcessDispatcher>>,
    private: bool,
) -> Result<(), ServiceError> {
    serve_dispatcher_connection(listener, owner, private, None)
}

#[cfg(any(target_os = "linux", test))]
pub fn serve_dispatcher_lifecycle_one(
    listener: &UnixListener,
    owner: &Arc<Mutex<ProcessDispatcher>>,
    broker: &BrokerPolicy,
) -> Result<(), ServiceError> {
    serve_dispatcher_connection(listener, owner, false, Some(broker))
}

fn serve_dispatcher_connection(
    listener: &UnixListener,
    owner: &Arc<Mutex<ProcessDispatcher>>,
    private: bool,
    busy_broker: Option<&BrokerPolicy>,
) -> Result<(), ServiceError> {
    let (mut stream, _) = listener.accept().map_err(transport_error)?;
    configure_stream(&stream)?;
    let watchdog = RequestWatchdog::arm()?;
    let result = (|| {
        let identity = peer_identity(&stream).map_err(transport_error)?;
        let address = listener.local_addr().map_err(transport_error)?;
        let directory = address
            .as_pathname()
            .and_then(Path::parent)
            .ok_or(ServiceError::InvalidRequest)?;
        match (
            serve_dispatcher_stream(&mut stream, &identity, owner, private, directory),
            busy_broker,
        ) {
            (Err(ServiceError::DispatcherBusy), Some(broker)) => {
                reply_dispatcher_busy(&mut stream, &identity, broker)
            }
            (result, _) => result,
        }
    })();
    watchdog.complete();
    result
}

fn reply_dispatcher_busy(
    stream: &mut (impl Read + Write),
    identity: &ClientIdentity,
    broker: &BrokerPolicy,
) -> Result<(), ServiceError> {
    use nelomai_contracts::dispatcher as d;
    broker
        .authorize_classified(&identity.uid.to_string(), &identity.process_path)
        .map_err(|error| ServiceError::BrokerRejected(error.reason))?;

    // Drain the authorized request before closing the socket so the peer
    // receives the negative reply. The retry passes normal dispatch checks.
    let frame = d::read_frame(stream, d::MAX_DISPATCHER_FRAME).map_err(transport_error)?;
    let mut response = d::DispatcherResponse::failure();
    if d::decode_request(&frame).is_ok() {
        response.error = Some(DISPATCHER_BUSY.into());
    }
    let output = d::encode_frame(&response).map_err(transport_error)?;
    stream.write_all(&output).map_err(transport_error)?;
    stream.flush().map_err(transport_error)
}

fn serve_dispatcher_stream(
    stream: &mut (impl Read + Write),
    identity: &ClientIdentity,
    owner: &Arc<Mutex<ProcessDispatcher>>,
    private: bool,
    _runtime_directory: &Path,
) -> Result<(), ServiceError> {
    use nelomai_contracts::dispatcher as d;
    let mut dispatcher = owner.try_lock().map_err(|error| match error {
        std::sync::TryLockError::WouldBlock => ServiceError::DispatcherBusy,
        std::sync::TryLockError::Poisoned(_) => {
            ServiceError::Backend("dispatcher_lock_poisoned".into())
        }
    })?;
    dispatcher
        .authorize_broker(&identity.uid.to_string(), &identity.process_path)
        .map_err(|error| ServiceError::BrokerRejected(error.reason))?;
    let frame = d::read_frame(
        stream,
        if private {
            MAX_FRAME_SIZE
        } else {
            d::MAX_DISPATCHER_FRAME
        },
    )
    .map_err(transport_error)?;
    let output = if private {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        if let Ok(request) = decode_request(&frame) {
            use nelomai_client_tunnel::{KillSwitchAction, KillSwitchState};
            if request.protocol_version() == crate::PROTOCOL_VERSION
                && matches!(
                    request,
                    Request::KillSwitch {
                        action: KillSwitchAction::Status | KillSwitchAction::Release,
                        ..
                    } | Request::UpdateBlockedSplit { .. }
                )
            {
                let lifecycle = dispatcher.handle(
                    d::DispatcherRequest::Status {
                        contract_version: 1,
                    },
                    &mut |_, _| Err(d::blocked()),
                );
                if lifecycle.ok && !lifecycle.running {
                    use crate::member_network::diagnostic::{
                        KillSwitchStatusFailure, KillSwitchTrace, PairFailure, Stage,
                    };
                    let mut trace = match &request {
                        Request::KillSwitch { action, .. } => Some(KillSwitchTrace::new(*action)),
                        _ => None,
                    };
                    let operation = (|| -> Result<_, ServiceError> {
                        let engine = d::MutationGuard::at(
                            &dispatcher.installation.root.join("engine-owner.lock"),
                        );
                        let _engine = match &mut trace {
                            Some(trace) => trace.io(Stage::SessionJournal, engine),
                            None => engine,
                        }
                        .map_err(transport_error)?;
                        let boot = crate::backend::platform_boot_identity();
                        let boot = match &mut trace {
                            Some(trace) => trace.service(Stage::NativeIdentity, boot),
                            None => boot,
                        }?;
                        let guard = crate::backend::platform_killswitch::Guard::open(
                            _runtime_directory,
                            &boot,
                            identity.uid,
                        );
                        let mut guard = match &mut trace {
                            Some(trace) => trace.io(Stage::NetworkJournal, guard),
                            None => guard,
                        }
                        .map_err(transport_error)?;
                        match request {
                            Request::KillSwitch {
                                action: KillSwitchAction::Release,
                                ..
                            } => {
                                let result = guard.release();
                                match &mut trace {
                                    Some(trace) => trace.io(Stage::Firewall, result),
                                    None => result,
                                }
                                .map_err(transport_error)?;
                                Ok(KillSwitchState::Off)
                            }
                            Request::KillSwitch {
                                action: KillSwitchAction::Status,
                                ..
                            } => {
                                #[cfg(target_os = "linux")]
                                let status_error =
                                    crate::backend::platform_killswitch::status_error;
                                #[cfg(target_os = "macos")]
                                let status_error = transport_error;
                                let result = guard.status();
                                match &mut trace {
                                    Some(trace) => trace.io(Stage::Firewall, result),
                                    None => result,
                                }
                                .map_err(status_error)
                            }
                            Request::UpdateBlockedSplit { options, .. } => {
                                options
                                    .validate()
                                    .map_err(|_| ServiceError::InvalidRequest)?;
                                guard
                                    .refresh_blocked_split(&options)
                                    .map_err(crate::blocked_split_error)
                            }
                            _ => Err(ServiceError::InvalidRequest),
                        }
                    })();
                    if let Some(trace) = trace {
                        static LAST_COLD_KILLSWITCH_STATUS_FAILURE: Mutex<
                            Option<KillSwitchStatusFailure>,
                        > = Mutex::new(None);
                        let failure = LAST_COLD_KILLSWITCH_STATUS_FAILURE
                            .lock()
                            .ok()
                            .and_then(|mut last| trace.failure_to_report(&operation, &mut last));
                        if let Some(failure) = failure {
                            let line = failure.log_line();
                            PairFailure::emit_line(&line);
                            #[cfg(target_os = "linux")]
                            crate::backend::DiagnosticJournal::persistent(_runtime_directory)
                                .record("kill_switch_failure", &line);
                        }
                    }
                    let mut response = match operation {
                        Ok(state) => {
                            let mut response = Response::success(None);
                            response.killswitch = Some(state);
                            response
                        }
                        Err(error) => Response::failure(error.code()),
                    };
                    response.desktop_killswitch_v1 = true;
                    response.desktop_killswitch_split_v1 = true;
                    let output = encode_response(&response)?;
                    drop(dispatcher);
                    stream.write_all(&output).map_err(transport_error)?;
                    return stream.flush().map_err(transport_error);
                }
            }
        }
        #[cfg(any(target_os = "linux", test))]
        if matches!(
            decode_request(&frame),
            Ok(Request::Diagnostics {
                protocol_version: crate::PROTOCOL_VERSION
            })
        ) && !dispatcher
            .handle(
                d::DispatcherRequest::Status {
                    contract_version: 1,
                },
                &mut |_, _| Err(d::blocked()),
            )
            .running
        {
            let mut response = Response::success(None);
            response.diagnostics = Some(crate::backend::persisted_diagnostics(_runtime_directory));
            let output = encode_response(&response)?;
            drop(dispatcher);
            stream.write_all(&output).map_err(transport_error)?;
            return stream.flush().map_err(transport_error);
        }
        dispatcher
            .relay(&frame, &mut |_, _| Err(d::blocked()))
            .map_err(transport_error)?
    } else {
        let response = d::decode_request(&frame)
            .map(|request| dispatcher.handle(request, &mut |_, _| Err(d::blocked())))
            .unwrap_or_else(|_| d::DispatcherResponse::failure());
        d::encode_frame(&response).map_err(transport_error)?
    };
    // The reply can trigger the next request on the other socket before
    // write_all returns. Dispatch is complete; release ownership first.
    drop(dispatcher);
    stream.write_all(&output).map_err(transport_error)?;
    stream.flush().map_err(transport_error)
}

/// Try the initial Stop after a dispatcher restart. A pending cleanup keeps
/// the same verified owner available for subsequent lifecycle requests.
pub fn recover_dispatcher(
    owner: &mut nelomai_contracts::dispatcher::ProcessDispatcher,
) -> Result<bool, ServiceError> {
    use nelomai_contracts::dispatcher as d;
    if !owner
        .installation
        .root
        .join(d::ACTIVE_ENGINE_NAME)
        .try_exists()
        .map_err(transport_error)?
    {
        return Ok(true);
    }
    let watchdog = RequestWatchdog::arm()?;
    let response = owner.handle(
        d::DispatcherRequest::Stop {
            contract_version: 1,
            identity: owner.layout.identity.clone(),
        },
        &mut |_, _| Err(d::blocked()),
    );
    watchdog.complete();
    Ok(response.ok
        && !response.running
        && response.identity.as_ref() == Some(&owner.layout.identity))
}

fn configure_stream(stream: &UnixStream) -> Result<(), ServiceError> {
    stream
        .set_read_timeout(Some(IO_TIMEOUT))
        .map_err(transport_error)?;
    stream
        .set_write_timeout(Some(IO_TIMEOUT))
        .map_err(transport_error)
}

fn is_tunnel_start(request: &Request) -> bool {
    matches!(request, Request::Start { .. })
        || matches!(request, Request::Redundant { request, .. } if request.is_start())
}

fn read_frame(
    stream: &mut UnixStream,
    start_deadline: Option<Instant>,
) -> Result<Vec<u8>, ServiceError> {
    let mut read = |mut bytes: &mut [u8]| {
        let Some(deadline) = start_deadline else {
            return stream
                .read_exact(bytes)
                .map_err(|_| ServiceError::TruncatedFrame);
        };
        while !bytes.is_empty() {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(ServiceError::StartReply(io::ErrorKind::TimedOut));
            }
            // Darwin can reject SO_RCVTIMEO after the peer closes even when
            // the entire reply is buffered. Drain it on POLLHUP as well.
            let mut fd = libc::pollfd {
                fd: stream.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            let millis = remaining.as_millis().clamp(1, i32::MAX as u128) as i32;
            // SAFETY: fd is a single live descriptor borrowed from stream.
            let ready = unsafe { libc::poll(&mut fd, 1, millis) };
            if ready == 0 {
                continue;
            }
            if ready > 0 {
                // SAFETY: bytes is a writable slice. A spurious wakeup must
                // not turn into a blocking read past the shared deadline.
                let n = unsafe {
                    libc::recv(
                        fd.fd,
                        bytes.as_mut_ptr().cast(),
                        bytes.len(),
                        libc::MSG_DONTWAIT,
                    )
                };
                if n == 0 {
                    return Err(ServiceError::StartReply(io::ErrorKind::UnexpectedEof));
                }
                if n > 0 {
                    bytes = &mut bytes[n as usize..];
                    continue;
                }
            }
            let error = io::Error::last_os_error().kind();
            if !matches!(
                error,
                io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
            ) {
                return Err(ServiceError::StartReply(error));
            }
        }
        Ok(())
    };
    let mut length_bytes = [0; 4];
    read(&mut length_bytes)?;
    let body_length = u32::from_le_bytes(length_bytes) as usize;
    if body_length > MAX_FRAME_SIZE {
        return Err(ServiceError::FrameTooLarge);
    }

    let mut frame = Vec::with_capacity(body_length + 4);
    frame.extend_from_slice(&length_bytes);
    frame.resize(body_length + 4, 0);
    read(&mut frame[4..])?;
    Ok(frame)
}

fn dispatcher_transport_error(error: io::Error) -> ServiceError {
    match error.kind() {
        // Unix socket deadlines can surface as EAGAIN (WouldBlock).
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => ServiceError::DispatcherTimeout,
        _ => transport_error(error),
    }
}

fn transport_error(error: io::Error) -> ServiceError {
    ServiceError::Backend(error.to_string())
}

fn path_to_c_string(path: &Path) -> io::Result<std::ffi::CString> {
    use std::os::unix::ffi::OsStrExt;

    std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains a null byte"))
}

#[cfg(test)]
#[path = "../tests/support/mod.rs"]
mod dispatcher_test_support;

#[cfg(test)]
mod dispatcher_response_tests {
    use super::*;
    use nelomai_contracts::dispatcher as d;
    use std::sync::mpsc;

    #[test]
    fn start_reply_distinguishes_deadline_from_eof_on_header_and_body() {
        for prefix in [vec![2, 0], vec![2, 0, 0, 0, b'{']] {
            for eof in [false, true] {
                let (mut client, mut peer) = UnixStream::pair().unwrap();
                configure_stream(&client).unwrap();
                peer.write_all(&prefix).unwrap();
                if eof {
                    peer.shutdown(std::net::Shutdown::Write).unwrap();
                }
                let deadline = Instant::now() + Duration::from_millis(100);
                let error = read_frame(&mut client, Some(deadline)).unwrap_err();
                let expected = if eof {
                    "service_start_reply_eof"
                } else {
                    "service_start_reply_timeout"
                };
                assert_eq!(error.code(), expected);
            }
        }
        assert_eq!(
            ServiceError::StartReply(io::ErrorKind::ConnectionReset).code(),
            "service_start_reply_io"
        );
        let (mut client, mut peer) = UnixStream::pair().unwrap();
        peer.write_all(&0u32.to_le_bytes()).unwrap();
        assert_eq!(
            read_frame(&mut client, Some(Instant::now()))
                .unwrap_err()
                .code(),
            "service_start_reply_timeout"
        );
        assert_eq!(read_frame(&mut client, None).unwrap(), [0; 4]);
    }

    #[test]
    fn start_reply_drains_buffered_bytes_after_peer_close() {
        let frame = [2, 0, 0, 0, b'{', b'}'];
        for length in [2, 5, frame.len()] {
            let (mut client, mut peer) = UnixStream::pair().unwrap();
            configure_stream(&client).unwrap();
            peer.write_all(&frame[..length]).unwrap();
            drop(peer);
            let result = read_frame(&mut client, Some(Instant::now() + Duration::from_secs(1)));
            if length == frame.len() {
                assert_eq!(result.unwrap(), frame);
            } else {
                assert_eq!(result.unwrap_err().code(), "service_start_reply_eof");
            }
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn delayed_start_keeps_one_request_and_a_lost_reply_allows_status_then_stop() {
        use crate::ServiceTunnelState::{Running, Stopped};
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("private.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let server = std::thread::spawn(move || {
            // exchange_bound lowers each StopIfUnowned below to protocol v5
            // Stop on the private socket. Check the actual wire sequence.
            for expected in [
                Request::start("first".into()),
                Request::stop(),
                Request::start("second".into()),
                Request::status(),
                Request::stop(),
            ] {
                let (mut socket, _) = listener.accept().unwrap();
                configure_stream(&socket).unwrap();
                let frame = read_frame(&mut socket, None).unwrap();
                assert_eq!(frame, encode_request(&expected).unwrap());
                if let Request::Start { configuration, .. } = &expected {
                    if configuration.as_str() == "second" {
                        socket.write_all(&[1, 0]).unwrap();
                        continue;
                    }
                    std::thread::sleep(IO_TIMEOUT + Duration::from_millis(250));
                }
                let state = if matches!(expected, Request::Stop { .. }) {
                    Stopped
                } else {
                    Running
                };
                socket
                    .write_all(&encode_response(&Response::success(Some(state))).unwrap())
                    .unwrap();
            }
        });
        let transport = UnixSocketTransport::new(path);
        let exchange = |request| transport.exchange_blocking(request, || Ok(())).unwrap();
        assert_eq!(
            exchange(Request::start("first".into())).state,
            Some(Running)
        );
        assert_eq!(exchange(Request::stop_if_unowned()).state, Some(Stopped));
        let lost = exchange(Request::start("second".into()));
        assert!(!lost.ok);
        assert_eq!(lost.error_code.as_deref(), Some("service_start_reply_eof"));
        assert_eq!(exchange(Request::status()).state, Some(Running));
        assert_eq!(exchange(Request::stop_if_unowned()).state, Some(Stopped));
        server.join().unwrap();
    }

    #[test]
    fn bound_unix_transport_reports_pending_cleanup_until_the_same_engine_stops() {
        check_pending_cleanup(false);
    }

    #[test]
    fn cold_dispatcher_can_serve_pending_cleanup_and_retry_the_same_engine() {
        check_pending_cleanup(true);
    }

    fn check_pending_cleanup(cold: bool) {
        let (root, owner) = super::dispatcher_test_support::owned_dispatcher();
        fs::write(root.path().join("observe-test-stops"), []).unwrap();
        let refuse = root.path().join("refuse-test-stop");
        fs::write(&refuse, []).unwrap();
        let expected = {
            let mut dispatcher = owner.lock().unwrap();
            let expected = dispatcher.layout.identity.clone();
            if cold {
                fs::write(
                    root.path().join(d::ACTIVE_ENGINE_NAME),
                    serde_json::to_vec(&expected).unwrap(),
                )
                .unwrap();
                // This is the startup step that precedes binding the sockets.
                assert!(!recover_dispatcher(&mut dispatcher).unwrap());
                assert!(root.path().join(d::ACTIVE_ENGINE_NAME).exists());
            } else {
                let started = dispatcher.handle(
                    d::DispatcherRequest::Start {
                        contract_version: 1,
                        identity: expected.clone(),
                    },
                    &mut |_, _| Err(d::blocked()),
                );
                assert!(started.ok && started.running);
            }
            expected
        };
        let lifecycle_path = root.path().join("lifecycle.sock");
        let lifecycle = bind_listener(&lifecycle_path, unsafe { libc::geteuid() }).unwrap();
        lifecycle.set_nonblocking(true).unwrap();
        let (done, finished) = mpsc::channel();
        let server_owner = owner.clone();
        let server = std::thread::spawn(move || {
            let broker = server_owner.lock().unwrap().layout.broker.clone();
            while matches!(finished.try_recv(), Err(mpsc::TryRecvError::Empty)) {
                match serve_dispatcher_lifecycle_one(&lifecycle, &server_owner, &broker) {
                    Ok(()) => (),
                    Err(ServiceError::Backend(_)) => std::thread::sleep(Duration::from_millis(5)),
                    Err(error) => panic!("unexpected lifecycle server error: {error:?}"),
                }
            }
        });
        let binding = d::CommonEngineBinding::default();
        binding.bind(expected).unwrap();
        // There is no private socket. Pending requests must end in preflight.
        let transport = UnixSocketTransport::with_dispatcher(
            root.path().join("missing-private.sock"),
            lifecycle_path,
        )
        .for_common(binding);
        let exchange = |request| transport.exchange_blocking(request, || Ok(()));
        let first = exchange(Request::stop());
        let pending = [
            Request::status(),
            Request::version(),
            Request::stop(),
            Request::stop_if_unowned(),
            Request::start("unused".into()),
        ]
        .map(&exchange);
        let retained_marker = root.path().join(d::ACTIVE_ENGINE_NAME).exists();
        fs::remove_file(refuse).unwrap();
        let stopped = exchange(Request::stop());
        done.send(()).unwrap();
        server.join().unwrap();

        if cold {
            let first = first.unwrap();
            assert!(!first.ok);
            assert_eq!(
                first.error_code.as_deref(),
                Some(d::DISPATCHER_RECOVERY_PENDING)
            );
        } else {
            assert!(
                matches!(first, Err(ServiceError::Backend(code)) if code == "dispatcher_stop_failed")
            );
        }
        for reply in pending {
            let reply = reply.unwrap();
            assert!(!reply.ok);
            assert_eq!(
                reply.error_code.as_deref(),
                Some(d::DISPATCHER_RECOVERY_PENDING)
            );
            assert_eq!(reply.state, None);
        }
        assert!(retained_marker);
        let stopped = stopped.unwrap();
        assert!(stopped.ok);
        assert_eq!(stopped.state, Some(crate::ServiceTunnelState::Stopped));
        assert!(!root.path().join(d::ACTIVE_ENGINE_NAME).exists());
        let pids = fs::read_to_string(root.path().join("test-stop-pids")).unwrap();
        let pids: Vec<_> = pids.lines().collect();
        assert_eq!(pids.len(), if cold { 8 } else { 7 });
        assert!(pids.iter().all(|pid| *pid == pids[0]));
    }

    #[test]
    fn unix_transport_rejects_pending_cleanup_from_an_unverified_identity() {
        let root = tempfile::tempdir().unwrap();
        let expected = d::EngineIdentity {
            slot: nelomai_contracts::RuntimeSlot::Latest,
            runtime_version: "0.5.0".into(),
            runtime_contract_version: 1,
            container_version: "0.5.0".into(),
            manifest_sha256: "a".repeat(64),
        };
        let pending = d::DispatcherResponse {
            contract_version: 1,
            ok: false,
            identity: Some(expected.clone()),
            running: false,
            error: Some(d::DISPATCHER_RECOVERY_PENDING.into()),
        };
        for (index, response) in [
            d::DispatcherResponse {
                identity: Some(d::EngineIdentity {
                    slot: nelomai_contracts::RuntimeSlot::Stable,
                    ..expected.clone()
                }),
                ..pending.clone()
            },
            d::DispatcherResponse {
                identity: Some(d::EngineIdentity {
                    manifest_sha256: "b".repeat(64),
                    ..expected.clone()
                }),
                ..pending.clone()
            },
            d::DispatcherResponse {
                identity: None,
                ..pending.clone()
            },
            d::DispatcherResponse {
                contract_version: 2,
                ..pending.clone()
            },
            d::DispatcherResponse {
                running: true,
                ..pending.clone()
            },
        ]
        .into_iter()
        .enumerate()
        {
            let lifecycle_path = root.path().join(format!("lifecycle-{index}.sock"));
            let lifecycle = UnixListener::bind(&lifecycle_path).unwrap();
            let server = std::thread::spawn(move || {
                let (mut stream, _) = lifecycle.accept().unwrap();
                configure_stream(&stream).unwrap();
                let frame = d::read_frame(&mut stream, d::MAX_DISPATCHER_FRAME).unwrap();
                assert!(matches!(
                    d::decode_request(&frame).unwrap(),
                    d::DispatcherRequest::Version {
                        contract_version: 1
                    }
                ));
                stream
                    .write_all(&d::encode_frame(&response).unwrap())
                    .unwrap();
            });
            let binding = d::CommonEngineBinding::default();
            binding.bind(expected.clone()).unwrap();
            let transport = UnixSocketTransport::with_dispatcher(
                root.path().join("missing-private.sock"),
                lifecycle_path,
            )
            .for_common(binding);
            let result = transport.exchange_blocking(Request::stop_if_unowned(), || Ok(()));
            server.join().unwrap();
            assert!(matches!(result, Err(ServiceError::UnauthorizedClient)));
        }
    }

    #[tokio::test]
    async fn stopped_linux_diagnostics_read_private_logs_without_starting_engine() {
        let (root, owner) = super::dispatcher_test_support::owned_dispatcher();
        {
            let mut dispatcher = owner.lock().unwrap();
            let identity = dispatcher.layout.identity.clone();
            assert!(
                dispatcher
                    .handle(
                        d::DispatcherRequest::Start {
                            contract_version: 1,
                            identity: identity.clone()
                        },
                        &mut |_, _| Err(d::blocked())
                    )
                    .running
            );
            let stopped = dispatcher.handle(
                d::DispatcherRequest::Stop {
                    contract_version: 1,
                    identity,
                },
                &mut |_, _| Err(d::blocked()),
            );
            assert!(stopped.ok && !stopped.running);
        }
        fs::write(
            root.path().join("userspace-tunnel.log"),
            "ERROR: handshake timeout\n",
        )
        .unwrap();
        fs::set_permissions(
            root.path().join("userspace-tunnel.log"),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        let lifecycle_path = root.path().join("lifecycle.sock");
        let private_path = root.path().join("private.sock");
        let lifecycle = bind_listener(&lifecycle_path, unsafe { libc::geteuid() }).unwrap();
        let private = bind_listener(&private_path, unsafe { libc::geteuid() }).unwrap();
        private.set_nonblocking(true).unwrap();
        let lifecycle_owner = owner.clone();
        let lifecycle_thread =
            std::thread::spawn(move || serve_dispatcher_one(&lifecycle, &lifecycle_owner, false));
        let private_owner = owner.clone();
        let (done, finished) = mpsc::channel();
        let private_thread = std::thread::spawn(move || loop {
            if let Ok(()) = serve_dispatcher_one(&private, &private_owner, true) {
                break;
            }
            if finished.try_recv().is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        });
        let binding = d::CommonEngineBinding::default();
        binding
            .bind(owner.lock().unwrap().layout.identity.clone())
            .unwrap();
        let controller = crate::UnixTunnelController::new(
            UnixSocketTransport::with_dispatcher(private_path, lifecycle_path).for_common(binding),
        );
        let result = controller.diagnostics().await;
        let _ = done.send(());
        lifecycle_thread.join().unwrap().unwrap();
        private_thread.join().unwrap();
        let log = result.expect("stopped engine must not hide persisted diagnostics");
        assert!(log.contains("source=persisted"));
        assert!(log.contains("ERROR: handshake timeout"));
        assert!(!root.path().join(d::ACTIVE_ENGINE_NAME).exists());
        assert!(
            !owner
                .lock()
                .unwrap()
                .handle(
                    d::DispatcherRequest::Status {
                        contract_version: 1
                    },
                    &mut |_, _| Err(d::blocked())
                )
                .running
        );
        assert_eq!(
            fs::metadata(root.path().join("userspace-tunnel.log"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }

    struct PublishedResponseGate {
        stream: UnixStream,
        release: Option<mpsc::Receiver<()>>,
    }

    #[test]
    fn persisted_diagnostics_still_require_verified_broker_and_protocol() {
        let (root, owner) = super::dispatcher_test_support::owned_dispatcher();
        use d::BrokerDenial;
        for (peer, reason) in [
            (
                ClientIdentity {
                    uid: unsafe { libc::geteuid() } + 1,
                    process_path: std::env::current_exe().unwrap(),
                },
                BrokerDenial::UidMismatch,
            ),
            (
                ClientIdentity {
                    uid: unsafe { libc::geteuid() },
                    process_path: PathBuf::from("/untrusted-client"),
                },
                BrokerDenial::PathMismatch,
            ),
        ] {
            let mut stream = io::Cursor::new(encode_request(&Request::diagnostics()).unwrap());
            let error =
                serve_dispatcher_stream(&mut stream, &peer, &owner, true, root.path()).unwrap_err();
            assert_eq!(error.code(), "unauthorized_client");
            assert_eq!(error, ServiceError::BrokerRejected(reason));
            assert_eq!(
                stream.position(),
                0,
                "reject before decoding or reading logs"
            );
        }
        let peer = ClientIdentity {
            uid: unsafe { libc::geteuid() },
            process_path: std::env::current_exe().unwrap(),
        };
        let frame =
            d::encode_frame(&serde_json::json!({"command":"diagnostics","protocolVersion":0}))
                .unwrap();
        let mut stream = io::Cursor::new(frame.clone());
        assert!(serve_dispatcher_stream(&mut stream, &peer, &owner, true, root.path()).is_err());
        assert_eq!(
            stream.into_inner(),
            frame,
            "no logs sent on an unsupported protocol"
        );
        assert!(!root.path().join(d::ACTIVE_ENGINE_NAME).exists());
    }

    impl Read for PublishedResponseGate {
        fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
            self.stream.read(bytes)
        }
    }

    impl Write for PublishedResponseGate {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.stream.write_all(bytes)?;
            if let Some(release) = self.release.take() {
                release
                    .recv()
                    .map_err(|_| io::Error::other("response gate closed"))?;
            }
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            self.stream.flush()
        }
    }

    #[test]
    fn busy_lifecycle_socket_returns_a_retryable_error() {
        let (root, owner) = super::dispatcher_test_support::owned_dispatcher();
        let socket = root.path().join("lifecycle.sock");
        let listener = bind_listener(&socket, unsafe { libc::geteuid() }).unwrap();
        let guard = owner.lock().unwrap();
        let expected = guard.layout.identity.clone();
        let broker = guard.layout.broker.clone();
        let server_owner = owner.clone();
        let server = std::thread::spawn(move || {
            let busy = serve_dispatcher_lifecycle_one(&listener, &server_owner, &broker);
            serve_dispatcher_lifecycle_one(&listener, &server_owner, &broker).unwrap();
            busy
        });
        let version = d::DispatcherRequest::Version {
            contract_version: 1,
        };
        let busy = dispatcher_exchange_at(&socket, &version);
        drop(guard);

        let verified = dispatcher_exchange_at(&socket, &version).unwrap();
        let published = server.join().unwrap();
        assert!(
            matches!(busy, Err(ServiceError::DispatcherBusy)),
            "{busy:?}"
        );
        assert!(published.is_ok(), "{published:?}");
        assert!(verified.ok);
        assert_eq!(verified.identity, Some(expected));
        assert!(!root.path().join(d::ACTIVE_ENGINE_NAME).exists());
    }

    #[test]
    fn busy_reply_requires_verified_broker_before_reading() {
        let (_root, owner) = super::dispatcher_test_support::owned_dispatcher();
        let mut broker = owner.lock().unwrap().layout.broker.clone();
        let identity = ClientIdentity {
            uid: unsafe { libc::geteuid() },
            process_path: broker.executable.clone(),
        };
        broker.sha256 = "0".repeat(64);
        let mut stream = io::Cursor::new(Vec::<u8>::new());

        let error = reply_dispatcher_busy(&mut stream, &identity, &broker).unwrap_err();
        assert_eq!(error.code(), "unauthorized_client");
        assert_eq!(
            error,
            ServiceError::BrokerRejected(d::BrokerDenial::ExecutableDigestMismatch),
        );
        assert!(stream.into_inner().is_empty());
    }

    #[test]
    fn dispatcher_still_rejects_a_request_while_mutation_owns_state() {
        let (_root, owner) = super::dispatcher_test_support::owned_dispatcher();
        let guard = owner.lock().unwrap();
        let peer = ClientIdentity {
            uid: unsafe { libc::geteuid() },
            process_path: std::env::current_exe().unwrap(),
        };
        let mut stream = io::Cursor::new(
            d::encode_frame(&d::DispatcherRequest::Version {
                contract_version: 1,
            })
            .unwrap(),
        );
        assert_eq!(
            serve_dispatcher_stream(&mut stream, &peer, &owner, true, _root.path()),
            Err(ServiceError::DispatcherBusy)
        );
        assert_eq!(
            stream.position(),
            0,
            "busy request must not dispatch or publish"
        );
        drop(guard);
    }

    #[test]
    fn published_lifecycle_response_allows_private_request_before_write_returns() {
        let (root, owner) = super::dispatcher_test_support::owned_dispatcher();
        let identity = owner.lock().unwrap().layout.identity.clone();
        assert!(
            owner
                .lock()
                .unwrap()
                .handle(
                    d::DispatcherRequest::Start {
                        contract_version: 1,
                        identity: identity.clone(),
                    },
                    &mut |_, _| Err(d::blocked())
                )
                .running
        );
        let path = root.path().join("private.sock");
        let listener = bind_listener(&path, unsafe { libc::geteuid() }).unwrap();
        let private_owner = owner.clone();
        let private =
            std::thread::spawn(move || serve_dispatcher_one(&listener, &private_owner, true));
        let (mut client, server) = UnixStream::pair().unwrap();
        configure_stream(&client).unwrap();
        configure_stream(&server).unwrap();
        let peer = peer_identity(&server).unwrap();
        let (release, released) = mpsc::channel();
        let lifecycle_owner = owner.clone();
        let lifecycle = std::thread::spawn(move || {
            let mut gated = PublishedResponseGate {
                stream: server,
                release: Some(released),
            };
            serve_dispatcher_stream(
                &mut gated,
                &peer,
                &lifecycle_owner,
                false,
                Path::new("/unused"),
            )
        });
        client
            .write_all(
                &d::encode_frame(&d::DispatcherRequest::Version {
                    contract_version: 1,
                })
                .unwrap(),
            )
            .unwrap();
        let lifecycle_response = d::read_frame(&mut client, d::MAX_DISPATCHER_FRAME);
        // Receiving the complete frame proves publication, while the first
        // server's write cannot return until this test releases its channel.
        let mut request = UnixStream::connect(&path).unwrap();
        configure_stream(&request).unwrap();
        let private_response = request
            .write_all(&encode_request(&Request::version()).unwrap())
            .and_then(|()| d::read_frame(&mut request, MAX_FRAME_SIZE));
        // Release and join even on the expected RED busy/EOF path.
        let _ = release.send(());
        let lifecycle_result = lifecycle.join();
        let private_result = private.join();
        let stopped = owner.lock().unwrap().handle(
            d::DispatcherRequest::Stop {
                contract_version: 1,
                identity,
            },
            &mut |_, _| Err(d::blocked()),
        );
        assert!(stopped.ok && !stopped.running);
        assert!(lifecycle_response.is_ok());
        assert_eq!(lifecycle_result.unwrap(), Ok(()));
        assert_eq!(
            private_result.unwrap(),
            Ok(()),
            "completed lifecycle response must release dispatcher ownership before publication"
        );
        let response = decode_response(&private_response.unwrap()).unwrap();
        assert!(response.ok);
        assert_eq!(response.service_version.as_deref(), Some("0.2.16"));
    }
}
