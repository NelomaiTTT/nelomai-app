use super::install::{
    open_tunnel_service, read_service_diagnostics, record_service_diagnostic,
    record_service_message, tunnel_config_path,
};
use super::killswitch::{self, Images, Link};
use super::member_files::{MemberFiles, PrivateFile, SessionFileIo};
use super::routes::{
    LiveRouteOwner, LiveRouteRollback, OwnedRouteState, RetiredLiveRoutes, WindowsRouteManager,
};
use super::service::request_primitive;
use crate::endpoint_pin::{EndpointCandidate, EndpointPin, EndpointTime};
use crate::kill_switch_diagnostics::{self as diagnostics, Cause, Operation, Outcome, Stage};
use crate::member_metrics::PeerMetrics;
use crate::{
    tunnel_configuration_value, wireguard_handshake_peer, DefenderStatus, ServiceError,
    ServiceTunnelBackend, ServiceTunnelState,
};
use nelomai_client_tunnel::{
    detect_configuration_transport, DesktopTunnelOptions, KillSwitchAction, KillSwitchState,
    TunnelMetrics, TunnelTransport,
};
use nelomai_contracts::dispatcher::EnginePrimitive;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::path::Path;
use windows_service::service::ServiceState;
use windows_sys::Win32::Foundation::NO_ERROR;
use windows_sys::Win32::NetworkManagement::IpHelper::{FreeMibTable, GetIfTable2, MIB_IF_TABLE2};
use windows_sys::Win32::NetworkManagement::Ndis::NET_IF_OPER_STATUS_UP;

const TUNNEL_INTERFACE_NAME: &str = "nelomai";

pub(crate) struct WindowsServiceBackend {
    routes: WindowsRouteManager,
    endpoint: Option<IpAddr>,
    transport: Option<TunnelTransport>,
    sources: Vec<IpAddr>,
    started_at_epoch_millis: Option<u64>,
    killswitch: Option<Images>,
    killswitch_policy: Option<(DesktopTunnelOptions, SocketAddr)>,
    live_split_rollback: Option<LiveSplitRollback>,
    configured_peer: Option<[u8; 32]>,
    endpoint_candidate: Option<EndpointCandidate>,
    endpoint_pin: Option<EndpointPin>,
}

struct LiveSplitRollback {
    owner: LiveRouteOwner,
    bypasses: Option<killswitch::LiveBypassReceipt>,
    routes: Option<OwnedRouteState>,
    retired: RetiredLiveRoutes,
}

fn publish_retained_start(
    verify_peer: impl Fn() -> Result<(), ServiceError>,
    publish: impl FnOnce() -> Result<(), ServiceError>,
) -> Result<(), ServiceError> {
    verify_peer()?;
    publish()?;
    verify_peer()
}

impl WindowsServiceBackend {
    pub(crate) fn new(killswitch: Option<Images>) -> Result<Self, ServiceError> {
        let mut routes = WindowsRouteManager::new()?;
        let tunnel_active = match open_tunnel_service()? {
            Some(service) => {
                service
                    .query_status()
                    .map_err(|error| {
                        ServiceError::Backend(format!("query tunnel service: {error}"))
                    })?
                    .current_state
                    != ServiceState::Stopped
            }
            None => false,
        };
        if !tunnel_active {
            routes.cleanup()?;
        }
        let endpoint = tunnel_active
            .then(|| tunnel_config_path().ok().and_then(read_endpoint_from_file))
            .flatten();
        let configuration = tunnel_active
            .then(|| {
                fs::read_to_string(tunnel_config_path().ok()?)
                    .ok()
                    .map(zeroize::Zeroizing::new)
            })
            .flatten();
        let transport = configuration
            .as_ref()
            .map(|config| detect_configuration_transport(config));
        let sources = configuration
            .as_ref()
            .map(|config| crate::singleton_sources(config))
            .unwrap_or_default();
        let started_at_epoch_millis = tunnel_active
            .then(|| {
                tunnel_config_path()
                    .ok()
                    .and_then(configuration_modified_epoch_millis)
            })
            .flatten();
        Ok(Self {
            routes,
            endpoint,
            transport,
            sources,
            started_at_epoch_millis,
            killswitch,
            killswitch_policy: None,
            live_split_rollback: None,
            configured_peer: None,
            endpoint_candidate: None,
            endpoint_pin: None,
        })
    }

    fn update_killswitch(
        &self,
        arm: bool,
        connected: bool,
        retained: Option<EndpointPin>,
    ) -> Result<(), ServiceError> {
        self.replace_killswitch(
            arm,
            connected,
            retained,
            crate::split_bypasses::resolve_windows,
        )
    }

    fn replace_killswitch(
        &self,
        arm: bool,
        connected: bool,
        retained: Option<EndpointPin>,
        bypasses: impl FnOnce(
            &DesktopTunnelOptions,
        ) -> Result<crate::split_bypasses::Bypasses, ServiceError>,
    ) -> Result<(), ServiceError> {
        let operation = if arm {
            Operation::Arm
        } else {
            Operation::Publish
        };
        let (images, peer, transport, bypasses, link) = diagnostics::service(
            operation,
            Stage::Policy,
            (|| {
                let images = self
                    .killswitch
                    .as_ref()
                    .ok_or_else(killswitch::unavailable)?;
                let (options, peer) = self
                    .killswitch_policy
                    .as_ref()
                    .ok_or_else(killswitch::unavailable)?;
                let transport = self.transport.ok_or_else(killswitch::unavailable)?;
                let bypasses = bypasses(options)?;
                let link = if connected {
                    let owner = self.routes.live_owner().ok_or_else(|| {
                        diagnostics::failure(operation, Stage::Routes, Cause::RouteOwnerChanged);
                        killswitch::unavailable()
                    })?;
                    self.verify_live_split_owner(owner).map_err(|error| {
                        diagnostics::failure(operation, Stage::Routes, Cause::route(&error));
                        killswitch::unavailable()
                    })?;
                    Some(Link {
                        luid: owner.luid,
                        index: owner.index,
                    })
                } else {
                    None
                };
                Ok((images, *peer, transport, bypasses, link))
            })(),
        )?;
        killswitch::replace_scoped(
            images,
            link,
            &bypasses,
            &[peer],
            // WireGuardNT creates a kernel UDP socket. The AWG userspace
            // transport can additionally be fenced to the service image.
            (transport == TunnelTransport::AmneziaWg3).then_some(images.engine()),
            arm,
            retained.map(EndpointPin::policy_id),
        )
        .map_err(killswitch::service_error)
    }

    fn protected_endpoint(&self) -> Option<IpAddr> {
        (self.transport == Some(TunnelTransport::AmneziaWg3))
            .then_some(self.endpoint)
            .flatten()
    }

    fn live_route_owner(&self) -> Result<LiveRouteOwner, ServiceError> {
        query_live_route_owner(self.transport.ok_or_else(live_split_busy)?)
    }

    fn verify_live_split_owner(&self, owner: LiveRouteOwner) -> Result<(), ServiceError> {
        if self.live_route_owner()? != owner {
            return Err(live_split_unconfirmed());
        }
        self.routes
            .verify_protected_endpoint(self.protected_endpoint())
    }

    fn revalidate_previous_bypasses(
        &self,
        previous: &crate::split_bypasses::Bypasses,
    ) -> Result<crate::split_bypasses::Bypasses, ServiceError> {
        let (options, _) = self
            .killswitch_policy
            .as_ref()
            .ok_or_else(live_split_unconfirmed)?;
        crate::split_bypasses::rollback_windows(options, previous)
    }

    fn restore_live_split(&mut self, owner: LiveRouteOwner) -> Result<(), ServiceError> {
        let Some(mut rollback) = self.live_split_rollback.take() else {
            return Ok(());
        };
        let result = (|| {
            if rollback.owner != owner {
                return Err(live_split_unconfirmed());
            }
            let transport = self.transport.ok_or_else(live_split_unconfirmed)?;
            let authorize = || authorize_live_route_owner(transport, owner);
            let link = Link {
                luid: owner.luid,
                index: owner.index,
            };
            self.verify_live_split_owner(owner)?;
            // The dispatcher may release WFP without entering this backend.
            let enforced = killswitch::present().map_err(|_| live_split_unconfirmed())?;
            if !enforced {
                rollback.bypasses = None;
            }
            if rollback.bypasses.is_none()
                && rollback.routes.is_none()
                && rollback.retired.is_empty()
                && !self.routes.has_pending_live_refresh()
            {
                return Ok(());
            }
            if let Some(receipt) = &rollback.bypasses {
                let narrowed = self.revalidate_previous_bypasses(&receipt.previous)?;
                killswitch::stage_live_scoped_bypasses(link, &narrowed, &mut rollback.bypasses)
                    .map_err(|_| live_split_unconfirmed())?;
            }
            if enforced {
                // A roamed peer can use a route that this rollback would restore.
                self.verify_killswitch_peer(false)
                    .map_err(|_| live_split_unconfirmed())?;
            }
            let reconciled_pending = self.routes.has_pending_live_refresh();
            rollback
                .retired
                .extend(self.routes.reconcile_live_routes(owner, &authorize)?);
            if let Some(previous) = &rollback.routes {
                if enforced && reconciled_pending {
                    self.verify_killswitch_peer(false)
                        .map_err(|_| live_split_unconfirmed())?;
                }
                let retired = self.routes.retiring_for(previous);
                let restored = self.routes.replace_live_routes(
                    previous.clone(),
                    owner,
                    &authorize,
                    LiveRouteRollback::for_killswitch(enforced),
                );
                rollback
                    .retired
                    .extend(self.routes.take_rollback_retired_routes());
                restored?;
                rollback.retired.extend(retired);
                rollback.routes = None;
            }
            self.verify_live_split_owner(owner)?;
            self.routes
                .verify_live_projection(owner, &rollback.retired)
                .map_err(|_| live_split_unconfirmed())?;
            if let Some(receipt) = &mut rollback.bypasses {
                let confirmed = self.revalidate_previous_bypasses(&receipt.previous)?;
                self.verify_killswitch_peer(false)
                    .map_err(|_| live_split_unconfirmed())?;
                let projection = killswitch::set_live_scoped_bypasses(link, &confirmed, receipt)
                    .map_err(killswitch::service_error)
                    .and_then(|_| self.routes.verify_live_projection(owner, &rollback.retired))
                    .and_then(|_| self.verify_live_split_owner(owner))
                    .and_then(|_| self.verify_killswitch_peer(false));
                if projection.is_err() {
                    if let Err(error) = killswitch::stage_live_scoped_bypasses(
                        link,
                        &crate::split_bypasses::Bypasses::default(),
                        &mut rollback.bypasses,
                    ) {
                        record_service_diagnostic(
                            "restrict unconfirmed live split rollback",
                            &killswitch::service_error(error),
                        );
                    }
                    return Err(live_split_unconfirmed());
                }
            }
            Ok(())
        })();
        if result.is_err() {
            self.live_split_rollback = Some(rollback);
        }
        result
    }

    fn remember_live_split_owner(
        &mut self,
        transport: TunnelTransport,
        started: std::time::Instant,
    ) {
        if self.supports_live_split_refresh() {
            if let Err(error) =
                crate::wait_for_start_owner(started, || query_live_route_owner(transport))
                    .and_then(|owner| self.routes.bind_live_owner(owner))
            {
                record_service_diagnostic("live split owner unavailable", &error);
            }
        }
    }

    fn wireguard_peer_observation(&self) -> Result<PeerMetrics, ServiceError> {
        let unconfirmed = || ServiceError::Backend("desktop_killswitch_unconfirmed".into());
        let owner = self.routes.live_owner().ok_or_else(unconfirmed)?;
        let started = self.started_at_epoch_millis.ok_or_else(unconfirmed)?;
        let peer = self.configured_peer.as_ref().ok_or_else(unconfirmed)?;
        let driver = self
            .killswitch
            .as_ref()
            .and_then(Images::wireguard_driver)
            .ok_or_else(unconfirmed)?;
        self.verify_live_split_owner(owner)
            .map_err(|_| unconfirmed())?;
        let observation = super::member_metrics::read_wireguard_peer(
            driver,
            TUNNEL_INTERFACE_NAME,
            owner.luid,
            peer,
            started,
        )
        .map_err(|_| unconfirmed())?;
        self.verify_live_split_owner(owner)
            .map_err(|_| unconfirmed())?;
        Ok(observation)
    }

    fn awg_peer_observation(&self) -> Option<PeerMetrics> {
        let owner = self.routes.live_owner()?;
        let started = self.started_at_epoch_millis?;
        let peer = self.configured_peer.as_ref()?;
        self.verify_live_split_owner(owner).ok()?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()
            .ok()?;
        let observation = runtime
            .block_on(super::member_metrics::read_awg_peer(
                crate::AMNEZIAWG_TUNNEL_SERVICE_NAME,
                owner.process_id,
                peer,
                started,
                || {
                    self.verify_live_split_owner(owner)
                        .map_err(std::io::Error::other)
                },
            ))
            .ok()?;
        self.verify_live_split_owner(owner).ok()?;
        Some(observation)
    }

    fn verify_killswitch_peer(&self, require_handshake: bool) -> Result<PeerMetrics, ServiceError> {
        self.verify_killswitch_peer_with_cause(require_handshake)
            .map_err(|(error, _)| error)
    }

    fn verify_killswitch_peer_for(
        &self,
        operation: Operation,
        stage: Stage,
        require_handshake: bool,
    ) -> Result<PeerMetrics, ServiceError> {
        self.verify_killswitch_peer_with_cause(require_handshake)
            .map_err(|(error, cause)| {
                diagnostics::failure(operation, stage, cause);
                error
            })
    }

    fn verify_killswitch_peer_with_cause(
        &self,
        require_handshake: bool,
    ) -> Result<PeerMetrics, (ServiceError, Cause)> {
        let unconfirmed = || ServiceError::Backend("desktop_killswitch_unconfirmed".into());
        let (_, expected) = self
            .killswitch_policy
            .as_ref()
            .ok_or_else(|| (unconfirmed(), Cause::PeerPolicyMissing))?;
        let observation = match self.transport {
            Some(TunnelTransport::WireGuard) => self
                .wireguard_peer_observation()
                .map_err(|error| (error, Cause::PeerObservationUnavailable))?,
            Some(TunnelTransport::AmneziaWg3) => self
                .awg_peer_observation()
                .ok_or_else(|| (unconfirmed(), Cause::PeerObservationUnavailable))?,
            None => return Err((unconfirmed(), Cause::PeerTransportMissing)),
        };
        // The native peer may roam after a handshake. Only the configured
        // socket is permitted by WFP, so a different socket cannot attest it.
        if observation.endpoint() != Some(*expected) {
            return Err((unconfirmed(), Cause::PeerEndpointMismatch));
        }
        if require_handshake && observation.recovery_handshake().is_none() {
            return Err((killswitch::unavailable(), Cause::PeerHandshakeMissing));
        }
        Ok(observation)
    }

    fn confirm_endpoint_pin(&mut self, observation: Option<&PeerMetrics>) -> Option<bool> {
        let candidate = self.endpoint_candidate?;
        let handshake = observation?.recovery_handshake()?;
        EndpointPin::record_observation(
            &mut self.endpoint_pin,
            candidate,
            Some(handshake),
            endpoint_time()?,
        )
    }

    fn authorized_endpoint_pin(&self, transport: TunnelTransport) -> Option<EndpointPin> {
        let candidate = self.endpoint_candidate?;
        let now = endpoint_time()?;
        EndpointPin::select_authorized(self.endpoint_pin, read_protected_endpoint_pin, |pin| {
            pin.is_authorized(candidate, now, |endpoint| {
                self.endpoint_policy(endpoint, transport)
            })
            .then_some(pin)
        })
    }

    fn endpoint_policy(&self, endpoint: SocketAddr, transport: TunnelTransport) -> Option<u64> {
        let images = self.killswitch.as_ref()?;
        let transport_image = (transport == TunnelTransport::AmneziaWg3).then_some(images.engine());
        killswitch::retained_peer_policy(endpoint, transport_image)
            .ok()
            .flatten()
    }

    fn persist_endpoint_pin(&mut self) {
        let pin = self.endpoint_pin.and_then(|pin| {
            let transport = self.transport?;
            pin.bind(self.endpoint_candidate?, endpoint_time()?, |endpoint| {
                self.endpoint_policy(endpoint, transport)
            })
        });
        let Some(pin) = pin else {
            return;
        };
        self.endpoint_pin = Some(pin);
        let Ok(payload) = serde_json::to_vec(&pin) else {
            return;
        };
        if let Ok(mut files) = MemberFiles::new() {
            let _ = files.transaction(|records| {
                let previous = records.read(PrivateFile::EndpointPin)?;
                if previous.as_deref() != Some(&payload) {
                    records.compare_exchange(
                        PrivateFile::EndpointPin,
                        previous.as_deref(),
                        &payload,
                    )?;
                }
                Ok(())
            });
        }
    }

    fn pinned_recovery_endpoint(
        &self,
        configuration: &str,
        transport: TunnelTransport,
    ) -> Option<(SocketAddr, EndpointPin)> {
        let now = endpoint_time()?;
        let recover = |pin: EndpointPin| {
            pin.recover(configuration, transport, now, |endpoint| {
                self.endpoint_policy(endpoint, transport)
            })
            .map(|endpoint| (endpoint, pin))
        };
        EndpointPin::select_authorized(self.endpoint_pin, read_protected_endpoint_pin, recover)
    }
}

fn read_protected_endpoint_pin() -> Option<EndpointPin> {
    let mut files = MemberFiles::new().ok()?;
    let payload = files
        .transaction(|records| records.read(PrivateFile::EndpointPin))
        .ok()??;
    serde_json::from_slice(&payload).ok()
}

fn endpoint_time() -> Option<EndpointTime> {
    Some(EndpointTime {
        boot_id: super::member_boot::boot_id().ok()?,
        boot_millis: unsafe { windows_sys::Win32::System::SystemInformation::GetTickCount64() },
        wall_millis: unix_now_epoch_millis(),
    })
}

fn query_live_route_owner(transport: TunnelTransport) -> Result<LiveRouteOwner, ServiceError> {
    let service = open_tunnel_service()?.ok_or_else(live_split_busy)?;
    let status = service
        .query_status()
        .map_err(|_| live_split_unconfirmed())?;
    if status.current_state != ServiceState::Running {
        return Err(live_split_busy());
    }
    let process_id = status
        .process_id
        .filter(|pid| *pid != 0)
        .ok_or_else(live_split_unconfirmed)?;
    let process_created =
        super::member_metrics::process_stamp(process_id).map_err(|_| live_split_unconfirmed())?;
    let link = interface_link(transport).map_err(|_| live_split_unconfirmed())?;
    if link.luid == 0 || link.index == 0 {
        return Err(live_split_unconfirmed());
    }
    Ok(LiveRouteOwner {
        process_id,
        process_created,
        luid: link.luid,
        index: link.index,
    })
}

fn live_split_busy() -> ServiceError {
    ServiceError::Backend("desktop_live_split_busy".into())
}

fn live_split_unconfirmed() -> ServiceError {
    ServiceError::Backend("desktop_live_split_unconfirmed".into())
}

fn authorize_live_route_owner(
    transport: TunnelTransport,
    owner: LiveRouteOwner,
) -> Result<(), ServiceError> {
    if query_live_route_owner(transport)? == owner {
        Ok(())
    } else {
        Err(live_split_unconfirmed())
    }
}

fn verify_blocked_split_ready(routes: &WindowsRouteManager) -> Result<(), ServiceError> {
    if routes.has_routes() {
        return Err(ServiceError::Backend(
            "desktop_killswitch_split_busy".into(),
        ));
    }
    if let Some(service) = open_tunnel_service()? {
        let state = service
            .query_status()
            .map_err(|error| ServiceError::Backend(format!("query tunnel service: {error}")))?;
        if state.current_state != ServiceState::Stopped {
            return Err(ServiceError::Backend(
                "desktop_killswitch_split_busy".into(),
            ));
        }
    }
    Ok(())
}

pub(super) fn update_blocked_split_without_engine(
    options: &DesktopTunnelOptions,
) -> Result<KillSwitchState, ServiceError> {
    verify_blocked_split_ready(&WindowsRouteManager::new()?)?;
    killswitch::update_blocked_split(options)
}

impl ServiceTunnelBackend for WindowsServiceBackend {
    fn supports_live_split_refresh(&self) -> bool {
        self.killswitch.is_some()
    }

    fn refresh_live_split(&mut self, options: &DesktopTunnelOptions) -> Result<(), ServiceError> {
        let unsupported = || ServiceError::Backend("desktop_live_split_unsupported".into());
        if !self.supports_live_split_refresh() {
            return Err(unsupported());
        }
        let transport = self.transport.ok_or_else(live_split_busy)?;
        let owner = self.routes.live_owner().ok_or_else(unsupported)?;
        if transport == TunnelTransport::WireGuard {
            // A vendor session that started with a bare default retains its
            // own block-untunneled policy until that session closes.
            let configuration = zeroize::Zeroizing::new(
                fs::read_to_string(tunnel_config_path()?).map_err(|_| live_split_unconfirmed())?,
            );
            if has_legacy_wireguard_default(&configuration) {
                return Err(unsupported());
            }
        }
        let authorize = || authorize_live_route_owner(transport, owner);
        self.verify_live_split_owner(owner)?;
        let link = Link {
            luid: owner.luid,
            index: owner.index,
        };
        self.restore_live_split(owner)?;
        let requested = if killswitch::present().map_err(|_| live_split_unconfirmed())? {
            self.verify_killswitch_peer(false)
                .map_err(|_| live_split_unconfirmed())?;
            Some(crate::split_bypasses::resolve_windows(options)?)
        } else {
            None
        };
        let mut rollback = LiveSplitRollback {
            owner,
            bypasses: None,
            routes: None,
            retired: RetiredLiveRoutes::default(),
        };
        let confirmed = (|| {
            if let Some(requested) = &requested {
                killswitch::stage_live_scoped_bypasses(link, requested, &mut rollback.bypasses)
                    .map_err(|_| live_split_unconfirmed())?;
            }
            let route_update = self.routes.refresh_live_split(
                options,
                self.protected_endpoint(),
                owner,
                &authorize,
                LiveRouteRollback::for_killswitch(requested.is_some()),
            );
            rollback
                .retired
                .extend(self.routes.take_rollback_retired_routes());
            rollback.routes = route_update.map_err(|error| {
                record_service_diagnostic("live split route update", &error);
                live_split_unconfirmed()
            })?;
            self.verify_live_split_owner(owner)?;
            if let Some(receipt) = &mut rollback.bypasses {
                let requested = crate::split_bypasses::resolve_windows(options)?;
                killswitch::set_live_scoped_bypasses(link, &requested, receipt)
                    .map_err(|_| live_split_unconfirmed())?;
                self.verify_killswitch_peer(false)
                    .map_err(|_| live_split_unconfirmed())?;
            } else if killswitch::present().map_err(|_| live_split_unconfirmed())? {
                return Err(live_split_unconfirmed());
            }
            let mut retired = self.routes.retired_since(rollback.routes.as_ref());
            retired.extend(rollback.retired.clone());
            self.routes
                .verify_live_projection(owner, &retired)
                .map_err(|_| live_split_unconfirmed())?;
            self.verify_live_split_owner(owner)?;
            Ok::<_, ServiceError>(())
        })();
        if let Err(error) = confirmed {
            rollback.bypasses = rollback.bypasses.filter(|receipt| receipt.write_attempted);
            if rollback.bypasses.is_some()
                || rollback.routes.is_some()
                || !rollback.retired.is_empty()
                || self.routes.has_pending_live_refresh()
            {
                self.live_split_rollback = Some(rollback);
                if let Err(rollback_error) = self.restore_live_split(owner) {
                    record_service_diagnostic("live split rollback unconfirmed", &rollback_error);
                }
            }
            return Err(error);
        }
        if let Some((current, _)) = &mut self.killswitch_policy {
            *current = options.clone();
        }
        Ok(())
    }

    fn supports_blocked_split_refresh(&self) -> bool {
        self.killswitch.is_some()
    }

    fn update_blocked_split(
        &mut self,
        options: DesktopTunnelOptions,
    ) -> Result<KillSwitchState, ServiceError> {
        if !self.supports_blocked_split_refresh() {
            return Err(ServiceError::Backend(
                "desktop_killswitch_unsupported".into(),
            ));
        }
        verify_blocked_split_ready(&self.routes)?;
        killswitch::update_blocked_split(&options)
    }

    fn supports_killswitch(&self) -> bool {
        self.killswitch.is_some()
    }

    fn killswitch(&mut self, action: KillSwitchAction) -> Result<KillSwitchState, ServiceError> {
        match action {
            KillSwitchAction::Status => killswitch::status().map_err(killswitch::service_error),
            KillSwitchAction::Release => {
                self.endpoint_pin = None;
                let state = killswitch::release().map_err(killswitch::service_error)?;
                if let Some(rollback) = &mut self.live_split_rollback {
                    rollback.bypasses = None;
                }
                Ok(state)
            }
            KillSwitchAction::Arm => {
                let operation = Operation::Arm;
                let unconfirmed = || ServiceError::Backend("desktop_killswitch_unconfirmed".into());
                let route_failure = |stage, cause| {
                    diagnostics::failure(operation, stage, cause);
                    unconfirmed()
                };
                if self.routes.has_pending_live_refresh() {
                    return Err(route_failure(Stage::Routes, Cause::RouteRefreshPending));
                }
                if let Err(error) = self.routes.verify_retained_routes() {
                    return Err(route_failure(Stage::Routes, Cause::route(&error)));
                }
                if let Some(rollback) = &self.live_split_rollback {
                    // Release can leave WFP-only recovery state in the engine.
                    if rollback.routes.is_some() {
                        return Err(route_failure(Stage::Cleanup, Cause::RouteRollbackPending));
                    }
                    if self.routes.live_owner() != Some(rollback.owner) {
                        return Err(route_failure(Stage::Cleanup, Cause::RouteOwnerChanged));
                    }
                    if let Err(error) = self.verify_live_split_owner(rollback.owner) {
                        return Err(route_failure(Stage::Cleanup, Cause::route(&error)));
                    }
                    if diagnostics::io(operation, Stage::Cleanup, killswitch::present())
                        .map_err(killswitch::service_error)?
                    {
                        return Err(route_failure(Stage::Cleanup, Cause::FirewallCleanupPending));
                    }
                    if !rollback.retired.is_empty() {
                        self.routes
                            .verify_live_projection(rollback.owner, &rollback.retired)
                            .map_err(|error| route_failure(Stage::Cleanup, Cause::route(&error)))?;
                    }
                    self.live_split_rollback = None;
                }
                if diagnostics::service(operation, Stage::TunnelReadiness, self.status())?
                    != ServiceTunnelState::Running
                {
                    diagnostics::record(operation, Stage::TunnelReadiness, Outcome::Failed);
                    return Err(killswitch::unavailable());
                }
                self.verify_killswitch_peer_for(operation, Stage::PeerBefore, true)?;
                self.update_killswitch(true, true, None)?;
                let observation =
                    self.verify_killswitch_peer_for(operation, Stage::PeerAfter, true)?;
                // Manager Release can remove WFP without reaching this
                // backend. A cached sample alone cannot authorize a new Arm.
                if self.confirm_endpoint_pin(Some(&observation)).is_some() {
                    self.persist_endpoint_pin();
                }
                diagnostics::record(operation, Stage::Complete, Outcome::Enforced);
                Ok(KillSwitchState::Enforced)
            }
        }
    }

    fn start(
        &mut self,
        configuration: &str,
        options: &DesktopTunnelOptions,
        transport: TunnelTransport,
    ) -> Result<ServiceTunnelState, ServiceError> {
        self.stop()?;
        let retain_killswitch = self.killswitch.is_some()
            && killswitch::present_for(Operation::Publish).map_err(killswitch::service_error)?;
        let (peer, recovery_pin) =
            select_start_endpoint(resolve_socket_endpoint(configuration), transport, || {
                retain_killswitch
                    .then(|| self.pinned_recovery_endpoint(configuration, transport))
                    .flatten()
            });
        let endpoint = peer.map(|peer| peer.ip());
        let configured_peer = self
            .killswitch
            .is_some()
            .then(|| wireguard_handshake_peer(configuration))
            .flatten();
        if transport == TunnelTransport::AmneziaWg3 && !matches!(endpoint, Some(IpAddr::V4(_))) {
            return Err(ServiceError::Backend(
                "endpoint_route_unavailable".to_string(),
            ));
        }
        let policy_peer = if transport == TunnelTransport::AmneziaWg3 || configured_peer.is_some() {
            peer
        } else {
            None
        };
        let endpoint_candidate = if configured_peer.is_some()
            && configured_endpoint(configuration)
                .is_some_and(|value| value.parse::<SocketAddr>().is_err())
        {
            policy_peer.map(|endpoint| EndpointCandidate::new(configuration, transport, endpoint))
        } else {
            None
        };
        // WireGuard may be armed after Start. Supply the driver with the same
        // exact endpoint the future WFP policy will permit.
        let pinned_configuration = policy_peer
            .map(|peer| pin_configuration_endpoint(configuration, peer))
            .transpose()?;
        self.endpoint = endpoint;
        self.transport = Some(transport);
        self.started_at_epoch_millis = None;
        self.killswitch_policy = policy_peer.map(|peer| (options.clone(), peer));
        self.endpoint_candidate = endpoint_candidate;
        self.endpoint_pin = recovery_pin;
        let arm_before_routes = options.protect_start && !retain_killswitch;
        let retain_killswitch = retain_killswitch || arm_before_routes;
        if retain_killswitch {
            self.update_killswitch(arm_before_routes, false, recovery_pin)?;
        }
        let configuration = pinned_configuration
            .as_ref()
            .map_or(configuration, |value| value.as_str());
        let protected_endpoint = self.protected_endpoint();
        let started_at_epoch_millis = unix_now_epoch_millis();
        if let Err(error) = self.routes.apply(options, protected_endpoint) {
            if retain_killswitch {
                diagnostics::failure(Operation::Publish, Stage::Routes, Cause::route(&error));
            }
            self.endpoint = None;
            self.transport = None;
            self.started_at_epoch_millis = None;
            let _ = self.routes.cleanup();
            return Err(error);
        }
        self.started_at_epoch_millis = Some(started_at_epoch_millis);
        let mut link_publication_attempted = false;
        let result = (|| {
            let config_path = tunnel_config_path()?;
            write_configuration_atomically(&config_path, configuration)?;
            let started = std::time::Instant::now();
            request_primitive(match transport {
                TunnelTransport::WireGuard => EnginePrimitive::StartWireguard,
                TunnelTransport::AmneziaWg3 => EnginePrimitive::StartAmneziawg,
            })?;
            self.routes
                .verify_protected_endpoint(self.protected_endpoint())
                .inspect_err(|error| {
                    if retain_killswitch {
                        diagnostics::failure(
                            Operation::Publish,
                            Stage::Routes,
                            Cause::route(error),
                        );
                    }
                })?;
            self.remember_live_split_owner(transport, started);
            self.sources = crate::singleton_sources(configuration);
            self.configured_peer = configured_peer;
            if retain_killswitch {
                publish_retained_start(
                    || {
                        if !killswitch::present_for(Operation::Publish)
                            .map_err(killswitch::service_error)?
                        {
                            diagnostics::record(Operation::Publish, Stage::Policy, Outcome::Off);
                            return Err(killswitch::unavailable());
                        }
                        self.verify_killswitch_peer_for(
                            Operation::Publish,
                            Stage::PeerBefore,
                            false,
                        )
                        .map(drop)
                    },
                    || {
                        link_publication_attempted = true;
                        self.update_killswitch(false, true, recovery_pin)
                    },
                )?;
            }
            Ok::<_, ServiceError>(())
        })();
        if let Err(error) = result {
            record_service_diagnostic("tunnel start failed", &error);
            if link_publication_attempted {
                // Retire the uncertain link even when the automatic LAN census
                // is unavailable. The route watcher can revalidate LAN later.
                if let Err(retirement) =
                    self.replace_killswitch(false, false, recovery_pin, |options| {
                        crate::split_bypasses::resolve(options, || Ok(Vec::new()))
                    })
                {
                    record_service_diagnostic("retire unconfirmed start link", &retirement);
                }
            }
            if let Err(cleanup) = self.stop() {
                record_service_diagnostic("tunnel start cleanup pending", &cleanup);
            }
            return Err(error);
        }
        record_service_message(
            "tunnel started",
            match transport {
                TunnelTransport::WireGuard => "transport=wireguard endpoint_route=native",
                TunnelTransport::AmneziaWg3 => "transport=amneziawg_3 endpoint_route=verified",
            },
        );
        Ok(ServiceTunnelState::Running)
    }

    fn stop(&mut self) -> Result<ServiceTunnelState, ServiceError> {
        self.endpoint = None;
        self.transport = None;
        self.sources.clear();
        self.started_at_epoch_millis = None;
        self.killswitch_policy = None;
        self.live_split_rollback = None;
        self.configured_peer = None;
        self.endpoint_candidate = None;
        let mut first_error = request_primitive(EnginePrimitive::StopServices).err();
        match tunnel_config_path() {
            Ok(path) => {
                if let Err(error) = fs::remove_file(path) {
                    if error.kind() != std::io::ErrorKind::NotFound {
                        first_error.get_or_insert_with(|| {
                            ServiceError::Backend(format!("remove tunnel config: {error}"))
                        });
                    }
                }
            }
            Err(error) => {
                first_error.get_or_insert(error);
            }
        }
        if let Err(error) = self.routes.cleanup() {
            first_error.get_or_insert(error);
        }
        first_error.map_or(Ok(ServiceTunnelState::Stopped), Err)
    }

    fn status(&mut self) -> Result<ServiceTunnelState, ServiceError> {
        let Some(service) = open_tunnel_service()? else {
            return Ok(if self.routes.has_routes() {
                ServiceTunnelState::Failed
            } else {
                ServiceTunnelState::Stopped
            });
        };
        let status = service
            .query_status()
            .map_err(|error| ServiceError::Backend(format!("query tunnel service: {error}")))?;
        let state = match status.current_state {
            ServiceState::Stopped if self.routes.has_routes() => ServiceTunnelState::Failed,
            ServiceState::Stopped => ServiceTunnelState::Stopped,
            ServiceState::StartPending => ServiceTunnelState::Starting,
            ServiceState::Running => ServiceTunnelState::Running,
            ServiceState::StopPending => ServiceTunnelState::Stopping,
            _ => ServiceTunnelState::Failed,
        };
        if state == ServiceTunnelState::Running {
            if let Err(error) = self
                .routes
                .verify_protected_endpoint(self.protected_endpoint())
            {
                record_service_diagnostic("unsafe endpoint route detected", &error);
                let _ = self.stop();
                return Ok(ServiceTunnelState::Failed);
            }
        }
        Ok(state)
    }

    fn link_ready(&self) -> Option<bool> {
        let Ok(owner) = self.live_route_owner() else {
            return Some(false);
        };
        if self
            .routes
            .live_owner()
            .is_some_and(|expected| expected != owner)
        {
            return Some(false);
        }
        Some(
            !self.sources.is_empty()
                && self.sources.iter().all(|&source| {
                    matches!(
                        super::member_pair::interface_source_readiness(
                            owner.index,
                            owner.luid,
                            source
                        ),
                        Ok(crate::member_source::Readiness::Preferred)
                    )
                }),
        )
    }

    fn physical_network_fingerprint(&self) -> Result<String, ServiceError> {
        self.routes.physical_network_fingerprint()
    }

    fn metrics(&mut self, probe: bool) -> Result<TunnelMetrics, ServiceError> {
        if let Err(error) = self
            .routes
            .verify_protected_endpoint(self.protected_endpoint())
        {
            record_service_diagnostic("unsafe endpoint route detected", &error);
            let _ = self.stop();
            return Err(error);
        }
        let transport = self
            .transport
            .ok_or_else(|| ServiceError::Backend("tunnel_not_running".to_string()))?;
        let (received_bytes, sent_bytes) = interface_counters(transport)?;
        let observation = match transport {
            TunnelTransport::WireGuard => self.wireguard_peer_observation().ok(),
            TunnelTransport::AmneziaWg3 => self
                .endpoint_candidate
                .and_then(|_| self.awg_peer_observation()),
        };
        if self.confirm_endpoint_pin(observation.as_ref()) == Some(true) {
            self.persist_endpoint_pin();
        }
        let trusted_handshake =
            observation.and_then(|sample| sample.metrics.latest_handshake_epoch_millis);
        let latest_handshake_epoch_millis = trusted_handshake.or_else(|| match transport {
            TunnelTransport::WireGuard => None,
            TunnelTransport::AmneziaWg3 => {
                super::ringlogger::latest_amneziawg_handshake_epoch_millis()
                    .ok()
                    .flatten()
                    .filter(|handshake| {
                        self.started_at_epoch_millis
                            .is_none_or(|started_at| *handshake >= started_at)
                    })
            }
        });
        Ok(TunnelMetrics {
            received_bytes,
            sent_bytes,
            latest_handshake_epoch_millis,
            probe_target: probe
                .then_some(self.endpoint)
                .flatten()
                .map(|target| target.to_string()),
        })
    }

    fn diagnostics(&mut self) -> Result<String, ServiceError> {
        let service = crate::kill_switch_diagnostics::merge_pending(
            &read_service_diagnostics().unwrap_or_default(),
        );
        let ringlogger = match super::ringlogger::read_amneziawg_ringlogger() {
            Ok(value) => value,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(error) => format!("ringlogger_unavailable: {error}"),
        };
        let service = tail_utf8(&service, 24 * 1024);
        let prefix = format!("[nelomai.service]\n{service}\n[amneziawg.ringlogger]\n");
        let ringlogger = tail_utf8(&ringlogger, (64_usize * 1024).saturating_sub(prefix.len()));
        Ok(format!("{prefix}{ringlogger}"))
    }

    fn defender_status(&mut self) -> Result<DefenderStatus, ServiceError> {
        Ok(super::defender::exclusion_status(None))
    }

    fn rebind_udp(&mut self) -> Result<ServiceTunnelState, ServiceError> {
        if self.transport != Some(TunnelTransport::AmneziaWg3) {
            return Err(ServiceError::Backend("udp_rebind_unsupported".to_string()));
        }
        if self.live_split_rollback.is_some() {
            let owner = self
                .routes
                .live_owner()
                .ok_or_else(live_split_unconfirmed)?;
            self.restore_live_split(owner)?;
        }
        if self.routes.has_pending_live_refresh() {
            return Err(live_split_unconfirmed());
        }
        // A released WFP generation may retire its rollback receipt. Route
        // ownership still needs readback, even if the preferred egress changed.
        self.routes
            .verify_retained_routes()
            .map_err(|_| live_split_unconfirmed())?;
        let result = (|| {
            let carry_pin = self.authorized_endpoint_pin(TunnelTransport::AmneziaWg3);
            let started_at_epoch_millis = unix_now_epoch_millis();
            // Share the three-second SCM restart budget. SCM Running may
            // precede the new adapter's Up event. Never acknowledge a
            // successful rebind with the former process still on record.
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
            request_primitive(EnginePrimitive::RebindService)?;
            self.started_at_epoch_millis = Some(started_at_epoch_millis);
            self.routes
                .verify_protected_endpoint(self.protected_endpoint())?;
            if self.supports_live_split_refresh() || self.routes.live_owner().is_some() {
                let owner = crate::wait_for_live_owner(deadline, || {
                    query_live_route_owner(TunnelTransport::AmneziaWg3)
                })?;
                self.routes.bind_live_owner(owner)?;
            }
            if self.killswitch.is_some()
                && (carry_pin.is_some()
                    || killswitch::present_for(Operation::Publish)
                        .map_err(killswitch::service_error)?)
            {
                self.verify_killswitch_peer_for(Operation::Publish, Stage::PeerBefore, false)?;
                self.update_killswitch(false, true, carry_pin)?;
                self.verify_killswitch_peer_for(Operation::Publish, Stage::PeerAfter, false)?;
                if let Some(pin) = carry_pin {
                    self.endpoint_pin = Some(pin);
                }
            }
            Ok::<_, ServiceError>(())
        })();
        if let Err(error) = result {
            record_service_diagnostic("tunnel UDP rebind failed", &error);
            return Err(ServiceError::Backend("udp_rebind_failed".to_string()));
        }
        record_service_message("tunnel UDP rebound", "transport=amneziawg_3");
        Ok(ServiceTunnelState::Running)
    }
}

fn has_legacy_wireguard_default(configuration: &str) -> bool {
    configuration
        .lines()
        .filter_map(|line| tunnel_configuration_value(line, "AllowedIPs"))
        .any(|(_, value, _)| {
            value
                .split(',')
                .map(str::trim)
                .any(|net| matches!(net, "0.0.0.0/0" | "::/0"))
        })
}

fn tail_utf8(value: &str, maximum: usize) -> &str {
    if value.len() <= maximum {
        return value;
    }
    let mut start = value.len() - maximum;
    while start < value.len() && !value.is_char_boundary(start) {
        start += 1;
    }
    &value[start..]
}

fn read_endpoint_from_file(path: std::path::PathBuf) -> Option<IpAddr> {
    let configuration = zeroize::Zeroizing::new(fs::read_to_string(path).ok()?);
    resolve_endpoint(&configuration)
}

fn configuration_modified_epoch_millis(path: std::path::PathBuf) -> Option<u64> {
    fs::metadata(path)
        .ok()?
        .modified()
        .ok()?
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_millis()
        .try_into()
        .ok()
}

fn unix_now_epoch_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis().min(u128::from(u64::MAX)) as u64)
        .unwrap_or_default()
}

pub(crate) fn resolve_endpoint(configuration: &str) -> Option<IpAddr> {
    resolve_socket_endpoint(configuration).map(|endpoint| endpoint.ip())
}

fn select_start_endpoint(
    resolved: Option<SocketAddr>,
    transport: TunnelTransport,
    fallback: impl FnOnce() -> Option<(SocketAddr, EndpointPin)>,
) -> (Option<SocketAddr>, Option<EndpointPin>) {
    let supported = |endpoint: &SocketAddr| {
        usable_peer_endpoint(endpoint)
            && (transport != TunnelTransport::AmneziaWg3 || endpoint.is_ipv4())
    };
    if let Some(endpoint) = resolved.filter(supported) {
        return (Some(endpoint), None);
    }
    fallback()
        .filter(|(endpoint, _)| supported(endpoint))
        .map_or((None, None), |(endpoint, pin)| (Some(endpoint), Some(pin)))
}

fn resolve_socket_endpoint(configuration: &str) -> Option<SocketAddr> {
    let value = configured_endpoint(configuration)?;
    if let Ok(endpoint) = value.parse::<std::net::SocketAddr>() {
        return usable_peer_endpoint(&endpoint).then_some(endpoint);
    }
    let (host, port) = value.rsplit_once(':')?;
    let port = port.parse::<u16>().ok()?;
    (host.trim_matches(['[', ']']), port)
        .to_socket_addrs()
        .ok()?
        .filter(usable_peer_endpoint)
        .min_by_key(SocketAddr::is_ipv6)
}

fn usable_peer_endpoint(endpoint: &SocketAddr) -> bool {
    !endpoint.ip().is_unspecified() && endpoint.port() != 0
}

fn configured_endpoint(configuration: &str) -> Option<&str> {
    configuration
        .lines()
        .find_map(|line| tunnel_configuration_value(line, "Endpoint"))
        .map(|(_, value, _)| value)
}

fn pin_configuration_endpoint(
    configuration: &str,
    endpoint: SocketAddr,
) -> Result<zeroize::Zeroizing<String>, ServiceError> {
    let mut output = zeroize::Zeroizing::new(String::with_capacity(configuration.len()));
    let mut replacements = 0_u8;
    for line in configuration.split_inclusive('\n') {
        let Some((prefix, value, suffix)) = tunnel_configuration_value(line, "Endpoint") else {
            output.push_str(line);
            continue;
        };
        let (_, port) = value
            .rsplit_once(':')
            .ok_or_else(|| ServiceError::Backend("endpoint_route_unavailable".to_string()))?;
        if port.parse::<u16>().ok() != Some(endpoint.port()) {
            return Err(ServiceError::Backend(
                "endpoint_route_unavailable".to_string(),
            ));
        }
        replacements = replacements.saturating_add(1);
        output.push_str(prefix);
        output.push_str(&endpoint.to_string());
        output.push_str(suffix);
    }
    if replacements != 1 {
        return Err(ServiceError::Backend(
            "endpoint_route_unavailable".to_string(),
        ));
    }
    Ok(output)
}

fn interface_link(transport: TunnelTransport) -> Result<Link, ServiceError> {
    let interface_name = match transport {
        TunnelTransport::WireGuard => TUNNEL_INTERFACE_NAME,
        TunnelTransport::AmneziaWg3 => crate::AMNEZIAWG_TUNNEL_SERVICE_NAME,
    };
    let mut table = std::ptr::null_mut::<MIB_IF_TABLE2>();
    let result = unsafe { GetIfTable2(&mut table) };
    if result != NO_ERROR || table.is_null() {
        return Err(killswitch::unavailable());
    }
    let link = unsafe {
        let entries =
            std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
        let mut rows = entries.iter().filter(|row| {
            row.OperStatus == NET_IF_OPER_STATUS_UP
                && wide_string(&row.Alias).eq_ignore_ascii_case(interface_name)
        });
        let first = rows.next().map(|row| Link {
            luid: row.InterfaceLuid.Value,
            index: row.InterfaceIndex,
        });
        first.filter(|_| rows.next().is_none())
    };
    unsafe { FreeMibTable(table.cast()) };
    link.ok_or_else(killswitch::unavailable)
}

fn interface_counters(transport: TunnelTransport) -> Result<(u64, u64), ServiceError> {
    let interface_name = match transport {
        TunnelTransport::WireGuard => TUNNEL_INTERFACE_NAME,
        TunnelTransport::AmneziaWg3 => crate::AMNEZIAWG_TUNNEL_SERVICE_NAME,
    };
    let mut table = std::ptr::null_mut::<MIB_IF_TABLE2>();
    let result = unsafe { GetIfTable2(&mut table) };
    if result != NO_ERROR || table.is_null() {
        return Err(ServiceError::Backend(format!(
            "read tunnel interface table: {result}"
        )));
    }
    let counters = unsafe {
        let entries =
            std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
        entries
            .iter()
            .find(|entry| wide_string(&entry.Alias).eq_ignore_ascii_case(interface_name))
            .map(|entry| (entry.InOctets, entry.OutOctets))
    };
    unsafe { FreeMibTable(table.cast()) };
    counters.ok_or_else(|| ServiceError::Backend("tunnel interface not found".to_string()))
}

fn wide_string(value: &[u16]) -> String {
    let length = value
        .iter()
        .position(|character| *character == 0)
        .unwrap_or(value.len());
    String::from_utf16_lossy(&value[..length])
}

fn write_configuration_atomically(path: &Path, configuration: &str) -> Result<(), ServiceError> {
    let temporary = path.with_extension("conf.new");
    let mut file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(&temporary)
        .map_err(|error| ServiceError::Backend(format!("create tunnel config: {error}")))?;
    file.write_all(configuration.as_bytes())
        .and_then(|_| file.sync_all())
        .map_err(|error| ServiceError::Backend(format!("write tunnel config: {error}")))?;
    if path.exists() {
        fs::remove_file(path)
            .map_err(|error| ServiceError::Backend(format!("replace tunnel config: {error}")))?;
    }
    fs::rename(&temporary, path)
        .map_err(|error| ServiceError::Backend(format!("activate tunnel config: {error}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retaining_protection_requires_the_peer_before_and_after_publication() {
        use std::cell::Cell;

        let configured_peer = Cell::new(true);
        let published = Cell::new(false);
        let verify = || {
            if configured_peer.get() {
                Ok(())
            } else {
                Err(live_split_unconfirmed())
            }
        };
        assert!(publish_retained_start(verify, || {
            published.set(true);
            configured_peer.set(false);
            Ok(())
        })
        .is_err());
        assert!(published.get());
        published.set(false);
        assert!(publish_retained_start(verify, || {
            published.set(true);
            Ok(())
        })
        .is_err());
        assert!(!published.get());
    }

    #[test]
    fn awg_ignores_ipv6_dns_when_a_confirmed_ipv4_endpoint_can_recover() {
        let transport = TunnelTransport::AmneziaWg3;
        let ipv4 = "192.0.2.10:51820".parse().unwrap();
        let ipv6 = "[2001:db8::10]:51820".parse().unwrap();
        let candidate = EndpointCandidate::new("same AWG profile", transport, ipv4);
        let now = EndpointTime {
            boot_id: [7; 16],
            boot_millis: 42,
            wall_millis: 42,
        };
        let mut pin = None;
        EndpointPin::record_observation(&mut pin, candidate, Some((ipv4, 41)), now).unwrap();
        let pin = pin.unwrap().bind(candidate, now, |_| Some(47)).unwrap();
        let (endpoint, recovered) =
            select_start_endpoint(Some(ipv6), transport, || Some((ipv4, pin)));
        assert_eq!(endpoint, Some(ipv4));
        assert!(recovered.is_some());
        assert_eq!(
            select_start_endpoint(Some(ipv6), transport, || None).0,
            None
        );
        assert_eq!(
            select_start_endpoint(Some(ipv6), TunnelTransport::WireGuard, || panic!(
                "usable DNS wins"
            ))
            .0,
            Some(ipv6)
        );
    }

    #[test]
    fn pins_a_hostname_endpoint_to_the_protected_ipv4_address() {
        let configuration = "[Interface]\r\nPrivateKey = secret\r\n[Peer] # server\r\n\tEndpoint = 5a.nelomai.ru:51820  # pinned peer\r\nAllowedIPs = 0.0.0.0/0\r\n";
        let pinned =
            pin_configuration_endpoint(configuration, "203.0.113.7:51820".parse().unwrap())
                .unwrap();

        assert_eq!(
            pinned.as_str(),
            "[Interface]\r\nPrivateKey = secret\r\n[Peer] # server\r\n\tEndpoint = 203.0.113.7:51820  # pinned peer\r\nAllowedIPs = 0.0.0.0/0\r\n"
        );
    }

    #[test]
    fn resolves_a_commented_literal_endpoint_without_dns() {
        let configuration = "[Peer]\r\nEndpoint = [2001:db8::5]:51820 # server\r\n";
        assert_eq!(
            resolve_socket_endpoint(configuration),
            Some("[2001:db8::5]:51820".parse().unwrap())
        );
    }

    #[test]
    fn pins_ipv6_wireguard_endpoint_to_the_same_address_used_by_wfp() {
        let configuration = "[Peer] # server\nEndpoint = example.test:51820 # IPv6\n";
        assert_eq!(
            pin_configuration_endpoint(configuration, "[2001:db8::5]:51820".parse().unwrap())
                .unwrap()
                .as_str(),
            "[Peer] # server\nEndpoint = [2001:db8::5]:51820 # IPv6\n"
        );
    }

    #[test]
    fn detects_a_commented_vendor_full_tunnel_before_a_live_edit() {
        assert!(has_legacy_wireguard_default(
            "[Peer] # server\r\nAllowedIPs = 192.0.2.0/24, ::/0 # default\r\n"
        ));
        assert!(!has_legacy_wireguard_default(
            "[Peer]\n# AllowedIPs = 0.0.0.0/0\nAllowedIPs = 192.0.2.0/24\n"
        ));
    }

    #[test]
    fn rejects_multiple_endpoints_that_cannot_all_be_route_protected() {
        let configuration = "[Peer]\nEndpoint = one.example:1\n[Peer]\nEndpoint = two.example:1\n";
        let error = pin_configuration_endpoint(configuration, "203.0.113.7:1".parse().unwrap())
            .unwrap_err();

        assert_eq!(error.code(), "endpoint_route_unavailable");
    }
}
