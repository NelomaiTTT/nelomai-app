use async_trait::async_trait;
use nelomai_client_tunnel::redundancy::{protocol as redundant_protocol, session::SessionPhase};
use nelomai_client_tunnel::{
    detect_configuration_transport, DesktopTunnelOptions, KillSwitchAction, KillSwitchState,
    TunnelCapabilities, TunnelController, TunnelError, TunnelMetrics, TunnelPlatform,
    TunnelStartRequest, TunnelStatus, TunnelTransport,
};
pub use nelomai_contracts::dispatcher;
#[cfg(any(windows, test))]
pub mod broker_diagnostics;
#[cfg(any(windows, test))]
mod endpoint_pin;
#[cfg(any(windows, test))]
mod install_recovery;
#[cfg(any(windows, test))]
pub mod kill_switch_diagnostics;
pub mod member_actor;
mod member_carrier;
mod member_carrier_control;
#[cfg(all(test, not(windows)))]
#[path = "windows/member_carrier_creator.rs"]
mod member_carrier_creator;
mod member_carrier_guard;
#[cfg(any(windows, test))]
mod member_cold_deadline;
#[cfg(any(windows, test))]
mod split_bypasses;
// Exercise the actual native guard codec/cleanup policy in normal host Cargo
// tests. Native BFE effects remain cfg(windows); this is not a second algorithm.
#[cfg(all(test, not(windows)))]
#[path = "windows/member_carrier_guard.rs"]
mod member_carrier_guard_native;
mod member_carrier_native_ownership;
mod member_carrier_pair;
mod member_carrier_rows;
mod member_diagnostic;
#[cfg(any(windows, test))]
#[allow(dead_code)] // Factual bindings; actual carrier factory integration is gated.
mod member_native_guid;
pub use member_diagnostic::PairFailure;
#[cfg(all(test, not(windows)))]
#[path = "windows/member_carrier_keys.rs"]
mod assembly_keys;
#[cfg(all(test, not(windows)))]
#[path = "windows/member_boot.rs"]
mod member_boot;
#[cfg(all(test, not(windows)))]
#[path = "windows/member_carrier_assembly.rs"]
mod member_carrier_assembly;
#[cfg(all(test, not(windows)))]
#[path = "windows/member_carrier_bootstrap.rs"]
mod member_carrier_bootstrap;
#[cfg(all(test, not(windows)))]
#[path = "windows/member_carrier_coordinator.rs"]
mod member_carrier_coordinator;
#[cfg(all(test, not(windows)))]
#[path = "windows/member_carrier_coordinator_rows.rs"]
mod member_carrier_coordinator_rows;
#[cfg(all(test, not(windows)))]
#[path = "windows/member_carrier_creators.rs"]
mod member_carrier_creators;
#[cfg(all(test, not(windows)))]
#[path = "windows/member_carrier_guard_attestor.rs"]
mod member_carrier_guard_attestor;
#[cfg(all(test, not(windows)))]
#[path = "windows/member_carrier_member_controller.rs"]
mod member_carrier_member_controller;
#[cfg(all(test, not(windows)))]
#[path = "windows/member_carrier_members.rs"]
mod member_carrier_members;
#[cfg(all(test, not(windows)))]
#[path = "windows/member_carrier_module.rs"]
mod member_carrier_module;
#[cfg(all(test, not(windows)))]
#[path = "windows/member_carrier_module_terminal_read.rs"]
mod member_carrier_module_terminal_read;
#[cfg(all(test, not(windows)))]
#[path = "windows/member_carrier_network.rs"]
mod member_carrier_network;
#[cfg(all(test, not(windows)))]
#[path = "windows/member_carrier_network_owner.rs"]
mod member_carrier_network_owner;
#[cfg(all(test, not(windows)))]
#[path = "windows/member_carrier_payload.rs"]
mod member_carrier_payload;
#[cfg(all(test, not(windows)))]
#[path = "windows/member_carrier_preload.rs"]
mod member_carrier_preload;
#[cfg(all(test, not(windows)))]
#[path = "windows/member_carrier_provider.rs"]
mod member_carrier_provider;
#[cfg(not(windows))]
#[path = "windows/member_carrier_ready.rs"]
mod member_carrier_ready;
#[cfg(all(test, not(windows)))]
#[path = "windows/member_carrier_recovery.rs"]
mod member_carrier_recovery;
#[cfg(all(test, not(windows)))]
#[path = "windows/member_carrier_registry_metadata.rs"]
mod member_carrier_registry_metadata;
#[cfg(all(test, not(windows)))]
#[path = "windows/member_carrier_runtime.rs"]
mod member_carrier_runtime;
#[cfg(all(test, not(windows)))]
#[path = "windows/member_carrier_wintun_lock.rs"]
mod member_carrier_wintun_lock;
#[cfg(all(test, not(windows)))]
#[path = "windows/member_carrier_wintun_package.rs"]
mod member_carrier_wintun_package;
#[cfg(all(test, not(windows)))]
#[path = "windows/member_carrier_wintun_tests.rs"]
mod member_carrier_wintun_tests;
mod member_dns;
#[cfg(all(test, not(windows)))]
#[path = "windows/member_files.rs"]
mod member_files;
#[cfg(all(test, not(windows)))]
use member_files::member_session;
#[cfg(all(test, not(windows)))]
#[path = "windows/member_carrier_guard_gate.rs"]
mod member_carrier_guard_gate;
#[cfg(all(test, not(windows)))]
#[path = "windows/member_carrier_lifecycle_gate.rs"]
mod member_carrier_lifecycle_gate;
#[cfg(not(windows))]
#[path = "windows/member_carrier_member_gate.rs"]
mod member_carrier_member_gate;
#[cfg(all(test, not(windows)))]
#[path = "windows/member_carrier_network_baseline.rs"]
mod member_carrier_network_baseline;
#[cfg(all(test, not(windows)))]
#[path = "windows/member_carrier_network_gate.rs"]
mod member_carrier_network_gate;
#[cfg(not(windows))]
#[path = "windows/member_carrier_original_read.rs"]
mod member_carrier_original_read;
#[cfg(all(test, not(windows)))]
#[path = "windows/member_carrier_pair_io.rs"]
mod member_carrier_pair_io;
#[cfg(all(test, not(windows)))]
#[path = "windows/member_carrier_pair_store.rs"]
mod member_carrier_pair_store;
#[cfg(all(test, not(windows)))]
#[path = "windows/member_carrier_probe_gate.rs"]
mod member_carrier_probe_gate;
#[cfg(all(test, not(windows)))]
#[path = "windows/member_carrier_probes.rs"]
mod member_carrier_probes;
#[cfg(all(test, not(windows)))]
#[path = "windows/member_carrier_startup.rs"]
mod member_carrier_startup;
#[cfg(all(test, not(windows)))]
#[path = "windows/member_carrier_terminal_graph.rs"]
mod member_carrier_terminal_graph;
#[cfg(all(test, not(windows)))]
#[path = "windows/member_carrier_terminal_release.rs"]
mod member_carrier_terminal_release;
#[cfg(any(windows, test))]
mod member_fresh_read;
mod member_guard;
mod member_interface_description;
pub mod member_metrics;
#[cfg(any(windows, test))]
mod member_native_deadline;
#[cfg(any(windows, test))]
mod member_original;
mod member_owner;
mod member_pair;
mod member_physical;
pub mod member_plan;
mod member_reboot;
pub mod member_routes;
#[cfg(any(windows, test))]
mod member_serialized_lease;
mod member_source;
#[cfg(any(windows, test))]
mod member_worker_guard;
mod member_worker_stop;
pub mod redundancy;
#[cfg(any(windows, test))]
mod service_lifecycle;

#[cfg(test)]
fn test_engine_path(name: &str) -> std::path::PathBuf {
    // These paths are identities for fake IO, never files to create or execute.
    // A rooted Unix path is not absolute on Windows (it has no drive prefix).
    let root = if cfg!(windows) {
        "C:/trusted"
    } else {
        "/trusted"
    };
    std::path::Path::new(root).join(name)
}

/// Selection/lifetime routing shared by the production named-pipe transport and
/// injected transports. A bound Version may create a verified engine lifetime
/// to query capabilities, but only an explicit Start may start a VPN.
pub fn exchange_selected(
    mut request: Request,
    expected: Option<&dispatcher::EngineIdentity>,
    mut lifecycle: impl FnMut(
        &dispatcher::DispatcherRequest,
    ) -> Result<dispatcher::DispatcherResponse, ServiceError>,
    private: impl FnOnce(Request) -> Result<Response, ServiceError>,
) -> Result<Response, ServiceError> {
    if request.protocol_version() != PROTOCOL_VERSION {
        return Err(ServiceError::UnsupportedProtocol);
    }
    if matches!(request, Request::ReleaseStoppedKillSwitch { .. }) && expected.is_none() {
        return Err(ServiceError::UnauthorizedClient);
    }
    let ready = lifecycle(&dispatcher::DispatcherRequest::Version {
        contract_version: 1,
    })?;
    let recovery_pending = ready.is_recovery_pending();
    let reported = ready
        .identity
        .filter(|_| (ready.ok || recovery_pending) && ready.contract_version == 1)
        .ok_or(ServiceError::UnauthorizedClient)?;
    if expected.is_some_and(|expected| {
        expected.manifest_sha256 != reported.manifest_sha256
            || expected.container_version != reported.container_version
            || (ready.running || recovery_pending) && expected != &reported
    }) {
        return Err(ServiceError::UnauthorizedClient);
    }
    if let Request::KillSwitch {
        action: KillSwitchAction::Status | KillSwitchAction::Release,
        identity,
        ..
    } = &mut request
    {
        *identity = Some(expected.unwrap_or(&reported).clone());
        return private(request);
    }
    if let Request::ReleaseStoppedKillSwitch { identity, .. } = &mut request {
        if ready.running || expected != Some(&reported) {
            return Err(ServiceError::UnauthorizedClient);
        }
        *identity = Some(reported);
        return private(request);
    }
    if let Request::UpdateBlockedSplit { identity, .. } = &mut request {
        if recovery_pending {
            return Ok(Response::failure(dispatcher::DISPATCHER_RECOVERY_PENDING));
        }
        *identity = Some(expected.unwrap_or(&reported).clone());
        return private(request);
    }
    if matches!(request, Request::Diagnostics { .. }) {
        return private(request);
    }
    // Carry known cleanup through Common as a product response. Transport
    // failure would look like a broken IPC channel to the runtime.
    if recovery_pending {
        return Ok(Response::failure(dispatcher::DISPATCHER_RECOVERY_PENDING));
    }
    if let Request::DefenderStatus { identity, .. } = &mut request {
        *identity = expected.cloned();
    }
    let identity = expected.unwrap_or(&reported).clone();
    if matches!(request, Request::Stop { .. }) {
        let stopped = lifecycle(&dispatcher::DispatcherRequest::Stop {
            contract_version: 1,
            identity: identity.clone(),
        })?;
        if stopped.is_recovery_pending() && stopped.identity.as_ref() == Some(&identity) {
            return Ok(Response::failure(dispatcher::DISPATCHER_RECOVERY_PENDING));
        }
        return if stopped.ok
            && !stopped.running
            && stopped.contract_version == 1
            && stopped.identity.as_ref() == Some(&identity)
        {
            Ok(Response::success(Some(ServiceTunnelState::Stopped)))
        } else {
            Err(ServiceError::Backend("dispatcher_stop_failed".into()))
        };
    }
    let starts_engine = matches!(&request, Request::Start { .. })
        || matches!(&request, Request::Redundant { request, .. } if request.is_start())
        || (matches!(&request, Request::Version { .. }) && !ready.running && expected.is_some());
    if !starts_engine {
        if !ready.running {
            return match request {
                Request::Status { .. } | Request::StopIfUnowned { .. } => {
                    Ok(Response::success(Some(ServiceTunnelState::Stopped)))
                }
                Request::Version { .. } => {
                    let mut response = Response::success(None);
                    response.service_version = Some(identity.runtime_version);
                    Ok(response)
                }
                Request::DefenderStatus { .. } if expected.is_some() => private(request),
                Request::UpdateLiveSplit { .. } => Ok(Response::failure("desktop_live_split_busy")),
                _ => Err(ServiceError::Backend("engine_not_running".into())),
            };
        }
    } else {
        let started = lifecycle(&dispatcher::DispatcherRequest::Start {
            contract_version: 1,
            identity: identity.clone(),
        })?;
        if !started.ok
            || !started.running
            || started.contract_version != 1
            || started.identity.as_ref() != Some(&identity)
        {
            return Err(ServiceError::Backend("dispatcher_start_failed".into()));
        }
    }
    // Use the existing private wire command, including on Stable. It checks
    // pair ownership in the engine instead of shutting down the entire engine.
    if matches!(request, Request::StopIfUnowned { .. }) {
        request = Request::stop();
    }
    private(request)
}

#[cfg(test)]
mod selected_transport_tests {
    use super::*;
    fn identity() -> dispatcher::EngineIdentity {
        dispatcher::EngineIdentity {
            slot: nelomai_contracts::RuntimeSlot::Latest,
            runtime_version: "0.3.3".into(),
            runtime_contract_version: 1,
            container_version: "0.3.3".into(),
            manifest_sha256: "a".repeat(64),
        }
    }

    #[test]
    fn diagnostics_reaches_the_authenticated_manager_without_starting_an_engine() {
        let expected = identity();
        for recovery_pending in [false, true] {
            let response = exchange_selected(
                Request::diagnostics(),
                Some(&expected),
                |request| {
                    assert!(matches!(
                        request,
                        dispatcher::DispatcherRequest::Version { .. }
                    ));
                    let mut ready =
                        dispatcher::DispatcherResponse::success(expected.clone(), false);
                    if recovery_pending {
                        ready.ok = false;
                        ready.error = Some(dispatcher::DISPATCHER_RECOVERY_PENDING.into());
                    }
                    Ok(ready)
                },
                |request| {
                    assert!(matches!(request, Request::Diagnostics { .. }));
                    let mut response = Response::success(None);
                    response.diagnostics = Some("diagnostics".into());
                    Ok(response)
                },
            )
            .unwrap();
            assert_eq!(response.diagnostics.as_deref(), Some("diagnostics"));
        }

        assert!(matches!(
            exchange_selected(
                Request::diagnostics(),
                Some(&expected),
                |_| Ok(dispatcher::DispatcherResponse::failure()),
                |_| panic!("unconfirmed broker identity must not reach diagnostics"),
            ),
            Err(ServiceError::UnauthorizedClient)
        ));
    }

    #[test]
    fn stopped_killswitch_release_requires_bound_scope_and_never_starts_an_engine() {
        let expected = identity();
        let request = Request::release_stopped_killswitch();
        assert_eq!(
            decode_request(&encode_request(&request).unwrap()).unwrap(),
            request
        );
        assert!(matches!(
            exchange_selected(
                request,
                None,
                |_| panic!("unbound recovery release must not query the dispatcher"),
                |_| panic!("unbound recovery release must not reach the manager"),
            ),
            Err(ServiceError::UnauthorizedClient)
        ));

        for (running, pending, matching) in [
            (false, true, true),
            (false, false, true),
            (true, false, true),
            (false, true, false),
            (false, false, false),
        ] {
            let mut observed = expected.clone();
            if !matching {
                observed.runtime_version = "0.3.2".into();
            }
            let result = exchange_selected(
                Request::release_stopped_killswitch(),
                Some(&expected),
                |command| {
                    assert!(matches!(
                        command,
                        dispatcher::DispatcherRequest::Version { .. }
                    ));
                    Ok(if pending {
                        dispatcher::DispatcherResponse {
                            identity: Some(observed.clone()),
                            error: Some(dispatcher::DISPATCHER_RECOVERY_PENDING.into()),
                            ..dispatcher::DispatcherResponse::failure()
                        }
                    } else {
                        dispatcher::DispatcherResponse::success(observed.clone(), running)
                    })
                },
                |request| {
                    assert!(!running && matching);
                    assert!(matches!(
                        request,
                        Request::ReleaseStoppedKillSwitch {
                            identity: Some(identity),
                            ..
                        } if identity == expected
                    ));
                    let mut response = Response::success(None);
                    response.killswitch = Some(KillSwitchState::Off);
                    Ok(response)
                },
            );
            if !running && matching {
                let response = result.unwrap();
                assert_eq!(response.killswitch, Some(KillSwitchState::Off));
                assert!(response.state.is_none());
            } else {
                assert!(result.is_err());
            }
        }
    }

    #[tokio::test]
    async fn pending_killswitch_status_does_not_cache_runtime_capabilities() {
        struct StatusDuringRecovery(std::sync::atomic::AtomicUsize);
        #[async_trait]
        impl ServiceTransport for StatusDuringRecovery {
            async fn exchange(&self, request: Request) -> Result<Response, ServiceError> {
                use std::sync::atomic::Ordering;
                Ok(match self.0.fetch_add(1, Ordering::SeqCst) {
                    0 => {
                        assert_eq!(request, Request::version());
                        Response::failure(dispatcher::DISPATCHER_RECOVERY_PENDING)
                    }
                    1 => {
                        assert_eq!(request, Request::killswitch(KillSwitchAction::Status));
                        let mut response = Response::success(None);
                        response.killswitch = Some(KillSwitchState::Off);
                        response.desktop_killswitch_split_v1 = true;
                        response
                    }
                    2 => {
                        assert_eq!(request, Request::version());
                        Response::success(None)
                    }
                    _ => panic!("unexpected capability request"),
                })
            }
        }

        let controller = WindowsTunnelController::new(StatusDuringRecovery(Default::default()));
        assert!(controller.desktop_killswitch_supported().await.unwrap());
        assert!(!controller
            .blocked_split_supported
            .load(std::sync::atomic::Ordering::Acquire));
        assert!(!controller.desktop_killswitch_supported().await.unwrap());
    }

    #[tokio::test]
    async fn stopped_killswitch_release_requires_a_dedicated_off_receipt() {
        struct RecoveryRelease(Option<KillSwitchState>, Option<ServiceTunnelState>);
        #[async_trait]
        impl ServiceTransport for RecoveryRelease {
            async fn exchange(&self, request: Request) -> Result<Response, ServiceError> {
                assert_eq!(request, Request::release_stopped_killswitch());
                let mut response = Response::success(self.1);
                response.killswitch = self.0;
                Ok(response)
            }
        }

        for (guard, engine, expected) in [
            (Some(KillSwitchState::Off), None, true),
            (Some(KillSwitchState::Enforced), None, false),
            (None, None, false),
            (
                Some(KillSwitchState::Off),
                Some(ServiceTunnelState::Stopped),
                false,
            ),
        ] {
            let controller = WindowsTunnelController::new(RecoveryRelease(guard, engine));
            assert_eq!(
                controller.release_stopped_killswitch().await.is_ok(),
                expected
            );
        }
    }

    #[test]
    fn live_split_never_starts_an_engine_and_preserves_wire_options() {
        let expected = identity();
        let options = DesktopTunnelOptions {
            excluded_ipv4_cidrs: vec!["192.0.2.10/32".into()],
            policy_hash: Some("approved-policy".into()),
            ..Default::default()
        };
        for running in [false, true] {
            let request = Request::update_live_split(options.clone());
            assert_eq!(
                decode_request(&encode_request(&request).unwrap()).unwrap(),
                request
            );
            let result = exchange_selected(
                request,
                Some(&expected),
                |command| {
                    assert!(matches!(
                        command,
                        dispatcher::DispatcherRequest::Version { .. }
                    ));
                    Ok(dispatcher::DispatcherResponse::success(
                        expected.clone(),
                        running,
                    ))
                },
                |request| {
                    assert!(running);
                    assert_eq!(request, Request::update_live_split(options.clone()));
                    Ok(Response::success(Some(ServiceTunnelState::Running)))
                },
            );
            let response = result.unwrap();
            if running {
                assert_eq!(response.state, Some(ServiceTunnelState::Running));
            } else {
                assert_eq!(
                    response.error_code.as_deref(),
                    Some("desktop_live_split_busy")
                );
            }
        }
    }

    #[test]
    fn supporting_wireguard_start_prepares_full_tunnel_for_later_split_edits() {
        let original = "[Peer]\nAllowedIPs = 0.0.0.0/0, ::/0\n";
        let options = DesktopTunnelOptions::default();
        let old = prepare_windows_tunnel_configuration(
            original,
            &options,
            TunnelTransport::WireGuard,
            false,
        );
        assert_eq!(old.as_str(), original);
        let prepared = prepare_windows_tunnel_configuration(
            original,
            &options,
            TunnelTransport::WireGuard,
            true,
        );
        assert_eq!(
            prepared.as_str(),
            "[Peer]\nAllowedIPs = 0.0.0.0/1, 128.0.0.0/1, ::/1, 8000::/1\n"
        );
    }

    #[test]
    fn wireguard_rewrites_commented_defaults_without_losing_configuration_text() {
        let original = "[Interface]\r\n# AllowedIPs = 0.0.0.0/0\r\n[Peer] # server\r\n\tAllowedIPs =\t0.0.0.0/0, ::/0  # full tunnel\r\n";
        let prepared = prepare_windows_tunnel_configuration(
            original,
            &DesktopTunnelOptions::default(),
            TunnelTransport::WireGuard,
            true,
        );
        assert_eq!(
            prepared.as_str(),
            "[Interface]\r\n# AllowedIPs = 0.0.0.0/0\r\n[Peer] # server\r\n\tAllowedIPs =\t0.0.0.0/1, 128.0.0.0/1, ::/1, 8000::/1  # full tunnel\r\n"
        );
    }

    #[test]
    fn initial_start_recovers_a_delayed_owner_without_resetting_the_scm_deadline() {
        use std::time::{Duration, Instant};
        let mut reads = 0;
        let owner = super::wait_for_start_owner(Instant::now(), || {
            reads += 1;
            if reads < 2 {
                Err(super::ServiceError::InvalidRequest)
            } else {
                Ok(42)
            }
        });
        assert_eq!(owner.unwrap(), 42);
        assert_eq!(reads, 2);
        let mut expired = 0;
        let result = super::wait_for_start_owner(Instant::now() - Duration::from_secs(16), || {
            expired += 1;
            if expired < 2 {
                Err(super::ServiceError::InvalidRequest)
            } else {
                Ok(42)
            }
        });
        assert!(result.is_err());
        assert_eq!(expired, 1);
    }

    #[test]
    fn rebound_adapter_requires_a_new_owner_even_when_scm_already_reports_running() {
        use std::time::{Duration, Instant};
        let mut reads = 0;
        let owner = super::wait_for_live_owner(Instant::now() + Duration::from_secs(1), || {
            reads += 1;
            if reads < 2 {
                Err(super::ServiceError::InvalidRequest)
            } else {
                Ok(42)
            }
        });
        assert_eq!(owner.unwrap(), 42);
        assert_eq!(reads, 2);
        let mut expired = 0;
        let result = super::wait_for_live_owner(Instant::now(), || {
            expired += 1;
            Err::<u32, _>(super::ServiceError::InvalidRequest)
        });
        assert!(result.is_err());
        assert_eq!(expired, 1);
    }

    #[test]
    fn singleton_source_comes_only_from_the_interface() {
        let ipv4 = std::net::IpAddr::from([10, 1, 2, 3]);
        let ipv6 = "fd00::4".parse::<std::net::IpAddr>().unwrap();
        assert_eq!(
            super::singleton_sources("[Interface]\nAddress=fd00::4/128"),
            [ipv6]
        );
        let config =
            "[Interface]\nAddress = fd00::4/128, 10.1.2.3/32 # local\n[Peer]\nAddress=1.2.3.4";
        assert_eq!(super::singleton_sources(config), [ipv6, ipv4]);
        assert!(super::singleton_sources("[Peer]\nAddress=10.1.2.3").is_empty());
        assert_eq!(
            super::singleton_sources("[interface]\naddress=10.1.2.3"),
            [ipv4]
        );
    }

    #[test]
    fn wireguard_handshake_expects_only_the_configured_single_peer() {
        let public_key = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
        let original = format!(
            "[Interface]\nPrivateKey = synthetic\n[Peer] # server\n  publicKey = {public_key} # key\n"
        );
        assert_eq!(wireguard_handshake_peer(&original), Some([1; 32]));
        assert_eq!(
            wireguard_handshake_peer(&format!("{original}[Peer] # alternate\n")),
            None
        );
        assert_eq!(
            wireguard_handshake_peer(&format!("{original}PublicKey = {public_key}\n")),
            None
        );
    }

    #[test]
    fn authenticated_killswitch_release_reaches_the_manager_without_starting_an_engine() {
        let expected = identity();
        let request: Request = serde_json::from_value(serde_json::json!({
            "command": "kill_switch",
            "protocolVersion": PROTOCOL_VERSION,
            "action": "release",
        }))
        .unwrap();
        let response = exchange_selected(
            request,
            Some(&expected),
            |command| {
                assert!(matches!(
                    command,
                    dispatcher::DispatcherRequest::Version { .. }
                ));
                Ok(dispatcher::DispatcherResponse::success(
                    expected.clone(),
                    false,
                ))
            },
            |request| {
                let wire = serde_json::to_value(request).unwrap();
                assert_eq!(wire["identity"], serde_json::to_value(&expected).unwrap());
                serde_json::from_value(serde_json::json!({
                    "protocolVersion": PROTOCOL_VERSION, "ok": true, "killswitch": "off",
                }))
                .map_err(|_| ServiceError::InvalidRequest)
            },
        )
        .unwrap();
        assert_eq!(serde_json::to_value(response).unwrap()["killswitch"], "off");
    }

    #[test]
    fn killswitch_release_cannot_access_another_running_engine_owner() {
        let expected = identity();
        let mut running = expected.clone();
        running.slot = nelomai_contracts::RuntimeSlot::Stable;
        let result = exchange_selected(
            Request::killswitch(KillSwitchAction::Release),
            Some(&expected),
            |_| {
                Ok(dispatcher::DispatcherResponse::success(
                    running.clone(),
                    true,
                ))
            },
            |_| panic!("different owner must never reach the native release"),
        );
        assert_eq!(result, Err(ServiceError::UnauthorizedClient));
    }

    #[test]
    fn blocked_split_reaches_cold_manager_with_exact_binding() {
        let expected = identity();
        let options = DesktopTunnelOptions {
            excluded_ipv4_cidrs: vec!["203.0.113.0/24".into()],
            policy_hash: Some("test".into()),
            ..Default::default()
        };
        let response = exchange_selected(
            Request::update_blocked_split(options.clone()),
            Some(&expected),
            |command| {
                assert!(matches!(
                    command,
                    dispatcher::DispatcherRequest::Version { .. }
                ));
                Ok(dispatcher::DispatcherResponse::success(
                    expected.clone(),
                    false,
                ))
            },
            |request| {
                assert_eq!(
                    request,
                    Request::UpdateBlockedSplit {
                        protocol_version: PROTOCOL_VERSION,
                        options,
                        identity: Some(expected.clone()),
                    }
                );
                let mut response = Response::success(None);
                response.killswitch = Some(KillSwitchState::Enforced);
                Ok(response)
            },
        )
        .unwrap();
        assert_eq!(response.killswitch, Some(KillSwitchState::Enforced));
    }

    #[tokio::test]
    async fn old_killswitch_capability_does_not_send_unknown_split_mutation() {
        struct OldEngine;
        #[async_trait]
        impl ServiceTransport for OldEngine {
            async fn exchange(&self, request: Request) -> Result<Response, ServiceError> {
                assert_eq!(request, Request::version());
                let mut response = Response::success(None);
                response.desktop_killswitch_v1 = true;
                Ok(response)
            }
        }
        assert!(matches!(
            WindowsTunnelController::new(OldEngine)
                .refresh_blocked_killswitch_split(DesktopTunnelOptions::default())
                .await,
            Err(TunnelError::Backend(code)) if code == "desktop_killswitch_unsupported"
        ));
    }

    #[test]
    fn bound_version_queries_actual_cold_and_running_engine_capabilities() {
        for running in [false, true] {
            for supported in [false, true] {
                let identity = identity();
                let mut launches = 0;
                let mut private_calls = 0;
                let response = exchange_selected(
                    Request::version(),
                    Some(&identity),
                    |request| match request {
                        dispatcher::DispatcherRequest::Version { .. } => Ok(
                            dispatcher::DispatcherResponse::success(identity.clone(), running),
                        ),
                        dispatcher::DispatcherRequest::Start {
                            identity: selected, ..
                        } => {
                            assert_eq!(selected, &identity);
                            launches += 1;
                            Ok(dispatcher::DispatcherResponse::success(
                                identity.clone(),
                                true,
                            ))
                        }
                        _ => panic!("Version must not stop or clean up an engine"),
                    },
                    |request| {
                        assert!(matches!(request, Request::Version { .. }), "no VPN Start");
                        private_calls += 1;
                        // Missing capability on legacy wire responses defaults to false.
                        let mut response: Response = serde_json::from_value(serde_json::json!({
                            "ok": true, "protocolVersion": PROTOCOL_VERSION,
                            "serviceVersion": "0.3.3"
                        }))
                        .unwrap();
                        response.desktop_redundancy_v1 = supported;
                        Ok(response)
                    },
                )
                .unwrap();
                assert_eq!(response.desktop_redundancy_v1, supported);
                assert_eq!(
                    private_calls, 1,
                    "capability must come from selected engine"
                );
                assert_eq!(launches, usize::from(!running));
            }
        }
    }

    #[test]
    fn version_rejects_mismatched_running_or_newly_started_engine() {
        for running in [false, true] {
            let expected = identity();
            let mut wrong = expected.clone();
            wrong.runtime_version = "other".into();
            let response = exchange_selected(
                Request::version(),
                Some(&expected),
                |request| {
                    Ok(dispatcher::DispatcherResponse::success(
                        if matches!(request, dispatcher::DispatcherRequest::Version { .. })
                            && !running
                        {
                            expected.clone()
                        } else {
                            wrong.clone()
                        },
                        running || matches!(request, dispatcher::DispatcherRequest::Start { .. }),
                    ))
                },
                |_| panic!("identity mismatch must never reach private engine"),
            );
            assert!(response.is_err());
        }
    }
    #[test]
    fn bound_stable_request_never_adopts_latest_from_dispatcher_version() {
        let stable = dispatcher::EngineIdentity {
            slot: nelomai_contracts::RuntimeSlot::Stable,
            runtime_version: "0.2.16".into(),
            runtime_contract_version: 1,
            container_version: "0.2.16".into(),
            manifest_sha256: "a".repeat(64),
        };
        let mut latest = stable.clone();
        latest.slot = nelomai_contracts::RuntimeSlot::Latest;
        latest.runtime_version = "0.2.17".into();
        for running in [false, true] {
            let lifecycle = |request: &dispatcher::DispatcherRequest| match request {
                dispatcher::DispatcherRequest::Version { .. } => Ok(
                    dispatcher::DispatcherResponse::success(latest.clone(), running),
                ),
                dispatcher::DispatcherRequest::Start { identity, .. }
                    if identity == &stable && !running =>
                {
                    Ok(dispatcher::DispatcherResponse::success(
                        stable.clone(),
                        true,
                    ))
                }
                _ => Ok(dispatcher::DispatcherResponse::failure()),
            };
            let result = exchange_selected(
                Request::start("fixture".into()),
                Some(&stable),
                lifecycle,
                |_| Ok(Response::success(Some(ServiceTunnelState::Running))),
            );
            assert_eq!(
                result.is_ok(),
                !running,
                "bound Stable must select itself only when Latest is stopped"
            );
        }
    }

    struct RetireTransport(std::sync::atomic::AtomicUsize);

    #[async_trait]
    impl ServiceTransport for RetireTransport {
        async fn exchange(&self, request: Request) -> Result<Response, ServiceError> {
            if !matches!(request, Request::Stop { .. }) {
                return Err(ServiceError::Backend("expected dispatcher Stop".into()));
            }
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(Response::success(Some(ServiceTunnelState::Stopped)))
        }
    }

    #[tokio::test]
    async fn retiring_an_engine_uses_dispatcher_stop_instead_of_scoped_tunnel_stop() {
        let tunnel = WindowsTunnelController::new(RetireTransport(Default::default()));
        tunnel.retire_engine().await.unwrap();
        assert_eq!(
            tunnel
                .transport()
                .0
                .load(std::sync::atomic::Ordering::SeqCst),
            1
        );
    }

    #[tokio::test]
    async fn user_stop_rechecks_dispatcher_when_private_status_is_unavailable() {
        struct Selected {
            status: &'static str,
            changed: bool,
            running: bool,
        }

        #[async_trait]
        impl ServiceTransport for Selected {
            async fn exchange(&self, request: Request) -> Result<Response, ServiceError> {
                let expected = identity();
                let mut current = expected.clone();
                if self.changed && matches!(request, Request::Stop { .. }) {
                    current.manifest_sha256 = "b".repeat(64);
                }
                exchange_selected(
                    request,
                    Some(&expected),
                    |request| match request {
                        dispatcher::DispatcherRequest::Version { .. } => Ok(
                            dispatcher::DispatcherResponse::success(current.clone(), true),
                        ),
                        dispatcher::DispatcherRequest::Stop { .. } => {
                            assert!(!self.changed);
                            Ok(dispatcher::DispatcherResponse::success(
                                current.clone(),
                                self.running,
                            ))
                        }
                        _ => panic!("unexpected dispatcher command"),
                    },
                    |request| {
                        assert!(matches!(request, Request::Status { .. }));
                        match self.status {
                            "service_timeout" => Err(ServiceError::Backend(self.status.into())),
                            "truncated_frame" => Err(ServiceError::TruncatedFrame),
                            "relay_failed" => decode_response(
                                &dispatcher::encode_frame(
                                    &dispatcher::DispatcherResponse::failure(),
                                )
                                .unwrap(),
                            ),
                            code => Ok(Response::failure(code)),
                        }
                    },
                )
            }
        }

        for (status, changed, running, ok) in [
            ("multiple_tunnel_services_detected", false, false, true),
            ("service_timeout", false, false, true),
            ("truncated_frame", false, false, true),
            ("relay_failed", false, false, true),
            ("service_unavailable", false, false, true),
            ("service_timeout", true, false, false),
            ("service_unavailable", false, true, false),
            ("unauthorized_client", false, false, false),
            ("unsupported_protocol", false, false, false),
        ] {
            let tunnel = WindowsTunnelController::new(Selected {
                status,
                changed,
                running,
            });
            assert_eq!(
                tunnel.retire_engine_for_user_stop().await.is_ok(),
                ok,
                "{status}"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn user_stop_retries_a_refused_shutdown_only_for_the_original_engine() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct Refused {
            stops: AtomicUsize,
            changed: bool,
            lost: bool,
        }

        #[async_trait]
        impl ServiceTransport for Refused {
            async fn exchange(&self, request: Request) -> Result<Response, ServiceError> {
                let expected = identity();
                exchange_selected(
                    request,
                    Some(&expected),
                    |request| match request {
                        dispatcher::DispatcherRequest::Version { .. } => {
                            Ok(dispatcher::DispatcherResponse::success(
                                expected.clone(),
                                self.stops.load(Ordering::SeqCst) == 0,
                            ))
                        }
                        dispatcher::DispatcherRequest::Stop { .. } => {
                            let mut reply =
                                dispatcher::DispatcherResponse::success(expected.clone(), false);
                            if self.stops.fetch_add(1, Ordering::SeqCst) == 0 {
                                if self.lost {
                                    return Err(ServiceError::TruncatedFrame);
                                }
                                reply.ok = false;
                                reply.error = Some(dispatcher::DISPATCHER_RECOVERY_PENDING.into());
                                if self.changed {
                                    reply.identity.as_mut().unwrap().manifest_sha256 =
                                        "b".repeat(64);
                                }
                            }
                            Ok(reply)
                        }
                        _ => panic!("must not start an engine"),
                    },
                    |request| {
                        assert!(matches!(request, Request::Status { .. }));
                        Err(ServiceError::TruncatedFrame)
                    },
                )
            }
        }
        for (changed, lost) in [(true, false), (false, false), (false, true)] {
            let tunnel = WindowsTunnelController::new(Refused {
                stops: AtomicUsize::new(0),
                changed,
                lost,
            });
            assert_eq!(tunnel.retire_engine_for_user_stop().await.is_ok(), !changed);
            assert_eq!(
                tunnel.transport().stops.load(Ordering::SeqCst),
                if changed { 1 } else { 2 }
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn user_stop_waits_for_verified_dispatcher_recovery_with_one_budget() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct Recovering {
            versions: AtomicUsize,
            pending: usize,
            changed: bool,
        }

        #[async_trait]
        impl ServiceTransport for Recovering {
            async fn exchange(&self, request: Request) -> Result<Response, ServiceError> {
                tokio::time::sleep(std::time::Duration::from_secs(4)).await;
                let expected = identity();
                exchange_selected(
                    request,
                    Some(&expected),
                    |request| match request {
                        dispatcher::DispatcherRequest::Version { .. } => {
                            let n = self.versions.fetch_add(1, Ordering::SeqCst);
                            let mut reply =
                                dispatcher::DispatcherResponse::success(expected.clone(), false);
                            if n < self.pending {
                                reply.ok = false;
                                reply.error = Some(dispatcher::DISPATCHER_RECOVERY_PENDING.into());
                                if n > 0 && self.changed {
                                    reply.identity.as_mut().unwrap().manifest_sha256 =
                                        "b".repeat(64);
                                }
                            }
                            Ok(reply)
                        }
                        dispatcher::DispatcherRequest::Stop { .. } => {
                            assert!(self.versions.load(Ordering::SeqCst) > self.pending);
                            Ok(dispatcher::DispatcherResponse::success(
                                expected.clone(),
                                false,
                            ))
                        }
                        _ => panic!("must not start an engine"),
                    },
                    |_| panic!("pending recovery must not reach a private engine"),
                )
            }
        }

        let controller = |pending, changed| {
            WindowsTunnelController::new(Recovering {
                versions: AtomicUsize::new(0),
                pending,
                changed,
            })
        };
        let ready = controller(3, false);
        ready.retire_engine_for_user_stop().await.unwrap();
        let other = controller(3, true);
        assert!(other.retire_engine_for_user_stop().await.is_err());
        assert_eq!(other.transport().versions.load(Ordering::SeqCst), 2);
        let begin = tokio::time::Instant::now();
        assert!(controller(20, false)
            .retire_engine_for_user_stop()
            .await
            .is_err());
        assert_eq!(begin.elapsed(), super::USER_STOP_DRAIN_TIMEOUT);
    }

    #[tokio::test(start_paused = true)]
    async fn user_release_rechecks_stopped_owner_and_requires_off_within_shared_budget() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::time::{Duration, Instant};
        struct Release {
            calls: AtomicUsize,
            first: &'static str,
            off: bool,
        }

        #[async_trait]
        impl ServiceTransport for Release {
            async fn exchange(&self, request: Request) -> Result<Response, ServiceError> {
                let call = self.calls.fetch_add(1, Ordering::SeqCst);
                if call == 0 {
                    assert_eq!(request, Request::killswitch(KillSwitchAction::Release));
                    tokio::time::sleep(Duration::from_millis(2500)).await;
                    if self.first == "lost" {
                        return Err(ServiceError::TruncatedFrame);
                    }
                    return Ok(Response::failure(self.first));
                }
                assert_eq!(request, Request::release_stopped_killswitch());
                let mut receipt = Response::success(None);
                receipt.killswitch = Some(if self.off {
                    KillSwitchState::Off
                } else {
                    KillSwitchState::Enforced
                });
                Ok(receipt)
            }
        }
        for (first, remaining, off, expected, calls) in [
            (WFP_RELEASE_BUSY, 5000, true, true, 2),
            ("lost", 5000, true, true, 2),
            (WFP_RELEASE_BUSY, 5000, false, false, 2),
            (WFP_RELEASE_BUSY, 2600, true, false, 1),
            ("desktop_killswitch_unconfirmed", 5000, true, false, 1),
            ("unauthorized_client", 5000, true, false, 1),
        ] {
            let tunnel = WindowsTunnelController::new(Release {
                calls: AtomicUsize::new(0),
                first,
                off,
            });
            let deadline = Instant::now() + Duration::from_millis(remaining);
            assert_eq!(
                tunnel.release_after_user_stop(deadline).await.is_ok(),
                expected
            );
            assert_eq!(tunnel.transport().calls.load(Ordering::SeqCst), calls);
        }
    }

    #[tokio::test]
    async fn unowned_stop_routes_through_the_selected_engines_pair_guard() {
        struct SelectedTransport {
            running: bool,
            pair_owns_tunnel: bool,
        }

        #[async_trait]
        impl ServiceTransport for SelectedTransport {
            async fn exchange(&self, request: Request) -> Result<Response, ServiceError> {
                let identity = identity();
                exchange_selected(
                    request,
                    Some(&identity),
                    |request| match request {
                        dispatcher::DispatcherRequest::Version { .. } => Ok(
                            dispatcher::DispatcherResponse::success(identity.clone(), self.running),
                        ),
                        _ => panic!("unowned Stop must not start or retire the engine"),
                    },
                    |request| {
                        assert!(self.running, "no private dispatch without an engine");
                        assert_eq!(request, Request::stop(), "legacy private wire request");
                        if self.pair_owns_tunnel {
                            Ok(Response::failure("redundancy_session_owned"))
                        } else {
                            Ok(Response::success(Some(ServiceTunnelState::Stopped)))
                        }
                    },
                )
            }
        }

        for (running, pair_owns_tunnel) in [(true, true), (true, false), (false, false)] {
            let tunnel = WindowsTunnelController::new(SelectedTransport {
                running,
                pair_owns_tunnel,
            });
            assert_eq!(tunnel.stop_if_unowned().await.is_err(), pair_owns_tunnel);
        }
    }

    #[test]
    fn dispatcher_cleanup_pending_stays_a_retryable_native_reply() {
        let identity = identity();
        for request in [
            Request::status(),
            Request::version(),
            Request::stop(),
            Request::stop_if_unowned(),
            Request::start("unused".into()),
        ] {
            let response = exchange_selected(
                request,
                Some(&identity),
                |request| {
                    assert!(matches!(
                        request,
                        dispatcher::DispatcherRequest::Version { .. }
                    ));
                    Ok(dispatcher::DispatcherResponse {
                        contract_version: 1,
                        ok: false,
                        identity: Some(identity.clone()),
                        running: false,
                        error: Some("dispatcher_recovery_pending".into()),
                    })
                },
                |_| panic!("failed recovery cannot reach a private engine"),
            )
            .unwrap();
            assert!(!response.ok);
            assert_eq!(
                response.error_code.as_deref(),
                Some("dispatcher_recovery_pending")
            );
            assert_eq!(response.state, None);
        }
    }

    #[test]
    fn dispatcher_cleanup_pending_requires_the_selected_identity() {
        let identity = identity();
        let mut wrong = identity.clone();
        wrong.slot = nelomai_contracts::RuntimeSlot::Stable;
        for response in [
            dispatcher::DispatcherResponse::failure(),
            dispatcher::DispatcherResponse {
                contract_version: 1,
                ok: false,
                identity: Some(wrong),
                running: false,
                error: Some("dispatcher_recovery_pending".into()),
            },
            dispatcher::DispatcherResponse {
                contract_version: 2,
                ok: false,
                identity: Some(identity.clone()),
                running: false,
                error: Some("dispatcher_recovery_pending".into()),
            },
            dispatcher::DispatcherResponse {
                contract_version: 1,
                ok: false,
                identity: Some(identity.clone()),
                running: true,
                error: Some("dispatcher_recovery_pending".into()),
            },
        ] {
            assert!(matches!(
                exchange_selected(
                    Request::stop_if_unowned(),
                    Some(&identity),
                    |_| Ok(response.clone()),
                    |_| panic!("invalid dispatcher response cannot reach a private engine"),
                ),
                Err(ServiceError::UnauthorizedClient)
            ));
        }
    }

    #[test]
    fn stop_then_passive_polls_do_not_reopen_the_engine() {
        let identity = dispatcher::EngineIdentity {
            slot: nelomai_contracts::RuntimeSlot::Latest,
            runtime_version: "0.2.16".into(),
            runtime_contract_version: 1,
            container_version: "0.2.16".into(),
            manifest_sha256: "a".repeat(64),
        };
        let mut running = true;
        let mut lifecycle = |request: &dispatcher::DispatcherRequest| {
            match request {
                dispatcher::DispatcherRequest::Stop { .. } => running = false,
                dispatcher::DispatcherRequest::Start { .. } => running = true,
                _ => {}
            }
            Ok(dispatcher::DispatcherResponse::success(
                identity.clone(),
                running,
            ))
        };
        let private = |_| {
            Err(ServiceError::Backend(
                "stopped engine cannot serve private frames".into(),
            ))
        };
        assert_eq!(
            exchange_selected(Request::stop(), None, &mut lifecycle, private)
                .unwrap()
                .state,
            Some(ServiceTunnelState::Stopped)
        );
        assert_eq!(
            exchange_selected(Request::status(), None, &mut lifecycle, private)
                .unwrap()
                .state,
            Some(ServiceTunnelState::Stopped)
        );
        assert_eq!(
            exchange_selected(Request::version(), None, &mut lifecycle, private)
                .unwrap()
                .service_version
                .as_deref(),
            Some("0.2.16")
        );
        assert!(exchange_selected(Request::diagnostics(), None, &mut lifecycle, private).is_err());
        assert!(!running);
        for slot in [
            nelomai_contracts::RuntimeSlot::Latest,
            nelomai_contracts::RuntimeSlot::Stable,
        ] {
            let mut selected = identity.clone();
            selected.slot = slot;
            for (state, dll_present) in [
                (DefenderExclusionState::Excluded, true),
                (DefenderExclusionState::Missing, true),
                (DefenderExclusionState::Unavailable, false),
            ] {
                let status = DefenderStatus {
                    state,
                    dll_present,
                    detail_code: None,
                    antivirus_products: Vec::new(),
                    antivirus_detail_code: None,
                };
                let response = exchange_selected(
                    Request::defender_status(),
                    Some(&selected),
                    |request| {
                        assert!(matches!(
                            request,
                            dispatcher::DispatcherRequest::Version { .. }
                        ));
                        Ok(dispatcher::DispatcherResponse::success(
                            identity.clone(),
                            false,
                        ))
                    },
                    |request| {
                        assert_eq!(request.diagnostic_name(), "defender_status");
                        assert_eq!(
                            serde_json::to_value(request).unwrap()["identity"],
                            serde_json::to_value(&selected).unwrap()
                        );
                        let mut response = Response::success(None);
                        response.defender_status = Some(status.clone());
                        Ok(response)
                    },
                )
                .unwrap();
                assert_eq!(response.defender_status, Some(status));
            }
            for stale in ["manifest", "container", "running_slot"] {
                let mut reported = identity.clone();
                match stale {
                    "manifest" => reported.manifest_sha256 = "b".repeat(64),
                    "container" => reported.container_version = "other".into(),
                    _ => {
                        reported.slot = if slot == nelomai_contracts::RuntimeSlot::Latest {
                            nelomai_contracts::RuntimeSlot::Stable
                        } else {
                            nelomai_contracts::RuntimeSlot::Latest
                        }
                    }
                }
                assert_eq!(
                    exchange_selected(
                        Request::defender_status(),
                        Some(&selected),
                        |request| {
                            assert!(matches!(
                                request,
                                dispatcher::DispatcherRequest::Version { .. }
                            ));
                            Ok(dispatcher::DispatcherResponse::success(
                                reported.clone(),
                                stale == "running_slot",
                            ))
                        },
                        |_| panic!("stale selection must not reach Defender status"),
                    )
                    .unwrap_err(),
                    ServiceError::UnauthorizedClient
                );
            }
        }
        assert!(exchange_selected(
            Request::defender_status(),
            None,
            |_| Ok(dispatcher::DispatcherResponse::success(
                identity.clone(),
                false
            )),
            |_| panic!("unbound status must keep its stopped-engine rejection"),
        )
        .is_err());
    }
}
use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::{Path, PathBuf};
use thiserror::Error;
use zeroize::Zeroizing;

#[cfg(windows)]
pub mod windows;

pub const PROTOCOL_VERSION: u16 = 8;
pub const MAX_FRAME_SIZE: usize = 1024 * 1024;
pub const MANAGER_SERVICE_NAME: &str = "NelomaiTunnelManager";
pub const TUNNEL_SERVICE_NAME: &str = "WireGuardTunnel$Nelomai";
pub const AMNEZIAWG_TUNNEL_SERVICE_NAME: &str = "NelomaiAmneziaWg3";
pub const PIPE_NAME: &str = r"\\.\pipe\NelomaiTunnelManager";
const AMNEZIAWG_START_RETRY_DELAY: std::time::Duration = std::time::Duration::from_millis(750);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceStartMode {
    Automatic,
    OnDemand,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceSpec {
    pub name: String,
    pub display_name: String,
    pub executable_path: PathBuf,
    pub arguments: Vec<String>,
    pub dependencies: Vec<String>,
    pub start_mode: ServiceStartMode,
    pub run_as_local_system: bool,
    pub unrestricted_service_sid: bool,
}

#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceTunnelState {
    #[default]
    Stopped,
    Starting,
    Running,
    Stopping,
    Failed,
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DefenderExclusionState {
    Excluded,
    Missing,
    Inactive,
    Unavailable,
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AntivirusProductState {
    On,
    Off,
    Snoozed,
    Expired,
    Unknown,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AntivirusProduct {
    pub name: String,
    pub state: AntivirusProductState,
    pub signatures_up_to_date: Option<bool>,
    pub is_default: Option<bool>,
    pub is_microsoft_defender: bool,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DefenderStatus {
    pub state: DefenderExclusionState,
    pub dll_present: bool,
    pub detail_code: Option<String>,
    #[serde(default)]
    pub antivirus_products: Vec<AntivirusProduct>,
    #[serde(default)]
    pub antivirus_detail_code: Option<String>,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Response {
    pub protocol_version: u16,
    pub ok: bool,
    pub state: Option<ServiceTunnelState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_ready: Option<bool>,
    pub service_version: Option<String>,
    #[serde(default)]
    pub physical_network_fingerprint: Option<String>,
    #[serde(default)]
    pub metrics: Option<TunnelMetrics>,
    #[serde(default)]
    pub diagnostics: Option<String>,
    #[serde(default)]
    pub defender_status: Option<DefenderStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redundancy: Option<redundant_protocol::Snapshot>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub desktop_redundancy_v1: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub desktop_killswitch_v1: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub desktop_killswitch_split_v1: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub desktop_live_split_v1: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub killswitch: Option<KillSwitchState>,
    pub error_code: Option<String>,
}

impl Response {
    pub fn success(state: Option<ServiceTunnelState>) -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION,
            ok: true,
            state,
            link_ready: None,
            service_version: None,
            physical_network_fingerprint: None,
            metrics: None,
            diagnostics: None,
            defender_status: None,
            redundancy: None,
            desktop_redundancy_v1: false,
            desktop_killswitch_v1: false,
            desktop_killswitch_split_v1: false,
            desktop_live_split_v1: false,
            killswitch: None,
            error_code: None,
        }
    }

    pub fn failure(error_code: impl Into<String>) -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION,
            ok: false,
            state: None,
            link_ready: None,
            service_version: None,
            physical_network_fingerprint: None,
            metrics: None,
            diagnostics: None,
            defender_status: None,
            redundancy: None,
            desktop_redundancy_v1: false,
            desktop_killswitch_v1: false,
            desktop_killswitch_split_v1: false,
            desktop_live_split_v1: false,
            killswitch: None,
            error_code: Some(error_code.into()),
        }
    }
}

pub enum Request {
    UpdateBlockedSplit {
        protocol_version: u16,
        options: DesktopTunnelOptions,
        identity: Option<dispatcher::EngineIdentity>,
    },
    UpdateLiveSplit {
        protocol_version: u16,
        options: DesktopTunnelOptions,
    },
    KillSwitch {
        protocol_version: u16,
        action: KillSwitchAction,
        identity: Option<dispatcher::EngineIdentity>,
    },
    ReleaseStoppedKillSwitch {
        protocol_version: u16,
        identity: Option<dispatcher::EngineIdentity>,
    },
    Redundant {
        protocol_version: u16,
        request: redundant_protocol::Command,
    },
    Start {
        protocol_version: u16,
        configuration: Zeroizing<String>,
        options: DesktopTunnelOptions,
    },
    Stop {
        protocol_version: u16,
    },
    StopIfUnowned {
        protocol_version: u16,
    },
    Status {
        protocol_version: u16,
    },
    Version {
        protocol_version: u16,
    },
    PhysicalNetworkFingerprint {
        protocol_version: u16,
    },
    Metrics {
        protocol_version: u16,
        probe: bool,
    },
    Diagnostics {
        protocol_version: u16,
    },
    DefenderStatus {
        protocol_version: u16,
        identity: Option<dispatcher::EngineIdentity>,
    },
    RebindUdp {
        protocol_version: u16,
    },
}

impl Request {
    pub fn diagnostic_name(&self) -> &'static str {
        match self {
            Self::KillSwitch { .. } => "kill_switch",
            Self::ReleaseStoppedKillSwitch { .. } => "release_stopped_kill_switch",
            Self::UpdateBlockedSplit { .. } => "update_blocked_split",
            Self::UpdateLiveSplit { .. } => "update_live_split",
            Self::Redundant { .. } => "redundant",
            Self::Start { .. } => "start",
            Self::Stop { .. } => "stop",
            Self::StopIfUnowned { .. } => "stop_if_unowned",
            Self::Status { .. } => "status",
            Self::Version { .. } => "version",
            Self::PhysicalNetworkFingerprint { .. } => "physical_network_fingerprint",
            Self::Metrics { .. } => "metrics",
            Self::Diagnostics { .. } => "diagnostics",
            Self::DefenderStatus { .. } => "defender_status",
            Self::RebindUdp { .. } => "rebind_udp",
        }
    }

    pub fn is_lifecycle_event(&self) -> bool {
        if let Self::Redundant { request, .. } = self {
            return !matches!(request, redundant_protocol::Command::Status { .. });
        }
        matches!(
            self,
            Self::UpdateBlockedSplit { .. }
                | Self::UpdateLiveSplit { .. }
                | Self::KillSwitch {
                    action: KillSwitchAction::Arm | KillSwitchAction::Release,
                    ..
                }
                | Self::ReleaseStoppedKillSwitch { .. }
                | Self::Start { .. }
                | Self::Stop { .. }
                | Self::StopIfUnowned { .. }
                | Self::RebindUdp { .. }
        )
    }

    pub fn update_blocked_split(options: DesktopTunnelOptions) -> Self {
        Self::UpdateBlockedSplit {
            protocol_version: PROTOCOL_VERSION,
            options,
            identity: None,
        }
    }

    pub fn update_live_split(options: DesktopTunnelOptions) -> Self {
        Self::UpdateLiveSplit {
            protocol_version: PROTOCOL_VERSION,
            options,
        }
    }

    pub fn killswitch(action: KillSwitchAction) -> Self {
        Self::KillSwitch {
            protocol_version: PROTOCOL_VERSION,
            action,
            identity: None,
        }
    }

    pub fn release_stopped_killswitch() -> Self {
        Self::ReleaseStoppedKillSwitch {
            protocol_version: PROTOCOL_VERSION,
            identity: None,
        }
    }

    pub fn start(configuration: String) -> Self {
        Self::start_with_options(configuration, DesktopTunnelOptions::default())
    }

    pub fn start_with_options(configuration: String, options: DesktopTunnelOptions) -> Self {
        Self::Start {
            protocol_version: PROTOCOL_VERSION,
            configuration: Zeroizing::new(configuration),
            options,
        }
    }

    pub fn stop() -> Self {
        Self::Stop {
            protocol_version: PROTOCOL_VERSION,
        }
    }

    pub fn stop_if_unowned() -> Self {
        Self::StopIfUnowned {
            protocol_version: PROTOCOL_VERSION,
        }
    }

    pub fn status() -> Self {
        Self::Status {
            protocol_version: PROTOCOL_VERSION,
        }
    }

    pub fn version() -> Self {
        Self::Version {
            protocol_version: PROTOCOL_VERSION,
        }
    }

    pub fn physical_network_fingerprint() -> Self {
        Self::PhysicalNetworkFingerprint {
            protocol_version: PROTOCOL_VERSION,
        }
    }

    pub fn metrics(probe: bool) -> Self {
        Self::Metrics {
            protocol_version: PROTOCOL_VERSION,
            probe,
        }
    }

    pub fn diagnostics() -> Self {
        Self::Diagnostics {
            protocol_version: PROTOCOL_VERSION,
        }
    }

    pub fn defender_status() -> Self {
        Self::DefenderStatus {
            protocol_version: PROTOCOL_VERSION,
            identity: None,
        }
    }

    pub fn rebind_udp() -> Self {
        Self::RebindUdp {
            protocol_version: PROTOCOL_VERSION,
        }
    }

    pub fn protocol_version(&self) -> u16 {
        match self {
            Self::Redundant {
                protocol_version, ..
            } => *protocol_version,
            Self::Start {
                protocol_version, ..
            }
            | Self::UpdateBlockedSplit {
                protocol_version, ..
            }
            | Self::UpdateLiveSplit {
                protocol_version, ..
            }
            | Self::KillSwitch {
                protocol_version, ..
            }
            | Self::ReleaseStoppedKillSwitch {
                protocol_version, ..
            }
            | Self::Stop { protocol_version }
            | Self::StopIfUnowned { protocol_version }
            | Self::Status { protocol_version }
            | Self::Version { protocol_version }
            | Self::PhysicalNetworkFingerprint { protocol_version }
            | Self::Diagnostics { protocol_version }
            | Self::DefenderStatus {
                protocol_version, ..
            }
            | Self::RebindUdp { protocol_version }
            | Self::Metrics {
                protocol_version, ..
            } => *protocol_version,
        }
    }
}

impl PartialEq for Request {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (
                Self::UpdateBlockedSplit {
                    protocol_version: lv,
                    options: lo,
                    identity: li,
                },
                Self::UpdateBlockedSplit {
                    protocol_version: rv,
                    options: ro,
                    identity: ri,
                },
            ) => (lv, lo, li) == (rv, ro, ri),
            (
                Self::UpdateLiveSplit {
                    protocol_version: lv,
                    options: lo,
                },
                Self::UpdateLiveSplit {
                    protocol_version: rv,
                    options: ro,
                },
            ) => (lv, lo) == (rv, ro),
            (
                Self::KillSwitch {
                    protocol_version: lv,
                    action: la,
                    identity: li,
                },
                Self::KillSwitch {
                    protocol_version: rv,
                    action: ra,
                    identity: ri,
                },
            ) => (lv, la, li) == (rv, ra, ri),
            (
                Self::ReleaseStoppedKillSwitch {
                    protocol_version: lv,
                    identity: li,
                },
                Self::ReleaseStoppedKillSwitch {
                    protocol_version: rv,
                    identity: ri,
                },
            ) => (lv, li) == (rv, ri),
            (
                Self::Redundant {
                    protocol_version: left_version,
                    request: left,
                },
                Self::Redundant {
                    protocol_version: right_version,
                    request: right,
                },
            ) => left_version == right_version && redundant_command_eq(left, right),
            (
                Self::Start {
                    protocol_version: left_version,
                    configuration: left_configuration,
                    options: left_options,
                },
                Self::Start {
                    protocol_version: right_version,
                    configuration: right_configuration,
                    options: right_options,
                },
            ) => {
                left_version == right_version
                    && left_configuration == right_configuration
                    && left_options == right_options
            }
            (
                Self::Stop {
                    protocol_version: left,
                },
                Self::Stop {
                    protocol_version: right,
                },
            )
            | (
                Self::StopIfUnowned {
                    protocol_version: left,
                },
                Self::StopIfUnowned {
                    protocol_version: right,
                },
            )
            | (
                Self::Status {
                    protocol_version: left,
                },
                Self::Status {
                    protocol_version: right,
                },
            )
            | (
                Self::Version {
                    protocol_version: left,
                },
                Self::Version {
                    protocol_version: right,
                },
            )
            | (
                Self::PhysicalNetworkFingerprint {
                    protocol_version: left,
                },
                Self::PhysicalNetworkFingerprint {
                    protocol_version: right,
                },
            ) => left == right,
            (
                Self::RebindUdp {
                    protocol_version: left,
                },
                Self::RebindUdp {
                    protocol_version: right,
                },
            ) => left == right,
            (
                Self::Diagnostics {
                    protocol_version: left,
                },
                Self::Diagnostics {
                    protocol_version: right,
                },
            ) => left == right,
            (
                Self::DefenderStatus {
                    protocol_version: left,
                    identity: left_identity,
                },
                Self::DefenderStatus {
                    protocol_version: right,
                    identity: right_identity,
                },
            ) => left == right && left_identity == right_identity,
            (
                Self::Metrics {
                    protocol_version: left_version,
                    probe: left_probe,
                },
                Self::Metrics {
                    protocol_version: right_version,
                    probe: right_probe,
                },
            ) => left_version == right_version && left_probe == right_probe,
            _ => false,
        }
    }
}

impl Eq for Request {}

// Command deliberately owns a non-Clone secret configuration. Compare borrowed
// fields directly, without serializing extra plaintext copies for equality.
fn redundant_command_eq(
    left: &redundant_protocol::Command,
    right: &redundant_protocol::Command,
) -> bool {
    use redundant_protocol::Command::*;
    let member_eq = |a: &redundant_protocol::Member, b: &redundant_protocol::Member| {
        a.slot == b.slot
            && a.lease_id == b.lease_id
            && a.probe == b.probe
            && a.configuration.as_bytes() == b.configuration.as_bytes()
    };
    if left.scope() != right.scope() {
        return false;
    }
    match (left, right) {
        (
            Start {
                scope: _,
                primary: a,
                role_generation: ar,
                membership_generation: am,
                warm_stop_v1: aw,
                options: ao,
            },
            Start {
                scope: _,
                primary: b,
                role_generation: br,
                membership_generation: bm,
                warm_stop_v1: bw,
                options: bo,
            },
        ) => member_eq(a, b) && (ar, am, aw, ao) == (br, bm, bw, bo),
        (
            Attach {
                scope: _,
                member: a,
                expected_revision: ar,
                expected_network_epoch: ae,
                expected_membership_generation: ax,
                membership_generation: am,
            },
            Attach {
                scope: _,
                member: b,
                expected_revision: br,
                expected_network_epoch: be,
                expected_membership_generation: bx,
                membership_generation: bm,
            },
        ) => member_eq(a, b) && (ar, ae, ax, am) == (br, be, bx, bm),
        (
            StageCandidate {
                scope: _,
                member: a,
                expected_revision: ar,
                expected_network_epoch: ae,
                expected_membership_generation: am,
            },
            StageCandidate {
                scope: _,
                member: b,
                expected_revision: br,
                expected_network_epoch: be,
                expected_membership_generation: bm,
            },
        ) => member_eq(a, b) && (ar, ae, am) == (br, be, bm),
        (
            RemoveStandby {
                scope: _,
                slot: a,
                lease_id: al,
                expected_revision: ar,
                expected_network_epoch: ae,
                expected_membership_generation: am,
            },
            RemoveStandby {
                scope: _,
                slot: b,
                lease_id: bl,
                expected_revision: br,
                expected_network_epoch: be,
                expected_membership_generation: bm,
            },
        ) => (a, al, ar, ae, am) == (b, bl, br, be, bm),
        (
            RetireInactive {
                scope: _,
                slot: a,
                lease_id: al,
                expected_revision: ar,
                expected_network_epoch: ae,
                expected_membership_generation: am,
            },
            RetireInactive {
                scope: _,
                slot: b,
                lease_id: bl,
                expected_revision: br,
                expected_network_epoch: be,
                expected_membership_generation: bm,
            },
        ) => (a, al, ar, ae, am) == (b, bl, br, be, bm),
        (
            CommitCandidate {
                scope: _,
                slot: a,
                expected_revision: ar,
                expected_network_epoch: ae,
                session: am,
            },
            CommitCandidate {
                scope: _,
                slot: b,
                expected_revision: br,
                expected_network_epoch: be,
                session: bm,
            },
        ) => (a, ar, ae, am) == (b, br, be, bm),
        (
            ConfirmRole {
                scope: _,
                expected_revision: ar,
                expected_network_epoch: ae,
                response: a,
            },
            ConfirmRole {
                scope: _,
                expected_revision: br,
                expected_network_epoch: be,
                response: b,
            },
        ) => (ar, ae, a) == (br, be, b),
        (
            PrepareRecoveryStop {
                scope: _,
                expected_revision: ar,
                expected_network_epoch: ae,
            },
            PrepareRecoveryStop {
                scope: _,
                expected_revision: br,
                expected_network_epoch: be,
            },
        ) => (ar, ae) == (br, be),
        (
            RefreshSplitTunnel {
                scope: _,
                expected_revision: ar,
                expected_network_epoch: ae,
                expected_role_generation: ag,
                expected_membership_generation: am,
                options: a,
            },
            RefreshSplitTunnel {
                scope: _,
                expected_revision: br,
                expected_network_epoch: be,
                expected_role_generation: bg,
                expected_membership_generation: bm,
                options: b,
            },
        ) => (ar, ae, ag, am, a) == (br, be, bg, bm, b),
        (Status { scope: _ }, Status { scope: _ })
        | (Stop { scope: _ }, Stop { scope: _ })
        | (PrepareStop { scope: _ }, PrepareStop { scope: _ })
        | (NetworkChanged { scope: _ }, NetworkChanged { scope: _ }) => true,
        // Keep this exhaustive over Command so a new shared variant requires
        // an explicit equality implementation instead of silently breaking Eq.
        _ => match left {
            Start { .. }
            | Attach { .. }
            | StageCandidate { .. }
            | RemoveStandby { .. }
            | RetireInactive { .. }
            | CommitCandidate { .. }
            | ConfirmRole { .. }
            | RefreshSplitTunnel { .. }
            | Status { .. }
            | Stop { .. }
            | PrepareStop { .. }
            | PrepareRecoveryStop { .. }
            | NetworkChanged { .. } => false,
        },
    }
}

impl fmt::Debug for Request {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UpdateBlockedSplit {
                protocol_version,
                options,
                ..
            } => formatter
                .debug_struct("UpdateBlockedSplit")
                .field("protocol_version", protocol_version)
                .field("options", options)
                .finish(),
            Self::UpdateLiveSplit {
                protocol_version,
                options,
            } => formatter
                .debug_struct("UpdateLiveSplit")
                .field("protocol_version", protocol_version)
                .field("options", options)
                .finish(),
            Self::KillSwitch {
                protocol_version,
                action,
                ..
            } => formatter
                .debug_struct("KillSwitch")
                .field("protocol_version", protocol_version)
                .field("action", action)
                .finish(),
            Self::ReleaseStoppedKillSwitch {
                protocol_version, ..
            } => formatter
                .debug_struct("ReleaseStoppedKillSwitch")
                .field("protocol_version", protocol_version)
                .finish(),
            Self::Redundant {
                protocol_version, ..
            } => formatter
                .debug_struct("Redundant")
                .field("protocol_version", protocol_version)
                .field("request", &"<redacted>")
                .finish(),
            Self::Start {
                protocol_version,
                options,
                ..
            } => formatter
                .debug_struct("Start")
                .field("protocol_version", protocol_version)
                .field("configuration", &"<redacted>")
                .field("options", options)
                .finish(),
            Self::Stop { protocol_version } => formatter
                .debug_struct("Stop")
                .field("protocol_version", protocol_version)
                .finish(),
            Self::StopIfUnowned { protocol_version } => formatter
                .debug_struct("StopIfUnowned")
                .field("protocol_version", protocol_version)
                .finish(),
            Self::Status { protocol_version } => formatter
                .debug_struct("Status")
                .field("protocol_version", protocol_version)
                .finish(),
            Self::Version { protocol_version } => formatter
                .debug_struct("Version")
                .field("protocol_version", protocol_version)
                .finish(),
            Self::PhysicalNetworkFingerprint { protocol_version } => formatter
                .debug_struct("PhysicalNetworkFingerprint")
                .field("protocol_version", protocol_version)
                .finish(),
            Self::Metrics {
                protocol_version,
                probe,
            } => formatter
                .debug_struct("Metrics")
                .field("protocol_version", protocol_version)
                .field("probe", probe)
                .finish(),
            Self::Diagnostics { protocol_version } => formatter
                .debug_struct("Diagnostics")
                .field("protocol_version", protocol_version)
                .finish(),
            Self::DefenderStatus {
                protocol_version, ..
            } => formatter
                .debug_struct("DefenderStatus")
                .field("protocol_version", protocol_version)
                .finish(),
            Self::RebindUdp { protocol_version } => formatter
                .debug_struct("RebindUdp")
                .field("protocol_version", protocol_version)
                .finish(),
        }
    }
}

#[derive(Serialize)]
#[serde(tag = "command", rename_all = "snake_case")]
enum RequestRef<'a> {
    UpdateBlockedSplit {
        #[serde(rename = "protocolVersion")]
        protocol_version: u16,
        options: &'a DesktopTunnelOptions,
        #[serde(skip_serializing_if = "Option::is_none")]
        identity: Option<&'a dispatcher::EngineIdentity>,
    },
    UpdateLiveSplit {
        #[serde(rename = "protocolVersion")]
        protocol_version: u16,
        options: &'a DesktopTunnelOptions,
    },
    KillSwitch {
        #[serde(rename = "protocolVersion")]
        protocol_version: u16,
        action: KillSwitchAction,
        #[serde(skip_serializing_if = "Option::is_none")]
        identity: Option<&'a dispatcher::EngineIdentity>,
    },
    ReleaseStoppedKillSwitch {
        #[serde(rename = "protocolVersion")]
        protocol_version: u16,
        #[serde(skip_serializing_if = "Option::is_none")]
        identity: Option<&'a dispatcher::EngineIdentity>,
    },
    Redundant {
        #[serde(rename = "protocolVersion")]
        protocol_version: u16,
        request: &'a redundant_protocol::Command,
    },
    Start {
        #[serde(rename = "protocolVersion")]
        protocol_version: u16,
        configuration: &'a str,
        options: &'a DesktopTunnelOptions,
    },
    Stop {
        #[serde(rename = "protocolVersion")]
        protocol_version: u16,
    },
    StopIfUnowned {
        #[serde(rename = "protocolVersion")]
        protocol_version: u16,
    },
    Status {
        #[serde(rename = "protocolVersion")]
        protocol_version: u16,
    },
    Version {
        #[serde(rename = "protocolVersion")]
        protocol_version: u16,
    },
    PhysicalNetworkFingerprint {
        #[serde(rename = "protocolVersion")]
        protocol_version: u16,
    },
    Metrics {
        #[serde(rename = "protocolVersion")]
        protocol_version: u16,
        probe: bool,
    },
    Diagnostics {
        #[serde(rename = "protocolVersion")]
        protocol_version: u16,
    },
    DefenderStatus {
        #[serde(rename = "protocolVersion")]
        protocol_version: u16,
        #[serde(skip_serializing_if = "Option::is_none")]
        identity: Option<&'a dispatcher::EngineIdentity>,
    },
    RebindUdp {
        #[serde(rename = "protocolVersion")]
        protocol_version: u16,
    },
}

impl Serialize for Request {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        match self {
            Self::UpdateBlockedSplit {
                protocol_version,
                options,
                identity,
            } => RequestRef::UpdateBlockedSplit {
                protocol_version: *protocol_version,
                options,
                identity: identity.as_ref(),
            },
            Self::UpdateLiveSplit {
                protocol_version,
                options,
            } => RequestRef::UpdateLiveSplit {
                protocol_version: *protocol_version,
                options,
            },
            Self::KillSwitch {
                protocol_version,
                action,
                identity,
            } => RequestRef::KillSwitch {
                protocol_version: *protocol_version,
                action: *action,
                identity: identity.as_ref(),
            },
            Self::ReleaseStoppedKillSwitch {
                protocol_version,
                identity,
            } => RequestRef::ReleaseStoppedKillSwitch {
                protocol_version: *protocol_version,
                identity: identity.as_ref(),
            },
            Self::Redundant {
                protocol_version,
                request,
            } => RequestRef::Redundant {
                protocol_version: *protocol_version,
                request,
            },
            Self::Start {
                protocol_version,
                configuration,
                options,
            } => RequestRef::Start {
                protocol_version: *protocol_version,
                configuration,
                options,
            },
            Self::Stop { protocol_version } => RequestRef::Stop {
                protocol_version: *protocol_version,
            },
            Self::StopIfUnowned { protocol_version } => RequestRef::StopIfUnowned {
                protocol_version: *protocol_version,
            },
            Self::Status { protocol_version } => RequestRef::Status {
                protocol_version: *protocol_version,
            },
            Self::Version { protocol_version } => RequestRef::Version {
                protocol_version: *protocol_version,
            },
            Self::PhysicalNetworkFingerprint { protocol_version } => {
                RequestRef::PhysicalNetworkFingerprint {
                    protocol_version: *protocol_version,
                }
            }
            Self::Metrics {
                protocol_version,
                probe,
            } => RequestRef::Metrics {
                protocol_version: *protocol_version,
                probe: *probe,
            },
            Self::Diagnostics { protocol_version } => RequestRef::Diagnostics {
                protocol_version: *protocol_version,
            },
            Self::DefenderStatus {
                protocol_version,
                identity,
            } => RequestRef::DefenderStatus {
                protocol_version: *protocol_version,
                identity: identity.as_ref(),
            },
            Self::RebindUdp { protocol_version } => RequestRef::RebindUdp {
                protocol_version: *protocol_version,
            },
        }
        .serialize(serializer)
    }
}

#[derive(Deserialize)]
#[serde(tag = "command", rename_all = "snake_case")]
enum RequestOwned {
    UpdateBlockedSplit {
        #[serde(rename = "protocolVersion")]
        protocol_version: u16,
        options: DesktopTunnelOptions,
        #[serde(default)]
        identity: Option<dispatcher::EngineIdentity>,
    },
    UpdateLiveSplit {
        #[serde(rename = "protocolVersion")]
        protocol_version: u16,
        options: DesktopTunnelOptions,
    },
    KillSwitch {
        #[serde(rename = "protocolVersion")]
        protocol_version: u16,
        action: KillSwitchAction,
        #[serde(default)]
        identity: Option<dispatcher::EngineIdentity>,
    },
    ReleaseStoppedKillSwitch {
        #[serde(rename = "protocolVersion")]
        protocol_version: u16,
        #[serde(default)]
        identity: Option<dispatcher::EngineIdentity>,
    },
    Redundant {
        #[serde(rename = "protocolVersion")]
        protocol_version: u16,
        request: redundant_protocol::Command,
    },
    Start {
        #[serde(rename = "protocolVersion")]
        protocol_version: u16,
        configuration: String,
        #[serde(default)]
        options: DesktopTunnelOptions,
    },
    Stop {
        #[serde(rename = "protocolVersion")]
        protocol_version: u16,
    },
    StopIfUnowned {
        #[serde(rename = "protocolVersion")]
        protocol_version: u16,
    },
    Status {
        #[serde(rename = "protocolVersion")]
        protocol_version: u16,
    },
    Version {
        #[serde(rename = "protocolVersion")]
        protocol_version: u16,
    },
    PhysicalNetworkFingerprint {
        #[serde(rename = "protocolVersion")]
        protocol_version: u16,
    },
    Metrics {
        #[serde(rename = "protocolVersion")]
        protocol_version: u16,
        probe: bool,
    },
    Diagnostics {
        #[serde(rename = "protocolVersion")]
        protocol_version: u16,
    },
    DefenderStatus {
        #[serde(rename = "protocolVersion")]
        protocol_version: u16,
        #[serde(default)]
        identity: Option<dispatcher::EngineIdentity>,
    },
    RebindUdp {
        #[serde(rename = "protocolVersion")]
        protocol_version: u16,
    },
}

impl<'de> Deserialize<'de> for Request {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        Ok(match RequestOwned::deserialize(deserializer)? {
            RequestOwned::UpdateBlockedSplit {
                protocol_version,
                options,
                identity,
            } => Self::UpdateBlockedSplit {
                protocol_version,
                options,
                identity,
            },
            RequestOwned::UpdateLiveSplit {
                protocol_version,
                options,
            } => Self::UpdateLiveSplit {
                protocol_version,
                options,
            },
            RequestOwned::KillSwitch {
                protocol_version,
                action,
                identity,
            } => Self::KillSwitch {
                protocol_version,
                action,
                identity,
            },
            RequestOwned::ReleaseStoppedKillSwitch {
                protocol_version,
                identity,
            } => Self::ReleaseStoppedKillSwitch {
                protocol_version,
                identity,
            },
            RequestOwned::Redundant {
                protocol_version,
                request,
            } => Self::Redundant {
                protocol_version,
                request,
            },
            RequestOwned::Start {
                protocol_version,
                configuration,
                options,
            } => Self::Start {
                protocol_version,
                configuration: Zeroizing::new(configuration),
                options,
            },
            RequestOwned::Stop { protocol_version } => Self::Stop { protocol_version },
            RequestOwned::StopIfUnowned { protocol_version } => {
                Self::StopIfUnowned { protocol_version }
            }
            RequestOwned::Status { protocol_version } => Self::Status { protocol_version },
            RequestOwned::Version { protocol_version } => Self::Version { protocol_version },
            RequestOwned::PhysicalNetworkFingerprint { protocol_version } => {
                Self::PhysicalNetworkFingerprint { protocol_version }
            }
            RequestOwned::Metrics {
                protocol_version,
                probe,
            } => Self::Metrics {
                protocol_version,
                probe,
            },
            RequestOwned::Diagnostics { protocol_version } => {
                Self::Diagnostics { protocol_version }
            }
            RequestOwned::DefenderStatus {
                protocol_version,
                identity,
            } => Self::DefenderStatus {
                protocol_version,
                identity,
            },
            RequestOwned::RebindUdp { protocol_version } => Self::RebindUdp { protocol_version },
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientIdentity {
    pub sid: String,
    pub process_path: PathBuf,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, Serialize)]
pub struct ClientPolicy {
    pub owner_sid: String,
    pub installed_client_path: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ServiceError {
    #[error("IPC frame exceeds the configured limit")]
    FrameTooLarge,
    #[error("IPC frame is truncated")]
    TruncatedFrame,
    #[error("IPC request is invalid")]
    InvalidRequest,
    #[error("IPC client is not authorized")]
    UnauthorizedClient,
    #[error("IPC client is not authorized")]
    BrokerRejected(nelomai_contracts::dispatcher::BrokerDenial),
    #[error("service path cannot be quoted safely")]
    UnsafePath,
    #[error("service protocol version is unsupported")]
    UnsupportedProtocol,
    #[error("Windows tunnel backend failed: {0}")]
    Backend(String),
    #[error("Windows redundant operation failed: {0}")]
    PairOperation(PairFailure),
}

impl ServiceError {
    pub fn code(&self) -> &str {
        match self {
            Self::FrameTooLarge => "frame_too_large",
            Self::TruncatedFrame => "truncated_frame",
            Self::InvalidRequest => "invalid_request",
            Self::UnauthorizedClient | Self::BrokerRejected(_) => "unauthorized_client",
            Self::UnsafePath => "unsafe_path",
            Self::UnsupportedProtocol => "unsupported_protocol",
            Self::Backend(code) => stable_route_error_code(code).unwrap_or("service_unavailable"),
            Self::PairOperation(_) => "redundant_actor_failed",
        }
    }
}

fn stable_route_error_code(code: &str) -> Option<&'static str> {
    Some(match code {
        "desktop_live_split_busy" => "desktop_live_split_busy",
        "desktop_live_split_unsupported" => "desktop_live_split_unsupported",
        "desktop_live_split_unconfirmed" => "desktop_live_split_unconfirmed",
        "service_timeout" => "service_timeout",
        "route_plan_too_large" => "route_plan_too_large",
        "route_conflict" => "route_conflict",
        "route_state_too_large" => "route_state_too_large",
        "route_state_invalid" => "route_state_invalid",
        "route_state_read_failed" => "route_state_read_failed",
        "route_state_write_failed" => "route_state_write_failed",
        "route_state_serialize_failed" => "route_state_serialize_failed",
        "route_state_activate_failed" => "route_state_activate_failed",
        "route_state_remove_failed" => "route_state_remove_failed",
        "route_add_failed" => "route_add_failed",
        "route_del_failed" => "route_del_failed",
        "route_delete_failed" => "route_delete_failed",
        "route_command_failed" => "route_command_failed",
        "route_command_unavailable" => "route_command_unavailable",
        "route_table_unavailable" => "route_table_unavailable",
        "ip_command_unavailable" => "ip_command_unavailable",
        "physical_egress_unavailable" => "physical_egress_unavailable",
        "local_networks_unavailable" => "local_networks_unavailable",
        "endpoint_route_unavailable" => "endpoint_route_unavailable",
        "endpoint_route_lost" => "endpoint_route_lost",
        "amneziawg_service_start_failed" => "amneziawg_service_start_failed",
        "multiple_tunnel_services_detected" => "multiple_tunnel_services_detected",
        "udp_rebind_failed" => "udp_rebind_failed",
        "udp_rebind_unsupported" => "udp_rebind_unsupported",
        "desktop_killswitch_split_busy" => "desktop_killswitch_split_busy",
        "desktop_killswitch_unconfirmed" => "desktop_killswitch_unconfirmed",
        WFP_RELEASE_BUSY => WFP_RELEASE_BUSY,
        "desktop_killswitch_unavailable" => "desktop_killswitch_unavailable",
        "desktop_killswitch_unsupported" => "desktop_killswitch_unsupported",
        "redundancy_unsupported" => "redundancy_unsupported",
        "member_runtime_factory_failed" => "member_runtime_factory_failed",
        "redundant_actor_failed" => "redundant_actor_failed",
        "tunnel_adapter_lost" => "tunnel_adapter_lost",
        "dispatcher_start_failed" => "dispatcher_start_failed",
        "engine_channel_failed" => "engine_channel_failed",
        _ => return None,
    })
}

pub trait ServiceTunnelBackend {
    fn supports_live_split_refresh(&self) -> bool {
        false
    }

    fn refresh_live_split(&mut self, _: &DesktopTunnelOptions) -> Result<(), ServiceError> {
        Err(ServiceError::Backend(
            "desktop_live_split_unsupported".into(),
        ))
    }

    fn supports_blocked_split_refresh(&self) -> bool {
        false
    }
    fn update_blocked_split(
        &mut self,
        _: DesktopTunnelOptions,
    ) -> Result<KillSwitchState, ServiceError> {
        Err(ServiceError::Backend(
            "desktop_killswitch_unsupported".into(),
        ))
    }
    fn supports_killswitch(&self) -> bool {
        false
    }
    fn killswitch(&mut self, _: KillSwitchAction) -> Result<KillSwitchState, ServiceError> {
        Err(ServiceError::Backend(
            "desktop_killswitch_unsupported".into(),
        ))
    }

    /// Opt in only once a native composite factory owns the full lifecycle.
    fn supports_redundancy(&self) -> bool {
        false
    }
    fn current_redundancy_snapshot(&self) -> Option<redundant_protocol::Snapshot> {
        None
    }
    /// The composite owner validates scope/runtime against its actual layout.
    fn redundant(
        &mut self,
        _request: redundant_protocol::Command,
    ) -> Result<redundant_protocol::Snapshot, ServiceError> {
        Err(ServiceError::Backend("redundancy_unsupported".into()))
    }
    fn tick(&mut self, _now: u64) -> Result<(), ServiceError> {
        Ok(())
    }
    fn shutdown(&mut self) -> Result<ServiceTunnelState, ServiceError> {
        self.stop()
    }
    fn start(
        &mut self,
        configuration: &str,
        options: &DesktopTunnelOptions,
        transport: TunnelTransport,
    ) -> Result<ServiceTunnelState, ServiceError>;
    fn stop(&mut self) -> Result<ServiceTunnelState, ServiceError>;
    fn status(&mut self) -> Result<ServiceTunnelState, ServiceError>;
    fn link_ready(&self) -> Option<bool> {
        None
    }
    fn physical_network_fingerprint(&self) -> Result<String, ServiceError> {
        Err(ServiceError::Backend(
            "physical_network_fingerprint_unavailable".to_string(),
        ))
    }
    fn metrics(&mut self, _probe: bool) -> Result<TunnelMetrics, ServiceError> {
        Err(ServiceError::Backend("metrics_unavailable".to_string()))
    }
    fn diagnostics(&mut self) -> Result<String, ServiceError> {
        Err(ServiceError::Backend("diagnostics_unavailable".to_string()))
    }
    fn defender_status(&mut self) -> Result<DefenderStatus, ServiceError> {
        Err(ServiceError::Backend(
            "defender_status_unavailable".to_string(),
        ))
    }
    fn rebind_udp(&mut self) -> Result<ServiceTunnelState, ServiceError> {
        Err(ServiceError::Backend("udp_rebind_unsupported".to_string()))
    }
}

pub struct TunnelRequestHandler<B> {
    backend: B,
    service_version: String,
}

impl<B: ServiceTunnelBackend> TunnelRequestHandler<B> {
    pub fn new(backend: B, service_version: impl Into<String>) -> Self {
        Self {
            backend,
            service_version: service_version.into(),
        }
    }

    pub fn backend(&self) -> &B {
        &self.backend
    }

    pub fn tick(&mut self, now: u64) -> Result<(), ServiceError> {
        self.backend.tick(now)
    }

    pub fn shutdown(&mut self) -> Result<ServiceTunnelState, ServiceError> {
        self.backend.shutdown()
    }

    pub fn handle(&mut self, request: Request) -> Response {
        if request.protocol_version() != PROTOCOL_VERSION {
            return Response::failure(ServiceError::UnsupportedProtocol.code());
        }

        let result = match request {
            Request::UpdateLiveSplit { options, .. } => options
                .validate()
                .map_err(|_| ServiceError::InvalidRequest)
                .and_then(|_| self.backend.refresh_live_split(&options))
                .map(|()| Response::success(Some(ServiceTunnelState::Running))),
            Request::UpdateBlockedSplit { options, .. } => {
                self.backend.update_blocked_split(options).map(|state| {
                    let mut response = Response::success(None);
                    response.killswitch = Some(state);
                    response
                })
            }
            Request::KillSwitch { action, .. } => self.backend.killswitch(action).map(|state| {
                let mut response = Response::success(None);
                response.killswitch = Some(state);
                response
            }),
            Request::ReleaseStoppedKillSwitch { .. } => Err(ServiceError::UnauthorizedClient),
            Request::Redundant { request, .. } => self.backend.redundant(request).map(|snapshot| {
                // Readiness and cleanup come from the scoped owner. This layer
                // must not infer runtime/layout authority or rewrite the scope.
                let state = if snapshot.cleanup_pending {
                    ServiceTunnelState::Stopping
                } else {
                    match snapshot.session.phase {
                        SessionPhase::Running if snapshot.primary_ready => {
                            ServiceTunnelState::Running
                        }
                        SessionPhase::Running | SessionPhase::Starting => {
                            ServiceTunnelState::Starting
                        }
                        SessionPhase::Stopping => ServiceTunnelState::Stopping,
                        SessionPhase::Stopped => ServiceTunnelState::Stopped,
                    }
                };
                let mut response = Response::success(Some(state));
                response.redundancy = Some(snapshot);
                response
            }),
            Request::Start {
                configuration,
                options,
                ..
            } => options
                .validate()
                .map_err(|_| ServiceError::InvalidRequest)
                .and_then(|_| {
                    let transport = detect_configuration_transport(configuration.as_str());
                    let configuration = prepare_windows_tunnel_configuration(
                        configuration.as_str(),
                        &options,
                        transport,
                        self.backend.supports_live_split_refresh(),
                    );
                    self.backend
                        .start(configuration.as_str(), &options, transport)
                })
                .map(|state| Response::success(Some(state))),
            Request::Stop { .. } | Request::StopIfUnowned { .. } => self
                .backend
                .stop()
                .map(|state| Response::success(Some(state))),
            Request::Status { .. } => self.backend.status().map(|state| {
                let mut response = Response::success(Some(state));
                response.redundancy = self.backend.current_redundancy_snapshot();
                if state == ServiceTunnelState::Running && response.redundancy.is_none() {
                    response.link_ready = self.backend.link_ready();
                }
                response.desktop_live_split_v1 = self.backend.supports_live_split_refresh();
                response
            }),
            Request::Version { .. } => {
                let mut response = Response::success(None);
                response.service_version = Some(self.service_version.clone());
                response.desktop_redundancy_v1 = self.backend.supports_redundancy();
                response.desktop_killswitch_v1 = self.backend.supports_killswitch();
                response.desktop_killswitch_split_v1 =
                    self.backend.supports_blocked_split_refresh();
                response.desktop_live_split_v1 = self.backend.supports_live_split_refresh();
                Ok(response)
            }
            Request::PhysicalNetworkFingerprint { .. } => self
                .backend
                .physical_network_fingerprint()
                .map(|fingerprint| {
                    let mut response = Response::success(None);
                    response.physical_network_fingerprint = Some(fingerprint);
                    response
                }),
            Request::Metrics { probe, .. } => self.backend.metrics(probe).map(|metrics| {
                let mut response = Response::success(None);
                response.metrics = Some(metrics);
                response
            }),
            Request::Diagnostics { .. } => self.backend.diagnostics().map(|diagnostics| {
                let mut response = Response::success(None);
                response.diagnostics = Some(diagnostics);
                response
            }),
            Request::DefenderStatus { .. } => self.backend.defender_status().map(|status| {
                let mut response = Response::success(None);
                response.defender_status = Some(status);
                response
            }),
            Request::RebindUdp { .. } => self
                .backend
                .rebind_udp()
                .map(|state| Response::success(Some(state))),
        };

        result.unwrap_or_else(|error| Response::failure(error.code()))
    }
}

fn tunnel_configuration_content(line: &str) -> &str {
    line.split_once('#').map_or(line, |(content, _)| content)
}

fn tunnel_configuration_value<'a>(
    line: &'a str,
    field: &str,
) -> Option<(&'a str, &'a str, &'a str)> {
    let (key, value) = tunnel_configuration_content(line).split_once('=')?;
    if !key.trim().eq_ignore_ascii_case(field) {
        return None;
    }
    let start = key.len() + 1 + value.len() - value.trim_start().len();
    let value = value.trim();
    Some((&line[..start], value, &line[start + value.len()..]))
}

#[cfg(any(windows, test))]
const SCM_START_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

#[cfg(any(windows, test))]
fn wait_for_start_owner<T>(
    started: std::time::Instant,
    query: impl FnMut() -> Result<T, ServiceError>,
) -> Result<T, ServiceError> {
    // Running can precede the adapter's Up event. Bound retries within
    // the original service start window, even after a slow SCM response.
    let deadline = (started + SCM_START_TIMEOUT)
        .min(std::time::Instant::now() + std::time::Duration::from_secs(3));
    wait_for_live_owner(deadline, query)
}

#[cfg(any(windows, test))]
fn wait_for_live_owner<T>(
    deadline: std::time::Instant,
    mut query: impl FnMut() -> Result<T, ServiceError>,
) -> Result<T, ServiceError> {
    loop {
        let error = match query() {
            Ok(owner) => return Ok(owner),
            Err(error) => error,
        };
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return Err(error);
        }
        std::thread::sleep(remaining.min(std::time::Duration::from_millis(40)));
    }
}

#[cfg(any(windows, test))]
fn singleton_sources(configuration: &str) -> Vec<std::net::IpAddr> {
    let mut interface = false;
    let mut sources = Vec::new();
    for line in configuration.lines() {
        let content = tunnel_configuration_content(line).trim();
        if content.starts_with('[') {
            interface = content.eq_ignore_ascii_case("[Interface]");
        } else if interface {
            if let Some((_, values, _)) = tunnel_configuration_value(line, "Address") {
                sources.extend(values.split(',').filter_map(|cidr| {
                    cidr.split('/')
                        .next()?
                        .trim()
                        .parse::<std::net::IpAddr>()
                        .ok()
                }));
            }
        }
    }
    sources
}

#[cfg(any(windows, test))]
fn wireguard_handshake_peer(configuration: &str) -> Option<[u8; 32]> {
    let mut in_peer = false;
    let mut peer_seen = false;
    let mut public_key = None;
    for line in configuration.lines() {
        let content = tunnel_configuration_content(line).trim();
        if content.starts_with('[') {
            in_peer = content.eq_ignore_ascii_case("[Peer]");
            if in_peer && std::mem::replace(&mut peer_seen, true) {
                return None;
            }
        } else if in_peer {
            if let Some((_, value, _)) = tunnel_configuration_value(line, "PublicKey") {
                let key = member_pair::decode_peer(value).ok()?;
                if public_key.replace(key).is_some() {
                    return None;
                }
            }
        }
    }
    public_key
}

fn prepare_windows_tunnel_configuration(
    configuration: &str,
    options: &DesktopTunnelOptions,
    transport: TunnelTransport,
    supports_live_split: bool,
) -> Zeroizing<String> {
    // WireGuard's implicit /0 firewall is fixed at service Start and cannot
    // follow split edits. Paired /1 prefixes keep the same tunnel reachability.
    let address_split_active = supports_live_split
        || options.exclude_local_networks
        || (options.policy_hash.is_some() && !options.excluded_ipv4_cidrs.is_empty());
    if !address_split_active && transport != TunnelTransport::AmneziaWg3 {
        return Zeroizing::new(configuration.to_string());
    }

    let mut in_peer = false;
    let mut output = String::with_capacity(configuration.len() + 32);
    for line in configuration.split_inclusive('\n') {
        let trimmed = tunnel_configuration_content(line).trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            in_peer = trimmed.eq_ignore_ascii_case("[Peer]");
        }

        if in_peer {
            if let Some((prefix, value, suffix)) = tunnel_configuration_value(line, "AllowedIPs") {
                let mut changed = false;
                let mut values = Vec::new();
                for value in value.split(',').map(str::trim) {
                    match value {
                        "0.0.0.0/0" => {
                            changed = true;
                            values.extend(["0.0.0.0/1", "128.0.0.0/1"]);
                        }
                        "::/0" => {
                            changed = true;
                            values.extend(["::/1", "8000::/1"]);
                        }
                        value => values.push(value),
                    }
                }
                if changed {
                    output.push_str(prefix);
                    output.push_str(&values.join(", "));
                    output.push_str(suffix);
                    continue;
                }
            }
        }

        output.push_str(line);
    }
    Zeroizing::new(output)
}

#[async_trait]
pub trait ServiceTransport: Send + Sync {
    async fn exchange(&self, request: Request) -> Result<Response, ServiceError>;
}

const PIPE_EXCHANGE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Overall wait for the already-owned pair, across short service calls.
/// A transient BFE writer can outlive a single pipe exchange.
pub const USER_STOP_DRAIN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);
// Once draining ends, allow one final dispatcher Stop and the WFP Release.
// Both are mandatory exchanges, with independent native pipe deadlines.
pub const USER_STOP_REPLY_TIMEOUT: std::time::Duration = USER_STOP_DRAIN_TIMEOUT
    .saturating_add(PIPE_EXCHANGE_TIMEOUT.saturating_mul(2))
    .saturating_add(std::time::Duration::from_secs(5));

pub struct WindowsTunnelController<T> {
    transport: T,
    killswitch_supported: std::sync::atomic::AtomicBool,
    blocked_split_supported: std::sync::atomic::AtomicBool,
    live_split_supported: std::sync::atomic::AtomicBool,
}

impl<T> WindowsTunnelController<T> {
    pub fn new(transport: T) -> Self {
        Self {
            transport,
            killswitch_supported: Default::default(),
            blocked_split_supported: Default::default(),
            live_split_supported: Default::default(),
        }
    }

    pub fn transport(&self) -> &T {
        &self.transport
    }
}

const WFP_RELEASE_BUSY: &str = "desktop_killswitch_wfp_busy";

fn user_stop_transport_lost(error: &ServiceError) -> bool {
    match error {
        ServiceError::TruncatedFrame => true,
        // A rejected or malformed dispatcher acknowledgement must stay final.
        ServiceError::Backend(code) => {
            code != "dispatcher_stop_failed"
                && matches!(error.code(), "service_timeout" | "service_unavailable")
        }
        _ => false,
    }
}

impl<T: ServiceTransport> WindowsTunnelController<T> {
    /// On Common's bound transport, dispatcher Stop confirms owned cleanup
    /// and engine exit before it acknowledges retirement.
    pub async fn retire_engine(&self) -> Result<(), TunnelError> {
        let response = self
            .transport
            .exchange(Request::stop())
            .await
            .map_err(to_tunnel_error)?;
        require_state(response, ServiceTunnelState::Stopped)
    }

    /// Common holds its native-operation gate for this entire fallback.
    /// Dispatcher shutdown suspends engine ticks, so first drain any
    /// already-stopping Latest pair through its original scoped channel.
    pub async fn retire_engine_for_user_stop(&self) -> Result<(), TunnelError> {
        use tokio::time::{sleep_until, timeout_at, Duration, Instant};
        let deadline = Instant::now() + USER_STOP_DRAIN_TIMEOUT;
        let pending = || TunnelError::Backend("redundancy_cleanup_pending".into());
        loop {
            if Instant::now() >= deadline {
                return Err(pending());
            }
            // A pending dispatcher owns recovery and suspends the actor's ticks.
            // Each bound Status checks its identity and drives another Version.
            // Keep the final unscoped Stop outside the cancellable drain.
            let retry = match timeout_at(deadline, self.drain_user_stop(deadline)).await {
                Ok(Ok(())) => match self.transport.exchange(Request::stop()).await {
                    Ok(response) => require_state(response, ServiceTunnelState::Stopped),
                    Err(error) if user_stop_transport_lost(&error) => {
                        // A missing receipt is not a negative acknowledgement.
                        // Re-read the bound owner before another dispatcher Stop.
                        sleep_until(deadline.min(Instant::now() + Duration::from_millis(150)))
                            .await;
                        continue;
                    }
                    Err(error) => return Err(to_tunnel_error(error)),
                },
                Ok(Err(error)) => Err(error),
                Err(_) => return Err(pending()),
            };
            match retry {
                Err(TunnelError::Backend(code))
                    if code == dispatcher::DISPATCHER_RECOVERY_PENDING =>
                {
                    sleep_until(deadline.min(Instant::now() + Duration::from_millis(150))).await;
                }
                other => return other,
            }
        }
    }

    /// Called only under Common's operation gate, after dispatcher retirement.
    /// Any retry also requires the manager's stopped-service and worker checks.
    pub async fn release_after_user_stop(
        &self,
        deadline: tokio::time::Instant,
    ) -> Result<(), TunnelError> {
        use tokio::time::{sleep_until, Duration, Instant};
        let mut request = Request::killswitch(KillSwitchAction::Release);
        loop {
            match self.transport.exchange(request).await {
                Ok(response)
                    if response.protocol_version == PROTOCOL_VERSION
                        && !response.ok
                        && response.error_code.as_deref() == Some(WFP_RELEASE_BUSY) => {}
                Ok(response) => {
                    validate_response(&response)?;
                    if response.killswitch == Some(KillSwitchState::Off) && response.state.is_none()
                    {
                        return Ok(());
                    }
                    break;
                }
                Err(error) if user_stop_transport_lost(&error) => {}
                Err(error) => return Err(to_tunnel_error(error)),
            }
            sleep_until(deadline.min(Instant::now() + Duration::from_millis(150))).await;
            if Instant::now() >= deadline {
                break;
            }
            request = Request::release_stopped_killswitch();
        }
        Err(TunnelError::Backend(
            "desktop_killswitch_unconfirmed".into(),
        ))
    }

    async fn drain_user_stop(&self, deadline: tokio::time::Instant) -> Result<(), TunnelError> {
        use tokio::time::{sleep, Duration, Instant};
        let retry = Duration::from_millis(150);
        let lost_reply = |code: &str| {
            matches!(
                code,
                "service_unavailable" | "service_timeout" | "truncated_frame" | "invalid_request"
            )
        };
        let pair = match self.current_redundancy_snapshot().await {
            Ok(Some(pair))
                if pair.session.scope.runtime == nelomai_contracts::RuntimeSlot::Latest
                    && pair.session.phase == SessionPhase::Stopping
                    && pair.cleanup_pending =>
            {
                pair
            }
            Ok(_) => return Ok(()),
            // Without a known pair, Common still has its independently
            // authenticated dispatcher Stop. A broken private relay can return
            // a dispatcher rejection frame, decoded as invalid_request.
            Err(TunnelError::Backend(code))
                if lost_reply(&code) || code == "multiple_tunnel_services_detected" =>
            {
                return Ok(())
            }
            Err(error) => return Err(error),
        };
        let scope = pair.session.scope;
        let mut recheck = false;
        loop {
            if Instant::now() >= deadline {
                return Err(TunnelError::Backend("redundancy_cleanup_pending".into()));
            }
            // A missing reply can mean Stop already committed. Keep the
            // original scope pinned across recovery and re-read it first.
            let result = if recheck {
                match self.checked_status().await {
                    Ok(response) => match response.redundancy {
                        Some(s) if s.session.scope == scope => Ok(s),
                        None if response.state == Some(ServiceTunnelState::Stopped) => {
                            return Ok(())
                        }
                        _ => return Err(TunnelError::Backend("redundancy_scope_mismatch".into())),
                    },
                    Err(error) => Err(error),
                }
            } else {
                self.desktop_redundancy_command(redundant_protocol::Command::Stop {
                    scope: scope.clone(),
                })
                .await
            };
            match result {
                Ok(receipt) => match (receipt.session.phase, receipt.cleanup_pending) {
                    (SessionPhase::Stopped, false) => return Ok(()),
                    (SessionPhase::Stopping, true) => recheck = false,
                    _ => {
                        return Err(TunnelError::Backend(
                            "invalid_redundant_stop_snapshot".into(),
                        ))
                    }
                },
                Err(TunnelError::Backend(code))
                    if lost_reply(&code) || code == dispatcher::DISPATCHER_RECOVERY_PENDING =>
                {
                    recheck = true
                }
                Err(error) => return Err(error),
            }
            sleep(retry).await;
        }
    }

    /// Capture the authenticated helper's current scope at command time, never
    /// a GUI-cached session. Failed Status must not authorize a legacy fallback.
    async fn current_redundancy_snapshot(
        &self,
    ) -> Result<Option<redundant_protocol::Snapshot>, TunnelError> {
        Ok(self.checked_status().await?.redundancy)
    }

    async fn checked_status(&self) -> Result<Response, TunnelError> {
        let response = self
            .transport
            .exchange(Request::status())
            .await
            .map_err(to_tunnel_error)?;
        validate_response(&response)?;
        if response.state.is_none() {
            return Err(TunnelError::Backend("missing_tunnel_service_state".into()));
        }
        Ok(response)
    }

    pub async fn service_version(&self) -> Result<String, TunnelError> {
        let response = self
            .transport
            .exchange(Request::version())
            .await
            .map_err(to_tunnel_error)?;
        validate_response(&response)?;
        response
            .service_version
            .ok_or_else(|| TunnelError::Backend("missing_service_version".to_string()))
    }

    pub async fn diagnostics(&self) -> Result<String, TunnelError> {
        let response = self
            .transport
            .exchange(Request::diagnostics())
            .await
            .map_err(to_tunnel_error)?;
        validate_response(&response)?;
        response
            .diagnostics
            .ok_or_else(|| TunnelError::Backend("missing_service_diagnostics".to_string()))
    }

    pub async fn defender_status(&self) -> Result<DefenderStatus, TunnelError> {
        let response = self
            .transport
            .exchange(Request::defender_status())
            .await
            .map_err(to_tunnel_error)?;
        validate_response(&response)?;
        response
            .defender_status
            .ok_or_else(|| TunnelError::Backend("missing_defender_status".to_string()))
    }
}

#[async_trait]
impl<T: ServiceTransport> TunnelController for WindowsTunnelController<T> {
    async fn desktop_live_split_supported(&self) -> Result<bool, TunnelError> {
        use std::sync::atomic::Ordering;
        if self.live_split_supported.load(Ordering::Acquire) {
            return Ok(true);
        }
        let response = self
            .transport
            .exchange(Request::status())
            .await
            .map_err(to_tunnel_error)?;
        validate_response(&response)?;
        if response.desktop_live_split_v1 {
            self.live_split_supported.store(true, Ordering::Release);
        }
        Ok(response.desktop_live_split_v1)
    }

    async fn refresh_live_split(&self, options: DesktopTunnelOptions) -> Result<(), TunnelError> {
        options
            .validate()
            .map_err(|error| TunnelError::InvalidOptions {
                code: error.stable_code(),
            })?;
        if !self.desktop_live_split_supported().await? {
            return Err(TunnelError::Backend(
                "desktop_live_split_unsupported".into(),
            ));
        }
        let response = self
            .transport
            .exchange(Request::update_live_split(options))
            .await
            .map_err(to_tunnel_error)?;
        require_state(response, ServiceTunnelState::Running)
    }

    async fn desktop_killswitch_supported(&self) -> Result<bool, TunnelError> {
        use std::sync::atomic::Ordering;
        if self.killswitch_supported.load(Ordering::Acquire) {
            return Ok(true);
        }
        let response = self
            .transport
            .exchange(Request::version())
            .await
            .map_err(to_tunnel_error)?;
        if response.protocol_version == PROTOCOL_VERSION
            && !response.ok
            && response.error_code.as_deref() == Some(dispatcher::DISPATCHER_RECOVERY_PENDING)
        {
            // The bound manager can still attest its WFP state. This receipt
            // carries no capability information for the eventual engine.
            self.desktop_killswitch(KillSwitchAction::Status).await?;
            return Ok(true);
        }
        validate_response(&response)?;
        if response.desktop_killswitch_v1 {
            self.blocked_split_supported
                .store(response.desktop_killswitch_split_v1, Ordering::Release);
            self.killswitch_supported.store(true, Ordering::Release);
        }
        Ok(response.desktop_killswitch_v1)
    }

    async fn desktop_killswitch(
        &self,
        action: KillSwitchAction,
    ) -> Result<KillSwitchState, TunnelError> {
        let response = self
            .transport
            .exchange(Request::killswitch(action))
            .await
            .map_err(to_tunnel_error)?;
        validate_response(&response)?;
        response
            .killswitch
            .ok_or_else(|| TunnelError::Backend("missing_killswitch_receipt".into()))
    }

    async fn release_stopped_killswitch(&self) -> Result<(), TunnelError> {
        let response = self
            .transport
            .exchange(Request::release_stopped_killswitch())
            .await
            .map_err(to_tunnel_error)?;
        validate_response(&response)?;
        if response.killswitch != Some(KillSwitchState::Off) || response.state.is_some() {
            return Err(TunnelError::Backend(
                "desktop_killswitch_unconfirmed".into(),
            ));
        }
        Ok(())
    }

    async fn refresh_blocked_killswitch_split(
        &self,
        options: DesktopTunnelOptions,
    ) -> Result<KillSwitchState, TunnelError> {
        use std::sync::atomic::Ordering;
        if !self.desktop_killswitch_supported().await?
            || !self.blocked_split_supported.load(Ordering::Acquire)
        {
            return Err(TunnelError::Backend(
                "desktop_killswitch_unsupported".into(),
            ));
        }
        options
            .validate()
            .map_err(|error| TunnelError::InvalidOptions {
                code: error.stable_code(),
            })?;
        let response = self
            .transport
            .exchange(Request::update_blocked_split(options))
            .await
            .map_err(to_tunnel_error)?;
        validate_response(&response)?;
        response
            .killswitch
            .ok_or_else(|| TunnelError::Backend("missing_killswitch_receipt".into()))
    }

    async fn desktop_redundancy_absent(&self) -> Result<bool, TunnelError> {
        let response = self.checked_status().await?;
        Ok(response.state == Some(ServiceTunnelState::Stopped) && response.redundancy.is_none())
    }

    async fn desktop_redundancy_supported(&self) -> Result<bool, TunnelError> {
        let response = self
            .transport
            .exchange(Request::version())
            .await
            .map_err(to_tunnel_error)?;
        validate_response(&response)?;
        Ok(response.desktop_redundancy_v1)
    }

    async fn desktop_redundancy_command(
        &self,
        command: redundant_protocol::Command,
    ) -> Result<redundant_protocol::Snapshot, TunnelError> {
        // Structural validation only. The native owner separately authenticates
        // this scope against its actual runtime and current session.
        command
            .validate(command.scope().runtime)
            .map_err(|_| TunnelError::Backend("invalid_redundant_command".into()))?;
        let scope = command.scope().clone();
        let response = self
            .transport
            .exchange(Request::Redundant {
                protocol_version: PROTOCOL_VERSION,
                request: command,
            })
            .await
            .map_err(to_tunnel_error)?;
        validate_response(&response)?;
        let snapshot = response
            .redundancy
            .ok_or_else(|| TunnelError::Backend("missing_redundancy_snapshot".into()))?;
        if snapshot.session.scope != scope {
            return Err(TunnelError::Backend("redundancy_scope_mismatch".into()));
        }
        Ok(snapshot)
    }

    async fn start(&self, mut request: TunnelStartRequest) -> Result<(), TunnelError> {
        request
            .options
            .validate()
            .map_err(|error| TunnelError::InvalidOptions {
                code: error.stable_code(),
            })?;
        request
            .configuration
            .override_dns(&request.options.dns_servers)
            .map_err(|error| TunnelError::Backend(error.to_string()))?;
        let configuration = Zeroizing::new(request.configuration.expose().to_string());
        let options = request.desktop_options();
        let transport = detect_configuration_transport(configuration.as_str());
        let mut response = self
            .transport
            .exchange(Request::start_with_options(
                configuration.to_string(),
                options.clone(),
            ))
            .await
            .map_err(to_tunnel_error)?;
        if transport == TunnelTransport::AmneziaWg3
            && response.error_code.as_deref() == Some("amneziawg_service_start_failed")
        {
            tokio::time::sleep(AMNEZIAWG_START_RETRY_DELAY).await;
            response = self
                .transport
                .exchange(Request::start_with_options(
                    configuration.to_string(),
                    options,
                ))
                .await
                .map_err(to_tunnel_error)?;
        }
        if transport == TunnelTransport::AmneziaWg3
            && response.error_code.as_deref() == Some("amneziawg_service_start_failed")
        {
            if let Ok(status) = self.defender_status().await {
                if !status.dll_present {
                    return Err(TunnelError::Backend(
                        "amneziawg_component_missing".to_string(),
                    ));
                }
                if status.state == DefenderExclusionState::Missing {
                    return Err(TunnelError::Backend(
                        "defender_exclusion_missing".to_string(),
                    ));
                }
                if status.antivirus_products.iter().any(|product| {
                    product.state == AntivirusProductState::On && !product.is_microsoft_defender
                }) {
                    return Err(TunnelError::Backend(
                        "antivirus_may_block_amneziawg".to_string(),
                    ));
                }
            }
        }
        require_state(response, ServiceTunnelState::Running)
    }

    async fn stop(&self) -> Result<(), TunnelError> {
        if let Some(snapshot) = self.current_redundancy_snapshot().await? {
            let stopped = self
                .desktop_redundancy_command(redundant_protocol::Command::Stop {
                    scope: snapshot.session.scope,
                })
                .await?;
            return if stopped.session.phase == SessionPhase::Stopped && !stopped.cleanup_pending {
                Ok(())
            } else {
                Err(TunnelError::Backend("redundancy_cleanup_pending".into()))
            };
        }
        let response = self
            .transport
            .exchange(Request::stop())
            .await
            .map_err(to_tunnel_error)?;
        require_state(response, ServiceTunnelState::Stopped)
    }

    async fn stop_if_unowned(&self) -> Result<(), TunnelError> {
        let response = self
            .transport
            .exchange(Request::stop_if_unowned())
            .await
            .map_err(to_tunnel_error)?;
        require_state(response, ServiceTunnelState::Stopped)
    }

    async fn status(&self) -> Result<TunnelStatus, TunnelError> {
        self.status_with_readiness().await.map(|(status, _)| status)
    }

    async fn status_with_readiness(&self) -> Result<(TunnelStatus, bool), TunnelError> {
        let response = self
            .transport
            .exchange(Request::status())
            .await
            .map_err(to_tunnel_error)?;
        validate_response(&response)?;
        let status = match response.state {
            Some(ServiceTunnelState::Stopped) => TunnelStatus::Stopped,
            Some(ServiceTunnelState::Starting) => TunnelStatus::Starting,
            Some(ServiceTunnelState::Running) => TunnelStatus::Running,
            Some(ServiceTunnelState::Stopping) => TunnelStatus::Stopping,
            Some(ServiceTunnelState::Failed) => TunnelStatus::Failed,
            None => {
                return Err(TunnelError::Backend(
                    "missing_tunnel_service_state".to_string(),
                ))
            }
        };
        Ok((
            status,
            status == TunnelStatus::Running && response.link_ready.unwrap_or(true),
        ))
    }

    #[cfg(windows)]
    fn probe_network_reader(&self) -> Option<nelomai_client_tunnel::ProbeNetworkReader> {
        Some(Box::new(windows::local_probe_network))
    }

    async fn physical_network_fingerprint(&self) -> Result<Option<String>, TunnelError> {
        let response = self
            .transport
            .exchange(Request::physical_network_fingerprint())
            .await
            .map_err(to_tunnel_error)?;
        validate_response(&response)?;
        let fingerprint = response.physical_network_fingerprint.ok_or_else(|| {
            TunnelError::Backend("missing_physical_network_fingerprint".to_string())
        })?;
        if valid_fingerprint(&fingerprint) {
            Ok(Some(fingerprint))
        } else {
            Err(TunnelError::Backend(
                "invalid_physical_network_fingerprint".to_string(),
            ))
        }
    }

    async fn metrics(&self, probe: bool) -> Result<Option<TunnelMetrics>, TunnelError> {
        let response = self
            .transport
            .exchange(Request::metrics(probe))
            .await
            .map_err(to_tunnel_error)?;
        validate_response(&response)?;
        response
            .metrics
            .map(Some)
            .ok_or_else(|| TunnelError::Backend("missing_tunnel_metrics".to_string()))
    }

    async fn rebind_udp(&self) -> Result<bool, TunnelError> {
        if let Some(snapshot) = self.current_redundancy_snapshot().await? {
            let rebound = self
                .desktop_redundancy_command(redundant_protocol::Command::NetworkChanged {
                    scope: snapshot.session.scope,
                })
                .await?;
            return if rebound.session.phase == SessionPhase::Running && !rebound.cleanup_pending {
                Ok(true)
            } else {
                Err(TunnelError::Backend("redundancy_rebind_incomplete".into()))
            };
        }
        let response = self
            .transport
            .exchange(Request::rebind_udp())
            .await
            .map_err(to_tunnel_error)?;
        require_state(response, ServiceTunnelState::Running)?;
        Ok(true)
    }

    async fn capabilities(&self) -> Result<TunnelCapabilities, TunnelError> {
        Ok(TunnelCapabilities {
            platform: TunnelPlatform::Windows,
            android_api_level: None,
            address_split_tunnel: true,
            application_split_tunnel: false,
        })
    }
}

fn require_state(response: Response, expected: ServiceTunnelState) -> Result<(), TunnelError> {
    validate_response(&response)?;
    if response.state == Some(expected) {
        Ok(())
    } else {
        Err(TunnelError::Backend(
            "unexpected_tunnel_service_state".to_string(),
        ))
    }
}

fn validate_response(response: &Response) -> Result<(), TunnelError> {
    if response.protocol_version != PROTOCOL_VERSION {
        return Err(TunnelError::Backend("unsupported_protocol".to_string()));
    }
    if !response.ok && response.error_code.as_deref() == Some(WFP_RELEASE_BUSY) {
        return Err(TunnelError::Backend(
            "desktop_killswitch_unconfirmed".into(),
        ));
    }
    if !response.ok {
        return Err(TunnelError::Backend(
            response
                .error_code
                .clone()
                .unwrap_or_else(|| "service_unavailable".to_string()),
        ));
    }
    Ok(())
}

fn to_tunnel_error(error: ServiceError) -> TunnelError {
    TunnelError::Backend(error.code().to_string())
}

fn valid_fingerprint(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

pub fn encode_request(request: &Request) -> Result<Vec<u8>, ServiceError> {
    encode_frame(request)
}

pub fn decode_request(frame: &[u8]) -> Result<Request, ServiceError> {
    decode_frame(frame)
}

pub fn encode_response(response: &Response) -> Result<Vec<u8>, ServiceError> {
    encode_frame(response)
}

pub fn decode_response(frame: &[u8]) -> Result<Response, ServiceError> {
    decode_frame(frame)
}

fn encode_frame<T: Serialize>(value: &T) -> Result<Vec<u8>, ServiceError> {
    let body = serde_json::to_vec(value).map_err(|_| ServiceError::InvalidRequest)?;
    if body.len() > MAX_FRAME_SIZE {
        return Err(ServiceError::FrameTooLarge);
    }

    let mut frame = Vec::with_capacity(body.len() + 4);
    frame.extend_from_slice(&(body.len() as u32).to_le_bytes());
    frame.extend_from_slice(&body);
    Ok(frame)
}

fn decode_frame<T: for<'de> Deserialize<'de>>(frame: &[u8]) -> Result<T, ServiceError> {
    let length_bytes: [u8; 4] = frame
        .get(..4)
        .ok_or(ServiceError::TruncatedFrame)?
        .try_into()
        .map_err(|_| ServiceError::TruncatedFrame)?;
    let body_length = u32::from_le_bytes(length_bytes) as usize;
    if body_length > MAX_FRAME_SIZE {
        return Err(ServiceError::FrameTooLarge);
    }
    if frame.len() != body_length + 4 {
        return Err(ServiceError::TruncatedFrame);
    }

    serde_json::from_slice(&frame[4..]).map_err(|_| ServiceError::InvalidRequest)
}

pub fn authorize_client(
    policy: &ClientPolicy,
    identity: &ClientIdentity,
) -> Result<(), ServiceError> {
    authorize_client_classified(policy, identity).map_err(|_| ServiceError::UnauthorizedClient)
}

fn authorize_client_classified(
    policy: &ClientPolicy,
    identity: &ClientIdentity,
) -> Result<(), nelomai_contracts::dispatcher::BrokerDenial> {
    use nelomai_contracts::dispatcher::BrokerDenial;
    if identity.sid != policy.owner_sid {
        return Err(BrokerDenial::SidMismatch);
    }
    if normalize_windows_path(&identity.process_path)
        != normalize_windows_path(&policy.installed_client_path)
    {
        return Err(BrokerDenial::PathMismatch);
    }
    Ok(())
}

pub fn service_command_line(
    executable: &Path,
    configuration: &Path,
) -> Result<String, ServiceError> {
    service_command_line_for_transport(executable, configuration, TunnelTransport::WireGuard)
}

fn service_command_line_for_transport(
    executable: &Path,
    configuration: &Path,
    transport: TunnelTransport,
) -> Result<String, ServiceError> {
    let executable = executable.to_string_lossy();
    let configuration = configuration.to_string_lossy();
    if executable.is_empty()
        || configuration.is_empty()
        || executable.contains('"')
        || configuration.contains('"')
    {
        return Err(ServiceError::UnsafePath);
    }

    let command = match transport {
        TunnelTransport::WireGuard => "--wireguard-service",
        TunnelTransport::AmneziaWg3 => "--amneziawg-service",
    };
    Ok(format!("\"{executable}\" {command} \"{configuration}\""))
}

pub fn manager_service_spec(executable: &Path) -> Result<ServiceSpec, ServiceError> {
    validate_safe_path(executable)?;
    Ok(ServiceSpec {
        name: MANAGER_SERVICE_NAME.to_string(),
        display_name: "Nelomai Tunnel Manager".to_string(),
        executable_path: executable.to_path_buf(),
        arguments: vec!["--manager-service".to_string()],
        dependencies: Vec::new(),
        start_mode: ServiceStartMode::Automatic,
        run_as_local_system: true,
        unrestricted_service_sid: false,
    })
}

pub fn tunnel_service_spec(
    executable: &Path,
    configuration: &Path,
    transport: TunnelTransport,
) -> Result<ServiceSpec, ServiceError> {
    validate_safe_path(executable)?;
    validate_safe_path(configuration)?;
    Ok(ServiceSpec {
        name: tunnel_service_name(transport).to_string(),
        display_name: match transport {
            TunnelTransport::WireGuard => "Nelomai WireGuard Tunnel",
            TunnelTransport::AmneziaWg3 => "Nelomai AmneziaWG 3 Tunnel",
        }
        .to_string(),
        executable_path: executable.to_path_buf(),
        arguments: vec![
            match transport {
                TunnelTransport::WireGuard => "--wireguard-service",
                TunnelTransport::AmneziaWg3 => "--amneziawg-service",
            }
            .to_string(),
            configuration.to_string_lossy().into_owned(),
        ],
        dependencies: vec!["Nsi".to_string(), "TcpIp".to_string()],
        start_mode: ServiceStartMode::Automatic,
        run_as_local_system: true,
        unrestricted_service_sid: true,
    })
}

pub fn tunnel_service_name(transport: TunnelTransport) -> &'static str {
    match transport {
        TunnelTransport::WireGuard => TUNNEL_SERVICE_NAME,
        TunnelTransport::AmneziaWg3 => AMNEZIAWG_TUNNEL_SERVICE_NAME,
    }
}

pub fn private_directory_security_descriptor() -> &'static str {
    "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
}

pub fn pipe_security_descriptor(owner_sid: &str) -> Result<String, ServiceError> {
    if !is_valid_sid_string(owner_sid) {
        return Err(ServiceError::UnauthorizedClient);
    }
    Ok(format!(
        "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;{owner_sid})"
    ))
}

fn is_valid_sid_string(sid: &str) -> bool {
    let mut parts = sid.split('-');
    if parts.next() != Some("S") {
        return false;
    }
    let Some(revision) = parts.next() else {
        return false;
    };
    if revision.parse::<u8>().is_err() {
        return false;
    }

    let numeric_parts: Vec<&str> = parts.collect();
    numeric_parts.len() >= 2
        && numeric_parts
            .iter()
            .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
}

fn validate_safe_path(path: &Path) -> Result<(), ServiceError> {
    let path = path.to_string_lossy();
    if path.is_empty() || path.contains('"') {
        Err(ServiceError::UnsafePath)
    } else {
        Ok(())
    }
}

fn normalize_windows_path(path: &Path) -> String {
    let normalized = path
        .to_string_lossy()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_lowercase();
    if let Some(path) = normalized.strip_prefix(r"\\?\unc\") {
        format!(r"\\{path}")
    } else {
        normalized
            .strip_prefix(r"\\?\")
            .unwrap_or(&normalized)
            .to_string()
    }
}

#[cfg(test)]
mod service_error_tests {
    use super::ServiceError;

    #[test]
    fn startup_stage_codes_are_visible_without_exposing_backend_details() {
        for code in [
            "tunnel_adapter_lost",
            "member_runtime_factory_failed",
            "redundant_actor_failed",
            "dispatcher_start_failed",
            "engine_channel_failed",
        ] {
            assert_eq!(ServiceError::Backend(code.into()).code(), code);
            assert_eq!(
                ServiceError::Backend(format!("{code}: SECRET path or credentials")).code(),
                "service_unavailable"
            );
        }
    }

    #[test]
    fn exposes_only_allowlisted_backend_codes() {
        assert_eq!(
            ServiceError::Backend("route_conflict".to_string()).code(),
            "route_conflict"
        );
        assert_eq!(
            ServiceError::Backend("raw operating system error".to_string()).code(),
            "service_unavailable"
        );
        assert_eq!(
            ServiceError::Backend("amneziawg_service_start_failed".to_string()).code(),
            "amneziawg_service_start_failed"
        );
        assert_eq!(
            ServiceError::Backend("endpoint_route_lost".to_string()).code(),
            "endpoint_route_lost"
        );
        assert_eq!(
            ServiceError::Backend("endpoint_route_unavailable".to_string()).code(),
            "endpoint_route_unavailable"
        );
    }
}
