use async_trait::async_trait;
use nelomai_client_tunnel::{
    OwnedRedundantPolicyOutcome, OwnedRedundantPolicyRequest, QuickReconnect, TunnelCapabilities,
    TunnelController, TunnelError, TunnelMetrics, TunnelPlatform, TunnelStartRequest, TunnelStatus,
};
use nelomai_contracts::{EgressMode, Layer, RouteMode, SplitTunnelMode, TicConnectionMode};
use tauri::{
    plugin::{Builder, TauriPlugin},
    Manager, Runtime,
};

pub use models::*;

#[cfg(desktop)]
mod desktop;
#[cfg(mobile)]
mod mobile;

mod commands;
mod error;
mod models;
#[cfg(any(mobile, test))]
mod reply_guard;

pub use error::{Error, Result};

#[cfg(desktop)]
use desktop::TunnelAndroid;
#[cfg(mobile)]
use mobile::TunnelAndroid;

/// Extensions to [`tauri::App`], [`tauri::AppHandle`] and [`tauri::Window`] to access the tunnel-android APIs.
pub trait TunnelAndroidExt<R: Runtime> {
    fn tunnel_android(&self) -> &TunnelAndroid<R>;
}

impl<R: Runtime, T: Manager<R>> crate::TunnelAndroidExt<R> for T {
    fn tunnel_android(&self) -> &TunnelAndroid<R> {
        self.state::<TunnelAndroid<R>>().inner()
    }
}

/// Initializes the plugin.
pub fn init<R: Runtime>() -> TauriPlugin<R> {
    Builder::new("tunnel-android")
        .invoke_handler(tauri::generate_handler![
            commands::probe,
            commands::request_vpn_permission,
            commands::installed_applications,
            commands::tunnel_status
        ])
        .setup(|app, api| {
            #[cfg(mobile)]
            let tunnel_android = mobile::init(app, api)?;
            #[cfg(desktop)]
            let tunnel_android = desktop::init(app, api)?;
            app.manage(tunnel_android);
            Ok(())
        })
        .build()
}

pub struct AndroidTunnelController<R: Runtime> {
    app: tauri::AppHandle<R>,
}

impl<R: Runtime> AndroidTunnelController<R> {
    pub fn new(app: tauri::AppHandle<R>) -> Self {
        Self { app }
    }
}

pub fn connection_intent_tunnel_options(
    options: nelomai_client_tunnel::TunnelOptions,
) -> models::TunnelOptions {
    let mut plugin_options = models::TunnelOptions {
        dns46_dot_hostname: options.dns46_dot.as_ref().map(|dot| dot.hostname.clone()),
        dns46_dot_endpoint_ipv4s: options
            .dns46_dot
            .as_ref()
            .map(|dot| dot.endpoint_ipv4s.clone())
            .unwrap_or_default(),
        dns46_dot_expires_at_unix: options.dns46_dot_expires_at_unix,
        split_active: options.policy_hash.is_some(),
        policy_hash: options.policy_hash,
        split_tunnel_routes: options.excluded_ipv4_cidrs,
        exclude_local_networks: options.exclude_local_networks,
        dns_servers: options
            .dns_servers
            .iter()
            .map(ToString::to_string)
            .collect(),
        ..Default::default()
    };
    match options.application_mode {
        Some(SplitTunnelMode::ExcludeSelected) => {
            plugin_options.application_mode = Some("exclude_selected".to_string());
            plugin_options.excluded_packages = options.package_ids;
        }
        Some(SplitTunnelMode::IncludeSelected) => {
            plugin_options.application_mode = Some("include_selected".to_string());
            plugin_options.included_packages = options.package_ids;
        }
        None => {}
    }
    plugin_options
}

fn owned_redundant_policy_request(
    request: OwnedRedundantPolicyRequest,
) -> std::result::Result<OwnedRedundantPolicyCommand, TunnelError> {
    request
        .options
        .validate()
        .map_err(|error| TunnelError::InvalidOptions {
            code: error.stable_code(),
        })?;
    if request.connection.allow_alternate || request.session_id.is_empty() {
        return Err(TunnelError::InvalidOptions {
            code: "redundant_policy_preflight_rejected",
        });
    }
    let connection = request.connection;
    Ok(OwnedRedundantPolicyCommand {
        api_version: TUNNEL_API_VERSION,
        operation_id: String::new(),
        session_id: request.session_id,
        connection: QuickConnectionRequest {
            lease_id: connection.lease_id,
            layer: match connection.layer {
                Layer::Tic => "tic",
                Layer::Stray => "stray",
            }
            .into(),
            tic_connection_mode: match connection.tic_connection_mode {
                TicConnectionMode::Personal => "personal",
                TicConnectionMode::Dynamic => "dynamic",
            }
            .into(),
            route_mode: match connection.route_mode {
                RouteMode::Standalone => "standalone",
                RouteMode::ViaTak => "via_tak",
            }
            .into(),
            egress_mode: match connection.egress_mode {
                EgressMode::Ipv4 => "ipv4",
                EgressMode::PreferIpv6 => "prefer_ipv6",
            }
            .into(),
            allow_alternate: false,
        },
        options: connection_intent_tunnel_options(request.options),
    })
}

impl<R: Runtime> AndroidTunnelController<R> {
    fn start_request(
        &self,
        request: TunnelStartRequest,
        local_restart: bool,
        operation_id: Option<&str>,
    ) -> std::result::Result<(), TunnelError> {
        request
            .options
            .validate()
            .map_err(|error| TunnelError::InvalidOptions {
                code: error.stable_code(),
            })?;
        let mut plugin_request = StartTunnelRequest::new(request.configuration.as_bytes());
        plugin_request.client_operation_id = operation_id.map(str::to_owned);
        if local_restart {
            plugin_request.start_source = "local_restart".into();
        }
        plugin_request.options = connection_intent_tunnel_options(request.options);
        match request.quick_reconnect {
            QuickReconnect::Disabled => {}
            QuickReconnect::Persistent => {
                plugin_request.cache_quick_action = true;
            }
            QuickReconnect::Until(valid_until_unix) => {
                plugin_request.cache_quick_action = true;
                plugin_request.quick_action_valid_until_unix = Some(valid_until_unix);
            }
        }
        plugin_request.quick_connection =
            request
                .quick_connection
                .map(|quick| QuickConnectionRequest {
                    lease_id: quick.lease_id,
                    layer: match quick.layer {
                        Layer::Tic => "tic",
                        Layer::Stray => "stray",
                    }
                    .to_string(),
                    tic_connection_mode: match quick.tic_connection_mode {
                        TicConnectionMode::Personal => "personal",
                        TicConnectionMode::Dynamic => "dynamic",
                    }
                    .to_string(),
                    route_mode: match quick.route_mode {
                        RouteMode::Standalone => "standalone",
                        RouteMode::ViaTak => "via_tak",
                    }
                    .to_string(),
                    egress_mode: match quick.egress_mode {
                        EgressMode::Ipv4 => "ipv4",
                        EgressMode::PreferIpv6 => "prefer_ipv6",
                    }
                    .to_string(),
                    allow_alternate: quick.allow_alternate,
                });
        plugin_request.redundancy = request.redundancy.map(Into::into);

        let response = self
            .app
            .tunnel_android()
            .start_tunnel(plugin_request)
            .map_err(to_tunnel_error)?;
        require_state(response, "running")
    }
}

#[async_trait]
impl<R: Runtime> TunnelController for AndroidTunnelController<R> {
    async fn apply_owned_redundant_policy(
        &self,
        request: OwnedRedundantPolicyRequest,
    ) -> std::result::Result<OwnedRedundantPolicyOutcome, TunnelError> {
        let response = self
            .app
            .tunnel_android()
            .apply_owned_redundant_policy_async(owned_redundant_policy_request(request)?)
            .await
            .map_err(|error| {
                #[cfg(mobile)]
                if let Some(code) = error
                    .rejection_code()
                    .and_then(nelomai_client_tunnel::owned_policy_rejection_code)
                {
                    return TunnelError::Backend(code.into());
                }
                to_tunnel_error(error)
            })?;
        Ok(response.outcome)
    }

    async fn start(&self, request: TunnelStartRequest) -> std::result::Result<(), TunnelError> {
        self.start_request(request, false, None)
    }

    async fn start_for_attempt(
        &self,
        request: TunnelStartRequest,
        operation_id: &str,
    ) -> std::result::Result<(), TunnelError> {
        self.start_request(request, false, Some(operation_id))
    }

    async fn stop_for_restart(&self) -> std::result::Result<(), TunnelError> {
        // The fenced native Start performs DOWN/UP as one replacement. Sending
        // CLIENT_STOP here would disarm the intent and schedule lease cleanup.
        Ok(())
    }

    async fn start_for_restart(
        &self,
        request: TunnelStartRequest,
    ) -> std::result::Result<(), TunnelError> {
        self.start_request(request, true, None)
    }

    async fn stop(&self) -> std::result::Result<(), TunnelError> {
        let response = self
            .app
            .tunnel_android()
            .stop_tunnel_async()
            .await
            .map_err(to_tunnel_error)?;
        require_state(response, "stopped")
    }

    async fn stop_on_owner_eof(&self) -> std::result::Result<(), TunnelError> {
        if self.app.config().identifier == "ru.nelomai.runtime.stable" {
            return if self.retains_protection().await.unwrap_or(true) {
                self.stop_if_unowned().await
            } else {
                self.stop().await
            };
        }
        // The Android VPN dispatcher independently checks the replacement
        // broker and revokes the dataplane if its authorization is lost.
        Ok(())
    }

    async fn stop_if_unowned(&self) -> std::result::Result<(), TunnelError> {
        let response = self
            .app
            .tunnel_android()
            .stop_unowned_tunnel_async()
            .await
            .map_err(to_tunnel_error)?;
        require_state(response, "stopped")
    }

    async fn stop_failed_start(&self, operation_id: &str) -> std::result::Result<(), TunnelError> {
        let response = self
            .app
            .tunnel_android()
            .stop_failed_start_tunnel_async(operation_id)
            .await
            .map_err(to_tunnel_error)?;
        require_state(response, "stopped")
    }

    async fn status(&self) -> std::result::Result<TunnelStatus, TunnelError> {
        let response = self
            .app
            .tunnel_android()
            .tunnel_status_async()
            .await
            .map_err(to_tunnel_error)?;
        match response.state.as_str() {
            "stopped" => Ok(TunnelStatus::Stopped),
            "starting" => Ok(TunnelStatus::Starting),
            "running" => Ok(TunnelStatus::Running),
            "stopping" => Ok(TunnelStatus::Stopping),
            "failed" => Ok(TunnelStatus::Failed),
            state => Err(TunnelError::Backend(format!(
                "unknown Android tunnel state: {state}"
            ))),
        }
    }

    async fn retains_protection(&self) -> std::result::Result<bool, TunnelError> {
        #[cfg(target_os = "android")]
        {
            let status = self
                .app
                .tunnel_android()
                .kill_switch_status()
                .await
                .map_err(to_tunnel_error)?;
            match status.state {
                KillSwitchState::Armed | KillSwitchState::Blocked => Ok(true),
                KillSwitchState::Off => Ok(false),
                _ => Err(TunnelError::Backend("protection_status_unavailable".into())),
            }
        }
        #[cfg(not(target_os = "android"))]
        {
            Ok(false)
        }
    }

    async fn owns_redundant_session(&self) -> std::result::Result<bool, TunnelError> {
        self.app
            .tunnel_android()
            .connection_intent_status_async()
            .await
            .map(|status| status.redundant_session_owned)
            .map_err(to_tunnel_error)
    }

    async fn metrics(
        &self,
        probe: bool,
    ) -> std::result::Result<Option<TunnelMetrics>, TunnelError> {
        let response = self
            .app
            .tunnel_android()
            .tunnel_metrics_async(probe)
            .await
            .map_err(to_tunnel_error)?;
        Ok(Some(TunnelMetrics {
            received_bytes: response.received_bytes,
            sent_bytes: response.sent_bytes,
            latest_handshake_epoch_millis: response.latest_handshake_epoch_millis,
            probe_target: response.probe_target,
        }))
    }

    async fn rebind_udp(&self) -> std::result::Result<bool, TunnelError> {
        let response = self
            .app
            .tunnel_android()
            .tunnel_rebind_udp_async()
            .await
            .map_err(to_tunnel_error)?;
        require_state(response, "running")?;
        Ok(true)
    }

    async fn capabilities(&self) -> std::result::Result<TunnelCapabilities, TunnelError> {
        let probe = self
            .app
            .tunnel_android()
            .probe_async()
            .await
            .map_err(to_tunnel_error)?;
        Ok(TunnelCapabilities {
            platform: TunnelPlatform::Android,
            android_api_level: probe.android_api_level,
            address_split_tunnel: probe.address_split_tunnel,
            application_split_tunnel: probe.application_split_tunnel,
        })
    }
}

fn require_state(
    response: TunnelOperationResponse,
    expected: &str,
) -> std::result::Result<(), TunnelError> {
    if response.state == expected {
        Ok(())
    } else {
        Err(TunnelError::Backend(response.error_code.unwrap_or_else(
            || format!("unexpected Android tunnel state: {}", response.state),
        )))
    }
}

fn to_tunnel_error(error: Error) -> TunnelError {
    TunnelError::Backend(error.to_string())
}

#[cfg(test)]
mod owned_policy_tests {
    use super::*;
    use nelomai_client_tunnel::{
        OwnedRedundantPolicyRequest, QuickConnection, TunnelOptions as CoreOptions,
    };

    fn request() -> OwnedRedundantPolicyRequest {
        OwnedRedundantPolicyRequest {
            session_id: "session".into(),
            connection: QuickConnection {
                lease_id: "lease-b".into(),
                layer: Layer::Stray,
                tic_connection_mode: TicConnectionMode::Dynamic,
                route_mode: RouteMode::ViaTak,
                egress_mode: EgressMode::PreferIpv6,
                allow_alternate: false,
            },
            options: CoreOptions::default(),
        }
    }

    #[test]
    fn owned_policy_wire_is_only_scope_and_options() {
        let wire = owned_redundant_policy_request(request()).unwrap();
        let json = serde_json::to_value(wire).unwrap();
        assert_eq!(json["sessionId"], "session");
        assert_eq!(json["connection"]["leaseId"], "lease-b");
        assert_eq!(json["connection"]["allowAlternate"], false);
        assert_eq!(json["connection"]["egressMode"], "prefer_ipv6");
        assert_eq!(json.as_object().unwrap().len(), 5);
        assert!(json.get("configuration").is_none());
        assert!(json.get("credentials").is_none());
    }

    #[test]
    fn alternate_lease_policy_is_rejected_before_dispatch() {
        let mut request = request();
        request.connection.allow_alternate = true;
        assert!(owned_redundant_policy_request(request).is_err());
    }

    #[test]
    fn unchanged_policy_reply_is_distinct_from_physical_replacement() {
        let response: OwnedRedundantPolicyResponse =
            serde_json::from_str("{\"outcome\":\"unchanged\"}").unwrap();
        assert_eq!(
            response.outcome,
            nelomai_client_tunnel::OwnedRedundantPolicyOutcome::Unchanged
        );
        assert!(
            serde_json::from_str::<OwnedRedundantPolicyResponse>("{\"outcome\":\"running\"}")
                .is_err()
        );
    }
}
