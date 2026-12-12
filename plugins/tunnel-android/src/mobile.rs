use serde::de::DeserializeOwned;
use tauri::{
    plugin::{PluginApi, PluginHandle},
    AppHandle, Runtime,
};

use crate::models::*;

#[derive(Default, serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct EmptyRequest {}

#[cfg(target_os = "ios")]
tauri::ios_plugin_binding!(init_plugin_tunnel_android);

// initializes the Kotlin or Swift plugin classes
pub fn init<R: Runtime, C: DeserializeOwned>(
    _app: &AppHandle<R>,
    api: PluginApi<R, C>,
) -> crate::Result<TunnelAndroid<R>> {
    #[cfg(target_os = "android")]
    let handle = api.register_android_plugin("ru.nelomai.tunnel", "TunnelPlugin")?;
    #[cfg(target_os = "ios")]
    let handle = api.register_ios_plugin(init_plugin_tunnel_android)?;
    Ok(TunnelAndroid(handle))
}

/// Access to the tunnel-android APIs.
pub struct TunnelAndroid<R: Runtime>(PluginHandle<R>);

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct CancelOwnedPolicy {
    operation_id: String,
}

impl<R: Runtime> TunnelAndroid<R> {
    pub async fn kill_switch_status(&self) -> crate::Result<KillSwitchStatusResponse> {
        self.run_mobile_plugin_async("killSwitchStatus", EmptyRequest {})
            .await
            .map_err(Into::into)
    }
    pub async fn set_kill_switch_preference(
        &self,
        request: KillSwitchPreferenceRequest,
    ) -> crate::Result<KillSwitchStatusResponse> {
        self.run_mobile_plugin_async("setKillSwitchPreference", request)
            .await
            .map_err(Into::into)
    }
    pub async fn retry_protected_connection(&self) -> crate::Result<()> {
        self.run_mobile_plugin_async("retryProtectedConnection", EmptyRequest {})
            .await
            .map_err(Into::into)
    }

    pub async fn apply_owned_redundant_policy_async(
        &self,
        mut request: OwnedRedundantPolicyCommand,
    ) -> crate::Result<OwnedRedundantPolicyResponse> {
        static NEXT_POLICY_OPERATION: std::sync::atomic::AtomicU64 =
            std::sync::atomic::AtomicU64::new(0);
        let sequence = NEXT_POLICY_OPERATION.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let epoch = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        request.operation_id = format!("policy-{epoch}-{sequence}");
        let handle = self.0.clone();
        let cancellation_handle = handle.clone();
        let operation_id = request.operation_id.clone();
        let reply = crate::reply_guard::await_plugin_reply_with_cancel(
            async move {
                handle
                    .run_mobile_plugin_async("applyOwnedRedundantPolicy", request)
                    .await
            },
            move || {
                tauri::async_runtime::spawn(async move {
                    // Both JNI replies keep their receivers through cancellation.
                    let _ = cancellation_handle
                        .run_mobile_plugin_async::<()>(
                            "cancelOwnedRedundantPolicy",
                            CancelOwnedPolicy { operation_id },
                        )
                        .await;
                });
            },
        )
        .await;
        reply.map_err(Into::into)
    }

    async fn run_mobile_plugin_async<T: DeserializeOwned + 'static>(
        &self,
        command: &'static str,
        payload: impl serde::Serialize + Send + 'static,
    ) -> std::result::Result<T, tauri::plugin::mobile::PluginInvokeError> {
        let handle = self.0.clone();
        crate::reply_guard::await_plugin_reply(async move {
            handle.run_mobile_plugin_async(command, payload).await
        })
        .await
    }

    pub async fn probe_async(&self) -> crate::Result<ProbeResponse> {
        self.run_mobile_plugin_async("probe", ProbeRequest::default())
            .await
            .map_err(Into::into)
    }

    pub fn probe(&self) -> crate::Result<ProbeResponse> {
        self.0
            .run_mobile_plugin("probe", ProbeRequest::default())
            .map_err(Into::into)
    }

    pub fn request_vpn_permission(&self) -> crate::Result<PermissionResponse> {
        self.0
            .run_mobile_plugin("requestVpnPermission", PermissionRequest::default())
            .map_err(Into::into)
    }

    pub fn installed_applications(&self) -> crate::Result<InstalledApplicationsResponse> {
        self.0
            .run_mobile_plugin(
                "installedApplications",
                InstalledApplicationsRequest::default(),
            )
            .map_err(Into::into)
    }

    pub fn resource_usage(&self) -> crate::Result<ResourceUsageResponse> {
        self.0
            .run_mobile_plugin("resourceUsage", ResourceUsageRequest::default())
            .map_err(Into::into)
    }

    pub fn clear_quick_plan(&self) -> crate::Result<()> {
        self.0
            .run_mobile_plugin::<()>("clearQuickPlan", EmptyRequest {})
            .map_err(Into::into)
    }

    #[cfg(target_os = "android")]
    pub fn clear_logout_quick_plan(&self, deadline_elapsed_ms: u64) -> crate::Result<()> {
        #[derive(serde::Serialize)]
        #[serde(rename_all = "camelCase")]
        struct Clear {
            deadline_elapsed_ms: u64,
        }
        self.0
            .run_mobile_plugin::<()>(
                "clearQuickPlan",
                Clear {
                    deadline_elapsed_ms,
                },
            )
            .map_err(Into::into)
    }

    pub async fn prepare_quick_plan(&self, request: PrepareQuickPlanRequest) -> crate::Result<()> {
        self.run_mobile_plugin_async::<()>("prepareQuickPlan", request)
            .await
            .map_err(Into::into)
    }

    pub fn update_quick_dns(&self, request: DnsServersRequest) -> crate::Result<()> {
        self.0
            .run_mobile_plugin::<()>("updateQuickDns", request)
            .map_err(Into::into)
    }

    pub async fn queue_start_failure_diagnostics_async(
        &self,
        request: StartFailureDiagnosticsRequest,
    ) -> crate::Result<()> {
        self.run_mobile_plugin_async::<()>("queueStartFailureDiagnostics", request)
            .await
            .map_err(Into::into)
    }

    pub async fn update_quick_dns_async(&self, request: DnsServersRequest) -> crate::Result<()> {
        self.run_mobile_plugin_async::<()>("updateQuickDns", request)
            .await
            .map_err(Into::into)
    }

    pub fn configure_background(&self, request: BackgroundCredentialRequest) -> crate::Result<()> {
        self.0
            .run_mobile_plugin::<()>("configureBackground", request)
            .map_err(Into::into)
    }

    pub fn rotate_background(
        &self,
        request: BackgroundCredentialMutationRequest,
    ) -> crate::Result<()> {
        self.0
            .run_mobile_plugin::<()>("rotateBackground", request)
            .map_err(Into::into)
    }

    pub fn provision_background(&self, request: BackgroundUiProvisionRequest) -> crate::Result<()> {
        self.0
            .run_mobile_plugin::<()>("provisionBackground", request)
            .map_err(Into::into)
    }

    pub async fn provision_background_async(
        &self,
        request: BackgroundUiProvisionRequest,
    ) -> crate::Result<()> {
        self.run_mobile_plugin_async::<()>("provisionBackground", request)
            .await
            .map_err(Into::into)
    }

    pub async fn background_credential_status_async(
        &self,
    ) -> crate::Result<BackgroundCredentialStatusResponse> {
        self.run_mobile_plugin_async("backgroundCredentialStatus", EmptyRequest {})
            .await
            .map_err(Into::into)
    }

    pub fn background_credential_status(
        &self,
    ) -> crate::Result<BackgroundCredentialStatusResponse> {
        self.0
            .run_mobile_plugin("backgroundCredentialStatus", EmptyRequest {})
            .map_err(Into::into)
    }

    pub fn begin_connection_intent(
        &self,
        request: BeginConnectionIntentRequest,
    ) -> crate::Result<ConnectionIntentStatusResponse> {
        self.0
            .run_mobile_plugin("beginConnectionIntent", request)
            .map_err(Into::into)
    }

    pub async fn begin_connection_intent_async(
        &self,
        request: BeginConnectionIntentRequest,
    ) -> crate::Result<ConnectionIntentStatusResponse> {
        self.run_mobile_plugin_async("beginConnectionIntent", request)
            .await
            .map_err(Into::into)
    }

    pub fn toggle_connection_intent(&self) -> crate::Result<ConnectionIntentStatusResponse> {
        self.0
            .run_mobile_plugin("toggleConnectionIntent", EmptyRequest {})
            .map_err(Into::into)
    }

    pub fn cancel_connection_intent(
        &self,
        request: CancelConnectionIntentRequest,
    ) -> crate::Result<ConnectionIntentStatusResponse> {
        self.0
            .run_mobile_plugin("cancelConnectionIntent", request)
            .map_err(Into::into)
    }

    pub fn cancel_current_connection_intent(
        &self,
    ) -> crate::Result<ConnectionIntentStatusResponse> {
        self.0
            .run_mobile_plugin("cancelCurrentConnectionIntent", EmptyRequest {})
            .map_err(Into::into)
    }

    pub fn connection_intent_status(&self) -> crate::Result<ConnectionIntentStatusResponse> {
        self.0
            .run_mobile_plugin("connectionIntentStatus", EmptyRequest {})
            .map_err(Into::into)
    }

    pub async fn connection_intent_status_async(
        &self,
    ) -> crate::Result<ConnectionIntentStatusResponse> {
        self.run_mobile_plugin_async("connectionIntentStatus", EmptyRequest {})
            .await
            .map_err(Into::into)
    }

    pub async fn release_redundant_standby(&self) -> crate::Result<ConnectionIntentStatusResponse> {
        self.0
            .run_mobile_plugin_async("releaseRedundantStandby", EmptyRequest {})
            .await
            .map_err(Into::into)
    }

    #[cfg(target_os = "android")]
    pub async fn android_lan_mode(&self, automatic: Option<bool>) -> crate::Result<bool> {
        #[derive(serde::Serialize)]
        struct LanModeRequest {
            automatic: Option<bool>,
        }

        #[derive(serde::Deserialize)]
        struct LanMode {
            automatic: bool,
        }

        let mode: LanMode = self
            .run_mobile_plugin_async("androidLanMode", LanModeRequest { automatic })
            .await?;
        Ok(mode.automatic)
    }

    pub async fn set_reserve_preference(
        &self,
        enabled: bool,
    ) -> crate::Result<ConnectionIntentStatusResponse> {
        self.0
            .run_mobile_plugin_async("setReservePreference", ReservePreferenceRequest { enabled })
            .await
            .map_err(Into::into)
    }

    pub fn clear_background(&self) -> crate::Result<()> {
        self.0
            .run_mobile_plugin::<()>("clearBackground", EmptyRequest {})
            .map_err(Into::into)
    }

    pub fn begin_background_logout(&self) -> crate::Result<BackgroundLogoutOwnershipResponse> {
        self.0
            .run_mobile_plugin("beginBackgroundLogout", EmptyRequest {})
            .map_err(Into::into)
    }

    pub async fn prepare_owner_revocation(
        &self,
        request: BackgroundOwnerLogoutRequest,
    ) -> crate::Result<BackgroundLogoutOwnershipResponse> {
        self.run_mobile_plugin_async("beginBackgroundLogout", request)
            .await
            .map_err(Into::into)
    }

    pub async fn recover_background_session(
        &self,
        request: BackgroundSessionRecoveryRequest,
    ) -> crate::Result<BackgroundSessionRecoveryResponse> {
        self.run_mobile_plugin_async("recoverBackgroundSession", request)
            .await
            .map_err(Into::into)
    }

    pub fn take_quick_state_change(&self) -> crate::Result<QuickStateChangeResponse> {
        self.0
            .run_mobile_plugin::<QuickStateChangeResponse>("takeQuickStateChange", EmptyRequest {})
            .map_err(Into::into)
    }

    pub fn acknowledge_quick_state_change(&self, revision: u64) -> crate::Result<()> {
        self.0
            .run_mobile_plugin::<()>(
                "acknowledgeQuickStateChange",
                QuickStateChangeAcknowledgeRequest { revision },
            )
            .map_err(Into::into)
    }

    pub fn start_tunnel(
        &self,
        request: StartTunnelRequest,
    ) -> crate::Result<TunnelOperationResponse> {
        self.0
            .run_mobile_plugin("startTunnel", request)
            .map_err(Into::into)
    }

    pub fn stop_tunnel(&self) -> crate::Result<TunnelOperationResponse> {
        self.0
            .run_mobile_plugin(
                "stopTunnel",
                StopTunnelRequest {
                    api_version: TUNNEL_API_VERSION,
                    legacy_only: false,
                    failed_start_operation_id: None,
                },
            )
            .map_err(Into::into)
    }

    pub async fn stop_tunnel_async(&self) -> crate::Result<TunnelOperationResponse> {
        self.stop_tunnel_with_scope(false, None).await
    }

    pub async fn stop_unowned_tunnel_async(&self) -> crate::Result<TunnelOperationResponse> {
        self.stop_tunnel_with_scope(true, None).await
    }

    pub async fn stop_failed_start_tunnel_async(
        &self,
        operation_id: &str,
    ) -> crate::Result<TunnelOperationResponse> {
        self.stop_tunnel_with_scope(true, Some(operation_id.to_owned()))
            .await
    }

    async fn stop_tunnel_with_scope(
        &self,
        legacy_only: bool,
        failed_start_operation_id: Option<String>,
    ) -> crate::Result<TunnelOperationResponse> {
        self.run_mobile_plugin_async(
            "stopTunnel",
            StopTunnelRequest {
                api_version: TUNNEL_API_VERSION,
                legacy_only,
                failed_start_operation_id,
            },
        )
        .await
        .map_err(Into::into)
    }

    pub fn tunnel_status(&self) -> crate::Result<TunnelOperationResponse> {
        self.0
            .run_mobile_plugin(
                "tunnelStatus",
                TunnelStatusRequest {
                    api_version: TUNNEL_API_VERSION,
                },
            )
            .map_err(Into::into)
    }

    pub async fn tunnel_status_async(&self) -> crate::Result<TunnelOperationResponse> {
        self.run_mobile_plugin_async(
            "tunnelStatus",
            TunnelStatusRequest {
                api_version: TUNNEL_API_VERSION,
            },
        )
        .await
        .map_err(Into::into)
    }

    pub async fn tunnel_metrics_async(&self, probe: bool) -> crate::Result<TunnelMetricsResponse> {
        self.run_mobile_plugin_async(
            "tunnelMetrics",
            TunnelMetricsRequest {
                api_version: TUNNEL_API_VERSION,
                probe,
            },
        )
        .await
        .map_err(Into::into)
    }

    pub async fn tunnel_rebind_udp_async(&self) -> crate::Result<TunnelOperationResponse> {
        self.run_mobile_plugin_async(
            "tunnelRebindUdp",
            TunnelStatusRequest {
                api_version: TUNNEL_API_VERSION,
            },
        )
        .await
        .map_err(Into::into)
    }
}
