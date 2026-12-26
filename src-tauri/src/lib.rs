#[cfg(target_os = "android")]
mod android_runtime;
#[cfg(target_os = "android")]
mod android_update_ui;
#[cfg(desktop)]
mod automatic_diagnostics;
mod commands;
#[cfg(not(target_os = "android"))]
mod connection_intent;
mod connection_metrics;
#[cfg(desktop)]
pub mod container;
#[cfg(desktop)]
mod desktop;
mod diagnostics;
#[cfg(any(target_os = "linux", all(test, target_os = "macos")))]
mod linux_stable_probe;
#[cfg(target_os = "macos")]
mod macos_identity;
#[cfg(target_os = "macos")]
mod macos_installation;
#[cfg(target_os = "macos")]
mod macos_launch;
#[cfg(any(target_os = "macos", test))]
mod macos_power;
#[cfg(target_os = "macos")]
mod macos_storage;
#[cfg(desktop)]
mod network_incidents;
#[cfg(target_os = "android")]
mod owner_runtime;
mod platform;
mod preferences;
mod resource_usage;
#[cfg(desktop)]
pub mod runtime;
mod runtime_control;
mod runtime_startup;
#[cfg(desktop)]
mod support_diagnostics;
#[cfg(desktop)]
mod tray_update;
#[path = "updates_remote.rs"]
mod updates;

use nelomai_client_api::ClientApi;
use nelomai_client_application::{ApplicationError, ClientApplication};
#[cfg(test)]
use nelomai_client_container::AuthBroker;
use nelomai_client_core::CoreLocalStop;
#[cfg(target_os = "android")]
use nelomai_client_storage::SystemSecretStore;
use nelomai_client_storage::{ProtectedRuntimeStore, RuntimeOperationalStore, RuntimeRecordOwner};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
#[cfg(target_os = "android")]
use tauri_plugin_tunnel_android::TunnelAndroidExt;
use tokio::sync::Mutex;

const PANEL_BASE: &str = "https://nelomai.ru";
#[cfg(windows)]
const SPLIT_TUNNEL_POLL_INTERVAL: Duration = Duration::from_secs(60);
#[cfg(not(windows))]
const SPLIT_TUNNEL_POLL_INTERVAL: Duration = Duration::from_secs(5 * 60);
const PHYSICAL_NETWORK_POLL_INTERVAL: Duration = Duration::from_secs(30);
const PENDING_STOP_RETRY_INTERVAL: Duration = Duration::from_secs(10);
const PUSH_REGISTRATION_INTERVAL: Duration = Duration::from_secs(6 * 60 * 60);
const CONNECTION_METRICS_POLL_INTERVAL: Duration = Duration::from_secs(1);
const CONNECTION_DIAGNOSTICS_INTERVAL: Duration = Duration::from_secs(60);
#[cfg(desktop)]
const AUTOMATIC_DIAGNOSTICS_POLL_INTERVAL: Duration = Duration::from_secs(10);

#[cfg(target_os = "macos")]
type RuntimeRecordBackend = macos_storage::RemoteRecord;
#[cfg(not(target_os = "macos"))]
type RuntimeRecordBackend = nelomai_client_storage::SystemSecretStore;

type NativeApplication = ClientApplication<
    ClientApi,
    RuntimeOperationalStore<ProtectedRuntimeStore<RuntimeRecordBackend>>,
    platform::PlatformTunnelController,
    diagnostics::AppDiagnostics,
>;

pub(crate) struct SplitTunnelScheduler {
    gate: Mutex<()>,
    startup_gate: Arc<Mutex<()>>,
    #[cfg(target_os = "macos")]
    startup_refresh: tokio::sync::Notify,
}

pub(crate) struct PushRegistrationScheduler {
    gate: Mutex<()>,
}

impl SplitTunnelScheduler {
    fn new() -> Self {
        Self {
            gate: Mutex::new(()),
            startup_gate: Arc::new(Mutex::new(())),
            #[cfg(target_os = "macos")]
            startup_refresh: tokio::sync::Notify::new(),
        }
    }

    #[cfg(any(not(target_os = "macos"), test))]
    pub(crate) async fn schedule_startup_sync(
        &self,
        wait_for_initial_policy: bool,
        sync: impl std::future::Future<Output = ()> + Send + 'static,
    ) {
        // Register the empty-cache startup refresh before settings reads or
        // a tunnel start can proceed. Cached starts stay independent.
        let guard = if wait_for_initial_policy {
            Some(self.startup_gate.clone().lock_owned().await)
        } else {
            None
        };
        tauri::async_runtime::spawn(async move {
            let _guard = guard;
            sync.await;
        });
    }

    pub(crate) async fn wait_for_startup_sync(&self) {
        let _guard = self.startup_gate.lock().await;
    }

    #[cfg(target_os = "macos")]
    async fn wait_for_policy_poll(&self, interval: &mut tokio::time::Interval) {
        tokio::select! {
            _ = interval.tick() => {},
            _ = self.startup_refresh.notified() => {},
        }
    }

    pub(crate) async fn synchronize(
        &self,
        application: &NativeApplication,
        force_full: bool,
    ) -> Result<nelomai_client_core::SplitTunnelSyncOutcome, ApplicationError> {
        let _guard = self.gate.lock().await;
        application
            .synchronize_split_tunnel(current_unix_time(), force_full)
            .await
    }
}

#[tokio::test]
async fn startup_policy_waits_for_the_registered_initial_sync() {
    let scheduler = SplitTunnelScheduler::new();
    let (release, complete) = tokio::sync::oneshot::channel();
    scheduler
        .schedule_startup_sync(true, async move {
            complete.await.unwrap();
        })
        .await;

    let mut waiting = Box::pin(scheduler.wait_for_startup_sync());
    tokio::select! {
        biased;
        _ = &mut waiting => panic!("initial split-tunnel sync has not completed"),
        _ = std::future::ready(()) => (),
    }
    release.send(()).unwrap();
    waiting.await;
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn bootstrap_refresh_wakes_the_regular_policy_worker_and_coalesces_repeats() {
    let scheduler = SplitTunnelScheduler::new();
    let mut interval = tokio::time::interval(SPLIT_TUNNEL_POLL_INTERVAL);
    interval.tick().await;
    scheduler.startup_refresh.notify_one();
    scheduler.startup_refresh.notify_one();
    tokio::select! {
        biased;
        _ = scheduler.wait_for_policy_poll(&mut interval) => {}
        _ = std::future::ready(()) => panic!("lost the bootstrap refresh"),
    }
    tokio::select! {
        biased;
        _ = scheduler.wait_for_policy_poll(&mut interval) => panic!("duplicate refresh"),
        _ = std::future::ready(()) => {}
    }
}

#[tokio::test]
async fn startup_policy_does_not_wait_for_a_background_cached_refresh() {
    let scheduler = SplitTunnelScheduler::new();
    let (release, complete) = tokio::sync::oneshot::channel();
    scheduler
        .schedule_startup_sync(false, async move {
            complete.await.unwrap();
        })
        .await;

    tokio::select! {
        biased;
        _ = scheduler.wait_for_startup_sync() => (),
        _ = std::future::ready(()) => panic!("cached split-tunnel read was blocked by startup sync"),
    }
    release.send(()).unwrap();
}

impl PushRegistrationScheduler {
    fn new() -> Self {
        Self {
            gate: Mutex::new(()),
        }
    }

    pub(crate) async fn synchronize(
        &self,
        app: &tauri::AppHandle,
        application: &NativeApplication,
    ) {
        let _guard = self.gate.lock().await;
        #[cfg(target_os = "android")]
        if replay_push_cleanup(app).await.is_err() {
            return;
        }
        register_android_push(app, application).await;
    }

    #[cfg(test)]
    async fn cleanup_push<F>(
        &self,
        broker: &AuthBroker,
        epoch: u64,
        disable: F,
    ) -> Result<bool, nelomai_client_container::BrokerError>
    where
        F: std::future::Future<Output = Result<(), nelomai_client_container::BrokerError>>,
    {
        let _guard = self.gate.lock().await;
        Self::cleanup_push_locked(broker, epoch, disable).await
    }

    /// Caller retains the push gate through native completion.
    #[cfg(test)]
    async fn cleanup_push_locked<F>(
        broker: &AuthBroker,
        epoch: u64,
        disable: F,
    ) -> Result<bool, nelomai_client_container::BrokerError>
    where
        F: std::future::Future<Output = Result<(), nelomai_client_container::BrokerError>>,
    {
        if !broker.push_cleanup_is_current(epoch).await? {
            return Ok(false);
        }
        // Completion owns the gate, even when the caller no longer waits. A
        // newer prepare/confirm cannot overtake an in-flight native disable.
        disable.await?;
        broker.finish_push_cleanup(epoch).await?;
        Ok(true)
    }

    pub(crate) async fn register_token(
        &self,
        app: &tauri::AppHandle,
        application: &NativeApplication,
        token: &str,
    ) -> Result<(), ApplicationError> {
        let _guard = self.gate.lock().await;
        #[cfg(target_os = "android")]
        {
            replay_push_cleanup(app).await.map_err(|_| {
                ApplicationError::Core(nelomai_client_core::CoreError::AuthRecoveryRequired)
            })?;
            let scope = application.current_access_token().await?;
            application.register_push_token(token).await?;
            check_push_scope(application, &scope).await?;
            use tauri_plugin_push_android::PushAndroidExt;
            app.push_android().confirm_async(token).await.map_err(|_| {
                ApplicationError::Core(nelomai_client_core::CoreError::AuthRecoveryRequired)
            })
        }
        #[cfg(not(target_os = "android"))]
        {
            let _ = app;
            application.register_push_token(token).await
        }
    }

    pub(crate) async fn logout<F>(&self, owner_logout: F) -> Result<(), ApplicationError>
    where
        F: std::future::Future<Output = Result<(), ApplicationError>>,
    {
        // Never acquire the registration gate before owner cancellation.
        owner_logout.await
    }
}

fn current_unix_time() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs().min(i64::MAX as u64) as i64)
        .unwrap_or_default()
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    #[cfg(target_os = "android")]
    run_product(owner_runtime::setup_android);
    #[cfg(desktop)]
    container::run();
}

pub(crate) fn run_product(
    setup: impl FnOnce(&mut tauri::App) -> Result<(), Box<dyn std::error::Error>> + Send + 'static,
) {
    let builder = tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_push_android::init())
        .plugin(tauri_plugin_tunnel_android::init())
        .plugin(tauri_plugin_updater_android::init());
    #[cfg(desktop)]
    let builder = builder
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_dialog::init())
        .manage(support_diagnostics::SupportReportState::default());
    #[cfg(target_os = "macos")]
    let builder = builder
        .menu(desktop::macos_runtime_menu)
        .on_menu_event(|app, event| {
            if event.id().as_ref() == desktop::MACOS_QUIT_ID {
                desktop::quit_application(app.clone());
            }
        });
    let builder = builder.setup(setup);

    let app = builder
        .invoke_handler(tauri::generate_handler![
            commands::app_state,
            commands::app_preferences,
            commands::app_killswitch,
            commands::app_set_killswitch,
            commands::app_kill_switch_status,
            commands::app_set_kill_switch_preference,
            commands::app_stop_protection,
            commands::app_retry_protected_connection,
            commands::app_set_close_to_tray,
            commands::app_set_dns_provider,
            commands::app_set_tic_egress_mode,
            commands::app_android_lan_mode,
            commands::app_set_use_reserve_connection,
            commands::app_login,
            commands::app_bootstrap,
            commands::app_peer_options,
            commands::app_bind_peer,
            commands::app_unbind_peer,
            commands::app_refresh_probes,
            commands::app_prepare_tunnel,
            commands::app_windows_defender_status,
            commands::app_windows_defender_repair,
            commands::app_queue_start_failure_diagnostics,
            commands::app_start,
            commands::app_start_saved_stray,
            commands::app_stop,
            commands::app_wake_connection_intent,
            commands::app_saved_stray,
            commands::app_pin_stray,
            commands::app_unpin_stray,
            commands::app_send_diagnostics,
            #[cfg(desktop)]
            support_diagnostics::app_collect_support_diagnostics,
            #[cfg(desktop)]
            support_diagnostics::app_save_support_diagnostics,
            #[cfg(desktop)]
            support_diagnostics::app_send_support_diagnostics,
            commands::app_record_startup_stage,
            commands::app_release_history,
            commands::app_update_status,
            commands::app_update_refresh,
            commands::app_update_set_automatic,
            commands::app_update_install,
            commands::app_update_restart,
            commands::app_update_check,
            commands::app_update_confirm,
            commands::app_update_defer,
            commands::app_update_presented,
            commands::app_runtime_switch_status,
            commands::app_runtime_switch_request,
            commands::app_runtime_switch_cancel,
            commands::runtime_status,
            commands::runtime_select,
            commands::runtime_restart,
            commands::app_split_tunnel_state,
            commands::app_split_tunnel_installed_applications,
            commands::app_split_tunnel_save,
            commands::app_split_tunnel_refresh,
            commands::app_split_tunnel_add_address_rule,
            commands::app_split_tunnel_remove_address_rule,
            commands::app_notifications,
            commands::app_notification_read,
            commands::app_notifications_read_all,
            commands::app_register_push_token,
            commands::app_logout,
        ])
        .on_window_event(|_window, _event| {
            #[cfg(desktop)]
            if let tauri::WindowEvent::CloseRequested { api, .. } = _event {
                use tauri::Manager;

                let preferences = _window.state::<Arc<preferences::AppPreferenceStore>>();
                api.prevent_close();
                desktop::close_runtime_window(
                    preferences.get().close_to_tray,
                    || desktop::hide_window(_window),
                    || desktop::quit_application(_window.app_handle().clone()),
                );
            }
        })
        .build({
            let mut context = app_context();
            context
                .config_mut()
                .app
                .windows
                .push(tauri::utils::config::WindowConfig {
                    title: "Nelomai".into(),
                    width: 800.0,
                    height: 600.0,
                    // A menu-bar action can leave the visible runtime inactive.
                    // Deliver the next click to the control it was aimed at.
                    accept_first_mouse: cfg!(target_os = "macos"),
                    ..Default::default()
                });
            context
        })
        .expect("error while building tauri application");

    app.run(|_app, _event| {
        #[cfg(windows)]
        if let tauri::RunEvent::Ready = &_event {
            use tauri::Manager;
            let handle = _app.clone();
            tauri::async_runtime::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                if let Some(window) = handle.get_webview_window("main") {
                    desktop::check_windows_browser(&window, false);
                } else {
                    desktop::rebuild_window(&handle, true);
                }
            });
        }
        #[cfg(windows)]
        if let tauri::RunEvent::ExitRequested {
            code: None, api, ..
        } = &_event
        {
            use tauri::Manager;
            // Last window lost. Explicit Quit and runtime replacement supply a code.
            if _app.get_webview_window("main").is_none() && desktop::rebuild_window(_app, true) {
                api.prevent_exit();
            }
        }
        #[cfg(target_os = "macos")]
        if let tauri::RunEvent::Ready = _event {
            macos_identity::install_icon(objc2::MainThreadMarker::new().expect("app main thread"));
        }
        #[cfg(target_os = "macos")]
        if let tauri::RunEvent::Reopen { .. } = _event {
            desktop::show_window(_app);
        }
    });
}

pub(crate) fn app_context() -> tauri::Context<tauri::Wry> {
    let context = tauri::generate_context!();
    #[cfg(windows)]
    {
        // NSIS uses this identifier for shortcuts. Both common and runtime must
        // register it before Tauri creates windows, regardless of executable path.
        let app_id: Vec<u16> = context
            .config()
            .identifier
            .encode_utf16()
            .chain(Some(0))
            .collect();
        let result = unsafe {
            windows_sys::Win32::UI::Shell::SetCurrentProcessExplicitAppUserModelID(app_id.as_ptr())
        };
        if result < 0 {
            // Shell grouping is noncritical: never block VPN startup on its failure.
            nelomai_client_container::startup_diagnostics::error(
                "windows.taskbar_identity",
                &std::io::Error::other(format!("AppUserModelID registration failed: {result:#x}")),
            );
        }
    }
    context
}

#[cfg(all(test, windows))]
#[test]
fn app_context_registers_taskbar_identity_matching_installer_shortcuts() {
    use windows_sys::Win32::{
        System::Com::CoTaskMemFree, UI::Shell::GetCurrentProcessExplicitAppUserModelID,
    };
    // Both common and runtime consume this context before Tauri creates windows.
    // Reading the native process property catches a missing registration, not
    // merely a changed string constant or a config-to-config comparison.
    let context = app_context();
    let mut value = std::ptr::null_mut();
    let result = unsafe { GetCurrentProcessExplicitAppUserModelID(&mut value) };
    assert_eq!(result, 0, "the process has no explicit taskbar identity");
    assert!(!value.is_null());
    let actual = unsafe {
        let mut len = 0;
        while *value.add(len) != 0 {
            len += 1;
        }
        let result = String::from_utf16_lossy(std::slice::from_raw_parts(value, len));
        CoTaskMemFree(value.cast());
        result
    };
    assert_eq!(actual, context.config().identifier);
}

#[cfg(desktop)]
fn start_automatic_diagnostics_scheduler(
    app: tauri::AppHandle,
    application: Arc<NativeApplication>,
    tunnel: Arc<platform::PlatformTunnelController>,
    diagnostics: Arc<diagnostics::AppDiagnostics>,
) {
    use nelomai_client_tunnel::TunnelController;

    tauri::async_runtime::spawn(async move {
        let mut interval = tokio::time::interval(AUTOMATIC_DIAGNOSTICS_POLL_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            // A Stop arriving during rate limiting consumes its notification.
            // Wake again at the saved deadline without changing the observation tick.
            let delay = diagnostics
                .automatic_upload_delay(current_unix_time())
                .filter(|delay| *delay <= AUTOMATIC_DIAGNOSTICS_POLL_INTERVAL);
            let upload_only = tokio::select! {
                _ = interval.tick() => false,
                _ = diagnostics.stop_report_ready.notified() => true,
                _ = tokio::time::sleep(delay.unwrap_or_default()), if delay.is_some() => true,
            };
            if upload_only {
                #[cfg(target_os = "macos")]
                diagnostics.flush_deferred_stop().await;
                upload_automatic_diagnostics_once(&application, &diagnostics, &tunnel).await;
                continue;
            }
            let Ok(revision) = diagnostics.automatic_observation_revision() else {
                continue;
            };
            let now = current_unix_time();
            let context = application.connection_metrics_context().await;
            let status = tunnel.status().await.ok();
            let (session_id, tunnel_may_be_running) = automatic_tunnel_state(
                context.as_ref().map(|context| context.session_id.as_str()),
                status,
            );
            let observation = match diagnostics.observe_automatic_poll(
                revision,
                session_id,
                tunnel_may_be_running,
                now,
            ) {
                Ok(observation) => observation,
                Err(error) => {
                    diagnostics.record_named(
                        "diagnostics.automatic_observation_failed",
                        None,
                        None,
                        Some(&error.kind().to_string()),
                    );
                    // A saturated queue still needs its oldest report written.
                    automatic_diagnostics::AutomaticObservation::default()
                }
            };
            if observation.interval_started.is_some() {
                diagnostics.begin_automatic_resource_interval(
                    &observation,
                    resource_usage::ResourceSnapshot::capture(&app),
                );
            }

            match diagnostics.pending_automatic_seal() {
                Ok(Some(seal)) => {
                    let identity_before = diagnostics::diagnostic_runtime_snapshot(&app).await;
                    let helper_log = platform::diagnostic_helper_log(&tunnel).await;
                    let resource_snapshot = resource_usage::ResourceSnapshot::capture(&app);
                    let identity_after = diagnostics::diagnostic_runtime_snapshot(&app).await;
                    match diagnostics.materialize_automatic_report_with_identity(
                        &seal,
                        resource_snapshot,
                        helper_log,
                        diagnostics::coherent_diagnostic_identity(
                            identity_before.as_ref(),
                            identity_after.as_ref(),
                        ),
                    ) {
                        Ok(true) => diagnostics.record_automatic_queue_result(&seal, None),
                        Ok(false) => {}
                        Err(error) => {
                            diagnostics.record_automatic_queue_result(&seal, Some(&error));
                            continue;
                        }
                    }
                }
                Ok(None) => {}
                Err(error) => {
                    diagnostics.record_named(
                        "diagnostics.automatic_seal_read_failed",
                        None,
                        None,
                        Some(&error.kind().to_string()),
                    );
                    continue;
                }
            }

            upload_automatic_diagnostics_once(&application, &diagnostics, &tunnel).await;
        }
    });
}

#[cfg(desktop)]
fn automatic_tunnel_state(
    session_id: Option<&str>,
    status: Option<nelomai_client_tunnel::TunnelStatus>,
) -> (Option<&str>, bool) {
    use nelomai_client_tunnel::TunnelStatus;

    match status {
        Some(TunnelStatus::Stopped | TunnelStatus::Failed) => (None, false),
        Some(TunnelStatus::Starting | TunnelStatus::Running | TunnelStatus::Stopping) => {
            (session_id, true)
        }
        None => (session_id, true),
    }
}

#[cfg(desktop)]
pub(crate) async fn upload_automatic_diagnostics_once(
    application: &NativeApplication,
    diagnostics: &diagnostics::AppDiagnostics,
    tunnel: &platform::PlatformTunnelController,
) {
    let _gate = diagnostics.upload_gate.lock().await;
    diagnostics
        .upload_until_logout(upload_automatic_diagnostics(
            application,
            diagnostics,
            tunnel,
            false,
        ))
        .await;
}

#[cfg(desktop)]
pub(crate) async fn flush_shutdown_diagnostics(
    application: &NativeApplication,
    diagnostics: &Arc<diagnostics::AppDiagnostics>,
    tunnel: &platform::PlatformTunnelController,
) {
    // Quit immediately after an explicit Stop can bypass stop_for_shutdown.
    #[cfg(target_os = "macos")]
    diagnostics.flush_deferred_stop().await;
    // The existing shutdown timeout includes any HTTP request already running.
    // Only skip spacing after success, never the persistent failure backoff.
    let _gate = diagnostics.upload_gate.lock().await;
    let latest = diagnostics.automatic_success_cooldown(current_unix_time());
    diagnostics
        .upload_until_logout(upload_automatic_diagnostics(
            application,
            diagnostics,
            tunnel,
            latest,
        ))
        .await;
}

#[cfg(desktop)]
async fn upload_automatic_diagnostics(
    application: &NativeApplication,
    diagnostics: &diagnostics::AppDiagnostics,
    tunnel: &platform::PlatformTunnelController,
    latest: bool,
) -> bool {
    let Ok(registration) = diagnostics.automatic_registration() else {
        return false;
    };
    let Ok(access) = application.current_access_token().await else {
        return false;
    };
    if diagnostics.automatic_registration().ok() != Some(registration) {
        return false;
    }
    let now = current_unix_time();
    let candidate_result = if latest {
        diagnostics.automatic_latest_upload_candidate(now)
    } else {
        diagnostics.automatic_upload_candidate(now)
    };
    let mut candidate = match candidate_result {
        Ok(Some(candidate)) => candidate,
        Ok(None) => return false,
        Err(error) => {
            diagnostics.record_named(
                "diagnostics.automatic_report_read_failed",
                None,
                None,
                Some(&error.kind().to_string()),
            );
            let _ = diagnostics.automatic_upload_failed_for(registration, now);
            return true;
        }
    };
    if let Some(section) =
        support_diagnostics::automatic_kill_switch_log(Some(tunnel), &candidate.report).await
    {
        if let Err(error) = diagnostics.retain_automatic_kill_switch_log(&mut candidate, &section) {
            diagnostics.record_named(
                "diagnostics.automatic_helper_log_write_failed",
                candidate.report.tunnel_session_id.as_deref(),
                candidate.report.report_id.as_deref(),
                Some(&error.kind().to_string()),
            );
            #[cfg(target_os = "macos")]
            if candidate.report.trigger == "tunnel_stopped" {
                // Retry from the durable queue before any HTTP dispatch.
                let _ = diagnostics.automatic_upload_failed_for(registration, now);
                return true;
            }
        }
    }
    if diagnostics.automatic_registration().ok() != Some(registration) {
        return false;
    }
    let expected_report_id = candidate.report.report_id.clone();
    diagnostics.record_named(
        "diagnostics.automatic_upload_started",
        candidate.report.tunnel_session_id.as_deref(),
        expected_report_id.as_deref(),
        None,
    );
    let upload_started = std::time::Instant::now();
    let upload_result = application
        .upload_diagnostics_for_session(&candidate.report, &access)
        .await;
    let upload_duration = upload_started.elapsed();
    match upload_result {
        Ok(response) if Some(response.report_id.as_str()) == expected_report_id.as_deref() => {
            match diagnostics.automatic_upload_succeeded(&candidate, current_unix_time()) {
                Ok(()) => diagnostics.record_timed_named(
                    "diagnostics.automatic_report_uploaded",
                    candidate.report.tunnel_session_id.as_deref(),
                    Some(&response.request_id),
                    Some(candidate.report.trigger.as_str()),
                    upload_duration,
                ),
                Err(error) => {
                    let _ =
                        diagnostics.automatic_upload_failed_for(registration, current_unix_time());
                    diagnostics.record_named(
                        "diagnostics.automatic_sent_archive_failed",
                        candidate.report.tunnel_session_id.as_deref(),
                        Some(&response.request_id),
                        Some(&error.kind().to_string()),
                    );
                }
            }
        }
        Ok(_) => {
            let _ = diagnostics.automatic_upload_failed_for(registration, current_unix_time());
            diagnostics.record_timed_named(
                "diagnostics.automatic_upload_failed",
                candidate.report.tunnel_session_id.as_deref(),
                expected_report_id.as_deref(),
                Some("invalid_diagnostics_response"),
                upload_duration,
            );
        }
        Err(error) => {
            let _ = diagnostics.automatic_upload_failed_for(registration, current_unix_time());
            diagnostics.record_timed_named(
                "diagnostics.automatic_upload_failed",
                candidate.report.tunnel_session_id.as_deref(),
                expected_report_id.as_deref(),
                Some(&automatic_upload_error_code(&error)),
                upload_duration,
            );
        }
    }
    true
}

#[cfg(desktop)]
fn automatic_upload_error_code(error: &ApplicationError) -> String {
    use nelomai_client_core::{CoreApiError, CoreError};

    fn api_code(error: &CoreApiError) -> String {
        match error {
            CoreApiError::Unauthorized => "signed_out".to_string(),
            CoreApiError::AccessExpired => "access_expired".to_string(),
            CoreApiError::Retryable => "temporary_network_error".to_string(),
            CoreApiError::Rejected { code, .. } => code.clone(),
        }
    }

    match error {
        ApplicationError::Storage => "storage_unavailable".to_string(),
        ApplicationError::RecoveryDeferred => "recovery_power_deferred".to_string(),
        ApplicationError::Clock => "clock_unavailable".to_string(),
        ApplicationError::Api(error) => api_code(error),
        ApplicationError::Core(error) => match error {
            CoreError::AuthenticationOutcomeUnknown => "authentication_outcome_unknown".to_string(),
            CoreError::AuthRecoveryRequired => "auth_recovery_required".to_string(),
            CoreError::AuthRefreshPending => "auth_refresh_pending".to_string(),
            CoreError::SignedOut => "signed_out".to_string(),
            CoreError::AccessExpired => "access_expired".to_string(),
            CoreError::UpdateRequired => "update_required".to_string(),
            CoreError::SavedConnectionUnavailable => "saved_connection_unavailable".to_string(),
            CoreError::StartCancelled => "connection_intent_cancelled".to_string(),
            CoreError::RecoveryDeferred => "recovery_power_deferred".to_string(),
            CoreError::Storage => "storage_unavailable".to_string(),
            CoreError::Api(error) => api_code(error),
            CoreError::Tunnel(code) | CoreError::SplitTunnel(code) => code.clone(),
        },
    }
}

fn start_split_tunnel_scheduler(
    application: Arc<NativeApplication>,
    scheduler: Arc<SplitTunnelScheduler>,
) {
    #[cfg(target_os = "macos")]
    use nelomai_client_core::{CoreApiError, CoreError, SplitTunnelSyncOutcome};

    tauri::async_runtime::spawn(async move {
        let mut interval = tokio::time::interval(SPLIT_TUNNEL_POLL_INTERVAL);
        interval.tick().await;
        #[cfg(target_os = "macos")]
        let mut retrying_wake_poll = false;
        #[cfg(target_os = "macos")]
        let mut retry_revision = false;
        #[cfg(target_os = "macos")]
        let mut last_panel_epoch = macos_power::panel_work_epoch();
        loop {
            #[cfg(target_os = "macos")]
            scheduler.wait_for_policy_poll(&mut interval).await;
            #[cfg(not(target_os = "macos"))]
            interval.tick().await;
            #[cfg(target_os = "macos")]
            {
                if !macos_power::check_recovery_network(&application)
                    .await
                    .allows_panel_work()
                {
                    retrying_wake_poll = true;
                    interval.reset_after(macos_power::RETRY_INTERVAL);
                    continue;
                }
                let Some(epoch) = macos_power::panel_work_epoch() else {
                    retrying_wake_poll = true;
                    interval.reset_after(macos_power::RETRY_INTERVAL);
                    continue;
                };
                if last_panel_epoch != Some(epoch) {
                    // Another scheduler can confirm the wake network before
                    // this due poll resumes. Keep the short retry in that case.
                    retrying_wake_poll = true;
                    last_panel_epoch = Some(epoch);
                }
                let Some(repair) = macos_power::local_repair_epoch() else {
                    retrying_wake_poll = true;
                    interval.reset_after(macos_power::RETRY_INTERVAL);
                    continue;
                };
                let result = match application.current_access_token().await {
                    Ok(_) => {
                        let _guard = scheduler.gate.lock().await;
                        application
                            .synchronize_split_tunnel_for_wake(
                                current_unix_time(),
                                retry_revision,
                                repair.wake_stamp(),
                                move || epoch.is_current() && repair.is_current(),
                            )
                            .await
                    }
                    Err(error) => Err(error),
                };
                retrying_wake_poll = !epoch.is_current()
                    || retrying_wake_poll
                        && matches!(
                            &result,
                            Ok(SplitTunnelSyncOutcome::CachedOffline)
                                | Err(ApplicationError::Core(
                                    CoreError::AuthRefreshPending
                                        | CoreError::Api(CoreApiError::Retryable)
                                ))
                        );
                // Only bypass the normal cadence after an offline poll
                // actually consumed a revision check.
                retry_revision = retrying_wake_poll
                    && (retry_revision
                        || matches!(result, Ok(SplitTunnelSyncOutcome::CachedOffline)));
                if retrying_wake_poll {
                    interval.reset_after(macos_power::RETRY_INTERVAL);
                }
            }
            #[cfg(not(target_os = "macos"))]
            if application.current_access_token().await.is_ok() {
                let _ = scheduler.synchronize(&application, false).await;
            }
        }
    });
}

#[cfg(target_os = "android")]
fn start_physical_network_scheduler(application: Arc<NativeApplication>) {
    tauri::async_runtime::spawn(async move {
        let mut interval = tokio::time::interval(PHYSICAL_NETWORK_POLL_INTERVAL);
        interval.tick().await;
        loop {
            interval.tick().await;
            let _ = application.poll_physical_network(current_unix_time()).await;
        }
    });
}

#[cfg(not(target_os = "android"))]
fn start_physical_network_scheduler(
    application: Arc<NativeApplication>,
    connection_intent: Arc<connection_intent::DesktopConnectionIntent>,
) {
    tauri::async_runtime::spawn(async move {
        let mut interval = tokio::time::interval(PHYSICAL_NETWORK_POLL_INTERVAL);
        interval.tick().await;
        loop {
            interval.tick().await;
            #[cfg(target_os = "macos")]
            let Some(epoch) = macos_power::local_repair_epoch() else {
                continue;
            };
            #[cfg(target_os = "macos")]
            let result = application
                .poll_physical_network_for_wake(
                    current_unix_time(),
                    epoch.wake_stamp(),
                    move || epoch.is_current(),
                )
                .await;
            #[cfg(not(target_os = "macos"))]
            let result = application.poll_physical_network(current_unix_time()).await;
            if matches!(
                result,
                Ok(nelomai_client_core::PhysicalNetworkPollOutcome::Reconnected)
            ) {
                connection_intent.wake_for_network_change().await;
            }
        }
    });
}

fn start_pending_stop_scheduler(
    application: Arc<NativeApplication>,
    #[cfg(not(target_os = "android"))] intent: Arc<connection_intent::DesktopConnectionIntent>,
) {
    tauri::async_runtime::spawn(async move {
        #[cfg(not(target_os = "android"))]
        let mut retry_step = 0;
        #[cfg(not(target_os = "android"))]
        let mut interval = PENDING_STOP_RETRY_INTERVAL;
        #[cfg(target_os = "android")]
        let interval = PENDING_STOP_RETRY_INTERVAL;
        loop {
            tokio::select! {
                _ = tokio::time::sleep(interval) => {},
                _ = application.wait_for_pending_stop() => {
                    #[cfg(not(target_os = "android"))]
                    { retry_step = 0; }
                },
            }
            #[cfg(not(target_os = "android"))]
            {
                interval = next_stop_interval(&mut retry_step, intent.retry_pending_stop().await);
            }
            #[cfg(target_os = "android")]
            let _ = application.retry_pending_stop().await;
        }
    });
}

#[cfg(not(target_os = "android"))]
fn next_stop_interval(step: &mut usize, pending: Option<Duration>) -> Duration {
    // A nonterminal reply is not a receipt. Recheck the journal via the
    // normal admission path, without keeping the lifecycle gate between tries.
    // Keep the original ten-second check as well as earlier opportunities.
    const RETRIES_MS: [u64; 4] = [500, 1500, 3000, 5000];
    match pending {
        Some(Duration::ZERO) if *step < RETRIES_MS.len() => {
            let delay = RETRIES_MS[*step];
            *step += 1;
            Duration::from_millis(delay)
        }
        Some(delay) => PENDING_STOP_RETRY_INTERVAL.max(delay),
        None => {
            *step = 0;
            PENDING_STOP_RETRY_INTERVAL
        }
    }
}

#[cfg(not(target_os = "android"))]
async fn retry_pending_stop_once<T, R, C, F>(retry: R, completed: C) -> Option<Duration>
where
    R: std::future::Future<Output = Result<Option<T>, ApplicationError>>,
    C: FnOnce(T) -> F,
    F: std::future::Future<Output = ()>,
{
    use nelomai_client_core::{CoreApiError, CoreError};
    match retry.await {
        Ok(Some(completion)) => completed(completion).await,
        Err(ApplicationError::Core(CoreError::Api(CoreApiError::Rejected {
            code,
            retry_after_seconds,
            ..
        }))) if code == "connection_release_pending" => {
            return Some(Duration::from_secs(retry_after_seconds.unwrap_or_default()));
        }
        _ => {}
    }
    None
}

#[cfg(not(target_os = "android"))]
#[derive(Default)]
struct DesktopCoordinationSchedule {
    retry_at_unix: i64,
    last_status_error: Option<&'static str>,
    pending: Option<
        tokio::task::JoinHandle<
            Result<
                Option<nelomai_client_tunnel::redundancy::protocol::Snapshot>,
                nelomai_client_application::ApplicationError,
            >,
        >,
    >,
}

#[cfg(not(target_os = "android"))]
impl Drop for DesktopCoordinationSchedule {
    fn drop(&mut self) {
        if let Some(pending) = self.pending.take() {
            pending.abort();
        }
    }
}

#[cfg(not(target_os = "android"))]
struct DesktopPairObservation {
    // Unknown status continues to block singleton repair, but grants no stop authority.
    owns_tunnel: bool,
    snapshot: Option<nelomai_client_tunnel::redundancy::protocol::Snapshot>,
}

#[cfg(not(target_os = "android"))]
async fn coordinate_desktop_redundancy<T, S, TF, SF>(
    schedule: &mut DesktopCoordinationSchedule,
    now: i64,
    allow_tick: bool,
    diagnostics: Option<(&diagnostics::AppDiagnostics, &str)>,
    tick: T,
    status: S,
) -> DesktopPairObservation
where
    T: FnOnce() -> TF,
    S: FnOnce() -> SF,
    TF: std::future::Future<
            Output = Result<
                Option<nelomai_client_tunnel::redundancy::protocol::Snapshot>,
                nelomai_client_application::ApplicationError,
            >,
        > + Send
        + 'static,
    SF: std::future::Future<
        Output = Result<
            Option<nelomai_client_tunnel::redundancy::protocol::Snapshot>,
            nelomai_client_application::ApplicationError,
        >,
    >,
{
    use nelomai_client_application::ApplicationError;
    use nelomai_client_core::{CoreApiError, CoreError};
    if allow_tick && schedule.pending.is_none() && now >= schedule.retry_at_unix {
        schedule.pending = Some(tokio::spawn(tick()));
    }
    let completed = if let Some(pending) = schedule.pending.as_mut() {
        // Poll the same task, not a fresh future on each metrics tick. Network
        // calls retain their existing API deadlines; UI polling cannot cancel
        // every slow probe/lease preparation halfway through its work.
        if let Ok(result) = tokio::time::timeout(std::time::Duration::from_secs(2), pending).await {
            schedule.pending = None;
            Some(result)
        } else {
            None
        }
    } else {
        None
    };
    // Always obtain fresh local status, even while the panel request is pending.
    let step = tokio::time::timeout(std::time::Duration::from_secs(2), status()).await;
    if let Some(result) = completed {
        // A committed local promotion can retry its role report next poll.
        // Confirmed-role member/acquire failures and server rejections keep
        // their existing backoff; Core rechecks every owner/auth/generation fence.
        let ready_role_retry = matches!(
            &result,
            Ok(Err(ApplicationError::Api(CoreApiError::Retryable)
                | ApplicationError::Core(
                    CoreError::AuthRefreshPending | CoreError::Api(CoreApiError::Retryable)
                )))
        ) && matches!(
            &step,
            Ok(Ok(Some(snapshot))) if {
                let active = usize::from(
                    snapshot.session.active == nelomai_client_tunnel::redundancy::Slot::B,
                );
                snapshot.session.phase
                    == nelomai_client_tunnel::redundancy::session::SessionPhase::Running
                    && !snapshot.session.role_confirmed
                    && snapshot.primary_ready
                    && !snapshot.cleanup_pending
                    && !snapshot.retirement_pending
                    && snapshot.session.installed[active]
                    && snapshot.session.committed[active]
                    && snapshot.leases[active].is_some()
                    && snapshot.leases[active] == snapshot.current_leases[active]
            }
        );
        let retry = match &result {
            Ok(Ok(_)) => None,
            result => Some(
                match result {
                    #[cfg(target_os = "linux")]
                    Ok(Err(ApplicationError::Core(CoreError::Tunnel(code))))
                        if matches!(
                            code.as_str(),
                            "endpoint_resolution_timeout" | "endpoint_resolution_failed"
                        ) =>
                    {
                        Some(1)
                    }
                    Ok(Err(
                        ApplicationError::Api(CoreApiError::Rejected {
                            retry_after_seconds,
                            ..
                        })
                        | ApplicationError::Core(CoreError::Api(CoreApiError::Rejected {
                            retry_after_seconds,
                            ..
                        })),
                    )) => *retry_after_seconds,
                    _ => None,
                }
                .unwrap_or(if ready_role_retry { 1 } else { 15 })
                .max(1),
            ),
        };
        if let Some(retry) = retry {
            let previous_retry_at = schedule.retry_at_unix;
            schedule.retry_at_unix = now.saturating_add(i64::try_from(retry).unwrap_or(i64::MAX));
            if previous_retry_at != schedule.retry_at_unix {
                if let Some((diagnostics, session_id)) = diagnostics {
                    let (cause, code) = match &result {
                        Ok(Err(error)) => ("tick_error", automatic_upload_error_code(error)),
                        Err(_) => ("tick_join_failure", "task_join_failed".into()),
                        Ok(Ok(_)) => unreachable!(),
                    };
                    diagnostics.record_named(
                        "desktop.redundancy.retry_scheduled",
                        Some(session_id),
                        None,
                        Some(&format!(
                            "cause={cause} code={code} scheduler_now_unix={now} retry_at_unix={} retry_delay_seconds={}",
                            schedule.retry_at_unix,
                            schedule.retry_at_unix.saturating_sub(now),
                        )),
                    );
                }
            }
        }
    }
    match step {
        Ok(Ok(snapshot)) => {
            schedule.last_status_error = None;
            DesktopPairObservation {
                owns_tunnel: snapshot.is_some(),
                snapshot,
            }
        }
        Ok(Err(error)) => {
            // Error strings may contain private native details. Record only a
            // small allowlist and emit once per change, without affecting recovery.
            let code = match &error {
                ApplicationError::Core(CoreError::Tunnel(code)) if code == "engine_not_running" => {
                    "engine_not_running"
                }
                ApplicationError::Core(CoreError::Tunnel(code))
                    if code == "service_unavailable" =>
                {
                    "service_unavailable"
                }
                _ => "status_unavailable",
            };
            if schedule.last_status_error != Some(code) {
                if let Some((diagnostics, session_id)) = diagnostics {
                    diagnostics.record_named(
                        "desktop.redundancy.status_failed",
                        Some(session_id),
                        None,
                        Some(code),
                    );
                }
                schedule.last_status_error = Some(code);
            }
            DesktopPairObservation {
                owns_tunnel: true,
                snapshot: None,
            }
        }
        Err(_) => {
            schedule.last_status_error = None;
            let previous_retry_at = schedule.retry_at_unix;
            schedule.retry_at_unix = schedule.retry_at_unix.max(now.saturating_add(15));
            if previous_retry_at != schedule.retry_at_unix {
                if let Some((diagnostics, session_id)) = diagnostics {
                    diagnostics.record_named(
                        "desktop.redundancy.retry_scheduled",
                        Some(session_id),
                        None,
                        Some(&format!(
                            "cause=status_timeout scheduler_now_unix={now} retry_at_unix={} retry_delay_seconds={}",
                            schedule.retry_at_unix,
                            schedule.retry_at_unix.saturating_sub(now),
                        )),
                    );
                }
            }
            DesktopPairObservation {
                owns_tunnel: true,
                snapshot: None,
            }
        }
    }
}

fn metrics_probe_url(
    android: bool,
    node: Option<&str>,
    request_id: Option<&str>,
) -> Option<String> {
    if android {
        // Android excludes our UID from VpnService. Measure the assigned
        // node directly, never substitute a successful panel or VPN check.
        let endpoint = tauri::Url::parse(node?).ok()?;
        return (endpoint.scheme() == "https"
            && endpoint.has_host()
            && endpoint.username().is_empty()
            && endpoint.password().is_none())
        .then(|| endpoint.to_string());
    }
    Some(match request_id {
        Some(id) => format!("{PANEL_BASE}/health?probe_id={id}"),
        None => format!("{PANEL_BASE}/health"),
    })
}

async fn measure_connection_probe(
    application: &NativeApplication,
    target: Option<&str>,
) -> Option<Result<u32, nelomai_contracts::ProbeFailureCode>> {
    Some(
        application
            .probe_connection_latency_ms(target?)
            .await
            .map(|ms| ms.ceil().clamp(1.0, u32::MAX as f64) as u32),
    )
}

fn start_connection_metrics_scheduler(
    _app: tauri::AppHandle,
    application: Arc<NativeApplication>,
    tunnel: Arc<platform::PlatformTunnelController>,
    tracker: Arc<connection_metrics::ConnectionMetricsTracker>,
    diagnostics: Arc<diagnostics::AppDiagnostics>,
) {
    use nelomai_client_tunnel::TunnelController;

    tauri::async_runtime::spawn(async move {
        let mut interval = tokio::time::interval(CONNECTION_METRICS_POLL_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut failure_recorded = false;
        let mut last_diagnostics_at: Option<std::time::Instant> = None;
        let mut last_diagnostics_session: Option<String> = None;
        let mut last_diagnostics_sample = None;
        let mut last_incident_sample = None;
        #[cfg(target_os = "macos")]
        let mut last_incident_probe_path: Option<nelomai_unix_service::MacosProbePath> = None;
        #[cfg(target_os = "macos")]
        let mut last_incident_scope = None;
        let mut probe_diagnostics = connection_metrics::ProbeDiagnostics::default();
        #[cfg(not(target_os = "android"))]
        let mut desktop_coordination = DesktopCoordinationSchedule::default();
        #[cfg(any(target_os = "macos", windows))]
        let mut stall_recovery_limiter = connection_metrics::StallRecoveryLimiter::default();
        #[cfg(target_os = "macos")]
        let mut macos_stall_recovery = MacosStallRecoveryEpisode::default();
        #[cfg(target_os = "macos")]
        let mut last_power_defer = None;
        #[cfg(windows)]
        let mut windows_service_recovery = WindowsServiceRecoveryEpisode::default();
        loop {
            interval.tick().await;
            let measurement_epoch = application.start_cancellation_epoch();
            #[cfg(target_os = "android")]
            let context = tracker.android_context(&application).await;
            #[cfg(not(target_os = "android"))]
            let context = application.connection_metrics_context().await;
            let Some(context) = context else {
                tracker.clear().await;
                failure_recorded = false;
                last_diagnostics_at = None;
                last_diagnostics_session = None;
                last_diagnostics_sample = None;
                last_incident_sample = None;
                #[cfg(target_os = "macos")]
                {
                    last_incident_probe_path = None;
                    last_incident_scope = None;
                }
                probe_diagnostics = connection_metrics::ProbeDiagnostics::default();
                #[cfg(not(target_os = "android"))]
                {
                    desktop_coordination = DesktopCoordinationSchedule::default();
                }
                #[cfg(any(target_os = "macos", windows))]
                stall_recovery_limiter.reset();
                #[cfg(target_os = "macos")]
                macos_stall_recovery.reset();
                #[cfg(windows)]
                windows_service_recovery.reset();
                continue;
            };
            #[cfg(target_os = "macos")]
            let allow_panel_work = {
                let readiness = macos_power::check_recovery_network(&application).await;
                let reason = readiness.defer_reason();
                if reason != last_power_defer {
                    diagnostics.record_named(
                        "tunnel.recovery.power_gate",
                        Some(&context.session_id),
                        None,
                        Some(reason.unwrap_or("recovery_resumed")),
                    );
                    last_power_defer = reason;
                }
                if !readiness.allows_local_repair() {
                    last_incident_sample = None;
                    last_incident_probe_path = None;
                    last_incident_scope = None;
                    last_diagnostics_sample = None;
                    continue;
                }
                readiness.allows_panel_work()
            };
            #[cfg(not(any(target_os = "macos", target_os = "android")))]
            let allow_panel_work = true;
            #[cfg(not(target_os = "android"))]
            let coordination_now = current_unix_time();
            #[cfg(not(target_os = "android"))]
            let pair_observation = coordinate_desktop_redundancy(
                &mut desktop_coordination,
                coordination_now,
                allow_panel_work,
                Some((&diagnostics, &context.session_id)),
                || {
                    let application = application.clone();
                    async move {
                        #[cfg(target_os = "macos")]
                        let Some(epoch) = macos_power::panel_work_epoch() else {
                            return Ok(None);
                        };
                        #[cfg(target_os = "macos")]
                        let wake_stamp = epoch.wake_stamp();
                        #[cfg(not(target_os = "macos"))]
                        let wake_stamp = None;
                        application
                            .desktop_redundancy_tick_guarded(
                                current_unix_time(),
                                wake_stamp,
                                move || {
                                    #[cfg(target_os = "macos")]
                                    {
                                        epoch.is_current()
                                    }
                                    #[cfg(not(target_os = "macos"))]
                                    {
                                        true
                                    }
                                },
                            )
                            .await
                    }
                },
                || application.desktop_redundancy_status(),
            )
            .await;
            #[cfg(not(target_os = "android"))]
            let pair_owns_tunnel = pair_observation.owns_tunnel;
            #[cfg(not(target_os = "android"))]
            if let Some(snapshot) = pair_observation
                .snapshot
                .filter(|snapshot| snapshot.stalled)
            {
                tauri::Manager::state::<Arc<connection_intent::DesktopConnectionIntent>>(&_app)
                    .handle_redundant_stall(snapshot)
                    .await;
            }
            #[cfg(not(any(target_os = "macos", windows, target_os = "android")))]
            let _ = pair_owns_tunnel;
            let observed = tracker.is_observed().await;
            let endpoint_route_guard =
                cfg!(windows) && context.layer == nelomai_contracts::Layer::Stray;
            let incident_sampling = cfg!(desktop);
            let new_diagnostics_session =
                last_diagnostics_session.as_deref() != Some(context.session_id.as_str());
            let diagnostics_now = std::time::Instant::now();
            let diagnostics_due = connection_diagnostics_due(
                last_diagnostics_session.as_deref(),
                &context.session_id,
                last_diagnostics_at,
                diagnostics_now,
            );
            if !connection_metrics_poll_required(
                observed,
                diagnostics_due,
                endpoint_route_guard,
                incident_sampling,
            ) {
                continue;
            }
            if new_diagnostics_session {
                last_diagnostics_sample = None;
                last_incident_sample = None;
                #[cfg(target_os = "macos")]
                {
                    last_incident_probe_path = None;
                    last_incident_scope = None;
                }
                failure_recorded = false;
                probe_diagnostics = connection_metrics::ProbeDiagnostics::default();
                #[cfg(any(target_os = "macos", windows))]
                stall_recovery_limiter.reset();
                #[cfg(target_os = "macos")]
                macos_stall_recovery.reset();
                #[cfg(windows)]
                windows_service_recovery.reset();
            }
            if diagnostics_due {
                last_diagnostics_at = Some(diagnostics_now);
                last_diagnostics_session = Some(context.session_id.clone());
            }
            #[cfg(target_os = "android")]
            let direct_target = tracker.android_target(&context).await;
            #[cfg(not(target_os = "android"))]
            let direct_target: Option<String> = None;
            #[cfg(target_os = "android")]
            let counter_key = context.android_traffic_key();
            #[cfg(not(target_os = "android"))]
            let counter_key = &context.session_id;
            let probe = observed
                && (!cfg!(target_os = "android") || direct_target.is_some())
                && tracker
                    .should_probe(counter_key, direct_target.as_deref())
                    .await;
            let collect_probe_target =
                cfg!(target_os = "macos") && context.layer == nelomai_contracts::Layer::Stray;
            #[cfg(target_os = "macos")]
            let ordinary_stray = collect_probe_target && !pair_owns_tunnel;
            #[cfg(target_os = "macos")]
            let Some(repair_epoch) = macos_power::local_repair_epoch() else {
                continue;
            };
            #[cfg(target_os = "macos")]
            let Some(stall_execution) = application.macos_stall_epoch() else {
                continue;
            };
            #[cfg(target_os = "macos")]
            let recovery_scope = MacosStallScope {
                power: repair_epoch,
                execution: stall_execution,
            };
            #[cfg(target_os = "macos")]
            if ordinary_stray
                && resume_macos_stall_after_wake(
                    &_app,
                    &application,
                    &diagnostics,
                    &context.session_id,
                    recovery_scope,
                    &mut macos_stall_recovery,
                )
                .await
            {
                continue;
            }
            #[cfg(target_os = "macos")]
            let (metrics, probe_path) = if ordinary_stray {
                match tunnel.macos_probe_metrics().await {
                    Ok((metrics, path)) => (Ok(Some(metrics)), path),
                    Err(error) => (Err(error), None),
                }
            } else {
                (tunnel.metrics(collect_probe_target).await, None)
            };
            #[cfg(not(any(target_os = "macos", target_os = "android")))]
            let metrics = tunnel.metrics(collect_probe_target).await;
            // Android's direct HTTPS sample is independent of the VPN worker
            // queue. A counter timeout must neither drop it nor count as loss.
            #[cfg(target_os = "android")]
            let (metrics, probe_result) = {
                let target = direct_target.as_deref().filter(|_| probe);
                let (metrics, result) = tokio::join!(tunnel.metrics(collect_probe_target), async {
                    if observed && direct_target.is_none() && context.traffic_session_id.is_some() {
                        if let Some(hash) = tracker.active_probe_hash().await {
                            application
                                .refresh_android_probe_member(&hash, measurement_epoch)
                                .await;
                        }
                    }
                    measure_connection_probe(&application, target).await
                },);
                let current = tracker.android_context(&application).await;
                if application
                    .check_start_cancellation(measurement_epoch)
                    .is_err()
                    || current
                        .as_ref()
                        .is_none_or(|active| active.android_traffic_key() != counter_key)
                {
                    tracker.clear().await;
                    continue;
                }
                if current.as_ref() != Some(&context)
                    || tracker.android_target(&context).await != direct_target
                {
                    if let Ok(Some(sample)) = metrics {
                        tracker.record(counter_key, sample, None).await;
                    }
                    continue;
                }
                if let (Some(url), Some(sample)) = (target, result.as_ref()) {
                    tracker
                        .record_android_probe(
                            counter_key,
                            &context.session_id,
                            url,
                            sample.as_ref().ok().copied(),
                        )
                        .await;
                }
                if !matches!(&metrics, Ok(Some(_))) {
                    if let Some(sample) = result.as_ref() {
                        if probe_diagnostics.should_record(diagnostics_due, sample.is_err()) {
                            diagnostics
                                .record_android_probe_without_counters(&context.session_id, sample);
                        }
                    }
                }
                (metrics, result)
            };
            match metrics {
                Ok(Some(sample)) => {
                    #[cfg(target_os = "macos")]
                    if !recovery_scope.is_current(&application) {
                        continue;
                    }
                    failure_recorded = false;
                    #[cfg(windows)]
                    windows_service_recovery.reset();
                    #[cfg(target_os = "macos")]
                    let (sample, direct_probe_target) = {
                        let mut sample = sample;
                        let direct_probe_target = take_direct_probe_target(&mut sample);
                        (sample, direct_probe_target)
                    };
                    #[cfg(not(target_os = "macos"))]
                    let ip_packet_deltas = None;
                    #[cfg(target_os = "macos")]
                    {
                        let scope = ordinary_stray.then_some(recovery_scope);
                        if scope != last_incident_scope
                            || macos_probe_path_changed(
                                last_incident_probe_path.as_ref(),
                                probe_path.as_ref(),
                            )
                        {
                            macos_stall_recovery.reset();
                            diagnostics.restart_tunnel_ip_observation(&context.session_id);
                            last_incident_sample = None;
                            last_incident_probe_path = None;
                        }
                        last_incident_scope = scope;
                    }
                    #[cfg(target_os = "macos")]
                    let ip_packet_deltas = ordinary_stray.then(|| {
                        macos_ip_packet_deltas(
                            last_incident_probe_path.as_ref(),
                            probe_path.as_ref(),
                        )
                    });
                    let incident_observation = diagnostics.observe_tunnel_metrics(
                        &context.session_id,
                        &sample,
                        last_incident_sample.as_ref(),
                        ip_packet_deltas,
                    );
                    #[cfg(not(target_os = "macos"))]
                    let _ = incident_observation;
                    last_incident_sample = Some(sample.clone());
                    #[cfg(target_os = "macos")]
                    {
                        last_incident_probe_path = probe_path;
                    }
                    #[cfg(target_os = "macos")]
                    if ordinary_stray {
                        if let Some(observation) = incident_observation {
                            if macos_stall_recovery.should_attempt(
                                &context.session_id,
                                observation,
                                current_unix_time(),
                            ) {
                                let result = diagnose_and_recover_macos_stall(
                                    &_app,
                                    &application,
                                    diagnostics.as_ref(),
                                    &context,
                                    (direct_probe_target, last_incident_probe_path.as_ref()),
                                    &mut stall_recovery_limiter,
                                    (
                                        recovery_scope,
                                        macos_stall_recovery.allows_uncertain_recovery(),
                                    ),
                                )
                                .await;
                                let completed_at = current_unix_time();
                                let result = if result == MacosStallRecoveryResult::Verified {
                                    if recovery_scope.is_current(&application) {
                                        diagnostics.confirm_tunnel_ip_recovery(
                                            &context.session_id,
                                            completed_at,
                                        );
                                        result
                                    } else {
                                        MacosStallRecoveryResult::Retry
                                    }
                                } else {
                                    result
                                };
                                macos_stall_recovery.complete(result, completed_at);
                            }
                        }
                    } else {
                        macos_stall_recovery.reset();
                    }
                    let request_id = if probe && !cfg!(target_os = "android") {
                        probe_diagnostics.request_id(diagnostics_due)
                    } else {
                        None
                    };
                    #[cfg(not(target_os = "android"))]
                    let probe_result = if probe {
                        let url = metrics_probe_url(
                            false,
                            context.probe_url.as_deref(),
                            request_id.as_deref(),
                        );
                        measure_connection_probe(&application, url.as_deref()).await
                    } else {
                        None
                    };
                    if probe_diagnostics.should_record(
                        diagnostics_due,
                        probe_result.as_ref().is_some_and(Result::is_err),
                    ) {
                        diagnostics.record_tunnel_metrics(
                            &context.session_id,
                            &sample,
                            last_diagnostics_sample.as_ref(),
                            probe_result.as_ref(),
                            request_id.as_deref(),
                        );
                        last_diagnostics_sample = Some(sample.clone());
                    }
                    #[cfg(not(target_os = "android"))]
                    {
                        if application
                            .check_start_cancellation(measurement_epoch)
                            .is_err()
                        {
                            tracker.clear().await;
                            continue;
                        }
                        let opening_error = cfg!(windows)
                            && context.layer == nelomai_contracts::Layer::Stray
                            && !pair_owns_tunnel
                            && matches!(
                                &probe_result,
                                Some(Err(nelomai_contracts::ProbeFailureCode::NetworkError))
                            );
                        tracker
                            .record_sample(
                                &context.session_id,
                                sample,
                                probe_result.map(Result::ok),
                                opening_error,
                            )
                            .await;
                    }
                    #[cfg(target_os = "android")]
                    tracker.record(counter_key, sample, None).await;
                }
                Ok(None) => {
                    if !failure_recorded {
                        application.record_tunnel_unavailable(
                            "tunnel.metrics.unavailable",
                            "metrics_not_supported".to_string(),
                        );
                        failure_recorded = true;
                    }
                }
                Err(error) => {
                    if !failure_recorded {
                        application.record_tunnel_unavailable(
                            "tunnel.metrics.unavailable",
                            error.to_string(),
                        );
                        failure_recorded = true;
                    }
                    #[cfg(windows)]
                    {
                        let recovery_relevant = !pair_owns_tunnel
                            && should_attempt_windows_service_recovery(
                                &error,
                                windows_service_recovery.is_active(),
                            );
                        let recovery_now = current_unix_time();
                        if windows_service_recovery.should_poll(recovery_relevant, recovery_now) {
                            let first_outage = windows_service_recovery.first_outage();
                            let pending = recover_windows_service_outage(
                                application.as_ref(),
                                tunnel.as_ref(),
                                diagnostics.as_ref(),
                                &context,
                                &mut stall_recovery_limiter,
                                first_outage,
                            )
                            .await;
                            windows_service_recovery.complete(pending, recovery_now);
                        } else if !recovery_relevant {
                            windows_service_recovery.reset();
                        }
                    }
                }
            }
        }
    });
}

#[cfg(any(target_os = "macos", test))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DesktopStallClassification {
    TunnelPathFailed,
    PhysicalPathFailed,
    RecoveredBeforeProbe,
    Ambiguous,
}

#[cfg(any(target_os = "macos", test))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum MacosStallRecoveryResult {
    Complete,
    #[cfg(target_os = "macos")]
    Verified,
    Retry,
    RetryAt(i64),
    DirectProbeUnavailable,
}

#[cfg(any(target_os = "macos", test))]
#[derive(Default)]
struct MacosStallRecoveryEpisode {
    lease_id: String,
    pending: bool,
    retry_count: u8,
    direct_probe_failures: u8,
    next_attempt_at_unix: Option<i64>,
}

#[cfg(any(target_os = "macos", test))]
impl MacosStallRecoveryEpisode {
    fn should_attempt(
        &mut self,
        lease_id: &str,
        observation: diagnostics::TunnelMetricsObservation,
        now_unix: i64,
    ) -> bool {
        if self.lease_id != lease_id {
            self.reset();
            self.lease_id = lease_id.to_string();
        }
        match observation {
            diagnostics::TunnelMetricsObservation::Detected => {
                self.pending = true;
                self.retry_count = 0;
                self.direct_probe_failures = 0;
                self.next_attempt_at_unix = None;
                true
            }
            diagnostics::TunnelMetricsObservation::Recovered => {
                self.reset();
                false
            }
            diagnostics::TunnelMetricsObservation::Unchanged => {
                self.pending
                    && self
                        .next_attempt_at_unix
                        .is_none_or(|next_attempt| now_unix >= next_attempt)
            }
        }
    }

    fn allows_uncertain_recovery(&self) -> bool {
        self.direct_probe_failures > 0
    }

    fn complete(&mut self, result: MacosStallRecoveryResult, now_unix: i64) {
        match result {
            MacosStallRecoveryResult::Complete => self.reset(),
            #[cfg(target_os = "macos")]
            MacosStallRecoveryResult::Verified => self.reset(),
            MacosStallRecoveryResult::Retry | MacosStallRecoveryResult::DirectProbeUnavailable => {
                self.pending = true;
                self.retry_count = self.retry_count.saturating_add(1);
                if result == MacosStallRecoveryResult::DirectProbeUnavailable {
                    self.direct_probe_failures = self.direct_probe_failures.saturating_add(1);
                }
                let delay_seconds = match self.retry_count {
                    1 => 5,
                    2 => 15,
                    _ => 60,
                };
                self.next_attempt_at_unix = Some(now_unix.saturating_add(delay_seconds));
            }
            MacosStallRecoveryResult::RetryAt(next_attempt_at_unix) => {
                self.pending = true;
                self.next_attempt_at_unix = Some(next_attempt_at_unix);
            }
        }
    }

    fn reset(&mut self) {
        *self = Self::default();
    }
}

#[cfg(any(windows, test))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum WindowsServiceRecoveryDecision {
    Wait,
    NoAction,
    RestartLocalTunnel,
}

#[cfg(any(windows, test))]
fn is_windows_service_outage(error: &nelomai_client_tunnel::TunnelError) -> bool {
    matches!(
        error,
        nelomai_client_tunnel::TunnelError::Backend(code)
            if matches!(code.as_str(), "service_unavailable" | "service_timeout")
    )
}

#[cfg(any(windows, test))]
fn should_attempt_windows_service_recovery(
    error: &nelomai_client_tunnel::TunnelError,
    episode_active: bool,
) -> bool {
    is_windows_service_outage(error)
        || matches!(
            error,
            nelomai_client_tunnel::TunnelError::Backend(code)
                if matches!(code.as_str(), "endpoint_route_lost" | "endpoint_route_unavailable")
        )
        || episode_active
}

#[cfg(any(windows, test))]
fn classify_windows_service_recovery(
    status: Option<nelomai_client_tunnel::TunnelStatus>,
) -> WindowsServiceRecoveryDecision {
    use nelomai_client_tunnel::TunnelStatus;

    match status {
        Some(TunnelStatus::Stopped | TunnelStatus::Failed) => {
            WindowsServiceRecoveryDecision::RestartLocalTunnel
        }
        Some(TunnelStatus::Running) => WindowsServiceRecoveryDecision::NoAction,
        Some(TunnelStatus::Starting | TunnelStatus::Stopping) | None => {
            WindowsServiceRecoveryDecision::Wait
        }
    }
}

#[cfg(any(windows, test))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct WindowsLocalRestartOutcomeDecision {
    code: &'static str,
    refund_attempt: bool,
    retry_immediately: bool,
}

#[cfg(any(windows, test))]
fn classify_windows_local_restart_outcome(
    outcome: nelomai_client_core::StalledDataPlaneRecoveryOutcome,
) -> WindowsLocalRestartOutcomeDecision {
    use nelomai_client_core::StalledDataPlaneRecoveryOutcome;

    match outcome {
        StalledDataPlaneRecoveryOutcome::Busy => WindowsLocalRestartOutcomeDecision {
            code: "busy",
            refund_attempt: true,
            retry_immediately: false,
        },
        StalledDataPlaneRecoveryOutcome::Skipped => WindowsLocalRestartOutcomeDecision {
            code: "connection_changed",
            refund_attempt: true,
            retry_immediately: false,
        },
        StalledDataPlaneRecoveryOutcome::Unsupported => WindowsLocalRestartOutcomeDecision {
            code: "unsupported",
            refund_attempt: false,
            retry_immediately: false,
        },
        StalledDataPlaneRecoveryOutcome::Rebound => WindowsLocalRestartOutcomeDecision {
            code: "unexpected_rebound",
            refund_attempt: false,
            retry_immediately: false,
        },
        StalledDataPlaneRecoveryOutcome::Reconnected => WindowsLocalRestartOutcomeDecision {
            code: "reconnected",
            refund_attempt: false,
            retry_immediately: false,
        },
    }
}

#[cfg(any(windows, test))]
#[derive(Default)]
struct WindowsServiceRecoveryEpisode {
    pending: bool,
    next_poll_at_unix: Option<i64>,
}

#[cfg(any(windows, test))]
impl WindowsServiceRecoveryEpisode {
    fn is_active(&self) -> bool {
        self.pending || self.next_poll_at_unix.is_some()
    }

    fn should_poll(&self, service_outage: bool, now_unix: i64) -> bool {
        service_outage
            && (self.pending
                || self
                    .next_poll_at_unix
                    .is_none_or(|next_poll| now_unix >= next_poll))
    }

    fn first_outage(&self) -> bool {
        !self.pending && self.next_poll_at_unix.is_none()
    }

    fn complete(&mut self, pending: bool, now_unix: i64) {
        self.pending = pending;
        self.next_poll_at_unix = (!pending).then(|| now_unix.saturating_add(10));
    }

    fn reset(&mut self) {
        *self = Self::default();
    }
}

#[cfg(windows)]
async fn recover_windows_service_outage(
    application: &NativeApplication,
    tunnel: &platform::PlatformTunnelController,
    diagnostics: &diagnostics::AppDiagnostics,
    context: &nelomai_client_core::ConnectionMetricsContext,
    limiter: &mut connection_metrics::StallRecoveryLimiter,
    first_failure: bool,
) -> bool {
    use nelomai_client_core::{StalledDataPlaneRecovery, StalledDataPlaneRecoveryOutcome};
    use nelomai_client_tunnel::TunnelController;

    let status = match tunnel.status().await {
        Ok(status) => Some(status),
        Err(error) => {
            if first_failure {
                diagnostics.record_named(
                    "windows.service.recovery_waiting",
                    Some(&context.session_id),
                    None,
                    Some(&error.to_string()),
                );
            }
            None
        }
    };
    match classify_windows_service_recovery(status) {
        WindowsServiceRecoveryDecision::Wait => true,
        WindowsServiceRecoveryDecision::NoAction => {
            if first_failure {
                diagnostics.record_named(
                    "windows.service.status_running_after_metrics_failure",
                    Some(&context.session_id),
                    None,
                    None,
                );
            }
            false
        }
        WindowsServiceRecoveryDecision::RestartLocalTunnel => {
            let attempt_unix = current_unix_time();
            if !limiter.begin_attempt(&context.session_id, attempt_unix) {
                diagnostics.record_named(
                    "windows.service.local_restart_skipped",
                    Some(&context.session_id),
                    None,
                    Some("rate_limited"),
                );
                return false;
            }
            match application
                .recover_stalled_data_plane(
                    &context.session_id,
                    StalledDataPlaneRecovery::RestartLocalTunnel,
                )
                .await
            {
                Ok(StalledDataPlaneRecoveryOutcome::Reconnected) => {
                    diagnostics.record_named(
                        "windows.service.local_tunnel_restarted",
                        Some(&context.session_id),
                        None,
                        None,
                    );
                    false
                }
                Ok(outcome) => {
                    let decision = classify_windows_local_restart_outcome(outcome);
                    if decision.refund_attempt {
                        limiter.cancel_attempt(&context.session_id, attempt_unix);
                    }
                    diagnostics.record_named(
                        "windows.service.local_restart_skipped",
                        Some(&context.session_id),
                        None,
                        Some(decision.code),
                    );
                    decision.retry_immediately
                }
                Err(error) => {
                    diagnostics.record_named(
                        "windows.service.local_restart_failed",
                        Some(&context.session_id),
                        None,
                        Some(&error.to_string()),
                    );
                    true
                }
            }
        }
    }
}

#[cfg(any(target_os = "macos", test))]
fn classify_desktop_stall_probe(
    tunnel_probe_succeeded: bool,
    direct_probe_succeeded: Option<bool>,
) -> DesktopStallClassification {
    if tunnel_probe_succeeded {
        return DesktopStallClassification::RecoveredBeforeProbe;
    }
    match direct_probe_succeeded {
        Some(true) => DesktopStallClassification::TunnelPathFailed,
        Some(false) => DesktopStallClassification::PhysicalPathFailed,
        None => DesktopStallClassification::Ambiguous,
    }
}

#[cfg(any(target_os = "macos", test))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum MacosStallProbeAction {
    Complete,
    RetryProbe,
    Recover,
}

#[cfg(any(target_os = "macos", test))]
fn classify_macos_stall_recovery(
    classification: DesktopStallClassification,
    allow_uncertain_recovery: bool,
) -> MacosStallProbeAction {
    match classification {
        DesktopStallClassification::RecoveredBeforeProbe => MacosStallProbeAction::Complete,
        DesktopStallClassification::TunnelPathFailed => MacosStallProbeAction::Recover,
        DesktopStallClassification::PhysicalPathFailed | DesktopStallClassification::Ambiguous
            if allow_uncertain_recovery =>
        {
            MacosStallProbeAction::Recover
        }
        DesktopStallClassification::PhysicalPathFailed | DesktopStallClassification::Ambiguous => {
            MacosStallProbeAction::RetryProbe
        }
    }
}

#[cfg(target_os = "macos")]
fn take_direct_probe_target(
    sample: &mut nelomai_client_tunnel::TunnelMetrics,
) -> Option<std::net::IpAddr> {
    sample.probe_target.take()?.parse().ok()
}

#[cfg(target_os = "macos")]
async fn probe_macos_tunnel_health(interface: &str, primary_url: tauri::Url) -> MacosTunnelCheck {
    let backup = nelomai_client_api::panel_backup_url(&primary_url);
    let primary = probe_macos_health_endpoint(interface, primary_url);
    let Some(backup) = backup else {
        return combine_macos_endpoint_checks(primary.await, MacosHealthEndpointCheck::Unavailable);
    };
    let backup = probe_macos_health_endpoint(interface, backup);
    tokio::pin!(primary, backup);
    let (first, other) = tokio::select! {
        result = &mut primary => (result, backup.as_mut()),
        result = &mut backup => (result, primary.as_mut()),
    };
    if first == MacosHealthEndpointCheck::Https {
        return MacosTunnelCheck::Responsive;
    }
    combine_macos_endpoint_checks(first, other.await)
}

#[cfg(target_os = "macos")]
#[derive(Clone, Copy, PartialEq, Eq)]
enum MacosHealthEndpointCheck {
    Https,
    Tcp,
    NoReply,
    Unavailable,
}

#[cfg(target_os = "macos")]
fn combine_macos_endpoint_checks(
    first: MacosHealthEndpointCheck,
    second: MacosHealthEndpointCheck,
) -> MacosTunnelCheck {
    use MacosHealthEndpointCheck::*;
    match (first, second) {
        (Https, _) | (_, Https) => MacosTunnelCheck::Responsive,
        (Tcp, _) | (_, Tcp) => MacosTunnelCheck::Inconclusive,
        (NoReply, _) | (_, NoReply) => MacosTunnelCheck::NoReply,
        (Unavailable, Unavailable) => MacosTunnelCheck::Inconclusive,
    }
}

#[cfg(target_os = "macos")]
async fn probe_macos_health_endpoint(interface: &str, url: tauri::Url) -> MacosHealthEndpointCheck {
    use std::net::SocketAddr;

    let Some(port) = url.port_or_known_default() else {
        return MacosHealthEndpointCheck::Unavailable;
    };
    let mut client = nelomai_client_api::panel_http_client_builder()
        .interface(interface)
        .no_proxy()
        .connect_timeout(Duration::from_secs(2))
        .timeout(Duration::from_secs(3));
    let addresses = if let Some(host) = url.domain() {
        // Allow the panel resolver's own one-second fallback deadline to
        // elapse before bounding an unexpected DNS stall here.
        let Ok(Ok(mut addresses)) = tokio::time::timeout(
            Duration::from_secs(2),
            nelomai_client_api::resolve_panel_addresses(host),
        )
        .await
        else {
            return MacosHealthEndpointCheck::Unavailable;
        };
        if addresses.is_empty() {
            return MacosHealthEndpointCheck::Unavailable;
        }
        for address in &mut addresses {
            address.set_port(port);
        }
        client = client.resolve_to_addrs(host, &addresses);
        addresses
    } else {
        let Some(ip) = url.host_str().and_then(|host| {
            host.trim_matches(['[', ']'])
                .parse::<std::net::IpAddr>()
                .ok()
        }) else {
            return MacosHealthEndpointCheck::Unavailable;
        };
        vec![SocketAddr::new(ip, port)]
    };
    let Ok(client) = client.build() else {
        return MacosHealthEndpointCheck::Unavailable;
    };
    match client.get(url).send().await {
        Ok(_) => MacosHealthEndpointCheck::Https,
        // The HTTP connector also times the TLS handshake. Confirm a lack
        // of TCP replies separately before using it as a reason to repair.
        Err(error) if error.is_connect() || error.is_timeout() => {
            match verify_macos_tcp_reply(interface, addresses).await {
                MacosHealthEndpointCheck::NoReply if !error.is_timeout() => {
                    MacosHealthEndpointCheck::Unavailable
                }
                check => check,
            }
        }
        Err(_) => MacosHealthEndpointCheck::Unavailable,
    }
}

#[cfg(target_os = "macos")]
async fn verify_macos_tcp_reply(
    interface: &str,
    addresses: Vec<std::net::SocketAddr>,
) -> MacosHealthEndpointCheck {
    use std::{ffi::CString, os::fd::AsRawFd};
    use tokio::net::TcpSocket;

    let Ok(interface) = CString::new(interface) else {
        return MacosHealthEndpointCheck::Unavailable;
    };
    let index = unsafe { libc::if_nametoindex(interface.as_ptr()) };
    if index == 0 {
        return MacosHealthEndpointCheck::Unavailable;
    }
    let mut probes = tokio::task::JoinSet::new();
    for address in addresses {
        probes.spawn(async move {
            let (socket, level, option) = if address.is_ipv4() {
                (TcpSocket::new_v4()?, libc::IPPROTO_IP, libc::IP_BOUND_IF)
            } else {
                (
                    TcpSocket::new_v6()?,
                    libc::IPPROTO_IPV6,
                    libc::IPV6_BOUND_IF,
                )
            };
            if unsafe {
                libc::setsockopt(
                    socket.as_raw_fd(),
                    level,
                    option,
                    (&index as *const u32).cast(),
                    std::mem::size_of_val(&index) as libc::socklen_t,
                )
            } != 0
            {
                return Err(std::io::Error::last_os_error());
            }
            match tokio::time::timeout(Duration::from_secs(2), socket.connect(address)).await {
                Ok(result) => result.map(|_| false),
                Err(_) => Ok(true),
            }
        });
    }
    let mut timed_out = false;
    while let Some(result) = probes.join_next().await {
        match result {
            Ok(Ok(false)) => return MacosHealthEndpointCheck::Tcp,
            Ok(Err(error)) if error.kind() == std::io::ErrorKind::ConnectionRefused => {
                return MacosHealthEndpointCheck::Tcp;
            }
            Ok(Ok(true)) => timed_out = true,
            _ => {}
        }
    }
    if timed_out {
        MacosHealthEndpointCheck::NoReply
    } else {
        MacosHealthEndpointCheck::Unavailable
    }
}

#[cfg(target_os = "macos")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum MacosTunnelCheck {
    Responsive,
    NoReply,
    Inconclusive,
}

#[cfg(target_os = "macos")]
#[derive(Clone, Copy, PartialEq, Eq)]
struct MacosStallScope {
    power: macos_power::LocalRepairEpoch,
    execution: nelomai_client_core::MacosStallEpoch,
}

#[cfg(target_os = "macos")]
impl MacosStallScope {
    fn is_current(self, application: &NativeApplication) -> bool {
        self.power.is_current() && application.macos_stall_epoch_is_current(self.execution)
    }
}

#[cfg(target_os = "macos")]
fn macos_probe_path_changed(
    before: Option<&nelomai_unix_service::MacosProbePath>,
    after: Option<&nelomai_unix_service::MacosProbePath>,
) -> bool {
    match (before, after) {
        (Some(before), Some(after)) => !before.same_tunnel(after),
        (None, None) => false,
        _ => true,
    }
}

#[cfg(target_os = "macos")]
fn macos_ip_packet_deltas(
    before: Option<&nelomai_unix_service::MacosProbePath>,
    after: Option<&nelomai_unix_service::MacosProbePath>,
) -> (u64, u64) {
    match (before, after) {
        (Some(before), Some(after)) if before.same_tunnel(after) => (
            after.sent_ip_packets.saturating_sub(before.sent_ip_packets),
            after
                .received_ip_packets
                .saturating_sub(before.received_ip_packets),
        ),
        _ => (0, 0),
    }
}

#[cfg(target_os = "macos")]
fn macos_tunnel_check(
    before: &nelomai_unix_service::MacosProbePath,
    after: Option<&nelomai_unix_service::MacosProbePath>,
    probe: MacosTunnelCheck,
) -> MacosTunnelCheck {
    if after.is_some_and(|sample| before.same_tunnel(sample)) {
        probe
    } else {
        MacosTunnelCheck::Inconclusive
    }
}

#[cfg(target_os = "macos")]
async fn verify_macos_local_repair(
    app: &tauri::AppHandle,
    application: &NativeApplication,
    scope: MacosStallScope,
    expected: Option<&nelomai_unix_service::MacosProbePath>,
) -> MacosTunnelCheck {
    use tauri::Manager;

    if !scope.is_current(application) {
        return MacosTunnelCheck::Inconclusive;
    }
    let Ok(url) = tauri::Url::parse(&format!("{PANEL_BASE}/health")) else {
        return MacosTunnelCheck::Inconclusive;
    };
    let tunnel = app.state::<Arc<platform::PlatformTunnelController>>();
    let Ok((_, Some(before))) = tunnel.macos_probe_metrics().await else {
        return MacosTunnelCheck::Inconclusive;
    };
    if !scope.is_current(application) || expected.is_some_and(|path| !path.same_tunnel(&before)) {
        return MacosTunnelCheck::Inconclusive;
    }
    let probe = probe_macos_tunnel_health(&before.interface, url).await;
    let after = tunnel
        .macos_probe_metrics()
        .await
        .ok()
        .and_then(|(_, path)| path);
    if !scope.is_current(application) {
        return MacosTunnelCheck::Inconclusive;
    }
    macos_tunnel_check(&before, after.as_ref(), probe)
}

#[cfg(target_os = "macos")]
async fn resume_macos_stall_after_wake(
    app: &tauri::AppHandle,
    application: &Arc<NativeApplication>,
    diagnostics: &diagnostics::AppDiagnostics,
    lease_id: &str,
    scope: MacosStallScope,
    episode: &mut MacosStallRecoveryEpisode,
) -> bool {
    use nelomai_client_core::StalledDataPlaneRestartOutcome;
    use tauri::Manager;

    let guarded_application = Arc::clone(application);
    let resumed = application
        .resume_stalled_data_plane_restart_guarded_for_wake(
            lease_id,
            scope.power.wake_stamp(),
            move || scope.is_current(&guarded_application),
        )
        .await;
    match resumed {
        Ok(None | Some(StalledDataPlaneRestartOutcome::Skipped)) => false,
        Ok(Some(StalledDataPlaneRestartOutcome::Busy)) => true,
        Ok(Some(StalledDataPlaneRestartOutcome::Reconnected)) => {
            if verify_macos_local_repair(app, application, scope, None).await
                == MacosTunnelCheck::Responsive
                && scope.is_current(application)
            {
                let now = current_unix_time();
                diagnostics.confirm_tunnel_ip_recovery(lease_id, now);
                episode.complete(MacosStallRecoveryResult::Verified, now);
                diagnostics.record_named(
                    "tunnel.stall.local_tunnel_restarted",
                    Some(lease_id),
                    None,
                    Some("verified_after_wake"),
                );
            }
            true
        }
        Ok(Some(StalledDataPlaneRestartOutcome::Failed(error))) => {
            diagnostics.record_named(
                "tunnel.stall.local_restart_failed",
                Some(lease_id),
                None,
                Some(&error.to_string()),
            );
            app.state::<Arc<connection_intent::DesktopConnectionIntent>>()
                .handle_stall(lease_id, scope, None)
                .await;
            true
        }
        Err(error) => {
            diagnostics.record_named(
                "tunnel.stall.local_restart_resume_failed",
                Some(lease_id),
                None,
                Some(&automatic_upload_error_code(&error)),
            );
            false
        }
    }
}

#[cfg(target_os = "macos")]
async fn diagnose_and_recover_macos_stall(
    app: &tauri::AppHandle,
    application: &Arc<NativeApplication>,
    diagnostics: &diagnostics::AppDiagnostics,
    context: &nelomai_client_core::ConnectionMetricsContext,
    targets: (
        Option<std::net::IpAddr>,
        Option<&nelomai_unix_service::MacosProbePath>,
    ),
    limiter: &mut connection_metrics::StallRecoveryLimiter,
    recovery: (MacosStallScope, bool),
) -> MacosStallRecoveryResult {
    use nelomai_client_core::{StalledDataPlaneRecovery, StalledDataPlaneRecoveryOutcome};

    let (scope, allow_uncertain_recovery) = recovery;
    let (direct_probe_target, Some(observed_path)) = targets else {
        return MacosStallRecoveryResult::Retry;
    };
    if !scope.is_current(application) {
        return MacosStallRecoveryResult::Retry;
    }

    let tunnel_probe = verify_macos_local_repair(app, application, scope, Some(observed_path));
    let direct_probe = async {
        match (context.probe_url.as_deref(), direct_probe_target) {
            (Some(url), Some(resolved_ip)) => Some(
                application
                    .probe_fresh_connection_latency_ms_resolved(url, resolved_ip)
                    .await
                    .is_some(),
            ),
            _ => None,
        }
    };
    let (tunnel_check, direct_succeeded) = tokio::join!(tunnel_probe, direct_probe);
    if !scope.is_current(application) {
        return MacosStallRecoveryResult::Retry;
    }
    if tunnel_check == MacosTunnelCheck::Inconclusive {
        return MacosStallRecoveryResult::Retry;
    }
    let classification = classify_desktop_stall_probe(
        tunnel_check == MacosTunnelCheck::Responsive,
        direct_succeeded,
    );
    let classification_code = match classification {
        DesktopStallClassification::TunnelPathFailed => "tunnel_path_failed_direct_ok",
        DesktopStallClassification::PhysicalPathFailed => "physical_path_failed",
        DesktopStallClassification::RecoveredBeforeProbe => "recovered_before_probe",
        DesktopStallClassification::Ambiguous => "ambiguous",
    };
    diagnostics.record_named(
        "tunnel.stall.classified",
        Some(&context.session_id),
        None,
        Some(classification_code),
    );
    match classify_macos_stall_recovery(classification, allow_uncertain_recovery) {
        MacosStallProbeAction::Complete => return MacosStallRecoveryResult::Verified,
        MacosStallProbeAction::RetryProbe => {
            return MacosStallRecoveryResult::DirectProbeUnavailable;
        }
        MacosStallProbeAction::Recover => {
            if classification != DesktopStallClassification::TunnelPathFailed {
                diagnostics.record_named(
                    "tunnel.stall.direct_probe_fallback",
                    Some(&context.session_id),
                    None,
                    Some(classification_code),
                );
            }
        }
    }
    let mut attempt_unix = current_unix_time();
    if !limiter.begin_attempt(&context.session_id, attempt_unix) {
        diagnostics.record_named(
            "tunnel.stall.recovery_skipped",
            Some(&context.session_id),
            None,
            Some("rate_limited"),
        );
        return MacosStallRecoveryResult::RetryAt(
            limiter
                .next_attempt_at_unix(&context.session_id)
                .unwrap_or_else(|| attempt_unix.saturating_add(60)),
        );
    }

    if !scope.is_current(application) {
        limiter.cancel_attempt(&context.session_id, attempt_unix);
        return MacosStallRecoveryResult::Retry;
    }
    {
        use tauri::Manager;

        let runtime = app
            .state::<Arc<connection_intent::DesktopConnectionIntent>>()
            .inner()
            .clone();
        if let Some(result) = runtime
            .handle_stall(&context.session_id, scope, Some(observed_path))
            .await
        {
            return result;
        }
    }
    let guarded_application = Arc::clone(application);
    let rebind = application
        .recover_stalled_data_plane_guarded_for_wake(
            &context.session_id,
            StalledDataPlaneRecovery::RebindUdp,
            scope.power.wake_stamp(),
            move || scope.is_current(&guarded_application),
        )
        .await;
    match rebind {
        Ok(StalledDataPlaneRecoveryOutcome::Rebound) => {
            diagnostics.record_named(
                "tunnel.stall.udp_rebound",
                Some(&context.session_id),
                None,
                None,
            );
            tokio::time::sleep(Duration::from_secs(2)).await;
            match verify_macos_local_repair(app, application, scope, Some(observed_path)).await {
                MacosTunnelCheck::Responsive => {
                    diagnostics.record_named(
                        "tunnel.stall.recovered_after_rebind",
                        Some(&context.session_id),
                        None,
                        None,
                    );
                    return MacosStallRecoveryResult::Verified;
                }
                MacosTunnelCheck::Inconclusive => {
                    limiter.cancel_attempt(&context.session_id, attempt_unix);
                    return MacosStallRecoveryResult::Retry;
                }
                MacosTunnelCheck::NoReply => {}
            }
        }
        Ok(StalledDataPlaneRecoveryOutcome::Busy) => {
            limiter.cancel_attempt(&context.session_id, attempt_unix);
            diagnostics.record_named(
                "tunnel.stall.recovery_skipped",
                Some(&context.session_id),
                None,
                Some("connection_busy"),
            );
            return MacosStallRecoveryResult::Retry;
        }
        Ok(StalledDataPlaneRecoveryOutcome::Skipped) => {
            limiter.cancel_attempt(&context.session_id, attempt_unix);
            diagnostics.record_named(
                "tunnel.stall.recovery_skipped",
                Some(&context.session_id),
                None,
                Some("connection_changed"),
            );
            return MacosStallRecoveryResult::Complete;
        }
        Ok(StalledDataPlaneRecoveryOutcome::Unsupported) => {
            diagnostics.record_named(
                "tunnel.stall.udp_rebind_unavailable",
                Some(&context.session_id),
                None,
                None,
            );
        }
        Ok(StalledDataPlaneRecoveryOutcome::Reconnected) => {
            return MacosStallRecoveryResult::Complete;
        }
        Err(error) => diagnostics.record_named(
            "tunnel.stall.udp_rebind_failed",
            Some(&context.session_id),
            None,
            Some(&error.to_string()),
        ),
    }

    for restart_attempt in 1..=2 {
        if !scope.is_current(application) {
            limiter.cancel_attempt(&context.session_id, attempt_unix);
            return MacosStallRecoveryResult::Retry;
        }
        if restart_attempt > 1 {
            attempt_unix = current_unix_time();
            if !limiter.begin_attempt(&context.session_id, attempt_unix) {
                diagnostics.record_named(
                    "tunnel.stall.local_restart_retry_skipped",
                    Some(&context.session_id),
                    None,
                    Some("rate_limited"),
                );
                return MacosStallRecoveryResult::RetryAt(
                    limiter
                        .next_attempt_at_unix(&context.session_id)
                        .unwrap_or_else(|| attempt_unix.saturating_add(60)),
                );
            }
        }
        let guarded_application = Arc::clone(application);
        match application
            .recover_stalled_data_plane_guarded_for_wake(
                &context.session_id,
                StalledDataPlaneRecovery::RestartLocalTunnel,
                scope.power.wake_stamp(),
                move || scope.is_current(&guarded_application),
            )
            .await
        {
            Ok(StalledDataPlaneRecoveryOutcome::Reconnected) => {
                let check = verify_macos_local_repair(app, application, scope, None).await;
                if check == MacosTunnelCheck::Responsive {
                    diagnostics.record_named(
                        "tunnel.stall.local_tunnel_restarted",
                        Some(&context.session_id),
                        None,
                        Some(if restart_attempt == 1 {
                            "verified_first_attempt"
                        } else {
                            "verified_retry"
                        }),
                    );
                    return MacosStallRecoveryResult::Verified;
                }
                if check == MacosTunnelCheck::Inconclusive {
                    limiter.cancel_attempt(&context.session_id, attempt_unix);
                    return MacosStallRecoveryResult::Retry;
                }
                diagnostics.record_named(
                    "tunnel.stall.local_restart_verification_failed",
                    Some(&context.session_id),
                    None,
                    Some(if restart_attempt == 1 {
                        "first_attempt"
                    } else {
                        "retry"
                    }),
                );
            }
            Ok(StalledDataPlaneRecoveryOutcome::Busy) => {
                limiter.cancel_attempt(&context.session_id, attempt_unix);
                diagnostics.record_named(
                    "tunnel.stall.local_restart_skipped",
                    Some(&context.session_id),
                    None,
                    Some("busy"),
                );
                return MacosStallRecoveryResult::Retry;
            }
            Ok(outcome) => {
                if outcome == StalledDataPlaneRecoveryOutcome::Skipped {
                    limiter.cancel_attempt(&context.session_id, attempt_unix);
                }
                diagnostics.record_named(
                    "tunnel.stall.local_restart_skipped",
                    Some(&context.session_id),
                    None,
                    Some(match outcome {
                        StalledDataPlaneRecoveryOutcome::Skipped => "connection_changed",
                        StalledDataPlaneRecoveryOutcome::Unsupported => "unsupported",
                        StalledDataPlaneRecoveryOutcome::Rebound => "unexpected_rebound",
                        StalledDataPlaneRecoveryOutcome::Busy
                        | StalledDataPlaneRecoveryOutcome::Reconnected => unreachable!(),
                    }),
                );
                return MacosStallRecoveryResult::Complete;
            }
            Err(error) => {
                diagnostics.record_named(
                    "tunnel.stall.local_restart_failed",
                    Some(&context.session_id),
                    None,
                    Some(&error.to_string()),
                );
                return MacosStallRecoveryResult::Retry;
            }
        }
    }
    MacosStallRecoveryResult::RetryAt(
        limiter
            .next_attempt_at_unix(&context.session_id)
            .unwrap_or_else(|| current_unix_time().saturating_add(60)),
    )
}

fn start_push_registration_scheduler(
    app: tauri::AppHandle,
    application: Arc<NativeApplication>,
    scheduler: Arc<PushRegistrationScheduler>,
) {
    tauri::async_runtime::spawn(async move {
        // Replay a durable logout push marker on process startup, before any
        // new prepare. Periodic attempts also retain/retry it on native failure.
        scheduler.synchronize(&app, &application).await;
        let mut interval = tokio::time::interval(PUSH_REGISTRATION_INTERVAL);
        interval.tick().await;
        loop {
            interval.tick().await;
            scheduler.synchronize(&app, &application).await;
        }
    });
}

/// Called only while the push scheduler gate is held.
#[cfg(target_os = "android")]
async fn replay_push_cleanup(
    app: &tauri::AppHandle,
) -> Result<(), nelomai_client_container::BrokerError> {
    use tauri::Manager;
    app.state::<Arc<nelomai_client_container::ipc::PrivateRuntimeAuthClient>>()
        .owner_request(nelomai_client_container::host::HostRequestV1::PushCleanup)
        .await
        .map(|_| ())
        .map_err(|_| nelomai_client_container::BrokerError::RecoveryRequired)
}

#[cfg(target_os = "android")]
async fn check_push_scope(
    application: &NativeApplication,
    scope: &nelomai_client_api::AccessSnapshot,
) -> Result<(), ApplicationError> {
    let current = application.current_access_token().await?;
    if current.auth_epoch() != scope.auth_epoch()
        || current.family() != scope.family()
        || current.identity() != scope.identity()
    {
        return Err(ApplicationError::Core(
            nelomai_client_core::CoreError::StartCancelled,
        ));
    }
    Ok(())
}

#[cfg(target_os = "android")]
async fn register_android_push(app: &tauri::AppHandle, application: &NativeApplication) {
    use tauri_plugin_push_android::PushAndroidExt;

    let Ok(scope) = application.current_access_token().await else {
        return;
    };
    if let Ok(response) = app.push_android().prepare_async().await {
        if check_push_scope(application, &scope).await.is_err() {
            return;
        }
        if !response.permission_granted {
            let _ = application.unregister_push_token().await;
        } else if !response.token.trim().is_empty()
            && application
                .register_push_token(&response.token)
                .await
                .is_ok()
            && check_push_scope(application, &scope).await.is_ok()
        {
            let _ = app.push_android().confirm_async(&response.token).await;
        }
    }
}

#[cfg(not(target_os = "android"))]
async fn register_android_push(_app: &tauri::AppHandle, _application: &NativeApplication) {}

fn connection_diagnostics_due(
    previous_session: Option<&str>,
    current_session: &str,
    previous_attempt: Option<std::time::Instant>,
    now: std::time::Instant,
) -> bool {
    previous_session != Some(current_session)
        || previous_attempt.is_none_or(|attempt| {
            now.checked_duration_since(attempt).unwrap_or_default()
                >= CONNECTION_DIAGNOSTICS_INTERVAL
        })
}

fn connection_metrics_poll_required(
    observed: bool,
    diagnostics_due: bool,
    endpoint_route_guard: bool,
    incident_sampling: bool,
) -> bool {
    observed || diagnostics_due || endpoint_route_guard || incident_sampling
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn android_measures_only_the_configured_https_node_outside_the_vpn() {
        let url = "https://node.example/health?pool=one";
        assert_eq!(
            metrics_probe_url(true, Some(url), Some("desktop-id")).as_deref(),
            Some(url)
        );
        for missing in [
            None,
            Some("http://node.example"),
            Some("https://user@node.example"),
            Some("invalid"),
        ] {
            assert_eq!(metrics_probe_url(true, missing, None), None);
        }
        assert_eq!(
            metrics_probe_url(false, Some(url), Some("id-1")).unwrap(),
            format!("{PANEL_BASE}/health?probe_id=id-1")
        );
        assert_eq!(
            metrics_probe_url(false, None, None).unwrap(),
            format!("{PANEL_BASE}/health")
        );
    }

    #[cfg(not(target_os = "android"))]
    #[tokio::test]
    async fn pending_stop_only_accelerates_explicit_cleanup_without_a_server_deadline() {
        use nelomai_client_core::{CoreApiError, CoreError};
        let mut step = 0;
        for (retry_after_seconds, expected_ms) in [
            (None, 500),
            (None, 1500),
            (None, 3000),
            (None, 5000),
            (None, 10000),
            (Some(12), 12000),
        ] {
            let pending = ApplicationError::Core(CoreError::Api(CoreApiError::Rejected {
                code: "connection_release_pending".into(),
                message: String::new(),
                retry_after_seconds,
            }));
            let retry = retry_pending_stop_once(async { Err(pending) }, |_: ()| async {
                panic!("no completion before acknowledgment")
            })
            .await;
            let interval = next_stop_interval(&mut step, retry);
            assert_eq!(interval, Duration::from_millis(expected_ms));
        }
        let offline =
            retry_pending_stop_once(async { Err(ApplicationError::Storage) }, |_: ()| async {
                panic!("no completion on storage failure")
            })
            .await;
        assert_eq!(
            next_stop_interval(&mut step, offline),
            PENDING_STOP_RETRY_INTERVAL
        );
        assert_eq!(step, 0);
        assert_eq!(
            next_stop_interval(&mut step, None),
            PENDING_STOP_RETRY_INTERVAL
        );
    }

    #[cfg(not(target_os = "android"))]
    #[tokio::test]
    async fn desktop_coordination_reset_cancels_owned_in_flight_work() {
        let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
        let (dropped_tx, dropped_rx) = tokio::sync::oneshot::channel();
        struct OnDrop(Option<tokio::sync::oneshot::Sender<()>>);
        impl Drop for OnDrop {
            fn drop(&mut self) {
                let _ = self.0.take().unwrap().send(());
            }
        }
        let schedule = DesktopCoordinationSchedule {
            pending: Some(tokio::spawn(async move {
                let _guard = OnDrop(Some(dropped_tx));
                entered_tx.send(()).unwrap();
                std::future::pending().await
            })),
            ..Default::default()
        };
        entered_rx.await.unwrap();
        drop(schedule);
        tokio::time::timeout(std::time::Duration::from_secs(1), dropped_rx)
            .await
            .expect("context reset must not detach the old coordinator")
            .unwrap();
    }

    #[cfg(not(target_os = "android"))]
    #[tokio::test]
    async fn desktop_coordination_keeps_slow_probe_work_alive_without_duplicate_ticks() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let completed = Arc::new(AtomicBool::new(false));
        let worker = completed.clone();
        let mut schedule = DesktopCoordinationSchedule::default();
        coordinate_desktop_redundancy(
            &mut schedule,
            100,
            true,
            None,
            move || async move {
                tokio::time::sleep(std::time::Duration::from_secs(3)).await;
                worker.store(true, Ordering::SeqCst);
                Ok(None)
            },
            || async { Ok(None) },
        )
        .await;
        assert!(!completed.load(Ordering::SeqCst));
        coordinate_desktop_redundancy(
            &mut schedule,
            102,
            true,
            None,
            || async { panic!("must continue the in-flight probe, not start another") },
            || async { Ok(None) },
        )
        .await;
        assert!(
            completed.load(Ordering::SeqCst),
            "polling timeout must not cancel probe refresh"
        );
    }

    #[cfg(not(target_os = "android"))]
    #[tokio::test]
    async fn desktop_coordination_throttles_panel_errors_and_fences_legacy_repair_when_status_unknown(
    ) {
        use nelomai_client_application::ApplicationError;
        use nelomai_client_core::{CoreApiError, CoreError};
        use std::cell::Cell;
        use std::sync::atomic::{AtomicUsize, Ordering};
        let tick_calls = Arc::new(AtomicUsize::new(0));
        let status_calls = Cell::new(0);
        let mut schedule = DesktopCoordinationSchedule::default();
        assert!(
            coordinate_desktop_redundancy(
                &mut schedule,
                10,
                true,
                None,
                {
                    let calls = tick_calls.clone();
                    move || async move {
                        calls.fetch_add(1, Ordering::SeqCst);
                        Err(ApplicationError::Core(CoreError::Api(
                            CoreApiError::Rejected {
                                code: "rate_limited".into(),
                                message: "private".into(),
                                retry_after_seconds: Some(45),
                            },
                        )))
                    }
                },
                || async {
                    status_calls.set(status_calls.get() + 1);
                    Err(ApplicationError::Storage)
                }
            )
            .await
            .owns_tunnel
        );
        assert_eq!(schedule.retry_at_unix, 55);
        assert!(
            coordinate_desktop_redundancy(
                &mut schedule,
                11,
                true,
                None,
                || async { panic!("no retry before panel delay") },
                || async {
                    status_calls.set(status_calls.get() + 1);
                    Err(ApplicationError::Storage)
                }
            )
            .await
            .owns_tunnel
        );
        assert_eq!(tick_calls.load(Ordering::SeqCst), 1);
        assert_eq!(status_calls.get(), 2);
        assert!(
            !coordinate_desktop_redundancy(
                &mut schedule,
                55,
                true,
                None,
                {
                    let calls = tick_calls.clone();
                    move || async move {
                        calls.fetch_add(1, Ordering::SeqCst);
                        Ok(None)
                    }
                },
                || async { Ok(None) }
            )
            .await
            .owns_tunnel
        );
        assert_eq!(tick_calls.load(Ordering::SeqCst), 2);
    }

    #[cfg(not(target_os = "android"))]
    #[tokio::test]
    async fn desktop_coordination_retries_only_linux_endpoint_resolution_errors_after_one_second() {
        use nelomai_client_application::ApplicationError;
        use nelomai_client_core::CoreError;
        use std::sync::atomic::{AtomicUsize, Ordering};
        let resolution_retry = if cfg!(target_os = "linux") { 1 } else { 15 };
        for (error, delay) in [
            (
                CoreError::Tunnel("endpoint_resolution_timeout".into()),
                resolution_retry,
            ),
            (
                CoreError::Tunnel("endpoint_resolution_failed".into()),
                resolution_retry,
            ),
            (CoreError::Tunnel("endpoint_invalid".into()), 15),
            (CoreError::Tunnel("redundant_actor_failed".into()), 15),
            (CoreError::Storage, 15),
            (CoreError::AuthRecoveryRequired, 15),
        ] {
            let mut schedule = DesktopCoordinationSchedule::default();
            let tick_calls = Arc::new(AtomicUsize::new(0));
            let calls = tick_calls.clone();
            coordinate_desktop_redundancy(
                &mut schedule,
                100,
                true,
                None,
                move || async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Err(ApplicationError::Core(error))
                },
                || async { Ok(None) },
            )
            .await;
            assert_eq!(schedule.retry_at_unix, 100 + delay);
            coordinate_desktop_redundancy(
                &mut schedule,
                100 + delay - 1,
                true,
                None,
                || async { panic!("no retry before the delay expires") },
                || async { Ok(None) },
            )
            .await;
            assert_eq!(tick_calls.load(Ordering::SeqCst), 1);
            let calls = tick_calls.clone();
            coordinate_desktop_redundancy(
                &mut schedule,
                100 + delay,
                true,
                None,
                move || async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Ok(None)
                },
                || async { Ok(None) },
            )
            .await;
            assert_eq!(tick_calls.load(Ordering::SeqCst), 2);
        }
    }

    #[cfg(not(target_os = "android"))]
    #[tokio::test]
    async fn desktop_coordination_retries_ready_role_after_transient_error_without_shortening_other_backoff(
    ) {
        use nelomai_client_application::ApplicationError;
        use nelomai_client_core::CoreApiError;
        use nelomai_client_tunnel::redundancy::{
            protocol::Snapshot, session::SessionState, SessionScope, Slot,
        };

        for (case, next_tick_at) in [
            ("healthy", 11),
            ("transient_role", 11),
            ("transient_core_role", 11),
            ("auth_pending_role", 11),
            ("auth_pending_confirmed_member", 25),
            ("rate_limited", 55),
            ("rejected_without_hint", 25),
            ("unauthorized", 25),
            ("confirmed_member", 25),
            ("unknown_status", 25),
            ("cleanup_pending", 25),
            ("retirement_pending", 25),
            ("unready", 25),
            ("uncommitted", 25),
            ("wrong_current", 25),
        ] {
            let scope = SessionScope {
                runtime: nelomai_contracts::RuntimeSlot::Latest,
                runtime_generation: 1,
                connection_generation: 1,
                session_id: "11111111-1111-4111-8111-111111111111".into(),
            };
            let mut state = SessionState::new(scope.clone(), Slot::A, 0, 0).unwrap();
            state.primary_started(&scope).unwrap();
            let standby = state.install_ticket(&scope, Slot::B).unwrap();
            state.standby_installed(standby, 1).unwrap();
            let promotion = state.promotion_ticket(&scope, Slot::B).unwrap();
            state.promote(promotion, || Ok::<_, ()>(())).unwrap();
            let confirmed_member =
                matches!(case, "confirmed_member" | "auth_pending_confirmed_member");
            if confirmed_member {
                assert!(state.ack_role(&state.role_update().unwrap(), 1));
            }
            let mut snapshot = Snapshot {
                session: state.snapshot(),
                leases: [Some("a".into()), Some("b".into())],
                current_leases: [Some("a".into()), Some("b".into())],
                standby_failed: confirmed_member,
                stalled: false,
                primary_ready: case != "unready",
                standby_ready: true,
                cleanup_pending: case == "cleanup_pending",
                retirement_pending: case == "retirement_pending",
                warm_stop_v1: false,
            };
            if case == "uncommitted" {
                snapshot.session.committed[1] = false;
            }
            if case == "wrong_current" {
                snapshot.current_leases[1] = Some("other".into());
            }
            let mut schedule = DesktopCoordinationSchedule::default();
            coordinate_desktop_redundancy(
                &mut schedule,
                10,
                true,
                None,
                move || async move {
                    match case {
                        "healthy" => Ok(None),
                        "transient_role" => Err(ApplicationError::Api(CoreApiError::Retryable)),
                        "auth_pending_role" | "auth_pending_confirmed_member" => {
                            Err(ApplicationError::Core(
                                nelomai_client_core::CoreError::AuthRefreshPending,
                            ))
                        }
                        "unauthorized" => Err(ApplicationError::Api(CoreApiError::Unauthorized)),
                        "rejected_without_hint" => {
                            Err(ApplicationError::Api(CoreApiError::Rejected {
                                code: "rate_limited".into(),
                                message: "private".into(),
                                retry_after_seconds: None,
                            }))
                        }
                        "rate_limited" => Err(ApplicationError::Api(CoreApiError::Rejected {
                            code: "rate_limited".into(),
                            message: "private".into(),
                            retry_after_seconds: Some(45),
                        })),
                        _ => Err(ApplicationError::Core(nelomai_client_core::CoreError::Api(
                            CoreApiError::Retryable,
                        ))),
                    }
                },
                || async {
                    if case == "unknown_status" {
                        Err(ApplicationError::Storage)
                    } else {
                        Ok(Some(snapshot.clone()))
                    }
                },
            )
            .await;

            let state = Arc::new(std::sync::Mutex::new(state));
            let tick_calls = Arc::new(std::sync::Mutex::new(Vec::new()));
            for now in [11, 24, 25, 55] {
                let observation = coordinate_desktop_redundancy(
                    &mut schedule,
                    now,
                    true,
                    None,
                    {
                        let state = state.clone();
                        let tick_calls = tick_calls.clone();
                        move || async move {
                            tick_calls.lock().unwrap().push(now);
                            let mut state = state.lock().unwrap();
                            if let Some(update) = state.role_update() {
                                assert!(state.ack_role(&update, 1));
                            }
                            Ok(None)
                        }
                    },
                    || async {
                        Ok(Some(Snapshot {
                            session: state.lock().unwrap().snapshot(),
                            ..snapshot.clone()
                        }))
                    },
                )
                .await;
                assert!(observation.owns_tunnel, "{case} at {now}");
                let observed = observation.snapshot.unwrap();
                assert_eq!(observed.session.active, Slot::B);
                if now < next_tick_at {
                    assert!(tick_calls.lock().unwrap().is_empty(), "{case} at {now}");
                } else {
                    assert!(observed.session.role_confirmed, "{case} at {now}");
                }
            }
            assert_eq!(tick_calls.lock().unwrap()[0], next_tick_at, "{case}");
        }
    }

    #[cfg(not(target_os = "android"))]
    #[tokio::test]
    async fn desktop_coordination_retry_diagnostics_distinguish_tick_error_and_status_timeout() {
        use nelomai_client_application::ApplicationError;
        use nelomai_client_core::CoreApiError;
        let directory = tempfile::tempdir().unwrap();
        let diagnostics = diagnostics::AppDiagnostics::new(
            directory.path().into(),
            resource_usage::ResourceSnapshot::capture_for_test(),
        )
        .unwrap();
        let mut schedule = DesktopCoordinationSchedule::default();
        coordinate_desktop_redundancy(
            &mut schedule,
            100,
            true,
            Some((&diagnostics, "experiment-session")),
            || async {
                Err(ApplicationError::Api(CoreApiError::Rejected {
                    code: "rate_limited".into(),
                    message: "private panel payload".into(),
                    retry_after_seconds: Some(45),
                }))
            },
            || async { Ok(None) },
        )
        .await;
        let log = std::fs::read_to_string(directory.path().join("application.jsonl")).unwrap();
        assert!(log.contains("desktop.redundancy.retry_scheduled"));
        assert!(log.contains("cause=tick_error code=rate_limited"));
        assert!(log.contains("scheduler_now_unix=100 retry_at_unix=145"));
        assert!(!log.contains("private panel payload"));

        // A later local Status timeout extends an existing backoff. It must
        // carry its own cause rather than inherit the earlier panel failure.
        coordinate_desktop_redundancy(
            &mut schedule,
            140,
            true,
            Some((&diagnostics, "experiment-session")),
            || async { panic!("backoff must still suppress the tick") },
            std::future::pending,
        )
        .await;
        let log = std::fs::read_to_string(directory.path().join("application.jsonl")).unwrap();
        assert!(log.contains("cause=status_timeout"));
        assert!(log.contains("scheduler_now_unix=140 retry_at_unix=155"));
        assert_eq!(schedule.retry_at_unix, 155);
    }

    #[cfg(not(target_os = "android"))]
    #[tokio::test]
    async fn desktop_status_failure_is_recorded_without_disclosing_backend_details() {
        use nelomai_client_application::ApplicationError;
        use nelomai_client_core::CoreError;
        let directory = tempfile::tempdir().unwrap();
        let diagnostics = diagnostics::AppDiagnostics::new(
            directory.path().into(),
            resource_usage::ResourceSnapshot::capture_for_test(),
        )
        .unwrap();
        let mut schedule = DesktopCoordinationSchedule::default();
        for code in [
            "service_unavailable",
            "service_unavailable",
            "private backend details",
        ] {
            let observation = coordinate_desktop_redundancy(
                &mut schedule,
                100,
                true,
                Some((&diagnostics, "session")),
                || async { Ok(None) },
                || async { Err(ApplicationError::Core(CoreError::Tunnel(code.into()))) },
            )
            .await;
            assert!(observation.owns_tunnel);
            assert!(observation.snapshot.is_none());
        }
        let log = std::fs::read_to_string(directory.path().join("application.jsonl")).unwrap();
        assert!(log.contains("service_unavailable"));
        assert!(log.contains("status_unavailable"));
        assert!(!log.contains("private backend details"));
        assert_eq!(log.matches("service_unavailable").count(), 1);
    }

    #[cfg(not(target_os = "android"))]
    #[tokio::test]
    async fn desktop_coordination_unknown_status_blocks_legacy_repair_while_tick_remains_pending() {
        let mut schedule = DesktopCoordinationSchedule::default();
        assert!(
            coordinate_desktop_redundancy(
                &mut schedule,
                100,
                true,
                None,
                std::future::pending,
                || async { Err(nelomai_client_application::ApplicationError::Storage) }
            )
            .await
            .owns_tunnel
        );
        assert!(schedule.pending.is_some());
    }

    #[cfg(not(target_os = "android"))]
    #[tokio::test]
    async fn desktop_coordination_pair_status_blocks_single_repair_even_when_tick_returns_none() {
        use nelomai_client_tunnel::redundancy::{
            protocol::Snapshot, session::SessionState, SessionScope, Slot,
        };
        let scope = SessionScope {
            runtime: nelomai_contracts::RuntimeSlot::Latest,
            runtime_generation: 1,
            connection_generation: 1,
            session_id: "11111111-1111-4111-8111-111111111111".into(),
        };
        let mut state = SessionState::new(scope.clone(), Slot::A, 0, 0).unwrap();
        state.primary_started(&scope).unwrap();
        let snapshot = Snapshot {
            session: state.snapshot(),
            leases: [Some("a".into()), None],
            current_leases: [Some("a".into()), None],
            standby_failed: false,
            stalled: false,
            primary_ready: true,
            standby_ready: false,
            cleanup_pending: false,
            retirement_pending: false,
            warm_stop_v1: false,
        };
        let mut schedule = DesktopCoordinationSchedule::default();
        let observation = coordinate_desktop_redundancy(
            &mut schedule,
            10,
            false,
            None,
            || async { panic!("must not start an online tick before wake readiness") },
            || async { Ok(Some(snapshot.clone())) },
        )
        .await;
        assert!(observation.owns_tunnel);
        assert_eq!(observation.snapshot, Some(snapshot.clone()));
        let mut stale = snapshot.clone();
        stale.stalled = true;
        stale.primary_ready = false;
        let fresh = coordinate_desktop_redundancy(
            &mut schedule,
            11,
            true,
            None,
            move || async move { Ok(Some(stale)) },
            || async { Ok(Some(snapshot.clone())) },
        )
        .await;
        assert_eq!(fresh.snapshot, Some(snapshot));
        assert!(
            !coordinate_desktop_redundancy(
                &mut schedule,
                11,
                true,
                None,
                || async { Ok(None) },
                || async { Ok(None) }
            )
            .await
            .owns_tunnel
        );
        assert_eq!(schedule.retry_at_unix, 0);
    }

    #[derive(Default)]
    struct PushAuthMemory(std::sync::Mutex<Option<nelomai_client_storage::AuthStoreV1>>);
    impl nelomai_client_storage::AuthStore for PushAuthMemory {
        fn load(
            &self,
        ) -> Result<Option<nelomai_client_storage::AuthStoreV1>, nelomai_client_storage::StorageError>
        {
            Ok(self.0.lock().unwrap().clone())
        }
        fn save(
            &self,
            value: &nelomai_client_storage::AuthStoreV1,
        ) -> Result<(), nelomai_client_storage::StorageError> {
            *self.0.lock().unwrap() = Some(value.clone());
            Ok(())
        }
    }
    struct PushStop;
    #[async_trait::async_trait]
    impl nelomai_client_container::LocalAuthStop for PushStop {
        async fn stop_local(&self) -> Result<(), nelomai_client_container::BrokerError> {
            Ok(())
        }
    }

    #[derive(Clone, Default)]
    struct PushAuthRecord(Arc<std::sync::Mutex<Option<Vec<u8>>>>);
    impl nelomai_client_storage::ProtectedRecordStore for PushAuthRecord {
        fn load_record(&self) -> Result<Option<Vec<u8>>, nelomai_client_storage::StorageError> {
            Ok(self.0.lock().unwrap().clone())
        }
        fn save_record(&self, bytes: &[u8]) -> Result<(), nelomai_client_storage::StorageError> {
            *self.0.lock().unwrap() = Some(bytes.to_vec());
            Ok(())
        }
        fn delete_record(&self) -> Result<(), nelomai_client_storage::StorageError> {
            *self.0.lock().unwrap() = None;
            Ok(())
        }
    }

    struct PushLoginStop(std::sync::atomic::AtomicBool);
    #[async_trait::async_trait]
    impl nelomai_client_container::LocalAuthStop for PushLoginStop {
        async fn stop_local(&self) -> Result<(), nelomai_client_container::BrokerError> {
            if self.0.load(std::sync::atomic::Ordering::SeqCst) {
                Err(nelomai_client_container::BrokerError::RecoveryRequired)
            } else {
                Ok(())
            }
        }
    }

    async fn failed_login_push_replay(outcome: &str) {
        use nelomai_client_storage::{
            AuthStore, AuthStoreV1, LogoutState, ProtectedAuthStore, StoredAuth,
        };
        use std::io::{Read, Write};
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        let local = outcome == "local";
        let unknown = outcome == "unknown";
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let api = ClientApi::new(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
        let server = std::thread::spawn(move || {
            for (index, stream) in listener
                .incoming()
                .take(if local { 1 } else { 2 })
                .enumerate()
            {
                let mut stream = stream.unwrap();
                let mut header = Vec::new();
                while !header.ends_with(b"\r\n\r\n") {
                    let mut byte = [0];
                    stream.read_exact(&mut byte).unwrap();
                    header.push(byte[0]);
                    assert!(header.len() < 16384);
                }
                let header = String::from_utf8(header).unwrap();
                let length = header
                    .lines()
                    .find_map(|line| {
                        line.to_ascii_lowercase()
                            .strip_prefix("content-length: ")
                            .and_then(|value| value.parse::<usize>().ok())
                    })
                    .unwrap_or(0);
                stream.read_exact(&mut vec![0; length]).unwrap();
                let (status, body) = if index == 0 {
                    assert!(header.starts_with("POST /api/client/v1/auth/logout-runtime "));
                    (
                        "200 OK",
                        r#"{"code":"already_inactive","cleanup_reconcile_operation_id":"synthetic"}"#,
                    )
                } else {
                    assert!(header.starts_with("POST /api/client/v1/auth/login "));
                    if unknown {
                        ("502 Bad Gateway", "{}")
                    } else {
                        (
                            "401 Unauthorized",
                            r#"{"request_id":"synthetic","code":"invalid_credentials","message":"rejected"}"#,
                        )
                    }
                };
                write!(stream, "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{}", body.len(), body).unwrap();
            }
        });
        let record = PushAuthRecord::default();
        let store = Arc::new(ProtectedAuthStore::new(record.clone()));
        let mut auth = AuthStoreV1::from_legacy(&StoredAuth::new_install());
        auth.refresh_token = Some("synthetic-refresh".into());
        store.save(&auth).unwrap();
        let stop = Arc::new(PushLoginStop(AtomicBool::new(false)));
        let broker = AuthBroker::new(api.clone(), store.clone(), stop.clone()).unwrap();
        let mut pending = store.load().unwrap().unwrap();
        pending.auth_epoch = 1;
        pending.logout_state = LogoutState::Pending;
        pending.broker.as_mut().unwrap().pending_logout =
            Some(nelomai_client_storage::PendingLogoutV1 {
                operation_id: "synthetic-logout".into(),
                refresh_proof: "synthetic-refresh".into(),
                source: None,
            });
        store.save(&pending).unwrap();
        broker.stage_push_cleanup(1).await.unwrap();
        let scheduler = PushRegistrationScheduler::new();
        let busy = scheduler.gate.lock().await;
        broker.logout().await.unwrap();
        assert_eq!(
            store.load().unwrap().unwrap().logout_state,
            LogoutState::LoggedOut
        );
        stop.0.store(local, Ordering::SeqCst);
        assert!(broker
            .login(
                &nelomai_client_api::LoginRequest {
                    login: "synthetic".into(),
                    password: "synthetic".into(),
                    install_secret: "ignored".into(),
                    device_name: "test".into(),
                    platform: nelomai_contracts::Platform::Macos,
                    platform_version: None,
                    architecture: "aarch64".into(),
                    app_version: "0.2.16".into(),
                },
                &nelomai_client_api::RuntimeTarget {
                    container_version: "0.2.16".into(),
                    runtime_version: "0.2.16".into(),
                    runtime_contract_version: 1,
                    runtime_slot: nelomai_contracts::RuntimeSlot::Latest,
                },
            )
            .await
            .is_err());
        server.join().unwrap();
        let after_login = store.load().unwrap().unwrap();
        assert_eq!(after_login.auth_epoch, 2);
        assert_eq!(
            after_login.logout_state,
            if unknown {
                LogoutState::Active
            } else {
                LogoutState::LoggedOut
            }
        );
        assert_eq!(
            after_login
                .broker
                .as_ref()
                .unwrap()
                .authentication_outcome_unknown,
            unknown
        );
        assert_eq!(broker.pending_push_cleanup().await.unwrap(), Some(1));
        drop(busy);
        drop(broker);
        drop(store);
        let store = Arc::new(ProtectedAuthStore::new(record));
        let broker = AuthBroker::new(api, store.clone(), Arc::new(PushStop)).unwrap();
        let scheduler = PushRegistrationScheduler::new();
        let _gate = scheduler.gate.lock().await;
        let epoch = broker.pending_push_cleanup().await.unwrap().unwrap();
        let disables = AtomicUsize::new(0);
        assert!(
            PushRegistrationScheduler::cleanup_push_locked(&broker, epoch, async {
                disables.fetch_add(1, Ordering::SeqCst);
                Ok(())
            })
            .await
            .unwrap(),
            "{outcome}: durable cleanup was skipped on restart"
        );
        assert_eq!(disables.load(Ordering::SeqCst), 1);
        assert_eq!(broker.pending_push_cleanup().await.unwrap(), None);
        let mut expected = after_login;
        expected.broker.as_mut().unwrap().pending_push_cleanup_epoch = None;
        assert_eq!(
            store.load().unwrap().unwrap(),
            expected,
            "cleanup cannot change login provenance"
        );
    }

    #[tokio::test]
    async fn rejected_login_push_cleanup_executes_after_restart() {
        failed_login_push_replay("rejected").await;
    }

    #[tokio::test]
    async fn locally_unissued_login_push_cleanup_executes_after_restart() {
        failed_login_push_replay("local").await;
    }

    #[tokio::test]
    async fn unknown_login_push_cleanup_executes_after_restart() {
        failed_login_push_replay("unknown").await;
    }

    #[tokio::test]
    async fn late_push_completion_cannot_clear_newer_logout_cleanup() {
        use nelomai_client_storage::{AuthStore, AuthStoreV1, LogoutState, StoredAuth};
        let store = Arc::new(PushAuthMemory::default());
        store
            .save(&AuthStoreV1::from_legacy(&StoredAuth::new_install()))
            .unwrap();
        let broker = Arc::new(
            AuthBroker::new(
                ClientApi::new("http://127.0.0.1:1").unwrap(),
                store.clone(),
                Arc::new(PushStop),
            )
            .unwrap(),
        );
        // Synthetic post-ACK record with a durable, unfinished native handoff.
        let mut auth = store.load().unwrap().unwrap();
        auth.auth_epoch = 1;
        auth.logout_state = LogoutState::LoggedOut;
        auth.broker.as_mut().unwrap().pending_push_cleanup_epoch = Some(1);
        store.save(&auth).unwrap();
        let scheduler = Arc::new(PushRegistrationScheduler::new());
        let (entered, seen) = tokio::sync::oneshot::channel();
        let (release, completion) = tokio::sync::oneshot::channel();
        let task = {
            let broker = broker.clone();
            let scheduler = scheduler.clone();
            tokio::spawn(async move {
                scheduler
                    .cleanup_push(&broker, 1, async {
                        entered.send(()).unwrap();
                        completion.await.unwrap();
                        Ok(())
                    })
                    .await
            })
        };
        seen.await.unwrap();
        broker.logout().await.unwrap();
        assert_eq!(broker.pending_push_cleanup().await.unwrap(), Some(2));
        assert!(scheduler.gate.try_lock().is_err());
        release.send(()).unwrap();
        assert!(matches!(
            task.await.unwrap(),
            Err(nelomai_client_container::BrokerError::Cancelled)
        ));
        assert_eq!(broker.pending_push_cleanup().await.unwrap(), Some(2));
        assert!(!scheduler
            .cleanup_push(&broker, 1, async {
                panic!("superseded cleanup must not dispatch");
            })
            .await
            .unwrap());
        assert!(scheduler
            .cleanup_push(&broker, 2, async { Ok(()) })
            .await
            .unwrap());
        assert_eq!(broker.pending_push_cleanup().await.unwrap(), None);
    }

    #[tokio::test]
    async fn busy_push_cleanup_skips_after_real_owner_login_and_holds_gate_until_completion() {
        use nelomai_client_storage::{AuthStore, AuthStoreV1, LogoutState, StoredAuth};
        use std::io::{Read, Write};
        use std::sync::atomic::{AtomicUsize, Ordering};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let api = ClientApi::new(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
        let server = std::thread::spawn(move || {
            for stream in listener.incoming().take(2) {
                let mut stream = stream.unwrap();
                let mut header = Vec::new();
                while !header.ends_with(b"\r\n\r\n") {
                    let mut byte = [0];
                    stream.read_exact(&mut byte).unwrap();
                    header.push(byte[0]);
                    assert!(header.len() < 16384);
                }
                let header = String::from_utf8(header).unwrap();
                let length = header
                    .lines()
                    .find_map(|line| {
                        line.to_ascii_lowercase()
                            .strip_prefix("content-length: ")
                            .and_then(|value| value.parse::<usize>().ok())
                    })
                    .unwrap_or(0);
                stream.read_exact(&mut vec![0; length]).unwrap();
                let body = if header.starts_with("POST /api/client/v1/auth/login ") {
                    r#"{"api_version":"1","request_id":"synthetic","token_type":"Bearer","access_token":"synthetic-access","access_expires_in":900,"refresh_token":"synthetic-refresh","refresh_expires_in":3600,"access":{"state":"active","can_login":true,"can_connect":true,"expires_at":null},"device":{"id":"device","name":"test","platform":"macos","container_version":"0.2.16","runtime_version":"0.2.16","runtime_contract_version":1,"runtime_slot":"latest","session_generation":8}}"#
                } else {
                    r#"{"code":"already_inactive","cleanup_reconcile_operation_id":"synthetic"}"#
                };
                write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{}", body.len(), body).unwrap();
            }
        });
        let store = Arc::new(PushAuthMemory::default());
        let mut auth = AuthStoreV1::from_legacy(&StoredAuth::new_install());
        auth.auth_epoch = 1;
        auth.logout_state = LogoutState::Active;
        auth.refresh_token = Some("synthetic-refresh".into());
        store.save(&auth).unwrap();
        let broker = Arc::new(AuthBroker::new(api, store.clone(), Arc::new(PushStop)).unwrap());
        // Synthetic saved handoff state, then the actual owner completes HTTP logout.
        let mut handoff = store.load().unwrap().unwrap();
        handoff.logout_state = LogoutState::Pending;
        handoff.broker.as_mut().unwrap().pending_logout =
            Some(nelomai_client_storage::PendingLogoutV1 {
                operation_id: "synthetic-logout".into(),
                refresh_proof: "synthetic-refresh".into(),
                source: None,
            });
        store.save(&handoff).unwrap();
        broker.stage_push_cleanup(1).await.unwrap();
        let scheduler = Arc::new(PushRegistrationScheduler::new());
        let busy = scheduler.gate.lock().await;
        let disables = Arc::new(AtomicUsize::new(0));
        let task = {
            let scheduler = scheduler.clone();
            let broker = broker.clone();
            let disables = disables.clone();
            tokio::spawn(async move {
                scheduler
                    .cleanup_push(&broker, 1, async {
                        disables.fetch_add(1, Ordering::SeqCst);
                        Ok(())
                    })
                    .await
            })
        };
        broker.logout().await.unwrap();
        broker
            .login(
                &nelomai_client_api::LoginRequest {
                    login: "synthetic".into(),
                    password: "synthetic".into(),
                    install_secret: "ignored".into(),
                    device_name: "test".into(),
                    platform: nelomai_contracts::Platform::Macos,
                    platform_version: None,
                    architecture: "aarch64".into(),
                    app_version: "0.2.16".into(),
                },
                &nelomai_client_api::RuntimeTarget {
                    container_version: "0.2.16".into(),
                    runtime_version: "0.2.16".into(),
                    runtime_contract_version: 1,
                    runtime_slot: nelomai_contracts::RuntimeSlot::Latest,
                },
            )
            .await
            .unwrap();
        drop(busy);
        assert!(!task.await.unwrap().unwrap());
        assert_eq!(disables.load(Ordering::SeqCst), 0);
        assert_eq!(broker.pending_push_cleanup().await.unwrap(), None);
        server.join().unwrap();

        let mut pending = store.load().unwrap().unwrap();
        pending.logout_state = LogoutState::Pending;
        let epoch = pending.auth_epoch;
        store.save(&pending).unwrap();
        broker.stage_push_cleanup(epoch).await.unwrap();
        let (entered, seen) = tokio::sync::oneshot::channel();
        let (release, completion) = tokio::sync::oneshot::channel();
        let task = {
            let scheduler = scheduler.clone();
            let broker = broker.clone();
            tokio::spawn(async move {
                scheduler
                    .cleanup_push(&broker, epoch, async {
                        entered.send(()).unwrap();
                        completion.await.unwrap();
                        Ok(())
                    })
                    .await
            })
        };
        seen.await.unwrap();
        assert!(
            scheduler.gate.try_lock().is_err(),
            "new prepare cannot overtake a native disable still executing"
        );
        assert_eq!(broker.pending_push_cleanup().await.unwrap(), Some(epoch));
        release.send(()).unwrap();
        assert!(task.await.unwrap().unwrap());
        assert_eq!(broker.pending_push_cleanup().await.unwrap(), None);
        broker.stage_push_cleanup(epoch).await.unwrap();
        assert!(scheduler
            .cleanup_push(&broker, epoch, async {
                Err(nelomai_client_container::BrokerError::Timeout)
            })
            .await
            .is_err());
        assert_eq!(broker.pending_push_cleanup().await.unwrap(), Some(epoch));
        drop(broker);
        drop(scheduler);
        let reopened = AuthBroker::new(
            ClientApi::new("http://127.0.0.1:1").unwrap(),
            store,
            Arc::new(PushStop),
        )
        .unwrap();
        let restarted = PushRegistrationScheduler::new();
        let gate = restarted.gate.lock().await;
        let replay = reopened.pending_push_cleanup().await.unwrap().unwrap();
        assert!(
            PushRegistrationScheduler::cleanup_push_locked(&reopened, replay, async { Ok(()) })
                .await
                .unwrap()
        );
        assert_eq!(reopened.pending_push_cleanup().await.unwrap(), None);
        drop(gate);
    }

    #[cfg(not(target_os = "android"))]
    #[tokio::test]
    async fn logout_enters_owner_while_push_scheduler_is_occupied() {
        let scheduler = PushRegistrationScheduler::new();
        let _old_push = scheduler.gate.lock().await;
        let result = tokio::time::timeout(
            Duration::from_millis(30),
            scheduler.logout(async {
                Err(ApplicationError::Core(
                    nelomai_client_core::CoreError::AuthRecoveryRequired,
                ))
            }),
        )
        .await
        .expect("push registration must not delay owner cancellation");
        assert!(matches!(
            result,
            Err(ApplicationError::Core(
                nelomai_client_core::CoreError::AuthRecoveryRequired
            ))
        ));
    }

    #[cfg(desktop)]
    #[test]
    fn automatic_upload_diagnostics_preserves_the_stable_failure_reason() {
        assert_eq!(
            automatic_upload_error_code(&ApplicationError::Api(
                nelomai_client_core::CoreApiError::Retryable,
            )),
            "temporary_network_error",
        );
        assert_eq!(
            automatic_upload_error_code(&ApplicationError::Api(
                nelomai_client_core::CoreApiError::Rejected {
                    code: "diagnostics_rate_limited".to_string(),
                    message: "retry later".to_string(),
                    retry_after_seconds: None,
                },
            )),
            "diagnostics_rate_limited",
        );
    }

    #[test]
    fn desktop_incident_sampling_does_not_depend_on_visible_metrics() {
        assert!(connection_metrics_poll_required(false, false, false, true));
        assert!(!connection_metrics_poll_required(
            false, false, false, false
        ));
    }

    #[test]
    fn desktop_stall_recovery_requires_a_healthy_direct_path() {
        assert_eq!(
            classify_desktop_stall_probe(false, Some(true)),
            DesktopStallClassification::TunnelPathFailed,
        );
        assert_eq!(
            classify_desktop_stall_probe(false, Some(false)),
            DesktopStallClassification::PhysicalPathFailed,
        );
        assert_eq!(
            classify_desktop_stall_probe(true, Some(true)),
            DesktopStallClassification::RecoveredBeforeProbe,
        );
        assert_eq!(
            classify_desktop_stall_probe(false, None),
            DesktopStallClassification::Ambiguous,
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn endpoint_probe_target_is_consumed_before_metrics_are_recorded() {
        let mut sample = nelomai_client_tunnel::TunnelMetrics {
            probe_target: Some("192.0.2.10".to_string()),
            ..nelomai_client_tunnel::TunnelMetrics::default()
        };

        assert_eq!(
            take_direct_probe_target(&mut sample),
            Some("192.0.2.10".parse().unwrap()),
        );
        assert_eq!(sample.probe_target, None);
    }

    #[cfg(target_os = "macos")]
    fn macos_probe_path() -> nelomai_unix_service::MacosProbePath {
        nelomai_unix_service::MacosProbePath {
            interface: "utun5".into(),
            index: 23,
            socket_device: 1,
            socket_inode: 41,
            sent_ip_packets: 70,
            received_ip_packets: 50,
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_unavailable_probe_stays_inconclusive_with_other_tunnel_traffic() {
        let before = macos_probe_path();
        let mut after = before.clone();
        after.sent_ip_packets += 3;
        assert_eq!(
            macos_tunnel_check(&before, Some(&after), MacosTunnelCheck::Inconclusive),
            MacosTunnelCheck::Inconclusive
        );
        assert_eq!(
            macos_tunnel_check(&before, Some(&after), MacosTunnelCheck::NoReply),
            MacosTunnelCheck::NoReply
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_probe_results_only_apply_to_the_probed_tunnel() {
        let before = macos_probe_path();
        let mut after = before.clone();
        assert_eq!(
            macos_tunnel_check(&before, Some(&after), MacosTunnelCheck::Responsive),
            MacosTunnelCheck::Responsive
        );

        // utun name and kernel index may be reused after Stop and Start.
        after.socket_inode += 1;
        for result in [MacosTunnelCheck::Responsive, MacosTunnelCheck::NoReply] {
            assert_eq!(
                macos_tunnel_check(&before, Some(&after), result),
                MacosTunnelCheck::Inconclusive
            );
            assert_eq!(
                macos_tunnel_check(&before, None, result),
                MacosTunnelCheck::Inconclusive
            );
        }
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn macos_probe_does_not_fall_back_to_an_unbound_socket() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = tauri::Url::parse(&format!("http://{}/health", listener.local_addr().unwrap()))
            .unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0; 1024];
            let read = stream.read(&mut request).await.unwrap();
            assert!(request[..read].starts_with(b"GET /health "));
            stream
                .write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
        });
        assert_eq!(
            probe_macos_tunnel_health("no-such-utun", url.clone()).await,
            MacosTunnelCheck::Inconclusive
        );
        assert_eq!(
            probe_macos_tunnel_health("lo0", url).await,
            MacosTunnelCheck::Responsive
        );
        server.await.unwrap();
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_tcp_reply_prevents_false_repair_if_the_other_endpoint_times_out() {
        use MacosHealthEndpointCheck::*;
        assert_eq!(
            combine_macos_endpoint_checks(Tcp, NoReply),
            MacosTunnelCheck::Inconclusive
        );
        assert_eq!(
            combine_macos_endpoint_checks(Unavailable, NoReply),
            MacosTunnelCheck::NoReply
        );
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn macos_slow_tls_does_not_claim_no_tcp_reply() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = tauri::Url::parse(&format!(
            "https://{}/health",
            listener.local_addr().unwrap()
        ))
        .unwrap();
        let (probe, accepts) = tokio::join!(probe_macos_tunnel_health("lo0", url), async {
            let (_tls_connection, _) = listener.accept().await.unwrap();
            tokio::time::timeout(Duration::from_secs(6), listener.accept()).await
        });
        assert_eq!(probe, MacosTunnelCheck::Inconclusive);
        accepts.unwrap().unwrap();
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_replacement_path_requires_fresh_stall_evidence_for_the_same_lease() {
        use crate::diagnostics::TunnelMetricsObservation;
        use crate::network_incidents::{NetworkIncidentObservation, NetworkIncidentRecorder};

        let directory = tempfile::tempdir().unwrap();
        let recorder = NetworkIncidentRecorder::new(directory.path()).unwrap();
        let mut episode = MacosStallRecoveryEpisode::default();
        let sample = nelomai_client_tunnel::TunnelMetrics::default();
        let observe = |at, activity| {
            recorder
                .observe_with_ip_activity("lease", &sample, None, at, Some(activity))
                .unwrap()
                .observation
        };
        for second in 0..10 {
            assert_eq!(
                observe(second, (1, 0)),
                NetworkIncidentObservation::Unchanged
            );
        }
        assert_eq!(observe(10, (0, 0)), NetworkIncidentObservation::Detected);
        assert!(episode.should_attempt("lease", TunnelMetricsObservation::Detected, 10));
        episode.complete(MacosStallRecoveryResult::Retry, 10);

        let before = macos_probe_path();
        let mut after = before.clone();
        after.socket_inode += 1;
        assert!(macos_probe_path_changed(Some(&before), Some(&after)));
        assert!(!macos_probe_path_changed(Some(&after), Some(&after)));
        recorder.restart_ip_observation("lease").unwrap();
        episode.reset();
        let first = macos_ip_packet_deltas(Some(&before), Some(&after));
        assert_eq!(observe(20, first), NetworkIncidentObservation::Unchanged);
        assert!(!episode.should_attempt("lease", TunnelMetricsObservation::Unchanged, 20));
        for second in 21..26 {
            assert_eq!(
                observe(second, (1, 0)),
                NetworkIncidentObservation::Unchanged
            );
        }
        assert_eq!(observe(26, (0, 0)), NetworkIncidentObservation::Detected);
        assert!(episode.should_attempt("lease", TunnelMetricsObservation::Detected, 26));
        assert_eq!(observe(27, (0, 1)), NetworkIncidentObservation::Recovered);
        let snapshot = recorder
            .snapshot(Some("lease"), None, None, None)
            .unwrap()
            .unwrap();
        let archive: serde_json::Value = serde_json::from_str(&snapshot.payload).unwrap();
        let incidents = archive["sessions"][0]["detailed"].as_array().unwrap();
        assert_eq!(incidents.len(), 1);
        assert_eq!(incidents[0]["recovered_at_unix"], 27);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_incident_stays_open_until_ip_replies_resume() {
        use crate::network_incidents::{NetworkIncidentObservation, NetworkIncidentRecorder};

        let directory = tempfile::tempdir().unwrap();
        let recorder = NetworkIncidentRecorder::new(directory.path()).unwrap();
        let mut path = macos_probe_path();
        let mut control = nelomai_client_tunnel::TunnelMetrics::default();
        let mut previous = control.clone();
        let mut previous_path = path.clone();
        let mut detected = false;
        for second in 10..=21 {
            // IP sends go unanswered while encrypted keepalives continue.
            path.sent_ip_packets += 1;
            control.received_bytes += 32;
            let activity = macos_ip_packet_deltas(Some(&previous_path), Some(&path));
            let observation = recorder
                .observe_with_ip_activity(
                    "lease",
                    &control,
                    Some(&previous),
                    second,
                    Some(activity),
                )
                .unwrap()
                .observation;
            assert_ne!(observation, NetworkIncidentObservation::Recovered);
            detected |= observation == NetworkIncidentObservation::Detected;
            previous = control.clone();
            previous_path = path.clone();
        }
        assert!(detected);

        control.latest_handshake_epoch_millis = Some(22_000);
        control.received_bytes += 92;
        let activity = macos_ip_packet_deltas(Some(&previous_path), Some(&path));
        assert_eq!(
            recorder
                .observe_with_ip_activity("lease", &control, Some(&previous), 22, Some(activity))
                .unwrap()
                .observation,
            NetworkIncidentObservation::Unchanged
        );

        path.received_ip_packets += 1;
        let activity = macos_ip_packet_deltas(Some(&previous_path), Some(&path));
        assert_eq!(
            recorder
                .observe_with_ip_activity("lease", &control, Some(&previous), 23, Some(activity))
                .unwrap()
                .observation,
            NetworkIncidentObservation::Recovered
        );
    }

    #[test]
    fn macos_open_stall_retries_until_metrics_recover() {
        use diagnostics::TunnelMetricsObservation;

        let mut episode = MacosStallRecoveryEpisode::default();
        assert!(episode.should_attempt("lease-a", TunnelMetricsObservation::Detected, 100));
        episode.complete(MacosStallRecoveryResult::Retry, 100);
        assert!(!episode.should_attempt("lease-a", TunnelMetricsObservation::Unchanged, 104));
        assert!(episode.should_attempt("lease-a", TunnelMetricsObservation::Unchanged, 105));
        episode.complete(MacosStallRecoveryResult::Retry, 105);
        assert!(!episode.should_attempt("lease-a", TunnelMetricsObservation::Unchanged, 119));
        assert!(episode.should_attempt("lease-a", TunnelMetricsObservation::Unchanged, 120));
        assert!(!episode.should_attempt("lease-a", TunnelMetricsObservation::Recovered, 121));
        assert!(!episode.should_attempt("lease-a", TunnelMetricsObservation::Unchanged, 200));
    }

    #[test]
    fn macos_open_stall_retries_a_failed_direct_probe_and_waits_for_the_limiter() {
        use diagnostics::TunnelMetricsObservation;

        let mut episode = MacosStallRecoveryEpisode::default();
        assert!(episode.should_attempt("lease-a", TunnelMetricsObservation::Detected, 100));
        assert!(!episode.allows_uncertain_recovery());

        episode.complete(MacosStallRecoveryResult::DirectProbeUnavailable, 100);
        assert!(!episode.should_attempt("lease-a", TunnelMetricsObservation::Unchanged, 104));
        assert!(episode.should_attempt("lease-a", TunnelMetricsObservation::Unchanged, 105));
        assert!(episode.allows_uncertain_recovery());

        episode.complete(MacosStallRecoveryResult::RetryAt(700), 105);
        assert!(!episode.should_attempt("lease-a", TunnelMetricsObservation::Unchanged, 699));
        assert!(episode.should_attempt("lease-a", TunnelMetricsObservation::Unchanged, 700));

        episode.complete(MacosStallRecoveryResult::Complete, 700);
        assert!(!episode.should_attempt("lease-a", TunnelMetricsObservation::Unchanged, 701));
    }

    #[test]
    fn macos_recovery_uses_a_second_failed_direct_probe_as_endpoint_migration_fallback() {
        assert_eq!(
            classify_macos_stall_recovery(DesktopStallClassification::PhysicalPathFailed, false),
            MacosStallProbeAction::RetryProbe,
        );
        assert_eq!(
            classify_macos_stall_recovery(DesktopStallClassification::PhysicalPathFailed, true),
            MacosStallProbeAction::Recover,
        );
        assert_eq!(
            classify_macos_stall_recovery(DesktopStallClassification::Ambiguous, true),
            MacosStallProbeAction::Recover,
        );
    }

    #[test]
    fn windows_service_recovery_only_handles_manager_outages() {
        use nelomai_client_tunnel::TunnelError;

        assert!(is_windows_service_outage(&TunnelError::Backend(
            "service_unavailable".to_string(),
        )));
        assert!(is_windows_service_outage(&TunnelError::Backend(
            "service_timeout".to_string(),
        )));
        assert!(!is_windows_service_outage(&TunnelError::Backend(
            "missing_tunnel_metrics".to_string(),
        )));
        assert!(!is_windows_service_outage(&TunnelError::InvalidOptions {
            code: "invalid_options",
        }));
    }

    #[test]
    fn windows_recovery_handles_terminal_endpoint_route_failures() {
        use nelomai_client_tunnel::TunnelError;

        assert!(should_attempt_windows_service_recovery(
            &TunnelError::Backend("endpoint_route_lost".to_string()),
            false,
        ));
        assert!(should_attempt_windows_service_recovery(
            &TunnelError::Backend("endpoint_route_unavailable".to_string()),
            false,
        ));
        assert!(!should_attempt_windows_service_recovery(
            &TunnelError::Backend("route_conflict".to_string()),
            false,
        ));
    }

    #[test]
    fn windows_service_recovery_waits_for_a_terminal_tunnel_state() {
        use nelomai_client_tunnel::TunnelStatus;
        assert_eq!(
            classify_windows_service_recovery(None),
            WindowsServiceRecoveryDecision::Wait,
        );
        assert_eq!(
            classify_windows_service_recovery(Some(TunnelStatus::Starting)),
            WindowsServiceRecoveryDecision::Wait,
        );
        assert_eq!(
            classify_windows_service_recovery(Some(TunnelStatus::Stopping)),
            WindowsServiceRecoveryDecision::Wait,
        );
        assert_eq!(
            classify_windows_service_recovery(Some(TunnelStatus::Running)),
            WindowsServiceRecoveryDecision::NoAction,
        );
        assert_eq!(
            classify_windows_service_recovery(Some(TunnelStatus::Stopped)),
            WindowsServiceRecoveryDecision::RestartLocalTunnel,
        );
        assert_eq!(
            classify_windows_service_recovery(Some(TunnelStatus::Failed)),
            WindowsServiceRecoveryDecision::RestartLocalTunnel,
        );
    }

    #[test]
    fn windows_service_outage_has_an_independent_recovery_episode() {
        let mut episode = WindowsServiceRecoveryEpisode::default();
        assert!(!episode.is_active());
        assert!(episode.should_poll(true, 100));
        episode.complete(false, 100);
        assert!(episode.is_active());
        assert!(!episode.should_poll(true, 109));
        assert!(episode.should_poll(true, 110));
        episode.complete(true, 110);
        assert!(episode.should_poll(true, 111));
        assert!(!episode.should_poll(false, 111));
    }

    #[test]
    fn windows_service_outage_episode_resets_for_a_new_lease() {
        let mut episode = WindowsServiceRecoveryEpisode::default();
        assert!(episode.first_outage());
        episode.complete(false, 100);
        assert!(!episode.first_outage());
        assert!(!episode.should_poll(true, 101));

        episode.reset();
        assert!(episode.first_outage());
        assert!(episode.should_poll(true, 101));
    }

    #[test]
    fn windows_busy_local_restart_is_retried_after_the_poll_delay() {
        let decision = classify_windows_local_restart_outcome(
            nelomai_client_core::StalledDataPlaneRecoveryOutcome::Busy,
        );
        assert!(decision.refund_attempt);
        assert!(!decision.retry_immediately);

        let mut episode = WindowsServiceRecoveryEpisode::default();
        episode.complete(decision.retry_immediately, 100);
        assert!(!episode.should_poll(true, 109));
        assert!(episode.should_poll(true, 110));
    }

    #[cfg(desktop)]
    use nelomai_client_tunnel::TunnelStatus;

    #[test]
    fn background_diagnostics_throttle_failed_attempts() {
        let now = std::time::Instant::now();
        assert!(connection_diagnostics_due(None, "session", None, now));
        assert!(!connection_diagnostics_due(
            Some("session"),
            "session",
            Some(now),
            now + CONNECTION_DIAGNOSTICS_INTERVAL - std::time::Duration::from_secs(1),
        ));
        assert!(connection_diagnostics_due(
            Some("session"),
            "session",
            Some(now),
            now + CONNECTION_DIAGNOSTICS_INTERVAL,
        ));
        assert!(connection_diagnostics_due(
            Some("old-session"),
            "session",
            Some(now),
            now,
        ));
    }

    #[cfg(desktop)]
    #[test]
    fn stopped_native_tunnel_overrides_stale_connection_context() {
        assert_eq!(
            automatic_tunnel_state(Some("stale-session"), Some(TunnelStatus::Stopped)),
            (None, false)
        );
        assert_eq!(
            automatic_tunnel_state(Some("stale-session"), Some(TunnelStatus::Failed)),
            (None, false)
        );
    }

    #[cfg(desktop)]
    #[test]
    fn uncertain_native_status_does_not_create_a_false_stop() {
        assert_eq!(
            automatic_tunnel_state(Some("session"), Some(TunnelStatus::Running)),
            (Some("session"), true)
        );
        assert_eq!(
            automatic_tunnel_state(Some("session"), None),
            (Some("session"), true)
        );
    }
}
