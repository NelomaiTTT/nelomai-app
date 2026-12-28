use crate::{
    commands, connection_metrics::ConnectionMetricsTracker, diagnostics::AppDiagnostics,
    NativeApplication,
};
use nelomai_client_core::Phase;
use nelomai_contracts::RuntimeSlot;
use serde::Serialize;
#[cfg(target_os = "macos")]
use std::sync::atomic::AtomicU64;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};
use std::time::Instant;
#[cfg(windows)]
use tauri::Runtime;
use tauri::{
    image::Image,
    menu::{Menu, MenuItem},
    tray::{MouseButton, TrayIconBuilder, TrayIconEvent},
    App, AppHandle, Emitter, Manager,
};

const SHOW_ID: &str = "tray-show";
const TOGGLE_ID: &str = "tray-toggle";
const STOP_ID: &str = "tray-stop";
const DISCONNECT_TEXT: &str = "Отключить VPN";
const CHECKING_TEXT: &str = "Уточняем состояние VPN";
const DIAGNOSTICS_ID: &str = "tray-diagnostics";
const QUIT_ID: &str = "tray-quit";
#[cfg(target_os = "macos")]
pub(crate) const MACOS_QUIT_ID: &str = "app-quit";
const TRAY_ID: &str = "nelomai-main-tray";
const TRAY_REFRESH_INTERVAL: std::time::Duration = std::time::Duration::from_secs(1);
#[cfg(target_os = "macos")]
const DOCK_HIDE_RETRY_DELAY: std::time::Duration = std::time::Duration::from_millis(1100);
static TOGGLE_RUNNING: AtomicBool = AtomicBool::new(false);
static STOP_RUNNING: AtomicBool = AtomicBool::new(false);
static EXIT_RUNNING: AtomicBool = AtomicBool::new(false);
#[cfg(target_os = "macos")]
static DOCK_VISIBILITY_GENERATION: AtomicU64 = AtomicU64::new(0);

struct TrayMenuState {
    toggle: MenuItem<tauri::Wry>,
    stop: MenuItem<tauri::Wry>,
    menu: Menu<tauri::Wry>,
    traffic: MenuItem<tauri::Wry>,
    last_presentation: Mutex<Option<crate::runtime::TraySnapshot>>,
    last_icon: Mutex<Option<crate::tray_update::IconState>>,
    #[cfg(windows)]
    theme: Mutex<crate::tray_update::ThemeWatcher>,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct NativeConnectionChangedEvent {
    error: Option<commands::CommandError>,
    action: &'static str,
}

#[cfg(target_os = "macos")]
pub(crate) fn macos_runtime_menu(app: &AppHandle) -> tauri::Result<Menu<tauri::Wry>> {
    let menu = Menu::default(app)?;
    let items = menu.items()?;
    let app_menu = items
        .first()
        .and_then(|item| item.as_submenu())
        .ok_or_else(|| std::io::Error::other("missing macOS application menu"))?;
    // The predefined Quit dispatches terminate: directly, bypassing Common.
    let quit = tauri::menu::PredefinedMenuItem::quit(app, None)?;
    let entries = app_menu.items()?;
    let original = entries
        .last()
        .and_then(|item| item.as_predefined_menuitem())
        .ok_or_else(|| std::io::Error::other("missing macOS Quit menu item"))?;
    if original.text()? != quit.text()? {
        return Err(std::io::Error::other("unexpected macOS Quit menu item").into());
    }
    let quit = MenuItem::with_id(app, MACOS_QUIT_ID, "Завершить Nelomai", true, Some("Cmd+Q"))?;
    app_menu.remove(original)?;
    app_menu.append(&quit)?;
    Ok(menu)
}

pub fn setup_tray(app: &mut App) -> tauri::Result<()> {
    let show = MenuItem::with_id(app, SHOW_ID, "Открыть приложение", true, None::<&str>)?;
    let toggle = MenuItem::with_id(app, TOGGLE_ID, "Включить VPN", true, None::<&str>)?;
    let traffic = MenuItem::with_id(
        app,
        "tray-traffic",
        "Трафик сессии: нет подключения",
        false,
        None::<&str>,
    )?;
    let diagnostics = MenuItem::with_id(app, DIAGNOSTICS_ID, "Диагностика", true, None::<&str>)?;
    let quit = MenuItem::with_id(app, QUIT_ID, "Выйти", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&show, &toggle, &traffic, &diagnostics, &quit])?;
    let menu_state = Arc::new(TrayMenuState {
        toggle: toggle.clone(),
        stop: MenuItem::with_id(app, STOP_ID, DISCONNECT_TEXT, true, None::<&str>)?,
        menu: menu.clone(),
        traffic: traffic.clone(),
        last_presentation: Mutex::new(None),
        last_icon: Mutex::new(None),
        #[cfg(windows)]
        theme: Mutex::new(crate::tray_update::ThemeWatcher::new()),
    });
    app.manage(menu_state);

    let icon = tray_icon();

    TrayIconBuilder::with_id(TRAY_ID)
        .menu(&menu)
        .show_menu_on_left_click(cfg!(target_os = "macos"))
        .icon(icon)
        .icon_as_template(cfg!(target_os = "macos"))
        .tooltip("Nelomai")
        .on_menu_event(|app, event| match event.id().as_ref() {
            SHOW_ID => show_window(app),
            TOGGLE_ID | STOP_ID => {
                let action = tray_connection_action(event.id().as_ref());
                if matches!(action, crate::runtime::RuntimeAction::Stop) {
                    if !crate::container::queue_tray_stop(app) {
                        stop_connection(app.clone());
                    }
                } else {
                    toggle_connection(app.clone(), false);
                }
            }
            DIAGNOSTICS_ID => crate::container::show_support_diagnostics(app.clone()),
            QUIT_ID => quit_application(app.clone()),
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if matches!(
                event,
                TrayIconEvent::DoubleClick {
                    button: MouseButton::Left,
                    ..
                }
            ) {
                show_window(tray.app_handle());
            }
        })
        .build(app)?;

    start_tray_refresh(app.handle().clone());
    Ok(())
}

fn tray_icon() -> Image<'static> {
    crate::tray_update::IconState {
        dark: false,
        update: false,
    }
    .image()
}

fn start_tray_refresh(app: AppHandle) {
    tauri::async_runtime::spawn(async move {
        let mut interval = tokio::time::interval(TRAY_REFRESH_INTERVAL);
        loop {
            interval.tick().await;
            refresh_tray(&app).await;
        }
    });
}

fn tray_disconnect_action(
    phase: Phase,
    intent: nelomai_client_core::ConnectionIntentStatus,
) -> bool {
    matches!(
        phase,
        Phase::Connected | Phase::Connecting | Phase::Stopping
    ) || intent != nelomai_client_core::ConnectionIntentStatus::None
}

pub(crate) fn tray_snapshot_for_display(
    mut snapshot: crate::runtime::TraySnapshot,
    slot: RuntimeSlot,
    received_at: Option<Instant>,
    now: Instant,
) -> crate::runtime::TraySnapshot {
    // Status and Poll share a channel. Age the last Poll locally while it is busy.
    if slot == RuntimeSlot::Latest
        && snapshot.disconnect
        && received_at.is_some_and(|at| now.duration_since(at) >= TRAY_REFRESH_INTERVAL * 2)
    {
        snapshot.traffic = CHECKING_TEXT.into();
    }
    snapshot
}

pub(crate) async fn runtime_presentation(app: &AppHandle) -> crate::runtime::TraySnapshot {
    // Report native visibility through the admitted V2 channel.
    let visible = app
        .get_webview_window("main")
        .and_then(|window| {
            window
                .is_visible()
                .ok()
                .zip(window.is_minimized().ok())
                .map(|(visible, minimized)| visible && !minimized)
        })
        .unwrap_or(true);
    let updater = app
        .state::<Arc<crate::updates::NativeUpdater>>()
        .inner()
        .clone();
    let _ = updater.report_desktop_visibility(visible).await;
    let application = app.state::<Arc<NativeApplication>>().inner().clone();
    let metrics = app.state::<Arc<ConnectionMetricsTracker>>().inner().clone();
    let started = Instant::now();
    let (state, confirmed) = application.state_with_confirmation().await;
    let intent = app
        .state::<Arc<crate::connection_intent::DesktopConnectionIntent>>()
        .snapshot()
        .await;
    let lease_id = state.connection.as_ref().map(|c| c.lease_id.as_str());
    tray_presentation(
        state.phase,
        confirmed,
        intent.status,
        lease_id,
        &metrics,
        started,
    )
    .await
}

async fn tray_presentation(
    phase: Phase,
    confirmed: bool,
    intent: nelomai_client_core::ConnectionIntentStatus,
    lease_id: Option<&str>,
    metrics: &ConnectionMetricsTracker,
    started: Instant,
) -> crate::runtime::TraySnapshot {
    let disconnect = tray_disconnect_action(phase, intent);
    let counters = if phase == Phase::Connected && confirmed {
        metrics.mark_observed().await;
        match lease_id {
            Some(lease_id) => metrics.snapshot(lease_id).await,
            None => None,
        }
    } else {
        None
    };
    let traffic = if phase == Phase::Connected
        && (!confirmed || started.elapsed() >= TRAY_REFRESH_INTERVAL)
    {
        CHECKING_TEXT.into()
    } else if let Some(metrics) = counters {
        format!(
            "Трафик сессии: ↓ {}  ↑ {}",
            format_bytes(metrics.received_bytes),
            format_bytes(metrics.sent_bytes)
        )
    } else if phase == Phase::Connected {
        "Трафик сессии: подсчитывается...".to_string()
    } else if disconnect {
        "Трафик сессии: подключение восстанавливается".to_string()
    } else {
        "Трафик сессии: нет подключения".to_string()
    };

    crate::runtime::TraySnapshot {
        disconnect,
        traffic,
    }
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn notify_update(app: &AppHandle, version: String) {
    use tauri_plugin_notification::NotificationExt;

    let _ = app
        .notification()
        .builder()
        .title("Доступно обновление Nelomai")
        .body(format!(
            "Найдена версия {version}. Откройте приложение для установки."
        ))
        .show();
}

#[cfg(target_os = "macos")]
pub(crate) fn notify_update(app: &AppHandle, version: String) {
    use block2::RcBlock;
    use objc2::runtime::Bool;
    use objc2_foundation::{NSBundle, NSError, NSString};
    use objc2_user_notifications::{
        UNAuthorizationOptions, UNMutableNotificationContent, UNNotificationRequest,
        UNUserNotificationCenter,
    };

    let scheduled = app.run_on_main_thread(move || {
        if NSBundle::mainBundle().bundleIdentifier().is_none() {
            eprintln!("Nelomai update notification: application bundle unavailable");
            return;
        }
        let center = UNUserNotificationCenter::currentNotificationCenter();
        let authorized = RcBlock::new(move |granted: Bool, error: *mut NSError| {
            if !granted.as_bool() || !error.is_null() {
                eprintln!("Nelomai update notification: macOS did not grant alert authorization");
                return;
            }
            let content = UNMutableNotificationContent::new();
            content.setTitle(&NSString::from_str("Доступно обновление Nelomai"));
            content.setBody(&NSString::from_str(&format!(
                "Найдена версия {version}. Откройте приложение для установки."
            )));
            let request = UNNotificationRequest::requestWithIdentifier_content_trigger(
                &NSString::from_str(&format!("nelomai-update-{version}")),
                &content,
                None,
            );
            let submitted = RcBlock::new(|error: *mut NSError| {
                if !error.is_null() {
                    eprintln!("Nelomai update notification: macOS rejected the request");
                }
            });
            UNUserNotificationCenter::currentNotificationCenter()
                .addNotificationRequest_withCompletionHandler(&request, Some(&submitted));
        });
        center.requestAuthorizationWithOptions_completionHandler(
            UNAuthorizationOptions::Alert,
            &authorized,
        );
    });
    if scheduled.is_err() {
        eprintln!("Nelomai update notification: main thread unavailable");
    }
}

async fn refresh_tray(app: &AppHandle) {
    let presentation = crate::container::tray_snapshot(app).unwrap_or_default();
    let tray = app.state::<Arc<TrayMenuState>>().inner().clone();
    let update = crate::container::update_presentation(app);
    #[cfg(windows)]
    let dark = tray
        .theme
        .lock()
        .map(|mut theme| theme.dark())
        .unwrap_or(true);
    #[cfg(not(windows))]
    let dark = crate::tray_update::system_dark();
    let icon_state = crate::tray_update::IconState { dark, update };
    if let Ok(mut last) = tray.last_icon.lock() {
        if *last != Some(icon_state) {
            if let Some(icon) = app.tray_by_id(TRAY_ID) {
                if icon
                    .set_icon_with_as_template(Some(icon_state.image()), icon_state.template())
                    .is_ok()
                {
                    *last = Some(icon_state);
                }
            }
        }
    }

    let refresh_labels = move || {
        #[cfg(target_os = "macos")]
        {
            // Changing a title can resize the open NSMenu under a pressed
            // pointer. Leave the cache untouched so the next tick retries.
            let mode = objc2_foundation::NSRunLoop::currentRunLoop().currentMode();
            // SAFETY: AppKit exports this immutable run-loop mode constant.
            if mode.as_deref() == Some(unsafe { objc2_app_kit::NSEventTrackingRunLoopMode }) {
                return;
            }
        }
        let mut last = tray
            .last_presentation
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if last
            .as_ref()
            .is_none_or(|old| old.traffic != presentation.traffic)
            && tray.traffic.set_text(&presentation.traffic).is_err()
        {
            return;
        }
        if last.as_ref().is_some_and(|old| old.disconnect) != presentation.disconnect {
            // A native menu event carries only an ID. A queued refresh can
            // run before its handler, so keep each ID's meaning immutable.
            let (next, previous) = if presentation.disconnect {
                (&tray.stop, &tray.toggle)
            } else {
                (&tray.toggle, &tray.stop)
            };
            if tray.menu.insert(next, 1).is_err() {
                return;
            }
            if tray.menu.remove(previous).is_err() {
                let _ = tray.menu.remove(next);
                return;
            }
        }
        *last = Some(presentation);
    };
    let _ = app.run_on_main_thread(refresh_labels);
}

fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["Б", "КБ", "МБ", "ГБ", "ТБ"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} {}", UNITS[unit])
    } else {
        format!("{value:.1} {}", UNITS[unit]).replace('.', ",")
    }
}

#[cfg(windows)]
static WINDOW_REBUILD_ATTEMPTED: AtomicBool = AtomicBool::new(false);

#[cfg(any(windows, test))]
fn discard_disconnected_browser(manual: bool, attempted: &AtomicBool, destroy: impl FnOnce()) {
    // Destroy queues ExitRequested(None). Give this explicit Show exactly
    // one replacement even if the startup attempt has already been spent.
    if manual {
        attempted.store(false, Ordering::Release);
    }
    destroy();
}

#[cfg(windows)]
static HIDDEN_TO_TRAY: AtomicBool = AtomicBool::new(false);

#[cfg(any(windows, test))]
fn reveal_replacement(hidden: &AtomicBool, exiting: &AtomicBool, show: impl FnOnce()) {
    if !hidden.load(Ordering::Acquire) && !exiting.load(Ordering::Acquire) {
        show();
    }
}

#[cfg(windows)]
fn browser_exited(pid: u32) -> bool {
    use windows_sys::Win32::{
        Foundation::{CloseHandle, GetLastError, ERROR_INVALID_PARAMETER, WAIT_OBJECT_0},
        System::Threading::{OpenProcess, WaitForSingleObject, PROCESS_SYNCHRONIZE},
    };
    if pid == 0 {
        return false;
    }
    // SAFETY: query only the reported PID and never wait on the UI thread.
    unsafe {
        let handle = OpenProcess(PROCESS_SYNCHRONIZE, 0, pid);
        if handle.is_null() {
            return GetLastError() == ERROR_INVALID_PARAMETER;
        }
        let exited = WaitForSingleObject(handle, 0) == WAIT_OBJECT_0;
        CloseHandle(handle);
        exited
    }
}

// A WebView2 browser exit can leave the native window registered. Only
// discard a disconnected controller, never a slow or hidden frontend.
#[cfg(windows)]
pub(crate) fn check_windows_browser(window: &tauri::WebviewWindow, manual: bool) {
    let candidate = window.clone();
    let _ = window.with_webview(move |webview| {
        let mut pid = 0;
        // SAFETY: with_webview runs on the controller's owning UI thread.
        let result = unsafe {
            webview
                .controller()
                .CoreWebView2()
                .and_then(|core| core.BrowserProcessId(&mut pid))
        };
        let disconnected = match result {
            Ok(()) => browser_exited(pid),
            // RPC_E_DISCONNECTED, RO_E_CLOSED, HRESULT_FROM_WIN32(ERROR_INVALID_STATE).
            Err(error) => matches!(error.code().0 as u32, 0x80010108 | 0x80000013 | 0x8007139f),
        };
        if disconnected && !EXIT_RUNNING.load(Ordering::Acquire) {
            discard_disconnected_browser(manual, &WINDOW_REBUILD_ATTEMPTED, || {
                let _ = candidate.destroy();
            });
        }
    });
}

#[cfg(any(windows, test))]
fn admit_window_rebuild(
    automatic: bool,
    exiting: bool,
    attempted: &AtomicBool,
    busy: &AtomicBool,
) -> bool {
    if exiting || busy.swap(true, Ordering::AcqRel) {
        return false;
    }
    if automatic && attempted.swap(true, Ordering::AcqRel) {
        busy.store(false, Ordering::Release);
        return false;
    }
    true
}

#[cfg(windows)]
pub(crate) fn rebuild_window(app: &AppHandle, automatic: bool) -> bool {
    static BUSY: AtomicBool = AtomicBool::new(false);
    if !admit_window_rebuild(
        automatic,
        EXIT_RUNNING.load(Ordering::Acquire),
        &WINDOW_REBUILD_ATTEMPTED,
        &BUSY,
    ) {
        // Keep the runtime reachable from the tray after the automatic
        // budget is spent. Only an explicit Quit should terminate it.
        return !EXIT_RUNNING.load(Ordering::Acquire);
    }
    // WebView2 creation must not block the main event loop on Windows.
    let app = app.clone();
    tauri::async_runtime::spawn_blocking(move || {
        if !EXIT_RUNNING.load(Ordering::Acquire) && app.get_webview_window("main").is_none() {
            if let Some(config) = app.config().app.windows.iter().find(|w| w.label == "main") {
                let result = tauri::WebviewWindowBuilder::from_config(&app, config)
                    .and_then(|builder| builder.visible(false).focused(false).build());
                if let Ok(window) = result.as_ref() {
                    let replacement = window.clone();
                    let _ = app.run_on_main_thread(move || {
                        reveal_replacement(&HIDDEN_TO_TRAY, &EXIT_RUNNING, || {
                            let _ = replacement.show();
                            let _ = replacement.set_focus();
                        });
                    });
                }
                if let Some(log) = app.try_state::<Arc<AppDiagnostics>>() {
                    log.record_named(
                        if result.is_ok() {
                            "startup.window_rebuilt"
                        } else {
                            "startup.window_rebuild_failed"
                        },
                        None,
                        None,
                        None,
                    );
                }
            }
        }
        BUSY.store(false, Ordering::Release);
    });
    true
}

pub fn show_window(app: &AppHandle) {
    if crate::container::queue_action(app, crate::runtime::RuntimeAction::Show) {
        return;
    }
    #[cfg(target_os = "macos")]
    {
        DOCK_VISIBILITY_GENERATION.fetch_add(1, Ordering::AcqRel);
        let _ = app.set_dock_visibility(true);
    }

    #[cfg(windows)]
    HIDDEN_TO_TRAY.store(false, Ordering::Release);
    let Some(window) = app.get_webview_window("main") else {
        #[cfg(windows)]
        rebuild_window(app, false);
        return;
    };
    #[cfg(windows)]
    check_windows_browser(&window, true);
    let _ = window.show();
    let _ = window.unminimize();
    let _ = window.set_focus();
}

pub fn hide_window(window: &tauri::Window) {
    #[cfg(windows)]
    HIDDEN_TO_TRAY.store(true, Ordering::Release);
    let _ = window.hide();
    #[cfg(target_os = "macos")]
    hide_dock_when_window_stays_hidden(window.app_handle().clone());
}

pub(crate) fn close_runtime_window(close_to_tray: bool, hide: impl FnOnce(), quit: impl FnOnce()) {
    if close_to_tray {
        hide();
    } else {
        quit();
    }
}

#[cfg(target_os = "macos")]
fn hide_dock_when_window_stays_hidden(app: AppHandle) {
    let generation = DOCK_VISIBILITY_GENERATION
        .fetch_add(1, Ordering::AcqRel)
        .wrapping_add(1);
    let _ = app.set_dock_visibility(false);
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(DOCK_HIDE_RETRY_DELAY).await;
        if DOCK_VISIBILITY_GENERATION.load(Ordering::Acquire) != generation {
            return;
        }
        let window_is_hidden = app
            .get_webview_window("main")
            .and_then(|window| window.is_visible().ok())
            .is_none_or(|visible| !visible);
        if window_is_hidden {
            let _ = app.set_dock_visibility(false);
        }
    });
}

#[cfg(windows)]
pub fn set_tray_visible<R: Runtime>(app: &AppHandle<R>, visible: bool) {
    if let Some(tray) = app.tray_by_id(TRAY_ID) {
        let _ = tray.set_visible(visible);
    }
}

fn tray_connection_action(id: &str) -> crate::runtime::RuntimeAction {
    if id == STOP_ID {
        crate::runtime::RuntimeAction::Stop
    } else {
        crate::runtime::RuntimeAction::Toggle
    }
}

pub(crate) fn stop_connection(app: AppHandle) {
    // Stop can cancel an attempt already running from the tray.
    if STOP_RUNNING.swap(true, Ordering::AcqRel) {
        return;
    }
    tauri::async_runtime::spawn(async move {
        let application = app.state::<Arc<NativeApplication>>().inner().clone();
        let result = commands::stop_connection_for_user(&app, application.as_ref()).await;
        STOP_RUNNING.store(false, Ordering::Release);
        report_connection_change(&app, "stop", result.err());
    });
}

fn report_connection_change(
    app: &AppHandle,
    action: &'static str,
    error: Option<commands::CommandError>,
) {
    if error.is_some() {
        show_window(app);
    }
    let _ = app.emit(
        "native-connection-changed",
        NativeConnectionChangedEvent { error, action },
    );
}

pub(crate) fn toggle_connection(app: AppHandle, disconnect: bool) {
    if crate::container::queue_action(&app, crate::runtime::RuntimeAction::Toggle) {
        return;
    }
    if TOGGLE_RUNNING.swap(true, Ordering::AcqRel) {
        return;
    }
    tauri::async_runtime::spawn(async move {
        let application = app.state::<Arc<NativeApplication>>().inner().clone();
        let action = if disconnect { "stop" } else { "start" };
        let result = commands::quick_toggle(&app, application.as_ref(), false, disconnect).await;
        TOGGLE_RUNNING.store(false, Ordering::Release);
        report_connection_change(&app, action, result.err());
    });
}

pub fn quit_application(app: AppHandle) {
    if crate::container::queue_action(&app, crate::runtime::RuntimeAction::Quit) {
        return;
    }
    if EXIT_RUNNING.swap(true, Ordering::AcqRel) {
        return;
    }
    tauri::async_runtime::spawn(async move {
        if !confirm_application_quit(&app).await {
            EXIT_RUNNING.store(false, Ordering::Release);
            return;
        }
        let installed = app
            .state::<Arc<crate::updates::NativeUpdater>>()
            .status()
            .await
            .is_ok_and(|status| status.phase == "ready_to_restart");
        let switching = app
            .state::<Arc<crate::runtime_control::RuntimeControls>>()
            .status()
            .await
            .is_ok_and(|status| {
                status.restart_required()
                    || (status.switch_id.is_some()
                        && status.phase.is_some_and(|phase| {
                            phase != nelomai_client_container::SwitchPhase::Complete
                        }))
            });
        if installed || switching {
            // This status only chooses the route. Common independently
            // validates the successful-install stop proof before using it.
            if let Ok(owner) = crate::runtime::native() {
                if owner
                    .control(crate::runtime::NativeControl::Exit {
                        reason: crate::runtime::NativeExitReason::Shutdown,
                    })
                    .await
                    .is_ok()
                {
                    app.exit(0);
                    return;
                }
            }
            if switching {
                EXIT_RUNNING.store(false, Ordering::Release);
                return;
            }
        }
        let application = app.state::<Arc<NativeApplication>>().inner().clone();
        let result = commands::stop_for_shutdown(&app, application.as_ref()).await;
        match result {
            Ok(()) => {
                let diagnostics = app.state::<Arc<AppDiagnostics>>().inner().clone();
                let tunnel = app.state::<Arc<crate::platform::PlatformTunnelController>>();
                let _ = tokio::time::timeout(
                    std::time::Duration::from_secs(5),
                    crate::flush_shutdown_diagnostics(&application, &diagnostics, tunnel.inner()),
                )
                .await;
                if let Ok(owner) = crate::runtime::native() {
                    let _ = owner
                        .control(crate::runtime::NativeControl::Exit {
                            reason: crate::runtime::NativeExitReason::Shutdown,
                        })
                        .await;
                }
                app.exit(0);
            }
            Err(error) => {
                EXIT_RUNNING.store(false, Ordering::Release);
                show_window(&app);
                let _ = app.emit(
                    "native-connection-changed",
                    NativeConnectionChangedEvent {
                        error: Some(error),
                        action: "stop",
                    },
                );
            }
        }
    });
}

pub(crate) async fn confirm_application_quit(app: &AppHandle) -> bool {
    let (respond, answer) = tokio::sync::oneshot::channel();
    show_shutdown_confirmation(
        app,
        "Выход из Nelomai",
        "При выходе VPN и Kill Switch будут отключены. Трафик сможет идти напрямую. Выйти из Nelomai?",
        move |confirmed| {
            let _ = respond.send(confirmed);
        },
    );
    answer.await.unwrap_or(false)
}

pub(crate) fn show_shutdown_confirmation(
    app: &AppHandle,
    title: &str,
    message: &str,
    respond: impl FnOnce(bool) + Send + 'static,
) {
    use tauri_plugin_dialog::{DialogExt, MessageDialogButtons, MessageDialogKind};
    app.dialog()
        .message(message)
        .title(title)
        .kind(MessageDialogKind::Warning)
        .buttons(MessageDialogButtons::OkCancelCustom(
            "Продолжить".into(),
            "Отмена".into(),
        ))
        .show(respond);
}

#[cfg(test)]
mod tests {
    use super::format_bytes;

    #[tokio::test]
    async fn unconfirmed_connection_keeps_stop_and_hides_traffic_until_confirmed() {
        use nelomai_client_core::{ConnectionIntentStatus as Intent, Phase};
        let metrics = super::ConnectionMetricsTracker::new();
        metrics
            .record(
                "lease",
                nelomai_client_tunnel::TunnelMetrics {
                    received_bytes: 1536,
                    sent_bytes: 42,
                    ..Default::default()
                },
                None,
            )
            .await;
        let present = |confirmed, started| {
            super::tray_presentation(
                Phase::Connected,
                confirmed,
                Intent::None,
                Some("lease"),
                &metrics,
                started,
            )
        };
        let pending = present(false, super::Instant::now()).await;
        assert!(pending.disconnect);
        assert_eq!(pending.traffic, "Уточняем состояние VPN");
        let late = present(
            true,
            super::Instant::now() - std::time::Duration::from_secs(1),
        )
        .await;
        assert_eq!(late, pending);
        let running = present(true, super::Instant::now()).await;
        assert!(running.disconnect);
        assert_eq!(running.traffic, "Трафик сессии: ↓ 1,5 КБ  ↑ 42 Б");
    }

    #[test]
    fn replacement_respects_tray_and_quit_until_explicit_show() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let hidden = AtomicBool::new(true);
        let exiting = AtomicBool::new(false);
        super::reveal_replacement(&hidden, &exiting, || panic!("hidden"));
        hidden.store(false, Ordering::Release);
        let mut visible = false;
        super::reveal_replacement(&hidden, &exiting, || visible = true);
        assert!(visible);
        exiting.store(true, Ordering::Release);
        super::reveal_replacement(&hidden, &exiting, || panic!("quitting"));
    }

    #[test]
    fn lost_window_rebuild_is_bounded_and_manual_show_can_retry() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let attempted = AtomicBool::new(false);
        let busy = AtomicBool::new(false);
        let admit = |auto, exiting| super::admit_window_rebuild(auto, exiting, &attempted, &busy);
        assert!(!admit(true, true));
        assert!(admit(true, false));
        assert!(!admit(false, false));
        busy.store(false, Ordering::Release);
        assert!(!admit(true, false));
        super::discard_disconnected_browser(false, &attempted, || assert!(!admit(true, false)));
        super::discard_disconnected_browser(true, &attempted, || assert!(admit(true, false)));
        busy.store(false, Ordering::Release);
        assert!(!admit(true, false));
        assert!(!admit(false, true));
        assert!(admit(false, false));
    }

    #[test]
    fn late_latest_poll_hides_traffic_but_keeps_stop_until_fresh_poll() {
        use super::{tray_snapshot_for_display, Instant, RuntimeSlot};
        use std::time::Duration;
        let snapshot = crate::runtime::TraySnapshot {
            disconnect: true,
            traffic: "Трафик сессии: ↓ 1,5 КБ  ↑ 42 Б".into(),
        };
        let received = Instant::now();
        let deadline = received + Duration::from_secs(2);
        let display = |slot, at, now| tray_snapshot_for_display(snapshot.clone(), slot, at, now);
        assert_eq!(
            display(
                RuntimeSlot::Latest,
                Some(received),
                deadline - Duration::from_millis(1)
            ),
            snapshot
        );
        let stale = display(RuntimeSlot::Latest, Some(received), deadline);
        assert!(stale.disconnect);
        assert_eq!(stale.traffic, "Уточняем состояние VPN");
        assert_eq!(
            display(RuntimeSlot::Latest, Some(deadline), deadline),
            snapshot
        );
        assert_eq!(
            display(RuntimeSlot::Stable, Some(received), deadline),
            snapshot
        );
        let warning = crate::runtime::TraySnapshot {
            disconnect: true,
            traffic: "Остановка VPN требует повторной попытки".into(),
        };
        assert_eq!(
            tray_snapshot_for_display(warning.clone(), RuntimeSlot::Latest, None, deadline),
            warning
        );
        let idle = crate::runtime::TraySnapshot::default();
        assert_eq!(
            tray_snapshot_for_display(idle.clone(), RuntimeSlot::Latest, Some(received), deadline),
            idle
        );
    }

    #[test]
    fn recovery_keeps_tray_disconnect_action() {
        use nelomai_client_core::{ConnectionIntentStatus as Intent, Phase};
        assert!(super::tray_disconnect_action(
            Phase::Error,
            Intent::Recovering
        ));
        assert!(super::tray_disconnect_action(
            Phase::Error,
            Intent::BlockedTerminal
        ));
        assert!(super::tray_disconnect_action(
            Phase::Connecting,
            Intent::None
        ));
        assert!(super::tray_disconnect_action(
            Phase::Connected,
            Intent::None
        ));
        assert!(!super::tray_disconnect_action(Phase::Ready, Intent::None));
    }

    #[test]
    fn tray_disconnect_preserves_explicit_stop_for_latest_and_legacy_toggle_for_stable() {
        use crate::runtime::NativeReply;
        use nelomai_contracts::RuntimeSlot;
        let action = super::tray_connection_action(super::STOP_ID);
        for (slot, expected) in [
            (RuntimeSlot::Latest, "stop"),
            (RuntimeSlot::Stable, "toggle"),
        ] {
            let reply = serde_json::to_value(NativeReply::Actions {
                actions: vec![action.for_runtime_slot(slot)],
            })
            .unwrap();
            assert_eq!(reply["actions"], serde_json::json!([expected]));
        }
        assert!(matches!(
            super::tray_connection_action(super::TOGGLE_ID),
            crate::runtime::RuntimeAction::Toggle
        ));
    }

    #[test]
    fn closing_to_tray_never_requests_common_process_exit() {
        let events = std::cell::RefCell::new(Vec::new());
        super::close_runtime_window(
            true,
            || events.borrow_mut().push("hide"),
            || events.borrow_mut().push("common-exit"),
        );
        assert_eq!(*events.borrow(), ["hide"]);
        events.borrow_mut().clear();
        super::close_runtime_window(
            false,
            || events.borrow_mut().push("hide"),
            || events.borrow_mut().push("common-exit"),
        );
        assert_eq!(*events.borrow(), ["common-exit"]);
    }

    #[test]
    fn formats_session_traffic_for_the_tray() {
        assert_eq!(format_bytes(900), "900 Б");
        assert_eq!(format_bytes(1_536), "1,5 КБ");
        assert_eq!(format_bytes(5 * 1024 * 1024), "5,0 МБ");
    }
}
