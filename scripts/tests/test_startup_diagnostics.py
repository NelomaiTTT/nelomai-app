"""Exercise the real Rust startup logger without compiling the application."""
import os
import re
import shutil
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]


class StartupDiagnosticsTests(unittest.TestCase):
    def test_duplicate_common_cannot_reach_updater_cache_recovery(self):
        container = (ROOT / "src-tauri/src/container.rs").read_text()
        block = container.split("let api = nelomai_client_api::ClientApi::new(PANEL_BASE)?;", 1)[1]
        block = block.split('stage = "native.bind_identity";', 1)[0]
        driver = """
use std::{io, path::{Path, PathBuf}, sync::{Arc, Mutex, atomic::{AtomicBool, AtomicUsize, Ordering}}};
static OWNED: AtomicBool = AtomicBool::new(true);
static RECOVERIES: AtomicUsize = AtomicUsize::new(0);
static SUPPORT_ROOTS: AtomicUsize = AtomicUsize::new(0);
static PROTECTION_READS: AtomicUsize = AtomicUsize::new(0);
const PANEL_BASE: &str = "fixture";
#[derive(Clone)] struct App;
impl App {
    fn handle(&self) -> &Self { self }
    fn manage(&self, root: support_diagnostics::SupportDataRoot) -> bool {
        assert_eq!(root.0, Path::new("fixture-data"));
        assert_eq!(RECOVERIES.load(Ordering::SeqCst), 0);
        SUPPORT_ROOTS.fetch_add(1, Ordering::SeqCst);
        true
    }
}
mod support_diagnostics { pub struct SupportDataRoot(pub std::path::PathBuf); }
mod nelomai_client_api {
    #[derive(Clone)] pub struct ClientApi;
    impl ClientApi {
        pub fn new(_: &str) -> std::io::Result<Self> { Ok(Self) }
        pub fn set_killswitch_recovery(&self, enabled: bool) { assert!(enabled); }
    }
}
mod preferences {
    use super::*;
    pub struct KillSwitchStore;
    pub struct Preference { pub enabled: bool }
    impl KillSwitchStore {
        pub fn open(path: PathBuf) -> io::Result<Self> {
            assert_eq!(path, Path::new("fixture-data/killswitch.json"));
            PROTECTION_READS.fetch_add(1, Ordering::SeqCst);
            Ok(Self)
        }
        pub fn get(&self) -> Preference { Preference { enabled: true } }
    }
}
mod nelomai_client_storage {
    pub struct SystemRecordFactory;
    impl SystemRecordFactory { pub fn new(_: &str, _: Option<std::path::PathBuf>) -> Self { Self } }
}
mod nelomai_client_updater { pub trait UpdateBackend {} }
mod platform { pub mod updater {
    pub struct DesktopUpdateBackend;
    impl crate::nelomai_client_updater::UpdateBackend for DesktopUpdateBackend {}
    impl DesktopUpdateBackend {
        pub(crate) fn from_build(_: crate::App, _: crate::nelomai_client_api::ClientApi)
            -> std::io::Result<Self> {
            crate::RECOVERIES.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(Self)
        }
    }
} }
mod startup { pub fn stage(_: &str) {} }
mod commands { pub fn current_platform() {} }
mod tokio { pub mod sync { pub use std::sync::Mutex; } }
#[derive(Default)] struct NativeOperationState;
struct NativeStop {
    child: Mutex<Option<()>>, exit_owner: (), tunnel: Arc<()>,
    operation: Arc<Mutex<NativeOperationState>>, killswitch_preference: Option<PathBuf>,
}
struct DesktopShutdownPrompt { app: App, active: Arc<Mutex<()>> }
struct RuntimeClientProfile { platform: (), platform_version: Option<()>, architecture: String }
struct DesktopBackground;
struct HostNativePorts {
    stop: Arc<NativeStop>, force: Arc<NativeStop>, background: Arc<DesktopBackground>,
    updater: Option<Arc<dyn nelomai_client_updater::UpdateBackend>>,
    storage: Option<()>, relaunch: Option<()>,
}
type HostError = io::Error;
struct PreparedHost {
    owner: Owner,
    #[cfg(target_os = "macos")]
    records: Arc<()>,
}
struct Owner(PathBuf);
impl Owner { fn root(&self) -> &Path { &self.0 } }
fn prepare_host(
    data: &Path, _: &Path, _: Option<&[u8]>, _: &str, _: &str,
    _: impl FnOnce() -> nelomai_client_storage::SystemRecordFactory,
) -> io::Result<PreparedHost> {
    claim_owner(data)
}
#[cfg(target_os = "macos")]
fn prepare_macos_host(data: &Path, _: &Path, _: &[u8]) -> io::Result<PreparedHost> {
    claim_owner(data)
}
fn claim_owner(data: &Path) -> io::Result<PreparedHost> {
    if OWNED.swap(true, Ordering::SeqCst) {
        return Err(io::ErrorKind::WouldBlock.into());
    }
    Ok(PreparedHost {
        owner: Owner(data.to_owned()),
        #[cfg(target_os = "macos")]
        records: Arc::new(()),
    })
}
struct CommonHost;
impl CommonHost {
    fn open(
        data: &Path, resources: &Path, key: Option<&[u8]>, platform: &str, architecture: &str,
        records: impl FnOnce() -> nelomai_client_storage::SystemRecordFactory,
        _: nelomai_client_api::ClientApi, _: RuntimeClientProfile, _: HostNativePorts,
    ) -> io::Result<Self> {
        prepare_host(data, resources, key, platform, architecture, records)?;
        Ok(Self)
    }
    fn from_prepared(
        _: PreparedHost, _: nelomai_client_api::ClientApi, _: RuntimeClientProfile, _: HostNativePorts,
    ) -> io::Result<Self> { Ok(Self) }
    fn set_shutdown_consent(&self, _: Arc<DesktopShutdownPrompt>) -> io::Result<()> { Ok(()) }
}
fn launch_common() -> io::Result<()> {
    let app = App;
    let data = PathBuf::from("fixture-data");
    let resources = PathBuf::from("fixture-resources");
    let key = [];
    #[cfg(not(target_os = "macos"))]
    let fallback = None;
    let tunnel = Arc::new(());
    let stage;
    let api = nelomai_client_api::ClientApi::new(PANEL_BASE)?;
    %s
    Ok(())
}
fn main() {
    assert_eq!(launch_common().unwrap_err().kind(), io::ErrorKind::WouldBlock);
    assert_eq!(RECOVERIES.load(Ordering::SeqCst), 0, "duplicate Common touched updater cache");
    assert_eq!(SUPPORT_ROOTS.load(Ordering::SeqCst), 0, "duplicate Common registered a diagnostics root");
    assert_eq!(PROTECTION_READS.load(Ordering::SeqCst), 0, "duplicate Common read protection settings");
    OWNED.store(false, Ordering::SeqCst);
    launch_common().unwrap();
    assert_eq!(SUPPORT_ROOTS.load(Ordering::SeqCst), 1);
    assert_eq!(RECOVERIES.load(Ordering::SeqCst), 1);
    assert_eq!(PROTECTION_READS.load(Ordering::SeqCst), 1);
}
""" % block
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "common_owner.rs"
            binary = root / ("probe.exe" if os.name == "nt" else "probe")
            source.write_text(driver)
            compiled = subprocess.run(
                ["rustc", "--edition=2021", str(source), "-o", str(binary)],
                capture_output=True, text=True,
            )
            self.assertEqual(compiled.returncode, 0, compiled.stderr)
            result = subprocess.run([str(binary)], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_pre_auth_verification_failure_reaches_report_only_setup(self):
        container = (ROOT / "src-tauri/src/container.rs").read_text()
        entry = container.split("pub fn run() {", 1)[1].split(
            "\n    let mut context", 1
        )[0]
        handoff_type = container.split("enum PreAuthHandoff {", 1)[1].split(
            "\nfn pre_auth_handoff(", 1
        )[0]
        # Exercise the real command routing, builder configuration and setup
        # guard with spies for actual host setup, handoff and window creation.
        start = entry.index("                use base64::Engine;")
        end = entry.index("\n            });", start)
        entry = entry[:start] + 'println!("normal setup");\n                Ok(())' + entry[end:]
        driver = """
use std::{io, path::{Path, PathBuf}};
mod startup {
    pub fn stage(_: &str) {}
    pub fn error(_: &str, _: &dyn std::error::Error) {}
    pub fn setup<T>(run: impl FnOnce() -> Result<T, Box<dyn std::error::Error>>)
        -> Result<T, Box<dyn std::error::Error>> { run() }
}
mod semver {
    #[derive(PartialEq, Eq, PartialOrd, Ord)]
    pub struct Version;
    impl Version { pub fn parse(_: &str) -> Result<Self, ()> { Ok(Self) } }
}
struct Runtime;
impl Runtime { fn container_version(&self) -> &str { "0.4.2" } }
fn verify_layout(path: &Path) -> io::Result<Runtime> {
    println!("verify");
    if path == Path::new("invalid") { return Err(io::ErrorKind::InvalidData.into()); }
    Ok(Runtime)
}
fn scenario() -> String { std::env::var("PRE_AUTH_SCENARIO").unwrap() }
#[cfg(unix)]
mod libc {
    pub unsafe fn geteuid() -> u32 { u32::from(super::scenario() != "root") }
}
enum PreAuthHandoff {%s
fn pre_auth_handoff() -> Result<PreAuthHandoff, PreAuthFailure> {
    println!("handoff");
    match scenario().as_str() {
        "executable" => Err(PreAuthFailure::CommonExecutableUnavailable),
        #[cfg(windows)]
        "protected path" => Err(PreAuthFailure::CommonExecutableUntrusted),
        #[cfg(unix)]
        "manifest" => Err(PreAuthFailure::CandidateLayoutRejected),
        #[cfg(unix)]
        "installed manifest" => Err(PreAuthFailure::InstalledLayoutRejected),
        #[cfg(unix)]
        "installer failure" => Err(PreAuthFailure::InstallationFailed),
        #[cfg(unix)]
        "relaunch failure" => Err(PreAuthFailure::RelaunchFailed),
        #[cfg(unix)]
        "cancelled" => Ok(PreAuthHandoff::Declined(io::Error::other("cancelled"))),
        #[cfg(target_os = "macos")]
        "notice" => Ok(PreAuthHandoff::Declined(io::ErrorKind::WouldBlock.into())),
        #[cfg(target_os = "macos")]
        "complete" => Ok(PreAuthHandoff::Complete),
        "continue" => Ok(PreAuthHandoff::Continue),
        _ => panic!("unexpected handoff"),
    }
}
mod support_diagnostics {
    #[derive(Default)] pub struct SupportReportState;
}
#[macro_export]
macro_rules! generate_handler {
    ($($name:path),* $(,)?) => { [$(stringify!($name)),*] };
}
mod tauri {
    pub use crate::generate_handler;
    #[derive(Default)] pub struct Builder(Vec<&'static str>);
    impl Builder {
        pub fn plugin(mut self, plugin: &'static str) -> Self { self.0.push(plugin); self }
        pub fn manage(self, _: super::support_diagnostics::SupportReportState) -> Self { self }
        pub fn invoke_handler(self, handlers: [&str; 3]) -> Self {
            assert!(handlers[0].ends_with("app_collect_support_diagnostics"));
            assert!(handlers[1].ends_with("app_save_support_diagnostics"));
            assert!(handlers[2].ends_with("app_send_support_diagnostics"));
            self
        }
        pub fn setup(self, run: impl FnOnce(&mut super::App)
            -> Result<(), Box<dyn std::error::Error>>) -> Self {
            for plugin in &self.0 { println!("plugin {plugin}"); }
            run(&mut super::App).unwrap();
            self
        }
    }
}
mod tauri_plugin_updater {
    pub struct Builder;
    impl Builder {
        pub fn new() -> Self { Self }
        pub fn build(self) -> &'static str { "updater" }
    }
}
mod tauri_plugin_notification { pub fn init() -> &'static str { "notification" } }
mod tauri_plugin_dialog { pub fn init() -> &'static str { "dialog" } }
#[cfg(windows)]
mod tauri_plugin_single_instance {
    pub fn init(_: impl FnOnce(&super::App, (), ())) -> &'static str { "single instance" }
}
#[cfg(windows)]
enum RuntimeAction { Show }
#[cfg(windows)]
fn queue_action(_: &App, _: RuntimeAction) {}
struct App;
impl App { fn handle(&self) -> &Self { self } }
fn show_startup_failure(_: &App, stage: &str, reason: Option<&str>) -> io::Result<()> {
    println!("report {stage} {}", reason.unwrap());
    Ok(())
}
fn main() { %s
}
""" % (handoff_type, entry)
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "pre_auth.rs"
            binary = source.with_suffix(".exe" if os.name == "nt" else "")
            source.write_text(driver)
            compiled = subprocess.run(
                ["rustc", "--edition=2021", str(source), "-o", str(binary)],
                env={**os.environ, "CARGO_PKG_VERSION": "0.4.2"}, capture_output=True, text=True,
            )
            self.assertEqual(compiled.returncode, 0, compiled.stderr)
            terminal = [("executable", "common_executable_unavailable")]
            if os.name == "nt":
                terminal.append(("protected path", "common_executable_untrusted"))
            else:
                terminal.extend([
                    ("manifest", "candidate_layout_rejected"),
                    ("installed manifest", "installed_layout_rejected"),
                    ("installer failure", "installation_failed"),
                    ("relaunch failure", "relaunch_failed"),
                ])
            normal_plugins = ["plugin single instance"] if os.name == "nt" else []
            normal_plugins.extend(["plugin updater", "plugin notification", "plugin dialog"])
            cases = [
                (scenario, [], 0, ["handoff", "plugin dialog", f"report common.pre_auth_handoff {reason}"])
                for scenario, reason in terminal
            ] + [
                ("continue", [], 0, ["handoff", *normal_plugins, "normal setup"]),
                ("root", ["--verify-runtime-layout", "valid"], 0, ["verify"]),
                ("root", ["--verify-runtime-layout", "invalid"], 1, ["verify"]),
                ("root", ["--verify-runtime-layout"], 1, []),
            ]
            if os.name != "nt":
                cases.extend([("root", [], 1, []), ("cancelled", [], 1, ["handoff"])])
            if sys.platform == "darwin":
                cases.extend([("complete", [], 0, ["handoff"]), ("notice", [], 1, ["handoff"])])
            for scenario, args, code, output in cases:
                with self.subTest(scenario=scenario, args=args):
                    result = subprocess.run(
                        [str(binary), *args], env={**os.environ, "PRE_AUTH_SCENARIO": scenario},
                        capture_output=True, text=True,
                    )
                    self.assertEqual(result.returncode, code, result.stderr)
                    self.assertEqual(result.stdout.splitlines(), output)

    @unittest.skipUnless(shutil.which("node"), "Node.js unavailable")
    def test_common_diagnostics_page_has_support_and_interruption_modes(self):
        script = ROOT / "static/startup-failure.js"
        driver = """
const fs = require("node:fs");
const vm = require("node:vm");
const assert = require("node:assert/strict");
const source = fs.readFileSync(process.argv[1], "utf8");
for (const hash of ["", "#support", "#interrupted"]) {
  const nodes = new Map();
  const document = {
    addEventListener() {},
    getElementById(id) {
      if (!nodes.has(id)) nodes.set(id, {
        hidden: false, open: false, textContent: "",
        addEventListener() {},
        show() { this.open = true; },
      });
      return nodes.get(id);
    },
  };
  vm.runInNewContext(source, { document, window: { location: { hash } } });
  const get = document.getElementById;
  assert.equal(get("failure-copy").hidden, hash === "#support");
  assert.equal(get("diagnostics").open, hash === "#support");
  if (hash === "#interrupted") {
    assert.equal(get("failure-title").textContent, "Работа Nelomai прервана");
  }
}
"""
        result = subprocess.run(["node", "--eval", driver, str(script)], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_startup_failure_close_preserves_window_until_guarded_exit(self):
        container = (ROOT / "src-tauri/src/container.rs").read_text()
        failure_window = container.split('fn show_startup_failure(', 1)[1]
        handler = failure_window.split('window.on_window_event(move |event| {', 1)[1].split('\n    });', 1)[0]
        queue = container.split("pub(crate) fn queue_action(", 1)[1].split(
            "\npub(crate) fn tray_snapshot", 1
        )[0]
        # The verified child is alive and never polls. Execute the real Close
        # and queue code. A failed guarded stop must leave a retry available.
        driver = '''use std::{any::Any, collections::VecDeque, future::Future,
    sync::{Arc, Mutex, OnceLock, atomic::{AtomicBool, AtomicUsize, Ordering}},
    task::{Context, Waker}};
#[derive(Clone)]
struct Handle {
    state: Option<Arc<CommonState>>,
    stage: Option<support_diagnostics::CommonFailureStage>,
    exited: Arc<AtomicBool>,
    consent: Arc<AtomicBool>,
}
impl Handle {
    fn exit(&self, _: i32) { self.exited.store(true, Ordering::SeqCst); }
    fn get_webview_window(&self, _: &str) -> Option<Window> { None }
    fn try_state<T: 'static>(&self) -> Option<State<'_, T>> {
        let common = self.state.as_ref().and_then(|s| (s as &dyn Any).downcast_ref::<T>());
        let stage = self.stage.as_ref().and_then(|s| (s as &dyn Any).downcast_ref::<T>());
        common.or(stage).map(State)
    }
}
struct State<'a, T>(&'a T);
impl<T> State<'_, T> { fn inner(&self) -> &T { self.0 } }
struct Window;
impl Window {
    fn unminimize(&self) -> Result<(), ()> { Ok(()) }
    fn set_focus(&self) -> Result<(), ()> { Ok(()) }
}
struct Api(Arc<AtomicBool>);
impl Api { fn prevent_close(&self) { self.0.store(true, Ordering::SeqCst); } }
mod tauri {
    pub enum WindowEvent { CloseRequested { api: super::Api }, Other }
    pub(super) type AppHandle = super::Handle;
    pub mod async_runtime {
        use super::super::*;
        pub fn spawn(future: impl Future<Output = ()>) {
            let mut future = std::pin::pin!(future);
            assert!(future.as_mut().poll(&mut Context::from_waker(Waker::noop())).is_ready());
        }
    }
}
mod support_diagnostics { #[derive(Clone)] pub struct CommonFailureStage; }
mod desktop {
    pub async fn confirm_application_quit(app: &super::Handle) -> bool {
        app.consent.load(std::sync::atomic::Ordering::SeqCst)
    }
}
enum RuntimeAction { Quit, Show }
enum CommonFinish { Quit }
struct Child;
impl Child { fn exited(&mut self) -> Result<bool, ()> { Ok(false) } }
struct Stop { child: Mutex<Option<Child>> }
struct Host;
impl Host {
    fn runtime_switch_blocks_native_start(&self, _: bool) -> Result<bool, ()> { Ok(false) }
}
struct CommonState {
    stop: Stop,
    host: Host,
    runtime_failure_cleanup: OnceLock<bool>,
    actions: Mutex<VecDeque<RuntimeAction>>,
    finish_attempts: AtomicUsize,
}
impl CommonState {
    async fn finish(&self, app: Handle, _: CommonFinish, acknowledged: bool) {
        assert!(!acknowledged);
        if self.finish_attempts.fetch_add(1, Ordering::SeqCst) == 1 { app.exit(0); }
    }
}
fn queue_action(%s
fn main() {
    for managed in [true, false] {
        let state = Arc::new(CommonState {
            stop: Stop { child: Mutex::new(Some(Child)) },
            host: Host,
            runtime_failure_cleanup: OnceLock::new(),
            actions: Mutex::new(VecDeque::new()),
            finish_attempts: AtomicUsize::new(0),
        });
        let exited = Arc::new(AtomicBool::new(false));
        let consent = Arc::new(AtomicBool::new(false));
        let handle = Handle {
            state: managed.then(|| state.clone()),
            stage: Some(support_diagnostics::CommonFailureStage),
            exited: exited.clone(),
            consent: consent.clone(),
        };
        let callback = move |event: &tauri::WindowEvent| { %s };
        callback(&tauri::WindowEvent::Other);
        assert!(!exited.load(Ordering::SeqCst));
        if managed {
            let prevented = Arc::new(AtomicBool::new(false));
            callback(&tauri::WindowEvent::CloseRequested { api: Api(prevented.clone()) });
            assert!(prevented.load(Ordering::SeqCst));
            assert!(!exited.load(Ordering::SeqCst));
            assert_eq!(state.finish_attempts.load(Ordering::SeqCst), 0);
            assert!(state.actions.lock().unwrap().is_empty());
        }
        consent.store(true, Ordering::SeqCst);
        for attempt in 1..=2 {
            let prevented = Arc::new(AtomicBool::new(false));
            callback(&tauri::WindowEvent::CloseRequested { api: Api(prevented.clone()) });
            assert!(prevented.load(Ordering::SeqCst), "native close must wait for guarded exit");
            assert_eq!(
                state.finish_attempts.load(Ordering::SeqCst), if managed { attempt } else { 0 },
                "failure window must bypass the live child's poll queue"
            );
            assert!(state.actions.lock().unwrap().is_empty());
            assert_eq!(exited.load(Ordering::SeqCst), !managed || attempt == 2);
        }
    }
}
''' % (queue, handler)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source, binary = root / "close.rs", root / "probe"
            source.write_text(driver)
            compiled = subprocess.run(["rustc", "--edition=2021", str(source), "-o", str(binary)], capture_output=True, text=True)
            self.assertEqual(compiled.returncode, 0, compiled.stderr)
            result = subprocess.run([str(binary)], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_runtime_eof_distinguishes_unexpected_loss_from_intentional_exit(self):
        container = (ROOT / "src-tauri/src/container.rs").read_text()
        explicit = container.split(
            "        // Once validated, explicit shutdown/restart still owns a closed reply.", 1
        )[1].split("        if sent.is_err()", 1)[0]
        poll = container.split("NativeControl::Poll { presentation } => {", 1)[1].split(
            "\n                        }\n                        NativeControl::ForceTunnelStop", 1
        )[0]
        tray = container.split("\nfn runtime_switch_owns_quit", 1)[1].split("\npub(crate) fn tray_snapshot", 1)[0]
        runtime = (ROOT / "src-tauri/src/runtime.rs").read_text()
        slot_actions = runtime.split("impl RuntimeAction {", 1)[1].split("\n}\n", 1)[0]
        eof = container.split("    // Intentional termination leaves the active transition", 1)[1]
        eof = eof.split("    if state.stop.exit_owner.finish_on_native_eof()", 1)[1]
        eof = eof.split("\n}\n", 1)[0]
        driver = """use std::{cell::Cell, collections::VecDeque, io, sync::Mutex, sync::Arc, time::Instant};
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
enum CommonFinish { Quit, Restart, RuntimeFailure }
#[derive(Clone, Default)]
struct App { warnings: Arc<Cell<usize>> }
mod tauri {
    pub(super) type AppHandle = super::App;
    pub mod async_runtime {
        pub fn block_on(future: impl std::future::Future<Output = ()>) {
            let mut future = std::pin::pin!(future);
            let mut context = std::task::Context::from_waker(std::task::Waker::noop());
            assert!(future.as_mut().poll(&mut context).is_ready());
        }
        pub fn spawn(future: impl std::future::Future<Output = ()>) { block_on(future); }
    }
}
mod desktop {
    pub async fn confirm_application_quit(_: &super::App) -> bool { true }
}
mod tauri_plugin_dialog {
    pub enum MessageDialogKind { Warning }
    pub trait DialogExt { fn dialog(&self) -> Dialog; }
    pub struct Dialog(super::App);
    impl DialogExt for super::App { fn dialog(&self) -> Dialog { Dialog(self.clone()) } }
    impl Dialog {
        pub fn message(self, _: &str) -> Self { self }
        pub fn title(self, _: &str) -> Self { self }
        pub fn kind(self, _: MessageDialogKind) -> Self { self }
        pub fn show(self, f: impl FnOnce(bool)) {
            self.0.warnings.set(self.0.warnings.get() + 1);
            f(true);
        }
    }
}
mod nelomai_contracts {
    #[derive(Clone, Copy, PartialEq)] pub enum RuntimeSlot { Latest, Stable }
}
use nelomai_contracts::RuntimeSlot;
#[derive(Debug, PartialEq, Eq)]
enum RuntimeAction { Show, Toggle, Stop, Quit }
impl RuntimeAction {%s
}
enum NativeReply { Actions { actions: Vec<RuntimeAction> } }
struct Target { runtime_slot: RuntimeSlot }
struct Host { target: Target, awaiting_consent: Cell<bool>, switch_frozen: Cell<bool> }
impl Host {
    fn runtime_switch_blocks_native_start(&self, _: bool) -> Result<bool, ()> { Ok(self.switch_frozen.get()) }
    fn desktop_switch_in_progress(&self) -> bool { self.awaiting_consent.get() }
    fn native_target(&self) -> &Target { &self.target }
}
struct ExitOwner(bool);
impl ExitOwner { fn finish_on_native_eof(&self) -> bool { self.0 } }
struct Stop { exit_owner: ExitOwner, attempts: Cell<usize>, fails: Cell<bool> }
#[derive(Debug)] enum BrokerError { RecoveryRequired }
enum NativeStopMode { Transition }
impl Stop {
    async fn stop_native_if(&self, _: NativeStopMode, admitted: impl FnOnce() -> Result<bool, BrokerError>) -> Result<(), BrokerError> {
        if admitted()? { self.attempts.set(self.attempts.get() + 1); }
        if self.fails.get() { Err(BrokerError::RecoveryRequired) } else { Ok(()) }
    }
}
#[derive(Default)]
struct Presentation { traffic: String, disconnect: bool }
struct CommonState {
    stop: Stop, host: Host, finished: Cell<Option<CommonFinish>>,
    presentation: Mutex<(Presentation, Option<Instant>)>, actions: Mutex<VecDeque<RuntimeAction>>,
}
impl CommonState {
    async fn finish(&self, _: App, reason: CommonFinish, acknowledged: bool) {
        assert_eq!(acknowledged, reason == CommonFinish::Restart);
        self.finished.set(Some(reason));
    }
}
fn runtime_switch_owns_quit%s
fn poll(app: &App, state: &Arc<CommonState>, presentation: Presentation) -> io::Result<NativeReply> {
    #[cfg(target_os = "macos")]
    let idle_storage_poll: bool;
    let reply = { %s };
    #[cfg(target_os = "macos")]
    let _ = idle_storage_poll;
    Ok(reply)
}
fn native_eof(app: App, state: &CommonState, exit: Option<CommonFinish>) {
    let sent = if exit == Some(CommonFinish::Restart) { Ok(()) } else { Err(()) };
    %s
    if state.stop.exit_owner.finish_on_native_eof() %s
}
fn state(unsolicited: bool, slot: RuntimeSlot) -> Arc<CommonState> {
    Arc::new(CommonState {
        stop: Stop { exit_owner: ExitOwner(unsolicited), attempts: Cell::new(0), fails: Cell::new(false) },
        host: Host { target: Target { runtime_slot: slot }, awaiting_consent: Cell::new(false), switch_frozen: Cell::new(false) },
        finished: Cell::new(None), presentation: Mutex::default(), actions: Mutex::default(),
    })
}
fn actions(reply: NativeReply) -> Vec<RuntimeAction> {
    let NativeReply::Actions { actions } = reply;
    actions
}
fn main() {
    for (unsolicited, had_legacy_poll, explicit, expected) in [
        (true, true, None, Some(CommonFinish::RuntimeFailure)),
        (true, false, None, Some(CommonFinish::RuntimeFailure)),
        (false, true, None, None),
        (false, false, None, None),
        (true, false, Some(CommonFinish::Quit), Some(CommonFinish::Quit)),
        (true, true, Some(CommonFinish::Restart), Some(CommonFinish::Restart)),
    ] {
        let state = state(unsolicited, RuntimeSlot::Latest);
        let app = App::default();
        if had_legacy_poll {
            state.actions.lock().unwrap().push_back(RuntimeAction::Show);
            let reply = poll(&app, &state, Presentation { traffic: "old child".into(), disconnect: false }).unwrap();
            assert_eq!(actions(reply), [RuntimeAction::Show]);
            let presentation = state.presentation.lock().unwrap();
            assert_eq!(presentation.0.traffic, "old child");
            assert!(presentation.1.is_some());
            drop(presentation);
            assert!(state.actions.lock().unwrap().is_empty());
            assert_eq!(state.finished.get(), None);
        }
        native_eof(app, &state, explicit);
        assert_eq!(state.finished.get(), expected, "unsolicited={unsolicited}, legacy poll={had_legacy_poll}");
    }
    // A tray menu opened before a connection state change can still
    // display the old command when the user makes the selection.
    for slot in [RuntimeSlot::Latest, RuntimeSlot::Stable] {
        let state = state(false, slot);
        let app = App::default();
        state.actions.lock().unwrap().push_back(RuntimeAction::Toggle);
        let connected = Presentation { disconnect: true, ..Default::default() };
        assert!(actions(poll(&app, &state, connected).unwrap()).is_empty());
        state.actions.lock().unwrap().push_back(RuntimeAction::Toggle);
        assert_eq!(actions(poll(&app, &state, Presentation::default()).unwrap()), [RuntimeAction::Toggle]);
        // A second Stop can still be queued when the first one completes.
        state.actions.lock().unwrap().push_back(RuntimeAction::Stop);
        assert!(actions(poll(&app, &state, Presentation::default()).unwrap()).is_empty());
        state.actions.lock().unwrap().push_back(RuntimeAction::Stop);
        let connected = Presentation { disconnect: true, ..Default::default() };
        let expected = RuntimeAction::Stop.for_runtime_slot(slot);
        assert_eq!(actions(poll(&app, &state, connected).unwrap()), [expected]);
    }

    let state = state(false, RuntimeSlot::Stable);
    let app = App::default();
    state.host.awaiting_consent.set(true);
    state.actions.lock().unwrap().push_back(RuntimeAction::Stop);
    assert!(actions(poll(&app, &state, Presentation::default()).unwrap()).is_empty());
    state.actions.lock().unwrap().extend([RuntimeAction::Quit, RuntimeAction::Stop]);
    let connected = Presentation { disconnect: true, ..Default::default() };
    assert_eq!(actions(poll(&app, &state, connected).unwrap()), [RuntimeAction::Toggle]);
    assert_eq!(state.finished.get(), None);
    state.host.awaiting_consent.set(false);
    assert_eq!(actions(poll(&app, &state, Presentation::default()).unwrap()), [RuntimeAction::Quit]);
    assert_eq!(state.finished.get(), None);

    state.host.switch_frozen.set(true);
    state.stop.fails.set(true);
    state.actions.lock().unwrap().extend([RuntimeAction::Quit, RuntimeAction::Stop, RuntimeAction::Toggle, RuntimeAction::Show]);
    assert_eq!(actions(poll(&app, &state, Presentation::default()).unwrap()), [RuntimeAction::Show]);
    assert_eq!(state.finished.get(), Some(CommonFinish::Quit));
    assert_eq!(state.stop.attempts.get(), 1);
    assert_eq!(app.warnings.get(), 1);
    assert!(state.actions.lock().unwrap().is_empty());
}
""" % (slot_actions, tray, poll, explicit, eof)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source, binary = root / "native_eof.rs", root / "probe"
            source.write_text(driver)
            compiled = subprocess.run(["rustc", "--edition=2021", str(source), "-o", str(binary)], capture_output=True, text=True)
            self.assertEqual(compiled.returncode, 0, compiled.stderr)
            result = subprocess.run([str(binary)], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_partial_startup_keeps_native_cleanup_available_after_tray_failure(self):
        container = (ROOT / "src-tauri/src/container.rs").read_text()
        tail = container.split('app.manage(state.clone());', 1)[1].split('\n                Ok(())', 1)[0]
        driver = '''use std::{io, path::{Path, PathBuf}, sync::{Arc, atomic::{AtomicBool, Ordering}}};
static PUMP: AtomicBool = AtomicBool::new(false);
#[derive(Clone)] struct App;
impl App { fn handle(&self) -> &Self { self } }
#[derive(Clone)] struct Host;
impl Host { fn start_update_scheduler(&self) {} }
struct Stop { killswitch_preference: Option<PathBuf> }
struct State { host: Host, stop: Stop }
fn killswitch_preference_enabled(path: Option<&Path>) -> io::Result<bool> { Ok(path.is_some()) }
struct Request;
impl Request { fn version() -> Self { Self } }
mod serde_json {
    pub fn to_vec(_: &super::Request) -> Result<Vec<u8>, ()> { Ok(Vec::new()) }
}
async fn engine_exchange(_: &State, _: &[u8]) -> Result<(), ()> {
    panic!("native cleanup must be available before protection bootstrap is polled")
}
mod startup { pub fn stage(_: &str) {} }
mod tauri { pub mod async_runtime {
    // The unrelated scheduler may remain unpolled while native cleanup starts.
    pub fn spawn(_: impl std::future::Future<Output = ()> + Send + 'static) {}
    pub fn spawn_blocking(f: impl FnOnce()) { f(); }
} }
mod desktop { pub fn setup_tray(_: &super::App) -> Result<(), Box<dyn std::error::Error>> {
    Err(std::io::Error::other("synthetic tray unavailable").into())
} }
fn serve_native(_: App, _: Arc<State>, _: ()) { PUMP.store(true, Ordering::SeqCst); }
fn main() {
    let app = &App;
    let state = Arc::new(State {
        host: Host,
        stop: Stop { killswitch_preference: Some(PathBuf::from("killswitch.json")) },
    });
    let native = ();
    let mut stage = "runtime.native_channel";
    let result = (|| -> Result<(), Box<dyn std::error::Error>> { %s Ok(()) })();
    assert!(result.is_err());
    assert_eq!(stage, "common.tray");
    assert!(PUMP.load(Ordering::SeqCst), "fallback Quit must have a live native cleanup pump");
}
''' % tail
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source, binary = root / "partial.rs", root / "probe"
            source.write_text(driver)
            compiled = subprocess.run(["rustc", "--edition=2021", str(source), "-o", str(binary)], capture_output=True, text=True)
            self.assertEqual(compiled.returncode, 0, compiled.stderr)
            result = subprocess.run([str(binary)], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_runtime_eof_cleanup_keeps_common_alive_until_guarded_close(self):
        container = (ROOT / "src-tauri/src/container.rs").read_text()
        finish = container.split("    async fn finish(", 1)[1].split(
            "        // Restart handoff follows confirmed child and helper shutdown.", 1
        )[0]
        desktop = (ROOT / "crates/client-container/src/desktop.rs").read_text()
        stop = desktop.split("pub async fn stop_runtime_before_helper(", 1)[1].split(
            "\n/// EOF belongs", 1
        )[0]
        driver = """use std::{io, path::{Path, PathBuf}, sync::{Arc, Mutex, OnceLock, atomic::{AtomicBool, AtomicUsize, Ordering}}};
use std::{future::Future, task::{Context, Waker}};
static EVENTS: Mutex<Vec<&'static str>> = Mutex::new(Vec::new());
static RELEASE_ATTEMPTS: AtomicUsize = AtomicUsize::new(0);
fn event(value: &'static str) { EVENTS.lock().unwrap().push(value); }
mod tauri {
    pub struct AppHandle;
    impl AppHandle { pub fn exit(&self, _: i32) { super::event("exit"); } }
}
struct VerifiedChild(bool);
impl VerifiedChild {
    fn terminate(&mut self) -> io::Result<()> {
        if !self.0 { event("reap"); self.0 = true; }
        Ok(())
    }
}
mod nelomai_client_container { pub mod desktop {
    use super::super::{io, VerifiedChild};
    fn blocked() -> io::Error { io::Error::other("blocked") }
    pub async fn stop_runtime_before_helper(%s
} }
#[cfg(target_os = "linux")]
struct StableProbe;
#[cfg(target_os = "linux")]
impl StableProbe { fn cancel(&mut self) { event("cancel_probe"); } }
struct Operation {
    exit_requested: bool,
    replacement_verified: bool,
    #[cfg(target_os = "linux")]
    stable_probe: StableProbe,
}
impl Operation {
    fn restart_proof(&self, _: &()) -> io::Result<()> {
        if self.replacement_verified { Ok(()) } else { Err(io::Error::other("no update")) }
    }
    fn check_request(&self) -> io::Result<()> { Ok(()) }
}
struct OperationGate(Mutex<Operation>);
impl OperationGate {
    async fn lock(&self) -> std::sync::MutexGuard<'_, Operation> { self.0.lock().unwrap() }
}
struct Stop {
    child: Mutex<Option<VerifiedChild>>, tunnel: AtomicBool, operation: OperationGate,
    killswitch_preference: Option<PathBuf>,
}
async fn protection_release_supported(_: &AtomicBool, preference: Option<&Path>) -> io::Result<bool> {
    if let Some(path) = preference {
        assert_eq!(path, Path::new("killswitch.json"));
        event("check_protection");
        return Ok(true);
    }
    Ok(false)
}
async fn release_native_protection(tunnel: &AtomicBool) -> io::Result<()> {
    assert!(tunnel.load(Ordering::Acquire), "release must follow a confirmed helper Stop");
    event("release_protection");
    if RELEASE_ATTEMPTS.fetch_add(1, Ordering::SeqCst) == 0 {
        Err(io::Error::other("release receipt unavailable"))
    } else {
        Ok(())
    }
}
async fn stop_helper_for_exit(tunnel: &AtomicBool) -> io::Result<()> {
    event("stop_helper");
    if tunnel.load(Ordering::Acquire) { Ok(()) } else { Err(io::Error::other("retry")) }
}
#[derive(Default)]
struct Presentation { disconnect: bool, traffic: String }
enum CommonFinish { Quit, RuntimeFailure }
struct CommonState {
    host: (), stop: Stop, presentation: Mutex<(Presentation, Option<std::time::Instant>)>,
    finishing: AtomicBool, runtime_failure_cleanup: OnceLock<bool>,
}
fn present_runtime_failure(_: &tauri::AppHandle) { event("show_window"); }
impl CommonState {
    async fn wait_for_child(&self, _: bool) { panic!("no live child after native EOF"); }
    async fn finish(%s
        app.exit(0);
    }
}
fn complete(future: impl Future<Output = ()>) {
    let mut future = std::pin::pin!(future);
    assert!(future.as_mut().poll(&mut Context::from_waker(Waker::noop())).is_ready());
}
fn append_finish_events(expected: &mut Vec<&'static str>, events: &[&'static str]) {
    #[cfg(target_os = "linux")]
    expected.push("cancel_probe");
    expected.extend_from_slice(events);
}
fn main() {
    for (initially_stopped, replacement_verified, protected) in [
        (true, false, false), (false, false, false), (true, true, false), (false, false, true),
    ] {
        EVENTS.lock().unwrap().clear();
        RELEASE_ATTEMPTS.store(0, Ordering::SeqCst);
        let state = Arc::new(CommonState {
            host: (),
            stop: Stop {
                child: Mutex::new(Some(VerifiedChild(false))),
                tunnel: AtomicBool::new(initially_stopped),
                killswitch_preference: protected.then(|| PathBuf::from("killswitch.json")),
                operation: OperationGate(Mutex::new(Operation {
                    exit_requested: false,
                    replacement_verified,
                    #[cfg(target_os = "linux")]
                    stable_probe: StableProbe,
                })),
            },
            presentation: Mutex::new((Presentation::default(), Some(std::time::Instant::now()))),
            finishing: AtomicBool::new(false),
            runtime_failure_cleanup: OnceLock::new(),
        });
        complete(state.clone().finish(tauri::AppHandle, CommonFinish::RuntimeFailure, false));
        let mut expected = Vec::new();
        if replacement_verified {
            append_finish_events(&mut expected, &["reap", "exit"]);
            assert_eq!(*EVENTS.lock().unwrap(), expected);
            continue;
        }
        append_finish_events(&mut expected, &["reap", "stop_helper", "show_window"]);
        assert_eq!(*EVENTS.lock().unwrap(), expected);
        let presentation = state.presentation.lock().unwrap();
        assert_eq!(presentation.0.disconnect, !initially_stopped);
        assert_eq!(presentation.1.is_some(), initially_stopped);
        drop(presentation);
        state.stop.tunnel.store(true, Ordering::Release);
        if protected {
            complete(state.clone().finish(tauri::AppHandle, CommonFinish::Quit, false));
            append_finish_events(&mut expected, &[
                "check_protection", "stop_helper", "release_protection", "show_window",
            ]);
            assert_eq!(*EVENTS.lock().unwrap(), expected, "an unconfirmed release must prevent exit");
        }
        complete(state.finish(tauri::AppHandle, CommonFinish::Quit, false));
        let closing = if protected {
            &["check_protection", "stop_helper", "release_protection", "exit"][..]
        } else if initially_stopped {
            &["exit"][..]
        } else {
            &["stop_helper", "exit"][..]
        };
        append_finish_events(&mut expected, closing);
        assert_eq!(*EVENTS.lock().unwrap(), expected);
    }
}
""" % (stop, finish)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source, binary = root / "startup_cleanup.rs", root / "probe"
            source.write_text(driver)
            compiled = subprocess.run(["rustc", "--edition=2021", str(source), "-o", str(binary)], capture_output=True, text=True)
            self.assertEqual(compiled.returncode, 0, compiled.stderr)
            result = subprocess.run([str(binary)], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_common_setup_failure_is_presented_without_callback_panic(self):
        # Execute the shipping outer setup callback, replacing only the host
        # initialization with a missing-Keychain error and the window with a spy.
        container = (ROOT / "src-tauri/src/container.rs").read_text()
        callback = container.split('.setup(move |app| {', 1)[1].split('\n        });\n    let mut context', 1)[0]
        start = callback.index('startup::setup(|| {')
        end = callback.index('\n            })', start) + len('\n            })')
        callback = callback[:start] + '''startup::setup(|| -> Result<(), Box<dyn std::error::Error>> {
            Err(std::io::Error::other("common auth anchor missing").into())
        })''' + callback[end:]
        module = ROOT / "crates/client-container/src/startup_diagnostics.rs"
        driver = '''#[path = "%s"] mod startup;
use std::sync::atomic::{AtomicUsize, Ordering};
static REPORTED: AtomicUsize = AtomicUsize::new(0);
struct App;
impl App { fn handle(&self) -> &Self { self } }
fn show_startup_failure(_: &App, _: &'static str, reason: Option<&str>) -> std::io::Result<()> {
    assert!(reason.is_none());
    REPORTED.fetch_add(1, Ordering::SeqCst);
    Ok(())
}
fn main() {
    const PRE_AUTH_STAGE: &str = "common.pre_auth_handoff";
    let diagnostics_only = false;
    let pre_auth_reason = None;
    let setup = |app: &mut App| -> Result<(), Box<dyn std::error::Error>> { %s };
    assert!(setup(&mut App).is_ok(), "Tauri panics on Err from its Ready callback");
    assert_eq!(REPORTED.load(Ordering::SeqCst), 1);
}
''' % (module.as_posix(), callback)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "setup.rs"
            binary = root / "probe"
            source.write_text(driver)
            subprocess.run(["rustc", "--edition=2021", str(source), "-o", str(binary)], check=True, capture_output=True)
            result = subprocess.run([str(binary)], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_desktop_and_android_login_admission_platform_wiring(self):
        commands = (ROOT / "src-tauri/src/commands.rs").read_text()
        login = commands.split("pub async fn app_login(", 1)[1].split("#[tauri::command]", 1)[0]
        admission = re.search(
            r'#\[cfg\(([^]]+)\)\]\s*\{\s*let owner =.*?PrivateRuntimeAuthClient.*?RuntimeStartup.*?\.ensure_ready\(Box::pin\(crate::runtime_startup::request_ready\(',
            login, re.DOTALL,
        )
        self.assertIsNotNone(admission, "Login must request a fresh runtime admission even after a Logout timeout")
        gate = admission.group(1)
        # Isolate the extracted platform predicate from the test host's builtin
        # target cfg values. Tauri supplies desktop for all three desktop targets.
        gate = re.sub(r'\btarget_os\s*=', 'test_target_os =', gate)
        gate = re.sub(r'\bwindows\b(?!")', 'test_windows', gate)
        platforms = {
            "windows": ("desktop", "test_windows", 'test_target_os="windows"'),
            "macos": ("desktop", 'test_target_os="macos"'),
            "linux": ("desktop", 'test_target_os="linux"'),
            "android": ('test_target_os="android"',),
        }
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "login-cfg.rs"
            source.write_text(f'''#[cfg({gate})] fn admits() -> bool {{ true }}
#[cfg(not({gate}))] fn admits() -> bool {{ false }}
fn main() {{ assert!(admits(), "login skipped runtime admission"); }}
''')
            binary = Path(directory) / ("probe.exe" if os.name == "nt" else "probe")
            for platform, flags in platforms.items():
                with self.subTest(platform=platform):
                    cfg_options = [arg for flag in flags for arg in ("--cfg", flag)]
                    subprocess.run(["rustc", "--edition=2021", *cfg_options, str(source),
                                    "-o", str(binary)], check=True, capture_output=True)
                    result = subprocess.run([str(binary)], capture_output=True, text=True)
                    self.assertEqual(result.returncode, 0, result.stderr)

    def test_diagnostic_build_preserves_stage_and_error_even_on_panic(self):
        self.exercise(True)

    def test_ordinary_build_creates_no_diagnostic_log(self):
        self.exercise(False)

    def test_deferred_setup_records_original_error_before_framework_panic(self):
        self.exercise(True, deferred_setup=True)

    def exercise(self, enabled, deferred_setup=False):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "probe.rs"
            module = ROOT / "crates/client-container/src/startup_diagnostics.rs"
            driver = '''#[path = %s] mod diagnostics;
fn main() {
    diagnostics::init();
    diagnostics::stage("native.prepare");
    diagnostics::error("native.prepare", &std::io::Error::from_raw_os_error(5));
    panic!("do-not-record-panic-payload");
}
''' % ('"' + module.as_posix() + '"')
            if deferred_setup:
                driver = driver.replace('diagnostics::stage("native.prepare");', '''
    let callback = || diagnostics::setup(|| -> Result<(), Box<dyn std::error::Error>> {
        Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "fixture-storage-denied").into())
    });
    diagnostics::stage("event_loop");
    let result = callback();
    assert_eq!(result.unwrap_err().downcast_ref::<std::io::Error>().unwrap().kind(), std::io::ErrorKind::PermissionDenied);
    diagnostics::stage("native.prepare");''')
            source.write_text(driver)
            binary = root / ("probe.exe" if os.name == "nt" else "probe")
            command = ["rustc", "--edition=2021", str(source), "-o", str(binary)]
            if enabled:
                command += ["--cfg", 'feature="startup-diagnostics"']
            subprocess.run(command, check=True, capture_output=True)
            result = subprocess.run([str(binary)], env={**os.environ, "LOCALAPPDATA": str(root)}, capture_output=True)
            self.assertEqual(result.returncode, 101)
            log = root / "Nelomai/startup-diagnostics.log"
            if enabled:
                self.assertTrue(log.is_file(), "diagnostic build lost the startup failure")
                contents = log.read_text()
                self.assertIn("stage=native.prepare", contents)
                self.assertIn("error stage=native.prepare", contents)
                self.assertIn("panic location=", contents)
                self.assertNotIn("do-not-record-panic-payload", contents)
                if deferred_setup:
                    self.assertIn("error stage=common.setup: fixture-storage-denied", contents)
            else:
                self.assertFalse(log.exists())


if __name__ == "__main__":
    unittest.main()
