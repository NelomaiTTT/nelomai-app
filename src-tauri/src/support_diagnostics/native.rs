use nelomai_client_api::DiagnosticUploadRequest;
use serde_json::{json, Value};
use std::path::Path;
#[cfg(any(target_os = "macos", windows))]
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::AsyncReadExt;

const PROBE_TIMEOUT: Duration = Duration::from_secs(3);
const PROBE_OUTPUT_LIMIT: usize = 32 * 1024;
pub(crate) const KILL_SWITCH_LOG_HEADER: &str = "[nelomai.kill_switch]";
const KILL_SWITCH_REPORT_LOOKBACK_SECONDS: i64 = 300;

pub(super) struct NativeSnapshot {
    pub(super) service_available: bool,
    pub(super) log: Value,
}

pub(super) async fn snapshot(
    tunnel: Option<&crate::platform::PlatformTunnelController>,
) -> NativeSnapshot {
    let (mut log, kill_switch) = tokio::join!(platform_snapshot(), runtime_kill_switch(tunnel));
    log["kill_switch"] = kill_switch;
    NativeSnapshot {
        service_available: log["service"]["result"] == "included",
        log,
    }
}

async fn runtime_kill_switch(tunnel: Option<&crate::platform::PlatformTunnelController>) -> Value {
    let Some(tunnel) = tunnel else {
        return unavailable("runtime_unavailable");
    };
    let log = match tokio::time::timeout(PROBE_TIMEOUT, tunnel.diagnostics()).await {
        Ok(Ok(log)) => log,
        Ok(Err(_)) => return unavailable("runtime_diagnostics_unavailable"),
        Err(_) => return unavailable("timeout"),
    };
    #[cfg(windows)]
    let events = nelomai_windows_service::kill_switch_diagnostics::project(&log);
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let events = unix_kill_switch_facts(&log);
    included(json!(events))
}

#[cfg(any(not(windows), test))]
fn unix_kill_switch_facts(log: &str) -> Vec<Value> {
    if let Ok(report) = serde_json::from_str::<Value>(log) {
        return report["kill_switch_log"]
            .as_array()
            .into_iter()
            .flatten()
            .rev()
            .filter_map(|entry| {
                let entry = entry.as_str()?;
                kill_switch_fact(entry.strip_prefix("nelomai_pair_failure: ")?)
            })
            .take(48)
            .collect();
    }
    let Some((_, events)) = log.split_once("\n[nelomai.unix_helper.events]\n") else {
        return Vec::new();
    };
    let events = events.split("\n[").next().unwrap_or_default();
    events
        .lines()
        .rev()
        .filter_map(|line| {
            let (time, event) = line
                .strip_prefix("timestamp_epoch_millis=")?
                .split_once(" event=kill_switch_failure nelomai_pair_failure: ")?;
            time.parse::<u64>().ok()?;
            kill_switch_fact(event)
        })
        .take(48)
        .collect()
}

fn unavailable(reason: &str) -> Value {
    json!({"result": "unavailable", "reason": reason})
}

fn included(value: Value) -> Value {
    json!({"result": "included", "value": value})
}

fn spawn_probe(
    executable: impl AsRef<Path>,
    args: &[&str],
) -> Result<tokio::process::Child, &'static str> {
    let mut command = tokio::process::Command::new(executable.as_ref());
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    #[cfg(windows)]
    command.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    command.spawn().map_err(|error| match error.kind() {
        std::io::ErrorKind::NotFound => "not_installed",
        std::io::ErrorKind::PermissionDenied => "access_denied",
        _ => "probe_unavailable",
    })
}

async fn run(executable: impl AsRef<Path>, args: &[&str]) -> Result<Vec<u8>, &'static str> {
    let mut child = spawn_probe(executable, args)?;
    tokio::time::timeout(PROBE_TIMEOUT, async {
        let mut stdout = child.stdout.take().ok_or("probe_unavailable")?;
        let mut bytes = Vec::new();
        (&mut stdout)
            .take((PROBE_OUTPUT_LIMIT + 1) as u64)
            .read_to_end(&mut bytes)
            .await
            .map_err(|_| "probe_unavailable")?;
        if bytes.len() > PROBE_OUTPUT_LIMIT {
            return Err("output_limit");
        }
        let status = child.wait().await.map_err(|_| "probe_unavailable")?;
        if status.success() {
            Ok(bytes)
        } else {
            Err("probe_failed")
        }
    })
    .await
    .map_err(|_| "timeout")?
}

#[cfg(any(target_os = "macos", all(test, unix)))]
async fn run_log(
    executable: impl AsRef<Path>,
    args: &[&str],
) -> Result<(Vec<u8>, bool), &'static str> {
    let mut child = spawn_probe(executable, args)?;
    tokio::time::timeout(PROBE_TIMEOUT, async {
        let mut stdout = child.stdout.take().ok_or("probe_unavailable")?;
        let mut tail = Vec::new();
        let mut chunk = vec![0u8; 4096];
        let mut truncated = false;
        let mut starts_mid_line = false;
        loop {
            let count = stdout
                .read(&mut chunk)
                .await
                .map_err(|_| "probe_unavailable")?;
            if count == 0 {
                break;
            }
            tail.extend_from_slice(&chunk[..count]);
            if tail.len() > PROBE_OUTPUT_LIMIT {
                let removed = tail.len() - PROBE_OUTPUT_LIMIT;
                starts_mid_line = tail[removed - 1] != b'\n';
                tail.drain(..removed);
                truncated = true;
            }
        }
        if !child
            .wait()
            .await
            .map_err(|_| "probe_unavailable")?
            .success()
        {
            return Err("probe_failed");
        }
        if starts_mid_line {
            let start = tail
                .iter()
                .position(|byte| *byte == b'\n')
                .map_or(tail.len(), |i| i + 1);
            tail.drain(..start);
        }
        if !tail.is_empty() && !tail.ends_with(b"\n") {
            let end = tail
                .iter()
                .rposition(|byte| *byte == b'\n')
                .map_or(0, |i| i + 1);
            tail.truncate(end);
            truncated = true;
        }
        Ok((tail, truncated))
    })
    .await
    .map_err(|_| "timeout")?
}

#[cfg(target_os = "macos")]
async fn run_log_probe(executable: impl AsRef<Path>, args: &[&str]) -> Value {
    match run_log(executable, args).await {
        Ok((output, truncated)) => {
            let mut facts = log_facts(&output);
            if truncated {
                facts["result"] = json!("truncated");
            }
            facts
        }
        Err(reason) => unavailable(reason),
    }
}

async fn run_probe(
    executable: impl AsRef<Path>,
    args: &[&str],
    project: impl FnOnce(&[u8]) -> Value,
) -> Value {
    match run(executable, args).await {
        Ok(bytes) => project(&bytes),
        Err(reason) => unavailable(reason),
    }
}

#[cfg(any(not(windows), test))]
fn log_facts(bytes: &[u8]) -> Value {
    let mut events = Vec::new();
    for line in bytes.split(|byte| *byte == b'\n').rev() {
        let Ok(line) = std::str::from_utf8(line) else {
            continue;
        };
        let line = line.trim();
        if let Some(event) = line
            .rsplit_once("nelomai_pair_failure: ")
            .and_then(|(_, record)| kill_switch_fact(record))
        {
            events.push(event);
            if events.len() == 48 {
                return json!({"result": "truncated", "value": events});
            }
            continue;
        }
        let mut reason = None;
        for prefix in [
            "private dispatcher broker rejected: ",
            "lifecycle dispatcher broker rejected: ",
            "broker rejected: ",
        ] {
            if let Some(found) = line.rsplit_once(prefix).map(|(_, found)| found) {
                reason = match found {
                    "uid_mismatch" => Some("uid_mismatch"),
                    "sid_mismatch" => Some("sid_mismatch"),
                    "path_mismatch" => Some("path_mismatch"),
                    "executable_digest_mismatch" => Some("executable_digest_mismatch"),
                    "executable_unavailable_or_changed" => {
                        Some("executable_unavailable_or_changed")
                    }
                    _ => None,
                };
                break;
            }
        }
        let reason = reason.or_else(|| {
            if line.ends_with("dispatcher request failed: unauthorized_client") {
                Some("broker_rejected")
            } else if line.ends_with("nelomai tunnel helper request watchdog expired") {
                Some("helper_watchdog_expired")
            } else if line.contains("manager lifecycle: running") {
                Some("manager_running")
            } else if line.contains("manager lifecycle: stopped") {
                Some("manager_stopped")
            } else if line.starts_with("nelomai helper failed:") {
                Some("helper_failed")
            } else {
                None
            }
        });
        if let Some(reason) = reason {
            let timestamp = line
                .trim_start_matches('\u{feff}')
                .split_whitespace()
                .next()
                .and_then(|value| value.parse::<u64>().ok());
            events.push(json!({"reason": reason, "timestamp_unix": timestamp}));
        }
        #[cfg(any(target_os = "linux", test))]
        if let Some(result) = line
            .strip_prefix("nelomai-tunnel.service: Failed with result '")
            .and_then(|tail| tail.strip_suffix("'."))
            .and_then(systemd_result)
        {
            events.push(json!({"reason": "systemd_unit_failed", "service_result": result}));
        }
        if events.len() == 48 {
            return json!({"result": "truncated", "value": events});
        }
    }
    included(json!(events))
}

#[cfg(any(not(windows), test))]
fn kill_switch_fact(record: &str) -> Option<Value> {
    let mut fields = record.split("; ");
    let operation = match fields.next()?.strip_prefix("stage=")? {
        "kill_switch_start" => "start",
        "kill_switch_arm" => "arm",
        "kill_switch_refresh" => "refresh",
        "kill_switch_status" => "status",
        "kill_switch_release" => "release",
        "kill_switch_retain" => "retain",
        _ => return None,
    };
    let stage = fields.next()?.strip_prefix("origin=")?;
    if !matches!(
        stage,
        "kill_switch_start"
            | "kill_switch_arm"
            | "kill_switch_refresh"
            | "kill_switch_status"
            | "kill_switch_release"
            | "kill_switch_retain"
            | "policy"
            | "native_identity"
            | "native_stop"
            | "forward_nat"
            | "peer_endpoint"
            | "route_read"
            | "route_apply"
            | "network_journal"
            | "session_journal"
            | "firewall"
            | "firewall_rules"
            | "firewall_state"
            | "firewall_ownership"
    ) {
        return None;
    }
    let cause = fields.next()?.strip_prefix("cause=")?;
    if !matches!(
        cause,
        "macos_pf_states_unconfirmed"
            | "macos_pf_command_failed"
            | "macos_pf_command_signaled"
            | "linux_nft_command_failed"
            | "linux_nft_command_signaled"
            | "linux_nft_owner_conflict"
            | "linux_nft_unavailable"
            | "linux_legacy_oif_policy"
            | "linux_legacy_lan_policy"
            | "network_route_ownership_unconfirmed"
            | "permission_denied"
            | "not_found"
            | "invalid_data"
            | "invalid_input"
            | "timed_out"
            | "would_block"
            | "already_exists"
            | "unsupported"
            | "broken_pipe"
            | "interrupted"
            | "write_zero"
            | "io_failure"
            | "invalid_request"
            | "invalid_configuration"
            | "unauthorized"
            | "native_timeout"
            | "native_launch_failed"
            | "native_untrusted"
            | "fenced"
            | "identity_conflict"
            | "native_incomplete"
            | "route_conflict"
            | "endpoint_route_lost"
            | "endpoint_route_unavailable"
            | "not_running"
            | "desktop_killswitch_unavailable"
            | "desktop_killswitch_unconfirmed"
            | "member_endpoint_unconfirmed"
            | "backend_failure"
            | "service_failure"
    ) {
        return None;
    }
    let status = fields.next()?.strip_prefix("native_status=")?;
    let native_status = if status == "None" {
        None
    } else {
        Some(
            status
                .strip_prefix("Some(")?
                .strip_suffix(')')?
                .parse::<i32>()
                .ok()?,
        )
    };
    let timestamp = match fields.next() {
        Some(field) => Some(field.strip_prefix("timestamp_unix=")?.parse::<u64>().ok()?),
        None => None,
    };
    if fields.next().is_some() {
        return None;
    }
    Some(json!({
        "reason": "kill_switch_native_failure",
        "operation": operation,
        "stage": stage,
        "cause": cause,
        "native_status": native_status,
        "timestamp_unix": timestamp,
    }))
}

#[cfg(target_os = "macos")]
pub(crate) async fn macos_kill_switch_log() -> Option<String> {
    let facts = macos_kill_switch_facts(&["--last", "5m"]).await?;
    if facts["value"].as_array()?.is_empty() {
        return None;
    }
    Some(format!("{KILL_SWITCH_LOG_HEADER}\n{facts}"))
}

#[cfg(target_os = "macos")]
async fn macos_kill_switch_facts(window: &[&str]) -> Option<Value> {
    let mut args = vec![
        "show",
        "--style",
        "compact",
        "--predicate",
        "process == \"nelomai-unix-service\" AND eventMessage CONTAINS \"nelomai_pair_failure: stage=kill_switch_\"",
    ];
    args.extend_from_slice(window);
    let facts = run_log_probe("/usr/bin/log", &args).await;
    (facts["result"] != "unavailable").then_some(facts)
}

pub(crate) async fn automatic_kill_switch_log(
    _tunnel: Option<&crate::platform::PlatformTunnelController>,
    report: &DiagnosticUploadRequest,
) -> Option<String> {
    if report
        .helper_log
        .as_ref()
        .is_some_and(|log| log.lines().any(|line| line == KILL_SWITCH_LOG_HEADER))
    {
        return None;
    }
    let (start, end) = kill_switch_report_window(report);
    #[cfg(target_os = "macos")]
    let facts = {
        let after = format!("@{}", start.max(0));
        let before = format!("@{}", end.saturating_add(1));
        macos_kill_switch_facts(&["--start", &after, "--end", &before])
            .await
            .unwrap_or_else(|| unavailable("runtime_diagnostics_unavailable"))
    };
    #[cfg(not(target_os = "macos"))]
    let facts = {
        // Desktop interval reports already capture the service diagnostic.
        // An early Start failure otherwise carries only the application events.
        if report.interval_started_at_unix.is_some() {
            return None;
        }
        runtime_kill_switch(_tunnel).await
    };
    if report.trigger == "tunnel_stopped" {
        return Some(stop_kill_switch_section(&facts, start, end));
    }
    automatic_kill_switch_section(&facts, start, end)
}

// Freeze the first observation even if no records were available. The panel
// acknowledges retries by report ID and may already have the original bytes.
fn stop_kill_switch_section(facts: &Value, start: i64, end: i64) -> String {
    automatic_kill_switch_section(facts, start, end).unwrap_or_else(|| {
        let empty = json!({"result": facts["result"], "value": []});
        format!(
            "{KILL_SWITCH_LOG_HEADER}
{empty}"
        )
    })
}

fn kill_switch_report_window(report: &DiagnosticUploadRequest) -> (i64, i64) {
    let end = report
        .interval_ended_at_unix
        .unwrap_or(report.generated_at_unix);
    let start = report
        .interval_started_at_unix
        .unwrap_or_else(|| end.saturating_sub(KILL_SWITCH_REPORT_LOOKBACK_SECONDS));
    (start, end)
}

fn automatic_kill_switch_section(facts: &Value, start: i64, end: i64) -> Option<String> {
    let events = facts["value"]
        .as_array()?
        .iter()
        .filter(|event| {
            event["timestamp_unix"]
                .as_i64()
                .is_some_and(|time| (start..=end).contains(&time))
        })
        .collect::<Vec<_>>();
    if events.is_empty() {
        return None;
    }
    let facts = json!({"result": facts["result"], "value": events});
    Some(format!("{KILL_SWITCH_LOG_HEADER}\n{facts}"))
}

#[cfg(target_os = "macos")]
async fn helper_log(root: PathBuf, relative: &'static str) -> Value {
    use std::io::{Read, Seek, SeekFrom};
    tauri::async_runtime::spawn_blocking(move || {
        let result: std::io::Result<_> = (|| {
            let mut file = super::checked_open(&root, Path::new(relative), false)?;
            let length = file.metadata()?.len();
            let offset = length.saturating_sub(PROBE_OUTPUT_LIMIT as u64);
            file.seek(SeekFrom::Start(offset))?;
            let mut bytes = Vec::new();
            file.take(PROBE_OUTPUT_LIMIT as u64)
                .read_to_end(&mut bytes)?;
            let start = if offset == 0 {
                0
            } else {
                bytes
                    .iter()
                    .position(|byte| *byte == b'\n')
                    .map_or(bytes.len(), |index| index + 1)
            };
            let end = bytes
                .iter()
                .rposition(|byte| *byte == b'\n')
                .map_or(0, |index| index + 1);
            let mut facts = log_facts(bytes.get(start..end).unwrap_or_default());
            if offset != 0 {
                facts["result"] = json!("truncated");
            }
            Ok(facts)
        })();
        match result {
            Ok(facts) => facts,
            Err(error) => unavailable(match error.kind() {
                std::io::ErrorKind::NotFound => "not_found",
                std::io::ErrorKind::PermissionDenied => "access_denied",
                _ => "log_unavailable",
            }),
        }
    })
    .await
    .unwrap_or_else(|_| unavailable("probe_unavailable"))
}

#[cfg(target_os = "macos")]
async fn platform_snapshot() -> Value {
    async fn bundle(path: &'static str) -> Value {
        let plist = format!("{path}/Contents/Info.plist");
        run_probe(
            "/usr/libexec/PlistBuddy",
            &["-c", "Print :CFBundleShortVersionString", &plist],
            |output| {
                let version = std::str::from_utf8(output)
                    .ok()
                    .and_then(|v| semver::Version::parse(v.trim()).ok())
                    .filter(|v| v.pre.is_empty() && v.build.is_empty());
                match version {
                    Some(version) => included(json!({
                        "version": version.to_string(),
                        "quarantine_present": crate::macos_installation::requires_installation_repair(Path::new(path)).ok(),
                    })),
                    None => unavailable("invalid_version"),
                }
            },
        )
        .await
    }
    let (service, log, visible, protected, events) = tokio::join!(
        run_probe(
            "/bin/launchctl",
            &["print", "system/ru.nelomai.tunnel"],
            project_launchd,
        ),
        helper_log(PathBuf::from("/private/var/log"), "nelomai-tunnel.log"),
        bundle("/Applications/Nelomai.app"),
        bundle("/Library/Application Support/Nelomai/common/Nelomai.app"),
        run_log_probe(
            "/usr/bin/log",
            &[
                "show", "--last", "5m", "--style", "compact", "--predicate",
                "process == \"nelomai-unix-service\" AND (messageType == error OR messageType == fault OR eventMessage CONTAINS \"nelomai_pair_failure: stage=kill_switch_\")",
            ],
        ),
    );
    json!({
        "service": service,
        "service_log": log,
        "visible_bundle": visible,
        "protected_bundle": protected,
        "system_events": events,
    })
}

#[cfg(target_os = "macos")]
fn project_launchd(output: &[u8]) -> Value {
    let Ok(output) = std::str::from_utf8(output) else {
        return unavailable("invalid_output");
    };
    let field = |name: &str| {
        output.lines().find_map(|line| {
            let (key, value) = line.trim().split_once(" = ")?;
            (key == name).then_some(value)
        })
    };
    let state = match field("state") {
        Some("running") => "running",
        Some("waiting") => "waiting",
        Some("not running") => "not_running",
        Some("spawn scheduled") => "spawn_scheduled",
        _ => return unavailable("unknown_service_state"),
    };
    included(json!({
        "state": state,
        "pid": field("pid").and_then(|v| v.parse::<u32>().ok()),
        "last_exit_code": field("last exit code").and_then(|v| v.parse::<i32>().ok()),
    }))
}

#[cfg(target_os = "linux")]
async fn platform_snapshot() -> Value {
    let (service, journal) = tokio::join!(
        run_probe(
            "/usr/bin/systemctl",
            &[
                "show",
                "--no-pager",
                "--property=LoadState,ActiveState,MainPID,Result,ExecMainCode,ExecMainStatus",
                "nelomai-tunnel.service",
            ],
            project_systemd,
        ),
        run_probe(
            "/usr/bin/journalctl",
            &[
                "--unit=nelomai-tunnel.service",
                "--lines=48",
                "--since=-1h",
                "--output=cat",
                "--no-pager",
            ],
            |output| if output.starts_with(b"-- No entries --") {
                unavailable("no_readable_entries")
            } else {
                log_facts(output)
            },
        ),
    );
    json!({"service": service, "service_log": journal})
}

#[cfg(any(target_os = "linux", test))]
fn systemd_result(value: &str) -> Option<&str> {
    match value {
        "success" | "resources" | "protocol" | "timeout" | "exit-code" | "signal" | "core-dump"
        | "watchdog" | "start-limit-hit" | "oom-kill" => Some(value),
        _ => None,
    }
}

#[cfg(any(target_os = "linux", test))]
fn project_systemd(output: &[u8]) -> Value {
    let Ok(output) = std::str::from_utf8(output) else {
        return unavailable("invalid_output");
    };
    let field = |key: &str| output.lines().find_map(|line| line.strip_prefix(key));
    if field("LoadState=") == Some("not-found") {
        return unavailable("not_installed");
    }
    let state = match field("ActiveState=") {
        Some(state @ ("active" | "inactive" | "activating" | "deactivating" | "failed")) => state,
        _ => return unavailable("unknown_service_state"),
    };
    included(json!({
        "state": state,
        "pid": field("MainPID=").and_then(|v| v.parse::<u32>().ok()).filter(|v| *v != 0),
        "service_result": field("Result=").and_then(systemd_result),
        "exec_main_code": field("ExecMainCode=").and_then(|v| v.parse::<u32>().ok()),
        "exec_main_status": field("ExecMainStatus=").and_then(|v| v.parse::<u32>().ok()),
    }))
}

#[cfg(any(windows, test))]
fn scm_event_ids(output: &[u8]) -> Vec<u32> {
    String::from_utf8_lossy(output)
        .split("<EventID")
        .skip(1)
        .filter_map(|part| {
            let (attributes, value) = part.split_once('>')?;
            if !attributes.is_empty() && !attributes.starts_with(char::is_whitespace) {
                return None;
            }
            value.split_once("</EventID>")?.0.parse::<u32>().ok()
        })
        .filter(|id| {
            matches!(
                id,
                7000 | 7001 | 7009 | 7011 | 7023 | 7024 | 7031 | 7034 | 7036
            )
        })
        .take(24)
        .collect()
}

#[cfg(windows)]
async fn platform_snapshot() -> Value {
    use nelomai_windows_service::broker_diagnostics::{
        application_denials, application_query, APPLICATION_EVENT_LIMIT,
    };
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;

    let mut buffer = [0; 260];
    let length = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
    if length == 0 || length >= buffer.len() {
        return json!({
            "service": unavailable("system_directory_unavailable"),
            "system_events": unavailable("system_directory_unavailable"),
            "service_log": unavailable("system_directory_unavailable"),
        });
    }
    let system = PathBuf::from(OsString::from_wide(&buffer[..length]));
    let manager = nelomai_windows_service::MANAGER_SERVICE_NAME;
    let service = async {
        run_probe(system.join("sc.exe"), &["queryex", manager], |output| {
            let output = String::from_utf8_lossy(output);
            let field = |name: &str| {
                output.lines().find_map(|line| {
                    let (key, value) = line.split_once(':')?;
                    if key.trim() != name {
                        return None;
                    }
                    value.split_whitespace().next()?.parse::<u32>().ok()
                })
            };
            let Some(state) = field("STATE").filter(|value| (1..=7).contains(value)) else {
                return unavailable("unknown_service_state");
            };
            included(json!({"state_code": state, "pid": field("PID").filter(|v| *v != 0)}))
        })
        .await
    };
    let events = async {
        run_probe(
            system.join("wevtutil.exe"),
            &[
                "qe", "System", "/c:24", "/rd:true", "/f:xml",
                "/q:*[System[Provider[@Name='Service Control Manager'] and TimeCreated[timediff(@SystemTime) <= 3600000]] and EventData[Data='NelomaiTunnelManager' or Data='Nelomai Tunnel Manager']]",
            ],
            |output| included(json!(scm_event_ids(output))),
        ).await
    };
    let query = application_query();
    let count = format!("/c:{APPLICATION_EVENT_LIMIT}");
    let args = ["qe", "Application", &count, "/rd:true", "/f:xml", &query];
    let service_log = run_probe(system.join("wevtutil.exe"), &args, |output| {
        let denials = application_denials(output)
            .into_iter()
            .map(|denial| json!({"reason": denial.code()}))
            .collect::<Vec<_>>();
        included(json!(denials))
    });
    let (service, events, log) = tokio::join!(service, events, service_log);
    json!({"service": service, "system_events": events, "service_log": log})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[tokio::test]
    async fn oversized_log_preserves_newest_complete_kill_switch_fact() {
        let script = "i=0; while [ $i -lt 500 ]; do printf '%080d old event\\n' \"$i\"; i=$((i+1)); done; printf '%s\\n' 'nelomai_pair_failure: stage=kill_switch_arm; origin=firewall_rules; cause=macos_pf_command_failed; native_status=Some(23); timestamp_unix=18'";
        let (output, truncated) = run_log("/bin/sh", &["-c", script]).await.unwrap();
        assert!(truncated);
        assert!(output.len() <= PROBE_OUTPUT_LIMIT);
        let facts = log_facts(&output);
        assert_eq!(facts["value"][0]["native_status"], 23);
        #[cfg(target_os = "macos")]
        {
            let facts = run_log_probe("/bin/sh", &["-c", script]).await;
            assert_eq!(facts["result"], "truncated");
            let section = automatic_kill_switch_section(&facts, 10, 20).unwrap();
            assert!(section.contains("macos_pf_command_failed"));
            assert!(section.contains("truncated"));
            assert!(!section.contains("old event"));
        }
    }

    #[tokio::test]
    async fn stop_retry_never_replaces_empty_or_unavailable_first_observation() {
        for facts in [
            unavailable("timeout"),
            included(json!([])),
            included(json!([{"timestamp_unix": 99}])),
        ] {
            let section = stop_kill_switch_section(&facts, 10, 20);
            let (_, body) = section.split_once('\n').unwrap();
            let frozen: Value = serde_json::from_str(body).unwrap();
            assert_eq!(frozen["value"], json!([]));
            assert_eq!(frozen["result"], facts["result"]);
            let mut report: DiagnosticUploadRequest = serde_json::from_value(json!({
                "trigger":"tunnel_stopped", "generated_at_unix":20, "interval_started_at_unix":10,
                "interval_ended_at_unix":20, "architecture":"test", "app_version":"test",
                "application_log":"", "helper_log":"[nelomai.unix_helper.snapshot]\n".to_owned()
                    + &"x".repeat(65536) + "\n[nelomai.userspace_tunnel.log]\n"
            }))
            .unwrap();
            report.helper_log = crate::diagnostics::append_kill_switch_log(&report, &section);
            assert!(report.helper_log.as_deref().unwrap().ends_with(&section));
            assert!(automatic_kill_switch_log(None, &report).await.is_none());
        }
    }

    #[test]
    fn automatic_kill_switch_section_uses_the_frozen_report_window() {
        let report: DiagnosticUploadRequest = serde_json::from_value(json!({
            "trigger": "tunnel_stopped",
            "generated_at_unix": 20,
            "interval_started_at_unix": 10,
            "interval_ended_at_unix": 20,
            "architecture": "test",
            "app_version": "test",
            "application_log": "",
        }))
        .unwrap();
        let output = log_facts(concat!(
            "nelomai_pair_failure: stage=kill_switch_start; origin=firewall_rules; cause=macos_pf_command_failed; native_status=Some(23); timestamp_unix=18\n",
            "nelomai_pair_failure: stage=kill_switch_status; origin=firewall; cause=unsupported; native_status=None; timestamp_unix=9\n",
            "nelomai_pair_failure: stage=kill_switch_release; origin=firewall; cause=permission_denied; native_status=None; timestamp_unix=21\n",
        ).as_bytes());
        let (start, end) = kill_switch_report_window(&report);
        let section = automatic_kill_switch_section(&output, start, end).unwrap();
        let (header, facts) = section.split_once('\n').unwrap();
        assert_eq!(header, KILL_SWITCH_LOG_HEADER);
        let facts: Value = serde_json::from_str(facts).unwrap();
        assert_eq!(facts["value"].as_array().unwrap().len(), 1);
        assert_eq!(facts["value"][0]["operation"], "start");
        assert_eq!(facts["value"][0]["cause"], "macos_pf_command_failed");
        assert_eq!(facts["value"][0]["native_status"], 23);
    }

    #[test]
    fn helper_projection_ignores_native_looking_userspace_output() {
        let log = concat!(
            "[nelomai.unix_helper.snapshot]\n",
            "snapshot=available\n",
            "[nelomai.unix_helper.events]\n",
            "timestamp_epoch_millis=1000 event=kill_switch_failure nelomai_pair_failure: ",
            "stage=kill_switch_arm; origin=firewall_rules; cause=unsupported; native_status=None; timestamp_unix=1\n",
            "[nelomai.userspace_tunnel.log]\n",
            "timestamp_epoch_millis=2000 event=kill_switch_failure nelomai_pair_failure: ",
            "stage=kill_switch_release; origin=firewall_ownership; cause=permission_denied; native_status=None; timestamp_unix=2\n",
        );
        let facts = unix_kill_switch_facts(log);
        assert_eq!(facts.len(), 1);
        assert_eq!(facts[0]["operation"], "arm");
    }

    #[test]
    fn pair_diagnostics_exports_only_known_kill_switch_failures() {
        let reply = json!({
            "operation": "start",
            "kill_switch_log": [
                "nelomai_pair_failure: stage=kill_switch_arm; origin=firewall_rules; cause=linux_legacy_lan_policy; native_status=None",
                "nelomai_pair_failure: stage=kill_switch_refresh; origin=firewall_rules; cause=linux_nft_command_failed; native_status=Some(23)",
                "nelomai_pair_failure: stage=kill_switch_status; origin=firewall; cause=private.example; native_status=None"
            ],
            "unrelated": "nelomai_pair_failure: stage=kill_switch_release; origin=firewall; cause=unsupported; native_status=None"
        });
        let facts = unix_kill_switch_facts(&reply.to_string());
        assert_eq!(facts.len(), 2);
        assert_eq!(facts[0]["operation"], "refresh");
        assert_eq!(facts[0]["cause"], "linux_nft_command_failed");
        assert_eq!(facts[0]["native_status"], 23);
        assert_eq!(facts[1]["operation"], "arm");
        assert_eq!(facts[1]["cause"], "linux_legacy_lan_policy");
    }

    #[test]
    fn kill_switch_logs_keep_only_known_native_operations_and_fields() {
        let report = log_facts(
            concat!(
            "2026-12-11 13:15:40.444 Df nelomai-unix-service[123:abcd] ",
            "nelomai_pair_failure: stage=kill_switch_arm; origin=firewall; ",
            "cause=macos_pf_states_unconfirmed; native_status=None; timestamp_unix=1796994940\n",
            "nelomai_pair_failure: stage=kill_switch_release; origin=session_journal; ",
            "cause=permission_denied; native_status=Some(13)\n",
            "nelomai_pair_failure: stage=kill_switch_start; origin=route_read; ",
            "cause=endpoint_route_lost; native_status=None\n",
            "nelomai_pair_failure: stage=kill_switch_status; origin=private.example; ",
            "cause=permission_denied; native_status=None\n",
            "nelomai_pair_failure: stage=kill_switch_status; origin=firewall; ",
            "cause=private.example; native_status=None\n",
            "nelomai_pair_failure: stage=attach; origin=firewall; ",
            "cause=permission_denied; native_status=None\n",
        )
            .as_bytes(),
        );
        let events = report["value"].as_array().unwrap();
        assert_eq!(events.len(), 3);
        assert_eq!(events[0]["operation"], "start");
        assert_eq!(events[0]["cause"], "endpoint_route_lost");
        assert_eq!(events[1]["operation"], "release");
        assert_eq!(events[1]["stage"], "session_journal");
        assert_eq!(events[1]["native_status"], 13);
        assert_eq!(events[2]["operation"], "arm");
        assert_eq!(events[2]["stage"], "firewall");
        assert_eq!(events[2]["cause"], "macos_pf_states_unconfirmed");
        assert_eq!(events[2]["timestamp_unix"], 1796994940);
        assert!(!report.to_string().contains("private.example"));
    }

    #[test]
    fn support_snapshot_reports_systemd_exit_failure_without_raw_output() {
        let service = project_systemd(
            b"LoadState=loaded\nActiveState=failed\nMainPID=0\nResult=exit-code\nExecMainCode=1\nExecMainStatus=1\nEnvironment=private\n",
        );
        assert_eq!(service["value"]["state"], "failed");
        assert_eq!(service["value"]["service_result"], "exit-code");
        assert_eq!(service["value"]["exec_main_code"], 1);
        assert_eq!(service["value"]["exec_main_status"], 1);
        assert!(!service.to_string().contains("private"));
        let journal = log_facts(b"nelomai-tunnel.service: Failed with result 'exit-code'.\nnelomai-tunnel.service: Failed with result 'private'.\n");
        assert_eq!(journal["value"].as_array().unwrap().len(), 1);
        assert_eq!(journal["value"][0]["service_result"], "exit-code");
        assert!(!journal.to_string().contains("private"));
    }

    #[test]
    fn support_snapshot_reads_classic_scm_event_ids_with_qualifiers() {
        let xml = br#"<Event><System><EventID Qualifiers="16384">7036</EventID></System></Event>
            <Event><System><EventID Qualifiers='49152'>7000</EventID></System></Event>
            <Event><System><EventID>7031</EventID></System></Event>
            <Event><System><EventID Qualifiers="16384">9999</EventID></System></Event>
            <Event><System><EventIDCopy>7034</EventID></System></Event>"#;
        assert_eq!(scm_event_ids(xml), [7036, 7000, 7031]);
    }

    #[cfg(feature = "custom-protocol")]
    #[test]
    fn support_snapshot_packaged_startup_failure_has_local_actions() {
        let context = crate::app_context();
        let html = context
            .assets()
            .get(&"startup-failure.html".into())
            .expect("packaged startup failure page");
        let script = context
            .assets()
            .get(&"startup-failure.js".into())
            .expect("packaged startup failure script");
        assert!(std::str::from_utf8(&html)
            .unwrap()
            .contains("startup-failure.js"));
        let script = std::str::from_utf8(&script).unwrap();
        for action in [
            "app_collect_support_diagnostics",
            "app_save_support_diagnostics",
            "app_send_support_diagnostics",
        ] {
            assert!(script.contains(action));
        }
        assert!(!script.contains("app_bootstrap"));
    }

    #[test]
    fn support_snapshot_projects_native_log_to_fixed_reason_codes() {
        let result = log_facts(
            b"123 broker rejected: path_mismatch\n\
              private dispatcher broker rejected: uid_mismatch\n\
              forged user path secret\n\
              42 broker rejected: secret\n",
        );
        let reasons = result["value"].as_array().unwrap();
        assert_eq!(reasons.len(), 2);
        assert_eq!(reasons[0]["reason"], "uid_mismatch");
        assert_eq!(reasons[1]["timestamp_unix"], 123);
        assert!(!result.to_string().contains("secret"));
    }

    #[tokio::test]
    async fn support_snapshot_native_probe_unavailable_does_not_block_export() {
        let directory = tempfile::tempdir().unwrap();
        let missing = run_probe(directory.path().join("missing"), &[], |_| unreachable!()).await;
        assert_eq!(missing["reason"], "not_installed");
        let native = NativeSnapshot {
            service_available: false,
            log: json!({"service": missing}),
        };
        let report = super::super::collect_with_native(
            None,
            true,
            Some(super::super::CommonFailureStage(
                "common.pre_auth_handoff",
                Some("installation_failed"),
            )),
            None,
            Some(native),
        )
        .unwrap();
        let payload: Value = serde_json::from_slice(&report.bytes).unwrap();
        assert!(payload["helper_log"]
            .as_str()
            .unwrap()
            .contains("not_installed"));
        let log = payload["application_log"].as_str().unwrap();
        assert!(log.contains("common.pre_auth_handoff"));
        assert!(log.contains("installation_failed"));
    }
}
