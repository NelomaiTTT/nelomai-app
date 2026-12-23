//! Project only fixed Kill Switch facts from the protected service journal.
use serde::{Deserialize, Serialize};

const MARKER: &str = "killswitch: ";
const MAX_EVENTS: usize = 24;
const MAX_RECORD_BYTES: usize = 256;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Operation {
    Arm,
    Release,
    Status,
    Publish,
    Stop,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Stage {
    Routes,
    Cleanup,
    TunnelReadiness,
    PairReadiness,
    PairGuardRead,
    PairDnsRead,
    WorkerIdentity,
    PeerBefore,
    PeerAfter,
    Policy,
    WfpOpen,
    WfpBegin,
    WfpInventory,
    WfpInstall,
    WfpReadback,
    WfpPriority,
    WfpRemove,
    WfpCommit,
    LanRoutes,
    LegacyPermits,
    Complete,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Outcome {
    Failed,
    Enforced,
    Off,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Cause {
    PeerPolicyMissing,
    PeerTransportMissing,
    PeerObservationUnavailable,
    PeerSessionIdentityChanged,
    PeerEndpointMismatch,
    PeerHandshakeMissing,
    RouteRefreshPending,
    RouteConflict,
    RouteTableUnavailable,
    RouteStateInvalid,
    RouteStateReadFailed,
    RouteStateWriteFailed,
    EndpointRouteUnavailable,
    EndpointRouteLost,
    LiveSplitUnconfirmed,
    RouteVerificationFailed,
    RouteRollbackPending,
    RouteOwnerChanged,
    FirewallCleanupPending,
}

#[cfg(any(windows, test))]
impl Cause {
    pub(crate) fn route(error: &crate::ServiceError) -> Self {
        match error.code() {
            "route_conflict" => Self::RouteConflict,
            "route_table_unavailable" => Self::RouteTableUnavailable,
            "route_state_invalid" => Self::RouteStateInvalid,
            "route_state_read_failed" => Self::RouteStateReadFailed,
            "route_state_write_failed" => Self::RouteStateWriteFailed,
            "endpoint_route_unavailable" => Self::EndpointRouteUnavailable,
            "endpoint_route_lost" => Self::EndpointRouteLost,
            "desktop_live_split_unconfirmed" => Self::LiveSplitUnconfirmed,
            _ => Self::RouteVerificationFailed,
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Record {
    operation: Operation,
    stage: Stage,
    result: Outcome,
    #[serde(skip_serializing_if = "Option::is_none")]
    cause: Option<Cause>,
    #[serde(skip_serializing_if = "Option::is_none")]
    native_status: Option<u32>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Event {
    timestamp_unix: u64,
    #[serde(flatten)]
    record: Record,
}

fn service_events(log: &str) -> impl Iterator<Item = Event> + '_ {
    let log = log.trim_start_matches('\u{feff}');
    let service = log
        .strip_prefix("[nelomai.service]\n")
        .unwrap_or(log)
        .split("\n[")
        .next()
        .unwrap_or_default();
    service.lines().rev().filter_map(|line| {
        let (time, payload) = line.trim_start_matches('\u{feff}').split_once(' ')?;
        let payload = payload.strip_prefix(MARKER)?;
        if payload.len() > MAX_RECORD_BYTES {
            return None;
        }
        Some(Event {
            timestamp_unix: time.parse().ok()?,
            record: serde_json::from_str(payload).ok()?,
        })
    })
}

/// Read only bounded, typed records. Engine diagnostics can contain other
/// sources below the service section; never treat those as service events.
pub fn project(log: &str) -> Vec<Event> {
    let mut events: Vec<_> = service_events(log).collect();
    events.sort_by(|a, b| b.timestamp_unix.cmp(&a.timestamp_unix));
    // The journal and recent buffer can interleave equal-second events.
    // Keep the newest occurrence of each full event before applying the cap.
    let mut unique = Vec::with_capacity(events.len().min(MAX_EVENTS));
    for event in events {
        if !unique.contains(&event) {
            unique.push(event);
            if unique.len() == MAX_EVENTS {
                break;
            }
        }
    }
    unique
}

// Only the service section and exact, bounded worker duration schemas may
// accompany Kill Switch evidence. Never forward a free-form service message.
#[cfg(any(windows, test))]
fn timing(line: &str) -> Option<String> {
    use std::fmt::Write as _;
    let (stamp, rest) = line.trim_start_matches('\u{feff}').split_once(' ')?;
    let (stage, fields) = rest.split_once(": ")?;
    let names = match stage {
        "worker source" => "pin_ms",
        "worker primary" => "prepare_ms adapter_ms guard_address_dns_ms routes_ms attach_switch_ms",
        "worker closed" => "prepare_and_guard_ms dns_policy_ms routes_ms dns_restore_ms address_and_exit_ms retirement_ms",
        "worker stop deferred" => "prepare_and_guard_ms dns_policy_ms routes_ms dns_restore_ms address_ms",
        _ => return None,
    };
    let mut result = format!("{} {stage}:", stamp.parse::<u64>().ok()?);
    let mut fields = fields.split_whitespace();
    for name in names.split_whitespace() {
        let n = fields
            .next()?
            .strip_prefix(name)?
            .strip_prefix('=')?
            .parse::<u32>()
            .ok()?;
        write!(result, " {name}={n}").ok()?;
    }
    if let Some(flag) = fields.next() {
        if stage != "worker primary"
            || !matches!(flag, "handshake_at_switch=0" | "handshake_at_switch=1")
            || fields.next().is_some()
        {
            return None;
        }
        write!(result, " {flag}").ok()?;
    }
    Some(result)
}

// Keep failures independent of the worker timing cap. The stopped engine
// fallback must not expose arbitrary service messages, paths or arguments.
#[cfg(any(windows, test))]
fn tunnel_exit(line: &str) -> Option<String> {
    let (time, rest) = line
        .trim_start_matches('\u{feff}')
        .split_once(" tunnel process exit: pid=")?;
    let (pid, code) = rest.split_once(" code=")?;
    let (code, ms) = code.split_once(" exit_ms=")?;
    let ms = ms.parse::<u64>().ok()?;
    let (time, pid, code) = (
        time.parse::<u64>().ok()?,
        pid.parse::<u32>().ok()?,
        code.parse::<u32>().ok()?,
    );
    (pid != 0 && code != 0 && ms / 1000 == time)
        .then(|| format!("{time} tunnel process exit: pid={pid} code={code} exit_ms={ms}"))
}

#[cfg(any(windows, test))]
pub(crate) fn projected_log(log: &str) -> String {
    use std::fmt::Write as _;
    let mut result = String::new();
    let service = log.trim_start_matches('\u{feff}');
    let service = service
        .strip_prefix("[nelomai.service]\n")
        .unwrap_or(service);
    let service = service.split("\n[").next().unwrap_or_default();
    let exits: Vec<_> = service
        .lines()
        .rev()
        .filter_map(tunnel_exit)
        .take(4)
        .collect();
    for line in exits.iter().rev() {
        let _ = writeln!(result, "{line}");
    }
    let recent: Vec<_> = service.lines().rev().filter_map(timing).take(6).collect();
    for line in recent.iter().rev() {
        let _ = writeln!(result, "{line}");
    }
    for event in project(log).into_iter().rev() {
        if let Ok(payload) = serde_json::to_string(&event.record) {
            let _ = writeln!(result, "{} {MARKER}{payload}", event.timestamp_unix);
        }
    }
    result
}

#[cfg(any(windows, test))]
fn merge_events<'a>(log: &str, events: impl Iterator<Item = &'a Event>) -> String {
    use std::fmt::Write as _;
    // Stop carries the raw service log, without a final project() pass.
    // Compare the bounded pending buffer against the entire service section.
    let mut missing = Vec::new();
    for event in events {
        if !missing.contains(&event) {
            missing.push(event);
        }
    }
    for recorded in service_events(log) {
        missing.retain(|event| **event != recorded);
        if missing.is_empty() {
            break;
        }
    }
    if missing.is_empty() {
        return log.to_owned();
    }
    let mut lines = String::new();
    for event in missing {
        if let Ok(payload) = serde_json::to_string(&event.record) {
            let _ = writeln!(lines, "{} {MARKER}{payload}", event.timestamp_unix);
        }
    }
    let boundary = log.find("\n[").unwrap_or(log.len());
    format!("{}\n{}{}", &log[..boundary], lines, &log[boundary..])
}

#[cfg(windows)]
pub(crate) use native::{failure, io, merge_pending, record, record_io, service};

#[cfg(windows)]
mod native {
    use super::*;
    use std::collections::VecDeque;
    use std::io;
    use std::sync::{mpsc, Mutex, OnceLock};
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    static STATUS: Mutex<Option<(Record, Instant)>> = Mutex::new(None);
    static PUBLISH: Mutex<Option<(Record, Instant)>> = Mutex::new(None);
    static RECENT: Mutex<VecDeque<Event>> = Mutex::new(VecDeque::new());
    static WRITER: OnceLock<Option<mpsc::SyncSender<Event>>> = OnceLock::new();

    pub(crate) fn merge_pending(log: &str) -> String {
        let Ok(recent) = RECENT.lock() else {
            return log.to_owned();
        };
        let snapshot = recent.clone();
        drop(recent);
        merge_events(log, snapshot.iter())
    }

    pub(crate) fn record(operation: Operation, stage: Stage, result: Outcome) {
        emit(Record {
            operation,
            stage,
            result,
            cause: None,
            native_status: None,
        });
    }

    pub(crate) fn failure(operation: Operation, stage: Stage, cause: Cause) {
        emit(Record {
            operation,
            stage,
            result: Outcome::Failed,
            cause: Some(cause),
            native_status: None,
        });
    }

    pub(crate) fn record_io(operation: Operation, stage: Stage, error: &io::Error) {
        let native_status = error.raw_os_error().map(|code| code as u32).or_else(|| {
            error
                .get_ref()?
                .downcast_ref::<crate::PairFailure>()?
                .native_status()
        });
        emit(Record {
            operation,
            stage,
            result: Outcome::Failed,
            cause: None,
            native_status,
        });
    }

    pub(crate) fn io<T>(
        operation: Operation,
        stage: Stage,
        result: io::Result<T>,
    ) -> io::Result<T> {
        if let Err(error) = &result {
            record_io(operation, stage, error);
        }
        result
    }

    pub(crate) fn service<T>(
        operation: Operation,
        stage: Stage,
        result: Result<T, crate::ServiceError>,
    ) -> Result<T, crate::ServiceError> {
        if result.is_err() {
            record(operation, stage, Outcome::Failed);
        }
        result
    }

    fn emit(record: Record) {
        let previous = match record.operation {
            Operation::Status => Some(&STATUS),
            Operation::Publish => Some(&PUBLISH),
            _ => None,
        };
        if let Some(previous) = previous {
            let Ok(mut previous) = previous.lock() else {
                return;
            };
            let now = Instant::now();
            if previous.is_some_and(|(old, last)| {
                old == record
                    && (record.result != Outcome::Failed
                        || now.duration_since(last) < Duration::from_secs(30))
            }) {
                return;
            }
            *previous = Some((record, now));
        }
        let event = Event {
            timestamp_unix: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
            record,
        };
        if let Ok(mut recent) = RECENT.lock() {
            recent.push_back(event.clone());
            if recent.len() > MAX_EVENTS {
                recent.pop_front();
            }
        }
        if let Some(writer) = WRITER.get_or_init(|| {
            let (sender, receiver) = mpsc::sync_channel::<Event>(32);
            std::thread::Builder::new()
                .name("nelomai-killswitch-journal".into())
                .spawn(move || {
                    for event in receiver {
                        if let Ok(payload) = serde_json::to_string(&event.record) {
                            crate::windows::record_service_message_at(
                                "killswitch",
                                &payload,
                                event.timestamp_unix,
                            );
                        }
                    }
                })
                .ok()?;
            Some(sender)
        }) {
            // The protected journal must not hold up WFP rollback.
            let _ = writer.try_send(event);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stopped_engine_retains_only_bounded_numeric_tunnel_exits() {
        let failure =
            "1797978981 tunnel process exit: pid=4692 code=3221225477 exit_ms=1797978981760";
        let log = format!("[nelomai.service]\n{failure}\n{failure} secret\n1 tunnel process exit: pid=4 code=0\n[other]\n{failure}");
        assert_eq!(projected_log(&log), format!("{failure}\n"));
        assert!(projected_log(&failure.replace("1760", "2760")).is_empty());
        assert_eq!(
            projected_log(&format!("{failure}\n").repeat(8))
                .lines()
                .count(),
            4
        );
    }

    #[test]
    fn only_typed_worker_timings_from_service_are_exported() {
        let row = "12 worker primary: prepare_ms=1 adapter_ms=2 guard_address_dns_ms=3 routes_ms=4 attach_switch_ms=5";
        for value in ["0", "1"] {
            let extended = format!("{row} handshake_at_switch={value}");
            assert_eq!(timing(&extended), Some(extended));
        }
        for suffix in ["2", "1 extra", "0 handshake_at_switch=1", "unknown"] {
            assert!(timing(&format!("{row} handshake_at_switch={suffix}")).is_none());
        }
        assert!(timing("14 worker source: pin_ms=12 handshake_at_switch=1").is_none());
        let input = format!("[nelomai.service]\n{row}\n{row} secret\n13 worker source: pin_ms=bad\n14 worker source: pin_ms=12\n[other]\n15 worker source: pin_ms=3");
        assert_eq!(
            projected_log(&input),
            format!("{row}\n14 worker source: pin_ms=12\n")
        );
        assert_eq!(
            projected_log(&format!("{row}\n").repeat(10))
                .lines()
                .count(),
            6
        );
        assert!(project(&input).is_empty());
    }

    #[test]
    fn reports_distinguish_peer_and_route_failure_causes_at_the_same_stage() {
        let payload = concat!(
            "1 killswitch: {\"operation\":\"arm\",\"stage\":\"peer_before\",\"result\":\"failed\",\"cause\":\"peer_handshake_missing\"}\n",
            "2 killswitch: {\"operation\":\"arm\",\"stage\":\"peer_before\",\"result\":\"failed\",\"cause\":\"peer_endpoint_mismatch\"}\n",
            "3 killswitch: {\"operation\":\"arm\",\"stage\":\"routes\",\"result\":\"failed\",\"cause\":\"route_table_unavailable\"}\n",
            "4 killswitch: {\"operation\":\"arm\",\"stage\":\"routes\",\"result\":\"failed\",\"cause\":\"route_conflict\"}\n",
            "5 killswitch: {\"operation\":\"arm\",\"stage\":\"routes\",\"result\":\"failed\",\"cause\":\"private-path\"}\n",
        );
        let projected = project(payload);
        assert_eq!(projected.len(), 4);
        for (event, expected) in projected.iter().zip([
            "route_conflict",
            "route_table_unavailable",
            "peer_endpoint_mismatch",
            "peer_handshake_missing",
        ]) {
            assert_eq!(serde_json::to_value(event).unwrap()["cause"], expected);
        }
        assert_eq!(project(&projected_log(payload)), projected);
    }

    #[test]
    fn route_verification_projects_only_known_causes() {
        let cause = |code: &str| Cause::route(&crate::ServiceError::Backend(code.into()));
        assert_eq!(cause("route_conflict"), Cause::RouteConflict);
        assert_eq!(
            cause("route_table_unavailable"),
            Cause::RouteTableUnavailable
        );
        assert_eq!(cause("private-path"), Cause::RouteVerificationFailed);
    }

    #[test]
    fn projection_orders_events_by_occurrence_not_write_order() {
        let written_late =
            r#"10 killswitch: {"operation":"arm","stage":"wfp_open","result":"failed"}"#;
        let written_first =
            r#"20 killswitch: {"operation":"release","stage":"wfp_remove","result":"failed"}"#;
        let events = project(&format!("{written_first}\n{written_late}\n"));
        assert_eq!(events[0].timestamp_unix, 20);
        assert_eq!(events[1].timestamp_unix, 10);
    }

    #[test]
    fn interleaved_pending_copies_do_not_displace_older_events() {
        let arm = r#"100 killswitch: {"operation":"arm","stage":"complete","result":"enforced"}"#;
        let status = arm.replace("arm", "status");
        let mut log = String::from("[nelomai.service]");
        for stamp in 1..MAX_EVENTS - 1 {
            log.push_str(&format!("\n{}", arm.replacen("100", &stamp.to_string(), 1)));
        }
        log.push_str(&format!("\n{arm}\n{status}"));
        let expected = project(&log);
        assert_eq!(expected.len(), MAX_EVENTS);
        assert_eq!(expected[0].record.operation, Operation::Status);
        assert_eq!(expected[1].record.operation, Operation::Arm);
        let merged = merge_events(&log, expected[..2].iter().rev());
        assert_eq!(project(&merged), expected);
        assert_eq!(project(&projected_log(&merged)), expected);
    }

    #[test]
    fn same_second_failures_keep_distinct_details() {
        let a = r#"10 killswitch: {"operation":"arm","stage":"wfp_begin","result":"failed","native_status":5}"#;
        let b = a.replace(":5", ":6");
        let events = project(&format!("{a}\n{b}\n{a}"));
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].record.native_status, Some(5));
        assert_eq!(events[1].record.native_status, Some(6));
    }

    #[test]
    fn stop_log_merges_only_missing_facts_before_the_next_section() {
        let arm = r#"100 killswitch: {"operation":"arm","stage":"complete","result":"enforced"}"#;
        let status = arm.replace("arm", "status");
        let failure = r#"100 killswitch: {"operation":"status","stage":"wfp_begin","result":"failed","native_status":5}"#;
        let log = format!("[nelomai.service]\nworker data\n{arm}\n{status}\n[ring]\n{failure}");
        let pending = project(&format!("{failure}\n{arm}\n{status}"));
        let merged = merge_events(&log, pending.iter().chain(pending.iter()));
        let service = merged.split_once("\n[ring]").unwrap();
        assert_eq!(service.0.lines().filter(|l| l.contains(MARKER)).count(), 3);
        assert!(service
            .0
            .starts_with(&format!("[nelomai.service]\nworker data\n{arm}\n{status}")));
        assert!(service.0.contains(failure));
        assert_eq!(service.1, format!("\n{failure}"));
        assert_eq!(merge_events(&merged, pending.iter()), merged);
    }

    #[test]
    fn stop_log_checks_the_entire_journal_before_the_projection_limit() {
        let line = r#"1 killswitch: {"operation":"status","stage":"complete","result":"off"}"#;
        let mut log = line.to_owned();
        for stamp in 2..=MAX_EVENTS + 1 {
            log.push_str(&format!(
                "\n{}",
                line.replacen("1 ", &format!("{stamp} "), 1)
            ));
        }
        let pending = project(line);
        assert!(!project(&log).contains(&pending[0]));
        assert_eq!(merge_events(&log, pending.iter()), log);
    }

    #[test]
    fn pending_failure_is_visible_before_disk_writer_and_deduplicated_afterwards() {
        let line = r#"10 killswitch: {"operation":"arm","stage":"wfp_install","result":"failed","native_status":5}"#;
        let pending = project(line);
        let before = merge_events(
            "[nelomai.service]\n\n[amneziawg.ringlogger]\nprivate",
            pending.iter(),
        );
        assert_eq!(project(&before), pending);
        let after = merge_events(
            &format!("[nelomai.service]\n{line}\n[amneziawg.ringlogger]\nprivate"),
            pending.iter(),
        );
        assert_eq!(project(&after), pending);
        assert!(!projected_log(&after).contains("private"));
    }

    #[test]
    fn projects_only_recent_typed_records_from_the_service_section() {
        let valid = r#"100 killswitch: {"operation":"arm","stage":"wfp_install","result":"failed","native_status":2150760457}"#;
        let unknown =
            r#"101 killswitch: {"operation":"arm","stage":"private-path","result":"failed"}"#;
        let extra = r#"102 killswitch: {"operation":"arm","stage":"wfp_install","result":"failed","message":"private-path"}"#;
        let payload = format!(
            "[nelomai.service]\n{valid}\n{unknown}\n{extra}\n[amneziawg.ringlogger]\n{valid}"
        );
        let projected = project(&payload);
        assert_eq!(projected.len(), 1);
        assert_eq!(
            serde_json::to_value(&projected[0]).unwrap(),
            serde_json::json!({"timestamp_unix":100,"operation":"arm","stage":"wfp_install","result":"failed","native_status":2150760457u32})
        );
        assert_eq!(project(&projected_log(&payload)), projected);
        let many = (0..25)
            .map(|timestamp| valid.replacen("100 ", &format!("{timestamp} "), 1))
            .collect::<Vec<_>>()
            .join("\n");
        assert_eq!(project(&many).len(), MAX_EVENTS);
    }
}
