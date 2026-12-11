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
#[serde(deny_unknown_fields)]
struct Record {
    operation: Operation,
    stage: Stage,
    result: Outcome,
    #[serde(skip_serializing_if = "Option::is_none")]
    native_status: Option<u32>,
}

#[derive(Debug, Eq, PartialEq, Serialize)]
pub struct Event {
    timestamp_unix: u64,
    #[serde(flatten)]
    record: Record,
}

/// Read only bounded, typed records. Engine diagnostics can contain other
/// sources below the service section; never treat those as service events.
pub fn project(log: &str) -> Vec<Event> {
    let log = log.trim_start_matches('\u{feff}');
    let service = log
        .strip_prefix("[nelomai.service]\n")
        .unwrap_or(log)
        .split("\n[")
        .next()
        .unwrap_or_default();
    service
        .lines()
        .rev()
        .filter_map(|line| {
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
        .take(MAX_EVENTS)
        .collect()
}

#[cfg(any(windows, test))]
pub(crate) fn projected_log(log: &str) -> String {
    use std::fmt::Write as _;
    let mut result = String::new();
    for event in project(log).into_iter().rev() {
        if let Ok(payload) = serde_json::to_string(&event.record) {
            let _ = writeln!(result, "{} {MARKER}{payload}", event.timestamp_unix);
        }
    }
    result
}

#[cfg(windows)]
pub(crate) use native::{io, record, record_io, service};

#[cfg(windows)]
mod native {
    use super::*;
    use std::io;
    use std::sync::{mpsc, Mutex, OnceLock};
    use std::time::{Duration, Instant};

    static STATUS: Mutex<Option<(Record, Instant)>> = Mutex::new(None);
    static PUBLISH: Mutex<Option<(Record, Instant)>> = Mutex::new(None);
    static WRITER: OnceLock<Option<mpsc::SyncSender<Record>>> = OnceLock::new();

    pub(crate) fn record(operation: Operation, stage: Stage, result: Outcome) {
        emit(Record {
            operation,
            stage,
            result,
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
        if let Some(writer) = WRITER.get_or_init(|| {
            let (sender, receiver) = mpsc::sync_channel::<Record>(32);
            std::thread::Builder::new()
                .name("nelomai-killswitch-journal".into())
                .spawn(move || {
                    for record in receiver {
                        if let Ok(payload) = serde_json::to_string(&record) {
                            crate::windows::record_service_message("killswitch", &payload);
                        }
                    }
                })
                .ok()?;
            Some(sender)
        }) {
            // The protected journal must not hold up WFP rollback.
            let _ = writer.try_send(record);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert_eq!(project(&format!("{valid}\n").repeat(25)).len(), MAX_EVENTS);
    }
}
