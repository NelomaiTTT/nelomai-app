use crate::resource_usage::ResourceSnapshot;
use nelomai_client_api::{DiagnosticRuntimeIdentity, DiagnosticUploadRequest};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tempfile::NamedTempFile;
use uuid::Uuid;

const STATE_FILE: &str = "state.json";
#[cfg(target_os = "macos")]
const STOP_CAPTURE: &str = "stop.capture";
const PENDING_DIRECTORY: &str = "pending";
const SENT_DIRECTORY: &str = "sent";
const REPORT_SUFFIX: &str = ".json";
const CHECKPOINT_SECONDS: i64 = 6 * 60 * 60;
// The panel permits 12 reports per minute by default. Leave room for
// manual reports while draining a burst of Stop events before logout.
// Network failures keep their independent, persistent backoff.
const SUCCESS_UPLOAD_SPACING_SECONDS: i64 = 6;
const MAX_SENT_REPORTS: usize = 3;
pub(crate) const MAX_REPORT_BYTES: usize = 512 * 1024;
const RETRY_DELAYS_SECONDS: [i64; 4] = [5 * 60, 30 * 60, 2 * 60 * 60, 6 * 60 * 60];

pub(crate) struct DesktopAutomaticDiagnostics {
    directory: PathBuf,
    state: Mutex<AutomaticState>,
    upload_in_progress: Arc<AtomicBool>,
    startup_warning: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AutomaticInterval {
    pub session_id: String,
    pub started_at: i64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct AutomaticObservation {
    pub seal_pending: bool,
    pub interval_started: Option<AutomaticInterval>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub(crate) struct PendingSeal {
    #[serde(default)]
    pub runtime_identity: DiagnosticRuntimeIdentity,
    // Only the process that observed this interval may supply capture-time identity.
    #[serde(skip)]
    capture_runtime_identity: bool,
    pub report_id: String,
    pub trigger: String,
    pub session_id: String,
    pub device_id: String,
    pub sequence: u64,
    pub started_at: i64,
    pub ended_at: i64,
    pub tunnel_running: bool,
    #[serde(default)]
    pub connection_id: Option<String>,
}

// One private, bounded snapshot for the FIFO head. The upload directory is
// reserved for complete reports, including while another process handles Logout.
#[cfg_attr(target_os = "macos", derive(Deserialize, Serialize))]
pub(crate) struct StopCapture {
    pub seal: PendingSeal,
    pub identity: DiagnosticRuntimeIdentity,
    pub app_version: String,
    pub architecture: String,
    pub application_log: String,
    pub helper_log: Option<String>,
    pub network_incidents: Option<String>,
    pub resource_usage: Option<nelomai_client_api::DiagnosticResourceUsage>,
}

pub(crate) struct UploadCandidate {
    registration: u64,
    pub name: String,
    pub report: DiagnosticUploadRequest,
    _lease: UploadLease,
}

struct UploadLease {
    upload_in_progress: Arc<AtomicBool>,
}

impl Drop for UploadLease {
    fn drop(&mut self) {
        self.upload_in_progress.store(false, Ordering::Release);
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct AutomaticSession {
    #[serde(skip)]
    current_process: bool,
    connection_id: String,
    session_id: String,
    device_id: String,
    sequence: u64,
    interval_started_at: i64,
}

#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(default)]
struct AutomaticState {
    // In-flight callbacks cannot outlive this process.
    #[serde(skip)]
    registration: u64,
    // A previous process may have exited after owner logout but before
    // clearing its local device. Only this process's bootstrap can confirm it.
    #[serde(skip)]
    registration_confirmed: bool,
    #[serde(skip)]
    observation_revision: u64,
    current_device_id: Option<String>,
    session: Option<AutomaticSession>,
    // Only the most recent Stop in this registration, until the ordinary
    // uploader archives it. Logout must not search arbitrary historical stops.
    #[serde(skip_serializing_if = "Option::is_none")]
    unacknowledged_stop_session: Option<String>,
    pending_seal: Option<PendingSeal>,
    #[serde(skip_serializing_if = "std::collections::VecDeque::is_empty")]
    waiting_stops: std::collections::VecDeque<PendingSeal>,
    // Process counters cannot be compared across a restart.
    #[serde(skip)]
    interval_ends: std::collections::HashMap<String, ResourceSnapshot>,
    retry_attempt: usize,
    next_upload_at: i64,
    last_attempted_report: Option<String>,
}

impl AutomaticState {
    // The head may be in the middle of helper-log capture. Keep it immutable,
    // including across a crash, and queue later stops in observation order.
    fn finish_session(&mut self, now: i64) -> io::Result<()> {
        let Some(mut current) = self.session.clone() else {
            return Ok(());
        };
        if let Some(head) = &self.pending_seal {
            if head.session_id == current.session_id {
                if !head.tunnel_running {
                    self.session = None;
                    return Ok(());
                }
                current.sequence = head.sequence;
                current.interval_started_at = head.ended_at;
            }
            if self.waiting_stops.len() >= 32 {
                return Err(io::Error::other("automatic diagnostics stop backlog full"));
            }
            let stop = seal(&current, "tunnel_stopped", false, now);
            self.interval_ends.insert(
                stop.report_id.clone(),
                ResourceSnapshot::capture_process_snapshot(),
            );
            self.waiting_stops.push_back(stop);
        } else {
            let stop = seal(&current, "tunnel_stopped", false, now);
            self.interval_ends.insert(
                stop.report_id.clone(),
                ResourceSnapshot::capture_process_snapshot(),
            );
            self.pending_seal = Some(stop);
        }
        self.unacknowledged_stop_session = (self.current_device_id.as_ref()
            == Some(&current.device_id))
        .then_some(current.session_id);
        self.session = None;
        Ok(())
    }

    fn change_device(&mut self, device: Option<String>) {
        // A logout invalidates callbacks immediately. A subsequent login may
        // still reuse the same device and its durable retry cursor.
        if let Some(next) = device.as_deref() {
            let previous = self
                .current_device_id
                .as_deref()
                .or_else(|| self.last_attempted_report.as_deref().and_then(report_scope));
            if previous != Some(next) {
                self.retry_attempt = 0;
                self.next_upload_at = 0;
                self.last_attempted_report = None;
            }
        }
        // Preserve the non-secret final interval UUID for the owner after
        // Logout. No newer registration inherits that handoff.
        if device.is_some() {
            self.unacknowledged_stop_session = None;
        }
        self.registration_confirmed = device.is_some();
        self.current_device_id = device;
        self.registration = self.registration.wrapping_add(1);
        self.observation_revision = self.observation_revision.wrapping_add(1);
    }
}

impl DesktopAutomaticDiagnostics {
    pub(crate) fn registration(&self) -> io::Result<u64> {
        let state = self.lock_state()?;
        if !state.registration_confirmed {
            return Err(io::Error::other("diagnostic registration not confirmed"));
        }
        Ok(state.registration)
    }

    pub(crate) fn new(directory: PathBuf) -> io::Result<Self> {
        fs::create_dir_all(directory.join(PENDING_DIRECTORY))?;
        fs::create_dir_all(directory.join(SENT_DIRECTORY))?;
        restrict_directory_permissions(&directory)?;
        let state = load_state_resilient(&directory, &directory.join(STATE_FILE))?;
        // At most one durable capture, owned by the head. Finish cleanup
        // after a crash between committing state and unlinking the capture.
        #[cfg(target_os = "macos")]
        if state.pending_seal.is_none() {
            let _ = fs::remove_file(directory.join(STOP_CAPTURE));
        }
        let mut diagnostics = Self {
            directory,
            state: Mutex::new(state),
            upload_in_progress: Arc::new(AtomicBool::new(false)),
            startup_warning: None,
        };
        diagnostics.startup_warning = diagnostics
            .prune_sent()
            .err()
            .map(|error| error.kind().to_string());
        Ok(diagnostics)
    }

    pub(crate) fn startup_warning(&self) -> Option<&str> {
        self.startup_warning.as_deref()
    }

    pub(crate) fn set_current_device(&self, device_id: &str) -> io::Result<()> {
        validate_scope(device_id)?;
        let mut state = self.lock_state()?;
        if state.current_device_id.as_deref() != Some(device_id) {
            state.change_device(Some(device_id.to_string()));
            self.save_state(&state)?;
        } else {
            state.registration_confirmed = true;
        }
        Ok(())
    }

    pub(crate) fn clear_current_device(&self) -> io::Result<()> {
        let mut state = self.lock_state()?;
        if state.current_device_id.is_some() {
            state.change_device(None);
            self.save_state(&state)?;
        }
        Ok(())
    }

    pub(crate) fn begin_session(&self, id: &str, now: i64) -> io::Result<AutomaticObservation> {
        self.observe_inner(Some(id), true, now, true, None)
    }

    pub(crate) fn observe(
        &self,
        session_id: Option<&str>,
        tunnel_may_be_running: bool,
        now: i64,
    ) -> io::Result<AutomaticObservation> {
        self.observe_inner(session_id, tunnel_may_be_running, now, false, None)
    }

    pub(crate) fn observation_revision(&self) -> io::Result<u64> {
        Ok(self.lock_state()?.observation_revision)
    }

    pub(crate) fn observe_poll(
        &self,
        revision: u64,
        session_id: Option<&str>,
        running: bool,
        now: i64,
    ) -> io::Result<AutomaticObservation> {
        self.observe_inner(session_id, running, now, false, Some(revision))
    }

    fn observe_inner(
        &self,
        session_id: Option<&str>,
        tunnel_may_be_running: bool,
        now: i64,
        accepted: bool,
        expected: Option<u64>,
    ) -> io::Result<AutomaticObservation> {
        let mut state = self.lock_state()?;
        if expected.is_some_and(|revision| revision != state.observation_revision) {
            return Ok(AutomaticObservation::default());
        }
        if expected.is_none() {
            state.observation_revision = state.observation_revision.wrapping_add(1);
        }
        let mut interval_started = None;
        let mut changed = false;
        // A poll can lag behind Stop. Only an accepted Start may open a
        // new interval while the predecessor is still being materialized.
        if let Some(id) = session_id.filter(|_| accepted || state.pending_seal.is_none()) {
            let Some(device_id) = state.current_device_id.clone() else {
                return Ok(AutomaticObservation {
                    seal_pending: state.pending_seal.is_some(),
                    interval_started,
                });
            };
            let same = state.session.as_ref().is_some_and(|s| {
                s.connection_id == id
                    && s.device_id == device_id
                    && !state
                        .pending_seal
                        .as_ref()
                        .is_some_and(|head| !head.tunnel_running && head.session_id == s.session_id)
            });
            if !same {
                state.finish_session(now)?;
                let session = AutomaticSession {
                    current_process: true,
                    connection_id: id.to_string(),
                    session_id: Uuid::new_v4().to_string(),
                    device_id,
                    sequence: 0,
                    interval_started_at: now,
                };
                interval_started = Some(AutomaticInterval {
                    session_id: session.session_id.clone(),
                    started_at: now,
                });
                state.unacknowledged_stop_session = None;
                state.session = Some(session);
                changed = true;
            } else if let Some(session) = state.session.as_ref() {
                if state.pending_seal.is_none()
                    && now.saturating_sub(session.interval_started_at) >= CHECKPOINT_SECONDS
                {
                    let checkpoint = seal(session, "six_hour_checkpoint", true, now);
                    state.interval_ends.insert(
                        checkpoint.report_id.clone(),
                        ResourceSnapshot::capture_process_snapshot(),
                    );
                    state.pending_seal = Some(checkpoint);
                    changed = true;
                }
            }
        } else if session_id.is_none() && !tunnel_may_be_running && state.session.is_some() {
            state.finish_session(now)?;
            changed = true;
        }
        if changed {
            self.save_state(&state)?;
        }
        Ok(AutomaticObservation {
            seal_pending: state.pending_seal.is_some(),
            interval_started,
        })
    }

    pub(crate) fn interval_end(&self, id: &str) -> io::Result<Option<ResourceSnapshot>> {
        Ok(self.lock_state()?.interval_ends.get(id).cloned())
    }

    pub(crate) fn pending_seal(&self) -> io::Result<Option<PendingSeal>> {
        Ok(self.lock_state()?.pending_seal.clone())
    }

    // Capture only the bounded backlog present at Logout. A concurrent
    // writer can advance the head, but cannot append to this snapshot.
    pub(crate) fn pending_at_logout(&self) -> io::Result<Vec<PendingSeal>> {
        let state = self.lock_state()?;
        Ok(state
            .pending_seal
            .iter()
            .chain(&state.waiting_stops)
            .cloned()
            .collect())
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn read_stop_capture(&self, seal: &PendingSeal) -> io::Result<Option<StopCapture>> {
        use std::io::Read;
        let file = match crate::support_diagnostics::checked_open(
            &self.directory,
            Path::new(STOP_CAPTURE),
            false,
        ) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        let mut bytes = Vec::new();
        file.take(MAX_REPORT_BYTES as u64 + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() > MAX_REPORT_BYTES {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let frozen: StopCapture = serde_json::from_slice(&bytes)?;
        if frozen.seal.report_id != seal.report_id {
            // A stale caller may be looking at its successor's capture.
            return Ok(None);
        }
        let mut expected = seal.clone();
        expected.capture_runtime_identity = false; // in-memory capability only
        if frozen.seal != expected {
            return Err(io::Error::other("automatic Stop capture mismatch"));
        }
        Ok(Some(frozen))
    }

    #[cfg(target_os = "macos")]
    pub(crate) fn stage_stop_capture(&self, data: &StopCapture) -> io::Result<bool> {
        let state = self.lock_state()?;
        if state.pending_seal.as_ref() != Some(&data.seal)
            || !data.seal.capture_runtime_identity
            || data.seal.tunnel_running
            || state.current_device_id.as_ref() != Some(&data.seal.device_id)
        {
            return Ok(false);
        }
        // AppDiagnostics serializes all capture/materialization writers. A
        // repeated Stop must not replace the first observation of this seal.
        if self.read_stop_capture(&data.seal)?.is_none() {
            write_json_atomically(&self.directory.join(STOP_CAPTURE), data, MAX_REPORT_BYTES)?;
        }
        Ok(true)
    }

    pub(crate) fn freeze_identity(
        &self,
        seal: &PendingSeal,
        identity: DiagnosticRuntimeIdentity,
    ) -> io::Result<Option<PendingSeal>> {
        let mut state = self.lock_state()?;
        let Some(current) = state
            .pending_seal
            .as_mut()
            .filter(|current| current.report_id == seal.report_id)
        else {
            return Ok(None);
        };
        if current.capture_runtime_identity {
            current.runtime_identity = identity;
            current.capture_runtime_identity = false;
        }
        let frozen = current.clone();
        self.save_state(&state)?;
        Ok(Some(frozen))
    }

    pub(crate) fn materialize(
        &self,
        seal: &PendingSeal,
        report: &DiagnosticUploadRequest,
    ) -> io::Result<bool> {
        if report.report_id.as_deref() != Some(seal.report_id.as_str()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "automatic diagnostics report id mismatch",
            ));
        }
        // Claim the seal before touching files. A second observer may have
        // captured it before the first writer finished (or uploaded) the report.
        let mut state = self.lock_state()?;
        if state.pending_seal.as_ref() != Some(seal) {
            return Ok(false);
        }
        let name = report_name(seal)?;
        let destination = self.pending_directory().join(&name);
        if !destination.is_file() {
            write_json_atomically(&destination, report, MAX_REPORT_BYTES)?;
        }

        // Keep the frozen input retryable if the final state write fails.
        #[cfg(target_os = "macos")]
        let previous = state.clone();
        // A successor may already own the current interval. Old state files
        // also retain the stopped session until its report is written.
        if let Some(session) = state
            .session
            .as_mut()
            .filter(|s| s.session_id == seal.session_id)
        {
            if seal.tunnel_running {
                session.sequence = seal.sequence;
                session.interval_started_at = seal.ended_at;
            } else {
                state.session = None;
            }
        }
        state.interval_ends.remove(&seal.report_id);
        state.pending_seal = state.waiting_stops.pop_front();
        if let Err(error) = self.save_state(&state) {
            #[cfg(target_os = "macos")]
            {
                *state = previous;
            }
            return Err(error);
        }
        #[cfg(target_os = "macos")]
        {
            // The final report and queue advance have both been committed.
            let _ = fs::remove_file(self.directory.join(STOP_CAPTURE));
        }
        Ok(true)
    }

    pub(crate) fn upload_candidate(&self, now: i64) -> io::Result<Option<UploadCandidate>> {
        self.begin_upload_candidate(now, false)
    }

    pub(crate) fn upload_latest_candidate(&self, now: i64) -> io::Result<Option<UploadCandidate>> {
        self.begin_upload_candidate(now, true)
    }

    pub(crate) fn queue_connection_intent_report(
        &self,
        report: &DiagnosticUploadRequest,
        generated_at: i64,
    ) -> io::Result<()> {
        let report_id = report
            .report_id
            .as_deref()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing report id"))?;
        let report_id = Uuid::parse_str(report_id)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        let state = self.lock_state()?;
        let device_id = state
            .current_device_id
            .as_deref()
            .ok_or_else(|| io::Error::other("automatic diagnostics device is unavailable"))?;
        validate_scope(device_id)?;
        let name = format!(
            "{:020}.{}.{}{}",
            generated_at.max(0),
            device_id,
            report_id,
            REPORT_SUFFIX,
        );
        drop(state);
        let destination = self.pending_directory().join(name);
        if !destination.is_file() {
            write_json_atomically(&destination, report, MAX_REPORT_BYTES)?;
        }
        Ok(())
    }

    fn begin_upload_candidate(
        &self,
        now: i64,
        latest: bool,
    ) -> io::Result<Option<UploadCandidate>> {
        if self.upload_in_progress.swap(true, Ordering::AcqRel) {
            return Ok(None);
        }
        match self.upload_candidate_inner(now, latest) {
            Ok(Some((name, report, registration))) => Ok(Some(UploadCandidate {
                registration,
                name,
                report,
                _lease: UploadLease {
                    upload_in_progress: self.upload_in_progress.clone(),
                },
            })),
            Ok(None) => {
                self.upload_in_progress.store(false, Ordering::Release);
                Ok(None)
            }
            Err(error) => {
                self.upload_in_progress.store(false, Ordering::Release);
                Err(error)
            }
        }
    }

    fn upload_candidate_inner(
        &self,
        now: i64,
        latest: bool,
    ) -> io::Result<Option<(String, DiagnosticUploadRequest, u64)>> {
        let mut state = self.lock_state()?;
        if !latest && now < state.next_upload_at {
            return Ok(None);
        }
        let Some(device_id) = state.current_device_id.as_deref() else {
            return Ok(None);
        };
        let reports = self.pending_reports_for(device_id)?;
        // A crash or failed state commit can leave a provisional pending
        // file. Let the writer finish before the uploader can archive it.
        #[cfg(target_os = "macos")]
        let reports = {
            let mut reports = reports;
            if let Some(head) = &state.pending_seal {
                let provisional = report_name(head)?;
                if reports.contains(&provisional) && self.read_stop_capture(head)?.is_some() {
                    reports.retain(|name| name != &provisional);
                }
            }
            reports
        };
        let name = if latest {
            reports.last().cloned()
        } else {
            next_report_name(&reports, state.last_attempted_report.as_deref())
        };
        let Some(name) = name else {
            state.retry_attempt = 0;
            state.next_upload_at = 0;
            state.last_attempted_report = None;
            self.save_state(&state)?;
            return Ok(None);
        };
        state.last_attempted_report = Some(name.clone());
        self.save_state(&state)?;
        let report = read_report(&self.pending_directory().join(&name))?;
        Ok(Some((name, report, state.registration)))
    }

    pub(crate) fn success_cooldown(&self, now: i64) -> bool {
        self.lock_state()
            .is_ok_and(|state| state.retry_attempt == 0 && now < state.next_upload_at)
    }

    pub(crate) fn upload_delay(&self, now: i64) -> Option<std::time::Duration> {
        let state = self.lock_state().ok()?;
        let delay = state.next_upload_at.saturating_sub(now);
        (delay > 0 && state.current_device_id.is_some())
            .then(|| std::time::Duration::from_secs(delay as u64))
    }

    pub(crate) fn upload_succeeded(&self, candidate: &UploadCandidate, now: i64) -> io::Result<()> {
        (|| {
            let source = self.pending_directory().join(&candidate.name);
            let destination = self.sent_directory().join(&candidate.name);
            fs::rename(source, destination)?;
            sync_directory(&self.pending_directory())?;
            sync_directory(&self.sent_directory())?;

            let mut state = self.lock_state()?;
            if state.registration != candidate.registration {
                drop(state);
                let _ = self.prune_sent();
                return Ok(());
            }
            if candidate.report.trigger == "tunnel_stopped"
                && candidate.report.tunnel_session_id == state.unacknowledged_stop_session
            {
                state.unacknowledged_stop_session = None;
            }
            state.retry_attempt = 0;
            // Another Stop may arrive immediately after the queue empties.
            state.next_upload_at = now.saturating_add(SUCCESS_UPLOAD_SPACING_SECONDS);
            self.save_state(&state)?;
            drop(state);
            let _ = self.prune_sent();
            Ok(())
        })()
    }

    pub(crate) fn retain_helper_log(
        &self,
        candidate: &mut UploadCandidate,
        helper_log: Option<String>,
    ) -> io::Result<()> {
        let mut report = candidate.report.clone();
        report.helper_log = helper_log;
        write_json_atomically(
            &self.pending_directory().join(&candidate.name),
            &report,
            MAX_REPORT_BYTES,
        )?;
        candidate.report = report;
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn upload_failed(&self, now: i64) -> io::Result<i64> {
        self.upload_failed_for(self.registration()?, now)
    }

    pub(crate) fn upload_failed_for(&self, registration: u64, now: i64) -> io::Result<i64> {
        (|| {
            let mut state = self.lock_state()?;
            if state.registration != registration {
                return Ok(0);
            }
            let delay =
                RETRY_DELAYS_SECONDS[state.retry_attempt.min(RETRY_DELAYS_SECONDS.len() - 1)];
            state.retry_attempt = state
                .retry_attempt
                .saturating_add(1)
                .min(RETRY_DELAYS_SECONDS.len());
            state.next_upload_at = now.saturating_add(delay);
            self.save_state(&state)?;
            Ok(delay)
        })()
    }

    fn lock_state(&self) -> io::Result<std::sync::MutexGuard<'_, AutomaticState>> {
        self.state
            .lock()
            .map_err(|_| io::Error::other("automatic diagnostics lock poisoned"))
    }

    fn save_state(&self, state: &AutomaticState) -> io::Result<()> {
        write_json_atomically(&self.directory.join(STATE_FILE), state, 64 * 1024)
    }

    fn pending_directory(&self) -> PathBuf {
        self.directory.join(PENDING_DIRECTORY)
    }

    fn sent_directory(&self) -> PathBuf {
        self.directory.join(SENT_DIRECTORY)
    }

    fn pending_reports_for(&self, device_id: &str) -> io::Result<Vec<String>> {
        let mut names = fs::read_dir(self.pending_directory())?
            .filter_map(Result::ok)
            .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_file()))
            .filter_map(|entry| entry.file_name().into_string().ok())
            .filter(|name| report_scope(name) == Some(device_id))
            .collect::<Vec<_>>();
        names.sort();
        Ok(names)
    }

    fn prune_sent(&self) -> io::Result<()> {
        let mut reports = fs::read_dir(self.sent_directory())?
            .filter_map(Result::ok)
            .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_file()))
            .map(|entry| entry.path())
            .filter(|path| {
                path.extension()
                    .is_some_and(|extension| extension == "json")
            })
            .collect::<Vec<_>>();
        reports.sort();
        let remove_count = reports.len().saturating_sub(MAX_SENT_REPORTS);
        for path in reports.into_iter().take(remove_count) {
            fs::remove_file(path)?;
        }
        Ok(())
    }
}

fn seal(session: &AutomaticSession, trigger: &str, tunnel_running: bool, now: i64) -> PendingSeal {
    PendingSeal {
        runtime_identity: DiagnosticRuntimeIdentity::default(),
        capture_runtime_identity: session.current_process,
        report_id: Uuid::new_v4().to_string(),
        trigger: trigger.to_string(),
        session_id: session.session_id.clone(),
        device_id: session.device_id.clone(),
        sequence: session.sequence.saturating_add(1),
        started_at: session.interval_started_at,
        ended_at: now.max(session.interval_started_at),
        tunnel_running,
        connection_id: Some(session.connection_id.clone()),
    }
}

fn report_name(seal: &PendingSeal) -> io::Result<String> {
    validate_scope(&seal.device_id)?;
    let report_id = Uuid::parse_str(&seal.report_id)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    Ok(format!(
        "{:020}.{}.{}{}",
        seal.ended_at.max(0),
        seal.device_id,
        report_id,
        REPORT_SUFFIX
    ))
}

fn report_scope(name: &str) -> Option<&str> {
    let mut parts = name.split('.');
    parts.next()?;
    let scope = parts.next()?;
    let report_id = parts.next()?;
    let suffix = parts.next()?;
    (suffix == "json" && parts.next().is_none() && Uuid::parse_str(report_id).is_ok())
        .then_some(scope)
}

fn next_report_name(reports: &[String], last_attempted: Option<&str>) -> Option<String> {
    last_attempted
        .and_then(|last| reports.iter().find(|name| name.as_str() > last))
        .or_else(|| reports.first())
        .cloned()
}

fn validate_scope(scope: &str) -> io::Result<()> {
    if !scope.is_empty()
        && scope.len() <= 128
        && scope
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid automatic diagnostics device scope",
        ))
    }
}

fn load_state(path: &Path) -> io::Result<AutomaticState> {
    match fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(AutomaticState::default()),
        Err(error) => Err(error),
    }
}

fn load_state_resilient(directory: &Path, path: &Path) -> io::Result<AutomaticState> {
    match load_state(path) {
        Ok(state) => Ok(state),
        Err(error) if error.kind() == io::ErrorKind::InvalidData => {
            let quarantine = directory.join(format!(
                "state.corrupt-{}-{}.json",
                unix_now(),
                Uuid::new_v4()
            ));
            fs::rename(path, quarantine)?;
            sync_directory(directory)?;
            Ok(AutomaticState::default())
        }
        Err(error) => Err(error),
    }
}

fn read_report(path: &Path) -> io::Result<DiagnosticUploadRequest> {
    let bytes = fs::read(path)?;
    if bytes.len() > MAX_REPORT_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "automatic diagnostics report is too large",
        ));
    }
    let mut report: DiagnosticUploadRequest = serde_json::from_slice(&bytes)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
    // Older desktop builds queued intent reports with a spurious interval end.
    // Repair only that exact non-session shape in memory; preserve the original
    // evidence and report ID until the server acknowledges the upload.
    if matches!(
        report.trigger.as_str(),
        "connection_intent_slow_recovery" | "connection_intent_terminal_failure"
    ) && report.tunnel_session_id.is_none()
        && report.sequence.is_none()
        && report.interval_started_at_unix.is_none()
        && report.tunnel_running.is_none()
        && report.connection_lease_id.is_none()
        && report.network_incidents.is_none()
        && report.interval_ended_at_unix == Some(report.generated_at_unix)
    {
        report.interval_ended_at_unix = None;
    }
    Ok(report)
}

fn write_json_atomically(path: &Path, value: &impl Serialize, maximum: usize) -> io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing parent directory"))?;
    fs::create_dir_all(parent)?;
    let bytes = serde_json::to_vec(value).map_err(io::Error::other)?;
    if bytes.len() > maximum {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "automatic diagnostics payload is too large",
        ));
    }
    let mut temporary = NamedTempFile::new_in(parent)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        temporary
            .as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    temporary.write_all(&bytes)?;
    temporary.as_file_mut().sync_all()?;
    temporary.persist(path).map_err(|error| error.error)?;
    sync_directory(parent)?;
    Ok(())
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or_default()
}

#[cfg(unix)]
fn sync_directory(path: &Path) -> io::Result<()> {
    fs::File::open(path)?.sync_all()
}

#[cfg(not(unix))]
fn sync_directory(_path: &Path) -> io::Result<()> {
    Ok(())
}

#[cfg(unix)]
fn restrict_directory_permissions(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
}

#[cfg(not(unix))]
fn restrict_directory_permissions(_path: &Path) -> io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(seal: &PendingSeal) -> DiagnosticUploadRequest {
        DiagnosticUploadRequest {
            runtime_identity: Default::default(),
            report_id: Some(seal.report_id.clone()),
            trigger: seal.trigger.clone(),
            tunnel_session_id: Some(seal.session_id.clone()),
            sequence: Some(seal.sequence),
            interval_started_at_unix: Some(seal.started_at),
            interval_ended_at_unix: Some(seal.ended_at),
            tunnel_running: Some(seal.tunnel_running),
            connection_lease_id: seal.connection_id.clone(),
            generated_at_unix: seal.ended_at,
            app_version: "test".to_string(),
            platform_version: None,
            architecture: "test".to_string(),
            application_log: "test".to_string(),
            helper_log: None,
            logcat_log: None,
            network_incidents: None,
            resource_usage: None,
        }
    }

    #[test]
    fn legacy_intent_reports_retry_without_the_invalid_interval_field() {
        for trigger in [
            "connection_intent_slow_recovery",
            "connection_intent_terminal_failure",
        ] {
            let directory = tempfile::tempdir().unwrap();
            let queue = DesktopAutomaticDiagnostics::new(directory.path().to_path_buf()).unwrap();
            queue.set_current_device("device-1").unwrap();
            queue.observe(Some("session-1"), true, 10).unwrap();
            queue.observe(None, false, 20).unwrap();
            let mut legacy = report(&queue.pending_seal().unwrap().unwrap());
            legacy.trigger = trigger.into();
            legacy.tunnel_session_id = None;
            legacy.sequence = None;
            legacy.interval_started_at_unix = None;
            legacy.tunnel_running = None;
            legacy.connection_lease_id = None;
            queue.queue_connection_intent_report(&legacy, 20).unwrap();
            let candidate = queue.upload_candidate(20).unwrap().unwrap();
            let path = queue.pending_directory().join(&candidate.name);
            let original_bytes = fs::read(&path).unwrap();
            let mut expected = legacy.clone();
            expected.interval_ended_at_unix = None;
            assert_eq!(
                serde_json::to_value(&candidate.report).unwrap(),
                serde_json::to_value(&expected).unwrap()
            );
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&original_bytes).unwrap(),
                serde_json::to_value(&legacy).unwrap()
            );
            queue.upload_failed(20).unwrap();
            drop(candidate);
            let retry_at = 20 + RETRY_DELAYS_SECONDS[0];
            let retry = queue.upload_candidate(retry_at).unwrap().unwrap();
            assert_eq!(
                serde_json::to_value(&retry.report).unwrap(),
                serde_json::to_value(&expected).unwrap()
            );
            assert_eq!(fs::read(&path).unwrap(), original_bytes);
            queue.upload_succeeded(&retry, retry_at).unwrap();
            assert!(!path.exists());
            assert_eq!(
                fs::read(queue.sent_directory().join(&retry.name)).unwrap(),
                original_bytes
            );
        }
    }

    #[test]
    fn legacy_report_repair_does_not_strip_real_or_unknown_session_metadata() {
        let directory = tempfile::tempdir().unwrap();
        let queue = DesktopAutomaticDiagnostics::new(directory.path().to_path_buf()).unwrap();
        queue.set_current_device("device-1").unwrap();
        queue.observe(Some("session-1"), true, 10).unwrap();
        queue.observe(None, false, 20).unwrap();
        let session_report = report(&queue.pending_seal().unwrap().unwrap());
        for trigger in [
            "tunnel_stopped",
            "connection_intent_slow_recovery",
            "unknown",
        ] {
            let mut original = session_report.clone();
            original.trigger = trigger.into();
            let path = directory.path().join("original.json");
            fs::write(&path, serde_json::to_vec(&original).unwrap()).unwrap();
            assert_eq!(
                serde_json::to_value(read_report(&path).unwrap()).unwrap(),
                serde_json::to_value(original).unwrap()
            );
        }
        // Each individual field must prevent repair, not only a full session record.
        let mut legacy = session_report;
        legacy.trigger = "connection_intent_terminal_failure".into();
        legacy.tunnel_session_id = None;
        legacy.sequence = None;
        legacy.interval_started_at_unix = None;
        legacy.tunnel_running = None;
        legacy.connection_lease_id = None;
        for (field, value) in [
            ("trigger", serde_json::json!("unknown")),
            ("tunnel_session_id", serde_json::json!("session-1")),
            ("sequence", serde_json::json!(0)),
            ("interval_started_at_unix", serde_json::json!(10)),
            ("tunnel_running", serde_json::json!(false)),
            ("connection_lease_id", serde_json::json!("lease-1")),
            ("network_incidents", serde_json::json!("[]")),
            ("interval_ended_at_unix", serde_json::json!(19)),
        ] {
            let mut original = serde_json::to_value(&legacy).unwrap();
            original[field] = value;
            let typed: DiagnosticUploadRequest = serde_json::from_value(original).unwrap();
            let path = directory.path().join("original.json");
            fs::write(&path, serde_json::to_vec(&typed).unwrap()).unwrap();
            assert_eq!(
                serde_json::to_value(read_report(&path).unwrap()).unwrap(),
                serde_json::to_value(typed).unwrap(),
                "must preserve {field}"
            );
        }
    }

    #[test]
    fn saturated_stop_queue_can_drain_and_retry_after_restart() {
        let directory = tempfile::tempdir().unwrap();
        let open = || DesktopAutomaticDiagnostics::new(directory.path().to_path_buf()).unwrap();
        let queue = open();
        queue.set_current_device("device-1").unwrap();
        for n in 0..33 {
            queue.begin_session("a", n * 2).unwrap();
            queue.observe(None, false, n * 2 + 1).unwrap();
        }
        queue.begin_session("last", 100).unwrap();
        assert!(queue.observe(None, false, 101).is_err());
        let first = queue.pending_seal().unwrap().unwrap();
        drop(queue);
        let reopened = open();
        let head = reopened.pending_seal().unwrap().unwrap();
        assert_eq!(first.report_id, head.report_id);
        assert!(reopened.materialize(&head, &report(&head)).unwrap());
        reopened.observe(None, false, 102).unwrap();
        let state = reopened.lock_state().unwrap();
        assert!(state.session.is_none());
        assert_eq!(state.waiting_stops.len(), 32);
        assert_eq!(
            state.waiting_stops.back().unwrap().connection_id.as_deref(),
            Some("last")
        );
    }

    #[test]
    fn stopped_sessions_wait_in_order_across_restart_and_ignore_a_stale_poll() {
        let directory = tempfile::tempdir().unwrap();
        let open = || DesktopAutomaticDiagnostics::new(directory.path().to_path_buf()).unwrap();
        let queue = open();
        queue.set_current_device("device-1").unwrap();
        queue.begin_session("a", 10).unwrap();
        queue
            .observe(Some("a"), true, 10 + CHECKPOINT_SECONDS)
            .unwrap();
        queue.observe(None, false, 22000).unwrap();
        let stale = queue.observation_revision().unwrap();
        queue.begin_session("b", 22001).unwrap();
        queue.observe_poll(stale, None, false, 22002).unwrap();
        queue.observe(None, false, 22003).unwrap();
        queue.observe(None, false, 22004).unwrap();
        queue.begin_session("b", 22005).unwrap();
        drop(queue);
        let reopened = open();
        reopened.set_current_device("device-1").unwrap();
        for (lease, sequence, end) in [
            ("a", 1, 10 + CHECKPOINT_SECONDS),
            ("a", 2, 22000),
            ("b", 1, 22003),
        ] {
            let item = reopened.pending_seal().unwrap().unwrap();
            assert_eq!(item.connection_id.as_deref(), Some(lease));
            assert_eq!((item.sequence, item.ended_at), (sequence, end));
            assert!(reopened.materialize(&item, &report(&item)).unwrap());
        }
        assert!(reopened.pending_seal().unwrap().is_none());
        reopened.observe(None, false, 22006).unwrap();
        assert_eq!(reopened.pending_seal().unwrap().unwrap().started_at, 22005);
    }

    #[test]
    fn duplicate_materialization_is_harmless_even_after_upload() {
        let directory = tempfile::tempdir().unwrap();
        let queue = DesktopAutomaticDiagnostics::new(directory.path().to_path_buf()).unwrap();
        queue.set_current_device("device-1").unwrap();
        queue.observe(Some("session-1"), true, 10).unwrap();
        queue.observe(None, false, 20).unwrap();
        let seal = queue.pending_seal().unwrap().unwrap();
        assert!(queue.materialize(&seal, &report(&seal)).unwrap());
        assert!(!queue.materialize(&seal, &report(&seal)).unwrap());
        let candidate = queue.upload_candidate(20).unwrap().unwrap();
        queue.upload_succeeded(&candidate, 20).unwrap();
        drop(candidate);
        queue.observe(Some("session-2"), true, 30).unwrap();
        queue.observe(None, false, 40).unwrap();
        let next = queue.pending_seal().unwrap().unwrap();
        assert!(!queue.materialize(&seal, &report(&seal)).unwrap());
        assert_eq!(queue.pending_seal().unwrap(), Some(next));
        assert!(
            queue.upload_candidate(40).unwrap().is_none(),
            "stale writer must not resurrect an uploaded report"
        );
    }

    #[test]
    fn concurrent_materializers_have_exactly_one_winner() {
        let directory = tempfile::tempdir().unwrap();
        let queue = DesktopAutomaticDiagnostics::new(directory.path().to_path_buf()).unwrap();
        queue.set_current_device("device-1").unwrap();
        queue.observe(Some("session-1"), true, 10).unwrap();
        queue.observe(None, false, 20).unwrap();
        let seal = queue.pending_seal().unwrap().unwrap();
        let barrier = std::sync::Barrier::new(2);
        std::thread::scope(|scope| {
            let write = || {
                barrier.wait();
                queue.materialize(&seal, &report(&seal)).unwrap()
            };
            let first = scope.spawn(write);
            let second = scope.spawn(write);
            assert_ne!(first.join().unwrap(), second.join().unwrap());
        });
        assert!(queue.pending_seal().unwrap().is_none());
        assert_eq!(fs::read_dir(queue.pending_directory()).unwrap().count(), 1);
        assert_eq!(
            queue
                .upload_candidate(20)
                .unwrap()
                .unwrap()
                .report
                .report_id,
            Some(seal.report_id)
        );
    }

    #[test]
    fn materialization_write_failure_retains_seal_for_retry() {
        let directory = tempfile::tempdir().unwrap();
        let queue = DesktopAutomaticDiagnostics::new(directory.path().to_path_buf()).unwrap();
        queue.set_current_device("device-1").unwrap();
        queue.observe(Some("session-1"), true, 10).unwrap();
        queue.observe(None, false, 20).unwrap();
        let seal = queue.pending_seal().unwrap().unwrap();
        let mut oversized = report(&seal);
        oversized.application_log = "x".repeat(MAX_REPORT_BYTES + 1);
        assert!(queue.materialize(&seal, &oversized).is_err());
        assert_eq!(queue.pending_seal().unwrap(), Some(seal.clone()));
        assert!(queue.materialize(&seal, &report(&seal)).unwrap());
    }

    #[test]
    fn queues_stop_report_and_keeps_it_pending_until_success() {
        let directory = tempfile::tempdir().unwrap();
        let queue = DesktopAutomaticDiagnostics::new(directory.path().to_path_buf()).unwrap();
        queue.set_current_device("device-1").unwrap();
        queue.observe(Some("session-1"), true, 10).unwrap();
        assert!(queue.observe(None, false, 20).unwrap().seal_pending);
        let seal = queue.pending_seal().unwrap().unwrap();
        queue.materialize(&seal, &report(&seal)).unwrap();

        let first = queue.upload_candidate(20).unwrap().unwrap();
        queue.upload_failed(20).unwrap();
        assert!(queue.pending_directory().join(&first.name).is_file());
        drop(first);
        assert!(queue.upload_candidate(21).unwrap().is_none());

        let retry = queue
            .upload_candidate(20 + RETRY_DELAYS_SECONDS[0])
            .unwrap()
            .unwrap();
        queue
            .upload_succeeded(&retry, 20 + RETRY_DELAYS_SECONDS[0])
            .unwrap();
        assert!(!queue.pending_directory().join(&retry.name).exists());
        assert!(queue.sent_directory().join(&retry.name).is_file());
    }

    #[test]
    fn completed_stop_does_not_create_a_duplicate_but_restart_starts_a_new_interval() {
        let directory = tempfile::tempdir().unwrap();
        let queue = DesktopAutomaticDiagnostics::new(directory.path().to_path_buf()).unwrap();
        queue.set_current_device("device-1").unwrap();
        queue.observe(Some("lease-1"), true, 10).unwrap();
        queue.observe(None, false, 20).unwrap();
        let first = queue.pending_seal().unwrap().unwrap();
        queue.materialize(&first, &report(&first)).unwrap();

        let duplicate_stop = queue.observe(None, false, 21).unwrap();
        assert!(!duplicate_stop.seal_pending);
        assert!(duplicate_stop.interval_started.is_none());
        assert!(queue.pending_seal().unwrap().is_none());

        let restarted = queue.observe(Some("lease-1"), true, 30).unwrap();
        assert!(restarted.interval_started.is_some());
        assert!(queue.observe(None, false, 40).unwrap().seal_pending);
        let second = queue.pending_seal().unwrap().unwrap();
        assert_ne!(first.session_id, second.session_id);
    }

    #[test]
    fn seals_six_hour_intervals_without_ending_session() {
        let directory = tempfile::tempdir().unwrap();
        let queue = DesktopAutomaticDiagnostics::new(directory.path().to_path_buf()).unwrap();
        queue.set_current_device("device-1").unwrap();
        queue.observe(Some("session-1"), true, 10).unwrap();

        assert!(
            queue
                .observe(Some("session-1"), true, 10 + CHECKPOINT_SECONDS)
                .unwrap()
                .seal_pending
        );
        let first = queue.pending_seal().unwrap().unwrap();
        assert_eq!(first.trigger, "six_hour_checkpoint");
        assert!(first.tunnel_running);
        queue.materialize(&first, &report(&first)).unwrap();

        assert!(
            !queue
                .observe(Some("session-1"), true, 10 + CHECKPOINT_SECONDS + 1)
                .unwrap()
                .seal_pending
        );
    }

    #[test]
    fn corrupt_pending_report_does_not_starve_the_next_report() {
        let directory = tempfile::tempdir().unwrap();
        let queue = DesktopAutomaticDiagnostics::new(directory.path().to_path_buf()).unwrap();
        queue.set_current_device("device-1").unwrap();

        queue.observe(Some("connection-1"), true, 10).unwrap();
        queue.observe(None, false, 20).unwrap();
        let first = queue.pending_seal().unwrap().unwrap();
        queue.materialize(&first, &report(&first)).unwrap();
        queue.observe(Some("connection-2"), true, 30).unwrap();
        queue.observe(None, false, 40).unwrap();
        let second = queue.pending_seal().unwrap().unwrap();
        queue.materialize(&second, &report(&second)).unwrap();

        let first_path = queue.pending_directory().join(report_name(&first).unwrap());
        fs::write(first_path, b"not-json").unwrap();
        assert!(queue.upload_candidate(40).is_err());
        queue.upload_failed(40).unwrap();

        let candidate = queue
            .upload_candidate(40 + RETRY_DELAYS_SECONDS[0])
            .unwrap()
            .unwrap();
        assert_eq!(candidate.report.report_id, Some(second.report_id));
    }

    #[test]
    fn multiple_corrupt_reports_do_not_starve_a_later_valid_report() {
        let directory = tempfile::tempdir().unwrap();
        let queue = DesktopAutomaticDiagnostics::new(directory.path().to_path_buf()).unwrap();
        queue.set_current_device("device-1").unwrap();

        let mut seals = Vec::new();
        for index in 0..3 {
            let started_at = 10 + index * 20;
            queue
                .observe(Some(&format!("connection-{index}")), true, started_at)
                .unwrap();
            queue.observe(None, false, started_at + 10).unwrap();
            let seal = queue.pending_seal().unwrap().unwrap();
            queue.materialize(&seal, &report(&seal)).unwrap();
            seals.push(seal);
        }
        for seal in &seals[..2] {
            fs::write(
                queue.pending_directory().join(report_name(seal).unwrap()),
                b"not-json",
            )
            .unwrap();
        }

        assert!(queue.upload_candidate(60).is_err());
        queue.upload_failed(60).unwrap();
        let second_attempt = 60 + RETRY_DELAYS_SECONDS[0];
        assert!(queue.upload_candidate(second_attempt).is_err());
        queue.upload_failed(second_attempt).unwrap();
        let third_attempt = second_attempt + RETRY_DELAYS_SECONDS[1];
        let candidate = queue.upload_candidate(third_attempt).unwrap().unwrap();

        assert_eq!(candidate.report.report_id, Some(seals[2].report_id.clone()));
    }

    #[test]
    fn logout_preserves_failure_deadline_only_for_the_returning_device() {
        let directory = tempfile::tempdir().unwrap();
        let open = || DesktopAutomaticDiagnostics::new(directory.path().to_path_buf()).unwrap();
        let queue = open();
        queue.set_current_device("device-1").unwrap();
        queue.observe(Some("connection"), true, 10).unwrap();
        queue.observe(None, false, 11).unwrap();
        let seal = queue.pending_seal().unwrap().unwrap();
        queue.materialize(&seal, &report(&seal)).unwrap();
        drop(queue.upload_candidate(12).unwrap().unwrap());
        queue.upload_failed(12).unwrap();
        queue.clear_current_device().unwrap();
        drop(queue);
        let reopened = open();
        reopened.set_current_device("device-1").unwrap();
        assert!(reopened.upload_candidate(311).unwrap().is_none());
        drop(reopened.upload_candidate(312).unwrap().unwrap());
        assert_eq!(
            reopened.upload_failed(312).unwrap(),
            RETRY_DELAYS_SECONDS[1]
        );
        reopened.clear_current_device().unwrap();
        reopened.set_current_device("device-2").unwrap();
        assert_eq!(reopened.upload_delay(313), None);
    }

    #[test]
    fn restart_after_owner_logout_does_not_authorize_the_old_queue() {
        let directory = tempfile::tempdir().unwrap();
        let open = || DesktopAutomaticDiagnostics::new(directory.path().to_path_buf()).unwrap();
        let queue = open();
        queue.set_current_device("device-1").unwrap();
        queue.observe(Some("connection"), true, 10).unwrap();
        queue.observe(None, false, 11).unwrap();
        let seal = queue.pending_seal().unwrap().unwrap();
        queue.materialize(&seal, &report(&seal)).unwrap();
        drop(queue);
        let reopened = open();
        assert!(reopened.registration().is_err());
        reopened.set_current_device("device-2").unwrap();
        assert!(reopened.registration().is_ok());
        assert!(reopened.upload_candidate(12).unwrap().is_none());
        assert_eq!(reopened.pending_reports_for("device-1").unwrap().len(), 1);
    }

    #[test]
    fn late_upload_cannot_reschedule_a_new_registration() {
        for success in [true, false] {
            let directory = tempfile::tempdir().unwrap();
            let queue = DesktopAutomaticDiagnostics::new(directory.path().to_path_buf()).unwrap();
            let record_stop = |t| {
                queue.observe(Some("connection"), true, t).unwrap();
                queue.observe(None, false, t + 1).unwrap();
                let seal = queue.pending_seal().unwrap().unwrap();
                queue.materialize(&seal, &report(&seal)).unwrap();
                seal.report_id
            };
            queue.set_current_device("device-1").unwrap();
            record_stop(10);
            let old = queue.upload_candidate(12).unwrap().unwrap();
            queue.clear_current_device().unwrap();
            queue.set_current_device("device-2").unwrap();
            let new_id = record_stop(15);
            if success {
                queue.upload_succeeded(&old, 17).unwrap();
            } else {
                assert_eq!(queue.upload_failed_for(old.registration, 17).unwrap(), 0);
            }
            drop(old);
            assert_eq!(
                queue
                    .upload_candidate(18)
                    .unwrap()
                    .unwrap()
                    .report
                    .report_id,
                Some(new_id)
            );
        }
    }

    #[test]
    fn stop_backlog_survives_restart_and_drains_without_waiting_a_minute() {
        let directory = tempfile::tempdir().unwrap();
        let open = || DesktopAutomaticDiagnostics::new(directory.path().to_path_buf()).unwrap();
        let queue = open();
        queue.set_current_device("device-1").unwrap();
        for now in [10, 20] {
            queue.observe(Some("session-1"), true, now).unwrap();
            queue.observe(None, false, now + 1).unwrap();
            let seal = queue.pending_seal().unwrap().unwrap();
            queue.materialize(&seal, &report(&seal)).unwrap();
        }
        let first = queue.upload_candidate(22).unwrap().unwrap();
        queue.upload_succeeded(&first, 23).unwrap();
        drop(first);
        drop(queue);
        let reopened = open();
        assert!(reopened.registration().is_err());
        reopened.set_current_device("device-1").unwrap();
        assert!(reopened.registration().is_ok());
        assert_eq!(
            reopened.upload_delay(28),
            Some(std::time::Duration::from_secs(1))
        );
        assert_eq!(reopened.upload_delay(29), None);
        assert!(reopened.success_cooldown(28));
        assert!(reopened.upload_candidate(28).unwrap().is_none());
        let next = reopened.upload_candidate(29).unwrap().unwrap();
        assert_eq!(next.report.trigger, "tunnel_stopped");
        reopened.upload_failed(30).unwrap();
        drop(next);
        assert!(!reopened.success_cooldown(36));
        assert!(reopened.upload_candidate(36).unwrap().is_none());
    }

    #[test]
    fn logout_candidate_uses_the_latest_report_despite_retry_backoff() {
        let directory = tempfile::tempdir().unwrap();
        let queue = DesktopAutomaticDiagnostics::new(directory.path().to_path_buf()).unwrap();
        queue.set_current_device("device-1").unwrap();

        queue.observe(Some("connection-1"), true, 10).unwrap();
        queue.observe(None, false, 20).unwrap();
        let first = queue.pending_seal().unwrap().unwrap();
        queue.materialize(&first, &report(&first)).unwrap();
        queue.observe(Some("connection-2"), true, 30).unwrap();
        queue.observe(None, false, 40).unwrap();
        let latest = queue.pending_seal().unwrap().unwrap();
        queue.materialize(&latest, &report(&latest)).unwrap();

        let _ = queue.upload_candidate(40).unwrap().unwrap();
        queue.upload_failed(40).unwrap();
        assert!(queue.upload_candidate(41).unwrap().is_none());
        let candidate = queue.upload_latest_candidate(41).unwrap().unwrap();

        assert_eq!(candidate.report.report_id, Some(latest.report_id));
    }

    #[test]
    fn dropping_an_upload_candidate_releases_the_upload_gate() {
        let directory = tempfile::tempdir().unwrap();
        let queue = DesktopAutomaticDiagnostics::new(directory.path().to_path_buf()).unwrap();
        queue.set_current_device("device-1").unwrap();
        queue.observe(Some("connection-1"), true, 10).unwrap();
        queue.observe(None, false, 20).unwrap();
        let seal = queue.pending_seal().unwrap().unwrap();
        queue.materialize(&seal, &report(&seal)).unwrap();

        let candidate = queue.upload_candidate(20).unwrap().unwrap();
        assert!(queue.upload_candidate(20).unwrap().is_none());
        drop(candidate);

        assert!(queue.upload_candidate(20).unwrap().is_some());
    }

    #[test]
    fn corrupt_state_is_quarantined_without_touching_pending_reports() {
        let directory = tempfile::tempdir().unwrap();
        fs::create_dir_all(directory.path().join(PENDING_DIRECTORY)).unwrap();
        fs::create_dir_all(directory.path().join(SENT_DIRECTORY)).unwrap();
        fs::write(directory.path().join(STATE_FILE), b"not-json").unwrap();
        fs::write(
            directory
                .path()
                .join(PENDING_DIRECTORY)
                .join("keep.pending"),
            b"pending",
        )
        .unwrap();

        let _queue = DesktopAutomaticDiagnostics::new(directory.path().to_path_buf()).unwrap();

        assert!(directory
            .path()
            .join(PENDING_DIRECTORY)
            .join("keep.pending")
            .is_file());
        assert!(fs::read_dir(directory.path()).unwrap().any(|entry| entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with("state.corrupt-")));
    }

    #[test]
    fn startup_prunes_only_confirmed_history_and_keeps_all_pending_files() {
        let directory = tempfile::tempdir().unwrap();
        let pending = directory.path().join(PENDING_DIRECTORY);
        let sent = directory.path().join(SENT_DIRECTORY);
        fs::create_dir_all(&pending).unwrap();
        fs::create_dir_all(&sent).unwrap();
        for index in 0..5 {
            fs::write(pending.join(format!("{index}.json")), b"pending").unwrap();
            fs::write(sent.join(format!("{index}.json")), b"sent").unwrap();
        }

        let _queue = DesktopAutomaticDiagnostics::new(directory.path().to_path_buf()).unwrap();

        assert_eq!(fs::read_dir(pending).unwrap().count(), 5);
        assert_eq!(fs::read_dir(sent).unwrap().count(), MAX_SENT_REPORTS);
    }
}
