//! A runtime switch can strand the previous uploader's sealed Stop. Common
//! may finish that upload, but never opens the other runtime's auth or state.
use super::{open_directory, open_file, JournalDirectory};
use crate::{ipc::PrivateBackgroundDispatcher, AuthBroker};
use nelomai_client_api::{AccessSnapshot, ClientApi, DiagnosticUploadRequest, RuntimeTarget};
use nelomai_contracts::{RuntimeSlot, VerifiedContainerManifest};
use sha2::{Digest, Sha256};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, Weak};
use std::task::Poll;
use std::{fs, time::Duration};
use tokio::sync::mpsc;

const MAX_REPORT: u64 = 512 * 1024;
const MAX_ANDROID: u64 = MAX_REPORT + 6 * 2 * 1024 * 1024;

// One worker per HostBridge. Keep a single follow-up scan if RuntimeReady
// races a signed-out/empty result. Dropping the bridge closes its sender.
#[derive(Default)]
pub(crate) struct UploadWake(Mutex<Option<mpsc::Sender<()>>>);

impl UploadWake {
    fn notify(&self) -> Option<mpsc::Receiver<()>> {
        let mut current = self.0.lock().ok()?;
        if let Some(tx) = current.as_ref() {
            if !matches!(tx.try_send(()), Err(mpsc::error::TrySendError::Closed(_))) {
                return None;
            }
        }
        let (tx, rx) = mpsc::channel(1);
        tx.try_send(()).ok()?;
        *current = Some(tx);
        Some(rx)
    }
}

#[derive(Clone)]
pub(crate) struct Queue {
    root: PathBuf,
    source: RuntimeSlot,
    version: String,
}

struct Candidate {
    name: String,
    id: String,
    json: Vec<u8>,
    digest: [u8; 32],
    attachment_request: Option<Box<DiagnosticUploadRequest>>,
}

impl Queue {
    pub(crate) fn inactive(
        root: &Path,
        manifest: &VerifiedContainerManifest,
        active: RuntimeSlot,
    ) -> Option<Self> {
        let source = match active {
            RuntimeSlot::Latest => RuntimeSlot::Stable,
            RuntimeSlot::Stable => RuntimeSlot::Latest,
        };
        Self::for_slot(root, manifest, source)
    }

    pub(crate) fn for_slot(
        root: &Path,
        manifest: &VerifiedContainerManifest,
        source: RuntimeSlot,
    ) -> Option<Self> {
        let version = &manifest.selected(source)?.runtime_version;
        let paths = nelomai_client_storage::RuntimePaths::new(root, source, version).ok()?;
        Some(Self {
            root: paths
                .operational_state
                .parent()?
                .join("diagnostics/automatic"),
            source,
            version: version.clone(),
        })
    }

    fn next(&self, device: &str, last: Option<&str>) -> io::Result<Option<Candidate>> {
        self.find(device, last, None)
    }

    fn find(
        &self,
        device: &str,
        last: Option<&str>,
        session: Option<&str>,
    ) -> io::Result<Option<Candidate>> {
        let path = self.root.join("pending");
        let parent = open_directory(&path, false)?;
        let mut names = fs::read_dir(&path)?
            .filter_map(Result::ok)
            .filter_map(|entry| entry.file_name().into_string().ok())
            .filter(|name| report_key(name, device).is_some())
            .collect::<Vec<_>>();
        names.sort();
        if let Some(last) = last {
            let offset = names.partition_point(|name| name.as_str() <= last);
            names.rotate_left(offset);
        }
        // A corrupt file must not prevent a later Stop from being delivered.
        for name in names {
            let Some((time, id)) = report_key(&name, device) else {
                continue;
            };
            let Ok((json, digest)) = self.read(&parent, &name) else {
                continue;
            };
            let Ok(report) = serde_json::from_slice::<DiagnosticUploadRequest>(&json) else {
                continue;
            };
            let identity = &report.runtime_identity;
            if session.is_some_and(|expected| {
                report.tunnel_session_id.as_deref() != Some(expected) || name.ends_with(".gz")
            }) {
                continue;
            }
            if report.trigger == "tunnel_stopped"
                && report.tunnel_running == Some(false)
                && report.report_id.as_deref() == Some(id)
                && report.generated_at_unix == time
                && report.interval_ended_at_unix == Some(time)
                && identity.runtime_slot.is_none_or(|slot| slot == self.source)
                && identity
                    .runtime_version
                    .as_ref()
                    .is_none_or(|v| v == &self.version)
            {
                let needs_attachment = if name.ends_with(".gz") {
                    // Null is a frozen failed snapshot. Only an absent field
                    // may cause another read of the ordinary device journal.
                    report.logcat_log.is_none()
                        && !serde_json::from_slice::<serde_json::Value>(&json)?
                            .as_object()
                            .is_some_and(|o| o.contains_key("logcat_log"))
                } else {
                    cfg!(target_os = "macos")
                };
                return Ok(Some(Candidate {
                    attachment_request: needs_attachment.then(|| Box::new(report)),
                    id: id.to_owned(),
                    name,
                    json,
                    digest,
                }));
            }
        }
        Ok(None)
    }

    fn read(&self, parent: &JournalDirectory, name: &str) -> io::Result<(Vec<u8>, [u8; 32])> {
        let file = open_file(parent, &self.root.join("pending"), name, false)?;
        let compressed = name.ends_with(".gz");
        let limit = if compressed { MAX_ANDROID } else { MAX_REPORT };
        let mut bytes = Vec::new();
        file.take(limit + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > limit {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let digest = Sha256::digest(&bytes).into();
        if compressed {
            let mut json = Vec::new();
            flate2::read::GzDecoder::new(bytes.as_slice())
                .take(MAX_ANDROID + 1)
                .read_to_end(&mut json)?;
            if json.len() as u64 > MAX_ANDROID {
                return Err(io::ErrorKind::InvalidData.into());
            }
            bytes = json;
        }
        Ok((bytes, digest))
    }

    // Freeze first-upload enrichment in the old uploader's own wire format
    // before HTTP. A later retry, including from that runtime, sees the same data.
    fn attach(&self, mut item: Candidate, attachment: Option<String>) -> io::Result<Candidate> {
        use std::io::Write;
        let android = item.name.ends_with(".gz");
        if !android && attachment.is_none() {
            return Ok(item);
        }
        let mut payload: serde_json::Value = serde_json::from_slice(&item.json)?;
        if android {
            if payload.get("logcat_log").is_some() {
                return Ok(item);
            }
            let attachment =
                attachment.filter(|text| !text.is_empty() && text.len() <= 2 * 1024 * 1024);
            reserve_logcat_field(&mut payload, attachment.is_some())?;
            payload["logcat_log"] = attachment.into();
        } else {
            payload["helper_log"] = attachment.into();
        }
        item.json = serde_json::to_vec(&payload)?;
        if item.json.len() as u64 > if android { MAX_ANDROID } else { MAX_REPORT } {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let bytes = if android {
            let mut writer = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
            writer.write_all(&item.json)?;
            writer.finish()?
        } else {
            item.json.clone()
        };
        let pending = self.root.join("pending");
        let parent = open_directory(&pending, false)?;
        if self.read(&parent, &item.name)?.1 != item.digest {
            return Err(io::ErrorKind::InvalidData.into());
        }
        crate::selection::atomic_nonsecret_write(&pending.join(&item.name), &bytes)?;
        item.digest = Sha256::digest(&bytes).into();
        Ok(item)
    }

    fn ack(&self, item: &Candidate, id: &str) -> io::Result<()> {
        if item.id != id {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let pending = self.root.join("pending");
        let sent = self.root.join("sent");
        let source = open_directory(&pending, false)?;
        let archive = open_directory(&sent, false)?;
        if self.read(&source, &item.name)?.1 != item.digest || sent.join(&item.name).try_exists()? {
            return Err(io::ErrorKind::InvalidData.into());
        }
        #[cfg(unix)]
        {
            use std::{ffi::CString, os::fd::AsRawFd};
            let name = CString::new(item.name.as_str())?;
            if unsafe {
                libc::renameat(
                    source.handle.as_raw_fd(),
                    name.as_ptr(),
                    archive.handle.as_raw_fd(),
                    name.as_ptr(),
                )
            } != 0
            {
                return Err(io::Error::last_os_error());
            }
            archive.handle.sync_all()?;
            source.handle.sync_all()?;
        }
        #[cfg(not(unix))]
        {
            let _guard = archive;
            fs::rename(pending.join(&item.name), sent.join(&item.name))?;
        }
        Ok(())
    }

    async fn deliver_next(
        &self,
        broker: &Weak<AuthBroker>,
        target: &RuntimeTarget,
        native: &Weak<dyn PrivateBackgroundDispatcher>,
        last: &mut Option<String>,
    ) -> Result<bool, ()> {
        let Some(owner) = broker.upgrade() else {
            return Ok(false);
        };
        let Some((device, access, client)) =
            owner.diagnostic_upload_context().await.map_err(|_| ())?
        else {
            return Ok(false);
        };
        if &RuntimeTarget::from_identity(access.identity()) != target {
            return Ok(false);
        }
        let reader = self.clone();
        let cursor = last.clone();
        let Some(mut item) =
            tokio::task::spawn_blocking(move || reader.next(&device, cursor.as_deref()))
                .await
                .map_err(|_| ())?
                .map_err(|_| ())?
        else {
            return Ok(false);
        };
        *last = Some(item.name.clone());
        if let Some(report) = item.attachment_request.take() {
            let Some(provider) = native.upgrade() else {
                return Ok(false);
            };
            let attachment = provider.stop_report_attachment(&report).await;
            drop(report);
            owner
                .with_current_access(&access, || Ok(()))
                .await
                .map_err(|_| ())?;
            let writer = self.clone();
            item = tokio::task::spawn_blocking(move || writer.attach(item, attachment))
                .await
                .map_err(|_| ())?
                .map_err(|_| ())?;
        }
        owner
            .with_current_access(&access, || Ok(()))
            .await
            .map_err(|_| ())?;
        drop(owner);
        self.send(item, &client, &access).await
    }

    async fn send(
        &self,
        mut item: Candidate,
        client: &ClientApi,
        access: &AccessSnapshot,
    ) -> Result<bool, ()> {
        let receipt = tokio::time::timeout(
            Duration::from_secs(20),
            client.upload_sealed_diagnostics(access.access_token(), std::mem::take(&mut item.json)),
        )
        .await
        .map_err(|_| ())?
        .map_err(|_| ())?;
        let archive = self.clone();
        tokio::task::spawn_blocking(move || archive.ack(&item, &receipt.report_id))
            .await
            .map_err(|_| ())?
            .map_err(|_| ())?;
        Ok(true)
    }

    // The last accepted Start can still be in the runtime's in-memory FIFO.
    // Wait for its atomic sign-out record: the runtime drains that FIFO and
    // seals the final Stop before clearing current_device_id. Only the exact
    // device's pending file can satisfy this one-session handoff.
    fn logout_candidate(&self, device: &str) -> io::Result<Poll<Option<Candidate>>> {
        let parent = open_directory(&self.root, false)?;
        let file = open_file(&parent, &self.root, "state.json", false)?;
        let state: serde_json::Value = serde_json::from_reader(file.take(64 * 1024))?;
        if state["current_device_id"].as_str() == Some(device) {
            return Ok(Poll::Pending);
        }
        let Some(id) = state["unacknowledged_stop_session"].as_str() else {
            return Ok(Poll::Ready(None));
        };
        if state.get("current_device_id") != Some(&serde_json::Value::Null)
            || state.get("session") != Some(&serde_json::Value::Null)
            || id.is_empty()
        {
            return Ok(Poll::Ready(None));
        }
        self.find(device, None, Some(id)).map(Poll::Ready)
    }

    pub(crate) async fn logout_stop<F: std::future::Future<Output = bool> + Send>(
        &self,
        device: &str,
        native: &Weak<dyn PrivateBackgroundDispatcher>,
        client: &ClientApi,
        access: &AccessSnapshot,
        current: impl Fn() -> F,
    ) -> Result<bool, ()> {
        if self.source != RuntimeSlot::Latest
            || access.identity().slot != self.source
            || access.identity().runtime_version != self.version
        {
            return Ok(false);
        }
        // The owner enforces one deadline for sealing, enrichment and HTTP.
        loop {
            let reader = self.clone();
            let device = device.to_owned();
            let mut item =
                match tokio::task::spawn_blocking(move || reader.logout_candidate(&device))
                    .await
                    .map_err(|_| ())?
                    .map_err(|_| ())?
                {
                    Poll::Pending => {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                    Poll::Ready(None) => return Ok(false),
                    Poll::Ready(Some(item)) => item,
                };
            if let Some(report) = item.attachment_request.take() {
                let attachment = native
                    .upgrade()
                    .ok_or(())?
                    .stop_report_attachment(&report)
                    .await;
                if !current().await {
                    return Ok(false);
                }
                let writer = self.clone();
                item = tokio::task::spawn_blocking(move || writer.attach(item, attachment))
                    .await
                    .map_err(|_| ())?
                    .map_err(|_| ())?;
            }
            if !current().await {
                return Ok(false);
            }
            // Drop pooled connections that may still use the stopped tunnel.
            client.reset_transport().map_err(|_| ())?;
            return tokio::time::timeout(Duration::from_secs(2), self.send(item, client, access))
                .await
                .map_err(|_| ())?;
        }
    }

    pub(crate) fn start(
        &self,
        broker: Weak<AuthBroker>,
        target: RuntimeTarget,
        wake: &UploadWake,
        native: Weak<dyn PrivateBackgroundDispatcher>,
    ) {
        let Some(mut ready) = wake.notify() else {
            return;
        };
        let queue = self.clone();
        tokio::spawn(async move {
            while ready.recv().await.is_some() {
                let pending = queue.root.join("pending");
                // Avoid an auth-store read on every launch with an empty queue.
                if !matches!(
                    tokio::task::spawn_blocking(move || {
                        let _guard = open_directory(&pending, false)?;
                        Ok::<_, io::Error>(fs::read_dir(&pending)?.next().is_some())
                    })
                    .await,
                    Ok(Ok(true))
                ) {
                    continue;
                }
                let mut last = None;
                while !ready.is_closed() {
                    // A failed request or a concurrent credential refresh is not
                    // terminal. Reopen the current owner scope after each backoff.
                    let seconds = match queue
                        .deliver_next(&broker, &target, &native, &mut last)
                        .await
                    {
                        Ok(false) => break,
                        Ok(true) => 65,
                        Err(()) => 300,
                    };
                    tokio::time::sleep(Duration::from_secs(seconds)).await;
                }
            }
        });
    }
}

// Match automaticDiagnosticsCompactReportToBytes. The panel deducts the
// encoded string value only, so the field itself must fit the base budget.
fn reserve_logcat_field(payload: &mut serde_json::Value, available: bool) -> io::Result<()> {
    let overhead = if available {
        br#","logcat_log":"""#.len()
    } else {
        br#","logcat_log":null"#.len()
    };
    let limit = MAX_REPORT as usize - overhead;
    for key in ["application_log", "helper_log", "network_incidents"] {
        let excess = serde_json::to_vec(payload)?.len().saturating_sub(limit);
        if excess == 0 {
            return Ok(());
        }
        if let Some(serde_json::Value::String(text)) = payload.get_mut(key) {
            // Dropping this many raw bytes frees at least as many JSON bytes,
            // even with escaped controls. Preserve the newest complete UTF-8 suffix.
            let mut start = excess.min(text.len());
            while !text.is_char_boundary(start) {
                start += 1;
            }
            text.drain(..start);
        }
    }
    if serde_json::to_vec(payload)?.len() > limit {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(())
}

fn report_key<'a>(name: &'a str, device: &str) -> Option<(i64, &'a str)> {
    let (stem, separator) = if let Some(stem) = name.strip_suffix(".json.gz") {
        (stem, '_')
    } else {
        (name.strip_suffix(".json")?, '.')
    };
    let (time, rest) = stem.split_once(separator)?;
    let (scope, id) = rest.split_once(separator)?;
    if time.len() != 20
        || !time.bytes().all(|c| c.is_ascii_digit())
        || scope != device
        || uuid::Uuid::parse_str(scope).ok()?.to_string() != scope
        || uuid::Uuid::parse_str(id).ok()?.to_string() != id
    {
        return None;
    }
    Some((time.parse().ok()?, id))
}

#[cfg(test)]
mod tests {
    use super::*;
    const DEVICE: &str = "0909c547-f05b-44af-9fbe-a0b8edaee8e0";
    const REPORT: &str = "c361fdce-776d-49d4-8b05-3f74c952b09a";

    #[test]
    fn runtime_ready_during_an_empty_scan_keeps_one_wake_and_no_second_worker() {
        let wake = UploadWake::default();
        let mut worker = wake.notify().unwrap();
        worker.try_recv().unwrap();
        // RuntimeReady arrives after observing signed-out but before waiting.
        assert!(wake.notify().is_none());
        assert!(wake.notify().is_none());
        worker.try_recv().unwrap();
        assert_eq!(worker.try_recv(), Err(mpsc::error::TryRecvError::Empty));
        drop(worker);
        let mut replacement = wake.notify().unwrap();
        replacement.try_recv().unwrap();
        drop(wake);
        assert!(replacement.is_closed());
    }

    fn payload() -> serde_json::Value {
        serde_json::json!({
          "app_version":"0.5.3","architecture":"aarch64","generated_at_unix":42,
          "application_log":"{}", "helper_log":"{}", "runtime_slot":"stable",
          "runtime_version":"0.5.2","trigger":"tunnel_stopped","report_id":REPORT,
          "tunnel_running":false, "interval_ended_at_unix":42
        })
    }

    fn fixture() -> (tempfile::TempDir, Queue, String) {
        let temp = tempfile::tempdir().unwrap();
        let queue = Queue {
            root: temp.path().canonicalize().unwrap(),
            source: RuntimeSlot::Stable,
            version: "0.5.2".into(),
        };
        for sub in ["pending", "sent"] {
            fs::create_dir(queue.root.join(sub)).unwrap();
        }
        let name = format!("{:020}.{DEVICE}.{REPORT}.json", 42);
        fs::write(
            queue.root.join("pending").join(&name),
            payload().to_string(),
        )
        .unwrap();
        (temp, queue, name)
    }

    #[tokio::test]
    async fn logout_delivers_only_the_stopped_session_before_revocation() {
        simulate_logout(Outcome::Accepted).await;
    }

    #[tokio::test]
    async fn logout_revokes_even_if_the_receipt_does_not_match() {
        simulate_logout(Outcome::WrongReceipt).await;
    }

    #[tokio::test]
    async fn new_login_cancels_the_old_logout_upload() {
        simulate_logout(Outcome::NewLogin).await;
    }

    #[tokio::test]
    async fn logout_includes_unacknowledged_stop_after_observer_clears_session() {
        simulate_logout(Outcome::Stopped).await;
    }

    #[tokio::test]
    async fn stalled_report_does_not_hold_revocation_or_remove_the_file() {
        simulate_logout(Outcome::Stalled).await;
    }

    #[test]
    fn slow_snapshot_does_not_delay_stop_or_discard_a_late_result() {
        tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(1)
            .enable_all()
            .build()
            .unwrap()
            .block_on(simulate_logout(Outcome::SlowDisk));
    }

    enum Outcome {
        SlowDisk,
        Stalled,
        Stopped,
        Accepted,
        WrongReceipt,
        NewLogin,
    }

    async fn simulate_logout(outcome: Outcome) {
        let valid = matches!(
            outcome,
            Outcome::Accepted | Outcome::Stopped | Outcome::SlowDisk
        );
        use crate::{BrokerError, LocalAuthStop};
        use nelomai_client_storage::{
            AuthStore, AuthStoreV1, LogoutState, StorageError, StoredAuth,
        };
        use std::sync::Arc;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        struct Memory(Mutex<AuthStoreV1>);
        impl AuthStore for Memory {
            fn load(&self) -> Result<Option<AuthStoreV1>, StorageError> {
                Ok(Some(self.0.lock().unwrap().clone()))
            }
            fn save(&self, v: &AuthStoreV1) -> Result<(), StorageError> {
                *self.0.lock().unwrap() = v.clone();
                Ok(())
            }
        }
        struct Desktop {
            slow_pf: bool,
        }
        #[async_trait::async_trait]
        impl LocalAuthStop for Desktop {
            fn completes_logout_locally(&self) -> bool {
                true
            }
            async fn stop_local(&self) -> Result<(), BrokerError> {
                Ok(())
            }
        }
        #[async_trait::async_trait]
        impl PrivateBackgroundDispatcher for Desktop {
            async fn stop_report_attachment(&self, _: &DiagnosticUploadRequest) -> Option<String> {
                if self.slow_pf {
                    tokio::time::sleep(Duration::from_millis(1500)).await;
                }
                None
            }
            async fn prepare_revocation(&self, _: u64) -> Result<(), BrokerError> {
                Ok(())
            }
            async fn dispatch(
                &self,
                _: crate::NativeAuthRequest,
                _: crate::ipc::BackgroundAction,
            ) -> Result<Option<nelomai_client_api::TokenResponse>, crate::NativeAuthFailure>
            {
                panic!("unexpected issuance")
            }
        }
        let (_dir, mut queue, name) = fixture();
        queue.source = RuntimeSlot::Latest;
        let desktop = Arc::new(Desktop {
            slow_pf: cfg!(target_os = "macos") && matches!(outcome, Outcome::Accepted),
        });
        let native: Arc<dyn PrivateBackgroundDispatcher> = desktop.clone();
        let path = queue.root.join("pending").join(&name);
        let mut report = payload();
        report["runtime_slot"] = "latest".into();
        report["tunnel_session_id"] = "ended".into();
        let older = "b361fdce-776d-49d4-8b05-3f74c952b09a";
        let backlog = path.with_file_name(name.replace(REPORT, older));
        report["report_id"] = older.into();
        fs::remove_file(&path).unwrap();
        fs::write(&backlog, report.to_string()).unwrap();
        report["report_id"] = REPORT.into();
        let state = if matches!(outcome, Outcome::Accepted) {
            // Accepted Start is still in the runtime's in-memory FIFO.
            serde_json::json!({"current_device_id":DEVICE, "session":null, "unacknowledged_stop_session":"ended"})
        } else if matches!(outcome, Outcome::Stopped) {
            serde_json::json!({"current_device_id":DEVICE, "session":null, "unacknowledged_stop_session":"active"})
        } else {
            serde_json::json!({"current_device_id":DEVICE,"session":{"device_id":DEVICE,"session_id":"active"}})
        };
        fs::write(queue.root.join("state.json"), state.to_string()).unwrap();
        assert!(queue.find(DEVICE, None, Some("active")).unwrap().is_none());

        let mut legacy = StoredAuth::new_install();
        legacy.access_token = Some("test-access".into());
        legacy.refresh_token = Some("test-refresh".into());
        let mut auth = AuthStoreV1::from_legacy(&legacy);
        auth.session_generation = Some(7);
        auth.confirmed_identity = Some(nelomai_contracts::RuntimeIdentity {
            slot: RuntimeSlot::Latest,
            container_version: "0.5.3".into(),
            runtime_version: queue.version.clone(),
            runtime_contract_version: 1,
            session_generation: Some(7),
        });
        auth.broker = Some(nelomai_client_storage::BrokerMetadataV1 {
            family: "test-family".into(),
            next_attempt: 0,
            pending_request: None,
            completed_resume: None,
            pending_logout: None,
            pending_recovery: None,
            cancelled_login: None,
            authentication_outcome_unknown: false,
            pending_login_account: None,
            confirmed_device_id: Some(DEVICE.into()),
            pending_push_cleanup_epoch: None,
            transition_authorities: Vec::new(),
        });
        let store = Arc::new(Memory(Mutex::new(auth)));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api = ClientApi::new(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
        let broker = AuthBroker::new(api, store.clone(), desktop)
            .unwrap()
            .with_logout_reports(queue.clone(), Arc::downgrade(&native));
        let (release, stalled) = std::sync::mpsc::channel::<()>();
        if matches!(outcome, Outcome::SlowDisk) {
            tokio::task::spawn_blocking(move || stalled.recv_timeout(Duration::from_secs(3)));
        }
        tokio::time::timeout(Duration::from_secs(1), broker.logout())
            .await
            .unwrap()
            .unwrap();
        let cleared = store.load().unwrap().unwrap();
        assert_eq!(cleared.logout_state, LogoutState::LoggedOut);
        assert!(cleared.access_token.is_none());
        // The runtime seals the Stop after the owner has replied.
        // A slow native helper can finish after the old 750ms polling limit.
        let delay = if matches!(outcome, Outcome::Accepted) {
            900
        } else {
            70
        };
        tokio::time::sleep(Duration::from_millis(delay)).await;
        report["tunnel_session_id"] = "active".into();
        if matches!(outcome, Outcome::NewLogin) {
            let mut next = cleared;
            next.auth_epoch += 1;
            next.logout_state = LogoutState::Active;
            next.broker.as_mut().unwrap().pending_logout = None;
            store.save(&next).unwrap();
        }
        fs::write(&path, report.to_string()).unwrap();
        let cleared_state = serde_json::json!({
            "current_device_id":null, "session":null, "unacknowledged_stop_session":"active"
        });
        crate::selection::atomic_nonsecret_write(
            &queue.root.join("state.json"),
            cleared_state.to_string().as_bytes(),
        )
        .unwrap();
        drop(release);
        if matches!(outcome, Outcome::NewLogin) {
            drop(broker);
            // Wait for the detached revocation to release its store reference.
            tokio::time::timeout(Duration::from_secs(3), async {
                while Arc::strong_count(&store) > 1 {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .unwrap();
            assert!(
                tokio::time::timeout(Duration::from_millis(50), listener.accept())
                    .await
                    .is_err()
            );
            assert!(path.is_file() && backlog.is_file());
            return;
        }
        let read = || async {
            let (mut stream, _) = tokio::time::timeout(Duration::from_secs(4), listener.accept())
                .await
                .unwrap()
                .unwrap();
            let mut data = Vec::new();
            while !data.ends_with(b"\r\n\r\n") {
                assert!(data.len() < 8192);
                data.push(stream.read_u8().await.unwrap());
            }
            let mut text = String::from_utf8(data).unwrap();
            let size = text
                .lines()
                .find_map(|line| {
                    line.to_lowercase()
                        .strip_prefix("content-length: ")?
                        .parse::<usize>()
                        .ok()
                })
                .unwrap();
            let mut body = vec![0; size];
            stream.read_exact(&mut body).await.unwrap();
            text.push_str(&String::from_utf8(body).unwrap());
            (stream, text)
        };
        let (mut stream, text) = read().await;
        assert!(text.lines().next().unwrap().contains("/diagnostics "));
        assert!(text
            .to_lowercase()
            .contains("authorization: bearer test-access"));
        assert!(!text.contains("test-refresh"));
        assert!(text.contains(REPORT));
        assert!(!text.contains(older));
        if matches!(outcome, Outcome::Stalled) {
            let (_, logout) = read().await;
            assert!(logout.lines().next().unwrap().contains("logout"));
            assert!(path.is_file() && backlog.is_file());
            return;
        }
        let receipt = if valid { REPORT } else { older };
        let body = serde_json::json!({
            "api_version":"1","request_id":"receipt","report_id":receipt,"received_bytes":200
        })
        .to_string();
        stream.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{}",body.len(),body).as_bytes()).await.unwrap();
        let (_, logout) = read().await;
        assert!(logout.lines().next().unwrap().contains("logout"));
        assert!(backlog.is_file());
        assert_eq!(path.is_file(), !valid);
        assert_eq!(queue.root.join("sent").join(name).is_file(), valid);
    }

    #[test]
    fn only_a_matching_receipt_archives_the_sealed_source_bytes() {
        let (_temp, queue, name) = fixture();
        assert!(queue.next(DEVICE, None).unwrap().is_some());
        assert!(queue.next(REPORT, None).unwrap().is_none());
        let candidate = queue.next(DEVICE, None).unwrap().unwrap();
        assert_eq!(
            serde_json::from_slice::<DiagnosticUploadRequest>(&candidate.json)
                .unwrap()
                .runtime_identity
                .runtime_slot,
            Some(RuntimeSlot::Stable)
        );
        assert!(queue.ack(&candidate, DEVICE).is_err());
        let pending = queue.root.join("pending").join(&name);
        let bytes = fs::read(&pending).unwrap();
        let mut changed = payload();
        changed["redundant_runtime"] = serde_json::json!({"enabled":true});
        fs::write(&pending, changed.to_string()).unwrap();
        assert!(queue.ack(&candidate, REPORT).is_err());
        assert!(pending.is_file());
        fs::write(&pending, &bytes).unwrap();
        queue.ack(&candidate, REPORT).unwrap();
        assert_eq!(fs::read(queue.root.join("sent").join(name)).unwrap(), bytes);
        assert!(queue.next(DEVICE, None).unwrap().is_none());
    }

    #[test]
    fn corrupt_earlier_item_and_conflicting_archive_do_not_lose_the_stop() {
        let (_temp, queue, name) = fixture();
        let pending = queue.root.join("pending");
        fs::write(
            pending.join(format!("{:020}.{DEVICE}.{REPORT}.json", 41)),
            b"broken",
        )
        .unwrap();
        let item = queue.next(DEVICE, None).unwrap().unwrap();
        let archived = queue.root.join("sent").join(&name);
        fs::write(&archived, b"unrelated").unwrap();
        assert!(queue.ack(&item, REPORT).is_err());
        assert_eq!(fs::read(archived).unwrap(), b"unrelated");
        assert!(pending.join(&name).is_file());
    }

    #[test]
    fn skips_foreign_slot_bad_id_manual_and_linked_reports() {
        let (temp, queue, name) = fixture();
        let path = queue.root.join("pending").join(&name);
        for (k, v) in [
            ("runtime_slot", "latest"),
            ("runtime_version", "0.5.1"),
            ("report_id", DEVICE),
            ("trigger", "manual"),
        ] {
            let mut item = payload();
            item[k] = v.into();
            fs::write(&path, item.to_string()).unwrap();
            assert!(queue.next(DEVICE, None).unwrap().is_none(), "{k}");
        }
        fs::write(&path, payload().to_string()).unwrap();
        fs::hard_link(&path, temp.path().join("unrelated")).unwrap();
        assert!(queue.next(DEVICE, None).unwrap().is_none());
    }

    #[test]
    fn full_android_base_preserves_the_newest_log_and_fits_the_panel_budget() {
        for key in ["application_log", "helper_log", "network_incidents"] {
            for attachment in [None, Some("ordinary\\nlog")] {
                let mut data = payload();
                data["application_log"] = "".into();
                data["helper_log"] = "".into();
                data[key] = "конец".into();
                let room = MAX_REPORT as usize - serde_json::to_vec(&data).unwrap().len();
                data[key] = format!("{}{}конец", "x".repeat(room % 2), "я".repeat(room / 2)).into();
                assert_eq!(
                    serde_json::to_vec(&data).unwrap().len(),
                    MAX_REPORT as usize
                );
                reserve_logcat_field(&mut data, attachment.is_some()).unwrap();
                data["logcat_log"] = serde_json::json!(attachment);
                let wire = serde_json::to_vec(&data).unwrap().len();
                let excluded = attachment.map_or(0, |text| serde_json::to_vec(text).unwrap().len());
                assert!(wire - excluded <= MAX_REPORT as usize);
                assert!(data[key].as_str().unwrap().ends_with("конец"));
                assert_eq!(data["report_id"], REPORT);
            }
        }
    }

    #[test]
    fn first_upload_seals_ordinary_logcat_or_null_exactly_once() {
        use std::io::Write;
        for attachment in [None, Some("ordinary".to_owned())] {
            let (_temp, queue, name) = fixture();
            let dir = queue.root.join("pending");
            fs::remove_file(dir.join(name)).unwrap();
            let mut writer = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
            writer
                .write_all(&serde_json::to_vec(&payload()).unwrap())
                .unwrap();
            let name = format!("{:020}_{DEVICE}_{REPORT}.json.gz", 42);
            fs::write(dir.join(&name), writer.finish().unwrap()).unwrap();
            let item = queue.next(DEVICE, None).unwrap().unwrap();
            assert!(item.attachment_request.is_some());
            let item = queue.attach(item, attachment.clone()).unwrap();
            let mut expected = payload();
            expected["logcat_log"] = serde_json::json!(attachment);
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&item.json).unwrap(),
                expected
            );
            for _ in 0..4 {
                let retry = queue.next(DEVICE, Some(&name)).unwrap().unwrap();
                assert!(retry.attachment_request.is_none());
                assert_eq!(retry.json, item.json);
                assert_eq!(retry.digest, item.digest);
            }
            queue.ack(&item, REPORT).unwrap();
            assert!(queue.root.join("sent").join(name).is_file());
        }
    }

    #[test]
    fn desktop_helper_snapshot_is_durable_and_cannot_replace_a_changed_report() {
        let (_temp, queue, name) = fixture();
        let original = queue.next(DEVICE, None).unwrap().unwrap();
        let stale = queue.next(DEVICE, None).unwrap().unwrap();
        let item = queue
            .attach(original, Some("helper with Kill Switch".into()))
            .unwrap();
        assert!(queue.attach(stale, Some("stale".into())).is_err());
        let mut expected = payload();
        expected["helper_log"] = serde_json::json!("helper with Kill Switch");
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&item.json).unwrap(),
            expected
        );
        assert_eq!(
            fs::read(queue.root.join("pending").join(name)).unwrap(),
            item.json
        );
        queue.ack(&item, REPORT).unwrap();
    }

    #[test]
    fn android_uses_the_same_frozen_payload_with_gzip_and_underscores() {
        use std::io::Write;
        let (_temp, queue, name) = fixture();
        let dir = queue.root.join("pending");
        fs::remove_file(dir.join(name)).unwrap();
        let mut writer = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        let mut original = payload();
        original["resource_usage"] = serde_json::json!({"measurement_mode":"session_delta","session_duration_ms":0,"components":[],"memory_samples":[{"timestamp_unix":42}]});
        original["redundant_runtime"] = serde_json::json!({"enabled":true});
        let bytes = original.to_string().into_bytes();
        writer.write_all(&bytes).unwrap();
        let compressed = writer.finish().unwrap();
        let name = format!("{:020}_{DEVICE}_{REPORT}.json.gz", 42);
        fs::write(dir.join(&name), &compressed).unwrap();
        let candidate = queue.next(DEVICE, None).unwrap().unwrap();
        assert_eq!(candidate.json, bytes);
        queue.ack(&candidate, REPORT).unwrap();
        assert_eq!(
            fs::read(queue.root.join("sent").join(name)).unwrap(),
            compressed
        );
    }
}
