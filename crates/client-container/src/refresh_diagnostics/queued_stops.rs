//! A runtime switch can strand the previous uploader's sealed Stop. Common
//! may finish that upload, but never opens the other runtime's auth or state.
use super::{open_directory, open_file, JournalDirectory};
use crate::{ipc::PrivateBackgroundDispatcher, AuthBroker};
use nelomai_client_api::{DiagnosticUploadRequest, RuntimeTarget};
use nelomai_contracts::{RuntimeSlot, VerifiedContainerManifest};
use sha2::{Digest, Sha256};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, Weak};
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
