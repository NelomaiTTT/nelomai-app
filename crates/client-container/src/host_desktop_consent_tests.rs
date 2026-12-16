use super::*;
use crate::ipc::{
    ChildAdmission, PrivateRuntimeAuthClient, RuntimeRecordInventory, REQUEST_BUDGET,
};
use ed25519_dalek::{Signer, SigningKey};
use nelomai_client_core::RuntimeWriterGates;
use nelomai_client_storage::{
    AuthStore, ProtectedAuthStore, SecretStore, StorageError, StoredAuth,
};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;
use tokio::sync::Notify;

#[derive(Clone, Default)]
struct Records {
    values: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    fail_save_once: Arc<Mutex<Option<String>>>,
}

struct Record {
    records: Records,
    namespace: String,
}

impl ProtectedRecordStore for Record {
    fn load_record(&self) -> Result<Option<Vec<u8>>, StorageError> {
        Ok(self
            .records
            .values
            .lock()
            .unwrap()
            .get(&self.namespace)
            .cloned())
    }

    fn save_record(&self, bytes: &[u8]) -> Result<(), StorageError> {
        let mut failure = self.records.fail_save_once.lock().unwrap();
        if failure.as_deref() == Some(self.namespace.as_str()) {
            *failure = None;
            return Err(StorageError::RecoveryRequired(
                "synthetic_local_cleanup_save",
            ));
        }
        drop(failure);
        self.records
            .values
            .lock()
            .unwrap()
            .insert(self.namespace.clone(), bytes.to_vec());
        Ok(())
    }

    fn delete_record(&self) -> Result<(), StorageError> {
        self.records.values.lock().unwrap().remove(&self.namespace);
        Ok(())
    }
}

impl SecretStore for Records {
    fn load(&self) -> Result<Option<StoredAuth>, StorageError> {
        Ok(None)
    }

    fn save(&self, _: &StoredAuth) -> Result<(), StorageError> {
        panic!("no legacy write expected in the desktop fixture")
    }

    fn delete(&self) -> Result<(), StorageError> {
        panic!("no legacy deletion expected in the desktop fixture")
    }
}

impl ProtectedRecordFactory for Records {
    type Record = Record;

    fn record(&self, namespace: &str) -> Record {
        Record {
            records: self.clone(),
            namespace: namespace.into(),
        }
    }

    fn legacy(&self) -> &dyn SecretStore {
        self
    }
}

#[derive(Default)]
struct Native {
    stops: AtomicUsize,
    forced_stops: AtomicUsize,
    fail_stop: AtomicBool,
    stopping: Notify,
    continue_stop: Mutex<Option<tokio::sync::oneshot::Receiver<()>>>,
}

#[async_trait::async_trait]
impl LocalAuthStop for Native {
    async fn stop_local(&self) -> Result<(), BrokerError> {
        self.stops.fetch_add(1, Ordering::SeqCst);
        let release = self.continue_stop.lock().unwrap().take();
        self.stopping.notify_one();
        if let Some(release) = release {
            release.await.unwrap();
        }
        if self.fail_stop.load(Ordering::SeqCst) {
            return Err(BrokerError::RecoveryRequired);
        }
        Ok(())
    }
}

#[async_trait::async_trait]
impl RuntimeForceStop for Native {
    async fn force_stop(&self, _: &str) -> Result<(), BrokerError> {
        self.forced_stops.fetch_add(1, Ordering::SeqCst);
        if self.fail_stop.load(Ordering::SeqCst) {
            return Err(BrokerError::RecoveryRequired);
        }
        Ok(())
    }
}

#[async_trait::async_trait]
impl PrivateBackgroundDispatcher for Native {
    async fn cleanup_push(&self) -> Result<(), BrokerError> {
        Ok(())
    }

    async fn prepare_revocation(&self, _: u64) -> Result<(), BrokerError> {
        Ok(())
    }

    async fn dispatch(
        &self,
        _: crate::NativeAuthRequest,
        _: crate::ipc::BackgroundAction,
    ) -> Result<Option<nelomai_client_api::TokenResponse>, crate::NativeAuthFailure> {
        panic!("no background auth expected in the desktop fixture")
    }
}

#[derive(Default)]
struct Consent {
    shown: AtomicUsize,
    failed: AtomicUsize,
    answer: Mutex<Option<tokio::sync::oneshot::Receiver<bool>>>,
    opened: Notify,
}

#[async_trait::async_trait]
impl ShutdownConsent for Consent {
    async fn confirm(
        &self,
        action: ShutdownAction,
        pid: Option<u32>,
        deadline: Option<Instant>,
    ) -> bool {
        assert!(deadline.is_none());
        assert_eq!(action, ShutdownAction::RuntimeSwitch);
        assert!(pid.is_none());
        self.shown.fetch_add(1, Ordering::SeqCst);
        let answer = self.answer.lock().unwrap().take().unwrap();
        self.opened.notify_one();
        answer.await.unwrap()
    }

    fn runtime_switch_failed(&self) {
        self.failed.fetch_add(1, Ordering::SeqCst);
    }
}

fn manifest(root: &Path) -> [u8; 32] {
    use nelomai_contracts::{
        ContainerManifestV1, RuntimeArtifactManifestV1, RuntimeFileRole, RuntimeFileV1,
        RuntimeSlotManifestV1, CONTAINER_MANIFEST_SIGNATURE_DOMAIN,
    };
    use sha2::Digest;
    let payload = b"desktop consent fixture";
    let slots = [
        ("0.5.1", "latest", RuntimeSlot::Latest),
        ("0.5.0", "stable", RuntimeSlot::Stable),
    ]
    .map(|(version, name, slot)| {
        let path = root.join(format!("engines/{name}/{version}/bin/nelomai-runtime"));
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, payload).unwrap();
        RuntimeSlotManifestV1 {
            slot,
            manifest: RuntimeArtifactManifestV1 {
                format_version: 1,
                runtime_version: version.into(),
                source_commit: "a".repeat(40),
                platform: "linux".into(),
                architecture: "x86_64".into(),
                contract_version: 1,
                files: vec![RuntimeFileV1 {
                    path: "bin/nelomai-runtime".into(),
                    size_bytes: payload.len() as u64,
                    sha256: format!("{:x}", sha2::Sha256::digest(payload)),
                    role: RuntimeFileRole::Executable,
                }],
            },
        }
    });
    let manifest = ContainerManifestV1 {
        format_version: 1,
        container_version: "0.5.1".into(),
        release_set_id: "desktop-consent-test".into(),
        minimum_runtime_contract: 1,
        maximum_runtime_contract: 1,
        stable_release_set_sha256: Some("b".repeat(64)),
        stable_platform_manifest_sha256: Some("c".repeat(64)),
        slots: slots.to_vec(),
    };
    let bytes = serde_json::to_vec(&serde_json::to_value(manifest).unwrap()).unwrap();
    let key = SigningKey::from_bytes(&[41; 32]);
    let mut signed = CONTAINER_MANIFEST_SIGNATURE_DOMAIN.to_vec();
    signed.extend_from_slice(&bytes);
    std::fs::write(root.join("container-manifest-v1.json"), bytes).unwrap();
    std::fs::write(
        root.join("container-manifest-v1.sig"),
        key.sign(&signed).to_bytes(),
    )
    .unwrap();
    key.verifying_key().to_bytes()
}

struct Fixture {
    _data: tempfile::TempDir,
    _resources: tempfile::TempDir,
    host: CommonHost,
    auth: ProtectedAuthStore<Record>,
    records: Records,
    native: Arc<Native>,
    consent: Arc<Consent>,
}

impl Fixture {
    async fn new() -> Self {
        Self::with_slot(RuntimeSlot::Latest).await
    }

    async fn with_slot(slot: RuntimeSlot) -> Self {
        Self::with_api(slot, "http://127.0.0.1:9").await
    }

    async fn with_api(slot: RuntimeSlot, api: &str) -> Self {
        let data = tempfile::tempdir().unwrap();
        if slot == RuntimeSlot::Stable {
            let common = data.path().join("common");
            std::fs::create_dir_all(&common).unwrap();
            let selection = crate::SlotSelectionV1 {
                container_version: "0.5.1".into(),
                selected_slot: slot,
                pending_slot: None,
            };
            std::fs::write(
                common.join("runtime-selection-v1.json"),
                selection.to_persisted_bytes().unwrap(),
            )
            .unwrap();
        }
        let resources = tempfile::tempdir().unwrap();
        let records = Records::default();
        let native = Arc::new(Native::default());
        let host = CommonHost::open(
            data.path(),
            resources.path(),
            Some(&manifest(resources.path())),
            "linux",
            "x86_64",
            || records.clone(),
            ClientApi::new(api).unwrap(),
            RuntimeClientProfile {
                platform: nelomai_contracts::Platform::Linux,
                platform_version: None,
                architecture: "x86_64".into(),
            },
            HostNativePorts {
                stop: native.clone(),
                force: native.clone(),
                background: native.clone(),
                updater: None,
                storage: None,
                relaunch: None,
            },
        )
        .unwrap();
        let auth = ProtectedAuthStore::new(records.record("auth-v1"));
        let mut auth_state = auth.load().unwrap().unwrap();
        let selection = host.selection().await.unwrap();
        auth_state.confirmed_identity = Some(selection.target.identity(Some(7)).unwrap());
        auth_state.session_generation = Some(7);
        auth_state.access_token = Some("fixture-access".into());
        auth_state.refresh_token = Some("fixture-refresh".into());
        auth_state.broker.as_mut().unwrap().confirmed_device_id = Some("fixture-device".into());
        auth.save(&auth_state).unwrap();
        let consent = Arc::new(Consent::default());
        host.set_shutdown_consent(consent.clone()).unwrap();
        Self {
            _data: data,
            _resources: resources,
            host,
            auth,
            records,
            native,
            consent,
        }
    }

    async fn attach(&self) -> PrivateRuntimeAuthClient {
        self.attach_with_stop(Arc::new(Native::default())).await
    }

    async fn attach_with_stop(&self, child_stop: Arc<Native>) -> PrivateRuntimeAuthClient {
        let selection = self.host.selection().await.unwrap();
        let path = selection
            .runtime_paths()
            .unwrap()
            .into_iter()
            .find(|path| path.slot() == selection.target.runtime_slot)
            .unwrap();
        let record = RuntimeRecordOwner::new(ProtectedRuntimeStore::new(
            self.records.record(path.namespace()),
            path,
        ));
        let child = Arc::new(ChildAdmission::new(
            selection.incarnation.clone(),
            Arc::new(RuntimeWriterGates::default()),
            Arc::new(RuntimeRecordInventory::new(record, vec![])),
        ));
        let (common, runtime) = tokio::io::duplex(128 * 1024);
        self.host.attach_verified(common, &selection).unwrap();
        let client = PrivateRuntimeAuthClient::new(runtime, child, child_stop);
        assert!(matches!(
            client
                .owner_request(HostRequestV1::RuntimeReady)
                .await
                .unwrap(),
            HostResponseV1::Done
        ));
        client
    }

    fn next_answer(&self) -> tokio::sync::oneshot::Sender<bool> {
        let (send, receive) = tokio::sync::oneshot::channel();
        assert!(self
            .consent
            .answer
            .lock()
            .unwrap()
            .replace(receive)
            .is_none());
        send
    }
}

async fn read_status(
    client: &PrivateRuntimeAuthClient,
    command: HostRequestV1,
) -> crate::RuntimeSwitchStatusV1 {
    let reply = tokio::time::timeout(Duration::from_secs(1), client.owner_request(command))
        .await
        .expect("V1 reply waited for input from the native dialog")
        .unwrap();
    let HostResponseV1::RuntimeStatus { status } = reply else {
        panic!("expected runtime status")
    };
    status
}

#[tokio::test(start_paused = true)]
async fn desktop_runtime_switch_accepts_after_the_v1_reply_deadline() {
    for (active, desired) in [
        (RuntimeSlot::Latest, RuntimeSlot::Stable),
        (RuntimeSlot::Stable, RuntimeSlot::Latest),
    ] {
        assert_desktop_runtime_switch_accepts_after_deadline(active, desired).await;
    }
}

async fn assert_desktop_runtime_switch_accepts_after_deadline(
    active: RuntimeSlot,
    desired: RuntimeSlot,
) {
    let fixture = Fixture::with_slot(active).await;
    let client = fixture.attach().await;
    let answer = fixture.next_answer();
    let select = HostRequestV1::RuntimeSelect { slot: desired };
    let waiting = read_status(&client, select.clone()).await;
    fixture.consent.opened.notified().await;
    assert_eq!(waiting.phase, Some(SwitchPhase::Requested));
    assert_eq!(waiting.selected_slot, active);
    assert_eq!(waiting.pending_slot, None);
    assert!(waiting.switch_id.is_none());
    assert!(fixture.host.coordinator().snapshot().unwrap().is_none());

    tokio::time::advance(REQUEST_BUDGET + Duration::from_secs(4)).await;
    assert_eq!(
        read_status(&client, HostRequestV1::RuntimeStatus).await,
        waiting
    );
    assert!(matches!(
        client.owner_request(select).await,
        Err(PrivateError::RecoveryRequired)
    ));
    assert_eq!(
        read_status(&client, HostRequestV1::RuntimeStatus).await,
        waiting
    );
    assert_eq!(fixture.consent.shown.load(Ordering::SeqCst), 1);
    assert_eq!(fixture.native.stops.load(Ordering::SeqCst), 0);
    answer.send(true).unwrap();

    let switched = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let status = read_status(&client, HostRequestV1::RuntimeStatus).await;
            if status.restart_required() && status.local_stop_confirmed() {
                break status;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(switched.pending_slot, Some(desired));
    assert_eq!(switched.active_slot, active);
    assert_eq!(fixture.native.stops.load(Ordering::SeqCst), 1);
}

async fn start_prompt(
    fixture: &Fixture,
    client: &PrivateRuntimeAuthClient,
) -> tokio::sync::oneshot::Sender<bool> {
    let answer = fixture.next_answer();
    let status = read_status(
        client,
        HostRequestV1::RuntimeSelect {
            slot: RuntimeSlot::Stable,
        },
    )
    .await;
    assert_eq!(status.phase, Some(SwitchPhase::Requested));
    fixture.consent.opened.notified().await;
    answer
}

async fn wait_until_idle(client: &PrivateRuntimeAuthClient) {
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let status = read_status(client, HostRequestV1::RuntimeStatus).await;
            if status.phase.is_none() {
                assert_eq!(status.active_slot, RuntimeSlot::Latest);
                assert_eq!(status.selected_slot, RuntimeSlot::Latest);
                assert_eq!(status.pending_slot, None);
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
}

#[test]
fn concurrent_idle_status_polls_never_report_a_switch() {
    let gate = tokio::sync::Semaphore::new(1);
    let start = std::sync::Barrier::new(4);
    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                start.wait();
                for _ in 0..10_000 {
                    assert!(!switch_in_progress(&gate));
                }
            });
        }
    });
}

#[tokio::test]
async fn status_polling_cannot_take_the_switch_permit() {
    let fixture = Fixture::new().await;
    let client = fixture.attach().await;
    let gate = fixture.host.bridge.desktop_switch.clone();
    assert_eq!(gate.available_permits(), 1);
    let permit = gate.clone().try_acquire_owned().unwrap();
    assert!(fixture.host.desktop_switch_in_progress());
    assert!(
        matches!(client.owner_request(HostRequestV1::RuntimeStatus).await,
        Ok(HostResponseV1::RuntimeStatus { status }) if !status.restart_required())
    );
    assert!(gate.clone().try_acquire_owned().is_err());
    drop(permit);
    assert!(!fixture.host.desktop_switch_in_progress());
    assert_eq!(gate.available_permits(), 1);
}

#[tokio::test(start_paused = true)]
async fn desktop_runtime_cancel_clears_pending_consent_and_can_retry() {
    let fixture = Fixture::new().await;
    let client = fixture.attach().await;
    for _ in 0..2 {
        let answer = start_prompt(&fixture, &client).await;
        tokio::time::advance(REQUEST_BUDGET + Duration::from_secs(4)).await;
        assert!(matches!(
            client.owner_request(HostRequestV1::BeforeTunnelStart).await,
            Ok(HostResponseV1::Done)
        ));
        answer.send(false).unwrap();
        wait_until_idle(&client).await;
    }
    assert_eq!(fixture.consent.shown.load(Ordering::SeqCst), 2);
    assert_eq!(fixture.consent.failed.load(Ordering::SeqCst), 0);
    assert_eq!(fixture.native.stops.load(Ordering::SeqCst), 0);
    assert!(fixture.host.coordinator().snapshot().unwrap().is_none());
}

#[tokio::test(start_paused = true)]
async fn desktop_runtime_late_consent_cannot_stop_a_replaced_auth_scope() {
    let fixture = Fixture::new().await;
    let client = fixture.attach().await;
    let answer = start_prompt(&fixture, &client).await;
    // Install the same state the broker would persist on re-login. The UI
    // incarnation remains attached, so testing only the peer would pass.
    let mut auth = fixture.auth.load().unwrap().unwrap();
    auth.auth_epoch += 1;
    auth.broker.as_mut().unwrap().family = "replacement-family".into();
    fixture.auth.save(&auth).unwrap();
    tokio::time::advance(REQUEST_BUDGET + Duration::from_secs(4)).await;
    answer.send(true).unwrap();
    wait_until_idle(&client).await;
    assert_eq!(fixture.consent.failed.load(Ordering::SeqCst), 1);
    assert_eq!(fixture.native.stops.load(Ordering::SeqCst), 0);
    assert!(fixture.host.coordinator().snapshot().unwrap().is_none());
}

#[tokio::test(start_paused = true)]
async fn desktop_runtime_late_consent_cannot_stop_a_replacement_peer() {
    let fixture = Fixture::new().await;
    let client = fixture.attach().await;
    let answer = start_prompt(&fixture, &client).await;
    fixture.host.bridge.close();
    drop(client);
    let next = fixture.attach().await;
    answer.send(true).unwrap();
    wait_until_idle(&next).await;
    // Synchronize after consuming the old decision, then obtain a new prompt.
    let retry = start_prompt(&fixture, &next).await;
    retry.send(false).unwrap();
    wait_until_idle(&next).await;
    assert_eq!(fixture.consent.shown.load(Ordering::SeqCst), 2);
    assert_eq!(fixture.consent.failed.load(Ordering::SeqCst), 0);
    assert_eq!(fixture.native.stops.load(Ordering::SeqCst), 0);
    assert!(fixture.host.coordinator().snapshot().unwrap().is_none());
}

#[tokio::test(start_paused = true)]
async fn desktop_runtime_poll_cannot_restart_before_the_confirmed_stop_finishes() {
    let fixture = Fixture::new().await;
    let client = fixture.attach().await;
    let (release, blocked) = tokio::sync::oneshot::channel();
    fixture
        .native
        .continue_stop
        .lock()
        .unwrap()
        .replace(blocked);
    start_prompt(&fixture, &client).await.send(true).unwrap();
    fixture.native.stopping.notified().await;

    let stopping = fixture
        .host
        .coordinator()
        .status_for(fixture.host.native_target())
        .unwrap();
    assert_eq!(stopping.phase, Some(SwitchPhase::RuntimeStopping));
    assert_eq!(stopping.pending_slot, Some(RuntimeSlot::Stable));
    let visible = read_status(&client, HostRequestV1::RuntimeStatus).await;
    assert_eq!(visible.phase, Some(SwitchPhase::RuntimeStopping));
    assert!(
        !visible.restart_required(),
        "V1 UI offered Restart before Stop finished"
    );
    for command in [
        HostRequestV1::RuntimeRestart,
        HostRequestV1::RuntimeCancel,
        HostRequestV1::BeforeTunnelStart,
    ] {
        let reply =
            tokio::time::timeout(Duration::from_secs(1), client.owner_request(command)).await;
        assert!(
            matches!(reply, Ok(Err(PrivateError::RecoveryRequired))),
            "{reply:?}"
        );
    }
    release.send(()).unwrap();
    let ready = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let status = read_status(&client, HostRequestV1::RuntimeStatus).await;
            if status.restart_required() && status.local_stop_confirmed() {
                break status;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(ready.pending_slot, Some(RuntimeSlot::Stable));
    assert!(ready.local_stop_confirmed());
    assert_eq!(
        ready.phase,
        Some(SwitchPhase::LocalStopped),
        "restart must not wait for reconciliation"
    );
    assert!(client
        .owner_request(HostRequestV1::RuntimeReady)
        .await
        .is_err());
    let after_active_ready = read_status(&client, HostRequestV1::RuntimeStatus).await;
    assert_eq!(after_active_ready.phase, Some(SwitchPhase::LocalStopped));
    let restart = read_status(&client, HostRequestV1::RuntimeRestart).await;
    assert_eq!(restart.selected_slot, RuntimeSlot::Stable);
    assert_eq!(restart.phase, Some(SwitchPhase::LocalStopped));
    assert_eq!(fixture.native.stops.load(Ordering::SeqCst), 1);
}

#[tokio::test(start_paused = true)]
async fn desktop_runtime_failed_stop_requires_retry_of_original_switch() {
    let fixture = Fixture::new().await;
    let client = fixture.attach().await;
    fixture.native.fail_stop.store(true, Ordering::SeqCst);
    start_prompt(&fixture, &client).await.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while fixture.consent.failed.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    let failed = read_status(&client, HostRequestV1::RuntimeStatus).await;
    assert_eq!(failed.phase, Some(SwitchPhase::RuntimeStopping));
    assert_eq!(failed.pending_slot, None);
    assert!(!failed.restart_required());
    let original = failed.switch_id.expect("preserve original switch");
    assert!(matches!(
        client.owner_request(HostRequestV1::RuntimeRestart).await,
        Err(PrivateError::RecoveryRequired)
    ));
    assert_eq!(fixture.native.forced_stops.load(Ordering::SeqCst), 1);
    fixture.native.fail_stop.store(false, Ordering::SeqCst);
    let approve_retry = fixture.next_answer();
    let pending = read_status(
        &client,
        HostRequestV1::RuntimeSelect {
            slot: RuntimeSlot::Stable,
        },
    )
    .await;
    assert!(!pending.restart_required());
    fixture.consent.opened.notified().await;
    approve_retry.send(true).unwrap();
    let ready = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let status = read_status(&client, HostRequestV1::RuntimeStatus).await;
            if status.restart_required() && status.local_stop_confirmed() {
                break status;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(ready.switch_id, Some(original));
    assert_eq!(ready.pending_slot, Some(RuntimeSlot::Stable));
    assert_eq!(ready.phase, Some(SwitchPhase::LocalStopped));
    assert_eq!(fixture.native.stops.load(Ordering::SeqCst), 1);
    assert_eq!(fixture.native.forced_stops.load(Ordering::SeqCst), 2);
}

#[tokio::test(start_paused = true)]
async fn desktop_runtime_slow_child_stop_gets_its_full_ipc_budget() {
    let fixture = Fixture::new().await;
    let child_stop = Arc::new(Native::default());
    let (release, blocked) = tokio::sync::oneshot::channel();
    child_stop.continue_stop.lock().unwrap().replace(blocked);
    let client = fixture.attach_with_stop(child_stop.clone()).await;
    fixture.native.fail_stop.store(true, Ordering::SeqCst);
    start_prompt(&fixture, &client).await.send(true).unwrap();
    child_stop.stopping.notified().await;
    tokio::time::advance(Duration::from_secs(6)).await;
    tokio::task::yield_now().await;
    let status = read_status(&client, HostRequestV1::RuntimeStatus).await;
    assert_eq!(fixture.native.forced_stops.load(Ordering::SeqCst), 0);
    let operation = status.switch_id.clone();
    assert!(operation.is_some());
    assert_eq!(status.phase, Some(SwitchPhase::RuntimeStopping));
    assert!(!status.restart_required());
    release.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while fixture.consent.failed.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(fixture.native.forced_stops.load(Ordering::SeqCst), 1);
    fixture.native.fail_stop.store(false, Ordering::SeqCst);
    let approve_retry = fixture.next_answer();
    let pending = read_status(
        &client,
        HostRequestV1::RuntimeSelect {
            slot: RuntimeSlot::Stable,
        },
    )
    .await;
    assert!(!pending.restart_required());
    fixture.consent.opened.notified().await;
    approve_retry.send(true).unwrap();
    let restarted = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let status = read_status(&client, HostRequestV1::RuntimeStatus).await;
            if status.restart_required() {
                break status;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(restarted.switch_id, operation);
    assert_eq!(restarted.phase, Some(SwitchPhase::LocalStopped));
    assert_eq!(child_stop.stops.load(Ordering::SeqCst), 1);
    assert_eq!(fixture.native.stops.load(Ordering::SeqCst), 1);
    assert_eq!(fixture.native.forced_stops.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn desktop_runtime_cancel_keeps_ipc_usable_while_panel_is_stalled() {
    use axum::{http::StatusCode, routing::post, Json, Router};
    use serde_json::{json, Value};

    let reconcile_started = Arc::new(Notify::new());
    let reconcile_signal = reconcile_started.clone();
    let release_panel = Arc::new(Notify::new());
    let release = release_panel.clone();
    let requests = Arc::new(Mutex::new(Vec::new()));
    let captured = requests.clone();
    let resumes = Arc::new(Mutex::new(Vec::new()));
    let resumed = resumes.clone();
    let router = Router::new()
        .route(
            "/api/client/v1/connections/runtime-switch/reconcile",
            post(move |Json(body): Json<Value>| async move {
                let first = {
                    let mut requests = captured.lock().unwrap();
                    requests.push(body.clone());
                    requests.len() == 1
                };
                if first {
                    reconcile_signal.notify_one();
                    release.notified().await;
                }
                Json(json!({"state":if first { "retry" } else { "clean" }, "operation_id":body["operation_id"],
                "retired_lease_ids":[], "retired_session_ids":[], "retired_operation_ids":[],
                "retry_after_seconds":if first { Some(1) } else { None }}))
            }),
        )
        .route(
            "/api/client/v1/auth/runtime/resume",
            post(move |Json(body): Json<Value>| async move {
                let first = {
                    let mut requests = resumed.lock().unwrap();
                    requests.push(body.clone());
                    requests.len() == 1
                };
                if first {
                    return (StatusCode::SERVICE_UNAVAILABLE, Json(json!(null)));
                }
                let mut identity = body["target_identity"].clone();
                identity["session_generation"] = json!(8);
                (StatusCode::OK, Json(json!({"identity":identity,"access_token":"resumed-access",
                "token_type":"Bearer","access_expires_in":900})))
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fixture = Fixture::with_api(
        RuntimeSlot::Latest,
        &format!("http://{}", listener.local_addr().unwrap()),
    )
    .await;
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let client = fixture.attach().await;
    start_prompt(&fixture, &client).await.send(true).unwrap();
    let stopped = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let status = read_status(&client, HostRequestV1::RuntimeStatus).await;
            if status.restart_required() {
                break status;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(stopped.phase, Some(SwitchPhase::LocalStopped));

    let cancel = read_status(&client, HostRequestV1::RuntimeCancel).await;
    assert!(!cancel.restart_required());
    assert_eq!(cancel.switch_id, stopped.switch_id);
    tokio::time::timeout(Duration::from_secs(2), reconcile_started.notified())
        .await
        .unwrap();
    let during = read_status(&client, HostRequestV1::RuntimeStatus).await;
    assert_eq!(during.phase, Some(SwitchPhase::ServerReconciling));
    assert!(!during.restart_required());
    let repeated = read_status(&client, HostRequestV1::RuntimeCancel).await;
    assert_eq!(repeated.switch_id, stopped.switch_id);
    let active = fixture
        .host
        .selection()
        .await
        .unwrap()
        .runtime_paths()
        .unwrap()
        .into_iter()
        .find(|record| record.slot() == RuntimeSlot::Latest)
        .unwrap();
    *fixture.records.fail_save_once.lock().unwrap() = Some(active.namespace().into());
    release_panel.notify_one();
    let done = tokio::time::timeout(Duration::from_secs(6), async {
        loop {
            let status = read_status(&client, HostRequestV1::RuntimeStatus).await;
            if status.phase == Some(SwitchPhase::Complete) {
                break status;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(done.selected_slot, RuntimeSlot::Latest);
    assert_eq!(done.switch_id, stopped.switch_id);
    assert!(fixture.records.fail_save_once.lock().unwrap().is_none());
    let requests = requests.lock().unwrap();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0], requests[1]);
    let resumes = resumes.lock().unwrap();
    assert_eq!(resumes.len(), 2);
    assert_eq!(resumes[0], resumes[1]);
    assert_eq!(fixture.native.stops.load(Ordering::SeqCst), 1);
    server.abort();
}
