use async_trait::async_trait;
#[path = "support/runtime_switch_contract.rs"]
mod runtime_switch_contract;
use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::{get, post},
    Json, Router,
};
use nelomai_client_api::{
    AccessSnapshot, LoginRequest, RuntimeSwitchReconcileRequest, RuntimeSwitchState, RuntimeTarget,
};
use nelomai_client_container::{
    AuthBroker, BrokerAuthState, BrokerError, CleanupEngineRoleV1, FrozenReconcileRequest,
    LocalAuthStop, LocalStopReceiptV1, ResumeArguments, RuntimeCleanupHandoff,
    RuntimeRecordSwitchControl, RuntimeSwitchControl, SlotSelectionV1, SwitchCoordinator,
    SwitchPhase, SwitchProgress, UnavailableRuntimeForceStop,
};
use nelomai_client_core::{CoreLocalStop, RuntimeWriterGates};
use nelomai_client_storage::{
    AuthStore, AuthStoreV1, BrokerMetadataV1, BrokerRequestKind, BrokerRequestV1,
    ContainerOwnerLock, ProtectedAuthStore, ProtectedRecordStore, ProtectedRuntimeStore,
    RuntimeCleanupSnapshotV1, RuntimePaths, RuntimeRecordOwner, RuntimeStateStore, RuntimeStateV1,
    StorageError, StoredAuth, StoredConnection, StoredConnectionKind, StoredSplitTunnelState,
    TransitionAuthorityV1, TransitionDispatchStateV1,
};
use nelomai_client_tunnel::{TunnelController, TunnelError, TunnelStartRequest, TunnelStatus};
use nelomai_contracts::{
    verify_container_manifest, ContainerManifestV1, Platform, RuntimeArtifactManifestV1,
    RuntimeFileRole, RuntimeFileV1, RuntimeSlot, RuntimeSlotManifestV1,
    CONTAINER_MANIFEST_SIGNATURE_DOMAIN,
};
use serde_json::{json, Value};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc, Mutex,
};
use tokio::sync::Notify;

fn manifest() -> nelomai_contracts::VerifiedContainerManifest {
    manifest_for("0.2.16", "0.2.16")
}

fn manifest_for(
    container_version: &str,
    runtime_version: &str,
) -> nelomai_contracts::VerifiedContainerManifest {
    manifest_with_optional_stable(container_version, runtime_version, false)
}

fn manifest_with_optional_stable(
    container_version: &str,
    runtime_version: &str,
    stable: bool,
) -> nelomai_contracts::VerifiedContainerManifest {
    use ed25519_dalek::{Signer, SigningKey};
    let mut manifest = ContainerManifestV1 {
        format_version: 1,
        container_version: container_version.into(),
        release_set_id: format!("runtime-{runtime_version}"),
        minimum_runtime_contract: 1,
        maximum_runtime_contract: 1,
        stable_release_set_sha256: None,
        stable_platform_manifest_sha256: None,
        slots: vec![RuntimeSlotManifestV1 {
            slot: RuntimeSlot::Latest,
            manifest: RuntimeArtifactManifestV1 {
                format_version: 1,
                runtime_version: runtime_version.into(),
                source_commit: "0123456789abcdef0123456789abcdef01234567".into(),
                platform: "linux".into(),
                architecture: "x86_64".into(),
                contract_version: 1,
                files: vec![RuntimeFileV1 {
                    path: "bin/nelomai-runtime".into(),
                    size_bytes: 17,
                    sha256: "a".repeat(64),
                    role: RuntimeFileRole::Executable,
                }],
            },
        }],
    };
    if stable {
        let mut slot = manifest.slots[0].clone();
        slot.slot = RuntimeSlot::Stable;
        slot.manifest.runtime_version = "0.2.15".into();
        manifest.slots.push(slot);
        manifest.stable_release_set_sha256 = Some("b".repeat(64));
        manifest.stable_platform_manifest_sha256 = Some("c".repeat(64));
    }
    let bytes = serde_json::to_vec(&serde_json::to_value(manifest).unwrap()).unwrap();
    let key = SigningKey::from_bytes(&[59; 32]);
    let mut signed = CONTAINER_MANIFEST_SIGNATURE_DOMAIN.to_vec();
    signed.extend_from_slice(&bytes);
    verify_container_manifest(
        &bytes,
        &key.sign(&signed).to_bytes(),
        &key.verifying_key().to_bytes(),
        "linux",
        "x86_64",
    )
    .unwrap()
}

#[derive(Clone, Default)]
struct Record(Arc<Mutex<Option<Vec<u8>>>>);
impl ProtectedRecordStore for Record {
    fn load_record(&self) -> Result<Option<Vec<u8>>, StorageError> {
        Ok(self.0.lock().unwrap().clone())
    }
    fn save_record(&self, bytes: &[u8]) -> Result<(), StorageError> {
        *self.0.lock().unwrap() = Some(bytes.to_vec());
        Ok(())
    }
    fn delete_record(&self) -> Result<(), StorageError> {
        *self.0.lock().unwrap() = None;
        Ok(())
    }
}

struct FailOnceRuntimeStore {
    inner: ProtectedRuntimeStore<Record>,
    fail_after_commit: Arc<AtomicUsize>,
}
impl RuntimeStateStore for FailOnceRuntimeStore {
    fn paths(&self) -> &RuntimePaths {
        self.inner.paths()
    }
    fn load(&self) -> Result<Option<RuntimeStateV1>, StorageError> {
        self.inner.load()
    }
    fn save(&self, value: &RuntimeStateV1) -> Result<(), StorageError> {
        self.inner.save(value)?;
        if self.fail_after_commit.swap(0, Ordering::SeqCst) == 1 {
            return Err(StorageError::RecoveryRequired(
                "synthetic crash after runtime record save",
            ));
        }
        Ok(())
    }
}

struct SaveGate {
    inner: Arc<dyn AuthStore>,
    saves_until_cancel: AtomicUsize,
}

struct FailAfterAtomicLegacyRefresh {
    inner: Arc<dyn AuthStore>,
    armed: AtomicUsize,
}
impl FailAfterAtomicLegacyRefresh {
    fn new(inner: Arc<dyn AuthStore>) -> Self {
        Self {
            inner,
            armed: AtomicUsize::new(0),
        }
    }
    fn arm(&self) {
        self.armed.store(1, Ordering::SeqCst);
    }
}
impl AuthStore for FailAfterAtomicLegacyRefresh {
    fn load(&self) -> Result<Option<AuthStoreV1>, StorageError> {
        self.inner.load()
    }
    fn save(&self, value: &AuthStoreV1) -> Result<(), StorageError> {
        self.inner.save(value)?;
        let atomic_completion = value.broker.as_ref().is_some_and(|meta| {
            meta.pending_request.is_none()
                && meta
                    .transition_authorities
                    .iter()
                    .any(|authority| authority.legacy_refresh_completed)
        });
        if atomic_completion && self.armed.swap(0, Ordering::SeqCst) == 1 {
            return Err(StorageError::RecoveryRequired(
                "synthetic crash after atomic legacy refresh save",
            ));
        }
        Ok(())
    }
}
impl SaveGate {
    fn new(inner: Arc<dyn AuthStore>) -> Self {
        Self {
            inner,
            saves_until_cancel: AtomicUsize::new(0),
        }
    }
    fn arm(&self) {
        self.arm_after(1);
    }
    fn arm_after(&self, saves: usize) {
        self.saves_until_cancel.store(saves, Ordering::SeqCst);
    }
}
impl AuthStore for SaveGate {
    fn load(&self) -> Result<Option<AuthStoreV1>, StorageError> {
        self.inner.load()
    }
    fn save(&self, value: &AuthStoreV1) -> Result<(), StorageError> {
        self.inner.save(value)?;
        if self
            .saves_until_cancel
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |remaining| {
                remaining.checked_sub(1)
            })
            == Ok(1)
        {
            let mut cancelled = value.clone();
            cancelled.auth_epoch += 1;
            cancelled.logout_state = nelomai_client_storage::LogoutState::LoggedOut;
            cancelled.access_token = None;
            cancelled.refresh_token = None;
            cancelled.broker.as_mut().unwrap().pending_request = None;
            self.inner.save(&cancelled)?;
        }
        Ok(())
    }
}
struct Stop;

struct RejectFirstResumeSave {
    inner: Arc<dyn AuthStore>,
    armed: AtomicUsize,
    reject_logout_consumption: AtomicUsize,
}
impl AuthStore for RejectFirstResumeSave {
    fn load(&self) -> Result<Option<AuthStoreV1>, StorageError> {
        self.inner.load()
    }
    fn save(&self, value: &AuthStoreV1) -> Result<(), StorageError> {
        if value.completed_runtime_logout.is_none()
            && self
                .inner
                .load()?
                .is_some_and(|auth| auth.completed_runtime_logout.is_some())
            && self.reject_logout_consumption.swap(0, Ordering::SeqCst) == 1
        {
            return Err(StorageError::RecoveryRequired(
                "synthetic crash before logout receipt consumption",
            ));
        }
        if value
            .broker
            .as_ref()
            .and_then(|meta| meta.pending_request.as_ref())
            .is_some_and(|ticket| ticket.kind == BrokerRequestKind::Resume)
            && self.armed.swap(0, Ordering::SeqCst) == 1
        {
            return Err(StorageError::RecoveryRequired(
                "synthetic crash before resume intent save",
            ));
        }
        self.inner.save(value)
    }
}
#[async_trait]
impl LocalAuthStop for Stop {
    async fn stop_local(&self) -> Result<(), BrokerError> {
        Ok(())
    }
}

#[derive(Default)]
struct SwitchTunnel(AtomicUsize);

#[async_trait]
impl TunnelController for SwitchTunnel {
    async fn start(&self, _: TunnelStartRequest) -> Result<(), TunnelError> {
        Ok(())
    }
    async fn stop(&self) -> Result<(), TunnelError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    async fn status(&self) -> Result<TunnelStatus, TunnelError> {
        Ok(TunnelStatus::Stopped)
    }
}

#[derive(Default)]
struct SwitchControl {
    handoffs: AtomicUsize,
    stops: AtomicUsize,
    reject_stop: AtomicUsize,
    force_attempts: AtomicUsize,
    completions: AtomicUsize,
    writer_gates: Arc<RuntimeWriterGates>,
    race_writer: AtomicUsize,
    writer_waiting: Arc<Notify>,
    writer_acquired: Arc<AtomicUsize>,
    hold_completion: AtomicUsize,
    completion_entered: Notify,
    completion_release: Notify,
    reject_completion: AtomicUsize,
}
#[async_trait]
impl RuntimeSwitchControl for SwitchControl {
    async fn handoff_cleanup(
        &self,
        source: &nelomai_client_container::TransitionSourceSnapshot,
    ) -> Result<RuntimeCleanupHandoff, BrokerError> {
        self.handoffs.fetch_add(1, Ordering::SeqCst);
        let auth_scope =
            source
                .identity()
                .map(|identity| nelomai_client_storage::RuntimeAuthScope {
                    auth_epoch: source.auth_epoch(),
                    family: source.family().into(),
                    identity: identity.clone(),
                });
        let snapshot = RuntimeCleanupSnapshotV1 {
            redundant_session_ids: Vec::new(),
            slot: source
                .identity()
                .map_or(RuntimeSlot::Latest, |identity| identity.slot),
            runtime_version: source.identity().map_or_else(
                || "0.2.16".into(),
                |identity| identity.runtime_version.clone(),
            ),
            auth_scope,
            lease_ids: vec!["lease-a".into()],
            operations: Vec::new(),
            cleanup_only: source.identity().is_none(),
        };
        let quiescence = self.writer_gates.quiesce().await;
        if self.race_writer.load(Ordering::SeqCst) == 1 {
            let waiting = self.writer_waiting.notified();
            let gate = self.writer_gates.lifecycle();
            let entered = self.writer_waiting.clone();
            let acquired = self.writer_acquired.clone();
            tokio::spawn(async move {
                entered.notify_one();
                let _writer = gate.lock_owned().await;
                acquired.store(1, Ordering::SeqCst);
            });
            waiting.await;
        }
        Ok(RuntimeCleanupHandoff::new(snapshot, quiescence))
    }
    async fn graceful_stop(
        &self,
        _operation_id: &str,
        _snapshot: &RuntimeCleanupSnapshotV1,
    ) -> Result<(), BrokerError> {
        assert_eq!(self.writer_acquired.load(Ordering::SeqCst), 0);
        self.stops.fetch_add(1, Ordering::SeqCst);
        if self.reject_stop.load(Ordering::SeqCst) == 1 {
            return Err(BrokerError::RecoveryRequired);
        }
        Ok(())
    }
    async fn force_stop(
        &self,
        _operation_id: &str,
        _snapshot: &RuntimeCleanupSnapshotV1,
    ) -> Result<(), BrokerError> {
        self.force_attempts.fetch_add(1, Ordering::SeqCst);
        if self.reject_stop.load(Ordering::SeqCst) == 1 {
            return Err(BrokerError::RecoveryRequired);
        }
        panic!("graceful stop must not force")
    }
    async fn complete_cleanup_and_admit(
        &self,
        _snapshot: &RuntimeCleanupSnapshotV1,
        _receipt: &LocalStopReceiptV1,
        _access: &nelomai_client_api::AccessSnapshot,
    ) -> Result<(), BrokerError> {
        if self.reject_completion.load(Ordering::SeqCst) == 1 {
            return Err(BrokerError::RecoveryRequired);
        }
        if self.hold_completion.load(Ordering::SeqCst) == 1 {
            self.completion_entered.notify_one();
            self.completion_release.notified().await;
        }
        self.completions.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

fn legacy_store() -> Arc<dyn AuthStore> {
    let store = Arc::new(ProtectedAuthStore::new(Record::default()));
    let mut legacy = StoredAuth::new_install();
    legacy.install_secret = "synthetic-install".into();
    legacy.access_token = Some("legacy-access".into());
    legacy.refresh_token = Some("legacy-refresh".into());
    let mut auth = AuthStoreV1::from_legacy(&legacy);
    auth.broker = Some(BrokerMetadataV1 {
        family: "legacy-family".into(),
        next_attempt: 0,
        pending_request: None,
        completed_resume: None,
        pending_logout: None,
        pending_recovery: None,
        cancelled_login: None,
        authentication_outcome_unknown: false,
        pending_login_account: None,
        confirmed_device_id: None,
        pending_push_cleanup_epoch: None,
        transition_authorities: Vec::new(),
    });
    store.save(&auth).unwrap();
    store
}

fn enrolled_store() -> Arc<dyn AuthStore> {
    let store = legacy_store();
    let mut auth = store.load().unwrap().unwrap();
    let identity = target().identity(Some(7)).unwrap();
    auth.confirmed_identity = Some(identity);
    auth.session_generation = Some(7);
    auth.broker.as_mut().unwrap().confirmed_device_id = Some("device-a".into());
    store.save(&auth).unwrap();
    store
}

fn target() -> RuntimeTarget {
    RuntimeTarget {
        container_version: "0.2.16".into(),
        runtime_version: "0.2.16".into(),
        runtime_contract_version: 1,
        runtime_slot: RuntimeSlot::Latest,
    }
}

fn stable_target() -> RuntimeTarget {
    RuntimeTarget {
        runtime_slot: RuntimeSlot::Stable,
        ..target()
    }
}

#[derive(Default)]
struct Panel {
    contract: Mutex<runtime_switch_contract::RuntimeSwitchContract>,
    bootstrap_calls: AtomicUsize,
    refresh_calls: AtomicUsize,
    reconcile_calls: AtomicUsize,
    hold_reconcile: AtomicUsize,
    headers: Mutex<Vec<HeaderMap>>,
    reject_bootstrap_access: AtomicUsize,
    fail_bootstrap: AtomicUsize,
    fail_refresh: AtomicUsize,
    reject_refresh: AtomicUsize,
    bound_refresh: AtomicUsize,
    bound_recovery_bodies: Mutex<Vec<Value>>,
    hold_refresh: AtomicUsize,
    refresh_entered: Notify,
    refresh_release: Notify,
    reject_reconcile_access: AtomicUsize,
    reject_recovery: AtomicUsize,
    fail_reconcile: AtomicUsize,
    return_full_device_snapshot: AtomicUsize,
    return_retry: AtomicUsize,
    reconcile_bodies: Mutex<Vec<Value>>,
    resume_calls: AtomicUsize,
    supersede_calls: AtomicUsize,
    supersede_bodies: Mutex<Vec<Value>>,
    hold_resume: AtomicUsize,
    resume_entered: Notify,
    resume_release: Notify,
}

fn legacy_device() -> Value {
    json!({"id":"device-a","name":"legacy","platform":"macos",
        "container_version":"legacy","runtime_version":null,
        "runtime_contract_version":null,"runtime_slot":null,"session_generation":null})
}
async fn bootstrap(
    State(state): State<Arc<Panel>>,
    headers: HeaderMap,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    state.bootstrap_calls.fetch_add(1, Ordering::SeqCst);
    state.headers.lock().unwrap().push(headers);
    if state.reject_bootstrap_access.swap(0, Ordering::SeqCst) == 1 {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({"request_id":"r","code":"invalid_access_token","message":"expired"})),
        ));
    }
    if state.fail_bootstrap.swap(0, Ordering::SeqCst) == 1 {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"request_id":"r","code":"temporarily_unavailable","message":"offline"})),
        ));
    }
    Ok(Json(json!({"device":legacy_device()})))
}
async fn refresh(
    State(state): State<Arc<Panel>>,
    Json(_): Json<Value>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    state.refresh_calls.fetch_add(1, Ordering::SeqCst);
    if state.hold_refresh.load(Ordering::SeqCst) == 1 {
        state.refresh_entered.notify_one();
        state.refresh_release.notified().await;
    }
    if state.fail_refresh.load(Ordering::SeqCst) == 1 {
        return Err((StatusCode::BAD_GATEWAY, Json(Value::Null)));
    }
    if state.reject_refresh.load(Ordering::SeqCst) == 1 {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({"request_id":"r","code":"refresh_token_reused","message":"revoked"})),
        ));
    }
    Ok(Json(
        json!({"api_version":"1","request_id":"r","token_type":"Bearer",
        "access_token":"refreshed-access","access_expires_in":900,
        "refresh_token":"refreshed-refresh","refresh_expires_in":3600,
        "access":{"state":"active","can_login":true,"can_connect":true,"expires_at":null},
        "device":if state.bound_refresh.load(Ordering::SeqCst) == 1 { json!({"id":"device-a","name":"bound","platform":"macos","container_version":"0.2.16","runtime_version":"0.2.16","runtime_contract_version":1,"runtime_slot":"latest","session_generation":7}) } else { legacy_device() }}),
    ))
}
async fn reconcile(
    State(state): State<Arc<Panel>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    state.reconcile_calls.fetch_add(1, Ordering::SeqCst);
    if state.hold_reconcile.load(Ordering::SeqCst) == 1 {
        std::future::pending::<()>().await;
    }
    state.headers.lock().unwrap().push(headers);
    state.reconcile_bodies.lock().unwrap().push(body.clone());
    if state
        .headers
        .lock()
        .unwrap()
        .last()
        .unwrap()
        .get("authorization")
        .is_some_and(|value| value.to_str().unwrap_or_default().starts_with("Refresh "))
        && state.reject_recovery.load(Ordering::SeqCst) == 1
    {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({"request_id":"r","code":"invalid_refresh_token","message":"revoked"})),
        ));
    }
    if state.reject_reconcile_access.swap(0, Ordering::SeqCst) == 1 {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({"request_id":"r","code":"invalid_access_token","message":"expired"})),
        ));
    }
    if state.fail_reconcile.swap(0, Ordering::SeqCst) == 1 {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"request_id":"r","code":"temporarily_unavailable","message":"offline"})),
        ));
    }
    if state.return_full_device_snapshot.load(Ordering::SeqCst) == 1 {
        state.contract.lock().unwrap().reconcile(&body)?;
        return Ok(Json(
            json!({"state":"clean","operation_id":body["operation_id"],
            "retired_lease_ids":["server-lease"],
            "retired_session_ids":["server-session"],
            "retired_operation_ids":["server-operation"],
            "retry_after_seconds":null}),
        ));
    }
    if state.return_retry.swap(0, Ordering::SeqCst) == 1 {
        state.contract.lock().unwrap().reconcile(&body)?;
        return Ok(Json(
            json!({"state":"retry","operation_id":body["operation_id"],
            "retired_lease_ids":[],"retired_session_ids":[],
            "retired_operation_ids":[],"retry_after_seconds":1}),
        ));
    }
    state.contract.lock().unwrap().reconcile(&body)?;
    Ok(Json(
        json!({"state":"clean","operation_id":body["operation_id"],
        "retired_lease_ids":body["lease_ids"],"retired_session_ids":body["redundant_session_ids"],
        "retired_operation_ids":body["client_operation_ids"],"retry_after_seconds":null}),
    ))
}
async fn resume(State(state): State<Arc<Panel>>, Json(body): Json<Value>) -> Json<Value> {
    state.resume_calls.fetch_add(1, Ordering::SeqCst);
    state.resume_entered.notify_one();
    if state.hold_resume.load(Ordering::SeqCst) == 1 {
        state.resume_release.notified().await;
    }
    state.contract.lock().unwrap().resume(&body);
    let generation = body["expected_session_generation"].as_u64().unwrap_or(0) + 1;
    Json(
        json!({"identity":{"container_version":body["target_identity"]["container_version"],
        "runtime_version":body["target_identity"]["runtime_version"],
        "runtime_contract_version":body["target_identity"]["runtime_contract_version"],
        "runtime_slot":body["target_identity"]["runtime_slot"],"session_generation":generation},
        "access_token":"runtime-access","token_type":"Bearer","access_expires_in":900}),
    )
}
async fn supersede(
    State(state): State<Arc<Panel>>,
    Json(body): Json<Value>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    state.supersede_calls.fetch_add(1, Ordering::SeqCst);
    state.supersede_bodies.lock().unwrap().push(body.clone());
    state.contract.lock().unwrap().supersede(&body)?;
    Ok(Json(json!({
        "state":"clean",
        "reconcile_operation_id":body["operation_id"],
        "retry_after_seconds":null
    })))
}

#[tokio::test]
async fn repeated_slot_roundtrips_keep_login_family_but_advance_session_identity() {
    let (api, server) = panel(Arc::new(Panel::default())).await;
    let store = enrolled_store();
    let broker = AuthBroker::new(api.clone(), store.clone(), Arc::new(Stop)).unwrap();
    let original = broker.access_token(None).await.unwrap();
    drop(broker);
    for step in 0..6 {
        let broker = AuthBroker::new(api.clone(), store.clone(), Arc::new(Stop)).unwrap();
        let source = broker.transition_source().await.unwrap();
        let target = if step % 2 == 0 {
            stable_target()
        } else {
            target()
        };
        let mut request = reconcile_request(&source);
        request.operation_id = uuid::Uuid::new_v4().to_string();
        request.target_identity = target.clone();
        let frozen = FrozenReconcileRequest::new(request, &source).unwrap();
        broker.reconcile_transition(frozen.clone()).await.unwrap();
        broker
            .resume_transition(ResumeArguments {
                operation_id: uuid::Uuid::new_v4().to_string(),
                reconcile_operation_id: frozen.request().operation_id.clone(),
                decision: "apply".into(),
                target,
                expected_session_generation: Some(7 + step),
            })
            .await
            .unwrap();
        let current = broker.access_token(None).await.unwrap();
        assert_eq!(current.family(), original.family());
        assert_eq!(current.identity().session_generation, Some(8 + step));
        assert_ne!(current.identity(), original.identity());
    }
    server.abort();
}

#[tokio::test]
async fn resumed_native_provision_carries_only_the_owner_confirmed_predecessor() {
    use nelomai_client_container::{
        NativeAuthFailure, OwnerRuntimeAuth, RuntimeCacheAdmission, RuntimeClientProfile,
    };
    fn port(
        broker: Arc<AuthBroker>,
        store: &Arc<dyn AuthStore>,
        root: &std::path::Path,
    ) -> OwnerRuntimeAuth {
        let backend = ProtectedRuntimeStore::new(
            Record::default(),
            RuntimePaths::new(root, RuntimeSlot::Latest, "0.2.16").unwrap(),
        );
        let auth = store.load().unwrap().unwrap();
        let mut runtime = RuntimeStateV1::empty(backend.paths(), false);
        runtime.auth_scope = Some(nelomai_client_storage::RuntimeAuthScope {
            auth_epoch: auth.auth_epoch,
            family: auth.broker.unwrap().family,
            identity: auth.confirmed_identity.unwrap(),
        });
        backend.save(&runtime).unwrap();
        OwnerRuntimeAuth::new(
            broker,
            target(),
            RuntimeClientProfile {
                platform: Platform::Android,
                platform_version: None,
                architecture: "aarch64".into(),
            },
            Arc::new(RuntimeCacheAdmission::new(RuntimeRecordOwner::new(backend))),
            Arc::new(RuntimeWriterGates::default()),
        )
        .unwrap()
    }
    let (api, server) = panel(Arc::new(Panel::default())).await;
    let store = enrolled_store();
    let broker = Arc::new(AuthBroker::new(api.clone(), store.clone(), Arc::new(Stop)).unwrap());
    let root = tempfile::tempdir().unwrap();
    port(broker.clone(), &store, root.path())
        .provision_background(|request| async move {
            let wire: Value = serde_json::from_str(&request.operation_json().unwrap()).unwrap();
            assert!(wire.get("provision_predecessor").is_none());
            Ok(())
        })
        .await
        .unwrap();
    let source = broker.transition_source().await.unwrap();
    let frozen = FrozenReconcileRequest::new(reconcile_request(&source), &source).unwrap();
    broker.reconcile_transition(frozen.clone()).await.unwrap();
    // CLEAN alone did not yet revoke normal credentials: no resume proof may
    // be issued until the exact server resume is durably confirmed.
    assert!(port(broker.clone(), &store, root.path())
        .provision_background(|_| async move {
            panic!("native issuance before confirmed runtime resume")
        })
        .await
        .is_err());
    broker
        .resume_transition(ResumeArguments {
            operation_id: "22222222-2222-4222-8222-222222222222".into(),
            reconcile_operation_id: frozen.request().operation_id.clone(),
            decision: "apply".into(),
            target: target(),
            expected_session_generation: Some(7),
        })
        .await
        .unwrap();
    // Reopen the actual protected owner: no in-memory permission may be needed.
    drop(broker);
    let broker = Arc::new(AuthBroker::new(api, store.clone(), Arc::new(Stop)).unwrap());
    let expected = json!({"auth_epoch":source.auth_epoch(), "family":source.family(),
        "device_id":source.device_id(), "identity":source.identity(),
        "reconcile_operation_id":frozen.request().operation_id,
        "resume_operation_id":"22222222-2222-4222-8222-222222222222",
        "decision":"apply"});
    let resumed_port = port(broker.clone(), &store, root.path());
    for _ in 0..2 {
        resumed_port
            .provision_background(|request| {
                let expected = expected.clone();
                async move {
                    let wire: Value =
                        serde_json::from_str(&request.operation_json().unwrap()).unwrap();
                    assert_eq!(wire["provision_predecessor"], expected);
                    assert_eq!(wire["ticket"]["family"], expected["family"]);
                    assert_eq!(wire["ticket"]["identity"]["session_generation"], 8);
                    Ok(())
                }
            })
            .await
            .unwrap();
    }
    // Recovery is not a bearer-authenticated transfer and must never get this authority.
    assert!(resumed_port
        .recover_background(|request| async move {
            let wire: Value = serde_json::from_str(&request.operation_json().unwrap()).unwrap();
            assert!(wire.get("provision_predecessor").is_none());
            Err(NativeAuthFailure::NotIssued)
        })
        .await
        .is_err());
    let confirmed = store.load().unwrap().unwrap();
    for boundary in [
        "new_login",
        "other_device",
        "new_generation",
        "no_resume",
        "no_authority",
    ] {
        let mut changed = confirmed.clone();
        let meta = changed.broker.as_mut().unwrap();
        match boundary {
            "new_login" => {
                changed.auth_epoch += 1;
                meta.family = "new-login-family".into();
            }
            "other_device" => meta.confirmed_device_id = Some("other-device".into()),
            "new_generation" => {
                changed.session_generation = Some(9);
                changed
                    .confirmed_identity
                    .as_mut()
                    .unwrap()
                    .session_generation = Some(9);
            }
            "no_resume" => meta.completed_resume = None,
            "no_authority" => meta.transition_authorities.clear(),
            _ => unreachable!(),
        }
        store.save(&changed).unwrap();
        port(broker.clone(), &store, root.path())
            .provision_background(|request| async move {
                let wire: Value = serde_json::from_str(&request.operation_json().unwrap()).unwrap();
                assert!(
                    wire.get("provision_predecessor").is_none(),
                    "stale authority at {boundary}"
                );
                Ok(())
            })
            .await
            .unwrap();
    }
    server.abort();
}

#[tokio::test]
async fn retry_receipt_replays_the_exact_frozen_request_until_clean() {
    let state = Arc::new(Panel::default());
    state.return_retry.store(1, Ordering::SeqCst);
    let (api, server) = panel(state.clone()).await;
    let store = legacy_store();
    let broker = AuthBroker::new(api.clone(), store.clone(), Arc::new(Stop)).unwrap();
    let source = broker.transition_source().await.unwrap();
    let frozen = FrozenReconcileRequest::new(reconcile_request(&source), &source).unwrap();

    assert_eq!(
        broker
            .reconcile_transition(frozen.clone())
            .await
            .unwrap()
            .state,
        RuntimeSwitchState::Retry
    );
    drop(broker);
    let reopened = AuthBroker::new(api, store, Arc::new(Stop)).unwrap();
    assert_eq!(
        reopened.reconcile_transition(frozen).await.unwrap().state,
        RuntimeSwitchState::Clean
    );
    assert_eq!(state.reconcile_calls.load(Ordering::SeqCst), 2);
    let bodies = state.reconcile_bodies.lock().unwrap();
    assert_eq!(bodies[0], bodies[1]);
    server.abort();
}

#[tokio::test]
async fn unresolved_current_transition_fences_ordinary_issuance_but_allows_exact_completion() {
    let state = Arc::new(Panel::default());
    state.fail_reconcile.store(1, Ordering::SeqCst);
    let (api, server) = panel(state.clone()).await;
    let store = enrolled_store();
    let broker = AuthBroker::new(api, store, Arc::new(Stop)).unwrap();
    let current = broker.access_token(None).await.unwrap();
    let source = broker.transition_source().await.unwrap();
    let frozen = FrozenReconcileRequest::new(reconcile_request(&source), &source).unwrap();
    assert!(broker.reconcile_transition(frozen.clone()).await.is_err());

    assert!(matches!(
        broker.access_token(Some(&current)).await,
        Err(BrokerError::RecoveryRequired)
    ));
    assert!(matches!(
        broker
            .resume(ResumeArguments {
                operation_id: "22222222-2222-4222-8222-222222222222".into(),
                reconcile_operation_id: frozen.request().operation_id.clone(),
                decision: "apply".into(),
                target: target(),
                expected_session_generation: Some(7),
            })
            .await,
        Err(BrokerError::RecoveryRequired)
    ));
    assert!(matches!(
        broker.begin_background_recovery().await,
        Err(BrokerError::RecoveryRequired)
    ));
    assert_eq!(state.refresh_calls.load(Ordering::SeqCst), 0);
    assert_eq!(state.resume_calls.load(Ordering::SeqCst), 0);

    broker.reconcile_transition(frozen.clone()).await.unwrap();
    broker
        .resume_transition(ResumeArguments {
            operation_id: "22222222-2222-4222-8222-222222222222".into(),
            reconcile_operation_id: frozen.request().operation_id.clone(),
            decision: "apply".into(),
            target: target(),
            expected_session_generation: Some(7),
        })
        .await
        .unwrap();
    assert_eq!(state.resume_calls.load(Ordering::SeqCst), 1);
    server.abort();
}

#[tokio::test]
async fn enrolled_cancel_resumes_the_frozen_source_without_rewriting_the_apply_target() {
    let state = Arc::new(Panel::default());
    let (api, server) = panel(state).await;
    let store = enrolled_store();
    let broker = AuthBroker::new(api, store.clone(), Arc::new(Stop)).unwrap();
    let source = broker.transition_source().await.unwrap();
    let mut request = reconcile_request(&source);
    request.target_identity = stable_target();
    let frozen = FrozenReconcileRequest::new(request, &source).unwrap();
    broker.reconcile_transition(frozen.clone()).await.unwrap();

    let receipt = broker
        .resume_transition(ResumeArguments {
            operation_id: "22222222-2222-4222-8222-222222222222".into(),
            reconcile_operation_id: frozen.request().operation_id.clone(),
            decision: "cancel".into(),
            target: target(),
            expected_session_generation: Some(7),
        })
        .await
        .unwrap();
    assert_eq!(receipt.identity().slot, RuntimeSlot::Latest);
    let authority = &store
        .load()
        .unwrap()
        .unwrap()
        .broker
        .unwrap()
        .transition_authorities[0];
    assert_eq!(authority.target_identity.slot, RuntimeSlot::Stable);
    assert_eq!(
        authority
            .resume_evidence
            .as_ref()
            .unwrap()
            .target_identity
            .slot,
        RuntimeSlot::Latest
    );
    server.abort();
}

#[tokio::test]
async fn reconcile_rechecks_cancellation_after_dispatch_intent_before_http() {
    let state = Arc::new(Panel::default());
    let (api, server) = panel(state.clone()).await;
    let gated = Arc::new(SaveGate::new(legacy_store()));
    let store: Arc<dyn AuthStore> = gated.clone();
    let broker = AuthBroker::new(api, store, Arc::new(Stop)).unwrap();
    let source = broker.transition_source().await.unwrap();
    let frozen = FrozenReconcileRequest::new(reconcile_request(&source), &source).unwrap();
    gated.arm_after(2);

    assert!(matches!(
        broker.reconcile_transition(frozen).await,
        Err(BrokerError::Cancelled)
    ));
    assert_eq!(state.reconcile_calls.load(Ordering::SeqCst), 0);
    server.abort();
}
async fn logout() -> Json<Value> {
    Json(json!({"code":"session_revoked_cleanup_accepted",
        "cleanup_reconcile_operation_id":"11111111-1111-4111-8111-111111111111"}))
}
async fn login() -> Json<Value> {
    Json(
        json!({"api_version":"1","request_id":"r","token_type":"Bearer",
        "access_token":"login-b-access","access_expires_in":900,
        "refresh_token":"login-b-refresh","refresh_expires_in":3600,
        "access":{"state":"active","can_login":true,"can_connect":true,"expires_at":null},
        "device":{"id":"device-b","name":"B","platform":"macos",
            "container_version":"0.2.16","runtime_version":"0.2.16",
            "runtime_contract_version":1,"runtime_slot":"latest","session_generation":1}}),
    )
}
async fn panel(state: Arc<Panel>) -> (nelomai_client_api::ClientApi, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api =
        nelomai_client_api::ClientApi::new(&format!("http://{}", listener.local_addr().unwrap()))
            .unwrap()
            .with_app_version("0.2.16")
            .unwrap();
    let router = Router::new()
        .route("/api/client/v1/bootstrap", get(bootstrap))
        .route("/api/client/v1/auth/refresh", post(refresh))
        .route(
            "/api/client/v1/auth/refresh-recoverable",
            post(
                |state: State<Arc<Panel>>, Json(body): Json<Value>| async move {
                    let Json(mut reply) = refresh(state, Json(body.clone()))
                        .await
                        .map_err(|(status, _)| status)?;
                    let mut device = body["source_identity"].clone();
                    device["id"] = body["device_id"].clone();
                    device["name"] = json!("synthetic");
                    device["platform"] = json!("macos");
                    reply["device"] = device;
                    Ok::<_, StatusCode>(Json(reply))
                },
            ),
        )
        .route(
            "/api/client/v1/auth/refresh-recoverable/runtime-switch",
            post(
                |State(state): State<Arc<Panel>>, Json(body): Json<Value>| async move {
                    state
                        .bound_recovery_bodies
                        .lock()
                        .unwrap()
                        .push(body.clone());
                    refresh(State(state), Json(body)).await
                },
            ),
        )
        .route(
            "/api/client/v1/connections/runtime-switch/reconcile",
            post(reconcile),
        )
        .route("/api/client/v1/auth/runtime/resume", post(resume))
        .route("/api/client/v1/auth/runtime/supersede", post(supersede))
        .route("/api/client/v1/auth/logout-runtime", post(logout))
        .route("/api/client/v1/auth/login", post(login))
        .with_state(state);
    (
        api,
        tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        }),
    )
}

#[tokio::test]
async fn exact_legacy_401_rotates_once_but_generic_bootstrap_failure_never_rotates() {
    let state = Arc::new(Panel::default());
    state.reject_bootstrap_access.store(1, Ordering::SeqCst);
    let (api, server) = panel(state.clone()).await;
    let broker = AuthBroker::new(api, legacy_store(), Arc::new(Stop)).unwrap();
    assert_eq!(
        broker.transition_source().await.unwrap().device_id(),
        "device-a"
    );
    assert_eq!(state.bootstrap_calls.load(Ordering::SeqCst), 1);
    assert_eq!(state.refresh_calls.load(Ordering::SeqCst), 1);
    server.abort();

    let state = Arc::new(Panel::default());
    state.fail_bootstrap.store(1, Ordering::SeqCst);
    let (api, server) = panel(state.clone()).await;
    let broker = AuthBroker::new(api, legacy_store(), Arc::new(Stop)).unwrap();
    assert!(broker.transition_source().await.is_err());
    assert_eq!(state.refresh_calls.load(Ordering::SeqCst), 0);
    server.abort();
}

#[tokio::test]
async fn exact_first_reconcile_401_updates_proof_once_and_lost_reply_replays_exact_body() {
    let state = Arc::new(Panel::default());
    state.reject_reconcile_access.store(1, Ordering::SeqCst);
    let (api, server) = panel(state.clone()).await;
    let store = legacy_store();
    let broker = AuthBroker::new(api.clone(), store.clone(), Arc::new(Stop)).unwrap();
    let source = broker.transition_source().await.unwrap();
    let frozen = FrozenReconcileRequest::new(reconcile_request(&source), &source).unwrap();
    assert_eq!(
        broker
            .reconcile_transition(frozen.clone())
            .await
            .unwrap()
            .state,
        RuntimeSwitchState::Clean
    );
    assert_eq!(state.refresh_calls.load(Ordering::SeqCst), 1);
    assert_eq!(state.reconcile_calls.load(Ordering::SeqCst), 2);

    let mut saved = store.load().unwrap().unwrap();
    saved
        .broker
        .as_mut()
        .unwrap()
        .transition_authorities
        .clear();
    store.save(&saved).unwrap();
    state.fail_reconcile.store(1, Ordering::SeqCst);
    let source = broker.transition_source().await.unwrap();
    let mut request = reconcile_request(&source);
    request.operation_id = "33333333-3333-4333-8333-333333333333".into();
    let frozen = FrozenReconcileRequest::new(request, &source).unwrap();
    assert!(broker.reconcile_transition(frozen.clone()).await.is_err());
    drop(broker);
    let reopened = AuthBroker::new(api, store.clone(), Arc::new(Stop)).unwrap();
    reopened.reconcile_transition(frozen).await.unwrap();
    let bodies = state.reconcile_bodies.lock().unwrap();
    assert_eq!(bodies[bodies.len() - 2], bodies[bodies.len() - 1]);
    assert_eq!(
        store
            .load()
            .unwrap()
            .unwrap()
            .broker
            .unwrap()
            .transition_authorities
            .len(),
        1
    );
    server.abort();
}

#[tokio::test]
async fn crash_after_atomic_legacy_refresh_save_never_rotates_the_family_twice() {
    let state = Arc::new(Panel::default());
    state.reject_reconcile_access.store(1, Ordering::SeqCst);
    let (api, server) = panel(state.clone()).await;
    let inner = legacy_store();
    let store = Arc::new(FailAfterAtomicLegacyRefresh::new(inner));
    let broker = AuthBroker::new(api.clone(), store.clone(), Arc::new(Stop)).unwrap();
    let source = broker.transition_source().await.unwrap();
    let frozen = FrozenReconcileRequest::new(reconcile_request(&source), &source).unwrap();
    store.arm();

    assert!(broker.reconcile_transition(frozen.clone()).await.is_err());
    drop(broker);
    let reopened = AuthBroker::new(api, store, Arc::new(Stop)).unwrap();
    assert_eq!(
        reopened.reconcile_transition(frozen).await.unwrap().state,
        RuntimeSwitchState::Clean
    );
    assert_eq!(state.refresh_calls.load(Ordering::SeqCst), 1);
    assert_eq!(state.reconcile_calls.load(Ordering::SeqCst), 2);
    server.abort();
}

#[tokio::test]
async fn broker_persists_and_replays_the_exact_server_full_device_snapshot() {
    let state = Arc::new(Panel::default());
    state.return_full_device_snapshot.store(1, Ordering::SeqCst);
    let (api, server) = panel(state.clone()).await;
    let store = legacy_store();
    let broker = AuthBroker::new(api.clone(), store.clone(), Arc::new(Stop)).unwrap();
    let source = broker.transition_source().await.unwrap();
    let mut request = reconcile_request(&source);
    request.lease_ids.clear();
    request.redundant_session_ids.clear();
    request.client_operation_ids.clear();
    let frozen = FrozenReconcileRequest::new(request, &source).unwrap();
    let first = broker.reconcile_transition(frozen.clone()).await.unwrap();
    assert_eq!(first.retired_lease_ids, ["server-lease"]);
    assert_eq!(first.retired_session_ids, ["server-session"]);
    assert_eq!(first.retired_operation_ids, ["server-operation"]);
    drop(broker);

    let reopened = AuthBroker::new(api, store, Arc::new(Stop)).unwrap();
    let replay = reopened.reconcile_transition(frozen).await.unwrap();
    assert_eq!(replay, first);
    assert_eq!(state.reconcile_calls.load(Ordering::SeqCst), 1);
    server.abort();
}

#[tokio::test]
async fn clean_supersede_is_protected_replay_and_exposes_only_the_successor_authority() {
    let state = Arc::new(Panel::default());
    let (api, server) = panel(state.clone()).await;
    let store = enrolled_store();
    let broker = AuthBroker::new(api, store.clone(), Arc::new(Stop)).unwrap();
    let source = broker.transition_source().await.unwrap();
    let predecessor = FrozenReconcileRequest::new(reconcile_request(&source), &source).unwrap();
    broker
        .reconcile_transition(predecessor.clone())
        .await
        .unwrap();
    let operation_id = "33333333-3333-4333-8333-333333333333";
    let first = broker
        .supersede_transition(operation_id, predecessor.clone(), stable_target())
        .await
        .unwrap();
    let replay = broker
        .supersede_transition(operation_id, predecessor.clone(), stable_target())
        .await
        .unwrap();
    assert_eq!(first, replay);
    assert_eq!(state.supersede_calls.load(Ordering::SeqCst), 1);
    assert_eq!(state.supersede_bodies.lock().unwrap().len(), 1);

    let mut successor_request = predecessor.request().clone();
    successor_request.operation_id = first.reconcile_operation_id.clone();
    successor_request.target_identity = stable_target();
    let successor = FrozenReconcileRequest::new(successor_request, &source).unwrap();
    assert_eq!(
        broker.reconcile_transition(successor).await.unwrap().state,
        RuntimeSwitchState::Clean
    );
    broker
        .finish_supersede(operation_id, &first.reconcile_operation_id)
        .await
        .unwrap();
    assert!(store
        .load()
        .unwrap()
        .unwrap()
        .pending_runtime_supersede
        .is_none());
    server.abort();
}

#[tokio::test]
async fn bound_known_expiry_reconciles_without_rotating_or_changing_frozen_request() {
    for accepted in [false, true] {
        let state = Arc::new(Panel::default());
        state.bound_refresh.store(1, Ordering::SeqCst);
        let (api, server) = panel(state.clone()).await;
        let store = enrolled_store();
        let broker = AuthBroker::new(api, store.clone(), Arc::new(Stop)).unwrap();
        let source = broker.transition_source().await.unwrap();
        let frozen = FrozenReconcileRequest::new(reconcile_request(&source), &source).unwrap();
        if accepted {
            state.return_retry.store(1, Ordering::SeqCst);
            assert_eq!(
                broker
                    .reconcile_transition(frozen.clone())
                    .await
                    .unwrap()
                    .state,
                RuntimeSwitchState::Retry
            );
            state.return_retry.store(0, Ordering::SeqCst);
        }
        let before = store.load().unwrap().unwrap();
        state.reject_reconcile_access.store(1, Ordering::SeqCst);
        assert_eq!(
            broker
                .reconcile_transition(frozen.clone())
                .await
                .unwrap()
                .state,
            RuntimeSwitchState::Clean
        );
        assert_eq!(state.refresh_calls.load(Ordering::SeqCst), 0);
        let auth = store.load().unwrap().unwrap();
        assert_eq!(auth.session_generation, Some(7));
        assert_eq!(auth.access_token, before.access_token);
        assert_eq!(auth.refresh_token, before.refresh_token);
        let authorities = auth.broker.unwrap().transition_authorities;
        assert_eq!(authorities.len(), 1);
        assert_eq!(
            authorities[0].request_fingerprint,
            frozen.request_fingerprint()
        );
        assert_eq!(
            authorities[0].resume_refresh_proof,
            before.refresh_token.unwrap()
        );
        assert!(
            state.headers.lock().unwrap().last().unwrap()["authorization"]
                .to_str()
                .unwrap()
                .starts_with("Refresh ")
        );
        assert!(state
            .reconcile_bodies
            .lock()
            .unwrap()
            .windows(2)
            .all(|pair| pair[0] == pair[1]));
        server.abort();
    }
}

#[tokio::test]
async fn uncertain_reconcile_cannot_recover_with_revoked_refresh() {
    let state = Arc::new(Panel::default());
    state.reject_recovery.store(1, Ordering::SeqCst);
    let (api, server) = panel(state.clone()).await;
    let store = enrolled_store();
    let broker = AuthBroker::new(api.clone(), store.clone(), Arc::new(Stop)).unwrap();
    let source = broker.transition_source().await.unwrap();
    let frozen = FrozenReconcileRequest::new(reconcile_request(&source), &source).unwrap();
    insert_reconcile_authority(&store, &frozen, TransitionDispatchStateV1::OutcomeUnknown);
    let before = store.load().unwrap().unwrap();
    for _ in 0..2 {
        state.reject_reconcile_access.store(1, Ordering::SeqCst);
        let reopened = AuthBroker::new(api.clone(), store.clone(), Arc::new(Stop)).unwrap();
        assert!(reopened.reconcile_transition(frozen.clone()).await.is_err());
        let saved = store.load().unwrap().unwrap();
        assert_eq!(saved.refresh_token, before.refresh_token);
        assert!(saved.broker.unwrap().transition_authorities[0]
            .reconcile_receipt
            .is_none());
    }
    assert_eq!(state.refresh_calls.load(Ordering::SeqCst), 0);
    assert_eq!(state.resume_calls.load(Ordering::SeqCst), 0);
    server.abort();
}

#[tokio::test]
async fn unknown_reconcile_recovers_with_current_refresh_without_rotating_or_changing_body() {
    for bound in [false, true] {
        let state = Arc::new(Panel::default());
        let (api, server) = panel(state.clone()).await;
        let store = if bound {
            enrolled_store()
        } else {
            legacy_store()
        };
        let broker = AuthBroker::new(api.clone(), store.clone(), Arc::new(Stop)).unwrap();
        let source = broker.transition_source().await.unwrap();
        let frozen = FrozenReconcileRequest::new(reconcile_request(&source), &source).unwrap();
        insert_reconcile_authority(&store, &frozen, TransitionDispatchStateV1::OutcomeUnknown);
        let before = store.load().unwrap().unwrap();
        state.reject_reconcile_access.store(1, Ordering::SeqCst);
        assert_eq!(
            broker.reconcile_transition(frozen).await.unwrap().state,
            RuntimeSwitchState::Clean
        );
        let after = store.load().unwrap().unwrap();
        assert_eq!(after.refresh_token, before.refresh_token);
        assert_eq!(after.access_token, before.access_token);
        assert_eq!(state.refresh_calls.load(Ordering::SeqCst), 0);
        let bodies = state.reconcile_bodies.lock().unwrap();
        assert_eq!(bodies.len(), 2);
        assert_eq!(bodies[0], bodies[1]);
        let headers = state.headers.lock().unwrap();
        assert_eq!(
            headers.last().unwrap()["authorization"],
            format!("Refresh {}", before.refresh_token.unwrap())
        );
        server.abort();
    }
}

#[tokio::test]
async fn bound_uncertain_dispatch_recovers_without_rotating_its_proof() {
    for dispatch in [
        TransitionDispatchStateV1::InvalidAccessRejected,
        TransitionDispatchStateV1::DispatchIntent,
        TransitionDispatchStateV1::OutcomeUnknown,
    ] {
        let state = Arc::new(Panel::default());
        state.bound_refresh.store(1, Ordering::SeqCst);
        let (api, server) = panel(state.clone()).await;
        let store = enrolled_store();
        let broker = AuthBroker::new(api.clone(), store.clone(), Arc::new(Stop)).unwrap();
        let source = broker.transition_source().await.unwrap();
        let frozen = FrozenReconcileRequest::new(reconcile_request(&source), &source).unwrap();
        insert_reconcile_authority(&store, &frozen, dispatch);
        drop(broker);
        if dispatch == TransitionDispatchStateV1::InvalidAccessRejected {
            let broker = AuthBroker::new(api, store, Arc::new(Stop)).unwrap();
            assert_eq!(
                broker.reconcile_transition(frozen).await.unwrap().state,
                RuntimeSwitchState::Clean
            );
            assert_eq!(state.refresh_calls.load(Ordering::SeqCst), 0);
        } else {
            for _ in 0..2 {
                state.reject_reconcile_access.store(1, Ordering::SeqCst);
                let broker = AuthBroker::new(api.clone(), store.clone(), Arc::new(Stop)).unwrap();
                assert_eq!(
                    broker
                        .reconcile_transition(frozen.clone())
                        .await
                        .unwrap()
                        .state,
                    RuntimeSwitchState::Clean
                );
                assert_eq!(state.refresh_calls.load(Ordering::SeqCst), 0);
                assert_eq!(
                    store
                        .load()
                        .unwrap()
                        .unwrap()
                        .broker
                        .unwrap()
                        .transition_authorities[0]
                        .dispatch_state,
                    TransitionDispatchStateV1::ResponseKnown
                );
            }
        }
        server.abort();
    }
}

fn stage_interrupted_bound_refresh(
    store: &Arc<dyn AuthStore>,
    frozen: &FrozenReconcileRequest,
) -> BrokerRequestV1 {
    insert_reconcile_authority(
        store,
        frozen,
        TransitionDispatchStateV1::InvalidAccessRejected,
    );
    let mut auth = store.load().unwrap().unwrap();
    let meta = auth.broker.as_mut().unwrap();
    meta.next_attempt += 1;
    let ticket = BrokerRequestV1 {
        kind: BrokerRequestKind::Refresh,
        operation_id: uuid::Uuid::new_v4().to_string(),
        attempt: meta.next_attempt,
        auth_epoch: auth.auth_epoch,
        source_identity: auth.confirmed_identity.clone(),
        source_device_id: meta.confirmed_device_id.clone(),
        prior_login_outcome_unknown: false,
        resume: None,
        refresh: None,
    };
    meta.pending_request = Some(ticket.clone());
    store.save(&auth).unwrap();
    ticket
}

#[tokio::test]
async fn rejected_transition_refresh_remains_actionable_after_restart() {
    for bound in [false, true] {
        let state = Arc::new(Panel::default());
        state.reject_reconcile_access.store(1, Ordering::SeqCst);
        if bound {
            state.reject_recovery.store(1, Ordering::SeqCst);
        } else {
            state.reject_refresh.store(1, Ordering::SeqCst);
        }
        let (api, server) = panel(state.clone()).await;
        let store = if bound {
            enrolled_store()
        } else {
            legacy_store()
        };
        let broker = AuthBroker::new(api.clone(), store.clone(), Arc::new(Stop)).unwrap();
        let source = broker.transition_source().await.unwrap();
        let frozen = FrozenReconcileRequest::new(reconcile_request(&source), &source).unwrap();
        assert!(matches!(
            broker.reconcile_transition(frozen.clone()).await,
            Err(BrokerError::RefreshRejected)
        ));
        drop(broker);

        let saved = store.load().unwrap().unwrap();
        let meta = saved.broker.as_ref().unwrap();
        assert!(meta.pending_request.is_none());
        assert_eq!(meta.transition_authorities.len(), 1);
        let broker = AuthBroker::new(api, store.clone(), Arc::new(Stop)).unwrap();
        broker.recover_pending_refresh().await.unwrap();
        assert!(matches!(
            broker.reconcile_transition(frozen).await,
            Err(BrokerError::RefreshRejected)
        ));
        assert_eq!(
            state.refresh_calls.load(Ordering::SeqCst),
            usize::from(!bound)
        );
        assert_eq!(
            state.reconcile_calls.load(Ordering::SeqCst),
            1 + usize::from(bound)
        );
        if bound {
            let requests = state.reconcile_bodies.lock().unwrap();
            assert_eq!(requests[0], requests[1]);
            let headers = state.headers.lock().unwrap();
            assert!(headers[1]["authorization"]
                .to_str()
                .unwrap()
                .starts_with("Refresh "));
        }
        assert_eq!(store.load().unwrap().unwrap(), saved);
        let (stamp, observation) = broker.observe_stamped().await.unwrap();
        assert_eq!(observation.state, BrokerAuthState::RecoveryRequired);
        assert!(observation.access.is_none());
        broker.logout_fenced(&stamp, || {}).await.unwrap();
        let receipt = broker.completed_runtime_logout().await.unwrap().unwrap();
        assert_eq!(receipt.source.identity, saved.confirmed_identity);
        assert_eq!(receipt.source.device_id, source.device_id());
        server.abort();
    }
}

#[tokio::test]
async fn interrupted_bound_refresh_recovers_with_the_same_ticket_after_restart() {
    let state = Arc::new(Panel::default());
    state.bound_refresh.store(1, Ordering::SeqCst);
    state.fail_refresh.store(1, Ordering::SeqCst);
    let (api, server) = panel(state.clone()).await;
    let store = enrolled_store();
    let broker = AuthBroker::new(api.clone(), store.clone(), Arc::new(Stop)).unwrap();
    let source = broker.transition_source().await.unwrap();
    let frozen = FrozenReconcileRequest::new(reconcile_request(&source), &source).unwrap();
    let ticket = stage_interrupted_bound_refresh(&store, &frozen);
    let before = store.load().unwrap().unwrap();
    assert!(broker.reconcile_transition(frozen.clone()).await.is_err());
    assert_eq!(store.load().unwrap().unwrap(), before);
    drop(broker);

    state.fail_refresh.store(0, Ordering::SeqCst);
    let broker = AuthBroker::new(api, store.clone(), Arc::new(Stop)).unwrap();
    assert_eq!(
        broker
            .reconcile_transition(frozen.clone())
            .await
            .unwrap()
            .state,
        RuntimeSwitchState::Clean
    );
    let auth = store.load().unwrap().unwrap();
    assert_eq!(auth.auth_epoch, before.auth_epoch);
    assert_eq!(auth.session_generation, Some(7));
    assert_eq!(auth.refresh_token.as_deref(), Some("refreshed-refresh"));
    let meta = auth.broker.unwrap();
    assert!(meta.pending_request.is_none());
    assert_eq!(
        meta.transition_authorities[0].resume_refresh_proof,
        "refreshed-refresh"
    );
    let requests = state.bound_recovery_bodies.lock().unwrap();
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0], requests[1]);
    assert_eq!(requests[0]["mode"], "recover_legacy_pending");
    assert_eq!(requests[0]["operation_id"], ticket.operation_id);
    assert_eq!(
        requests[0]["reconcile_operation_id"],
        frozen.request().operation_id
    );
    assert_eq!(state.refresh_calls.load(Ordering::SeqCst), 2);
    server.abort();
}

#[tokio::test]
async fn logout_fences_late_bound_transition_refresh_and_new_family_replay() {
    let state = Arc::new(Panel::default());
    state.bound_refresh.store(1, Ordering::SeqCst);
    state.hold_refresh.store(1, Ordering::SeqCst);
    let (api, server) = panel(state.clone()).await;
    let store = enrolled_store();
    let broker = Arc::new(AuthBroker::new(api, store.clone(), Arc::new(Stop)).unwrap());
    let source = broker.transition_source().await.unwrap();
    let frozen = FrozenReconcileRequest::new(reconcile_request(&source), &source).unwrap();
    stage_interrupted_bound_refresh(&store, &frozen);
    let pending = {
        let broker = broker.clone();
        let frozen = frozen.clone();
        tokio::spawn(async move { broker.reconcile_transition(frozen).await })
    };
    state.refresh_entered.notified().await;
    broker.logout().await.unwrap();
    let logged_out = store.load().unwrap().unwrap();
    state.refresh_release.notify_one();
    assert!(matches!(
        pending.await.unwrap(),
        Err(BrokerError::Cancelled)
    ));
    assert_eq!(store.load().unwrap().unwrap(), logged_out);
    assert!(broker.access_token(None).await.is_err());
    broker
        .login(
            &LoginRequest {
                login: "b".into(),
                password: "synthetic-password".into(),
                install_secret: "ignored".into(),
                device_name: "B".into(),
                platform: Platform::Macos,
                platform_version: None,
                architecture: "aarch64".into(),
                app_version: "0.2.16".into(),
            },
            &target(),
        )
        .await
        .unwrap();
    let new_family = store.load().unwrap().unwrap();
    assert!(broker.reconcile_transition(frozen).await.is_err());
    assert_eq!(store.load().unwrap().unwrap(), new_family);
    assert_eq!(new_family.access_token.as_deref(), Some("login-b-access"));
    assert_eq!(state.refresh_calls.load(Ordering::SeqCst), 1);
    server.abort();
}

#[tokio::test]
async fn uncertain_reconcile_replays_before_401_and_never_rotates_the_legacy_proof() {
    let state = Arc::new(Panel::default());
    state.fail_reconcile.store(1, Ordering::SeqCst);
    let (api, server) = panel(state.clone()).await;
    let store = legacy_store();
    let broker = AuthBroker::new(api.clone(), store.clone(), Arc::new(Stop)).unwrap();
    let source = broker.transition_source().await.unwrap();
    let frozen = FrozenReconcileRequest::new(reconcile_request(&source), &source).unwrap();
    assert!(broker.reconcile_transition(frozen.clone()).await.is_err());

    state.reject_reconcile_access.store(1, Ordering::SeqCst);
    drop(broker);
    let reopened = AuthBroker::new(api, store, Arc::new(Stop)).unwrap();
    assert_eq!(
        reopened.reconcile_transition(frozen).await.unwrap().state,
        RuntimeSwitchState::Clean
    );

    assert_eq!(state.reconcile_calls.load(Ordering::SeqCst), 3);
    assert_eq!(state.refresh_calls.load(Ordering::SeqCst), 0);
    let bodies = state.reconcile_bodies.lock().unwrap();
    assert_eq!(bodies[0], bodies[1]);
    server.abort();
}

#[tokio::test]
async fn newer_login_preserves_old_replay_authority_without_adopting_old_access() {
    let state = Arc::new(Panel::default());
    state.fail_reconcile.store(1, Ordering::SeqCst);
    let (api, server) = panel(state.clone()).await;
    let store = legacy_store();
    let broker = AuthBroker::new(api, store.clone(), Arc::new(Stop)).unwrap();
    let source = broker.transition_source().await.unwrap();
    let frozen = FrozenReconcileRequest::new(reconcile_request(&source), &source).unwrap();
    assert!(broker.reconcile_transition(frozen.clone()).await.is_err());
    broker.logout().await.unwrap();
    broker
        .login(
            &LoginRequest {
                login: "b".into(),
                password: "synthetic-password".into(),
                install_secret: "ignored".into(),
                device_name: "B".into(),
                platform: Platform::Macos,
                platform_version: None,
                architecture: "aarch64".into(),
                app_version: "0.2.16".into(),
            },
            &target(),
        )
        .await
        .unwrap();
    broker.reconcile_transition(frozen).await.unwrap();
    let saved = store.load().unwrap().unwrap();
    assert_eq!(saved.access_token.as_deref(), Some("login-b-access"));
    assert_eq!(
        saved.broker.as_ref().unwrap().transition_authorities.len(),
        1
    );
    assert!(saved.broker.unwrap().transition_authorities[0]
        .reconcile_receipt
        .is_some());
    server.abort();
}

#[tokio::test]
async fn authority_count_and_record_budget_reject_new_work_without_replacing_old_state() {
    let state = Arc::new(Panel::default());
    let (api, server) = panel(state.clone()).await;
    let store = legacy_store();
    let broker = AuthBroker::new(api, store.clone(), Arc::new(Stop)).unwrap();
    let source = broker.transition_source().await.unwrap();
    let first = FrozenReconcileRequest::new(reconcile_request(&source), &source).unwrap();
    broker.reconcile_transition(first).await.unwrap();
    let mut auth = store.load().unwrap().unwrap();
    auth.broker.as_mut().unwrap().transition_authorities[0].source_family =
        "historical-family".into();
    let template = auth.broker.as_ref().unwrap().transition_authorities[0].clone();
    for index in 2..=16 {
        let mut entry = template.clone();
        entry.reconcile_operation_id = format!("{index:08x}-1111-4111-8111-111111111111");
        entry.reconcile_receipt.as_mut().unwrap().operation_id =
            entry.reconcile_operation_id.clone();
        auth.broker
            .as_mut()
            .unwrap()
            .transition_authorities
            .push(entry);
    }
    store.save(&auth).unwrap();
    let before = serde_json::to_value(store.load().unwrap().unwrap()).unwrap();
    let mut next = reconcile_request(&source);
    next.operation_id = "22222222-2222-4222-8222-222222222222".into();
    let next = FrozenReconcileRequest::new(next, &source).unwrap();
    assert!(matches!(
        broker.reconcile_transition(next).await,
        Err(BrokerError::RecoveryRequired)
    ));
    assert_eq!(
        serde_json::to_value(store.load().unwrap().unwrap()).unwrap(),
        before
    );
    assert_eq!(state.reconcile_calls.load(Ordering::SeqCst), 1);
    server.abort();

    let state = Arc::new(Panel::default());
    let (api, server) = panel(state.clone()).await;
    let store = legacy_store();
    let broker = AuthBroker::new(api, store.clone(), Arc::new(Stop)).unwrap();
    let source = broker.transition_source().await.unwrap();
    let first = FrozenReconcileRequest::new(reconcile_request(&source), &source).unwrap();
    broker.reconcile_transition(first).await.unwrap();
    let mut auth = store.load().unwrap().unwrap();
    auth.broker.as_mut().unwrap().transition_authorities[0].source_family =
        "historical-family".into();
    let ids: Vec<String> = (0..1024)
        .map(|index| format!("{index:04}-{}", "x".repeat(250)))
        .collect();
    let authority = &mut auth.broker.as_mut().unwrap().transition_authorities[0];
    let receipt = authority.reconcile_receipt.as_mut().unwrap();
    receipt.retired_lease_ids = ids.clone();
    receipt.retired_session_ids = ids.clone();
    receipt.retired_operation_ids = ids;
    let mut second = authority.clone();
    second.reconcile_operation_id = "33333333-3333-4333-8333-333333333333".into();
    second.reconcile_receipt.as_mut().unwrap().operation_id = second.reconcile_operation_id.clone();
    auth.broker
        .as_mut()
        .unwrap()
        .transition_authorities
        .push(second);
    store.save(&auth).unwrap();
    let before = serde_json::to_value(store.load().unwrap().unwrap()).unwrap();
    let mut next = reconcile_request(&source);
    next.operation_id = "44444444-4444-4444-8444-444444444444".into();
    let next = FrozenReconcileRequest::new(next, &source).unwrap();
    assert!(matches!(
        broker.reconcile_transition(next).await,
        Err(BrokerError::Storage(_))
    ));
    assert_eq!(
        serde_json::to_value(store.load().unwrap().unwrap()).unwrap(),
        before
    );
    assert_eq!(state.reconcile_calls.load(Ordering::SeqCst), 1);
    server.abort();
}

#[tokio::test]
async fn persisted_fingerprint_scope_and_confirmed_device_are_mandatory_before_owner_calls() {
    let state = Arc::new(Panel::default());
    let (api, server) = panel(state.clone()).await;
    let store = legacy_store();
    let broker = AuthBroker::new(api, store.clone(), Arc::new(Stop)).unwrap();
    let source = broker.transition_source().await.unwrap();
    let request = reconcile_request(&source);
    assert!(FrozenReconcileRequest::from_persisted(
        request.clone(),
        source.device_id().into(),
        source.scope_fingerprint().into(),
        Some(&"c".repeat(64)),
    )
    .is_err());
    let wrong_scope = FrozenReconcileRequest::from_persisted(
        request.clone(),
        source.device_id().into(),
        "d".repeat(64),
        None,
    )
    .unwrap();
    assert!(matches!(
        broker.reconcile_transition(wrong_scope).await,
        Err(BrokerError::IdentityMismatch)
    ));
    assert_eq!(state.reconcile_calls.load(Ordering::SeqCst), 0);

    let frozen = FrozenReconcileRequest::new(request, &source).unwrap();
    assert!(!format!("{frozen:?}").contains("legacy-access"));
    broker.reconcile_transition(frozen).await.unwrap();
    let mut auth = store.load().unwrap().unwrap();
    auth.broker.as_mut().unwrap().confirmed_device_id = None;
    store.save(&auth).unwrap();
    assert!(matches!(
        broker
            .resume_transition(ResumeArguments {
                operation_id: "22222222-2222-4222-8222-222222222222".into(),
                reconcile_operation_id: "11111111-1111-4111-8111-111111111111".into(),
                decision: "apply".into(),
                target: target(),
                expected_session_generation: None,
            })
            .await,
        Err(BrokerError::IdentityMismatch)
    ));
    server.abort();
}

#[tokio::test]
async fn enrolled_source_snapshot_rejects_an_incompatible_pending_issuance() {
    let state = Arc::new(Panel::default());
    let (api, server) = panel(state).await;
    let store = legacy_store();
    let mut auth = store.load().unwrap().unwrap();
    let identity = target().identity(Some(7)).unwrap();
    auth.session_generation = Some(7);
    auth.confirmed_identity = Some(identity.clone());
    auth.broker.as_mut().unwrap().confirmed_device_id = Some("device-a".into());
    auth.broker.as_mut().unwrap().next_attempt = 1;
    auth.broker.as_mut().unwrap().pending_request = Some(BrokerRequestV1 {
        refresh: None,
        kind: BrokerRequestKind::Refresh,
        operation_id: "11111111-1111-4111-8111-111111111111".into(),
        attempt: 1,
        auth_epoch: 0,
        source_identity: Some(identity),
        source_device_id: Some("device-a".into()),
        prior_login_outcome_unknown: false,
        resume: None,
    });
    store.save(&auth).unwrap();
    let broker = AuthBroker::new(api, store, Arc::new(Stop)).unwrap();
    assert!(matches!(
        broker.transition_source().await,
        Err(BrokerError::RecoveryRequired)
    ));
    server.abort();
}

#[tokio::test]
async fn durable_cancellation_after_ticket_persistence_prevents_the_http_call() {
    let state = Arc::new(Panel::default());
    let (api, server) = panel(state.clone()).await;
    let gated = Arc::new(SaveGate::new(legacy_store()));
    let store: Arc<dyn AuthStore> = gated.clone();
    let broker = AuthBroker::new(api, store, Arc::new(Stop)).unwrap();
    gated.arm();
    assert!(matches!(
        broker.transition_source().await,
        Err(BrokerError::Cancelled)
    ));
    assert_eq!(state.bootstrap_calls.load(Ordering::SeqCst), 0);
    server.abort();
}

#[tokio::test]
async fn logout_archives_one_resume_ticket_and_new_login_cannot_adopt_its_late_result() {
    let state = Arc::new(Panel::default());
    let (api, server) = panel(state.clone()).await;
    let store = legacy_store();
    let broker = Arc::new(AuthBroker::new(api, store.clone(), Arc::new(Stop)).unwrap());
    let source = broker.transition_source().await.unwrap();
    broker
        .reconcile_transition(
            FrozenReconcileRequest::new(reconcile_request(&source), &source).unwrap(),
        )
        .await
        .unwrap();
    let args = ResumeArguments {
        operation_id: "22222222-2222-4222-8222-222222222222".into(),
        reconcile_operation_id: "11111111-1111-4111-8111-111111111111".into(),
        decision: "apply".into(),
        target: target(),
        expected_session_generation: None,
    };
    state.hold_resume.store(1, Ordering::SeqCst);
    let pending = {
        let broker = broker.clone();
        let args = args.clone();
        tokio::spawn(async move { broker.resume_transition(args).await })
    };
    state.resume_entered.notified().await;
    broker.logout().await.unwrap();
    state.resume_release.notify_one();
    assert!(matches!(
        pending.await.unwrap(),
        Err(BrokerError::Cancelled)
    ));
    state.hold_resume.store(0, Ordering::SeqCst);
    broker
        .login(
            &LoginRequest {
                login: "b".into(),
                password: "synthetic-password".into(),
                install_secret: "ignored".into(),
                device_name: "B".into(),
                platform: Platform::Macos,
                platform_version: None,
                architecture: "aarch64".into(),
                app_version: "0.2.16".into(),
            },
            &target(),
        )
        .await
        .unwrap();
    let historical = broker.resume_transition(args).await.unwrap();
    assert!(historical.current_access().is_none());
    let saved = store.load().unwrap().unwrap();
    assert_eq!(saved.access_token.as_deref(), Some("login-b-access"));
    assert!(saved.broker.unwrap().transition_authorities[0]
        .resume_evidence
        .is_some());
    server.abort();
}

fn reconcile_request(
    source: &nelomai_client_container::TransitionSourceSnapshot,
) -> RuntimeSwitchReconcileRequest {
    RuntimeSwitchReconcileRequest {
        operation_id: "11111111-1111-4111-8111-111111111111".into(),
        source_identity: source.identity().cloned(),
        target_identity: target(),
        expected_session_generation: source.expected_session_generation(),
        cleanup_contract_version: 1,
        lease_ids: vec!["lease-a".into()],
        redundant_session_ids: vec!["session-a".into()],
        client_operation_ids: vec!["operation-a".into()],
    }
}

fn insert_reconcile_authority(
    store: &Arc<dyn AuthStore>,
    frozen: &FrozenReconcileRequest,
    dispatch_state: TransitionDispatchStateV1,
) {
    let mut auth = store.load().unwrap().unwrap();
    let meta = auth.broker.as_ref().unwrap();
    let authority = TransitionAuthorityV1 {
        schema_version: 1,
        reconcile_operation_id: frozen.request().operation_id.clone(),
        request_fingerprint: frozen.request_fingerprint().into(),
        source_auth_epoch: auth.auth_epoch,
        source_family: meta.family.clone(),
        source_identity: auth.confirmed_identity.clone(),
        source_device_id: frozen.source_device_id().into(),
        source_scope_fingerprint: frozen.source_scope_fingerprint().into(),
        expected_session_generation: auth.session_generation,
        target_identity: frozen.request().target_identity.identity(None).unwrap(),
        cleanup_contract_version: frozen.request().cleanup_contract_version,
        cleanup_access_proof: auth.access_token.clone().unwrap(),
        resume_refresh_proof: auth.refresh_token.clone().unwrap(),
        legacy_refresh_completed: false,
        superseded_by: None,
        dispatch_state,
        reconcile_receipt: None,
        resume_ticket: None,
        resume_evidence: None,
    };
    auth.broker
        .as_mut()
        .unwrap()
        .transition_authorities
        .push(authority);
    store.save(&auth).unwrap();
}

#[tokio::test]
async fn durable_captured_and_invalid_access_states_resume_the_one_eligible_legacy_refresh() {
    for dispatch_state in [
        TransitionDispatchStateV1::Captured,
        TransitionDispatchStateV1::InvalidAccessRejected,
    ] {
        let state = Arc::new(Panel::default());
        if dispatch_state == TransitionDispatchStateV1::Captured {
            state.reject_reconcile_access.store(1, Ordering::SeqCst);
        }
        let (api, server) = panel(state.clone()).await;
        let store = legacy_store();
        let broker = AuthBroker::new(api.clone(), store.clone(), Arc::new(Stop)).unwrap();
        let source = broker.transition_source().await.unwrap();
        let frozen = FrozenReconcileRequest::new(reconcile_request(&source), &source).unwrap();
        insert_reconcile_authority(&store, &frozen, dispatch_state);
        drop(broker);

        let reopened = AuthBroker::new(api, store, Arc::new(Stop)).unwrap();
        assert_eq!(
            reopened.reconcile_transition(frozen).await.unwrap().state,
            RuntimeSwitchState::Clean
        );
        assert_eq!(state.refresh_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            state.reconcile_calls.load(Ordering::SeqCst),
            if dispatch_state == TransitionDispatchStateV1::Captured {
                2
            } else {
                1
            }
        );
        server.abort();
    }
}

#[tokio::test]
async fn unknown_transition_legacy_refresh_never_resends_the_rejected_bearer() {
    let state = Arc::new(Panel::default());
    state.reject_reconcile_access.store(1, Ordering::SeqCst);
    state.fail_refresh.store(1, Ordering::SeqCst);
    let (api, server) = panel(state.clone()).await;
    let store = legacy_store();
    let broker = AuthBroker::new(api.clone(), store.clone(), Arc::new(Stop)).unwrap();
    let source = broker.transition_source().await.unwrap();
    let frozen = FrozenReconcileRequest::new(reconcile_request(&source), &source).unwrap();
    assert!(broker.reconcile_transition(frozen.clone()).await.is_err());
    assert_eq!(state.reconcile_calls.load(Ordering::SeqCst), 1);
    assert_eq!(state.refresh_calls.load(Ordering::SeqCst), 1);
    drop(broker);

    let reopened = AuthBroker::new(api, store, Arc::new(Stop)).unwrap();
    assert!(matches!(
        reopened.recover_pending_refresh().await,
        Err(BrokerError::AuthenticationOutcomeUnknown)
    ));
    assert!(matches!(
        reopened.reconcile_transition(frozen).await,
        Err(BrokerError::RecoveryRequired)
    ));
    assert_eq!(state.reconcile_calls.load(Ordering::SeqCst), 1);
    assert_eq!(state.refresh_calls.load(Ordering::SeqCst), 1);
    server.abort();
}

#[tokio::test]
async fn migrated_owner_bootstraps_reconciles_and_resumes_without_exposing_legacy_access() {
    let state = Arc::new(Panel::default());
    let (api, server) = panel(state.clone()).await;
    let store = legacy_store();
    let broker = AuthBroker::new(api, store.clone(), Arc::new(Stop)).unwrap();

    let source = broker.transition_source().await.unwrap();
    assert!(source.identity().is_none());
    assert_eq!(source.device_id(), "device-a");
    let request = FrozenReconcileRequest::new(reconcile_request(&source), &source).unwrap();
    let receipt = broker.reconcile_transition(request).await.unwrap();
    assert_eq!(receipt.state, RuntimeSwitchState::Clean);
    let resume = ResumeArguments {
        operation_id: "22222222-2222-4222-8222-222222222222".into(),
        reconcile_operation_id: "11111111-1111-4111-8111-111111111111".into(),
        decision: "apply".into(),
        target: target(),
        expected_session_generation: None,
    };
    let resumed = broker.resume_transition(resume.clone()).await.unwrap();
    assert_eq!(
        resumed
            .current_access()
            .unwrap()
            .identity()
            .session_generation,
        Some(1)
    );
    assert!(broker
        .resume_transition(resume.clone())
        .await
        .unwrap()
        .current_access()
        .is_some());
    let saved = store.load().unwrap().unwrap();
    assert_eq!(
        saved.broker.as_ref().unwrap().transition_authorities.len(),
        1
    );
    assert_eq!(state.bootstrap_calls.load(Ordering::SeqCst), 1);
    assert_eq!(state.refresh_calls.load(Ordering::SeqCst), 0);
    for headers in state.headers.lock().unwrap().iter() {
        assert!(!headers
            .keys()
            .any(|name| name.as_str().starts_with("x-nelomai-")));
    }
    broker.logout().await.unwrap();
    broker
        .login(
            &LoginRequest {
                login: "b".into(),
                password: "synthetic-password".into(),
                install_secret: "ignored".into(),
                device_name: "B".into(),
                platform: Platform::Macos,
                platform_version: None,
                architecture: "aarch64".into(),
                app_version: "0.2.16".into(),
            },
            &target(),
        )
        .await
        .unwrap();
    let historical = broker.resume_transition(resume).await.unwrap();
    assert!(historical.current_access().is_none());
    assert_eq!(
        store.load().unwrap().unwrap().access_token.as_deref(),
        Some("login-b-access")
    );
    server.abort();
}

#[tokio::test]
async fn coordinator_runs_the_real_broker_flow_and_recovery_stays_complete() {
    let state = Arc::new(Panel::default());
    let (api, server) = panel(state.clone()).await;
    let store = legacy_store();
    let broker = Arc::new(AuthBroker::new(api, store, Arc::new(Stop)).unwrap());
    let root = tempfile::tempdir().unwrap();
    let owner = Arc::new(ContainerOwnerLock::try_acquire(root.path()).unwrap());
    std::fs::create_dir_all(root.path().join("common")).unwrap();
    std::fs::write(
        root.path().join("common/runtime-selection-v1.json"),
        SlotSelectionV1 {
            container_version: "0.2.16".into(),
            selected_slot: RuntimeSlot::Latest,
            pending_slot: None,
        }
        .to_persisted_bytes()
        .unwrap(),
    )
    .unwrap();
    let control = Arc::new(SwitchControl::default());
    control.race_writer.store(1, Ordering::SeqCst);
    let coordinator = SwitchCoordinator::open(owner, manifest())
        .unwrap()
        .attach(broker, control.clone());

    assert_eq!(
        coordinator.request(RuntimeSlot::Latest).await.unwrap(),
        SwitchProgress::Ready
    );
    assert_eq!(
        coordinator.snapshot().unwrap().unwrap().phase(),
        SwitchPhase::Complete
    );
    assert_eq!(coordinator.recover().await.unwrap(), SwitchProgress::Ready);
    assert_eq!(control.handoffs.load(Ordering::SeqCst), 1);
    assert_eq!(control.stops.load(Ordering::SeqCst), 1);
    assert_eq!(control.completions.load(Ordering::SeqCst), 1);
    for _ in 0..10 {
        if control.writer_acquired.load(Ordering::SeqCst) == 1 {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(control.writer_acquired.load(Ordering::SeqCst), 1);
    assert_eq!(state.reconcile_calls.load(Ordering::SeqCst), 1);
    server.abort();
}

#[tokio::test]
async fn updated_runtime_recovers_source_refresh_before_any_cleanup_or_admission() {
    let state = Arc::new(Panel::default());
    state.bound_refresh.store(1, Ordering::SeqCst);
    state.fail_refresh.store(1, Ordering::SeqCst);
    let (api, server) = panel(state.clone()).await;
    let store = enrolled_store();
    let mut auth = store.load().unwrap().unwrap();
    let meta = auth.broker.as_mut().unwrap();
    meta.next_attempt = 1;
    meta.pending_request = Some(BrokerRequestV1 {
        kind: BrokerRequestKind::Refresh,
        operation_id: uuid::Uuid::new_v4().to_string(),
        attempt: 1,
        auth_epoch: auth.auth_epoch,
        source_identity: auth.confirmed_identity.clone(),
        source_device_id: meta.confirmed_device_id.clone(),
        prior_login_outcome_unknown: false,
        resume: None,
        refresh: None,
    });
    store.save(&auth).unwrap();
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(root.path().join("common")).unwrap();
    std::fs::write(
        root.path().join("common/runtime-selection-v1.json"),
        SlotSelectionV1 {
            container_version: "0.2.17".into(),
            selected_slot: RuntimeSlot::Latest,
            pending_slot: None,
        }
        .to_persisted_bytes()
        .unwrap(),
    )
    .unwrap();
    let owner = Arc::new(ContainerOwnerLock::try_acquire(root.path()).unwrap());
    let control = Arc::new(SwitchControl::default());
    let broker = Arc::new(AuthBroker::new(api.clone(), store.clone(), Arc::new(Stop)).unwrap());
    let coordinator = SwitchCoordinator::open(owner.clone(), manifest_for("0.2.17", "0.2.17"))
        .unwrap()
        .attach(broker, control.clone())
        .require_initial_transition(RuntimeSlot::Latest);
    assert!(coordinator.recover_refresh_before_start().await.is_err());
    assert!(coordinator.before_tunnel_start().await.is_err());
    assert_eq!(control.handoffs.load(Ordering::SeqCst), 0);
    assert_eq!(control.stops.load(Ordering::SeqCst), 0);
    assert_eq!(state.reconcile_calls.load(Ordering::SeqCst), 0);
    drop(coordinator);
    state.fail_refresh.store(0, Ordering::SeqCst);
    let broker = Arc::new(AuthBroker::new(api.clone(), store.clone(), Arc::new(Stop)).unwrap());
    let coordinator = SwitchCoordinator::open(owner, manifest_for("0.2.17", "0.2.17"))
        .unwrap()
        .attach(broker, control.clone())
        .require_initial_transition(RuntimeSlot::Latest);
    coordinator.recover_refresh_before_start().await.unwrap();
    assert_eq!(
        store.load().unwrap().unwrap().confirmed_identity,
        auth.confirmed_identity
    );
    assert_eq!(control.handoffs.load(Ordering::SeqCst), 0);
    coordinator.before_tunnel_start().await.unwrap();
    let mut current = store.load().unwrap().unwrap();
    assert_eq!(
        current
            .confirmed_identity
            .as_ref()
            .unwrap()
            .container_version,
        "0.2.17"
    );
    assert_eq!(control.completions.load(Ordering::SeqCst), 1);
    assert_eq!(state.reconcile_calls.load(Ordering::SeqCst), 1);
    let journal_path = root.path().join("common/runtime-switch-v1.json");
    let journal_before = std::fs::read(&journal_path).unwrap();
    let authorities_before = current
        .broker
        .as_ref()
        .unwrap()
        .transition_authorities
        .clone();
    let meta = current.broker.as_mut().unwrap();
    meta.next_attempt += 1;
    meta.pending_request = Some(BrokerRequestV1 {
        kind: BrokerRequestKind::Refresh,
        operation_id: uuid::Uuid::new_v4().to_string(),
        attempt: meta.next_attempt,
        auth_epoch: current.auth_epoch,
        source_identity: current.confirmed_identity.clone(),
        source_device_id: meta.confirmed_device_id.clone(),
        prior_login_outcome_unknown: false,
        resume: None,
        refresh: None,
    });
    store.save(&current).unwrap();
    drop(coordinator);
    let owner = Arc::new(ContainerOwnerLock::try_acquire(root.path()).unwrap());
    let broker = Arc::new(AuthBroker::new(api, store.clone(), Arc::new(Stop)).unwrap());
    let restarted = SwitchCoordinator::open(owner, manifest_for("0.2.17", "0.2.17"))
        .unwrap()
        .attach(broker, control.clone())
        .require_initial_transition(RuntimeSlot::Latest);
    restarted.recover_refresh_before_start().await.unwrap();
    restarted.before_tunnel_start().await.unwrap();
    assert_eq!(std::fs::read(journal_path).unwrap(), journal_before);
    assert_eq!(
        store
            .load()
            .unwrap()
            .unwrap()
            .broker
            .unwrap()
            .transition_authorities,
        authorities_before
    );
    assert_eq!(
        control.completions.load(Ordering::SeqCst),
        1,
        "completed transition must not be repeated"
    );
    server.abort();
}

#[tokio::test]
async fn actual_record_control_clears_the_frozen_source_and_binds_only_resumed_scope() {
    let state = Arc::new(Panel::default());
    let (api, server) = panel(state).await;
    let store = legacy_store();
    let tunnel = Arc::new(SwitchTunnel::default());
    let local = CoreLocalStop::new(tunnel.clone());
    let broker = Arc::new(AuthBroker::new(api, store, local.clone()).unwrap());
    let root = tempfile::tempdir().unwrap();
    let paths = RuntimePaths::new(root.path(), RuntimeSlot::Latest, "0.2.16").unwrap();
    let backend = ProtectedRuntimeStore::new(Record::default(), paths);
    let mut legacy = StoredAuth::new_install();
    legacy.saved_connection = Some(StoredConnection {
        lease_id: "lease-a".into(),
        pool_id: None,
        layer: nelomai_contracts::Layer::Stray,
        tic_connection_mode: nelomai_contracts::TicConnectionMode::Dynamic,
        route_mode: nelomai_contracts::RouteMode::Standalone,
        egress_mode: nelomai_contracts::EgressMode::Ipv4,
        probe_url: None,
        kind: StoredConnectionKind::Fixed,
        configuration: "PrivateKey = synthetic-not-exported".into(),
        valid_until_unix: None,
    });
    backend
        .save(&RuntimeStateV1::import_legacy(
            &legacy,
            StoredSplitTunnelState::default(),
            backend.paths(),
        ))
        .unwrap();
    let record_owner = RuntimeRecordOwner::new(backend);
    let control = Arc::new(RuntimeRecordSwitchControl::new(
        record_owner.clone(),
        Vec::new(),
        local,
        Arc::new(UnavailableRuntimeForceStop),
    ));
    let owner = Arc::new(ContainerOwnerLock::try_acquire(root.path()).unwrap());
    std::fs::create_dir_all(root.path().join("common")).unwrap();
    std::fs::write(
        root.path().join("common/runtime-selection-v1.json"),
        SlotSelectionV1 {
            container_version: "0.2.16".into(),
            selected_slot: RuntimeSlot::Latest,
            pending_slot: None,
        }
        .to_persisted_bytes()
        .unwrap(),
    )
    .unwrap();
    let coordinator = SwitchCoordinator::open(owner, manifest())
        .unwrap()
        .attach(broker, control);

    assert_eq!(
        coordinator.request(RuntimeSlot::Latest).await.unwrap(),
        SwitchProgress::Ready
    );
    let completed = record_owner.cleanup_snapshot().unwrap();
    assert!(!completed.cleanup_only);
    assert!(completed.lease_ids.is_empty());
    assert!(completed.operations.is_empty());
    assert_eq!(
        completed
            .auth_scope
            .as_ref()
            .unwrap()
            .identity
            .session_generation,
        Some(1)
    );
    assert_eq!(tunnel.0.load(Ordering::SeqCst), 1);
    server.abort();
}

fn write_test_selection(root: &std::path::Path, version: &str) {
    std::fs::create_dir_all(root.join("common")).unwrap();
    std::fs::write(
        root.join("common/runtime-selection-v1.json"),
        SlotSelectionV1 {
            container_version: version.into(),
            selected_slot: RuntimeSlot::Latest,
            pending_slot: None,
        }
        .to_persisted_bytes()
        .unwrap(),
    )
    .unwrap();
}

#[derive(Default)]
struct StartupRecords {
    records: Mutex<std::collections::HashMap<String, Record>>,
    legacy: Mutex<Option<StoredAuth>>,
}
impl nelomai_client_storage::SecretStore for StartupRecords {
    fn load(&self) -> Result<Option<StoredAuth>, StorageError> {
        Ok(self.legacy.lock().unwrap().clone())
    }
    fn save(&self, value: &StoredAuth) -> Result<(), StorageError> {
        *self.legacy.lock().unwrap() = Some(value.clone());
        Ok(())
    }
    fn delete(&self) -> Result<(), StorageError> {
        panic!("startup must retain install identity")
    }
}
impl nelomai_client_storage::ProtectedRecordFactory for StartupRecords {
    type Record = Record;
    fn record(&self, namespace: &str) -> Record {
        self.records
            .lock()
            .unwrap()
            .entry(namespace.into())
            .or_default()
            .clone()
    }
    fn legacy(&self) -> &dyn nelomai_client_storage::SecretStore {
        self
    }
}

#[tokio::test]
async fn completed_enrollment_does_not_mask_admission_of_a_new_namespace() {
    use nelomai_client_storage::{prepare_runtime_storage, ProtectedRecordFactory};
    let state = Arc::new(Panel::default());
    let (api, server) = panel(state.clone()).await;
    let local = CoreLocalStop::new(Arc::new(SwitchTunnel::default()));
    let root = tempfile::tempdir().unwrap();
    let owner = Arc::new(ContainerOwnerLock::try_acquire(root.path()).unwrap());
    write_test_selection(root.path(), "0.2.16");
    let records = StartupRecords::default();
    let mut legacy = StoredAuth::new_install();
    legacy.access_token = Some("legacy-access".into());
    legacy.refresh_token = Some("legacy-refresh".into());
    records.legacy().save(&legacy).unwrap();
    let old_storage =
        prepare_runtime_storage(&owner, &manifest(), RuntimeSlot::Latest, &records).unwrap();
    let install_secret = old_storage.auth.load().unwrap().unwrap().install_secret;
    let store = Arc::new(old_storage.auth);
    let broker = Arc::new(AuthBroker::new(api, store.clone(), local.clone()).unwrap());
    let old_record = RuntimeRecordOwner::new(old_storage.runtime);
    let old = SwitchCoordinator::open(owner.clone(), manifest())
        .unwrap()
        .attach(
            broker.clone(),
            Arc::new(RuntimeRecordSwitchControl::new(
                old_record.clone(),
                vec![],
                local.clone(),
                Arc::new(UnavailableRuntimeForceStop),
            )),
        )
        .require_initial_transition(RuntimeSlot::Latest);
    old.before_tunnel_start().await.unwrap();
    assert!(!old_record.cleanup_snapshot().unwrap().cleanup_only);
    let _quiescence = local.runtime_writer_gates().quiesce().await;
    assert_eq!(
        nelomai_client_storage::acknowledge_migration_bootstrap(
            &nelomai_client_storage::LegacyMigrationSource::new(
                records.legacy(),
                &nelomai_client_storage::FileSplitTunnelStore::new(root.path())
            ),
            store.as_ref(),
            &old_record.operational(),
            &nelomai_client_storage::FileMigrationJournal::new(
                root.path().join("common/auth-migration-v1.json")
            ),
        )
        .unwrap(),
        nelomai_client_storage::MigrationOutcome::Complete
    );
    drop(_quiescence);
    let old_operation =
        serde_json::to_value(old.snapshot().unwrap().unwrap()).unwrap()["operation_id"].clone();
    drop(old);
    write_test_selection(root.path(), "0.2.17");
    let updated_manifest = manifest_for("0.2.17", "0.2.17");
    let new_storage =
        prepare_runtime_storage(&owner, &updated_manifest, RuntimeSlot::Latest, &records).unwrap();
    assert_eq!(
        new_storage.auth.load().unwrap().unwrap().install_secret,
        install_secret
    );
    assert_eq!(new_storage.retained.len(), 1);
    let new_record = RuntimeRecordOwner::new(new_storage.runtime);
    let updated = SwitchCoordinator::open(owner, manifest_for("0.2.17", "0.2.17"))
        .unwrap()
        .attach(
            broker,
            Arc::new(RuntimeRecordSwitchControl::new(
                new_record.clone(),
                vec![old_record],
                local,
                Arc::new(UnavailableRuntimeForceStop),
            )),
        )
        .require_initial_transition(RuntimeSlot::Latest);
    updated.before_tunnel_start().await.unwrap();
    let admitted = new_record.cleanup_snapshot().unwrap();
    assert!(
        !admitted.cleanup_only,
        "completed predecessor cannot admit the new namespace"
    );
    assert_eq!(
        admitted.auth_scope.unwrap().identity.runtime_version,
        "0.2.17"
    );
    assert_ne!(
        serde_json::to_value(updated.snapshot().unwrap().unwrap()).unwrap()["operation_id"],
        old_operation
    );
    updated.before_tunnel_start().await.unwrap();
    assert_eq!(state.reconcile_calls.load(Ordering::SeqCst), 2);
    assert_eq!(state.resume_calls.load(Ordering::SeqCst), 2);
    assert_eq!(state.supersede_calls.load(Ordering::SeqCst), 0);
    server.abort();
}

#[tokio::test]
async fn satisfied_initial_admission_does_not_override_a_later_explicit_slot_switch() {
    let state = Arc::new(Panel::default());
    let (api, server) = panel(state.clone()).await;
    let broker = Arc::new(AuthBroker::new(api, legacy_store(), Arc::new(Stop)).unwrap());
    let root = tempfile::tempdir().unwrap();
    let owner = Arc::new(ContainerOwnerLock::try_acquire(root.path()).unwrap());
    write_test_selection(root.path(), "0.2.16");
    let manifest = manifest_with_optional_stable("0.2.16", "0.2.16", true);
    let active =
        RuntimeTarget::from_identity(&manifest.identity(RuntimeSlot::Latest, None).unwrap());
    let coordinator = SwitchCoordinator::open(owner, manifest)
        .unwrap()
        .attach(broker, Arc::new(SwitchControl::default()))
        .require_initial_transition(RuntimeSlot::Latest);
    coordinator.before_tunnel_start().await.unwrap();
    state.return_retry.store(1, Ordering::SeqCst);
    assert!(matches!(
        coordinator.request(RuntimeSlot::Stable).await.unwrap(),
        SwitchProgress::Pending { .. }
    ));
    let status = coordinator.status_for(&active).unwrap();
    assert_eq!(status.container_version, "0.2.16");
    assert_eq!(status.active_slot, RuntimeSlot::Latest);
    assert_eq!(status.selected_slot, RuntimeSlot::Latest);
    assert_eq!(status.pending_slot, Some(RuntimeSlot::Stable));
    assert_eq!(status.latest_version, "0.2.16");
    assert_eq!(status.stable_version.as_deref(), Some("0.2.15"));
    assert_eq!(status.runtime_contract_version, 1);
    assert!(status.manifest_verified);
    assert!(status.stable_available);
    assert!(status.switch_id.is_some());
    assert_eq!(status.phase, Some(SwitchPhase::ServerReconciling));
    assert_eq!(status.engine_role, CleanupEngineRoleV1::Primary);
    assert!(status.restart_required());
    assert!(coordinator.before_tunnel_start_for(&active).await.is_err());
    tokio::time::sleep(std::time::Duration::from_millis(1_100)).await;
    assert_eq!(
        coordinator.cancel_pending_for(&active).await.unwrap(),
        SwitchProgress::Ready,
    );
    let cancelled = coordinator.status_for(&active).unwrap();
    assert_eq!(cancelled.selected_slot, RuntimeSlot::Latest);
    assert_eq!(cancelled.pending_slot, None);
    assert!(!cancelled.restart_required());
    coordinator.before_tunnel_start_for(&active).await.unwrap();
    assert_eq!(state.reconcile_calls.load(Ordering::SeqCst), 3);
    assert_eq!(state.resume_calls.load(Ordering::SeqCst), 2);
    server.abort();
}

#[tokio::test]
async fn completed_switch_returns_to_active_slot_through_a_fresh_reverse_authority() {
    let state = Arc::new(Panel::default());
    let (api, server) = panel(state.clone()).await;
    let broker = Arc::new(AuthBroker::new(api, legacy_store(), Arc::new(Stop)).unwrap());
    let root = tempfile::tempdir().unwrap();
    let owner = Arc::new(ContainerOwnerLock::try_acquire(root.path()).unwrap());
    write_test_selection(root.path(), "0.2.16");
    let manifest = manifest_with_optional_stable("0.2.16", "0.2.16", true);
    let active =
        RuntimeTarget::from_identity(&manifest.identity(RuntimeSlot::Latest, None).unwrap());
    let coordinator = SwitchCoordinator::open(owner, manifest)
        .unwrap()
        .attach(broker.clone(), Arc::new(SwitchControl::default()))
        .require_initial_transition(RuntimeSlot::Latest);
    coordinator.before_tunnel_start().await.unwrap();
    assert!(coordinator.request(RuntimeSlot::Stable).await.is_err());
    // Compatibility with an Apply already issued by the previous client: this
    // explicit broker call seeds real protected completion evidence. The live
    // coordinator itself must never issue this new cross-slot Apply.
    let prepared = serde_json::to_value(coordinator.snapshot().unwrap().unwrap()).unwrap();
    broker
        .resume_transition(ResumeArguments {
            operation_id: prepared["resume_operation_id"].as_str().unwrap().into(),
            reconcile_operation_id: prepared["operation_id"].as_str().unwrap().into(),
            decision: "apply".into(),
            target: serde_json::from_value(prepared["target_identity"].clone()).unwrap(),
            expected_session_generation: prepared["expected_session_generation"].as_u64(),
        })
        .await
        .unwrap();
    assert_eq!(coordinator.recover().await.unwrap(), SwitchProgress::Ready);
    let applied = coordinator.status_for(&active).unwrap();
    let applied_operation = applied.switch_id.clone().unwrap();
    assert_eq!(applied.phase, Some(SwitchPhase::Complete));
    assert_eq!(applied.selected_slot, RuntimeSlot::Stable);
    assert!(applied.restart_required());

    assert_eq!(
        coordinator.cancel_pending_for(&active).await.unwrap(),
        SwitchProgress::Ready,
    );
    let reversed = coordinator.status_for(&active).unwrap();
    assert_eq!(reversed.phase, Some(SwitchPhase::Complete));
    assert_eq!(reversed.selected_slot, RuntimeSlot::Latest);
    assert_ne!(
        reversed.switch_id.as_deref(),
        Some(applied_operation.as_str())
    );
    assert!(!reversed.restart_required());
    coordinator.before_tunnel_start_for(&active).await.unwrap();
    assert_eq!(state.reconcile_calls.load(Ordering::SeqCst), 3);
    assert_eq!(state.resume_calls.load(Ordering::SeqCst), 3);
    server.abort();
}

#[tokio::test]
async fn cancel_replays_dispatched_apply_before_fresh_reverse_without_rewriting_ticket() {
    let state = Arc::new(Panel::default());
    let (api, server) = panel(state.clone()).await;
    let broker = Arc::new(AuthBroker::new(api, legacy_store(), Arc::new(Stop)).unwrap());
    let root = tempfile::tempdir().unwrap();
    let owner = Arc::new(ContainerOwnerLock::try_acquire(root.path()).unwrap());
    write_test_selection(root.path(), "0.2.16");
    let manifest = manifest_with_optional_stable("0.2.16", "0.2.16", true);
    let active =
        RuntimeTarget::from_identity(&manifest.identity(RuntimeSlot::Latest, None).unwrap());
    let coordinator = SwitchCoordinator::open(owner, manifest)
        .unwrap()
        .attach(broker.clone(), Arc::new(SwitchControl::default()))
        .require_initial_transition(RuntimeSlot::Latest);
    coordinator.before_tunnel_start().await.unwrap();
    assert!(coordinator.request(RuntimeSlot::Stable).await.is_err());
    let prepared = serde_json::to_value(coordinator.snapshot().unwrap().unwrap()).unwrap();
    let args = ResumeArguments {
        operation_id: prepared["resume_operation_id"].as_str().unwrap().into(),
        reconcile_operation_id: prepared["operation_id"].as_str().unwrap().into(),
        decision: "apply".into(),
        target: serde_json::from_value(prepared["target_identity"].clone()).unwrap(),
        expected_session_generation: prepared["expected_session_generation"].as_u64(),
    };
    // Explicit previous-client dispatch: abort only after real HTTP entered,
    // leaving the actual broker's durable unknown ticket, not a journal UUID.
    state.hold_resume.store(1, Ordering::SeqCst);
    let task = {
        let broker = broker.clone();
        tokio::spawn(async move { broker.resume_transition(args).await })
    };
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        while state.resume_calls.load(Ordering::SeqCst) != 2 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("previous-client request reached real HTTP");
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    state.hold_resume.store(0, Ordering::SeqCst);
    state.resume_release.notify_one();
    assert_eq!(
        coordinator.cancel_pending_for(&active).await.unwrap(),
        SwitchProgress::Ready
    );
    let status = coordinator.status_for(&active).unwrap();
    assert_eq!(status.selected_slot, RuntimeSlot::Latest);
    assert!(!status.restart_required());
    assert_eq!(state.resume_calls.load(Ordering::SeqCst), 4);
    assert_eq!(state.supersede_calls.load(Ordering::SeqCst), 0);
    assert_eq!(state.reconcile_calls.load(Ordering::SeqCst), 3);
    assert_eq!(
        broker
            .access_token(None)
            .await
            .unwrap()
            .identity()
            .session_generation,
        Some(3)
    );
    server.abort();
}

#[tokio::test]
async fn restart_can_recover_an_auth_resuming_switch_after_local_stop_is_durable() {
    let state = Arc::new(Panel::default());
    let (api, server) = panel(state).await;
    let broker = Arc::new(AuthBroker::new(api, legacy_store(), Arc::new(Stop)).unwrap());
    let root = tempfile::tempdir().unwrap();
    let owner = Arc::new(ContainerOwnerLock::try_acquire(root.path()).unwrap());
    write_test_selection(root.path(), "0.2.16");
    let manifest = manifest_with_optional_stable("0.2.16", "0.2.16", true);
    let active =
        RuntimeTarget::from_identity(&manifest.identity(RuntimeSlot::Latest, None).unwrap());
    let control = Arc::new(SwitchControl::default());
    let coordinator = SwitchCoordinator::open(owner, manifest)
        .unwrap()
        .attach(broker, control.clone())
        .require_initial_transition(RuntimeSlot::Latest);
    coordinator.before_tunnel_start().await.unwrap();
    control.reject_completion.store(1, Ordering::SeqCst);

    assert!(coordinator.request(RuntimeSlot::Stable).await.is_err());
    assert_eq!(
        coordinator.status_for(&active).unwrap().phase,
        Some(SwitchPhase::AuthResuming),
    );
    let restart = coordinator.prepare_runtime_restart(&active).await.unwrap();
    assert_eq!(restart.selected_slot, RuntimeSlot::Stable);
    assert_eq!(restart.pending_slot, None);
    assert_eq!(restart.phase, Some(SwitchPhase::AuthResuming));
    assert!(restart.local_stop_confirmed());
    assert_eq!(control.stops.load(Ordering::SeqCst), 2);
    server.abort();
}

#[cfg(target_os = "macos")]
#[tokio::test]
async fn admission_restart_is_once_per_applied_switch_in_both_directions() {
    let state = Arc::new(Panel::default());
    let (api, server) = panel(state.clone()).await;
    let store = enrolled_store();
    let root = tempfile::tempdir().unwrap();
    write_test_selection(root.path(), "0.2.16");
    let control = Arc::new(SwitchControl::default());
    let manifest = manifest_with_optional_stable("0.2.16", "0.2.16", true);
    let active_stable =
        RuntimeTarget::from_identity(&manifest.identity(RuntimeSlot::Stable, None).unwrap());
    let reopen = || {
        let owner = Arc::new(ContainerOwnerLock::try_acquire(root.path()).unwrap());
        let broker = Arc::new(AuthBroker::new(api.clone(), store.clone(), Arc::new(Stop)).unwrap());
        SwitchCoordinator::open(owner, manifest.clone())
            .unwrap()
            .attach(broker, control.clone())
    };
    let unexpected = || -> std::io::Result<()> { panic!("restart not authorized") };
    let latest = reopen();
    assert!(latest.request(RuntimeSlot::Stable).await.is_err());
    latest.prepare_runtime_restart(&target()).await.unwrap();
    assert!(latest
        .claim_admission_restart(true, unexpected)
        .unwrap()
        .is_none());
    drop(latest);

    let stable = reopen();
    assert!(
        stable
            .claim_admission_restart(true, unexpected)
            .unwrap()
            .is_none(),
        "no protected resume yet"
    );
    control.hold_completion.store(1, Ordering::SeqCst);
    {
        let recovery = stable.recover();
        tokio::pin!(recovery);
        tokio::select! {
            _ = control.completion_entered.notified() => {},
            _ = &mut recovery => panic!("cleanup must be held"),
            _ = tokio::time::sleep(std::time::Duration::from_secs(2)) => panic!("cleanup not reached"),
        }
        assert!(
            stable
                .claim_admission_restart(true, unexpected)
                .unwrap()
                .is_none(),
            "busy switch"
        );
        // Interrupt admission after protected Resume and before the child's ACK.
    }
    control.hold_completion.store(0, Ordering::SeqCst);
    control.reject_completion.store(1, Ordering::SeqCst);
    assert!(stable.recover().await.is_err());
    let applied = stable.snapshot().unwrap().unwrap();
    assert_eq!(applied.phase(), SwitchPhase::AuthResuming);
    let path = root.path().join("common/runtime-switch-v1.json");
    let mut foreign = serde_json::to_value(&applied).unwrap();
    foreign["resume_operation_id"] = json!(uuid::Uuid::new_v4().to_string());
    std::fs::write(&path, serde_json::to_vec(&foreign).unwrap()).unwrap();
    assert!(
        stable
            .claim_admission_restart(true, unexpected)
            .unwrap()
            .is_none(),
        "foreign resume"
    );
    std::fs::write(&path, serde_json::to_vec(&applied).unwrap()).unwrap();
    assert!(
        stable
            .claim_admission_restart(false, unexpected)
            .unwrap()
            .is_none(),
        "one transient failure"
    );
    assert!(stable.recover().await.is_err());
    assert!(
        stable
            .claim_admission_restart(false, unexpected)
            .unwrap()
            .is_none(),
        "second failure"
    );
    assert!(stable.recover().await.is_err());
    let marker = root.path().join("common/storage-restart-v1");
    assert!(stable
        .claim_admission_restart(false, || Err::<(), _>(std::io::Error::other(
            "spawn failed"
        )))
        .is_err());
    assert!(!marker.exists());
    assert_eq!(stable.snapshot().unwrap().unwrap(), applied);
    // Failure to stop the runtime/helper drops the staged relaunch. Reopen
    // the owner just as a manual retry after such an exit would.
    let abandoned = stable
        .claim_admission_restart(false, || Ok(41))
        .unwrap()
        .unwrap();
    // An ordinary RuntimeReady retry must not admit the child while the
    // restart owns its shutdown, even if the storage channel recovered.
    assert!(stable
        .claim_admission_restart(true, unexpected)
        .unwrap()
        .is_none());
    {
        let recovery = stable.recover();
        tokio::pin!(recovery);
        tokio::select! {
            biased;
            _ = &mut recovery => panic!("admission raced shutdown"),
            _ = std::future::ready(()) => {}
        }
    }
    drop(abandoned);
    assert!(!marker.exists());
    drop(stable);
    let stable = reopen();
    let (stale, _) = stable
        .claim_admission_restart(true, || Ok(41))
        .unwrap()
        .unwrap();
    std::fs::write(&path, serde_json::to_vec(&foreign).unwrap()).unwrap();
    assert!(stale.commit(unexpected).is_err());
    assert!(!marker.exists());
    std::fs::write(&path, serde_json::to_vec(&applied).unwrap()).unwrap();
    for old in [None, Some("a".repeat(64))] {
        if let Some(value) = &old {
            std::fs::write(&marker, value).unwrap();
        }
        let (lost, _) = stable
            .claim_admission_restart(true, || Ok(41))
            .unwrap()
            .unwrap();
        assert!(lost
            .commit(|| {
                assert!(marker.is_file());
                Err(std::io::ErrorKind::BrokenPipe.into())
            })
            .is_err());
        assert_eq!(std::fs::read_to_string(&marker).ok(), old);
    }
    std::fs::remove_file(&marker).unwrap();
    let (restart, armed) = stable
        .claim_admission_restart(true, || Ok(42))
        .unwrap()
        .unwrap();
    assert_eq!(armed, 42);
    assert!(!marker.exists());
    restart.commit(|| Ok(())).unwrap();
    assert!(marker.is_file());
    assert!(stable
        .claim_admission_restart(true, unexpected)
        .unwrap()
        .is_none());
    assert_eq!(stable.snapshot().unwrap().unwrap(), applied);
    drop(stable);

    let recovered = reopen();
    assert!(recovered
        .claim_admission_restart(true, unexpected)
        .unwrap()
        .is_none());
    control.reject_completion.store(0, Ordering::SeqCst);
    assert_eq!(recovered.recover().await.unwrap(), SwitchProgress::Ready);
    assert_eq!(
        recovered.status().unwrap().phase,
        Some(SwitchPhase::Complete)
    );
    assert!(recovered
        .claim_admission_restart(true, unexpected)
        .unwrap()
        .is_none());
    assert_eq!(state.resume_calls.load(Ordering::SeqCst), 1);
    assert_eq!(state.reconcile_calls.load(Ordering::SeqCst), 1);

    // Return to Latest. A new operation has its own one-shot budget.
    assert!(recovered.request(RuntimeSlot::Latest).await.is_err());
    recovered
        .prepare_runtime_restart(&active_stable)
        .await
        .unwrap();
    drop(recovered);
    let latest = reopen();
    control.reject_completion.store(1, Ordering::SeqCst);
    for attempt in 1..=3 {
        assert!(latest.recover().await.is_err());
        if attempt < 3 {
            assert!(latest
                .claim_admission_restart(false, unexpected)
                .unwrap()
                .is_none());
        }
    }
    let (retry, _) = latest
        .claim_admission_restart(false, || Ok(()))
        .unwrap()
        .unwrap();
    retry.commit(|| Ok(())).unwrap();
    drop(latest);
    let reopened = reopen();
    assert!(reopened
        .claim_admission_restart(true, unexpected)
        .unwrap()
        .is_none());
    control.reject_completion.store(0, Ordering::SeqCst);
    assert_eq!(reopened.recover().await.unwrap(), SwitchProgress::Ready);
    assert_eq!(state.resume_calls.load(Ordering::SeqCst), 2);
    assert_eq!(state.reconcile_calls.load(Ordering::SeqCst), 2);
    server.abort();
}

struct PausedStartPreflight {
    coordinator: Arc<SwitchCoordinator>,
    passed: Notify,
    release: Notify,
}

#[async_trait]
impl nelomai_client_core::RuntimeStartPreflight for PausedStartPreflight {
    async fn before_tunnel_start(&self) -> Result<(), nelomai_client_core::CoreError> {
        self.coordinator
            .before_tunnel_start()
            .await
            .map_err(|_| nelomai_client_core::CoreError::AuthRecoveryRequired)?;
        self.passed.notify_one();
        self.release.notified().await;
        Ok(())
    }
    fn check_start_barrier(&self) -> Result<(), nelomai_client_core::CoreError> {
        nelomai_client_core::RuntimeStartPreflight::check_start_barrier(self.coordinator.as_ref())
    }
}

#[derive(Default)]
struct OfflineRaceTunnel {
    starts: AtomicUsize,
    stops: AtomicUsize,
}
#[async_trait]
impl TunnelController for OfflineRaceTunnel {
    async fn start(&self, _: TunnelStartRequest) -> Result<(), TunnelError> {
        self.starts.fetch_add(1, Ordering::SeqCst);
        Err(TunnelError::Backend("synthetic start reached".into()))
    }
    async fn stop(&self) -> Result<(), TunnelError> {
        self.stops.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    async fn status(&self) -> Result<TunnelStatus, TunnelError> {
        Ok(TunnelStatus::Stopped)
    }
}

#[tokio::test]
async fn offline_start_rechecks_switch_barrier_after_preflight_and_lifecycle_gap() {
    use nelomai_client_container::{OwnerRuntimeAuth, RuntimeCacheAdmission, RuntimeClientProfile};
    let state = Arc::new(Panel::default());
    state.return_retry.store(1, Ordering::SeqCst);
    let (api, server) = panel(state).await;
    let store = enrolled_store();
    let tunnel = Arc::new(OfflineRaceTunnel::default());
    let local = CoreLocalStop::new(tunnel.clone());
    let broker = Arc::new(AuthBroker::new(api.clone(), store.clone(), local.clone()).unwrap());
    let root = tempfile::tempdir().unwrap();
    let paths = RuntimePaths::new(root.path(), RuntimeSlot::Latest, "0.2.16").unwrap();
    let backend = ProtectedRuntimeStore::new(Record::default(), paths);
    let auth = store.load().unwrap().unwrap();
    let mut runtime = RuntimeStateV1::empty(backend.paths(), false);
    runtime.auth_scope = Some(nelomai_client_storage::RuntimeAuthScope {
        auth_epoch: auth.auth_epoch,
        family: auth.broker.unwrap().family,
        identity: auth.confirmed_identity.unwrap(),
    });
    runtime.saved_connection = Some(StoredConnection {
        lease_id: "lease-a".into(),
        pool_id: None,
        layer: nelomai_contracts::Layer::Stray,
        tic_connection_mode: nelomai_contracts::TicConnectionMode::Dynamic,
        route_mode: nelomai_contracts::RouteMode::Standalone,
        egress_mode: nelomai_contracts::EgressMode::Ipv4,
        probe_url: None,
        kind: StoredConnectionKind::DynamicWarm,
        configuration: "PrivateKey = synthetic".into(),
        valid_until_unix: Some(1_900_000_000),
    });
    backend.save(&runtime).unwrap();
    let record = RuntimeRecordOwner::new(backend);
    let port = Arc::new(
        OwnerRuntimeAuth::new(
            broker.clone(),
            target(),
            RuntimeClientProfile {
                platform: Platform::Macos,
                platform_version: None,
                architecture: "aarch64".into(),
            },
            Arc::new(RuntimeCacheAdmission::new(record.clone())),
            local.runtime_writer_gates(),
        )
        .unwrap(),
    );
    let owner = Arc::new(ContainerOwnerLock::try_acquire(root.path()).unwrap());
    write_test_selection(root.path(), "0.2.16");
    let manifest = manifest_with_optional_stable("0.2.16", "0.2.16", true);
    let active =
        RuntimeTarget::from_identity(&manifest.identity(RuntimeSlot::Latest, None).unwrap());
    let coordinator = Arc::new(SwitchCoordinator::open(owner, manifest).unwrap().attach(
        broker,
        Arc::new(RuntimeRecordSwitchControl::new(
            record.clone(),
            vec![],
            local.clone(),
            Arc::new(UnavailableRuntimeForceStop),
        )),
    ));
    let preflight = Arc::new(PausedStartPreflight {
        coordinator: coordinator.clone(),
        passed: Notify::new(),
        release: Notify::new(),
    });
    let application =
        nelomai_client_application::ClientApplication::with_split_tunnel_store_and_preflight(
            Arc::new(api),
            Arc::new(record.operational()),
            Arc::new(record.split()),
            port,
            local.clone(),
            Arc::new(nelomai_client_core::NoopLogger),
            preflight.clone(),
        );
    let start = application.start_saved_stray_offline(1_800_000_000);
    tokio::pin!(start);
    tokio::select! { biased;
        result = &mut start => panic!("start must pause after preflight: {result:?}"),
        _ = preflight.passed.notified() => {}
    }
    assert!(matches!(
        coordinator.request(RuntimeSlot::Stable).await.unwrap(),
        SwitchProgress::Pending { .. }
    ));
    assert_eq!(
        coordinator.status().unwrap().phase,
        Some(SwitchPhase::ServerReconciling)
    );
    assert_eq!(tunnel.stops.load(Ordering::SeqCst), 1);
    let restart = coordinator.prepare_runtime_restart(&active).await.unwrap();
    assert_eq!(restart.active_slot, RuntimeSlot::Latest);
    assert_eq!(restart.selected_slot, RuntimeSlot::Stable);
    assert_eq!(restart.pending_slot, None);
    assert_eq!(restart.phase, Some(SwitchPhase::ServerReconciling));
    assert_eq!(tunnel.stops.load(Ordering::SeqCst), 1);
    preflight.release.notify_one();
    let result = tokio::time::timeout(std::time::Duration::from_secs(2), start)
        .await
        .expect("barrier recheck must not recover under lifecycle lock");
    assert_eq!(
        tunnel.starts.load(Ordering::SeqCst),
        0,
        "a queued source start must not invalidate the durable local-stop receipt"
    );
    assert!(
        matches!(
            result,
            Err(nelomai_client_application::ApplicationError::Core(
                nelomai_client_core::CoreError::AuthRecoveryRequired
            ))
        ),
        "{result:?}"
    );
    let _quiescence = tokio::time::timeout(
        std::time::Duration::from_secs(1),
        local.runtime_writer_gates().quiesce(),
    )
    .await
    .unwrap();
    server.abort();
}

#[tokio::test]
async fn runtime_admission_replays_after_the_atomic_record_save_committed_before_error() {
    let root = tempfile::tempdir().unwrap();
    let paths = RuntimePaths::new(root.path(), RuntimeSlot::Latest, "0.2.16").unwrap();
    let inner = ProtectedRuntimeStore::new(Record::default(), paths);
    inner
        .save(&RuntimeStateV1::import_legacy(
            &StoredAuth::new_install(),
            StoredSplitTunnelState::default(),
            inner.paths(),
        ))
        .unwrap();
    let fail_after_commit = Arc::new(AtomicUsize::new(1));
    let owner = RuntimeRecordOwner::new(FailOnceRuntimeStore {
        inner,
        fail_after_commit,
    });
    let local = CoreLocalStop::new(Arc::new(SwitchTunnel::default()));
    let control = RuntimeRecordSwitchControl::new(
        owner.clone(),
        Vec::new(),
        local,
        Arc::new(UnavailableRuntimeForceStop),
    );
    let snapshot = owner.cleanup_snapshot().unwrap();
    let access = AccessSnapshot::new(
        "resumed-access".into(),
        target().identity(Some(1)).unwrap(),
        1,
        "family-a".into(),
    )
    .unwrap();
    let receipt = LocalStopReceiptV1 {
        operation_id: "11111111-1111-4111-8111-111111111111".into(),
        source_scope_fingerprint: "a".repeat(64),
        runtime_slot: snapshot.slot,
        runtime_version: snapshot.runtime_version.clone(),
        forced: false,
    };

    assert!(control
        .complete_cleanup_and_admit(&snapshot, &receipt, &access)
        .await
        .is_err());
    control
        .complete_cleanup_and_admit(&snapshot, &receipt, &access)
        .await
        .unwrap();
    let completed = owner.cleanup_snapshot().unwrap();
    assert!(!completed.cleanup_only);
    assert_eq!(
        completed.auth_scope.unwrap().identity.session_generation,
        Some(1)
    );
}

#[tokio::test]
async fn coordinator_persists_bounded_retry_before_an_offline_dispatch() {
    let api = nelomai_client_api::ClientApi::new("http://127.0.0.1:9")
        .unwrap()
        .with_app_version("0.2.16")
        .unwrap();
    let broker = Arc::new(AuthBroker::new(api, enrolled_store(), Arc::new(Stop)).unwrap());
    let control = Arc::new(SwitchControl::default());
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(root.path().join("common")).unwrap();
    std::fs::write(
        root.path().join("common/runtime-selection-v1.json"),
        SlotSelectionV1 {
            container_version: "0.2.16".into(),
            selected_slot: RuntimeSlot::Latest,
            pending_slot: None,
        }
        .to_persisted_bytes()
        .unwrap(),
    )
    .unwrap();
    let owner = Arc::new(ContainerOwnerLock::try_acquire(root.path()).unwrap());
    let coordinator = SwitchCoordinator::open(owner.clone(), manifest())
        .unwrap()
        .attach(broker.clone(), control.clone());

    assert_eq!(
        coordinator.request(RuntimeSlot::Latest).await.unwrap(),
        SwitchProgress::Pending {
            retry_after_seconds: 1
        }
    );
    drop(coordinator);
    let reopened = SwitchCoordinator::open(owner, manifest())
        .unwrap()
        .attach(broker, control);
    assert_eq!(
        reopened.recover().await.unwrap(),
        SwitchProgress::Pending {
            retry_after_seconds: 1
        }
    );
    assert_eq!(
        reopened.status().unwrap().phase,
        Some(SwitchPhase::ServerReconciling)
    );
}

#[tokio::test]
async fn coordinator_honors_repeated_server_retry_hint_after_reconstruction() {
    let state = Arc::new(Panel::default());
    state.return_retry.store(1, Ordering::SeqCst);
    let (api, server) = panel(state.clone()).await;
    let broker = Arc::new(AuthBroker::new(api, enrolled_store(), Arc::new(Stop)).unwrap());
    let control = Arc::new(SwitchControl::default());
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(root.path().join("common")).unwrap();
    std::fs::write(
        root.path().join("common/runtime-selection-v1.json"),
        SlotSelectionV1 {
            container_version: "0.2.16".into(),
            selected_slot: RuntimeSlot::Latest,
            pending_slot: None,
        }
        .to_persisted_bytes()
        .unwrap(),
    )
    .unwrap();
    let owner = Arc::new(ContainerOwnerLock::try_acquire(root.path()).unwrap());
    let coordinator = SwitchCoordinator::open(owner.clone(), manifest())
        .unwrap()
        .attach(broker.clone(), control.clone());
    assert_eq!(
        coordinator.request(RuntimeSlot::Latest).await.unwrap(),
        SwitchProgress::Pending {
            retry_after_seconds: 1
        }
    );
    drop(coordinator);
    for _ in 0..4 {
        let path = root.path().join("common/runtime-switch-v1.json");
        let mut journal: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        journal["retry"]["retry_not_before_unix_ms"] = json!(1);
        std::fs::write(path, serde_json::to_vec(&journal).unwrap()).unwrap();
        state.return_retry.store(1, Ordering::SeqCst);
        let coordinator = SwitchCoordinator::open(owner.clone(), manifest())
            .unwrap()
            .attach(broker.clone(), control.clone());
        assert_eq!(
            coordinator.recover().await.unwrap(),
            SwitchProgress::Pending {
                retry_after_seconds: 1
            }
        );
    }
    server.abort();
}

#[tokio::test]
async fn updated_manifest_supersedes_only_the_clean_predecessor_and_resumes_successor() {
    let state = Arc::new(Panel::default());
    state.return_retry.store(1, Ordering::SeqCst);
    let (api, server) = panel(state.clone()).await;
    let store = enrolled_store();
    let broker = Arc::new(AuthBroker::new(api, store.clone(), Arc::new(Stop)).unwrap());
    let control = Arc::new(SwitchControl::default());
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(root.path().join("common")).unwrap();
    std::fs::write(
        root.path().join("common/runtime-selection-v1.json"),
        SlotSelectionV1 {
            container_version: "0.2.16".into(),
            selected_slot: RuntimeSlot::Latest,
            pending_slot: None,
        }
        .to_persisted_bytes()
        .unwrap(),
    )
    .unwrap();
    let owner = Arc::new(ContainerOwnerLock::try_acquire(root.path()).unwrap());
    let first = SwitchCoordinator::open(owner.clone(), manifest())
        .unwrap()
        .attach(broker.clone(), control.clone());
    assert!(matches!(
        first.request(RuntimeSlot::Latest).await.unwrap(),
        SwitchProgress::Pending { .. }
    ));
    drop(first);

    let journal_path = root.path().join("common/runtime-switch-v1.json");
    let mut journal: Value =
        serde_json::from_slice(&std::fs::read(&journal_path).unwrap()).unwrap();
    journal["retry"]["retry_not_before_unix_ms"] = json!(1);
    std::fs::write(&journal_path, serde_json::to_vec(&journal).unwrap()).unwrap();
    std::fs::write(
        root.path().join("common/runtime-selection-v1.json"),
        SlotSelectionV1 {
            container_version: "0.2.17".into(),
            selected_slot: RuntimeSlot::Latest,
            pending_slot: None,
        }
        .to_persisted_bytes()
        .unwrap(),
    )
    .unwrap();
    let updated = SwitchCoordinator::open(owner, manifest_for("0.2.17", "0.2.17"))
        .unwrap()
        .attach(broker, control);
    let result = updated.recover().await;
    assert!(
        matches!(result, Ok(SwitchProgress::Ready)),
        "{result:?}; reconcile={}, supersede={}, resume={}, pending={:?}, authorities={:?}, journal={}",
        state.reconcile_calls.load(Ordering::SeqCst),
        state.supersede_calls.load(Ordering::SeqCst),
        state.resume_calls.load(Ordering::SeqCst),
        store.load().unwrap().unwrap().pending_runtime_supersede,
        store
            .load()
            .unwrap()
            .unwrap()
            .broker
            .unwrap()
            .transition_authorities
            .iter()
            .map(|authority| (&authority.reconcile_operation_id, &authority.request_fingerprint))
            .collect::<Vec<_>>(),
        serde_json::from_slice::<Value>(&std::fs::read(&journal_path).unwrap()).unwrap()
    );
    assert_eq!(state.reconcile_calls.load(Ordering::SeqCst), 2);
    assert_eq!(state.supersede_calls.load(Ordering::SeqCst), 1);
    assert_eq!(state.resume_calls.load(Ordering::SeqCst), 1);
    assert_eq!(updated.status().unwrap().selected_slot, RuntimeSlot::Latest);
    server.abort();
}

#[tokio::test]
async fn lost_committed_old_apply_is_replayed_without_old_admission_then_reconciled() {
    exercise_committed_apply_updates(false).await;
}

#[tokio::test]
async fn repeated_updates_recover_active_successor_source_after_committed_apply() {
    exercise_committed_apply_updates(true).await;
}

#[tokio::test]
async fn logout_at_auth_resuming_retires_initial_startup_barrier_before_new_login_start() {
    exercise_logout_switch_cleanup(false, false, false).await;
}

#[tokio::test]
async fn logout_cleanup_replays_after_journal_retirement_before_receipt_consumption() {
    exercise_logout_switch_cleanup(false, true, false).await;
}

#[tokio::test]
async fn unrelated_logout_preserves_pending_and_completed_switch_journals() {
    exercise_logout_switch_cleanup(true, false, false).await;
}

#[tokio::test]
async fn logout_cancels_login_already_waiting_for_prior_logout_cleanup() {
    exercise_logout_switch_cleanup(false, false, true).await;
}

#[derive(Default)]
struct AdmissionTunnel {
    starts: AtomicUsize,
    stops: AtomicUsize,
    hold_next_stop: AtomicUsize,
    stop_entered: Notify,
    stop_release: Notify,
}
#[async_trait]
impl TunnelController for AdmissionTunnel {
    async fn start(&self, _: TunnelStartRequest) -> Result<(), TunnelError> {
        self.starts.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    async fn stop(&self) -> Result<(), TunnelError> {
        self.stops.fetch_add(1, Ordering::SeqCst);
        if self.hold_next_stop.swap(0, Ordering::SeqCst) == 1 {
            self.stop_entered.notify_one();
            self.stop_release.notified().await;
        }
        Ok(())
    }
    async fn status(&self) -> Result<TunnelStatus, TunnelError> {
        Ok(TunnelStatus::Running)
    }
}

async fn exercise_logout_switch_cleanup(
    unrelated: bool,
    crash_after_retirement: bool,
    cancel_waiting_login: bool,
) {
    use nelomai_client_container::{OwnerRuntimeAuth, RuntimeCacheAdmission, RuntimeClientProfile};
    use nelomai_client_core::{NoopLogger, RuntimeAuthProvider};
    let state = Arc::new(Panel::default());
    let (api, server) = panel(state.clone()).await;
    let store = Arc::new(RejectFirstResumeSave {
        inner: enrolled_store(),
        armed: AtomicUsize::new(1),
        reject_logout_consumption: AtomicUsize::new(0),
    });
    let tunnel = Arc::new(AdmissionTunnel::default());
    let local = CoreLocalStop::new(tunnel.clone());
    let broker = Arc::new(AuthBroker::new(api.clone(), store.clone(), local.clone()).unwrap());
    let root = tempfile::tempdir().unwrap();
    let runtime_record = Record::default();
    let backend = ProtectedRuntimeStore::new(
        runtime_record.clone(),
        RuntimePaths::new(root.path(), RuntimeSlot::Latest, "0.2.16").unwrap(),
    );
    let auth = store.load().unwrap().unwrap();
    let mut runtime = RuntimeStateV1::empty(backend.paths(), false);
    runtime.auth_scope = Some(nelomai_client_storage::RuntimeAuthScope {
        auth_epoch: auth.auth_epoch,
        family: auth.broker.unwrap().family,
        identity: auth.confirmed_identity.unwrap(),
    });
    backend.save(&runtime).unwrap();
    let record = RuntimeRecordOwner::new(backend);
    let owner = Arc::new(ContainerOwnerLock::try_acquire(root.path()).unwrap());
    write_test_selection(root.path(), "0.2.16");
    let control = Arc::new(RuntimeRecordSwitchControl::new(
        record.clone(),
        vec![],
        local.clone(),
        Arc::new(UnavailableRuntimeForceStop),
    ));
    let mut coordinator = Arc::new(
        SwitchCoordinator::open(owner.clone(), manifest())
            .unwrap()
            .attach(broker.clone(), control.clone())
            .require_initial_transition(RuntimeSlot::Latest),
    );
    let make_port = |coordinator: Arc<SwitchCoordinator>| {
        Arc::new(
            OwnerRuntimeAuth::new(
                broker.clone(),
                target(),
                RuntimeClientProfile {
                    platform: Platform::Macos,
                    platform_version: None,
                    architecture: "aarch64".into(),
                },
                Arc::new(RuntimeCacheAdmission::new(record.clone())),
                local.runtime_writer_gates(),
            )
            .unwrap()
            .with_switch_coordinator(coordinator),
        )
    };
    let mut port = make_port(coordinator.clone());
    assert!(coordinator.request(RuntimeSlot::Latest).await.is_err());
    assert_eq!(
        coordinator.status().unwrap().phase,
        Some(SwitchPhase::AuthResuming)
    );
    assert_eq!(state.resume_calls.load(Ordering::SeqCst), 0);
    assert!(store
        .load()
        .unwrap()
        .unwrap()
        .broker
        .unwrap()
        .transition_authorities[0]
        .resume_ticket
        .is_none());
    broker.logout().await.unwrap();
    if cancel_waiting_login {
        tunnel.hold_next_stop.store(1, Ordering::SeqCst);
        let worker = port.clone();
        let login = tokio::spawn(async move {
            worker
                .login(nelomai_client_api::RuntimeLogin {
                    login: "b".into(),
                    password: "synthetic-password".into(),
                    device_name: "B".into(),
                })
                .await
        });
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            tunnel.stop_entered.notified(),
        )
        .await
        .unwrap();
        let epoch = store.load().unwrap().unwrap().auth_epoch;
        let logout = {
            let broker = broker.clone();
            tokio::spawn(async move { broker.logout().await })
        };
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while store.load().unwrap().unwrap().auth_epoch == epoch {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("durable cancellation must not queue behind local cleanup");
        assert!(
            !logout.is_finished(),
            "local cleanup acknowledgement must wait for the earlier stop"
        );
        tunnel.stop_release.notify_one();
        logout.await.unwrap().unwrap();
        assert!(
            login.await.unwrap().is_err(),
            "logout must cancel a login already waiting for cleanup"
        );
        assert_eq!(
            store.load().unwrap().unwrap().logout_state,
            nelomai_client_storage::LogoutState::LoggedOut
        );
        server.abort();
        return;
    }
    if unrelated {
        let pending = coordinator.snapshot().unwrap();
        let cached = record.cleanup_snapshot().unwrap();
        let request = LoginRequest {
            login: "b".into(),
            password: "synthetic-password".into(),
            device_name: "B".into(),
            install_secret: "synthetic-install".into(),
            platform: Platform::Macos,
            platform_version: None,
            architecture: "aarch64".into(),
            app_version: "0.2.16".into(),
        };
        broker.login(&request, &target()).await.unwrap();
        let newer = store.load().unwrap().unwrap();
        let stops = tunnel.stops.load(Ordering::SeqCst);
        assert!(port.recover_logout_cleanup().await.is_err());
        assert_eq!(store.load().unwrap().unwrap(), newer);
        assert_eq!(
            tunnel.stops.load(Ordering::SeqCst),
            stops,
            "old receipt must not stop B"
        );
        broker.logout().await.unwrap();
        assert!(port.recover_logout_cleanup().await.is_err());
        assert_eq!(
            coordinator.snapshot().unwrap(),
            pending,
            "B's ACK must not retire A's barrier"
        );
        assert_eq!(record.cleanup_snapshot().unwrap(), cached);
        assert!(store
            .load()
            .unwrap()
            .unwrap()
            .completed_runtime_logout
            .is_some());

        // An older runtime could accept B's login without binding its empty
        // record. B's receipt is exact for that record, but A's switch remains.
        let backend = ProtectedRuntimeStore::new(runtime_record, record.paths().clone());
        let fenced = RuntimeStateV1::empty(backend.paths(), true);
        backend.save(&fenced).unwrap();
        let receipt = broker.completed_runtime_logout().await.unwrap().unwrap();
        assert!(port.recover_logout_cleanup().await.is_err());
        assert_eq!(backend.load().unwrap(), Some(fenced));
        assert_eq!(coordinator.snapshot().unwrap(), pending);
        assert_eq!(
            broker.completed_runtime_logout().await.unwrap(),
            Some(receipt)
        );

        // A terminal journal from the previous installation is retained for
        // provenance but cannot require another transition after this logout.
        let mut terminal = serde_json::to_value(pending.unwrap()).unwrap();
        terminal["phase"] = json!("complete");
        let path = root.path().join("common/runtime-switch-v1.json");
        let bytes = serde_json::to_vec(&terminal).unwrap();
        std::fs::write(&path, &bytes).unwrap();
        write_test_selection(root.path(), "0.2.17");
        let reopened = Arc::new(
            SwitchCoordinator::open(owner, manifest_for("0.2.17", "0.2.16"))
                .unwrap()
                .attach(broker.clone(), control)
                .require_initial_transition(RuntimeSlot::Latest),
        );
        make_port(reopened.clone())
            .recover_logout_cleanup()
            .await
            .unwrap();
        reopened.before_tunnel_start().await.unwrap();
        assert_eq!(std::fs::read(path).unwrap(), bytes);
        assert!(broker.completed_runtime_logout().await.unwrap().is_none());
        server.abort();
        return;
    }
    if crash_after_retirement {
        store.reject_logout_consumption.store(1, Ordering::SeqCst);
        assert!(port.recover_logout_cleanup().await.is_err());
        assert!(coordinator.snapshot().unwrap().is_none());
        assert!(store
            .load()
            .unwrap()
            .unwrap()
            .completed_runtime_logout
            .is_some());
        coordinator = Arc::new(
            SwitchCoordinator::open(owner.clone(), manifest())
                .unwrap()
                .attach(broker.clone(), control)
                .require_initial_transition(RuntimeSlot::Latest),
        );
        port = make_port(coordinator.clone());
    }
    port.recover_logout_cleanup().await.unwrap();
    coordinator.before_tunnel_start().await.expect(
        "completed logout must discharge the old initial transition without login or owner restart",
    );
    // The logout receipt does not authorize bypassing an independent update.
    let update_path = root.path().join("common/update-journal-v1.json");
    std::fs::write(&update_path, b"unreadable pending update").unwrap();
    assert!(coordinator.before_tunnel_start().await.is_err());
    assert_eq!(
        std::fs::read(&update_path).unwrap(),
        b"unreadable pending update"
    );
    std::fs::remove_file(update_path).unwrap();
    port.login(nelomai_client_api::RuntimeLogin {
        login: "b".into(),
        password: "synthetic-password".into(),
        device_name: "B".into(),
    })
    .await
    .unwrap();
    let before = store.load().unwrap().unwrap();
    let application =
        nelomai_client_application::ClientApplication::with_split_tunnel_store_and_preflight(
            Arc::new(api),
            Arc::new(record.operational()),
            Arc::new(record.split()),
            port,
            local,
            Arc::new(NoopLogger),
            coordinator.clone(),
        );
    coordinator
        .before_tunnel_start()
        .await
        .expect("logout must retire A's pending switch before B starts");
    let mut fresh = record.operational().load().unwrap().unwrap();
    fresh.saved_connection = Some(StoredConnection {
        lease_id: "b-lease".into(),
        pool_id: None,
        layer: nelomai_contracts::Layer::Stray,
        tic_connection_mode: nelomai_contracts::TicConnectionMode::Dynamic,
        route_mode: nelomai_contracts::RouteMode::Standalone,
        egress_mode: nelomai_contracts::EgressMode::Ipv4,
        probe_url: None,
        kind: StoredConnectionKind::DynamicWarm,
        configuration: "PrivateKey = synthetic-b".into(),
        valid_until_unix: Some(1_900_000_000),
    });
    record.operational().save(&fresh).unwrap();
    application
        .start_saved_stray_offline(1_800_000_000)
        .await
        .unwrap();
    assert_eq!(tunnel.starts.load(Ordering::SeqCst), 1);
    assert_eq!(store.load().unwrap().unwrap(), before);
    assert_eq!(state.resume_calls.load(Ordering::SeqCst), 0);
    assert!(before.completed_runtime_logout.is_none());
    // The real owner cleanup consumed the logout ACK; it must not disable
    // compaction for this new login's future completed transitions.
    for _ in 0..20 {
        assert_eq!(
            coordinator.request(RuntimeSlot::Latest).await.unwrap(),
            SwitchProgress::Ready
        );
    }
    let after = store.load().unwrap().unwrap();
    assert_eq!(after.auth_epoch, before.auth_epoch);
    assert_eq!(after.install_secret, before.install_secret);
    assert_eq!(after.session_generation, Some(21));
    assert_eq!(
        after
            .broker
            .as_ref()
            .unwrap()
            .confirmed_device_id
            .as_deref(),
        Some("device-b")
    );
    // The old logout transition has no resume result and remains retained.
    assert_eq!(
        after.broker.as_ref().unwrap().transition_authorities.len(),
        2
    );
    server.abort();
}

async fn exercise_committed_apply_updates(repeated: bool) {
    let state = Arc::new(Panel::default());
    let (api, server) = panel(state.clone()).await;
    let store = enrolled_store();
    let broker = Arc::new(AuthBroker::new(api, store.clone(), Arc::new(Stop)).unwrap());
    let control = Arc::new(SwitchControl::default());
    control.hold_completion.store(1, Ordering::SeqCst);
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(root.path().join("common")).unwrap();
    std::fs::write(
        root.path().join("common/runtime-selection-v1.json"),
        SlotSelectionV1 {
            container_version: "0.2.16".into(),
            selected_slot: RuntimeSlot::Latest,
            pending_slot: None,
        }
        .to_persisted_bytes()
        .unwrap(),
    )
    .unwrap();
    let owner = Arc::new(ContainerOwnerLock::try_acquire(root.path()).unwrap());
    let old = Arc::new(
        SwitchCoordinator::open(owner.clone(), manifest())
            .unwrap()
            .attach(broker.clone(), control.clone()),
    );
    let request_owner = old.clone();
    let request = tokio::spawn(async move { request_owner.request(RuntimeSlot::Latest).await });
    tokio::time::timeout(
        std::time::Duration::from_secs(2),
        control.completion_entered.notified(),
    )
    .await
    .unwrap();
    request.abort();
    let _ = request.await;
    drop(old);
    control.hold_completion.store(0, Ordering::SeqCst);
    control.completion_release.notify_waiters();
    std::fs::write(
        root.path().join("common/runtime-selection-v1.json"),
        SlotSelectionV1 {
            container_version: "0.2.17".into(),
            selected_slot: RuntimeSlot::Latest,
            pending_slot: None,
        }
        .to_persisted_bytes()
        .unwrap(),
    )
    .unwrap();
    let updated = Arc::new(
        SwitchCoordinator::open(owner.clone(), manifest_for("0.2.17", "0.2.17"))
            .unwrap()
            .attach(broker.clone(), control.clone()),
    );

    if repeated {
        control.hold_completion.store(1, Ordering::SeqCst);
        let worker = updated.clone();
        let recovery = tokio::spawn(async move { worker.recover().await });
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            control.completion_entered.notified(),
        )
        .await
        .unwrap();
        recovery.abort();
        let _ = recovery.await;
        drop(updated);
        control.hold_completion.store(0, Ordering::SeqCst);
        write_test_selection(root.path(), "0.2.18");
        let newest = SwitchCoordinator::open(owner, manifest_for("0.2.18", "0.2.18"))
            .unwrap()
            .attach(broker.clone(), control.clone());
        assert_eq!(newest.recover().await.unwrap(), SwitchProgress::Ready);
        assert_eq!(state.supersede_calls.load(Ordering::SeqCst), 0);
        assert_eq!(state.reconcile_calls.load(Ordering::SeqCst), 3);
        assert_eq!(state.resume_calls.load(Ordering::SeqCst), 3);
        assert_eq!(
            broker
                .observe()
                .await
                .unwrap()
                .access
                .unwrap()
                .identity()
                .runtime_version,
            "0.2.18"
        );
        assert_eq!(control.completions.load(Ordering::SeqCst), 1);
        assert_eq!(
            store
                .load()
                .unwrap()
                .unwrap()
                .broker
                .unwrap()
                .transition_authorities
                .len(),
            2,
            "retain the original root and current completed authority"
        );
        assert_eq!(
            newest.request(RuntimeSlot::Latest).await.unwrap(),
            SwitchProgress::Ready
        );
        assert_eq!(
            store
                .load()
                .unwrap()
                .unwrap()
                .broker
                .unwrap()
                .transition_authorities
                .len(),
            1,
            "a new durable journal releases the completed supersede chain"
        );
        server.abort();
        return;
    }

    assert_eq!(updated.recover().await.unwrap(), SwitchProgress::Ready);
    assert_eq!(state.supersede_calls.load(Ordering::SeqCst), 0);
    assert_eq!(state.reconcile_calls.load(Ordering::SeqCst), 2);
    assert_eq!(state.resume_calls.load(Ordering::SeqCst), 2);
    assert_eq!(control.completions.load(Ordering::SeqCst), 1);
    server.abort();
}

#[tokio::test]
async fn unknown_legacy_refresh_is_durable_and_never_automatically_resent() {
    let state = Arc::new(Panel::default());
    state.reject_bootstrap_access.store(1, Ordering::SeqCst);
    state.fail_refresh.store(1, Ordering::SeqCst);
    let (api, server) = panel(state.clone()).await;
    let store = legacy_store();
    let broker = AuthBroker::new(api.clone(), store.clone(), Arc::new(Stop)).unwrap();
    assert!(broker.transition_source().await.is_err());
    assert_eq!(state.refresh_calls.load(Ordering::SeqCst), 1);
    let pending = store
        .load()
        .unwrap()
        .unwrap()
        .broker
        .unwrap()
        .pending_request
        .unwrap();
    assert_eq!(pending.kind, BrokerRequestKind::LegacyRefresh);
    drop(broker);
    let reopened = AuthBroker::new(api, store, Arc::new(Stop)).unwrap();
    assert!(matches!(
        reopened.transition_source().await,
        Err(BrokerError::RecoveryRequired)
    ));
    assert_eq!(state.refresh_calls.load(Ordering::SeqCst), 1);
    server.abort();
}

#[tokio::test]
async fn inherited_forced_switch_retries_cleanup_without_stopping_the_new_runtime() {
    let state = Arc::new(Panel::default());
    state.return_retry.store(1, Ordering::SeqCst);
    let (api, server) = panel(state.clone()).await;
    let broker = Arc::new(AuthBroker::new(api, legacy_store(), Arc::new(Stop)).unwrap());
    let root = tempfile::tempdir().unwrap();
    let owner = Arc::new(ContainerOwnerLock::try_acquire(root.path()).unwrap());
    write_test_selection(root.path(), "0.2.16");
    let manifest = manifest_with_optional_stable("0.2.16", "0.2.16", true);
    let latest =
        RuntimeTarget::from_identity(&manifest.identity(RuntimeSlot::Latest, None).unwrap());
    let stable =
        RuntimeTarget::from_identity(&manifest.identity(RuntimeSlot::Stable, None).unwrap());
    let control = Arc::new(SwitchControl::default());
    let coordinator = SwitchCoordinator::open(owner.clone(), manifest.clone())
        .unwrap()
        .preserve_startup_runtime()
        .unwrap()
        .attach(broker.clone(), control.clone());
    control.reject_stop.store(1, Ordering::SeqCst);
    assert!(coordinator.request(RuntimeSlot::Stable).await.is_err());
    let retained = coordinator.snapshot().unwrap().unwrap();
    assert_eq!(retained.phase(), SwitchPhase::RuntimeStopping);
    assert_eq!(control.force_attempts.load(Ordering::SeqCst), 1);
    assert!(!coordinator.status().unwrap().local_stop_confirmed());
    drop(coordinator);

    // The new Common can launch the same slot/version as the old one. It
    // still cannot use the prior incarnation's journal to kill this child.
    let successor = SwitchCoordinator::open(owner, manifest)
        .unwrap()
        .preserve_startup_runtime()
        .unwrap()
        .attach(broker, control.clone());
    assert_eq!(
        successor.startup_engine_source(&stable).unwrap(),
        Some(latest.clone())
    );
    assert_eq!(successor.startup_engine_source(&latest).unwrap(), None);
    assert!(successor.recover().await.is_err());
    assert_eq!(successor.snapshot().unwrap().unwrap(), retained);
    assert_eq!(control.force_attempts.load(Ordering::SeqCst), 1);
    assert_eq!(state.reconcile_calls.load(Ordering::SeqCst), 0);

    control.reject_stop.store(0, Ordering::SeqCst);
    assert!(matches!(
        successor.recover().await.unwrap(),
        SwitchProgress::Pending { .. }
    ));
    assert!(successor.status().unwrap().local_stop_confirmed());
    assert_eq!(
        successor.startup_engine_source(&stable).unwrap(),
        Some(latest)
    );
    assert_eq!(control.stops.load(Ordering::SeqCst), 3);
    assert_eq!(control.force_attempts.load(Ordering::SeqCst), 1);
    assert_eq!(state.reconcile_calls.load(Ordering::SeqCst), 1);
    server.abort();
}

#[tokio::test]
async fn restart_after_durable_local_stop_does_not_wait_for_server_cleanup() {
    let state = Arc::new(Panel::default());
    state.return_retry.store(1, Ordering::SeqCst);
    let (api, server) = panel(state.clone()).await;
    let broker = Arc::new(AuthBroker::new(api, legacy_store(), Arc::new(Stop)).unwrap());
    let root = tempfile::tempdir().unwrap();
    let owner = Arc::new(ContainerOwnerLock::try_acquire(root.path()).unwrap());
    write_test_selection(root.path(), "0.2.16");
    let manifest = manifest_with_optional_stable("0.2.16", "0.2.16", true);
    let active =
        RuntimeTarget::from_identity(&manifest.identity(RuntimeSlot::Latest, None).unwrap());
    let stable =
        RuntimeTarget::from_identity(&manifest.identity(RuntimeSlot::Stable, None).unwrap());
    let control = Arc::new(SwitchControl::default());
    let coordinator = SwitchCoordinator::open(owner.clone(), manifest.clone())
        .unwrap()
        .attach(broker.clone(), control.clone());
    assert!(matches!(
        coordinator.request(RuntimeSlot::Stable).await.unwrap(),
        SwitchProgress::Pending { .. }
    ));
    let journal = coordinator.snapshot().unwrap().unwrap();
    assert_eq!(journal.phase(), SwitchPhase::ServerReconciling);
    assert!(coordinator
        .status_for(&active)
        .unwrap()
        .local_stop_confirmed());

    // Let retry backoff expire: a slow cleanup endpoint must not delay the
    // local process handoff once its Stop receipt is already durable.
    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
    state.hold_reconcile.store(1, Ordering::SeqCst);
    let restart = tokio::time::timeout(
        std::time::Duration::from_secs(1),
        coordinator.prepare_runtime_restart(&active),
    )
    .await
    .expect("durable local Stop must allow restart without another HTTP wait")
    .unwrap();
    assert_eq!(restart.active_slot, RuntimeSlot::Latest);
    assert_eq!(restart.selected_slot, RuntimeSlot::Stable);
    assert_eq!(restart.pending_slot, None);
    assert_eq!(restart.phase, Some(SwitchPhase::ServerReconciling));
    assert_eq!(coordinator.snapshot().unwrap().unwrap(), journal);
    assert_eq!(state.reconcile_calls.load(Ordering::SeqCst), 1);
    assert_eq!(control.stops.load(Ordering::SeqCst), 1);
    assert!(nelomai_client_core::RuntimeStartPreflight::check_start_barrier(&coordinator).is_err());

    // The successor still has to obtain CLEAN and resume authorization;
    // relaunch alone never grants permission to start a tunnel.
    drop(coordinator);
    let successor = SwitchCoordinator::open(owner, manifest)
        .unwrap()
        .attach(broker, control);
    assert!(nelomai_client_core::RuntimeStartPreflight::check_start_barrier(&successor).is_err());
    state.hold_reconcile.store(0, Ordering::SeqCst);
    assert_eq!(successor.recover().await.unwrap(), SwitchProgress::Ready);
    assert_eq!(
        successor.snapshot().unwrap().unwrap().phase(),
        SwitchPhase::Complete
    );
    assert_eq!(
        successor.startup_engine_source(&stable).unwrap(),
        Some(active)
    );
    assert!(nelomai_client_core::RuntimeStartPreflight::check_start_barrier(&successor).is_ok());
    server.abort();
}
