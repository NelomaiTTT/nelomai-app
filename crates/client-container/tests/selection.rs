use ed25519_dalek::{Signer, SigningKey};
use nelomai_client_container::{InstalledRuntimeSelection, SelectionRecovery, SlotSelectionV1};
use nelomai_client_storage::{
    ContainerOwnerLock, ProtectedRecordFactory, ProtectedRecordStore, SecretStore, StorageError,
    StoredAuth,
};
use nelomai_contracts::{
    ContainerManifestV1, RuntimeArtifactManifestV1, RuntimeFileRole, RuntimeFileV1, RuntimeSlot,
    RuntimeSlotManifestV1, CONTAINER_MANIFEST_SIGNATURE_DOMAIN,
};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

#[derive(Clone, Default)]
struct Records {
    values: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    fail_once: Arc<Mutex<Option<String>>>,
    legacy: Legacy,
}

#[derive(Clone, Default)]
struct Legacy(Arc<Mutex<Option<StoredAuth>>>);

impl SecretStore for Legacy {
    fn load(&self) -> Result<Option<StoredAuth>, StorageError> {
        Ok(self.0.lock().unwrap().clone())
    }

    fn save(&self, value: &StoredAuth) -> Result<(), StorageError> {
        *self.0.lock().unwrap() = Some(value.clone());
        Ok(())
    }

    fn delete(&self) -> Result<(), StorageError> {
        panic!("selection startup must not delete the legacy store")
    }
}

struct Record {
    key: String,
    records: Records,
}

impl ProtectedRecordStore for Record {
    fn load_record(&self) -> Result<Option<Vec<u8>>, StorageError> {
        Ok(self.records.values.lock().unwrap().get(&self.key).cloned())
    }

    fn save_record(&self, bytes: &[u8]) -> Result<(), StorageError> {
        let mut fail = self.records.fail_once.lock().unwrap();
        if fail.as_deref() == Some(&self.key) {
            *fail = None;
            return Err(StorageError::RecoveryRequired(
                "synthetic one-shot record save failure",
            ));
        }
        self.records
            .values
            .lock()
            .unwrap()
            .insert(self.key.clone(), bytes.to_vec());
        Ok(())
    }

    fn delete_record(&self) -> Result<(), StorageError> {
        self.records.values.lock().unwrap().remove(&self.key);
        Ok(())
    }
}

impl ProtectedRecordFactory for Records {
    type Record = Record;

    fn record(&self, namespace: &str) -> Self::Record {
        Record {
            key: namespace.to_owned(),
            records: self.clone(),
        }
    }

    fn legacy(&self) -> &dyn SecretStore {
        &self.legacy
    }
}

fn artifact(version: &str, slot: RuntimeSlot) -> RuntimeSlotManifestV1 {
    RuntimeSlotManifestV1 {
        slot,
        manifest: RuntimeArtifactManifestV1 {
            format_version: 1,
            runtime_version: version.to_owned(),
            source_commit: "0123456789abcdef0123456789abcdef01234567".to_owned(),
            platform: "linux".to_owned(),
            architecture: "x86_64".to_owned(),
            contract_version: 1,
            files: vec![RuntimeFileV1 {
                path: "bin/nelomai-runtime".to_owned(),
                size_bytes: 17,
                sha256: {
                    use sha2::Digest;
                    format!("{:x}", sha2::Sha256::digest(b"synthetic-runtime"))
                },
                role: RuntimeFileRole::Executable,
            }],
        },
    }
}

fn install_manifest(resources: &std::path::Path, version: &str, stable: bool) -> [u8; 32] {
    install_manifest_platform(resources, version, stable, "linux", "x86_64")
}

fn install_manifest_platform(
    resources: &std::path::Path,
    version: &str,
    stable: bool,
    platform: &str,
    architecture: &str,
) -> [u8; 32] {
    std::fs::create_dir_all(resources).unwrap();
    let mut slots = vec![artifact(version, RuntimeSlot::Latest)];
    let (stable_release_set_sha256, stable_platform_manifest_sha256) = if stable {
        let stable_version = if version == "0.5.3" {
            "0.5.2"
        } else {
            "0.2.15"
        };
        slots.push(artifact(stable_version, RuntimeSlot::Stable));
        (Some("b".repeat(64)), Some("c".repeat(64)))
    } else {
        (None, None)
    };
    for slot in &mut slots {
        slot.manifest.platform = platform.into();
        slot.manifest.architecture = architecture.into();
        let name = match slot.slot {
            RuntimeSlot::Latest => "latest",
            RuntimeSlot::Stable => "stable",
        };
        let directory = resources
            .join("engines")
            .join(name)
            .join(&slot.manifest.runtime_version)
            .join("bin");
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(directory.join("nelomai-runtime"), b"synthetic-runtime").unwrap();
    }
    let manifest = ContainerManifestV1 {
        format_version: 1,
        container_version: version.to_owned(),
        release_set_id: format!("runtime-{version}"),
        minimum_runtime_contract: 1,
        maximum_runtime_contract: 1,
        stable_release_set_sha256,
        stable_platform_manifest_sha256,
        slots,
    };
    let bytes = serde_json::to_vec(&serde_json::to_value(manifest).unwrap()).unwrap();
    let key = SigningKey::from_bytes(&[41; 32]);
    let mut signed = CONTAINER_MANIFEST_SIGNATURE_DOMAIN.to_vec();
    signed.extend_from_slice(&bytes);
    std::fs::write(resources.join("container-manifest-v1.json"), bytes).unwrap();
    std::fs::write(
        resources.join("container-manifest-v1.sig"),
        key.sign(&signed).to_bytes(),
    )
    .unwrap();
    key.verifying_key().to_bytes()
}

fn selection_path(root: &std::path::Path) -> std::path::PathBuf {
    root.join("common/runtime-selection-v1.json")
}

#[test]
fn common_host_rejects_bad_manifest_before_constructing_secret_backend() {
    let data = tempfile::tempdir().unwrap();
    let resources = tempfile::tempdir().unwrap();
    let key = install_manifest(resources.path(), "0.2.16", false);
    std::fs::write(resources.path().join("container-manifest-v1.sig"), [0; 64]).unwrap();
    let result = nelomai_client_container::host::prepare_host(
        data.path(),
        resources.path(),
        Some(&key),
        "linux",
        "x86_64",
        || -> Records { panic!("unverified startup reached protected backend") },
    );
    assert!(result.is_err());
    assert!(!selection_path(data.path()).exists());
}

#[test]
fn common_host_rejects_second_owner_before_constructing_secret_backend() {
    let data = tempfile::tempdir().unwrap();
    let resources = tempfile::tempdir().unwrap();
    let key = install_manifest(resources.path(), "0.2.16", false);
    let _owner = ContainerOwnerLock::try_acquire(data.path()).unwrap();
    let result = nelomai_client_container::host::prepare_host(
        data.path(),
        resources.path(),
        Some(&key),
        "linux",
        "x86_64",
        || -> Records { panic!("secondary startup reached protected backend") },
    );
    assert!(result.is_err());
}

#[cfg(unix)]
#[test]
fn duplicate_owner_cannot_recover_live_updater_staging() {
    use nelomai_client_container::host::{prepare_host, CommonHost, HostNativePorts};
    use nelomai_client_container::SelectionStartupError;
    use nelomai_client_updater::PreparedCache;
    use std::io::{self, Write};

    let data = tempfile::tempdir().unwrap();
    let resources = tempfile::tempdir().unwrap();
    let key = install_manifest(resources.path(), "0.4.0", false);
    let records = Records::default();
    let prepare = || {
        prepare_host(
            data.path(),
            resources.path(),
            Some(&key),
            "linux",
            "x86_64",
            || records.clone(),
        )
    };
    let primary = prepare().unwrap();
    let cache_path = data.path().join("prepared-updates");
    let cache = PreparedCache::open(cache_path.clone()).unwrap();
    let mut staging = cache.begin().unwrap();
    staging.write_all(b"active download").unwrap();
    let recover = || -> Result<(), Box<dyn std::error::Error>> {
        let _prepared = prepare()?;
        PreparedCache::open(cache_path.clone())?.recover("0.4.0")?;
        Ok(())
    };
    let assert_duplicate_rejected = || {
        let failure = recover().unwrap_err();
        assert!(matches!(
            failure.downcast_ref::<SelectionStartupError>(),
            Some(SelectionStartupError::Io(error)) if error.kind() == io::ErrorKind::WouldBlock
        ));
        assert_eq!(std::fs::read(staging.path()).unwrap(), b"active download");
    };
    assert_duplicate_rejected();
    let host = CommonHost::from_prepared(
        primary,
        nelomai_client_api::ClientApi::new("http://127.0.0.1:9").unwrap(),
        nelomai_client_container::RuntimeClientProfile {
            platform: nelomai_contracts::Platform::Linux,
            platform_version: None,
            architecture: "x86_64".into(),
        },
        HostNativePorts {
            stop: Arc::new(NoNativeWork),
            force: Arc::new(nelomai_client_container::UnavailableRuntimeForceStop),
            background: Arc::new(NoNativeWork),
            updater: None,
            storage: None,
            relaunch: None,
        },
    )
    .unwrap();
    assert_duplicate_rejected();
    drop(host);
    recover().unwrap();
    assert!(
        !staging.path().exists(),
        "a new owner can recover stale staging"
    );
}

#[test]
fn common_host_preserves_runtime_record_across_version_rollback() {
    use nelomai_client_storage::{AuthStore, RuntimeStateStore};

    let data = tempfile::tempdir().unwrap();
    let resources = tempfile::tempdir().unwrap();
    let records = Records::default();
    let open = |version| {
        let key = install_manifest(resources.path(), version, false);
        nelomai_client_container::host::prepare_host(
            data.path(),
            resources.path(),
            Some(&key),
            "linux",
            "x86_64",
            || records.clone(),
        )
    };

    let old = open("0.3.0").unwrap();
    let original_runtime = old.storage.runtime.load().unwrap().unwrap();
    let original_auth = old.storage.auth.load().unwrap().unwrap();
    drop(old);

    let updated = open("0.4.1").unwrap();
    assert_eq!(updated.selection.target().runtime_version, "0.4.1");
    drop(updated);

    let rolled_back = open("0.3.0").expect("the previous runtime can reopen inventoried state");
    assert_eq!(
        rolled_back.storage.runtime.load().unwrap(),
        Some(original_runtime)
    );
    assert_eq!(
        rolled_back.storage.auth.load().unwrap(),
        Some(original_auth)
    );
}

#[test]
fn common_host_preserves_legacy_install_identity_after_completed_migration() {
    #[cfg(target_os = "macos")]
    if let Some(keychain) = std::env::var_os("NELOMAI_TEST_ROLLBACK_KEYCHAIN") {
        let keychain = keychain
            .into_string()
            .expect("expected a UTF-8 Keychain path");
        let current = std::process::Command::new("/usr/bin/security")
            .args(["default-keychain", "-d", "user"])
            .output()
            .unwrap();
        assert!(current.status.success());
        assert_eq!(
            std::str::from_utf8(&current.stdout).unwrap().trim(),
            format!("\"{keychain}\""),
            "native rollback test requires its disposable default Keychain"
        );
        use nelomai_client_storage::{SystemRecordFactory, SystemSecretStore};
        const ACCOUNT: &str = "nelomai-ci-rollback";
        assert_legacy_install_identity_after_completed_migration(
            &SystemSecretStore::new(ACCOUNT, None),
            || SystemRecordFactory::new(ACCOUNT, None),
        );
        return;
    }
    let records = Records::default();
    assert_legacy_install_identity_after_completed_migration(records.legacy(), || records.clone());
}

fn assert_legacy_install_identity_after_completed_migration<F: ProtectedRecordFactory>(
    legacy_store: &dyn SecretStore,
    create_records: impl Fn() -> F,
) {
    use nelomai_client_storage::{
        acknowledge_migration_bootstrap, AuthStore, FileMigrationJournal, FileSplitTunnelStore,
        LegacyMigrationSource, MigrationOutcome, RuntimeStateStore,
    };

    let data = tempfile::tempdir().unwrap();
    let resources = tempfile::tempdir().unwrap();
    assert!(legacy_store.load().unwrap().is_none());
    let mut legacy = StoredAuth::new_install();
    legacy.access_token = Some("synthetic-access".into());
    legacy.refresh_token = Some("synthetic-refresh".into());
    legacy_store.save(&legacy).unwrap();

    let open = |version| {
        let key = install_manifest(resources.path(), version, false);
        nelomai_client_container::host::prepare_host(
            data.path(),
            resources.path(),
            Some(&key),
            "linux",
            "x86_64",
            &create_records,
        )
    };
    let host = open("0.2.16").unwrap();
    let mut auth = host.storage.auth.load().unwrap().unwrap();
    auth.session_generation = Some(1);
    auth.confirmed_identity = Some(
        host.selection
            .manifest()
            .identity(RuntimeSlot::Latest, Some(1))
            .unwrap(),
    );
    host.storage.auth.save(&auth).unwrap();
    let mut runtime = host.storage.runtime.load().unwrap().unwrap();
    runtime.complete_legacy_cleanup();
    host.storage.runtime.save(&runtime).unwrap();

    let split = FileSplitTunnelStore::new(data.path());
    let journal = FileMigrationJournal::new(data.path().join("common/auth-migration-v1.json"));
    assert_eq!(
        acknowledge_migration_bootstrap(
            &LegacyMigrationSource::new(legacy_store, &split),
            &host.storage.auth,
            &host.storage.runtime,
            &journal,
        )
        .unwrap(),
        MigrationOutcome::Complete
    );
    drop(host);

    let updated = open("0.4.1").unwrap();
    assert_eq!(updated.selection.target().runtime_version, "0.4.1");
    drop(updated);

    let rollback_auth = legacy_store
        .load()
        .unwrap()
        .expect("the pre-migration app can still read its installation identity");
    assert_eq!(rollback_auth.install_secret, legacy.install_secret);
    assert!(rollback_auth.access_token.is_none());
    assert!(rollback_auth.refresh_token.is_none());
}

#[test]
fn durable_requested_intent_recovers_pending_and_next_startup_target_without_second_write() {
    use nelomai_client_container::{
        CleanupEngineRoleV1, CleanupEnvelopeV1, SwitchCoordinator, SwitchJournalV1,
    };
    let data = tempfile::tempdir().unwrap();
    let resources = tempfile::tempdir().unwrap();
    let key = install_manifest(resources.path(), "0.2.16", true);
    let records = Records::default();
    let host = nelomai_client_container::host::prepare_host(
        data.path(),
        resources.path(),
        Some(&key),
        "linux",
        "x86_64",
        || records.clone(),
    )
    .unwrap();
    let coordinator =
        SwitchCoordinator::open(host.owner.clone(), host.selection.manifest().clone()).unwrap();
    let target = nelomai_client_api::RuntimeTarget::from_identity(
        &host
            .selection
            .manifest()
            .identity(RuntimeSlot::Stable, None)
            .unwrap(),
    );
    let journal = SwitchJournalV1::requested(
        "11111111-1111-4111-8111-111111111111".into(),
        "b".repeat(64),
        None,
        Some("device-a".into()),
        "c".repeat(64),
        target.clone(),
        None,
        CleanupEnvelopeV1 {
            cleanup_contract_version: 1,
            lease_ids: vec![],
            redundant_session_ids: vec![],
            operations: vec![],
            engine_role: CleanupEngineRoleV1::Primary,
            background_reference: None,
        },
    );
    coordinator.begin_requested(journal.clone()).unwrap();
    // The only committed write is the Requested journal: simulate death before
    // any projection write, without modifying the committed journal afterward.
    assert_eq!(
        coordinator
            .status_for(host.selection.target())
            .unwrap()
            .pending_slot,
        Some(RuntimeSlot::Stable)
    );
    assert_eq!(host.selection.target().runtime_slot, RuntimeSlot::Latest);
    drop(coordinator);
    drop(host);
    let reopened = nelomai_client_container::host::prepare_host(
        data.path(),
        resources.path(),
        Some(&key),
        "linux",
        "x86_64",
        || records.clone(),
    )
    .unwrap();
    assert_eq!(reopened.selection.target(), &target);
    let coordinator = SwitchCoordinator::open(
        reopened.owner.clone(),
        reopened.selection.manifest().clone(),
    )
    .unwrap();
    assert_eq!(coordinator.snapshot().unwrap(), Some(journal));
}

#[test]
fn common_host_keeps_exclusive_owner_and_preserves_install_identity_on_reopen() {
    let data = tempfile::tempdir().unwrap();
    let resources = tempfile::tempdir().unwrap();
    let key = install_manifest(resources.path(), "0.2.16", false);
    let records = Records::default();
    let host = nelomai_client_container::host::prepare_host(
        data.path(),
        resources.path(),
        Some(&key),
        "linux",
        "x86_64",
        || records.clone(),
    )
    .unwrap();
    assert_eq!(host.selection.target().runtime_version, "0.2.16");
    assert_eq!(host.selection.target().runtime_slot, RuntimeSlot::Latest);
    assert!(host
        .selection
        .target()
        .identity(None)
        .unwrap()
        .session_generation
        .is_none());
    assert!(ContainerOwnerLock::try_acquire(data.path()).is_err());
    let first = records
        .values
        .lock()
        .unwrap()
        .get("auth-v1")
        .unwrap()
        .clone();
    drop(host);
    let _reopened = nelomai_client_container::host::prepare_host(
        data.path(),
        resources.path(),
        Some(&key),
        "linux",
        "x86_64",
        || records.clone(),
    )
    .unwrap();
    assert_eq!(
        records.values.lock().unwrap().get("auth-v1").unwrap(),
        &first
    );
}

#[cfg(unix)]
struct NoNativeWork;

#[cfg(unix)]
#[tokio::test]
async fn manual_upgrade_after_completed_logout_admits_only_empty_runtime_state() {
    use nelomai_client_container::host::{CommonHost, HostNativePorts};
    use nelomai_client_container::{
        CleanupEngineRoleV1, CleanupEnvelopeV1, LocalStopReceiptV1, SwitchJournalV1,
    };
    use nelomai_client_storage::{
        AuthStore, BrokerRequestKind, BrokerRequestV1, LogoutState, ProtectedAuthStore,
        ProtectedRuntimeStore, RuntimeAuthScope, RuntimeCleanupSnapshotV1, RuntimePaths,
        RuntimeStateStore, RuntimeStateV1, StoredPendingCompensationStop,
    };
    enum Retained {
        Empty,
        Work,
        ScopeOnly,
        StaleScope,
    }
    enum Auth {
        Pristine,
        LoggedOut,
        Active,
        InterruptedLogin,
    }
    for (retained, update_pending, auth_state, historical_completion) in [
        (Retained::Empty, false, Auth::InterruptedLogin, false),
        (Retained::Empty, false, Auth::Pristine, false),
        (Retained::Empty, false, Auth::LoggedOut, false),
        (Retained::Work, false, Auth::LoggedOut, false),
        (Retained::Work, false, Auth::LoggedOut, true),
        (Retained::ScopeOnly, false, Auth::LoggedOut, false),
        (Retained::ScopeOnly, false, Auth::Active, false),
        (Retained::StaleScope, false, Auth::Active, false),
        (Retained::ScopeOnly, false, Auth::InterruptedLogin, false),
        (Retained::Empty, true, Auth::LoggedOut, false),
        (Retained::Empty, false, Auth::Active, false),
    ] {
        let retained_work = matches!(retained, Retained::Work);
        let retained_scope = matches!(retained, Retained::ScopeOnly | Retained::StaleScope);
        let active_auth = matches!(auth_state, Auth::Active);
        let interrupted_login = matches!(auth_state, Auth::InterruptedLogin);
        let data = tempfile::tempdir().unwrap();
        let resources = tempfile::tempdir().unwrap();
        let key = install_manifest(resources.path(), "0.4.1", false);
        let records = Records::default();
        let open = || {
            CommonHost::open(
                data.path(),
                resources.path(),
                Some(&key),
                "linux",
                "x86_64",
                || records.clone(),
                nelomai_client_api::ClientApi::new("http://127.0.0.1:9").unwrap(),
                nelomai_client_container::RuntimeClientProfile {
                    platform: nelomai_contracts::Platform::Linux,
                    platform_version: None,
                    architecture: "x86_64".into(),
                },
                HostNativePorts {
                    stop: Arc::new(NoNativeWork),
                    force: Arc::new(nelomai_client_container::UnavailableRuntimeForceStop),
                    background: Arc::new(NoNativeWork),
                    updater: None,
                    storage: None,
                    relaunch: None,
                },
            )
            .unwrap()
        };
        let host = open();
        let auth = ProtectedAuthStore::new(records.record("auth-v1"));
        let mut auth_before = auth.load().unwrap().unwrap();
        if active_auth {
            auth_before.access_token = Some("synthetic-access".into());
            auth_before.refresh_token = Some("synthetic-refresh".into());
        }
        auth_before.logout_state = if matches!(auth_state, Auth::LoggedOut) {
            LogoutState::LoggedOut
        } else {
            LogoutState::Active
        };
        if !matches!(auth_state, Auth::Pristine) {
            auth_before.confirmed_identity = Some(host.native_target().identity(Some(7)).unwrap());
            auth_before.session_generation = Some(7);
        }
        let meta = auth_before.broker.as_mut().unwrap();
        if !matches!(auth_state, Auth::Pristine) {
            meta.confirmed_device_id = Some("device-a".into());
        }
        if interrupted_login {
            auth_before.auth_epoch += 1;
            meta.next_attempt += 1;
            meta.authentication_outcome_unknown = true;
            meta.pending_login_account = Some("synthetic".into());
            meta.pending_request = Some(BrokerRequestV1 {
                kind: BrokerRequestKind::Login,
                operation_id: "22222222-2222-4222-8222-222222222222".into(),
                attempt: meta.next_attempt,
                auth_epoch: auth_before.auth_epoch,
                source_identity: auth_before.confirmed_identity.clone(),
                source_device_id: meta.confirmed_device_id.clone(),
                prior_login_outcome_unknown: false,
                resume: None,
                refresh: None,
            });
        }
        auth.save(&auth_before).unwrap();
        let old_paths = RuntimePaths::new(data.path(), RuntimeSlot::Latest, "0.4.1").unwrap();
        let old = ProtectedRuntimeStore::new(records.record(old_paths.namespace()), old_paths);
        let mut old_state = old.load().unwrap().unwrap();
        if retained_work {
            old_state.pending_compensation_stop = Some(StoredPendingCompensationStop {
                restore_killswitch_off: false,
                background_cleanup: false,
                start_operation_id: None,
                inferred_release: false,
                operation_id: "old-stop".into(),
                lease_id: "old-lease".into(),
                recovery_contract_version: None,
                redundant_session_id: None,
                accept_warm: false,
                failure_code: None,
            });
            old.save(&old_state).unwrap();
        } else if retained_scope {
            old_state.auth_scope = Some(RuntimeAuthScope {
                auth_epoch: auth_before.auth_epoch,
                family: if matches!(retained, Retained::StaleScope) {
                    "previous-login".into()
                } else {
                    auth_before.broker.as_ref().unwrap().family.clone()
                },
                identity: auth_before.confirmed_identity.clone().unwrap(),
            });
            old.save(&old_state).unwrap();
        }
        let update_path = data.path().join("common/update-journal-v1.json");
        let update = serde_json::to_vec(&serde_json::json!({
            "schema_version": 1,
            "operation_id": "11111111-1111-4111-8111-111111111111",
            "source_container": "0.4.1",
            "source_runtime": auth_before.confirmed_identity,
            "target_container": "0.4.2",
            "previous_slot": "latest",
            "phase": "installer_opened",
        }))
        .unwrap();
        if update_pending {
            std::fs::write(&update_path, &update).unwrap();
        }
        drop(host);
        assert_eq!(install_manifest(resources.path(), "0.4.2", false), key);
        let paths = RuntimePaths::new(data.path(), RuntimeSlot::Latest, "0.4.2").unwrap();
        let selected = ProtectedRuntimeStore::new(records.record(paths.namespace()), paths);
        if retained_work || retained_scope {
            // Model a previously admitted namespace. The old version can
            // still own work, hold the active session, or retain idle scope.
            let previous_selection = std::fs::read(selection_path(data.path())).unwrap();
            let prepare = || {
                nelomai_client_container::host::prepare_host(
                    data.path(),
                    resources.path(),
                    Some(&key),
                    "linux",
                    "x86_64",
                    || records.clone(),
                )
            };
            let previous_install = prepare().unwrap();
            let previous_target = previous_install.selection.target().clone();
            selected
                .save(&RuntimeStateV1::empty(selected.paths(), false))
                .unwrap();
            drop(previous_install);
            if retained_work || active_auth || interrupted_login {
                std::fs::write(selection_path(data.path()), &previous_selection).unwrap();
            }
            if retained_work {
                *records.fail_once.lock().unwrap() = Some(selected.paths().namespace().into());
                assert!(prepare().is_err());
                assert_eq!(
                    std::fs::read(selection_path(data.path())).unwrap(),
                    previous_selection,
                    "a failed fence write must not commit the new selection"
                );
            }
            if historical_completion {
                // Reuse a terminal journal for the same target from an earlier
                // install. It predates the outstanding retained operation.
                let operation_id = "33333333-3333-4333-8333-333333333333".to_owned();
                let fingerprint = "a".repeat(64);
                let snapshot = RuntimeCleanupSnapshotV1 {
                    slot: RuntimeSlot::Latest,
                    runtime_version: "0.4.1".into(),
                    auth_scope: None,
                    lease_ids: vec![],
                    redundant_session_ids: vec![],
                    operations: vec![],
                    cleanup_only: true,
                };
                let envelope = CleanupEnvelopeV1::from_runtime_snapshot(
                    &snapshot,
                    CleanupEngineRoleV1::Primary,
                    None,
                )
                .unwrap();
                let mut journal = serde_json::to_value(SwitchJournalV1::requested(
                    operation_id.clone(),
                    "b".repeat(64),
                    None,
                    None,
                    fingerprint.clone(),
                    previous_target,
                    None,
                    envelope,
                ))
                .unwrap();
                journal["phase"] = serde_json::json!("complete");
                journal["decision"] = serde_json::json!("apply");
                journal["resume_operation_id"] =
                    serde_json::json!("44444444-4444-4444-8444-444444444444");
                journal["local_stop_receipt"] = serde_json::to_value(LocalStopReceiptV1 {
                    operation_id,
                    source_scope_fingerprint: fingerprint,
                    runtime_slot: snapshot.slot,
                    runtime_version: snapshot.runtime_version.clone(),
                    forced: false,
                })
                .unwrap();
                journal["runtime_snapshot"] = serde_json::to_value(snapshot).unwrap();
                std::fs::write(
                    data.path().join("common/runtime-switch-v1.json"),
                    serde_json::to_vec(&journal).unwrap(),
                )
                .unwrap();
            }
        }
        let host = open();
        let blocked = retained_work || update_pending || active_auth;
        assert_eq!(
            host.coordinator().before_tunnel_start().await.is_err(),
            blocked
        );
        drop(host);
        if retained_scope && !active_auth && !interrupted_login {
            // Also recover records fenced by a previous attempt.
            selected
                .save(&RuntimeStateV1::empty(selected.paths(), true))
                .unwrap();
        }
        let host = open();
        assert_eq!(
            host.coordinator().before_tunnel_start().await.is_err(),
            blocked,
            "restarting the owner must preserve the cleanup requirement"
        );
        assert_eq!(
            selected.load().unwrap(),
            Some(RuntimeStateV1::empty(selected.paths(), blocked))
        );
        assert_eq!(old.load().unwrap().as_ref(), Some(&old_state));
        assert_eq!(auth.load().unwrap(), Some(auth_before));
        if update_pending {
            assert_eq!(std::fs::read(update_path).unwrap(), update);
        }
        if retained_work {
            drop(host);
            // Simulate the durable result of finishing the older cleanup.
            old_state.pending_compensation_stop = None;
            old.save(&old_state).unwrap();
            let host = open();
            host.coordinator().before_tunnel_start().await.unwrap();
            assert_eq!(
                selected.load().unwrap(),
                Some(RuntimeStateV1::empty(selected.paths(), false))
            );
        }
    }
}
#[cfg(unix)]
#[async_trait::async_trait]
impl nelomai_client_container::LocalAuthStop for NoNativeWork {
    async fn stop_local(&self) -> Result<(), nelomai_client_container::BrokerError> {
        Ok(())
    }
}
#[cfg(unix)]
#[async_trait::async_trait]
impl nelomai_client_container::ipc::PrivateBackgroundDispatcher for NoNativeWork {
    async fn prepare_revocation(
        &self,
        _: u64,
    ) -> Result<(), nelomai_client_container::BrokerError> {
        Ok(())
    }
    async fn dispatch(
        &self,
        _: nelomai_client_container::NativeAuthRequest,
        _: nelomai_client_container::ipc::BackgroundAction,
    ) -> Result<
        Option<nelomai_client_api::TokenResponse>,
        nelomai_client_container::NativeAuthFailure,
    > {
        panic!("logged-out startup must not issue native credentials")
    }
}

#[cfg(unix)]
#[test]
fn windows_runtime_handoff_fences_native_engine_creation_until_restart() {
    use nelomai_client_container::{
        host::{CommonHost, HostNativePorts},
        CleanupEngineRoleV1, CleanupEnvelopeV1, LocalStopReceiptV1, SwitchJournalV1,
    };
    use nelomai_client_storage::RuntimeCleanupSnapshotV1;

    let data = tempfile::tempdir().unwrap();
    let resources = tempfile::tempdir().unwrap();
    let key = install_manifest_platform(resources.path(), "0.2.16", true, "windows", "x86_64");
    let host = CommonHost::open(
        data.path(),
        resources.path(),
        Some(&key),
        "windows",
        "x86_64",
        Records::default,
        nelomai_client_api::ClientApi::new("http://127.0.0.1:9").unwrap(),
        nelomai_client_container::RuntimeClientProfile {
            platform: nelomai_contracts::Platform::Windows,
            platform_version: None,
            architecture: "x86_64".into(),
        },
        HostNativePorts {
            stop: Arc::new(NoNativeWork),
            force: Arc::new(nelomai_client_container::UnavailableRuntimeForceStop),
            background: Arc::new(NoNativeWork),
            updater: None,
            storage: None,
            relaunch: None,
        },
    )
    .unwrap();
    for (selected_slot, pending_slot, blocked) in [
        (RuntimeSlot::Latest, None, false),
        (RuntimeSlot::Latest, Some(RuntimeSlot::Stable), true),
        (RuntimeSlot::Stable, None, true),
        (RuntimeSlot::Latest, None, false),
    ] {
        let selection = SlotSelectionV1 {
            container_version: "0.2.16".into(),
            selected_slot,
            pending_slot,
        };
        std::fs::write(
            selection_path(data.path()),
            selection.to_persisted_bytes().unwrap(),
        )
        .unwrap();
        for version in [false, true] {
            assert_eq!(
                host.runtime_switch_blocks_native_start(version).unwrap(),
                blocked
            );
        }
    }

    let operation_id = "11111111-1111-4111-8111-111111111111".to_owned();
    let fingerprint = "a".repeat(64);
    let snapshot = RuntimeCleanupSnapshotV1 {
        slot: RuntimeSlot::Stable,
        runtime_version: "0.2.15".into(),
        auth_scope: None,
        lease_ids: vec![],
        redundant_session_ids: vec![],
        operations: vec![],
        cleanup_only: true,
    };
    let envelope =
        CleanupEnvelopeV1::from_runtime_snapshot(&snapshot, CleanupEngineRoleV1::Primary, None)
            .unwrap();
    let mut journal = serde_json::to_value(SwitchJournalV1::requested(
        operation_id.clone(),
        "b".repeat(64),
        None,
        None,
        fingerprint.clone(),
        host.native_target().clone(),
        None,
        envelope,
    ))
    .unwrap();
    let receipt = LocalStopReceiptV1 {
        operation_id,
        source_scope_fingerprint: fingerprint,
        runtime_slot: snapshot.slot,
        runtime_version: snapshot.runtime_version.clone(),
        forced: true,
    };
    let journal_path = data.path().join("common/runtime-switch-v1.json");
    journal["runtime_snapshot"] = serde_json::json!(snapshot);
    for (phase, version_blocked) in [
        ("requested", true),
        ("cleanup_handed_off", true),
        ("runtime_stopping", false),
        ("local_stopped", true),
    ] {
        journal["phase"] = serde_json::json!(phase);
        journal["force_stop_requested"] =
            serde_json::json!(matches!(phase, "runtime_stopping" | "local_stopped"));
        if phase == "local_stopped" {
            journal["local_stop_receipt"] = serde_json::json!(receipt);
        }
        std::fs::write(&journal_path, serde_json::to_vec(&journal).unwrap()).unwrap();
        assert!(
            host.runtime_switch_blocks_native_start(false).unwrap(),
            "{phase}"
        );
        assert_eq!(
            host.runtime_switch_blocks_native_start(true).unwrap(),
            version_blocked,
            "{phase}"
        );
    }
}

#[cfg(unix)]
#[tokio::test]
async fn signed_out_android_upgrade_admits_login_without_authorizing_vpn() {
    use axum::{routing::post, Json, Router};
    use nelomai_client_container::{
        host::*, ipc::*, BrokerAuthState, RuntimeClientProfile, UnavailableRuntimeForceStop,
    };
    use nelomai_client_core::{RuntimeAuthProvider, RuntimeStartPreflight, RuntimeWriterGates};
    use nelomai_client_storage::*;
    use serde_json::json;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_url = format!("http://{}", listener.local_addr().unwrap());
    let router = Router::new().route(
        "/api/client/v1/auth/login",
        post(|| async {
            Json(json!({
                "api_version":"1", "request_id":"fixture", "token_type":"Bearer",
                "access_token":"test-access", "access_expires_in":900,
                "refresh_token":"test-refresh", "refresh_expires_in":3600,
                "access":{"state":"active","can_login":true,"can_connect":true,"expires_at":null},
                "device":{"id":"device","name":"fixture","platform":"android",
                    "container_version":"0.3.15","runtime_version":"0.3.15",
                    "runtime_contract_version":1,"runtime_slot":"latest","session_generation":8}
            }))
        }),
    );
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });

    for (confirmed_logout, push_pending, terminal_transition, login_interrupted) in [
        (false, false, None, false),
        (true, false, None, false),
        (true, false, Some(true), false),
        (true, false, Some(false), false),
        (true, true, None, false),
        (false, false, None, true),
        (true, false, Some(true), true),
    ] {
        let data = tempfile::tempdir().unwrap();
        let resources = tempfile::tempdir().unwrap();
        let key = install_manifest_platform(resources.path(), "0.3.14", true, "android", "aarch64");
        let records = Records::default();
        let open = || {
            CommonHost::open(
                data.path(),
                resources.path(),
                Some(&key),
                "android",
                "aarch64",
                || records.clone(),
                nelomai_client_api::ClientApi::new(&api_url).unwrap(),
                RuntimeClientProfile {
                    platform: nelomai_contracts::Platform::Android,
                    platform_version: None,
                    architecture: "aarch64".into(),
                },
                HostNativePorts {
                    stop: Arc::new(NoNativeWork),
                    force: Arc::new(UnavailableRuntimeForceStop),
                    background: Arc::new(NoNativeWork),
                    updater: None,
                    storage: None,
                    relaunch: None,
                },
            )
        };
        let old = open().unwrap();
        let identity = old.native_target().identity(Some(7)).unwrap();
        drop(old);
        let auth = ProtectedAuthStore::new(records.record("auth-v1"));
        let mut previous_auth = auth.load().unwrap().unwrap();
        if confirmed_logout {
            previous_auth.auth_epoch = 2;
            previous_auth.session_generation = Some(7);
            previous_auth.confirmed_identity = Some(identity.clone());
            previous_auth.logout_state = LogoutState::LoggedOut;
            let metadata = previous_auth.broker.as_mut().unwrap();
            metadata.next_attempt = 2;
            metadata.confirmed_device_id = Some("previous-device".into());
            metadata.pending_push_cleanup_epoch = push_pending.then_some(previous_auth.auth_epoch);
            if let Some(terminal) = terminal_transition {
                metadata
                    .transition_authorities
                    .push(previous_android_transition(
                        identity,
                        &metadata.family,
                        terminal,
                    ));
            }
            auth.save(&previous_auth).unwrap();
        }

        if login_interrupted {
            previous_auth.auth_epoch += 1;
            previous_auth.logout_state = LogoutState::Active;
            let metadata = previous_auth.broker.as_mut().unwrap();
            metadata.next_attempt += 1;
            metadata.pending_login_account = Some("synthetic".into());
            metadata.authentication_outcome_unknown = true;
            metadata.pending_request = Some(BrokerRequestV1 {
                refresh: None,
                kind: BrokerRequestKind::Login,
                operation_id: uuid::Uuid::new_v4().to_string(),
                attempt: metadata.next_attempt,
                auth_epoch: previous_auth.auth_epoch,
                source_identity: previous_auth.confirmed_identity.clone(),
                source_device_id: metadata.confirmed_device_id.clone(),
                prior_login_outcome_unknown: false,
                resume: None,
            });
            auth.save(&previous_auth).unwrap();
        }

        install_manifest_platform(resources.path(), "0.3.15", true, "android", "aarch64");
        let paths = RuntimePaths::new(data.path(), RuntimeSlot::Latest, "0.3.15").unwrap();
        if terminal_transition == Some(false) {
            assert!(open()
                .unwrap()
                .coordinator()
                .before_tunnel_start()
                .await
                .is_err());
            assert_eq!(auth.load().unwrap().unwrap(), previous_auth);
            continue;
        }
        if confirmed_logout && !push_pending && terminal_transition.is_none() {
            // Simulate an interrupted upgrade with unresolved Logout in the old namespace.
            let old = RuntimePaths::new(data.path(), RuntimeSlot::Latest, "0.3.14").unwrap();
            let intent = old
                .operational_state
                .with_file_name("logout-intent-v1.json");
            std::fs::create_dir_all(intent.parent().unwrap()).unwrap();
            std::fs::write(&intent, b"unresolved logout").unwrap();
            let blocked = open().unwrap();
            assert!(blocked.coordinator().before_tunnel_start().await.is_err());
            let quarantined =
                ProtectedRuntimeStore::new(records.record(paths.namespace()), paths.clone());
            assert!(quarantined.load().unwrap().unwrap().cleanup_only);
            drop(blocked);
            assert_eq!(std::fs::read(&intent).unwrap(), b"unresolved logout");
            std::fs::remove_file(intent).unwrap();

            *records.fail_once.lock().unwrap() = Some(paths.namespace().into());
            assert!(open().is_err());
            assert!(quarantined.load().unwrap().unwrap().cleanup_only);
        }

        for _ in 0..2 {
            let host = open().unwrap();
            let expected = if login_interrupted {
                BrokerAuthState::AuthenticationOutcomeUnknown
            } else {
                BrokerAuthState::LoggedOut
            };
            assert_eq!(host.broker().auth_state().await.unwrap(), expected);
            host.coordinator().before_tunnel_start().await.unwrap();
            assert_eq!(auth.load().unwrap().unwrap(), previous_auth);
        }
        let host = open().unwrap();
        let view = host.selection().await.unwrap();
        assert_eq!(view.target.container_version, "0.3.15");
        let runtime = RuntimeRecordOwner::new(ProtectedRuntimeStore::new(
            records.record(paths.namespace()),
            paths,
        ));
        let child = Arc::new(ChildAdmission::new(
            view.incarnation.clone(),
            Arc::new(RuntimeWriterGates::default()),
            Arc::new(RuntimeRecordInventory::new(runtime, vec![])),
        ));
        let (parent, socket) = private_socketpair().unwrap();
        let uid = unsafe { libc::geteuid() };
        host.attach_android(
            parent,
            std::process::id(),
            uid,
            uid,
            &RuntimeAttachRequest {
                target: view.target,
                session_generation: view.session_generation,
                incarnation: view.incarnation,
            },
        )
        .await
        .unwrap();
        let client = PrivateRuntimeAuthClient::new(socket, child, Arc::new(NoNativeWork));
        assert!(matches!(
            client.owner_request(HostRequestV1::RuntimeReady).await,
            Ok(HostResponseV1::Done)
        ));
        assert!(client.access(None).await.is_err());
        assert!(client.check_start_barrier().is_err());
        if login_interrupted {
            assert!(client
                .login(nelomai_client_api::RuntimeLogin {
                    login: "another-account".into(),
                    password: "synthetic".into(),
                    device_name: "fixture".into(),
                })
                .await
                .is_err());
            assert_eq!(auth.load().unwrap().unwrap(), previous_auth);
        }
        let access = client
            .login(nelomai_client_api::RuntimeLogin {
                login: "synthetic".into(),
                password: "synthetic".into(),
                device_name: "fixture".into(),
            })
            .await
            .unwrap();
        assert_eq!(access.identity().session_generation, Some(8));
        client.check_start_barrier().unwrap();
    }
    server.abort();
}

#[cfg(unix)]
fn previous_android_transition(
    identity: nelomai_contracts::RuntimeIdentity,
    family: &str,
    terminal: bool,
) -> nelomai_client_storage::TransitionAuthorityV1 {
    use nelomai_client_storage::*;
    let reconcile_id = uuid::Uuid::new_v4().to_string();
    let resume_id = uuid::Uuid::new_v4().to_string();
    let target = nelomai_contracts::RuntimeIdentity {
        session_generation: None,
        ..identity.clone()
    };
    let source = nelomai_contracts::RuntimeIdentity {
        session_generation: Some(6),
        runtime_version: "0.3.13".into(),
        container_version: "0.3.13".into(),
        ..identity.clone()
    };
    TransitionAuthorityV1 {
        schema_version: 1,
        reconcile_operation_id: reconcile_id.clone(),
        request_fingerprint: "a".repeat(64),
        source_auth_epoch: 1,
        source_family: family.into(),
        source_identity: Some(source.clone()),
        source_device_id: "previous-device".into(),
        source_scope_fingerprint: "b".repeat(64),
        expected_session_generation: Some(6),
        target_identity: target.clone(),
        cleanup_contract_version: 1,
        cleanup_access_proof: "old-test-access".into(),
        resume_refresh_proof: "old-test-refresh".into(),
        legacy_refresh_completed: false,
        superseded_by: None,
        dispatch_state: if terminal {
            TransitionDispatchStateV1::ResponseKnown
        } else {
            TransitionDispatchStateV1::OutcomeUnknown
        },
        reconcile_receipt: terminal.then(|| TransitionReconcileReceiptV1 {
            state: "clean".into(),
            operation_id: reconcile_id.clone(),
            retired_lease_ids: Vec::new(),
            retired_session_ids: Vec::new(),
            retired_operation_ids: Vec::new(),
            retry_after_seconds: None,
        }),
        resume_ticket: terminal.then(|| BrokerRequestV1 {
            refresh: None,
            kind: BrokerRequestKind::Resume,
            operation_id: resume_id.clone(),
            attempt: 1,
            auth_epoch: 1,
            source_identity: Some(source),
            source_device_id: Some("previous-device".into()),
            prior_login_outcome_unknown: false,
            resume: Some(StoredResumeArgumentsV1 {
                reconcile_operation_id: reconcile_id.clone(),
                decision: "apply".into(),
                target: target.clone(),
                expected_session_generation: Some(6),
            }),
        }),
        resume_evidence: terminal.then(|| TransitionResumeEvidenceV1 {
            operation_id: resume_id,
            reconcile_operation_id: reconcile_id,
            decision: "apply".into(),
            target_identity: target,
            identity,
            access_token: "old-test-resumed-access".into(),
            token_type: "Bearer".into(),
            access_expires_in: 900,
        }),
    }
}

#[cfg(unix)]
#[tokio::test(start_paused = true)]
async fn android_runtime_selection_cannot_start_without_an_owner_confirmation() {
    use nelomai_client_api::RuntimeTarget;
    use nelomai_client_container::{
        host::*, ipc::*, CleanupEngineRoleV1, CleanupEnvelopeV1, LocalStopReceiptV1,
        SwitchJournalV1,
    };
    use nelomai_client_storage::{
        AuthStore, ProtectedAuthStore, RuntimeAuthScope, RuntimeCleanupSnapshotV1,
    };
    use serde_json::json;
    use sha2::{Digest, Sha256};
    use std::time::Duration;
    use tokio::{io::DuplexStream, time::Instant};

    async fn request(client: &mut DuplexStream, id: u64, request: HostRequestV1) -> FrameV1 {
        let deadline = Instant::now() + REQUEST_BUDGET;
        write_frame(
            client,
            FrameV1::new(id, MessageV1::Request(AuthRequestV1::Owner { request })),
            deadline,
        )
        .await
        .unwrap();
        read_frame(client, deadline).await.unwrap()
    }

    async fn ack(client: &mut DuplexStream, id: u64, ack: ControlAckV1) {
        write_frame(
            client,
            FrameV1::new(id, MessageV1::Ack(ack)),
            Instant::now() + REQUEST_BUDGET,
        )
        .await
        .unwrap();
    }

    struct Consent(Mutex<std::collections::VecDeque<bool>>, Mutex<Vec<u32>>);
    #[async_trait::async_trait]
    impl ShutdownConsent for Consent {
        async fn confirm(
            &self,
            action: ShutdownAction,
            pid: Option<u32>,
            deadline: Option<Instant>,
        ) -> bool {
            assert_eq!(action, ShutdownAction::RuntimeSwitch);
            assert_eq!(pid, Some(999));
            assert!(deadline.is_some_and(|deadline| deadline > Instant::now()));
            let approved = self.0.lock().unwrap().pop_front().unwrap();
            if approved {
                tokio::time::sleep(Duration::from_secs(7)).await;
            }
            approved
        }

        fn delayed_runtime_switch_failed(&self, pid: u32) {
            self.1.lock().unwrap().push(pid);
        }
    }

    #[derive(Default)]
    struct SlowRelaunch {
        calls: Mutex<Vec<u32>>,
        released: Mutex<Vec<(u32, bool)>>,
        release: tokio::sync::Notify,
    }
    #[async_trait::async_trait]
    impl NativeRuntimeRelaunch for SlowRelaunch {
        async fn relaunch_runtime(
            &self,
            pid: u32,
        ) -> Result<(), nelomai_client_container::BrokerError> {
            self.calls.lock().unwrap().push(pid);
            tokio::time::sleep(Duration::from_secs(10)).await;
            Ok(())
        }

        async fn release_owner_reload(
            &self,
            pid: u32,
            success: bool,
        ) -> Result<(), nelomai_client_container::BrokerError> {
            self.released.lock().unwrap().push((pid, success));
            self.release.notify_one();
            Ok(())
        }
    }

    #[derive(Default)]
    struct StopWindows(Mutex<Vec<Duration>>);
    #[async_trait::async_trait]
    impl nelomai_client_container::RuntimeForceStop for StopWindows {
        fn stable_stop_window(&self, budget: Duration) {
            self.0.lock().unwrap().push(budget);
        }

        async fn force_stop(&self, _: &str) -> Result<(), nelomai_client_container::BrokerError> {
            Err(nelomai_client_container::BrokerError::RecoveryRequired)
        }
    }

    enum Command {
        Select,
        EarlyFailure,
        LatePrepareFailure,
        Superseded,
        LateStopFailure,
        DropStopWaiter,
        Reverse,
        Restart,
    }
    for (from, to, case) in [
        (RuntimeSlot::Stable, RuntimeSlot::Latest, Command::Select),
        (RuntimeSlot::Latest, RuntimeSlot::Stable, Command::Select),
        (
            RuntimeSlot::Stable,
            RuntimeSlot::Latest,
            Command::EarlyFailure,
        ),
        (
            RuntimeSlot::Stable,
            RuntimeSlot::Latest,
            Command::LatePrepareFailure,
        ),
        (
            RuntimeSlot::Latest,
            RuntimeSlot::Stable,
            Command::Superseded,
        ),
        (
            RuntimeSlot::Latest,
            RuntimeSlot::Stable,
            Command::LateStopFailure,
        ),
        (
            RuntimeSlot::Stable,
            RuntimeSlot::Latest,
            Command::LateStopFailure,
        ),
        (
            RuntimeSlot::Stable,
            RuntimeSlot::Latest,
            Command::DropStopWaiter,
        ),
        (RuntimeSlot::Stable, RuntimeSlot::Latest, Command::Reverse),
        (RuntimeSlot::Latest, RuntimeSlot::Stable, Command::Reverse),
        (RuntimeSlot::Stable, RuntimeSlot::Latest, Command::Restart),
        (RuntimeSlot::Latest, RuntimeSlot::Stable, Command::Restart),
    ] {
        let select = !matches!(case, Command::Reverse | Command::Restart);
        let restart = matches!(case, Command::Restart);
        let data = tempfile::tempdir().unwrap();
        let resources = tempfile::tempdir().unwrap();
        let key = install_manifest_platform(resources.path(), "0.2.16", true, "android", "aarch64");
        let selection = selection_path(data.path());
        std::fs::create_dir_all(selection.parent().unwrap()).unwrap();
        std::fs::write(
            &selection,
            SlotSelectionV1 {
                container_version: "0.2.16".into(),
                selected_slot: from,
                pending_slot: None,
            }
            .to_persisted_bytes()
            .unwrap(),
        )
        .unwrap();
        let records = Records::default();
        let relaunch = Arc::new(SlowRelaunch::default());
        let windows = Arc::new(StopWindows::default());
        let host = CommonHost::open(
            data.path(),
            resources.path(),
            Some(&key),
            "android",
            "aarch64",
            || records.clone(),
            nelomai_client_api::ClientApi::new("http://127.0.0.1:9").unwrap(),
            nelomai_client_container::RuntimeClientProfile {
                platform: nelomai_contracts::Platform::Android,
                platform_version: None,
                architecture: "aarch64".into(),
            },
            HostNativePorts {
                stop: Arc::new(NoNativeWork),
                force: windows.clone(),
                background: Arc::new(NoNativeWork),
                updater: None,
                storage: None,
                relaunch: Some(relaunch.clone()),
            },
        )
        .unwrap();
        let selected = host.selection().await.unwrap();
        assert_eq!(selected.target.runtime_slot, from);
        let source = selected.target.identity(Some(7)).unwrap();
        let target = RuntimeTarget {
            runtime_slot: to,
            runtime_version: match to {
                RuntimeSlot::Latest => "0.2.16",
                RuntimeSlot::Stable => "0.2.15",
            }
            .into(),
            ..selected.target.clone()
        };
        let (owner, mut client) = tokio::io::duplex(8192);
        let active = selected.target.clone();
        let uid = unsafe { libc::geteuid() };
        host.attach_android(
            owner,
            999,
            uid,
            uid,
            &RuntimeAttachRequest {
                target: selected.target,
                session_generation: selected.session_generation,
                incarnation: selected.incarnation,
            },
        )
        .await
        .unwrap();
        let response = request(&mut client, 1, HostRequestV1::RuntimeSelect { slot: to }).await;
        assert!(
            matches!(response.message,
                MessageV1::Response(AuthResponseV1::Owner {
                    response: HostResponseV1::RuntimeStatus { ref status },
                }) if status.active_slot == from && status.selected_slot == from && status.pending_slot.is_none()),
            "an unconfirmed switch must return the original selection, got {response:?}",
        );
        assert!(host.coordinator().snapshot().unwrap().is_none());

        let auth = ProtectedAuthStore::new(records.record("auth-v1"));
        let mut state = auth.load().unwrap().unwrap();
        let meta = state.broker.as_mut().unwrap();
        meta.confirmed_device_id = Some("device-a".into());
        let scope = RuntimeAuthScope {
            auth_epoch: state.auth_epoch,
            family: meta.family.clone(),
            identity: source.clone(),
        };
        state.confirmed_identity = Some(source.clone());
        state.session_generation = Some(7);
        state.refresh_token = Some("fixture-refresh".into());
        state.access_token = Some("fixture-access".into());
        auth.save(&state).unwrap();

        let snapshot = RuntimeCleanupSnapshotV1 {
            slot: from,
            runtime_version: source.runtime_version.clone(),
            auth_scope: Some(scope.clone()),
            lease_ids: vec![],
            redundant_session_ids: vec![],
            operations: vec![],
            cleanup_only: false,
        };
        let fingerprint = format!(
            "{:x}",
            Sha256::digest(
                serde_json::to_vec(&json!({
                    "auth_epoch": scope.auth_epoch, "family": scope.family, "identity": source,
                    "device_id": "device-a",
                }))
                .unwrap()
            )
        );
        let operation_id = uuid::Uuid::new_v4().to_string();
        let mut prepared = serde_json::to_value(SwitchJournalV1::requested(
            operation_id.clone(),
            "b".repeat(64),
            Some(source),
            Some("device-a".into()),
            fingerprint.clone(),
            target.clone(),
            Some(7),
            CleanupEnvelopeV1::from_runtime_snapshot(&snapshot, CleanupEngineRoleV1::Primary, None)
                .unwrap(),
        ))
        .unwrap();
        prepared["runtime_snapshot"] = json!(snapshot);
        let journal = data.path().join("common/runtime-switch-v1.json");
        for (request_id, phase) in [(2, "requested"), (3, "cleanup_handed_off")] {
            prepared["phase"] = json!(phase);
            std::fs::write(&journal, serde_json::to_vec(&prepared).unwrap()).unwrap();
            assert_eq!(
                host.android_selection().await.unwrap().0.pending_slot,
                Some(to)
            );
            let handoff = request(&mut client, request_id, HostRequestV1::RuntimeCancel).await;
            assert!(
                matches!(
                    handoff.message,
                    MessageV1::Control(ControlV1::Prepare { .. })
                ),
                "cancel must proceed without asking for confirmation first: {handoff:?}"
            );

            let (settling, authorization) = host.android_selection().await.unwrap();
            let authorization = serde_json::to_value(authorization).unwrap();
            assert_eq!(settling.pending_slot, None);
            assert_eq!(settling.session_generation, Some(7));
            assert_eq!(authorization["blocked"], false);
            assert!(authorization["scope"].is_string());
            assert_eq!(authorization["start_blocked"], true, "{phase}");

            let deadline = Instant::now() + REQUEST_BUDGET;
            write_frame(
                &mut client,
                FrameV1::new(
                    handoff.id,
                    MessageV1::Ack(ControlAckV1::Error {
                        error: PrivateError::RecoveryRequired,
                    }),
                ),
                deadline,
            )
            .await
            .unwrap();
            let failed_cancel = read_frame(&mut client, deadline).await.unwrap();
            assert_eq!(failed_cancel.id, request_id);
            assert!(matches!(
                failed_cancel.message,
                MessageV1::Response(AuthResponseV1::Error {
                    error: PrivateError::RecoveryRequired
                })
            ));
            let (_, after_failure) = host.android_selection().await.unwrap();
            assert_eq!(serde_json::to_value(after_failure).unwrap(), authorization);
        }

        let mut completed = prepared.clone();
        completed["phase"] = json!("complete");
        completed["decision"] = json!("cancel");
        completed["resume_operation_id"] = json!(uuid::Uuid::new_v4());
        completed["local_stop_receipt"] = json!(LocalStopReceiptV1 {
            operation_id,
            source_scope_fingerprint: fingerprint,
            runtime_slot: from,
            runtime_version: snapshot.runtime_version.clone(),
            forced: false,
        });
        std::fs::write(&journal, serde_json::to_vec(&completed).unwrap()).unwrap();
        let (restored, authorization) = host.android_selection().await.unwrap();
        assert_eq!(restored.pending_slot, None);
        assert_eq!(
            serde_json::to_value(authorization).unwrap()["start_blocked"],
            false
        );

        // A previous client might have left an unconfirmed restart, or already
        // completed Apply while its old UI remains alive. Both need new consent.
        let (phase_before, selection_before, expected_scope) = if select {
            (completed, from, from)
        } else if restart {
            prepared["phase"] = json!("requested");
            (prepared, from, from)
        } else {
            state.confirmed_identity = Some(target.identity(Some(8)).unwrap());
            state.session_generation = Some(8);
            auth.save(&state).unwrap();
            completed["decision"] = json!("apply");
            (completed, to, to)
        };
        let journal_before = serde_json::to_vec(&phase_before).unwrap();
        std::fs::write(&journal, &journal_before).unwrap();
        let selected_bytes = SlotSelectionV1 {
            container_version: "0.2.16".into(),
            selected_slot: selection_before,
            pending_slot: None,
        }
        .to_persisted_bytes()
        .unwrap();
        std::fs::write(&selection, &selected_bytes).unwrap();

        let consent = Arc::new(Consent(Mutex::new([false, true].into()), Mutex::default()));
        host.set_shutdown_consent(consent.clone()).unwrap();
        let command = || match case {
            Command::Restart => HostRequestV1::RuntimeRestart,
            Command::Reverse => HostRequestV1::RuntimeCancel,
            _ => HostRequestV1::RuntimeSelect { slot: to },
        };
        let declined = request(&mut client, 4, command()).await;
        if restart {
            assert!(
                matches!(
                    declined.message,
                    MessageV1::Response(AuthResponseV1::Error {
                        error: PrivateError::Cancelled,
                    })
                ),
                "the retained runtime exits on success, got {declined:?}"
            );
        } else {
            assert!(
                matches!(declined.message, MessageV1::Response(AuthResponseV1::Owner {
                    response: HostResponseV1::RuntimeStatus { ref status },
                }) if status.active_slot == from && status.selected_slot == selection_before
                    && status.pending_slot.is_none()),
                "declining must leave the completed operation untouched, got {declined:?}",
            );
        }
        assert_eq!(std::fs::read(&selection).unwrap(), selected_bytes);
        assert_eq!(std::fs::read(&journal).unwrap(), journal_before);

        let started = Instant::now();
        // Drive the same coordinator directly to cancel its future mid-Stop.
        // A V1 command otherwise intentionally outlives its caller.
        let mut stop_waiter = None;
        let prepare = if matches!(case, Command::DropStopWaiter) {
            let coordinator = host.coordinator().clone();
            stop_waiter = Some(tokio::spawn(async move { coordinator.request(to).await }));
            read_frame(&mut client, started + REQUEST_BUDGET)
                .await
                .unwrap()
        } else {
            request(&mut client, 5, command()).await
        };
        let MessageV1::Control(ControlV1::Prepare { incarnation }) = prepare.message else {
            panic!("an approved transition must reach the native handoff, got {prepare:?}");
        };
        let rejected = || ControlAckV1::Error {
            error: PrivateError::RecoveryRequired,
        };
        if matches!(
            case,
            Command::EarlyFailure | Command::LatePrepareFailure | Command::Superseded
        ) {
            use nelomai_client_container::SwitchPhase;
            let deadline = Instant::now() + REQUEST_BUDGET;
            if !matches!(case, Command::EarlyFailure) {
                let pending = read_frame(&mut client, deadline).await.unwrap();
                assert_eq!(pending.id, 5);
                assert!(matches!(pending.message,
                    MessageV1::Response(AuthResponseV1::Owner {
                        response: HostResponseV1::RuntimeStatus { status },
                    }) if status.phase == Some(SwitchPhase::Requested)
                        && status.switch_id.is_none() && !status.restart_required()
                ));
            }
            if matches!(case, Command::Superseded) {
                state.auth_epoch += 1;
                auth.save(&state).unwrap();
            }
            ack(&mut client, prepare.id, rejected()).await;
            if matches!(case, Command::EarlyFailure) {
                let failed = read_frame(&mut client, deadline).await.unwrap();
                assert_eq!(failed.id, 5);
                assert!(matches!(
                    failed.message,
                    MessageV1::Response(AuthResponseV1::Error {
                        error: PrivateError::RecoveryRequired
                    })
                ));
            }
            // After the gate drops the original selection is pollable again.
            for id in 6..20 {
                let polled = request(&mut client, id, HostRequestV1::RuntimeStatus).await;
                let MessageV1::Response(AuthResponseV1::Owner {
                    response: HostResponseV1::RuntimeStatus { status },
                }) = polled.message
                else {
                    panic!("status must stay available")
                };
                assert!(!status.restart_required());
                if status.phase == Some(SwitchPhase::Complete) {
                    break;
                }
                assert!(id < 19, "late failure must release the switch gate");
            }
            let notify = matches!(case, Command::LatePrepareFailure);
            assert_eq!(
                *consent.1.lock().unwrap(),
                if notify { vec![999] } else { vec![] }
            );
            assert_eq!(std::fs::read(&journal).unwrap(), journal_before);
            assert_eq!(std::fs::read(&selection).unwrap(), selected_bytes);
            assert!(windows.0.lock().unwrap().is_empty());
            continue;
        }
        ack(
            &mut client,
            prepare.id,
            ControlAckV1::Prepared {
                lease: PreparedLease {
                    incarnation,
                    request: prepare.id,
                    cancel_generation: 0,
                },
            },
        )
        .await;
        let deadline = Instant::now() + REQUEST_BUDGET;
        let cleanup = read_frame(&mut client, deadline).await.unwrap();
        let MessageV1::Control(ControlV1::CleanupSourceSnapshot {
            scope: Some(scope), ..
        }) = cleanup.message
        else {
            panic!(
                "the transition must freeze the currently confirmed credentials, got {cleanup:?}"
            );
        };
        assert_eq!(scope.identity.slot, expected_scope);
        assert!(windows.0.lock().unwrap().is_empty());
        ack(
            &mut client,
            cleanup.id,
            ControlAckV1::CleanupSnapshot {
                snapshot: RuntimeCleanupSnapshotV1 {
                    slot: expected_scope,
                    runtime_version: scope.identity.runtime_version.clone(),
                    auth_scope: Some(scope),
                    lease_ids: vec![],
                    redundant_session_ids: vec![],
                    operations: vec![],
                    cleanup_only: false,
                },
            },
        )
        .await;
        let stop = read_frame(&mut client, deadline).await.unwrap();
        assert!(matches!(
            stop.message,
            MessageV1::Control(ControlV1::StopForTransition)
        ));
        let (open, closed): (&[Duration], &[Duration]) = if from == RuntimeSlot::Stable {
            (&[REQUEST_BUDGET], &[REQUEST_BUDGET, Duration::ZERO])
        } else {
            (&[], &[])
        };
        assert_eq!(windows.0.lock().unwrap().as_slice(), open);
        if let Some(waiter) = stop_waiter {
            waiter.abort();
            assert!(waiter.await.is_err_and(|error| error.is_cancelled()));
            assert_eq!(windows.0.lock().unwrap().as_slice(), closed);
            assert!(!host
                .coordinator()
                .status_for(&active)
                .unwrap()
                .local_stop_confirmed());
            continue;
        }
        let stop_started = Instant::now();
        let pending = read_frame(&mut client, deadline).await.unwrap();
        assert_eq!(pending.id, 5);
        if select {
            use nelomai_client_container::SwitchPhase;
            assert!(started.elapsed() < REQUEST_BUDGET - Duration::from_secs(1));
            let MessageV1::Response(AuthResponseV1::Owner {
                response: HostResponseV1::RuntimeStatus { status },
            }) = pending.message
            else {
                panic!("an accepted selection must return a pollable V1 status");
            };
            assert_eq!(status.phase, Some(SwitchPhase::RuntimeStopping));
            assert!(!status.restart_required());
            assert!(status.switch_id.is_some());
            tokio::time::sleep_until(stop_started + Duration::from_secs(6)).await;
            // Same V1 channel, past the old 5s cancellation point. Neither a
            // foreground request nor a second click may start another handoff.
            for (id, blocked) in [
                (7, HostRequestV1::RuntimeRestart),
                (8, HostRequestV1::RuntimeCancel),
                (9, HostRequestV1::BeforeTunnelStart),
            ] {
                let denied = request(&mut client, id, blocked).await;
                assert!(matches!(
                    denied.message,
                    MessageV1::Response(AuthResponseV1::Error {
                        error: PrivateError::RecoveryRequired
                    })
                ));
            }
            // Stable must offer Restart from one click after the decline.
            // Also cover a duplicate delivery from Latest while Stop is held.
            let duplicate = (from == RuntimeSlot::Latest).then(|| (11, command()));
            for (id, query) in [(10, HostRequestV1::RuntimeStatus)]
                .into_iter()
                .chain(duplicate)
            {
                let polled = request(&mut client, id, query).await;
                assert!(matches!(polled.message,
                    MessageV1::Response(AuthResponseV1::Owner {
                        response: HostResponseV1::RuntimeStatus { status: ref visible },
                    }) if visible == &status
                ));
            }
        } else {
            assert!(matches!(
                pending.message,
                MessageV1::Response(AuthResponseV1::Error {
                    error: PrivateError::RecoveryRequired,
                })
            ));
        }
        assert!(!host
            .coordinator()
            .status_for(&active)
            .unwrap()
            .local_stop_confirmed());
        assert_eq!(windows.0.lock().unwrap().as_slice(), open);
        if matches!(case, Command::LateStopFailure) {
            ack(&mut client, stop.id, rejected()).await;
            let abort = read_frame(&mut client, deadline).await.unwrap();
            assert_eq!(windows.0.lock().unwrap().as_slice(), closed);
            assert!(matches!(
                abort.message,
                MessageV1::Control(ControlV1::Abort { .. })
            ));
            let polled = request(&mut client, 12, HostRequestV1::RuntimeStatus).await;
            assert!(matches!(polled.message,
                MessageV1::Response(AuthResponseV1::Owner {
                    response: HostResponseV1::RuntimeStatus { status },
                }) if status.phase == Some(nelomai_client_container::SwitchPhase::RuntimeStopping)
                    && !status.local_stop_confirmed() && !status.restart_required()
            ));
            // A retry must reach a fresh prompt. Declining it cannot replay
            // the failure, grant a stop receipt or authorize a relaunch.
            consent.0.lock().unwrap().push_back(false);
            let retry = request(&mut client, 13, command()).await;
            assert!(matches!(retry.message,
                MessageV1::Response(AuthResponseV1::Owner {
                    response: HostResponseV1::RuntimeStatus { status },
                }) if !status.restart_required()
            ));
            assert!(consent.0.lock().unwrap().is_empty());
            assert_eq!(*consent.1.lock().unwrap(), [999]);
            assert!(relaunch.calls.lock().unwrap().is_empty());
            continue;
        }
        ack(&mut client, stop.id, ControlAckV1::Done).await;
        for _ in 0..20 {
            if host
                .coordinator()
                .status_for(&active)
                .unwrap()
                .local_stop_confirmed()
            {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(host
            .coordinator()
            .status_for(&active)
            .unwrap()
            .local_stop_confirmed());
        assert_eq!(windows.0.lock().unwrap().as_slice(), closed);
        assert!(consent.0.lock().unwrap().is_empty());
        assert!(consent.1.lock().unwrap().is_empty());
        if restart || select {
            let abort = read_frame(&mut client, deadline).await.unwrap();
            assert!(matches!(
                abort.message,
                MessageV1::Control(ControlV1::Abort { .. })
            ));
            if select {
                let polled = request(&mut client, 12, HostRequestV1::RuntimeStatus).await;
                assert!(matches!(polled.message,
                    MessageV1::Response(AuthResponseV1::Owner {
                        response: HostResponseV1::RuntimeStatus { status },
                    }) if status.pending_slot == Some(to) && status.active_slot == from
                        && status.local_stop_confirmed() && status.restart_required()
                ));
                assert!(relaunch.calls.lock().unwrap().is_empty());
            }
            let result = request(&mut client, 13, HostRequestV1::RuntimeRestart).await;
            assert!(
                matches!(
                    result.message,
                    MessageV1::Response(AuthResponseV1::Error {
                        error: PrivateError::RecoveryRequired,
                    })
                ),
                "the V1 command must not report success before native relaunch, got {result:?}"
            );
            assert_eq!(*relaunch.calls.lock().unwrap(), [999]);
            assert!(relaunch.released.lock().unwrap().is_empty());
            assert!(!host.android_runtime_disconnected());
            drop(client);
            tokio::time::timeout(Duration::from_secs(2), relaunch.release.notified())
                .await
                .unwrap();
            assert_eq!(*relaunch.released.lock().unwrap(), [(999, true)]);
            assert!(host.android_runtime_disconnected());
        }
    }
}

#[cfg(unix)]
#[tokio::test(start_paused = true)]
async fn common_owner_is_ready_without_loading_product_runtime_and_rejects_foreign_uid() {
    use nelomai_client_container::host::{
        CommonHost, HostNativePorts, HostRequestV1, HostResponseV1, RuntimeAttachRequest,
        ShutdownAction, ShutdownConsent, UpdateRequestV2,
    };
    use std::sync::atomic::{AtomicBool, Ordering};
    #[derive(Default)]
    struct DeclineShutdown {
        actions: Mutex<Vec<ShutdownAction>>,
        ignore_dialog: AtomicBool,
    }
    #[async_trait::async_trait]
    impl ShutdownConsent for DeclineShutdown {
        async fn confirm(
            &self,
            action: ShutdownAction,
            _runtime_pid: Option<u32>,
            _deadline: Option<tokio::time::Instant>,
        ) -> bool {
            self.actions.lock().unwrap().push(action);
            if self.ignore_dialog.load(Ordering::Relaxed) {
                std::future::pending().await
            } else {
                false
            }
        }
    }
    let data = tempfile::tempdir().unwrap();
    let resources = tempfile::tempdir().unwrap();
    let key = install_manifest_platform(resources.path(), "0.2.16", false, "android", "aarch64");
    let host = CommonHost::open(
        data.path(),
        resources.path(),
        Some(&key),
        "android",
        "aarch64",
        Records::default,
        nelomai_client_api::ClientApi::new("http://127.0.0.1:9").unwrap(),
        nelomai_client_container::RuntimeClientProfile {
            platform: nelomai_contracts::Platform::Android,
            platform_version: None,
            architecture: "aarch64".into(),
        },
        HostNativePorts {
            stop: Arc::new(NoNativeWork),
            force: Arc::new(nelomai_client_container::UnavailableRuntimeForceStop),
            background: Arc::new(NoNativeWork),
            updater: None,
            storage: None,
            relaunch: None,
        },
    )
    .unwrap();
    let view = host.selection().await.unwrap();
    assert_eq!(view.target.runtime_slot, RuntimeSlot::Latest);
    assert_eq!(view.target.container_version, "0.2.16");
    assert_eq!(view.session_generation, None);
    assert_eq!(view.pending_slot, None);
    assert!(ContainerOwnerLock::try_acquire(data.path()).is_err());
    let (stream, _peer) = tokio::io::duplex(1024);
    let request = RuntimeAttachRequest {
        target: view.target,
        session_generation: None,
        incarnation: view.incarnation,
    };
    let uid = unsafe { libc::geteuid() };
    assert!(host
        .attach_android(stream, 999, uid + 1, uid, &request)
        .await
        .is_err());
    assert_eq!(
        host.broker().observe().await.unwrap().state,
        nelomai_client_container::BrokerAuthState::LoggedOut
    );
    let (stream, mut accepted_peer) = tokio::io::duplex(1024);
    assert!(host
        .attach_android(stream, 999, uid, uid, &request)
        .await
        .is_ok());
    use nelomai_client_container::ipc::*;
    let deadline = tokio::time::Instant::now() + REQUEST_BUDGET;
    write_frame(
        &mut accepted_peer,
        FrameV1::new(
            1,
            MessageV1::Request(AuthRequestV1::Owner {
                request: nelomai_client_container::host::HostRequestV1::RuntimeStatus,
            }),
        ),
        deadline,
    )
    .await
    .unwrap();
    let response = read_frame(&mut accepted_peer, deadline).await.unwrap();
    assert_eq!(response.id, 1);
    match response.message {
        MessageV1::Response(AuthResponseV1::Owner {
            response: nelomai_client_container::host::HostResponseV1::RuntimeStatus { status },
        }) => {
            assert_eq!(status.selected_slot, RuntimeSlot::Latest);
            assert_eq!(status.pending_slot, None);
            assert!(!status.stable_available);
        }
        _ => panic!("private common owner status was not delivered"),
    }
    write_frame(
        &mut accepted_peer,
        FrameV1::new(
            2,
            MessageV1::Request(AuthRequestV1::Owner {
                request: nelomai_client_container::host::HostRequestV1::UpdateSetAutomatic {
                    enabled: false,
                },
            }),
        ),
        deadline,
    )
    .await
    .unwrap();
    match read_frame(&mut accepted_peer, deadline)
        .await
        .unwrap()
        .message
    {
        MessageV1::Response(AuthResponseV1::Owner {
            response: nelomai_client_container::host::HostResponseV1::UpdateStatus { status },
        }) => {
            assert!(!status.automatic);
            assert!(!status.supported);
            assert_eq!(status.phase, "idle");
        }
        _ => panic!("common updater preference was not applied"),
    }
    assert!(data.path().join("updates/preferences.json").is_file());
    write_frame(
        &mut accepted_peer,
        FrameV1::new(
            3,
            MessageV1::Request(AuthRequestV1::Owner {
                request: nelomai_client_container::host::HostRequestV1::RuntimeReady,
            }),
        ),
        deadline,
    )
    .await
    .unwrap();
    assert!(matches!(
        read_frame(&mut accepted_peer, deadline)
            .await
            .unwrap()
            .message,
        MessageV1::Response(AuthResponseV1::Owner {
            response: nelomai_client_container::host::HostResponseV1::Done
        })
    ));
    // Fresh/unauthenticated startup is permitted to display login, but must not
    // fabricate an access generation or grant the child start admission.
    assert_eq!(host.selection().await.unwrap().session_generation, None);

    let consent = Arc::new(DeclineShutdown::default());
    host.set_shutdown_consent(consent.clone()).unwrap();
    let selection_before = std::fs::read(selection_path(data.path())).unwrap();
    let preferences_before = std::fs::read(data.path().join("updates/preferences.json")).unwrap();
    for (id, request) in [
        (
            4,
            HostRequestV1::RuntimeSelect {
                slot: RuntimeSlot::Stable,
            },
        ),
        (
            5,
            HostRequestV1::UpdateV2 {
                request: UpdateRequestV2::Confirm {
                    offer_id: "old-runtime-offer".into(),
                },
            },
        ),
        (
            6,
            HostRequestV1::RuntimeSelect {
                slot: RuntimeSlot::Stable,
            },
        ),
        (7, HostRequestV1::RuntimeStatus),
        (
            8,
            HostRequestV1::RuntimeSelect {
                slot: RuntimeSlot::Latest,
            },
        ),
    ] {
        consent.ignore_dialog.store(id == 6, Ordering::Relaxed);
        let deadline = tokio::time::Instant::now() + REQUEST_BUDGET;
        write_frame(
            &mut accepted_peer,
            FrameV1::new(id, MessageV1::Request(AuthRequestV1::Owner { request })),
            deadline,
        )
        .await
        .unwrap();
        let response = read_frame(&mut accepted_peer, deadline).await.unwrap();
        assert_eq!(response.id, id);
        match (id, response.message) {
            (
                4 | 6 | 7 | 8,
                MessageV1::Response(AuthResponseV1::Owner {
                    response: HostResponseV1::RuntimeStatus { status },
                }),
            ) => {
                assert_eq!(status.selected_slot, RuntimeSlot::Latest);
                assert_eq!(status.pending_slot, None);
            }
            (
                5,
                MessageV1::Response(AuthResponseV1::Error {
                    error: PrivateError::Protocol,
                }),
            ) => {} // Unsupported update reached its own handler without a RuntimeSwitch prompt.
            (_, other) => panic!("expected unchanged V1 owner state, got {other:?}"),
        }
    }
    assert_eq!(
        *consent.actions.lock().unwrap(),
        [ShutdownAction::RuntimeSwitch, ShutdownAction::RuntimeSwitch,]
    );
    assert_eq!(
        std::fs::read(selection_path(data.path())).unwrap(),
        selection_before
    );
    assert_eq!(
        std::fs::read(data.path().join("updates/preferences.json")).unwrap(),
        preferences_before
    );
}

#[test]
fn first_start_persists_latest_only_after_real_storage_startup_succeeds() {
    let app_data = tempfile::tempdir().unwrap();
    let resources = tempfile::tempdir().unwrap();
    let key = install_manifest(resources.path(), "0.2.16", false);
    let lock = ContainerOwnerLock::try_acquire(app_data.path()).unwrap();
    let records = Records::default();

    let prepared =
        InstalledRuntimeSelection::prepare(resources.path(), &lock, Some(&key), "linux", "x86_64")
            .unwrap();
    assert_eq!(prepared.storage_slot(), RuntimeSlot::Latest);
    assert!(prepared.requires_storage_confirmation());
    assert!(!selection_path(app_data.path()).exists());

    let (selection, _storage) = prepared.prepare_runtime_storage(&lock, &records).unwrap();
    assert_eq!(selection.state().selected_slot, RuntimeSlot::Latest);
    assert_eq!(selection.state().pending_slot, None);
    assert_eq!(selection.state().container_version, "0.2.16");
    assert_eq!(selection.recovery(), None);

    let persisted: serde_json::Value =
        serde_json::from_slice(&std::fs::read(selection_path(app_data.path())).unwrap()).unwrap();
    assert_eq!(persisted["schema_version"], 1);
    assert_eq!(persisted["container_version"], "0.2.16");
    assert_eq!(persisted["selected_slot"], "latest");
    assert!(persisted["pending_slot"].is_null());
    assert!(!app_data.path().join("runtime-selection-v1.json").exists());
}

#[cfg(unix)]
#[tokio::test]
async fn common_host_admits_real_private_child_and_preserves_generation_without_access() {
    common_host_restart_case(false, None, false, None, Some(ConsentTiming::Immediate)).await;
}

#[cfg(unix)]
#[tokio::test]
async fn common_host_finishes_an_approved_runtime_switch_past_the_v1_reply_deadline() {
    common_host_restart_case(false, None, false, None, Some(ConsentTiming::Late)).await;
}

#[cfg(unix)]
#[tokio::test]
async fn common_host_cancels_prepared_apply_before_restart_without_resurrecting_stable() {
    common_host_restart_case(true, None, false, None, None).await;
}

#[cfg(unix)]
#[tokio::test]
async fn common_host_retries_selected_binding_when_exact_old_source_clear_failed() {
    common_host_restart_case(false, Some(SourceFault::Clear), false, None, None).await;
}

#[cfg(unix)]
#[tokio::test]
async fn common_host_rejects_changed_source_before_binding_selected_empty_runtime() {
    common_host_restart_case(false, Some(SourceFault::Changed), false, None, None).await;
}

#[cfg(unix)]
#[tokio::test]
async fn common_host_recovers_pending_refresh_before_real_runtime_ready_admission() {
    common_host_restart_case(false, None, true, None, None).await;
}

#[cfg(unix)]
#[derive(Clone, Copy)]
enum PendingRuntimeReadyHttp {
    Reconcile,
    Resume,
    ReconcileThenNative,
    ConcurrentSelection,
}

#[cfg(unix)]
#[tokio::test]
async fn common_host_pending_reconcile_after_restart_keeps_ipc_and_start_barrier() {
    common_host_restart_case(
        false,
        None,
        false,
        Some(PendingRuntimeReadyHttp::Reconcile),
        None,
    )
    .await;
}

#[cfg(unix)]
#[tokio::test]
async fn common_host_pending_resume_after_restart_keeps_ipc_and_replays_exact_ticket() {
    common_host_restart_case(
        false,
        None,
        false,
        Some(PendingRuntimeReadyHttp::Resume),
        None,
    )
    .await;
}

#[cfg(unix)]
#[tokio::test]
async fn common_host_pending_reconcile_leaves_time_for_native_completion() {
    common_host_restart_case(
        false,
        None,
        false,
        Some(PendingRuntimeReadyHttp::ReconcileThenNative),
        None,
    )
    .await;
}

#[cfg(unix)]
#[tokio::test]
async fn common_host_runtime_ready_while_selection_holds_execution_keeps_channel_usable() {
    common_host_restart_case(
        false,
        None,
        false,
        Some(PendingRuntimeReadyHttp::ConcurrentSelection),
        None,
    )
    .await;
}

#[cfg(unix)]
#[derive(Clone, Copy)]
enum ConsentTiming {
    Immediate,
    Late,
}

#[cfg(unix)]
#[tokio::test]
async fn common_host_logout_replays_latest_cleanup_after_stable_binding() {
    check_logout_after_bind(RuntimeSlot::Latest).await;
}

#[cfg(unix)]
#[tokio::test]
async fn common_host_logout_replays_stable_cleanup_after_latest_binding() {
    check_logout_after_bind(RuntimeSlot::Stable).await;
}

#[cfg(unix)]
async fn check_logout_after_bind(from: RuntimeSlot) {
    for fault in [
        SourceFault::Logout(from),
        SourceFault::LogoutReplay(from),
        SourceFault::LogoutChanged(from),
    ] {
        common_host_restart_case(false, Some(fault), false, None, None).await;
    }
}

#[cfg(unix)]
#[derive(Clone, Copy, PartialEq)]
enum SourceFault {
    Changed,
    Clear,
    Logout(RuntimeSlot),
    LogoutReplay(RuntimeSlot),
    LogoutChanged(RuntimeSlot),
}

#[cfg(unix)]
async fn common_host_restart_case(
    cancel_before_restart: bool,
    source_fault: Option<SourceFault>,
    pending_refresh: bool,
    pending_http: Option<PendingRuntimeReadyHttp>,
    consent_timing: Option<ConsentTiming>,
) {
    use axum::{routing::post, Json, Router};
    use nelomai_client_container::{host::*, ipc::*};
    use nelomai_client_core::{RuntimeAuthProvider, RuntimeStartPreflight, RuntimeWriterGates};
    use nelomai_client_storage::*;
    use serde_json::{json, Value};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;
    struct ApproveRuntimeSwitch {
        coordinator: std::sync::Weak<nelomai_client_container::SwitchCoordinator>,
        calls: AtomicUsize,
        timing: ConsentTiming,
    }
    #[async_trait::async_trait]
    impl ShutdownConsent for ApproveRuntimeSwitch {
        async fn confirm(
            &self,
            action: ShutdownAction,
            _runtime_pid: Option<u32>,
            _deadline: Option<tokio::time::Instant>,
        ) -> bool {
            assert_eq!(action, ShutdownAction::RuntimeSwitch);
            assert_eq!(self.calls.fetch_add(1, Ordering::SeqCst), 0);
            if matches!(self.timing, ConsentTiming::Late) {
                tokio::time::sleep(Duration::from_secs(7)).await;
            }
            let coordinator = self.coordinator.upgrade().unwrap();
            assert!(coordinator.snapshot().unwrap().is_none());
            true
        }
    }
    struct SwitchStop(Option<Arc<tokio::sync::Notify>>);
    #[async_trait::async_trait]
    impl nelomai_client_container::LocalAuthStop for SwitchStop {
        async fn stop_local(&self) -> Result<(), nelomai_client_container::BrokerError> {
            Ok(())
        }
        async fn stop_local_for_transition(
            &self,
        ) -> Result<(), nelomai_client_container::BrokerError> {
            if let Some(release) = &self.0 {
                release.notified().await;
            }
            Ok(())
        }
    }
    let delayed_switch = matches!(consent_timing, Some(ConsentTiming::Late));
    let release_stop = delayed_switch.then(|| Arc::new(tokio::sync::Notify::new()));
    let data = tempfile::tempdir().unwrap();
    let resources = tempfile::tempdir().unwrap();
    let (from, logout_after_bind) = match source_fault {
        Some(
            SourceFault::Logout(slot)
            | SourceFault::LogoutReplay(slot)
            | SourceFault::LogoutChanged(slot),
        ) => (slot, true),
        _ => (RuntimeSlot::Latest, false),
    };
    let to = match from {
        RuntimeSlot::Latest => RuntimeSlot::Stable,
        RuntimeSlot::Stable => RuntimeSlot::Latest,
    };
    let version = if logout_after_bind { "0.5.3" } else { "0.2.16" };
    let key = install_manifest_platform(resources.path(), version, true, "android", "aarch64");
    if from == RuntimeSlot::Stable {
        let selection = selection_path(data.path());
        std::fs::create_dir_all(selection.parent().unwrap()).unwrap();
        let state = SlotSelectionV1 {
            container_version: version.into(),
            selected_slot: from,
            pending_slot: None,
        };
        std::fs::write(selection, state.to_persisted_bytes().unwrap()).unwrap();
    }
    let records = Records::default();
    let resume_calls = Arc::new(AtomicUsize::new(0));
    let counted = resume_calls.clone();
    let refresh_calls = Arc::new(AtomicUsize::new(0));
    let refresh_counted = refresh_calls.clone();
    let http_phase = Arc::new(AtomicUsize::new(0));
    let reconcile_phase = http_phase.clone();
    let resume_phase = http_phase.clone();
    let release_http = Arc::new(tokio::sync::Notify::new());
    let release_reconcile = release_http.clone();
    let release_resume = release_http.clone();
    let completed_http = Arc::new(tokio::sync::Notify::new());
    let completed_reconcile = completed_http.clone();
    let completed_resume = completed_http.clone();
    let reconcile_requests = Arc::new(Mutex::new(Vec::<Value>::new()));
    let captured_reconcile = reconcile_requests.clone();
    let resume_requests = Arc::new(Mutex::new(Vec::<Value>::new()));
    let captured_resume = resume_requests.clone();
    let router = Router::new()
        .route("/api/client/v1/auth/logout-runtime", post(|| async {
            Json(json!({"api_version":"1","request_id":"synthetic",
                "code":"session_revoked_cleanup_accepted",
                "cleanup_reconcile_operation_id":"22222222-2222-4222-8222-222222222222"}))
        }))
        .route("/api/client/v1/auth/refresh-recoverable", post(move |Json(body): Json<Value>| {
            let count = refresh_counted.clone();
            async move {
                count.fetch_add(1, Ordering::SeqCst);
                assert!(matches!(body["mode"].as_str(), Some("recover_legacy_pending" | "refresh")));
                assert_eq!(body["source_identity"]["session_generation"], 7);
                let mut device = body["source_identity"].clone();
                device["id"] = body["device_id"].clone();
                device["name"] = json!("synthetic");
                device["platform"] = json!("android");
                Json(json!({"api_version":"1", "request_id":"synthetic", "device":device,
                    "token_type":"Bearer", "access_token":"recovered-access", "refresh_token":"recovered-refresh",
                    "access_expires_in":900, "refresh_expires_in":3600,
                    "access":{"state":"active", "can_login":true, "can_connect":true, "expires_at":null}}))
            }
        }))
        .route(
            "/api/client/v1/connections/runtime-switch/reconcile",
            post(move |Json(body): Json<Value>| {
                let phase = reconcile_phase.clone();
                let release = release_reconcile.clone();
                let completed = completed_reconcile.clone();
                let captured = captured_reconcile.clone();
                async move {
                    captured.lock().unwrap().push(body.clone());
                    match phase.load(Ordering::SeqCst) {
                        1 => return Json(json!({"state":"retry", "operation_id":body["operation_id"],
                            "retired_lease_ids":[], "retired_session_ids":[], "retired_operation_ids":[],
                            "retry_after_seconds":1})),
                        2 => { tokio::spawn(async move {
                            release.notified().await;
                            completed.notify_one();
                        }).await.unwrap(); },
                        4 => tokio::time::sleep(std::time::Duration::from_millis(7_300)).await,
                        _ => {},
                    }
                    Json(json!({"state":"clean", "operation_id":body["operation_id"],
                    "retired_lease_ids":[], "retired_session_ids":[], "retired_operation_ids":[],
                    "retry_after_seconds":null}))
                }
            }),
        )
        .route(
            "/api/client/v1/auth/runtime/resume",
            post(move |Json(body): Json<Value>| {
                let counted = counted.clone();
                let phase = resume_phase.clone();
                let release = release_resume.clone();
                let completed = completed_resume.clone();
                let captured = captured_resume.clone();
                async move {
                    counted.fetch_add(1, Ordering::SeqCst);
                    captured.lock().unwrap().push(body.clone());
                    if phase.load(Ordering::SeqCst) == 3 {
                        tokio::spawn(async move {
                            release.notified().await;
                            completed.notify_one();
                        }).await.unwrap();
                    }
                    let mut identity = body["target_identity"].clone();
                    identity["session_generation"] =
                        json!(body["expected_session_generation"].as_u64().unwrap() + 1);
                    Json(json!({"identity":identity, "access_token":"resumed-access",
                    "token_type":"Bearer", "access_expires_in":900}))
                }
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api_url = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let host = CommonHost::open(
        data.path(),
        resources.path(),
        Some(&key),
        "android",
        "aarch64",
        || records.clone(),
        nelomai_client_api::ClientApi::new(&api_url).unwrap(),
        nelomai_client_container::RuntimeClientProfile {
            platform: nelomai_contracts::Platform::Android,
            platform_version: None,
            architecture: "aarch64".into(),
        },
        HostNativePorts {
            stop: Arc::new(SwitchStop(release_stop.clone())),
            force: Arc::new(nelomai_client_container::UnavailableRuntimeForceStop),
            background: Arc::new(NoNativeWork),
            updater: None,
            storage: None,
            relaunch: None,
        },
    )
    .unwrap();
    let initial = host.selection().await.unwrap();
    assert_eq!(initial.target.runtime_slot, from);
    let auth = ProtectedAuthStore::new(records.record("auth-v1"));
    let mut state = auth.load().unwrap().unwrap();
    state.refresh_token = Some("synthetic-refresh".into());
    state.confirmed_identity = Some(initial.target.identity(Some(7)).unwrap());
    state.session_generation = Some(7);
    state.broker.as_mut().unwrap().confirmed_device_id = Some("device-a".into());
    auth.save(&state).unwrap();
    assert_eq!(
        host.selection().await.unwrap().session_generation,
        Some(7),
        "missing access must not erase confirmed generation"
    );
    state.access_token = Some("synthetic-access".into());
    if pending_refresh {
        let meta = state.broker.as_mut().unwrap();
        meta.next_attempt += 1;
        meta.pending_request = Some(BrokerRequestV1 {
            kind: BrokerRequestKind::Refresh,
            operation_id: uuid::Uuid::new_v4().to_string(),
            auth_epoch: state.auth_epoch,
            attempt: meta.next_attempt,
            source_identity: state.confirmed_identity.clone(),
            source_device_id: meta.confirmed_device_id.clone(),
            prior_login_outcome_unknown: false,
            resume: None,
            refresh: None,
        });
    }
    auth.save(&state).unwrap();
    let view = host.selection().await.unwrap();
    let paths = view.runtime_paths().unwrap();
    let selected = paths
        .iter()
        .find(|path| {
            path.slot() == view.target.runtime_slot
                && path.runtime_version() == view.target.runtime_version
        })
        .unwrap();
    let record = RuntimeRecordOwner::new(ProtectedRuntimeStore::new(
        records.record(selected.namespace()),
        selected.clone(),
    ));
    let child = Arc::new(ChildAdmission::new(
        view.incarnation.clone(),
        Arc::new(RuntimeWriterGates::default()),
        Arc::new(RuntimeRecordInventory::new(record.clone(), vec![])),
    ));
    let (parent, child_socket) = private_socketpair().unwrap();
    let request = RuntimeAttachRequest {
        target: view.target,
        session_generation: view.session_generation,
        incarnation: view.incarnation,
    };
    let uid = unsafe { libc::geteuid() };
    host.attach_android(parent, std::process::id(), uid, uid, &request)
        .await
        .unwrap();
    let client = PrivateRuntimeAuthClient::new(child_socket, child, Arc::new(NoNativeWork));
    assert!(client.access(None).await.is_err());
    assert!(client.check_start_barrier().is_err());
    let ready = client.owner_request(HostRequestV1::RuntimeReady).await;
    assert!(
        matches!(ready, Ok(HostResponseV1::Done)),
        "ready={ready:?}, refresh_calls={}, pending={:?}",
        refresh_calls.load(Ordering::SeqCst),
        auth.load()
            .unwrap()
            .unwrap()
            .broker
            .unwrap()
            .pending_request
    );
    assert_eq!(
        client
            .access(None)
            .await
            .unwrap()
            .identity()
            .session_generation,
        Some(7)
    );
    assert!(client.check_start_barrier().is_ok());
    // A visible UI repeats RuntimeReady while admitted schedulers request access.
    // Re-admission must not temporarily revoke their scope or close the channel.
    for iteration in 0..100 {
        let (access, ready) = tokio::join!(client.access(None), async {
            for _ in 0..(iteration % 8) {
                tokio::task::yield_now().await;
            }
            client.owner_request(HostRequestV1::RuntimeReady).await
        });
        assert!(access.is_ok(), "iteration {iteration}: access={access:?}");
        assert!(ready.is_ok(), "iteration {iteration}: ready={ready:?}");
        assert!(client.check_start_barrier().is_ok());
    }
    assert_eq!(
        refresh_calls.load(Ordering::SeqCst),
        usize::from(pending_refresh)
    );
    if pending_refresh {
        // A refresh after admission must be durable without a second RuntimeReady
        // or a diagnostic IPC drain (manual reports read this journal directly).
        let stale = client.access(None).await.unwrap();
        client.access(Some(&stale)).await.unwrap();
        let journal = selected
            .operational_state
            .parent()
            .unwrap()
            .join("diagnostics/auth-refresh.jsonl");
        let saved = std::fs::read_to_string(&journal).unwrap_or_default();
        assert!(
            saved.contains("auth.refresh.begin"),
            "ordinary refresh not persisted"
        );
        assert!(saved.contains("auth.refresh.complete"));
        assert!(!saved.contains("recovered-refresh"));
        // A failed diagnostic append must not turn a successful refresh into
        // an authorization failure. Only this disposable fixture is changed.
        let directory = journal.parent().unwrap();
        let retained = directory.with_file_name("diagnostics-retained");
        std::fs::rename(directory, &retained).unwrap();
        std::fs::write(directory, "blocked diagnostic directory").unwrap();
        let stale = client.access(None).await.unwrap();
        assert!(client.access(Some(&stale)).await.is_ok());
        std::fs::remove_file(directory).unwrap();
        std::fs::rename(retained, directory).unwrap();
        let HostResponseV1::AuthRefreshDiagnostics { events } = client
            .owner_request(HostRequestV1::AuthRefreshDiagnostics)
            .await
            .unwrap()
        else {
            panic!("expected refresh diagnostics")
        };
        assert!(events
            .iter()
            .any(|event| event.kind == "auth.refresh.replay"));
        assert!(events
            .iter()
            .any(|event| event.kind == "auth.refresh.complete"));
        let safe = serde_json::to_string(&events).unwrap();
        for secret in [
            "synthetic-access",
            "synthetic-refresh",
            "recovered-access",
            "recovered-refresh",
        ] {
            assert!(!safe.contains(secret));
        }
    }
    assert!(record.cleanup_snapshot().unwrap().auth_scope.is_some());
    if logout_after_bind {
        let mut state = record.operational().load().unwrap().unwrap();
        state.saved_connection = Some(StoredConnection {
            lease_id: "original-lease".into(),
            pool_id: None,
            layer: StoredLayer::Tic,
            tic_connection_mode: StoredTicConnectionMode::Dynamic,
            route_mode: StoredRouteMode::ViaTak,
            egress_mode: StoredEgressMode::Ipv4,
            probe_url: None,
            kind: match from {
                RuntimeSlot::Latest => {
                    StoredConnectionKind::SessionOnly("11111111-1111-4111-8111-111111111111".into())
                }
                RuntimeSlot::Stable => StoredConnectionKind::DynamicWarm,
            },
            configuration: "synthetic".into(),
            valid_until_unix: (from == RuntimeSlot::Stable).then_some(2_000_000_000),
        });
        record.operational().save(&state).unwrap();
    }
    if matches!(
        pending_http,
        Some(
            PendingRuntimeReadyHttp::Reconcile
                | PendingRuntimeReadyHttp::ReconcileThenNative
                | PendingRuntimeReadyHttp::ConcurrentSelection
        )
    ) {
        http_phase.store(1, Ordering::SeqCst);
    }
    let installed = host.native_target().clone();
    let consent = Arc::new(ApproveRuntimeSwitch {
        coordinator: Arc::downgrade(host.coordinator()),
        calls: AtomicUsize::new(0),
        timing: consent_timing.unwrap_or(ConsentTiming::Immediate),
    });
    host.set_shutdown_consent(consent.clone()).unwrap();
    if delayed_switch {
        tokio::time::pause();
    }
    let reply = client
        .owner_request(HostRequestV1::RuntimeSelect { slot: to })
        .await;
    assert_eq!(consent.calls.load(Ordering::SeqCst), 1);
    if let Some(release_stop) = release_stop {
        assert!(
            matches!(&reply, Ok(HostResponseV1::RuntimeStatus { status })
                if status.phase == Some(nelomai_client_container::SwitchPhase::RuntimeStopping)
                    && !status.restart_required()),
            "{reply:?}"
        );
        tokio::time::advance(Duration::from_secs(2)).await;
        assert!(matches!(
            client.owner_request(HostRequestV1::RuntimeStatus).await.unwrap(),
            HostResponseV1::RuntimeStatus { status }
                if status.phase == Some(nelomai_client_container::SwitchPhase::RuntimeStopping)
        ));
        release_stop.notify_one();
        tokio::time::timeout(Duration::from_millis(500), async {
            while !host
                .coordinator()
                .status_for(&installed)
                .unwrap()
                .local_stop_confirmed()
            {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        tokio::time::resume();
    } else {
        reply.unwrap();
    }
    assert!(
        reconcile_requests.lock().unwrap().is_empty(),
        "Android must reach its local Stop receipt before asking the panel to reconcile"
    );
    assert_eq!(
        resume_calls.load(Ordering::SeqCst),
        0,
        "old host issued Apply before full restart"
    );
    assert_eq!(auth.load().unwrap().unwrap().session_generation, Some(7));
    let pending = host.selection().await.unwrap();
    assert_eq!(pending.pending_slot, Some(to));
    assert_eq!(pending.target, installed);
    assert_eq!(
        host.native_target(),
        &installed,
        "pending preference retargeted the live common incarnation"
    );
    assert!(auth
        .load()
        .unwrap()
        .unwrap()
        .broker
        .unwrap()
        .pending_request
        .is_none());
    if cancel_before_restart {
        client
            .owner_request(HostRequestV1::RuntimeCancel)
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while host.coordinator().status_for(&installed).unwrap().phase
                != Some(nelomai_client_container::SwitchPhase::Complete)
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        assert_eq!(resume_calls.load(Ordering::SeqCst), 1);
        let current = auth.load().unwrap().unwrap();
        assert_eq!(
            current.confirmed_identity.unwrap().slot,
            RuntimeSlot::Latest
        );
        assert_eq!(current.session_generation, Some(8));
        assert!(!host
            .coordinator()
            .status_for(host.native_target())
            .unwrap()
            .restart_required());
    }
    if let Some(pending) = pending_http {
        http_phase.store(
            match pending {
                PendingRuntimeReadyHttp::Reconcile
                | PendingRuntimeReadyHttp::ConcurrentSelection => 2,
                PendingRuntimeReadyHttp::Resume => 3,
                PendingRuntimeReadyHttp::ReconcileThenNative => 4,
            },
            Ordering::SeqCst,
        );
        let prepared = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            host.coordinator().prepare_runtime_restart(&installed),
        )
        .await
        .expect("runtime restart must not wait for pending server work")
        .unwrap();
        assert!(prepared.local_stop_confirmed());
        assert_eq!(prepared.selected_slot, to);
    }
    let expected_slot = if cancel_before_restart { from } else { to };
    let old_incarnation = pending.incarnation;
    drop(client);
    drop(host);
    // Closing the private channel releases its task's retained owner handle.
    let host = tokio::time::timeout(std::time::Duration::from_secs(2), async {
        loop {
            if let Ok(host) = CommonHost::open(
                data.path(),
                resources.path(),
                Some(&key),
                "android",
                "aarch64",
                || records.clone(),
                nelomai_client_api::ClientApi::new(&api_url).unwrap(),
                nelomai_client_container::RuntimeClientProfile {
                    platform: nelomai_contracts::Platform::Android,
                    platform_version: None,
                    architecture: "aarch64".into(),
                },
                HostNativePorts {
                    stop: Arc::new(NoNativeWork),
                    force: Arc::new(nelomai_client_container::UnavailableRuntimeForceStop),
                    background: Arc::new(NoNativeWork),
                    updater: None,
                    storage: None,
                    relaunch: None,
                },
            ) {
                break host;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("previous common owner released after private channel exit");
    let view = host.selection().await.unwrap();
    assert_ne!(view.incarnation, old_incarnation);
    assert_eq!(view.target.runtime_slot, expected_slot);
    assert_eq!(
        resume_calls.load(Ordering::SeqCst),
        usize::from(cancel_before_restart)
    );
    let paths = view.runtime_paths().unwrap();
    let selected_index = paths
        .iter()
        .position(|path| path.slot() == expected_slot)
        .unwrap();
    let source_namespace = paths
        .iter()
        .find(|path| path.slot() == from)
        .unwrap()
        .namespace()
        .to_owned();
    let mut owners: Vec<_> = paths
        .into_iter()
        .map(|path| {
            RuntimeRecordOwner::new(ProtectedRuntimeStore::new(
                records.record(path.namespace()),
                path,
            ))
        })
        .collect();
    let selected = owners.remove(selected_index);
    let selected_record = selected.clone();
    if source_fault == Some(SourceFault::Changed) {
        let mut state = record.operational().load().unwrap().unwrap();
        state.pending_compensation_stop = Some(StoredPendingCompensationStop {
            restore_killswitch_off: false,
            background_cleanup: false,
            start_operation_id: None,
            inferred_release: false,
            operation_id: "changed-after-handoff".into(),
            lease_id: "synthetic-changed-lease".into(),
            accept_warm: false,
            failure_code: None,
            recovery_contract_version: None,
            redundant_session_id: None,
        });
        record.operational().save(&state).unwrap();
    }
    let ready_gates = Arc::new(RuntimeWriterGates::default());
    let child = Arc::new(ChildAdmission::new(
        view.incarnation.clone(),
        ready_gates.clone(),
        Arc::new(RuntimeRecordInventory::new(selected, owners)),
    ));
    let (parent, child_socket) = private_socketpair().unwrap();
    host.attach_android(
        parent,
        std::process::id(),
        uid,
        uid,
        &RuntimeAttachRequest {
            target: view.target,
            session_generation: view.session_generation,
            incarnation: view.incarnation,
        },
    )
    .await
    .unwrap();
    let client = PrivateRuntimeAuthClient::new(child_socket, child, Arc::new(NoNativeWork));
    if source_fault == Some(SourceFault::Changed) {
        assert!(client
            .owner_request(HostRequestV1::RuntimeReady)
            .await
            .is_err());
        assert!(client.check_start_barrier().is_err());
        let selected = selected_record.cleanup_snapshot().unwrap();
        assert!(selected.cleanup_only && selected.auth_scope.is_none());
        assert_eq!(
            record.cleanup_snapshot().unwrap().lease_ids,
            ["synthetic-changed-lease"]
        );
        server.abort();
        return;
    }
    if source_fault == Some(SourceFault::Clear) || logout_after_bind {
        *records.fail_once.lock().unwrap() = Some(source_namespace);
        assert!(client
            .owner_request(HostRequestV1::RuntimeReady)
            .await
            .is_err());
        assert!(
            records.fail_once.lock().unwrap().is_none(),
            "fault reached actual old source save"
        );
        assert_eq!(resume_calls.load(Ordering::SeqCst), 1);
        assert!(client.check_start_barrier().is_err());
    }
    if logout_after_bind {
        let bound = selected_record.cleanup_snapshot().unwrap();
        let target = bound.auth_scope.as_ref().unwrap();
        assert_eq!(target.identity.slot, to);
        let frozen = record.cleanup_snapshot().unwrap();
        assert_eq!(frozen.slot, from);
        assert_eq!(frozen.lease_ids, ["original-lease"]);
        let (source_version, target_version) = match from {
            RuntimeSlot::Latest => ("0.5.3", "0.5.2"),
            RuntimeSlot::Stable => ("0.5.2", "0.5.3"),
        };
        assert_eq!(frozen.runtime_version, source_version);
        assert_eq!(target.identity.runtime_version, target_version);
        let journal = host.coordinator().snapshot().unwrap().unwrap();
        assert_eq!(json!(&journal)["runtime_snapshot"], json!(&frozen));

        client.logout().await.unwrap();
        // A desktop receipt may arrive after local Logout.
        let current_receipt = || auth.load().unwrap().unwrap().completed_runtime_logout;
        let receipt = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Some(receipt) = current_receipt() {
                    break receipt;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(receipt.source.identity.as_ref(), Some(&target.identity));
        let ready = || client.owner_request(HostRequestV1::RuntimeReady);
        let assert_pending = || {
            assert!(client.check_start_barrier().is_err());
            let saved = host.coordinator().snapshot().unwrap();
            assert_eq!(saved.as_ref(), Some(&journal));
            assert_eq!(current_receipt().as_ref(), Some(&receipt));
        };

        // Hold one real writer until the owner has started recovery.
        let writer = ready_gates.lifecycle().lock_owned().await;
        let mut pending = Box::pin(ready());
        assert!(
            tokio::time::timeout(Duration::from_millis(40), &mut pending)
                .await
                .is_err()
        );
        assert_pending();
        assert_eq!(selected_record.cleanup_snapshot().unwrap(), bound);
        assert_eq!(record.cleanup_snapshot().unwrap(), frozen);
        if source_fault == Some(SourceFault::LogoutChanged(from)) {
            // A later operation in the old namespace is outside this handoff.
            let original = record.operational().load().unwrap().unwrap();
            let mut changed = original.clone();
            changed.saved_connection.as_mut().unwrap().lease_id = "other-lease".into();
            record.operational().save(&changed).unwrap();
            drop(writer);
            assert!(
                pending.await.is_err(),
                "changed source must keep the recovery fence"
            );
            assert_eq!(record.operational().load().unwrap().unwrap(), changed);
            assert_eq!(selected_record.cleanup_snapshot().unwrap(), bound);
            assert_pending();

            // Even the original source cannot authorize replacing a new target.
            record.operational().save(&original).unwrap();
            selected_record.complete_empty_logout(&bound).unwrap();
            let mut next = target.clone();
            next.auth_epoch += 1;
            next.family = "next-login".into();
            selected_record.bind_empty_scope(&next).unwrap();
            assert!(ready().await.is_err());
            selected_record.check_scope(&next).unwrap();
            assert_eq!(record.cleanup_snapshot().unwrap(), frozen);
            assert_pending();
            server.abort();
            return;
        }

        let replay = source_fault == Some(SourceFault::LogoutReplay(from));
        if replay {
            // Fail after clearing the source, before the second lease clears the target.
            *records.fail_once.lock().unwrap() = Some(selected_record.paths().namespace().into());
            drop(writer);
            assert!(pending.await.is_err());
            assert!(records.fail_once.lock().unwrap().is_none());
            record.check_completed_cleanup(None).unwrap();
            assert_eq!(selected_record.cleanup_snapshot().unwrap(), bound);
            assert_pending();

            // Retry through both leases, then lose the last auth write.
            *records.fail_once.lock().unwrap() = Some("auth-v1".into());
            assert!(ready().await.is_err());
            assert!(records.fail_once.lock().unwrap().is_none());
        } else {
            drop(writer);
            assert!(matches!(pending.await, Ok(HostResponseV1::Done)));
        }
        record.check_completed_cleanup(None).unwrap();
        selected_record.check_completed_cleanup(None).unwrap();
        assert!(host.coordinator().snapshot().unwrap().is_none());
        assert_eq!(current_receipt().as_ref(), replay.then_some(&receipt));
        for _ in 0..2 {
            assert!(matches!(ready().await, Ok(HostResponseV1::Done)));
            record.check_completed_cleanup(None).unwrap();
            selected_record.check_completed_cleanup(None).unwrap();
            assert!(client.check_start_barrier().is_err());
            assert!(host.coordinator().snapshot().unwrap().is_none());
            assert!(current_receipt().is_none());
            assert_eq!(
                client.state().await.unwrap(),
                nelomai_client_api::RuntimeAuthState::LoggedOut
            );
        }
        server.abort();
        return;
    }
    if matches!(
        pending_http,
        Some(PendingRuntimeReadyHttp::ConcurrentSelection)
    ) {
        let prior_requests = reconcile_requests.lock().unwrap().len();
        let coordinator = host.coordinator().clone();
        let recovery = tokio::spawn(async move { coordinator.recover().await });
        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            while reconcile_requests.lock().unwrap().len() == prior_requests {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("concurrent selection reached HTTP while holding execution");
        let ready = client.owner_request(HostRequestV1::RuntimeReady).await;
        assert!(
            matches!(ready, Err(PrivateError::RecoveryRequired)),
            "occupied coordinator must return pending before wire timeout: {ready:?}"
        );
        assert!(
            client
                .owner_request(HostRequestV1::RuntimeStatus)
                .await
                .is_ok(),
            "RuntimeReady contention must leave the same channel usable"
        );
        assert!(client.check_start_barrier().is_err());
        http_phase.store(0, Ordering::SeqCst);
        release_http.notify_one();
        tokio::time::timeout(std::time::Duration::from_secs(2), recovery)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    } else if matches!(
        pending_http,
        Some(PendingRuntimeReadyHttp::ReconcileThenNative)
    ) {
        let held = ready_gates.lifecycle().lock_owned().await;
        let release = tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(8_300)).await;
            drop(held);
        });
        let ready = client.owner_request(HostRequestV1::RuntimeReady).await;
        assert!(
            matches!(ready, Ok(HostResponseV1::Done)),
            "completed HTTP must retain the reply margin for native proof: {ready:?}"
        );
        release.await.unwrap();
        http_phase.store(0, Ordering::SeqCst);
    } else if let Some(pending) = pending_http {
        let ready = client.owner_request(HostRequestV1::RuntimeReady).await;
        assert!(
            matches!(ready, Err(PrivateError::RecoveryRequired)),
            "pending server work must return before the IPC deadline: {ready:?}"
        );
        assert!(
            client
                .owner_request(HostRequestV1::RuntimeStatus)
                .await
                .is_ok(),
            "pending admission must leave the same channel usable"
        );
        assert!(client.check_start_barrier().is_err());
        assert_eq!(auth.load().unwrap().unwrap().session_generation, Some(7));
        match pending {
            PendingRuntimeReadyHttp::Reconcile => {
                assert_eq!(resume_calls.load(Ordering::SeqCst), 0)
            }
            PendingRuntimeReadyHttp::Resume => assert_eq!(resume_calls.load(Ordering::SeqCst), 1),
            PendingRuntimeReadyHttp::ReconcileThenNative
            | PendingRuntimeReadyHttp::ConcurrentSelection => unreachable!(),
        }
        // A response arriving after the bounded wait cannot grant admission.
        http_phase.store(0, Ordering::SeqCst);
        release_http.notify_one();
        tokio::time::timeout(std::time::Duration::from_secs(1), completed_http.notified())
            .await
            .unwrap();
        assert!(client
            .owner_request(HostRequestV1::RuntimeStatus)
            .await
            .is_ok());
        assert!(client.check_start_barrier().is_err());
        assert_eq!(auth.load().unwrap().unwrap().session_generation, Some(7));
    }
    for _ in 0..2 {
        let ready = client.owner_request(HostRequestV1::RuntimeReady).await;
        assert!(
            matches!(ready, Ok(HostResponseV1::Done)),
            "ready={ready:?}, calls={}, generation={:?}, status={:?}",
            resume_calls.load(Ordering::SeqCst),
            auth.load().unwrap().unwrap().session_generation,
            host.coordinator().status_for(host.native_target())
        );
        let access = client.access(None).await.unwrap();
        assert_eq!(access.identity().slot, expected_slot);
        assert_eq!(access.identity().session_generation, Some(8));
        assert_eq!(
            resume_calls.load(Ordering::SeqCst),
            if matches!(pending_http, Some(PendingRuntimeReadyHttp::Resume)) {
                2
            } else {
                1
            },
            "new incarnation must replay an unknown resume without a new operation"
        );
    }
    if let Some(pending) = pending_http {
        let captured = match pending {
            PendingRuntimeReadyHttp::Reconcile
            | PendingRuntimeReadyHttp::ReconcileThenNative
            | PendingRuntimeReadyHttp::ConcurrentSelection => reconcile_requests.lock().unwrap(),
            PendingRuntimeReadyHttp::Resume => resume_requests.lock().unwrap(),
        };
        match pending {
            PendingRuntimeReadyHttp::Reconcile | PendingRuntimeReadyHttp::Resume => {
                assert_eq!(captured.len(), 2);
                assert_eq!(
                    captured.first(),
                    captured.last(),
                    "retry must replay the exact durable operation"
                );
            }
            PendingRuntimeReadyHttp::ReconcileThenNative
            | PendingRuntimeReadyHttp::ConcurrentSelection => assert_eq!(captured.len(), 1),
        }
    }
    server.abort();
}

#[test]
fn missing_selection_is_not_created_when_protected_inventory_is_corrupt() {
    let app_data = tempfile::tempdir().unwrap();
    let resources = tempfile::tempdir().unwrap();
    let key = install_manifest(resources.path(), "0.2.16", false);
    let lock = ContainerOwnerLock::try_acquire(app_data.path()).unwrap();
    let records = Records::default();
    records
        .values
        .lock()
        .unwrap()
        .insert("auth-v1".to_owned(), b"orphan-corrupt-record".to_vec());

    let prepared =
        InstalledRuntimeSelection::prepare(resources.path(), &lock, Some(&key), "linux", "x86_64")
            .unwrap();
    assert!(prepared.prepare_runtime_storage(&lock, &records).is_err());
    assert!(!selection_path(app_data.path()).exists());
    assert_eq!(
        records.values.lock().unwrap().get("auth-v1").unwrap(),
        b"orphan-corrupt-record"
    );
}

#[test]
fn retry_after_selection_persist_failure_reuses_the_committed_install_identity() {
    let app_data = tempfile::tempdir().unwrap();
    let resources = tempfile::tempdir().unwrap();
    let key = install_manifest(resources.path(), "0.2.16", false);
    let lock = ContainerOwnerLock::try_acquire(app_data.path()).unwrap();
    let records = Records::default();
    let path = selection_path(app_data.path());
    let journal_path = app_data.path().join("common/runtime-switch-v1.json");
    let unfinished = br#"{"unfinished":"survives-finalize-retry"}"#;
    std::fs::write(&journal_path, unfinished).unwrap();

    let prepared =
        InstalledRuntimeSelection::prepare(resources.path(), &lock, Some(&key), "linux", "x86_64")
            .unwrap();
    std::fs::create_dir(&path).unwrap();
    assert!(prepared.prepare_runtime_storage(&lock, &records).is_err());
    let committed_auth = records
        .values
        .lock()
        .unwrap()
        .get("auth-v1")
        .cloned()
        .expect("protected startup committed auth before selection persistence");
    assert_eq!(std::fs::read(&journal_path).unwrap(), unfinished);

    std::fs::remove_dir(&path).unwrap();
    let retry =
        InstalledRuntimeSelection::prepare(resources.path(), &lock, Some(&key), "linux", "x86_64")
            .unwrap();
    assert!(retry.requires_storage_confirmation());
    let (selection, _storage) = retry.prepare_runtime_storage(&lock, &records).unwrap();

    assert_eq!(selection.state().selected_slot, RuntimeSlot::Latest);
    assert_eq!(
        records.values.lock().unwrap().get("auth-v1").unwrap(),
        &committed_auth
    );
    assert_eq!(std::fs::read(&journal_path).unwrap(), unfinished);
    assert!(path.is_file());
}

#[test]
fn bad_manifest_never_creates_or_defaults_selection() {
    let app_data = tempfile::tempdir().unwrap();
    let resources = tempfile::tempdir().unwrap();
    let key = install_manifest(resources.path(), "0.2.16", false);
    let lock = ContainerOwnerLock::try_acquire(app_data.path()).unwrap();
    std::fs::write(resources.path().join("container-manifest-v1.sig"), [0; 64]).unwrap();

    assert!(InstalledRuntimeSelection::prepare(
        resources.path(),
        &lock,
        Some(&key),
        "linux",
        "x86_64"
    )
    .is_err());
    assert!(!selection_path(app_data.path()).exists());
}

#[test]
fn container_reset_clears_pending_preference_but_preserves_unfinished_journal() {
    for (old_version, new_version, platform, architecture) in [
        ("0.2.15", "0.2.16", "linux", "x86_64"),
        ("0.3.16", "0.5.0", "android", "aarch64"),
        ("0.4.6", "0.5.0", "linux", "x86_64"),
        ("0.4.6", "0.5.0", "macos", "aarch64"),
        ("0.4.6", "0.5.0", "windows", "x86_64"),
    ] {
        let app_data = tempfile::tempdir().unwrap();
        let resources = tempfile::tempdir().unwrap();
        let key =
            install_manifest_platform(resources.path(), new_version, false, platform, architecture);
        let lock = ContainerOwnerLock::try_acquire(app_data.path()).unwrap();
        let path = selection_path(app_data.path());
        let old = SlotSelectionV1 {
            container_version: old_version.to_owned(),
            selected_slot: RuntimeSlot::Stable,
            pending_slot: Some(RuntimeSlot::Latest),
        };
        std::fs::write(&path, old.to_persisted_bytes().unwrap()).unwrap();
        let journal_path = app_data.path().join("common/runtime-switch-v1.json");
        let unfinished = br#"{"unfinished":"must-survive-selection-reset"}"#;
        std::fs::write(&journal_path, unfinished).unwrap();

        let prepared = InstalledRuntimeSelection::prepare(
            resources.path(),
            &lock,
            Some(&key),
            platform,
            architecture,
        )
        .unwrap();
        assert_eq!(
            prepared.recovery(),
            Some(&SelectionRecovery::ContainerVersionChanged)
        );
        let (selection, _storage) = prepared
            .prepare_runtime_storage(&lock, &Records::default())
            .unwrap();
        assert_eq!(selection.state().container_version, new_version);
        assert_eq!(selection.state().selected_slot, RuntimeSlot::Latest);
        assert_eq!(selection.state().pending_slot, None);
        assert_eq!(std::fs::read(journal_path).unwrap(), unfinished);
    }
}

#[test]
fn unavailable_stable_and_corrupt_selection_recover_to_latest_with_typed_notice() {
    for (stored, expected) in [
        (
            SlotSelectionV1 {
                container_version: "0.2.16".to_owned(),
                selected_slot: RuntimeSlot::Stable,
                pending_slot: None,
            }
            .to_persisted_bytes()
            .unwrap(),
            SelectionRecovery::UnavailableSlot(RuntimeSlot::Stable),
        ),
        (b"not-json".to_vec(), SelectionRecovery::InvalidSelection),
    ] {
        let app_data = tempfile::tempdir().unwrap();
        let resources = tempfile::tempdir().unwrap();
        let key = install_manifest(resources.path(), "0.2.16", false);
        let lock = ContainerOwnerLock::try_acquire(app_data.path()).unwrap();
        std::fs::write(selection_path(app_data.path()), stored).unwrap();

        let prepared = InstalledRuntimeSelection::prepare(
            resources.path(),
            &lock,
            Some(&key),
            "linux",
            "x86_64",
        )
        .unwrap();
        assert_eq!(prepared.recovery(), Some(&expected));
        let (selection, _storage) = prepared
            .prepare_runtime_storage(&lock, &Records::default())
            .unwrap();
        assert_eq!(selection.state().selected_slot, RuntimeSlot::Latest);
        assert_eq!(selection.state().pending_slot, None);
    }
}

#[test]
fn ordinary_runtime_restart_preserves_a_valid_stable_choice() {
    let app_data = tempfile::tempdir().unwrap();
    let resources = tempfile::tempdir().unwrap();
    let key = install_manifest(resources.path(), "0.3.0", true);
    let lock = ContainerOwnerLock::try_acquire(app_data.path()).unwrap();
    let state = SlotSelectionV1 {
        container_version: "0.3.0".to_owned(),
        selected_slot: RuntimeSlot::Stable,
        pending_slot: None,
    };
    let path = selection_path(app_data.path());
    std::fs::write(&path, state.to_persisted_bytes().unwrap()).unwrap();

    let prepared =
        InstalledRuntimeSelection::prepare(resources.path(), &lock, Some(&key), "linux", "x86_64")
            .unwrap();
    assert_eq!(prepared.storage_slot(), RuntimeSlot::Stable);
    assert_eq!(prepared.recovery(), None);
    let (selection, _storage) = prepared
        .prepare_runtime_storage(&lock, &Records::default())
        .unwrap();
    assert_eq!(selection.target().runtime_slot, RuntimeSlot::Stable);
    assert_eq!(
        std::fs::read(path).unwrap(),
        state.to_persisted_bytes().unwrap()
    );
}
