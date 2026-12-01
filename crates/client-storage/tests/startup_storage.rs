use ed25519_dalek::{Signer, SigningKey};
use nelomai_client_storage::*;
use nelomai_contracts::{
    verify_container_manifest, RuntimeSlot, CONTAINER_MANIFEST_SIGNATURE_DOMAIN,
};
use std::collections::HashMap;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc, Mutex,
};

#[derive(Clone, Default)]
struct Records {
    values: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    reads: Arc<Mutex<HashMap<String, usize>>>,
    writes: Arc<AtomicUsize>,
    fail_at: Arc<AtomicUsize>,
    corrupt_at: Arc<AtomicUsize>,
    legacy: Legacy,
}
#[derive(Clone, Default)]
struct Legacy {
    value: Arc<Mutex<Option<StoredAuth>>>,
    reads: Arc<AtomicUsize>,
}
impl SecretStore for Legacy {
    fn load(&self) -> Result<Option<StoredAuth>, StorageError> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        Ok(self.value.lock().unwrap().clone())
    }
    fn save(&self, value: &StoredAuth) -> Result<(), StorageError> {
        *self.value.lock().unwrap() = Some(value.clone());
        Ok(())
    }
    fn delete(&self) -> Result<(), StorageError> {
        panic!("startup cannot delete install identity")
    }
}
struct Record {
    key: String,
    all: Records,
}
impl ProtectedRecordStore for Record {
    fn load_record(&self) -> Result<Option<Vec<u8>>, StorageError> {
        *self
            .all
            .reads
            .lock()
            .unwrap()
            .entry(self.key.clone())
            .or_default() += 1;
        Ok(self.all.values.lock().unwrap().get(&self.key).cloned())
    }
    fn save_record(&self, bytes: &[u8]) -> Result<(), StorageError> {
        let count = self.all.writes.fetch_add(1, Ordering::SeqCst) + 1;
        if self.all.fail_at.load(Ordering::SeqCst) == count {
            return Err(StorageError::RecoveryRequired(
                "synthetic interrupted write",
            ));
        }
        self.all.values.lock().unwrap().insert(
            self.key.clone(),
            if self.all.corrupt_at.load(Ordering::SeqCst) == count {
                b"corrupt persisted record".to_vec()
            } else {
                bytes.into()
            },
        );
        Ok(())
    }
    fn delete_record(&self) -> Result<(), StorageError> {
        self.all.values.lock().unwrap().remove(&self.key);
        Ok(())
    }
}
impl ProtectedRecordFactory for Records {
    type Record = Record;
    fn record(&self, namespace: &str) -> Self::Record {
        Record {
            key: namespace.into(),
            all: self.clone(),
        }
    }
    fn legacy(&self) -> &dyn SecretStore {
        &self.legacy
    }
}
fn manifest() -> nelomai_contracts::VerifiedContainerManifest {
    manifest_for("0.2.16")
}

fn manifest_for(version: &str) -> nelomai_contracts::VerifiedContainerManifest {
    manifest_for_platform(version, None)
}

fn manifest_for_platform(
    version: &str,
    platform_arch: Option<(&str, &str)>,
) -> nelomai_contracts::VerifiedContainerManifest {
    let mut value: serde_json::Value = serde_json::from_str(include_str!(
        "../../../contracts/fixtures/runtime/container-manifest-v1.json"
    ))
    .unwrap();
    value["container_version"] = version.into();
    value["release_set_id"] = format!("runtime-{version}").into();
    value["slots"][0]["manifest"]["runtime_version"] = version.into();
    if let Some((platform, arch)) = platform_arch {
        for slot in value["slots"].as_array_mut().unwrap() {
            slot["manifest"]["platform"] = platform.into();
            slot["manifest"]["architecture"] = arch.into();
        }
    }
    let bytes = serde_json::to_vec(&value).unwrap();
    let key = SigningKey::from_bytes(&[83; 32]);
    let mut message = CONTAINER_MANIFEST_SIGNATURE_DOMAIN.to_vec();
    message.extend_from_slice(&bytes);
    let platform = value["slots"][0]["manifest"]["platform"].as_str().unwrap();
    let arch = value["slots"][0]["manifest"]["architecture"]
        .as_str()
        .unwrap();
    verify_container_manifest(
        &bytes,
        &key.sign(&message).to_bytes(),
        &key.verifying_key().to_bytes(),
        platform,
        arch,
    )
    .unwrap()
}

#[test]
fn committed_startup_reads_selected_once_without_skipping_retained_or_pending_records() {
    let root = tempfile::tempdir().unwrap();
    let lock = ContainerOwnerLock::try_acquire(root.path()).unwrap();
    let records = Records::default();
    prepare_runtime_storage(&lock, &manifest(), RuntimeSlot::Latest, &records).unwrap();
    let manifest = manifest_for("0.3.2");
    prepare_runtime_storage(&lock, &manifest, RuntimeSlot::Latest, &records).unwrap();
    let before = records.values.lock().unwrap().clone();
    records.reads.lock().unwrap().clear();
    let writes = records.writes.load(Ordering::SeqCst);
    let prepared =
        prepare_runtime_storage(&lock, &manifest, RuntimeSlot::Latest, &records).unwrap();
    let reads = records.reads.lock().unwrap().clone();
    for namespace in [
        "runtime/latest/state/0.3.2/state-v1.json",
        "runtime/latest/state/0.2.16/state-v1.json",
        "runtime/stable/state/0.2.16/state-v1.json",
    ] {
        assert_eq!(reads.get(namespace), Some(&1), "{namespace}");
        assert_eq!(
            reads.get(&format!("{namespace}:pending-write-v1")),
            Some(&1)
        );
    }
    assert_eq!(records.writes.load(Ordering::SeqCst), writes);
    assert_eq!(*records.values.lock().unwrap(), before);
    // No cache survives initialization: the returned store observes later writes.
    let mut state = prepared.runtime.load().unwrap().unwrap();
    state.applied_split_tunnel.working_policy_hash = Some("new-state".into());
    ProtectedRuntimeStore::new(
        records.record(prepared.runtime.paths().namespace()),
        prepared.runtime.paths().clone(),
    )
    .save(&state)
    .unwrap();
    assert_eq!(prepared.runtime.load().unwrap(), Some(state));
}

#[test]
fn fresh_startup_reuses_initial_read_but_reads_back_the_saved_record() {
    let root = tempfile::tempdir().unwrap();
    let lock = ContainerOwnerLock::try_acquire(root.path()).unwrap();
    let records = Records::default();
    let prepared =
        prepare_runtime_storage(&lock, &manifest(), RuntimeSlot::Latest, &records).unwrap();
    assert_eq!(
        records
            .reads
            .lock()
            .unwrap()
            .get(prepared.runtime.paths().namespace()),
        Some(&2)
    );
    assert!(prepared.auth.load().unwrap().is_some());
    assert!(prepared.runtime.load().unwrap().is_some());
}

#[test]
fn startup_read_reuse_never_hides_corrupt_post_write_data() {
    for corrupt_at in [2, 3] {
        let root = tempfile::tempdir().unwrap();
        let lock = ContainerOwnerLock::try_acquire(root.path()).unwrap();
        let records = Records::default();
        records.corrupt_at.store(corrupt_at, Ordering::SeqCst);
        assert!(
            prepare_runtime_storage(&lock, &manifest(), RuntimeSlot::Latest, &records).is_err()
        );
        let marker: serde_json::Value = serde_json::from_slice(
            &std::fs::read(root.path().join("common/runtime-inventory-v1.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(marker["payload"]["committed"], false);
        assert!(records
            .values
            .lock()
            .unwrap()
            .keys()
            .any(|key| key.ends_with(":pending-write-v1")));
    }
}

#[test]
fn committed_owner_creates_a_quarantined_new_runtime_without_replacing_auth_or_old_state() {
    for version in ["0.2.17", "0.3.0"] {
        let root = tempfile::tempdir().unwrap();
        let lock = ContainerOwnerLock::try_acquire(root.path()).unwrap();
        let records = Records::default();
        let old_manifest = manifest();
        let old =
            prepare_runtime_storage(&lock, &old_manifest, RuntimeSlot::Latest, &records).unwrap();
        let original_auth = old.auth.load().unwrap().unwrap();
        let original_runtime = old.runtime.load().unwrap().unwrap();

        let updated =
            prepare_runtime_storage(&lock, &manifest_for(version), RuntimeSlot::Latest, &records)
                .unwrap();
        assert_eq!(updated.auth.load().unwrap(), Some(original_auth));
        let new_runtime = updated.runtime.load().unwrap().unwrap();
        assert!(new_runtime.cleanup_only);
        assert!(new_runtime.auth_scope.is_none());
        assert!(new_runtime.operationally_empty());
        assert_eq!(updated.retained.len(), 1);
        assert_eq!(updated.retained[0].load().unwrap(), Some(original_runtime));
    }
}

#[test]
fn missing_inventoried_selected_runtime_is_not_recreated_when_another_record_survives() {
    let root = tempfile::tempdir().unwrap();
    let lock = ContainerOwnerLock::try_acquire(root.path()).unwrap();
    let records = Records::default();
    prepare_runtime_storage(&lock, &manifest(), RuntimeSlot::Latest, &records).unwrap();
    let updated_manifest = manifest_for("0.3.0");
    let updated =
        prepare_runtime_storage(&lock, &updated_manifest, RuntimeSlot::Latest, &records).unwrap();
    let namespace = updated.runtime.paths().namespace().to_owned();
    records.values.lock().unwrap().remove(&namespace);
    let before = records.values.lock().unwrap().clone();
    let writes = records.writes.load(Ordering::SeqCst);
    assert!(
        prepare_runtime_storage(&lock, &updated_manifest, RuntimeSlot::Latest, &records).is_err()
    );
    assert_eq!(*records.values.lock().unwrap(), before);
    assert_eq!(records.writes.load(Ordering::SeqCst), writes);
}

#[test]
fn unregistered_exact_empty_runtime_save_can_replay_before_inventory_commit() {
    let root = tempfile::tempdir().unwrap();
    let lock = ContainerOwnerLock::try_acquire(root.path()).unwrap();
    let records = Records::default();
    let old = prepare_runtime_storage(&lock, &manifest(), RuntimeSlot::Latest, &records).unwrap();
    let original_auth = old.auth.load().unwrap();
    let paths = RuntimePaths::new(root.path(), RuntimeSlot::Latest, "0.3.0").unwrap();
    let runtime = ProtectedRuntimeStore::new(records.record(paths.namespace()), paths);
    let expected = RuntimeStateV1::empty(runtime.paths(), true);
    // The protected save committed, but the nonsecret inventory still names
    // only the old namespace, exactly as after interruption between the writes.
    runtime.save(&expected).unwrap();
    let writes = records.writes.load(Ordering::SeqCst);
    let updated =
        prepare_runtime_storage(&lock, &manifest_for("0.3.0"), RuntimeSlot::Latest, &records)
            .unwrap();
    assert_eq!(updated.runtime.load().unwrap(), Some(expected));
    assert_eq!(updated.auth.load().unwrap(), original_auth);
    assert_eq!(updated.retained.len(), 1);
    assert_eq!(records.writes.load(Ordering::SeqCst), writes);
    assert!(
        prepare_runtime_storage(&lock, &manifest_for("0.3.0"), RuntimeSlot::Latest, &records)
            .is_ok()
    );
}

#[test]
fn completed_legacy_anchor_is_retained_when_a_later_runtime_namespace_is_created() {
    for version in ["0.2.17", "0.3.0"] {
        let root = tempfile::tempdir().unwrap();
        let lock = ContainerOwnerLock::try_acquire(root.path()).unwrap();
        let records = Records::default();
        let mut legacy = StoredAuth::new_install();
        legacy.access_token = Some("synthetic-access".into());
        legacy.refresh_token = Some("synthetic-refresh".into());
        records.legacy.save(&legacy).unwrap();
        let old_manifest = manifest();
        let old =
            prepare_runtime_storage(&lock, &old_manifest, RuntimeSlot::Latest, &records).unwrap();
        let mut auth = old.auth.load().unwrap().unwrap();
        auth.session_generation = Some(1);
        auth.confirmed_identity =
            Some(old_manifest.identity(RuntimeSlot::Latest, Some(1)).unwrap());
        old.auth.save(&auth).unwrap();
        let mut runtime = old.runtime.load().unwrap().unwrap();
        runtime.complete_legacy_cleanup();
        old.runtime.save(&runtime).unwrap();
        let split = FileSplitTunnelStore::new(root.path());
        assert_eq!(
            acknowledge_migration_bootstrap(
                &LegacyMigrationSource::new(records.legacy(), &split),
                &old.auth,
                &old.runtime,
                &FileMigrationJournal::new(root.path().join("common/auth-migration-v1.json")),
            )
            .unwrap(),
            MigrationOutcome::Complete
        );

        let tombstone = records.legacy.value.lock().unwrap().clone().unwrap();
        assert_eq!(tombstone.install_secret, legacy.install_secret);
        let legacy_reads = records.legacy.reads.load(Ordering::SeqCst);
        let updated =
            prepare_runtime_storage(&lock, &manifest_for(version), RuntimeSlot::Latest, &records)
                .unwrap();
        assert_eq!(records.legacy.reads.load(Ordering::SeqCst), legacy_reads);
        assert_eq!(*records.legacy.value.lock().unwrap(), Some(tombstone));
        assert_eq!(updated.auth.load().unwrap(), Some(auth));
        assert_eq!(updated.retained.len(), 1);
        assert_eq!(updated.retained[0].load().unwrap(), Some(runtime));
        assert!(updated.runtime.load().unwrap().unwrap().cleanup_only);
    }
}

#[test]
fn signed_out_android_upgrade_accepts_a_completed_legacy_anchor() {
    let root = tempfile::tempdir().unwrap();
    let lock = ContainerOwnerLock::try_acquire(root.path()).unwrap();
    let records = Records::default();
    let mut legacy = StoredAuth::new_install();
    legacy.access_token = Some("synthetic-access".into());
    legacy.refresh_token = Some("synthetic-refresh".into());
    records.legacy.save(&legacy).unwrap();
    let android = Some(("android", "aarch64"));
    let old_manifest = manifest_for_platform("0.3.14", android);
    let old = prepare_runtime_storage(&lock, &old_manifest, RuntimeSlot::Latest, &records).unwrap();
    let mut auth = old.auth.load().unwrap().unwrap();
    auth.session_generation = Some(1);
    auth.confirmed_identity = Some(old_manifest.identity(RuntimeSlot::Latest, Some(1)).unwrap());
    old.auth.save(&auth).unwrap();
    let mut runtime = old.runtime.load().unwrap().unwrap();
    runtime.complete_legacy_cleanup();
    old.runtime.save(&runtime).unwrap();
    let journal = FileMigrationJournal::new(root.path().join("common/auth-migration-v1.json"));
    assert_eq!(
        acknowledge_migration_bootstrap(
            &LegacyMigrationSource::new(records.legacy(), &FileSplitTunnelStore::new(root.path())),
            &old.auth,
            &old.runtime,
            &journal,
        )
        .unwrap(),
        MigrationOutcome::Complete
    );

    auth.auth_epoch += 1;
    auth.logout_state = LogoutState::LoggedOut;
    auth.access_token = None;
    auth.refresh_token = None;
    old.auth.save(&auth).unwrap();

    let updated = prepare_runtime_storage(
        &lock,
        &manifest_for_platform("0.3.15", android),
        RuntimeSlot::Latest,
        &records,
    )
    .unwrap();
    assert!(updated.can_admit_signed_out_android);
    assert_eq!(updated.auth.load().unwrap(), Some(auth));
    assert_eq!(updated.retained[0].load().unwrap(), Some(runtime));
    assert_eq!(
        journal.load().unwrap().unwrap().phase,
        MigrationPhase::Complete
    );
}

#[test]
fn fresh_pair_replays_original_protected_identity_after_each_owner_write_failure() {
    for fail_at in [2, 3] {
        let root = tempfile::tempdir().unwrap();
        let lock = ContainerOwnerLock::try_acquire(root.path()).unwrap();
        let records = Records::default();
        records.fail_at.store(fail_at, Ordering::SeqCst);
        let manifest = manifest();
        assert!(prepare_runtime_storage(&lock, &manifest, RuntimeSlot::Latest, &records).is_err());
        let path = RuntimePaths::new(
            root.path(),
            RuntimeSlot::Latest,
            manifest.latest().runtime_version.as_str(),
        )
        .unwrap();
        let staging = ProtectedTransactionStore::new(
            records.record(&format!("{}:pending-write-v1", path.namespace())),
            path,
        );
        let original = staging.load().unwrap().unwrap();
        records.fail_at.store(0, Ordering::SeqCst);
        let ready =
            prepare_runtime_storage(&lock, &manifest, RuntimeSlot::Latest, &records).unwrap();
        assert_eq!(
            ready.auth.load().unwrap().unwrap().install_secret,
            original.auth.install_secret
        );
        assert_eq!(ready.runtime.load().unwrap(), Some(original.runtime));
        assert!(staging.load().unwrap().is_none());
        let again =
            prepare_runtime_storage(&lock, &manifest, RuntimeSlot::Latest, &records).unwrap();
        assert_eq!(
            again.auth.load().unwrap().unwrap().install_secret,
            original.auth.install_secret
        );
        let journal =
            std::fs::read_to_string(root.path().join("common/runtime-inventory-v1.json")).unwrap();
        assert!(!journal.contains(&original.auth.install_secret));
    }
}

#[test]
fn supported_orphan_namespace_and_corrupt_anchor_are_never_fresh_install() {
    for namespace in [
        "auth-v1",
        "runtime/stable/state/0.2.16/state-v1.json",
        "runtime/latest/state/0.2.16/state-v1.json:pending-write-v1",
    ] {
        let root = tempfile::tempdir().unwrap();
        let lock = ContainerOwnerLock::try_acquire(root.path()).unwrap();
        let records = Records::default();
        records
            .values
            .lock()
            .unwrap()
            .insert(namespace.into(), b"corrupt synthetic anchor".to_vec());
        assert!(
            prepare_runtime_storage(&lock, &manifest(), RuntimeSlot::Latest, &records).is_err(),
            "{namespace}"
        );
        assert_eq!(records.writes.load(Ordering::SeqCst), 0);
    }
}

#[test]
fn valid_unanchored_other_runtime_blocks_legacy_initialization_too() {
    let root = tempfile::tempdir().unwrap();
    let lock = ContainerOwnerLock::try_acquire(root.path()).unwrap();
    let records = Records::default();
    let legacy = StoredAuth::new_install();
    records.legacy.save(&legacy).unwrap();
    let paths = RuntimePaths::new(root.path(), RuntimeSlot::Stable, "0.2.16").unwrap();
    let orphan = ProtectedRuntimeStore::new(records.record(paths.namespace()), paths);
    orphan
        .save(&RuntimeStateV1::import_legacy(
            &legacy,
            StoredSplitTunnelState::default(),
            orphan.paths(),
        ))
        .unwrap();
    let writes = records.writes.load(Ordering::SeqCst);
    assert!(prepare_runtime_storage(&lock, &manifest(), RuntimeSlot::Latest, &records).is_err());
    assert_eq!(records.writes.load(Ordering::SeqCst), writes);
    assert!(ProtectedAuthStore::new(records.record("auth-v1"))
        .load()
        .unwrap()
        .is_none());
}

#[test]
fn committed_fresh_staging_never_rewinds_same_epoch_auth_metadata() {
    let root = tempfile::tempdir().unwrap();
    let lock = ContainerOwnerLock::try_acquire(root.path()).unwrap();
    let records = Records::default();
    let manifest = manifest();
    records.fail_at.store(2, Ordering::SeqCst);
    assert!(prepare_runtime_storage(&lock, &manifest, RuntimeSlot::Latest, &records).is_err());
    let path = RuntimePaths::new(
        root.path(),
        RuntimeSlot::Latest,
        &manifest.latest().runtime_version,
    )
    .unwrap();
    let staging = ProtectedTransactionStore::new(
        records.record(&format!("{}:pending-write-v1", path.namespace())),
        path,
    );
    let stale = staging.load().unwrap().unwrap();
    records.fail_at.store(0, Ordering::SeqCst);
    let ready = prepare_runtime_storage(&lock, &manifest, RuntimeSlot::Latest, &records).unwrap();
    // Reproduce a committed marker with an unremoved staging record. The live
    // owner can advance metadata without incrementing its cancellation epoch.
    staging.save(&stale).unwrap();
    let mut advanced = ready.auth.load().unwrap().unwrap();
    advanced.logout_state = LogoutState::LoggedOut;
    assert_eq!(advanced.auth_epoch, stale.auth.auth_epoch);
    ready.auth.save(&advanced).unwrap();
    let reopened =
        prepare_runtime_storage(&lock, &manifest, RuntimeSlot::Latest, &records).unwrap();
    assert_eq!(reopened.auth.load().unwrap(), Some(advanced));
    assert!(staging.load().unwrap().is_none());
}

#[test]
fn committed_fresh_inventory_missing_either_owner_is_recovery_not_new_install() {
    for (missing_auth, missing_runtime) in [(false, true), (true, false), (true, true)] {
        let root = tempfile::tempdir().unwrap();
        let lock = ContainerOwnerLock::try_acquire(root.path()).unwrap();
        let records = Records::default();
        let manifest = manifest();
        let ready =
            prepare_runtime_storage(&lock, &manifest, RuntimeSlot::Latest, &records).unwrap();
        let auth = ready.auth.load().unwrap();
        let path = RuntimePaths::new(
            root.path(),
            RuntimeSlot::Latest,
            &manifest.latest().runtime_version,
        )
        .unwrap();
        if missing_auth {
            records.values.lock().unwrap().remove("auth-v1");
        }
        if missing_runtime {
            records.values.lock().unwrap().remove(path.namespace());
        }
        let inventory = root.path().join("common/runtime-inventory-v1.json");
        let original_inventory = std::fs::read(&inventory).unwrap();
        let remaining_records = records.values.lock().unwrap().clone();
        let writes = records.writes.load(Ordering::SeqCst);
        assert!(prepare_runtime_storage(&lock, &manifest, RuntimeSlot::Latest, &records).is_err());
        assert_eq!(records.writes.load(Ordering::SeqCst), writes);
        assert_eq!(std::fs::read(&inventory).unwrap(), original_inventory);
        assert_eq!(*records.values.lock().unwrap(), remaining_records);
        if !missing_auth {
            assert_eq!(ready.auth.load().unwrap(), auth);
        }
    }
}

// A synthetic private-file backend, not the platform keychain/fallback. Child
// exit deliberately bypasses destructors so a new process owns every replay.
struct ProcessRecords {
    directory: std::path::PathBuf,
    legacy: Legacy,
    writes: Arc<AtomicUsize>,
    crash_after: usize,
}
struct ProcessRecord {
    path: std::path::PathBuf,
    writes: Arc<AtomicUsize>,
    crash_after: usize,
}
impl ProcessRecord {
    fn crash_point(&self) {
        let count = self.writes.fetch_add(1, Ordering::SeqCst) + 1;
        if count == self.crash_after {
            std::process::exit(201);
        }
    }
}
impl ProtectedRecordStore for ProcessRecord {
    fn load_record(&self) -> Result<Option<Vec<u8>>, StorageError> {
        match std::fs::read(&self.path) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error.into()),
        }
    }
    fn save_record(&self, bytes: &[u8]) -> Result<(), StorageError> {
        use std::io::Write;
        let directory = self.path.parent().unwrap();
        let mut file = tempfile::NamedTempFile::new_in(directory)?;
        file.write_all(bytes)?;
        file.as_file().sync_all()?;
        file.persist(&self.path).map_err(|error| error.error)?;
        #[cfg(unix)]
        std::fs::File::open(directory)?.sync_all()?;
        self.crash_point();
        Ok(())
    }
    fn delete_record(&self) -> Result<(), StorageError> {
        // This point is after the durable commit marker but before removing
        // staging; the next process must recognize the committed residue.
        self.crash_point();
        match std::fs::remove_file(&self.path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error.into()),
        }
    }
}
impl ProtectedRecordFactory for ProcessRecords {
    type Record = ProcessRecord;
    fn record(&self, namespace: &str) -> Self::Record {
        use sha2::{Digest, Sha256};
        ProcessRecord {
            path: self
                .directory
                .join(format!("{:x}", Sha256::digest(namespace.as_bytes()))),
            writes: self.writes.clone(),
            crash_after: self.crash_after,
        }
    }
    fn legacy(&self) -> &dyn SecretStore {
        &self.legacy
    }
}

#[test]
fn fresh_storage_child_process() {
    let Ok(root) = std::env::var("NELOMAI_SYNTHETIC_FRESH_ROOT") else {
        return;
    };
    let root = std::path::PathBuf::from(root);
    let records = ProcessRecords {
        directory: root.join("synthetic-records"),
        legacy: Legacy::default(),
        writes: Arc::default(),
        crash_after: std::env::var("NELOMAI_SYNTHETIC_FRESH_CRASH")
            .unwrap()
            .parse()
            .unwrap(),
    };
    let lock = ContainerOwnerLock::try_acquire(&root).unwrap();
    prepare_runtime_storage(&lock, &manifest(), RuntimeSlot::Latest, &records).unwrap();
}

#[test]
fn process_exit_replays_fresh_pair_after_staging_auth_runtime_and_durable_commit() {
    for crash_after in 1..=4 {
        let root = tempfile::tempdir().unwrap();
        let directory = root.path().join("synthetic-records");
        std::fs::create_dir(&directory).unwrap();
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "fresh_storage_child_process"])
            .env("NELOMAI_SYNTHETIC_FRESH_ROOT", root.path())
            .env("NELOMAI_SYNTHETIC_FRESH_CRASH", crash_after.to_string())
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(201), "crash point {crash_after}");
        let records = ProcessRecords {
            directory,
            legacy: Legacy::default(),
            writes: Arc::default(),
            crash_after: 0,
        };
        let manifest = manifest();
        let path = RuntimePaths::new(
            root.path(),
            RuntimeSlot::Latest,
            &manifest.latest().runtime_version,
        )
        .unwrap();
        let staging = ProtectedTransactionStore::new(
            records.record(&format!("{}:pending-write-v1", path.namespace())),
            path,
        );
        let original = staging.load().unwrap().unwrap();
        // Actual second process replay, not only retrying an in-memory adapter.
        assert!(std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "fresh_storage_child_process"])
            .env("NELOMAI_SYNTHETIC_FRESH_ROOT", root.path())
            .env("NELOMAI_SYNTHETIC_FRESH_CRASH", "0")
            .status()
            .unwrap()
            .success());
        assert_eq!(
            ProtectedAuthStore::new(records.record("auth-v1"))
                .load()
                .unwrap(),
            Some(original.auth)
        );
        assert!(staging.load().unwrap().is_none());
    }
}
