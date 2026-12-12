use ed25519_dalek::{Signer, SigningKey};
use nelomai_client_storage::*;
use nelomai_contracts::{
    verify_container_manifest, RuntimeSlot, CONTAINER_MANIFEST_SIGNATURE_DOMAIN,
};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc, Mutex,
};

// A concurrent child can inherit another test's flock between fork and exec.
// Keep same-path close/reopen tests parallel, but outside child creation.
// No retries: a real failure to release the lock must still fail immediately.
static REOPEN_VS_CHILD: std::sync::RwLock<()> = std::sync::RwLock::new(());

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
    manifest_with_stable(version, platform_arch, None)
}

fn manifest_with_stable(
    version: &str,
    platform_arch: Option<(&str, &str)>,
    stable_version: Option<&str>,
) -> nelomai_contracts::VerifiedContainerManifest {
    let mut value: serde_json::Value = serde_json::from_str(include_str!(
        "../../../contracts/fixtures/runtime/container-manifest-v1.json"
    ))
    .unwrap();
    value["container_version"] = version.into();
    value["release_set_id"] = format!("runtime-{version}").into();
    value["slots"][0]["manifest"]["runtime_version"] = version.into();
    if let Some(version) = stable_version {
        let mut stable = value["slots"][0].clone();
        stable["slot"] = "stable".into();
        stable["manifest"]["runtime_version"] = version.into();
        value["slots"].as_array_mut().unwrap().push(stable);
        value["stable_release_set_sha256"] = "b".repeat(64).into();
        value["stable_platform_manifest_sha256"] = "c".repeat(64).into();
    }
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
fn windows_reinstall_recovers_the_protected_inventory_with_old_runtime_work() {
    let _isolation = REOPEN_VS_CHILD.read().unwrap();
    let original = tempfile::tempdir().unwrap();
    let records = Records::default();
    let previous = manifest_for_platform("0.5.0", Some(("windows", "x86_64")));
    let installed = manifest_for_platform("0.5.1", Some(("windows", "x86_64")));
    let lock = ContainerOwnerLock::try_acquire(original.path()).unwrap();
    let old = prepare_runtime_storage(&lock, &previous, RuntimeSlot::Latest, &records).unwrap();
    let mut old_state = old.runtime.load().unwrap().unwrap();
    old_state.compatibility = Some(StoredCompatibility {
        update_required: true,
        observed_at_unix: 1,
    });
    old.runtime.save(&old_state).unwrap();
    // The installed older build wrote only the on-disk inventory.
    records
        .record("runtime-inventory-v1")
        .delete_record()
        .unwrap();
    let current =
        prepare_runtime_storage(&lock, &installed, RuntimeSlot::Latest, &records).unwrap();
    let mut auth = current.auth.load().unwrap().unwrap();
    auth.logout_state = LogoutState::LoggedOut;
    current.auth.save(&auth).unwrap();
    let before = records.values.lock().unwrap().clone();

    let reinstalled = tempfile::tempdir().unwrap();
    let lock = ContainerOwnerLock::try_acquire(reinstalled.path()).unwrap();
    let reopened =
        prepare_runtime_storage(&lock, &installed, RuntimeSlot::Latest, &records).unwrap();
    assert_eq!(reopened.auth.load().unwrap(), Some(auth.clone()));
    assert_eq!(reopened.retained.len(), 1);
    assert_eq!(reopened.retained[0].load().unwrap(), Some(old_state));
    assert_eq!(*records.values.lock().unwrap(), before);
    let restored = reinstalled.path().join("common/runtime-inventory-v1.json");
    assert_eq!(
        std::fs::read(&restored).unwrap(),
        std::fs::read(original.path().join("common/runtime-inventory-v1.json")).unwrap()
    );
    drop(lock);

    let lock = ContainerOwnerLock::try_acquire(reinstalled.path()).unwrap();
    let reopened =
        prepare_runtime_storage(&lock, &installed, RuntimeSlot::Latest, &records).unwrap();
    assert_eq!(reopened.auth.load().unwrap(), Some(auth));
    assert_eq!(*records.values.lock().unwrap(), before);

    std::fs::write(&restored, b"corrupt disk inventory").unwrap();
    assert!(prepare_runtime_storage(&lock, &installed, RuntimeSlot::Latest, &records).is_err());
    assert_eq!(std::fs::read(&restored).unwrap(), b"corrupt disk inventory");
    assert_eq!(*records.values.lock().unwrap(), before);
}

#[test]
fn windows_reinstall_without_either_inventory_keeps_old_protected_records_blocked() {
    let original = tempfile::tempdir().unwrap();
    let records = Records::default();
    let manifest = manifest_for_platform("0.5.1", Some(("windows", "x86_64")));
    let lock = ContainerOwnerLock::try_acquire(original.path()).unwrap();
    let latest = prepare_runtime_storage(&lock, &manifest, RuntimeSlot::Latest, &records).unwrap();
    let mut auth = latest.auth.load().unwrap().unwrap();
    auth.logout_state = LogoutState::LoggedOut;
    latest.auth.save(&auth).unwrap();
    records
        .record("runtime-inventory-v1")
        .delete_record()
        .unwrap();

    let reinstalled = tempfile::tempdir().unwrap();
    let lock = ContainerOwnerLock::try_acquire(reinstalled.path()).unwrap();
    let before = records.values.lock().unwrap().clone();
    assert!(prepare_runtime_storage(&lock, &manifest, RuntimeSlot::Latest, &records).is_err());
    assert_eq!(*records.values.lock().unwrap(), before);
    assert!(!reinstalled
        .path()
        .join("common/runtime-inventory-v1.json")
        .exists());
}

#[cfg(windows)]
#[test]
fn windows_credential_manager_persists_inventory_for_reinstall() {
    struct RecordsInCredentialManager(SystemRecordFactory);
    impl Drop for RecordsInCredentialManager {
        fn drop(&mut self) {
            for name in [
                "runtime-inventory-v1",
                "auth-v1",
                "runtime/latest/state/0.5.1/state-v1.json",
                "runtime/latest/state/0.5.1/state-v1.json:pending-write-v1",
            ] {
                let _ = self.0.record(name).delete_record();
            }
        }
    }

    let account = format!("inventory-test-{:032x}", rand::random::<u128>());
    let records = RecordsInCredentialManager(SystemRecordFactory::new(&account, None));
    let manifest = manifest_for_platform("0.5.1", Some(("windows", "x86_64")));
    let original = tempfile::tempdir().unwrap();
    let lock = ContainerOwnerLock::try_acquire(original.path()).unwrap();
    let first = prepare_runtime_storage(&lock, &manifest, RuntimeSlot::Latest, &records.0).unwrap();
    let auth = first.auth.load().unwrap();
    drop(lock);

    let reinstalled = tempfile::tempdir().unwrap();
    let lock = ContainerOwnerLock::try_acquire(reinstalled.path()).unwrap();
    let reopened =
        prepare_runtime_storage(&lock, &manifest, RuntimeSlot::Latest, &records.0).unwrap();
    assert_eq!(reopened.auth.load().unwrap(), auth);
    assert_eq!(
        std::fs::read(reinstalled.path().join("common/runtime-inventory-v1.json")).unwrap(),
        std::fs::read(original.path().join("common/runtime-inventory-v1.json")).unwrap()
    );
}

#[test]
fn windows_reinstall_restores_a_completed_legacy_migration() {
    let original = tempfile::tempdir().unwrap();
    let lock = ContainerOwnerLock::try_acquire(original.path()).unwrap();
    let records = Records::default();
    let mut legacy = StoredAuth::new_install();
    legacy.access_token = Some("synthetic-access".into());
    legacy.refresh_token = Some("synthetic-refresh".into());
    records.legacy.save(&legacy).unwrap();
    let manifest = manifest_for_platform("0.5.1", Some(("windows", "x86_64")));
    let ready = prepare_runtime_storage(&lock, &manifest, RuntimeSlot::Latest, &records).unwrap();
    let mut auth = ready.auth.load().unwrap().unwrap();
    auth.session_generation = Some(1);
    auth.confirmed_identity = Some(manifest.identity(RuntimeSlot::Latest, Some(1)).unwrap());
    ready.auth.save(&auth).unwrap();
    let mut runtime = ready.runtime.load().unwrap().unwrap();
    runtime.complete_legacy_cleanup();
    ready.runtime.save(&runtime).unwrap();
    let journal = FileMigrationJournal::new(original.path().join("common/auth-migration-v1.json"));
    let split = FileSplitTunnelStore::new(original.path());
    let legacy_source = LegacyMigrationSource::new(records.legacy(), &split);
    assert_eq!(
        acknowledge_migration_bootstrap(&legacy_source, &ready.auth, &ready.runtime, &journal)
            .unwrap(),
        MigrationOutcome::Complete
    );
    prepare_runtime_storage(&lock, &manifest, RuntimeSlot::Latest, &records).unwrap();
    let legacy_reads = records.legacy.reads.load(Ordering::SeqCst);
    drop(lock);

    let reinstalled = tempfile::tempdir().unwrap();
    let lock = ContainerOwnerLock::try_acquire(reinstalled.path()).unwrap();
    let restored =
        prepare_runtime_storage(&lock, &manifest, RuntimeSlot::Latest, &records).unwrap();
    assert_eq!(restored.auth.load().unwrap(), Some(auth));
    assert_eq!(restored.runtime.load().unwrap(), Some(runtime));
    assert_eq!(records.legacy.reads.load(Ordering::SeqCst), legacy_reads);
    let restored_journal =
        FileMigrationJournal::new(reinstalled.path().join("common/auth-migration-v1.json"));
    assert_eq!(restored_journal.load().unwrap(), journal.load().unwrap());

    records
        .values
        .lock()
        .unwrap()
        .retain(|key, _| key == FileMigrationJournal::BACKUP_NAMESPACE);
    let remaining = records.values.lock().unwrap().clone();
    assert_eq!(remaining.len(), 1);
    let missing_inventory = tempfile::tempdir().unwrap();
    let lock = ContainerOwnerLock::try_acquire(missing_inventory.path()).unwrap();
    for _ in 0..2 {
        assert!(matches!(
            prepare_runtime_storage(&lock, &manifest, RuntimeSlot::Latest, &records),
            Err(StorageError::RecoveryRequired(_))
        ));
    }
    assert_eq!(*records.values.lock().unwrap(), remaining);
    assert!(!missing_inventory
        .path()
        .join("common/runtime-inventory-v1.json")
        .exists());
}

#[test]
fn windows_reinstall_resumes_interrupted_legacy_tombstone() {
    windows_reinstall_resumes_legacy_migration_at(MigrationPhase::Complete, false);
}

#[test]
fn windows_reinstall_recovers_verified_legacy_migration_before_bootstrap() {
    windows_reinstall_resumes_legacy_migration_at(MigrationPhase::Verified, false);
}

#[test]
fn windows_reinstall_resumes_tombstone_before_replacing_legacy_auth() {
    windows_reinstall_resumes_legacy_migration_at(MigrationPhase::Tombstoning, false);
}

#[test]
fn windows_upgrade_uses_complete_migration_backup_over_stale_tombstone_file() {
    windows_reinstall_resumes_legacy_migration_at(MigrationPhase::Complete, true);
}

fn windows_reinstall_resumes_legacy_migration_at(
    interrupt: MigrationPhase,
    keep_stale_disk_journal: bool,
) {
    struct InterruptMigration<'a> {
        journal: FileMigrationJournal<'a>,
        interrupt: MigrationPhase,
    }
    impl MigrationJournal for InterruptMigration<'_> {
        fn load(&self) -> Result<Option<MigrationRecord>, StorageError> {
            self.journal.load()
        }

        fn save(&self, record: &MigrationRecord) -> Result<(), StorageError> {
            if record.phase == MigrationPhase::Complete {
                return Err(StorageError::RecoveryRequired("synthetic process exit"));
            }
            self.journal.save(record)?;
            if record.phase == self.interrupt {
                return Err(StorageError::RecoveryRequired("synthetic process exit"));
            }
            Ok(())
        }
    }

    let original = tempfile::tempdir().unwrap();
    let lock = ContainerOwnerLock::try_acquire(original.path()).unwrap();
    let records = Records::default();
    let mut legacy = StoredAuth::new_install();
    legacy.access_token = Some("synthetic-access".into());
    legacy.refresh_token = Some("synthetic-refresh".into());
    records.legacy.save(&legacy).unwrap();
    let split = FileSplitTunnelStore::new(original.path());
    split
        .save(&StoredSplitTunnelState {
            last_full_sync_unix: Some(12),
            ..Default::default()
        })
        .unwrap();
    let manifest = manifest_for_platform("0.5.1", Some(("windows", "x86_64")));
    let ready = prepare_runtime_storage(&lock, &manifest, RuntimeSlot::Latest, &records).unwrap();
    let mut auth = ready.auth.load().unwrap().unwrap();
    auth.session_generation = Some(1);
    auth.confirmed_identity = Some(manifest.identity(RuntimeSlot::Latest, Some(1)).unwrap());
    ready.auth.save(&auth).unwrap();
    let mut runtime = ready.runtime.load().unwrap().unwrap();
    runtime.complete_legacy_cleanup();
    ready.runtime.save(&runtime).unwrap();
    let backup = records.record(FileMigrationJournal::BACKUP_NAMESPACE);
    let journal_path = original.path().join("common/auth-migration-v1.json");
    let journal = InterruptMigration {
        journal: FileMigrationJournal::new(&journal_path).with_protected_backup(
            &backup,
            records.legacy(),
            &split,
        ),
        interrupt,
    };
    let source = LegacyMigrationSource::new(records.legacy(), &split);
    if interrupt != MigrationPhase::Verified {
        assert!(matches!(
            acknowledge_migration_bootstrap(&source, &ready.auth, &ready.runtime, &journal),
            Err(StorageError::RecoveryRequired("synthetic process exit"))
        ));
    }
    assert_eq!(
        records
            .legacy
            .load()
            .unwrap()
            .unwrap()
            .access_token
            .is_none(),
        interrupt == MigrationPhase::Complete,
    );
    assert_eq!(
        journal.load().unwrap().unwrap().phase,
        if interrupt == MigrationPhase::Verified {
            MigrationPhase::Verified
        } else {
            MigrationPhase::Tombstoning
        }
    );
    if keep_stale_disk_journal {
        let tombstone_intent = std::fs::read(&journal_path).unwrap();
        acknowledge_migration_bootstrap(&source, &ready.auth, &ready.runtime, &journal.journal)
            .unwrap();
        std::fs::write(&journal_path, tombstone_intent).unwrap();
        let upgraded = manifest_for_platform("0.5.2", Some(("windows", "x86_64")));
        let ready =
            prepare_runtime_storage(&lock, &upgraded, RuntimeSlot::Latest, &records).unwrap();
        assert_eq!(ready.auth.load().unwrap(), Some(auth));
        assert_eq!(ready.retained[0].load().unwrap(), Some(runtime));
        let disk_journal = FileMigrationJournal::new(&journal_path);
        assert_eq!(
            disk_journal.load().unwrap().unwrap().phase,
            MigrationPhase::Complete
        );
        return;
    }
    drop(lock);

    let reinstalled = tempfile::tempdir().unwrap();
    let lock = ContainerOwnerLock::try_acquire(reinstalled.path()).unwrap();
    let restored =
        prepare_runtime_storage(&lock, &manifest, RuntimeSlot::Latest, &records).unwrap();
    if interrupt == MigrationPhase::Verified {
        assert_eq!(
            restored.migration,
            Some(MigrationOutcome::AwaitingBootstrap)
        );
        let split = FileSplitTunnelStore::new(reinstalled.path());
        let source = LegacyMigrationSource::new(records.legacy(), &split);
        let journal =
            FileMigrationJournal::new(reinstalled.path().join("common/auth-migration-v1.json"))
                .with_protected_backup(&backup, records.legacy(), &split);
        let mut changed_legacy = legacy.clone();
        changed_legacy.access_token = Some("different-synthetic-access".into());
        records.legacy.save(&changed_legacy).unwrap();
        assert!(matches!(
            acknowledge_migration_bootstrap(&source, &restored.auth, &restored.runtime, &journal),
            Err(StorageError::RecoveryRequired(
                "legacy source changed before tombstone"
            ))
        ));
        records.legacy.save(&legacy).unwrap();
        split.save(&StoredSplitTunnelState::default()).unwrap();
        assert!(matches!(
            acknowledge_migration_bootstrap(&source, &restored.auth, &restored.runtime, &journal),
            Err(StorageError::RecoveryRequired(
                "legacy source changed before tombstone"
            ))
        ));
        split.delete().unwrap();
        assert_eq!(
            acknowledge_migration_bootstrap(&source, &restored.auth, &restored.runtime, &journal)
                .unwrap(),
            MigrationOutcome::Complete
        );
    } else {
        assert_eq!(restored.migration, Some(MigrationOutcome::Complete));
    }
    assert_eq!(restored.auth.load().unwrap(), Some(auth));
    assert_eq!(restored.runtime.load().unwrap(), Some(runtime));
    let reopened =
        prepare_runtime_storage(&lock, &manifest, RuntimeSlot::Latest, &records).unwrap();
    assert_eq!(reopened.migration, None);
}

#[test]
fn malformed_windows_backup_does_not_replace_a_valid_inventory() {
    let root = tempfile::tempdir().unwrap();
    let records = Records::default();
    let manifest = manifest_for_platform("0.5.1", Some(("windows", "x86_64")));
    let lock = ContainerOwnerLock::try_acquire(root.path()).unwrap();
    prepare_runtime_storage(&lock, &manifest, RuntimeSlot::Latest, &records).unwrap();
    let backup = records.record("runtime-inventory-v1");
    let original = backup.load_record().unwrap().unwrap();
    let mut invalid: serde_json::Value = serde_json::from_slice(&original).unwrap();
    let namespaces = invalid["payload"]["namespaces"].as_array_mut().unwrap();
    namespaces.push(namespaces[0].clone());
    // Keep the envelope checksum intact to exercise namespace validation.
    let payload = serde_json::to_vec(&invalid["payload"]).unwrap();
    invalid["checksum"] = format!("{:x}", Sha256::digest(payload)).into();
    backup
        .save_record(&serde_json::to_vec(&invalid).unwrap())
        .unwrap();

    let reinstalled = tempfile::tempdir().unwrap();
    let reinstall_lock = ContainerOwnerLock::try_acquire(reinstalled.path()).unwrap();
    assert!(matches!(
        prepare_runtime_storage(&reinstall_lock, &manifest, RuntimeSlot::Latest, &records),
        Err(StorageError::RecoveryRequired(_))
    ));
    prepare_runtime_storage(&lock, &manifest, RuntimeSlot::Latest, &records).unwrap();
    assert_eq!(backup.load_record().unwrap(), Some(original));
}

#[test]
fn windows_reopen_after_disk_commit_interruption_preserves_new_retained_namespace() {
    let _isolation = REOPEN_VS_CHILD.read().unwrap();
    let root = tempfile::tempdir().unwrap();
    let records = Records::default();
    let windows = Some(("windows", "x86_64"));
    let lock = ContainerOwnerLock::try_acquire(root.path()).unwrap();
    let older = manifest_for_platform("0.5.0", windows);
    let prepared = prepare_runtime_storage(&lock, &older, RuntimeSlot::Latest, &records).unwrap();
    let auth = prepared.auth.load().unwrap();
    let path = root.path().join("common/runtime-inventory-v1.json");
    let old_disk = std::fs::read(&path).unwrap();
    let candidate = manifest_for_platform("0.5.1", windows);
    prepare_runtime_storage(&lock, &candidate, RuntimeSlot::Latest, &records).unwrap();
    // Same durable inputs as a crash after the protected write but before
    // the replacement of the prior on-disk inventory.
    std::fs::write(&path, old_disk).unwrap();
    drop(lock);

    let lock = ContainerOwnerLock::try_acquire(root.path()).unwrap();
    let next = manifest_for_platform("0.5.2", windows);
    let reopened = prepare_runtime_storage(&lock, &next, RuntimeSlot::Latest, &records).unwrap();
    assert_eq!(reopened.auth.load().unwrap(), auth);
    let versions: Vec<_> = reopened
        .retained
        .iter()
        .map(|store| store.paths().runtime_version())
        .collect();
    assert_eq!(versions, ["0.5.0", "0.5.1"]);
}

#[test]
fn windows_inventory_retries_a_failed_backup_write_without_forgetting_retained_state() {
    let _isolation = REOPEN_VS_CHILD.read().unwrap();
    let root = tempfile::tempdir().unwrap();
    let records = Records::default();
    let previous = manifest_for_platform("0.5.0", Some(("windows", "x86_64")));
    let installed = manifest_for_platform("0.5.1", Some(("windows", "x86_64")));
    let lock = ContainerOwnerLock::try_acquire(root.path()).unwrap();
    let old = prepare_runtime_storage(&lock, &previous, RuntimeSlot::Latest, &records).unwrap();
    let mut old_state = old.runtime.load().unwrap().unwrap();
    old_state.compatibility = Some(StoredCompatibility {
        update_required: true,
        observed_at_unix: 1,
    });
    old.runtime.save(&old_state).unwrap();
    let path = root.path().join("common/runtime-inventory-v1.json");
    let inventory = std::fs::read(&path).unwrap();
    let backup = records.record("runtime-inventory-v1");
    let expected_auth = old.auth.load().unwrap();
    // The new empty runtime is persisted before writing the new protected
    // inventory. Fail that second write, then reopen normally.
    records
        .fail_at
        .store(records.writes.load(Ordering::SeqCst) + 2, Ordering::SeqCst);
    assert!(prepare_runtime_storage(&lock, &installed, RuntimeSlot::Latest, &records).is_err());
    assert_eq!(std::fs::read(&path).unwrap(), inventory);
    assert_eq!(backup.load_record().unwrap(), Some(inventory));
    drop(lock);

    let lock = ContainerOwnerLock::try_acquire(root.path()).unwrap();
    let replayed =
        prepare_runtime_storage(&lock, &installed, RuntimeSlot::Latest, &records).unwrap();
    assert_eq!(replayed.auth.load().unwrap(), expected_auth);
    assert_eq!(replayed.retained.len(), 1);
    assert_eq!(replayed.retained[0].load().unwrap(), Some(old_state));
    assert_eq!(
        backup.load_record().unwrap(),
        Some(std::fs::read(path).unwrap())
    );
}

#[test]
fn windows_reinstall_can_open_latest_after_the_first_stable_inventory_write_fails() {
    let original = tempfile::tempdir().unwrap();
    let lock = ContainerOwnerLock::try_acquire(original.path()).unwrap();
    let records = Records::default();
    let manifest = manifest_with_stable("0.5.1", Some(("windows", "x86_64")), Some("0.5.0"));
    let latest = prepare_runtime_storage(&lock, &manifest, RuntimeSlot::Latest, &records).unwrap();
    let expected_auth = latest.auth.load().unwrap();
    records
        .fail_at
        .store(records.writes.load(Ordering::SeqCst) + 2, Ordering::SeqCst);
    assert!(matches!(
        prepare_runtime_storage(&lock, &manifest, RuntimeSlot::Stable, &records),
        Err(StorageError::RecoveryRequired(
            "synthetic interrupted write"
        ))
    ));
    drop(lock);

    let reinstalled = tempfile::tempdir().unwrap();
    let lock = ContainerOwnerLock::try_acquire(reinstalled.path()).unwrap();
    let paths = RuntimePaths::new(reinstalled.path(), RuntimeSlot::Stable, "0.5.0").unwrap();
    let store = ProtectedRuntimeStore::new(records.record(paths.namespace()), paths);
    let empty = store.load().unwrap().unwrap();
    let mut unanchored = empty.clone();
    unanchored.compatibility = Some(StoredCompatibility {
        update_required: true,
        observed_at_unix: 1,
    });
    store.save(&unanchored).unwrap();
    assert!(matches!(
        prepare_runtime_storage(&lock, &manifest, RuntimeSlot::Latest, &records),
        Err(StorageError::RecoveryRequired(_))
    ));
    assert_eq!(store.load().unwrap(), Some(unanchored));
    store.save(&empty).unwrap();
    let latest = prepare_runtime_storage(&lock, &manifest, RuntimeSlot::Latest, &records).unwrap();
    assert_eq!(latest.auth.load().unwrap(), expected_auth);
    assert!(latest.retained.is_empty());
    let stable = prepare_runtime_storage(&lock, &manifest, RuntimeSlot::Stable, &records).unwrap();
    assert_eq!(stable.auth.load().unwrap(), expected_auth);
    assert_eq!(stable.retained[0].paths().slot(), RuntimeSlot::Latest);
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
    let manifest = if std::env::var_os("NELOMAI_SYNTHETIC_FRESH_WINDOWS").is_some() {
        manifest_for_platform("0.5.0", Some(("windows", "x86_64")))
    } else {
        manifest()
    };
    prepare_runtime_storage(&lock, &manifest, RuntimeSlot::Latest, &records).unwrap();
}

#[test]
fn windows_upgrade_after_first_commit_recovers_before_or_after_appdata_removal() {
    let _isolation = REOPEN_VS_CHILD.write().unwrap();
    // The fourth write commits CredMan, the fifth removes staging after disk commit.
    for (crash_after, remove_appdata) in [(4, false), (4, true), (5, false), (5, true)] {
        let original = tempfile::tempdir().unwrap();
        let directory = original.path().join("synthetic-records");
        std::fs::create_dir(&directory).unwrap();
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "fresh_storage_child_process"])
            .env("NELOMAI_SYNTHETIC_FRESH_ROOT", original.path())
            .env("NELOMAI_SYNTHETIC_FRESH_WINDOWS", "1")
            .env("NELOMAI_SYNTHETIC_FRESH_CRASH", crash_after.to_string())
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(201));
        let records = ProcessRecords {
            directory,
            legacy: Legacy::default(),
            writes: Arc::default(),
            crash_after: 0,
        };
        let reinstalled = tempfile::tempdir().unwrap();
        let root = if remove_appdata {
            reinstalled.path()
        } else {
            original.path()
        };
        let path = RuntimePaths::new(root, RuntimeSlot::Latest, "0.5.0").unwrap();
        let staging = ProtectedTransactionStore::new(
            records.record(&format!("{}:pending-write-v1", path.namespace())),
            path,
        );
        let transaction = staging.load().unwrap().unwrap();
        let lock = ContainerOwnerLock::try_acquire(root).unwrap();
        let manifest = manifest_for_platform("0.5.1", Some(("windows", "x86_64")));
        let restored = prepare_runtime_storage(&lock, &manifest, RuntimeSlot::Latest, &records)
            .unwrap_or_else(|error| {
                panic!("crash {crash_after}, removed AppData={remove_appdata}: {error}")
            });
        assert_eq!(restored.auth.load().unwrap(), Some(transaction.auth));
        assert_eq!(
            restored.retained[0].load().unwrap(),
            Some(transaction.runtime)
        );
        assert!(staging.load().unwrap().is_none());
    }
}

#[test]
fn process_exit_replays_fresh_pair_after_staging_auth_runtime_and_durable_commit() {
    let _isolation = REOPEN_VS_CHILD.write().unwrap();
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
