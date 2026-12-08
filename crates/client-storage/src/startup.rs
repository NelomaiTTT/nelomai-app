//! Locked startup only. Reachable runtime-v1 inventory is internally derived:
//! first supported maintenance namespaces, signed manifest and durable anchors.
//! Keyrings cannot enumerate arbitrary orphan accounts after external deletion
//! of every anchor; this is not a generic namespace scan or recovery product.
use crate::{
    auth::{decode_record, digest, encode_record, valid_digest},
    *,
};
use nelomai_contracts::{RuntimeSlot, VerifiedContainerManifest};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    fs, io,
    path::{Path, PathBuf},
};

const INVENTORY_RECORD: &str = "runtime-inventory-v1";

pub trait ProtectedRecordFactory {
    type Record: ProtectedRecordStore;
    fn record(&self, namespace: &str) -> Self::Record;
    fn legacy(&self) -> &dyn SecretStore;
    #[cfg(target_os = "macos")]
    fn active_macos_vault(&self) -> Option<uuid::Uuid> {
        None
    }
}

#[cfg(target_os = "macos")]
#[path = "macos_startup.rs"]
mod macos;
#[cfg(target_os = "macos")]
pub use macos::{MacosRecord, MacosRecordFactory};
pub struct SystemRecordFactory {
    legacy: SystemSecretStore,
    account: String,
    fallback: Option<PathBuf>,
}
impl SystemRecordFactory {
    /// Construct only after the common owner lock and manifest verification.
    pub fn new(account: &str, fallback: Option<PathBuf>) -> Self {
        Self {
            legacy: SystemSecretStore::new(account, fallback.clone()),
            account: account.into(),
            fallback,
        }
    }
}
impl ProtectedRecordFactory for SystemRecordFactory {
    type Record = SystemSecretStore;
    fn record(&self, namespace: &str) -> Self::Record {
        let account = format!("{}:{namespace}", self.account);
        #[cfg(target_os = "macos")]
        if let Some(keychain) = self.legacy.user_keychain.as_ref() {
            return SystemSecretStore::in_user_keychain(account, keychain.clone());
        }
        SystemSecretStore::new(account, self.fallback.clone())
    }
    fn legacy(&self) -> &dyn SecretStore {
        &self.legacy
    }
}

pub struct PreparedRuntimeStorage<R> {
    pub auth: ProtectedAuthStore<R>,
    pub runtime: ProtectedRuntimeStore<R>,
    pub retained: Vec<ProtectedRuntimeStore<R>>,
    pub migration: Option<MigrationOutcome>,
    /// Protected inventory has no authenticated runtime or unfinished logout.
    /// The container still checks its own switch and updater journals.
    pub can_admit_signed_out_android: bool,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Inventory {
    schema_version: u32,
    namespaces: Vec<String>,
    install_sha256: String,
    fresh_transaction_id: Option<String>,
    committed: bool,
    #[cfg(target_os = "macos")]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    vault_authority: Option<macos::VaultAuthority>,
}
fn recovery<T>() -> Result<T, StorageError> {
    Err(StorageError::RecoveryRequired(
        "startup inventory requires recovery",
    ))
}
fn inventory_path(root: &Path) -> PathBuf {
    root.join("common/runtime-inventory-v1.json")
}
fn read_inventory(root: &Path) -> Result<Option<Inventory>, StorageError> {
    let path = inventory_path(root);
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    parse_inventory(root, &bytes).map(Some)
}
fn parse_inventory(root: &Path, bytes: &[u8]) -> Result<Inventory, StorageError> {
    if bytes.len() > 64 * 1024 {
        return recovery();
    }
    let marker: Inventory = decode_record(bytes, INVENTORY_RECORD)?;
    #[cfg(target_os = "macos")]
    if let Some(authority) = marker.vault_authority.as_ref() {
        if !marker.committed
            || authority.installation.is_nil()
            || !authority.valid_for(&marker.namespaces)
        {
            return recovery();
        }
    }
    if marker.schema_version != 1
        || marker.namespaces.is_empty()
        || marker.namespaces.len() > 64
        || !valid_digest(&marker.install_sha256)
        || marker
            .fresh_transaction_id
            .as_ref()
            .is_some_and(|v| !valid_digest(v))
        || (!marker.committed && marker.fresh_transaction_id.is_none())
    {
        return recovery();
    }
    let mut namespaces = BTreeSet::new();
    for namespace in &marker.namespaces {
        paths_from_namespace(root, namespace)?;
        if !namespaces.insert(namespace) {
            return recovery();
        }
    }
    Ok(marker)
}
fn write_inventory(root: &Path, marker: &Inventory) -> Result<(), StorageError> {
    write_inventory_with_backup(root, marker, None)
}
fn write_inventory_with_backup(
    root: &Path,
    marker: &Inventory,
    backup: Option<&dyn ProtectedRecordStore>,
) -> Result<(), StorageError> {
    let bytes = encode_record(marker, INVENTORY_RECORD)?;
    if let Some(backup) = backup {
        mirror_committed_record(backup, &bytes)?;
    }
    atomic_private_write(&inventory_path(root), &bytes)
}

pub(crate) fn mirror_committed_record(
    backup: &dyn ProtectedRecordStore,
    bytes: &[u8],
) -> Result<(), StorageError> {
    match backup.load_record() {
        Ok(existing) if existing.as_deref() == Some(bytes) => return Ok(()),
        Ok(_) => {}
        Err(StorageError::RecoveryRequired(_)) => {
            // Repair the redundant copy from validated data. If the backend
            // is unavailable, the authoritative file remains usable.
            let _ = backup.repair_backup_record(bytes);
            return Ok(());
        }
        Err(error) => return Err(error),
    }
    backup.save_record(bytes)?;
    if backup.load_record()?.as_deref() != Some(bytes) {
        return recovery();
    }
    Ok(())
}

fn read_windows_inventory(
    root: &Path,
    disk: Option<Inventory>,
    backup: &dyn ProtectedRecordStore,
) -> Result<Option<Inventory>, StorageError> {
    let protected = backup.load_record().and_then(|bytes| {
        bytes
            .map(|bytes| {
                let marker = parse_inventory(root, &bytes)?;
                if !marker.committed {
                    return recovery();
                }
                Ok(marker)
            })
            .transpose()
    });
    let Some(disk) = disk else {
        return protected;
    };
    // The backup is published before its file. It can prove the initial
    // commit or extend a committed inventory for the same installation.
    if let Ok(Some(protected)) = protected {
        if disk.install_sha256 == protected.install_sha256
            && disk.fresh_transaction_id == protected.fresh_transaction_id
            && if disk.committed {
                protected.namespaces.len() > disk.namespaces.len()
                    && disk
                        .namespaces
                        .iter()
                        .all(|namespace| protected.namespaces.contains(namespace))
            } else {
                protected.namespaces == disk.namespaces
            }
        {
            return Ok(Some(protected));
        }
    }
    Ok(Some(disk))
}
fn paths_from_namespace(root: &Path, namespace: &str) -> Result<RuntimePaths, StorageError> {
    let parts: Vec<_> = namespace.split('/').collect();
    if parts.len() != 5
        || parts[0] != "runtime"
        || parts[2] != "state"
        || parts[4] != "state-v1.json"
    {
        return recovery();
    }
    let slot = match parts[1] {
        "latest" => RuntimeSlot::Latest,
        "stable" => RuntimeSlot::Stable,
        _ => return recovery(),
    };
    let paths = RuntimePaths::new(root, slot, parts[3])?;
    if paths.namespace() != namespace {
        return recovery();
    }
    Ok(paths)
}

/// Must run before any broker or writable runtime view is handed out. It never
/// converts corrupt/missing anchors to new_install and never clears cleanup_only.
pub fn prepare_runtime_storage<F: ProtectedRecordFactory>(
    lock: &ContainerOwnerLock,
    manifest: &VerifiedContainerManifest,
    selected: RuntimeSlot,
    records: &F,
) -> Result<PreparedRuntimeStorage<F::Record>, StorageError> {
    let root = lock.root();
    let target = manifest
        .identity(selected, None)
        .map_err(|_| StorageError::RecoveryRequired("unavailable installed runtime selection"))?;
    let selected_paths = RuntimePaths::new(root, selected, &target.runtime_version)?;
    let auth = ProtectedAuthStore::new(records.record("auth-v1"));
    let runtime = ProtectedRuntimeStore::new(
        records.record(selected_paths.namespace()),
        selected_paths.clone(),
    );
    let windows = manifest.latest().platform == "windows";
    let split = FileSplitTunnelStore::new(root);
    let migration_backup = windows.then(|| records.record(FileMigrationJournal::BACKUP_NAMESPACE));
    let journal = FileMigrationJournal::new(root.join("common/auth-migration-v1.json"));
    let journal = match &migration_backup {
        Some(backup) => journal.with_protected_backup(backup, records.legacy(), &split),
        None => journal,
    };
    let migration_record = journal.load()?;
    let protected_inventory = windows.then(|| records.record(INVENTORY_RECORD));
    let backup = protected_inventory
        .as_ref()
        .map(|record| record as &dyn ProtectedRecordStore);
    // Windows Credential Manager can outlive the app-data directory. Keep a
    // copy of the exact inventory in that same store, including old runtimes
    // no longer named by the installed release. Parse the disk copy first so
    // invalid disk data never silently falls back.
    let marker = match (read_inventory(root)?, backup) {
        (disk, Some(backup)) => read_windows_inventory(root, disk, backup)?,
        (marker, _) => marker,
    };
    if windows
        && marker
            .as_ref()
            .zip(migration_record.as_ref())
            .is_some_and(|(inventory, migration)| {
                inventory.install_sha256 != migration.install_sha256
            })
    {
        return recovery();
    }
    #[cfg(target_os = "macos")]
    let vault_active = {
        let active = marker
            .as_ref()
            .and_then(|inventory| inventory.vault_authority.as_ref())
            .filter(|authority| authority.phase == macos::VaultPhase::Active)
            .map(|authority| authority.installation);
        if active != records.active_macos_vault() {
            return recovery();
        }
        active.is_some()
    };
    #[cfg(not(target_os = "macos"))]
    let vault_active = false;
    let mut known = BTreeSet::new();
    // 0.2.16 is the first shipped runtime-v1 storage schema. These accounts
    // remain reachable even if a later manifest omits that maintenance version.
    for slot in [RuntimeSlot::Latest, RuntimeSlot::Stable] {
        known.insert(
            RuntimePaths::new(root, slot, "0.2.16")?
                .namespace()
                .to_owned(),
        );
    }
    for slot in &manifest.manifest().slots {
        known.insert(
            RuntimePaths::new(root, slot.slot, &slot.manifest.runtime_version)?
                .namespace()
                .to_owned(),
        );
    }
    if let Some(marker) = &marker {
        known.extend(marker.namespaces.iter().cloned());
    }
    if let Some(record) = &migration_record {
        paths_from_namespace(root, &record.runtime_namespace)?;
        known.insert(record.runtime_namespace.clone());
        if record.runtime_namespace != selected_paths.namespace()
            && record.phase != MigrationPhase::Complete
        {
            return recovery();
        }
    }
    if known.len() > 64 {
        return recovery();
    }
    let current_auth = auth.load()?;
    // An interrupted password request still carries the previous identity.
    // Only a confirmed session with credentials needs a runtime transition.
    let active_runtime = current_auth
        .as_ref()
        .filter(|auth| {
            auth.logout_state == LogoutState::Active
                && (auth.access_token.is_some() || auth.refresh_token.is_some())
                && auth.broker.as_ref().is_some_and(|meta| {
                    !meta.authentication_outcome_unknown
                        && meta
                            .pending_request
                            .as_ref()
                            .is_none_or(|request| request.kind != BrokerRequestKind::Login)
                })
        })
        .and_then(|auth| auth.confirmed_identity.as_ref());
    let mut occupied = Vec::new();
    let mut pending = Vec::new();
    // The owner lock excludes live writers during startup. Keep just the
    // selected validated value for pre-write decisions, not a lasting cache.
    // Post-write verification below must still read the protected store anew.
    let mut current_runtime = None;
    let mut signed_out_inventory = selected == RuntimeSlot::Latest
        && manifest.latest().platform == "android"
        && marker.as_ref().is_some_and(|marker| marker.committed)
        && migration_record.as_ref().is_none_or(|record| {
            record.phase == MigrationPhase::Complete && record.pending_write.is_none()
        })
        && current_auth
            .as_ref()
            .is_some_and(AuthStoreV1::is_signed_out_without_cleanup);
    let mut retained_needs_cleanup = false;
    for namespace in &known {
        let paths = paths_from_namespace(root, namespace)?;
        let state = ProtectedRuntimeStore::new(records.record(namespace), paths.clone());
        let loaded = state.load()?;
        #[cfg(target_os = "macos")]
        if vault_active
            && loaded.is_none()
            && marker
                .as_ref()
                .and_then(|inventory| inventory.vault_authority.as_ref())
                .is_some_and(|authority| authority.required_namespaces.contains(namespace))
        {
            return recovery();
        }
        // A crash before publishing a new Windows inventory can leave the
        // exact empty bootstrap record for the other installed slot. It has
        // no work or authority, and can be verified again when selected.
        let unfinished_other_slot = windows
            && namespace != selected_paths.namespace()
            && loaded
                .as_ref()
                .is_some_and(|state| state == &RuntimeStateV1::empty(&paths, true))
            && marker
                .as_ref()
                .is_some_and(|marker| marker.committed && !marker.namespaces.contains(namespace))
            && active_runtime.is_none_or(|identity| {
                identity.slot != paths.slot() || identity.runtime_version != paths.runtime_version()
            })
            && manifest
                .identity(paths.slot(), None)
                .is_ok_and(|identity| identity.runtime_version == paths.runtime_version());
        if loaded.is_some() && !unfinished_other_slot {
            occupied.push(namespace.clone());
        }
        signed_out_inventory = signed_out_inventory
            && loaded
                .as_ref()
                .is_none_or(|state| state.auth_scope.is_none() && state.operationally_empty())
            && matches!(
                fs::symlink_metadata(paths.operational_state.with_file_name("logout-intent-v1.json")),
                Err(error) if error.kind() == io::ErrorKind::NotFound
            );
        if namespace == selected_paths.namespace() {
            current_runtime = loaded;
        } else if loaded.as_ref().is_some_and(|state| {
            // The current session needs a transition even if its record has
            // no tunnel state or the process exited before binding its scope.
            !state.operationally_empty()
                || active_runtime.is_some_and(|identity| {
                    identity.slot == state.slot && identity.runtime_version == state.runtime_version
                })
        }) {
            retained_needs_cleanup = true;
        }
        let staging = ProtectedTransactionStore::new(
            records.record(&format!("{namespace}:pending-write-v1")),
            paths,
        );
        if let Some(value) = staging.load()? {
            pending.push((namespace.clone(), value));
        }
    }
    let split_exists = match fs::symlink_metadata(split.path()) {
        Ok(_) => true,
        Err(error) if error.kind() == io::ErrorKind::NotFound => false,
        Err(error) => return Err(error.into()),
    };
    let staging = ProtectedTransactionStore::new(
        records.record(&format!("{}:pending-write-v1", selected_paths.namespace())),
        selected_paths.clone(),
    );
    let mut inventory_namespaces: BTreeSet<String> = marker
        .as_ref()
        .map(|marker| marker.namespaces.iter().cloned().collect())
        .unwrap_or_default();
    inventory_namespaces.extend(occupied.iter().cloned());
    inventory_namespaces.insert(selected_paths.namespace().to_owned());
    let namespaces: Vec<_> = inventory_namespaces.into_iter().collect();
    let migration_complete = migration_record
        .as_ref()
        .is_some_and(|record| record.phase == MigrationPhase::Complete);
    if migration_complete && split_exists {
        return recovery();
    }
    // The completed migration leaves the legacy identity for pre-split rollback.
    // Modern startup no longer needs to read that Keychain item.
    if !migration_complete && migration_record.is_some() && vault_active {
        return recovery();
    }
    if !vault_active
        && !migration_complete
        && (records.legacy().load()?.is_some() || migration_record.is_some())
    {
        // A legacy source is not provenance for another occupied runtime.
        // Only a committed common inventory can anchor those retained records.
        if occupied.iter().any(|namespace| {
            namespace != selected_paths.namespace()
                && !marker
                    .as_ref()
                    .is_some_and(|m| m.committed && m.namespaces.contains(namespace))
        }) {
            return recovery();
        }
        if marker
            .as_ref()
            .is_some_and(|m| !m.committed || m.fresh_transaction_id.is_some())
        {
            return recovery();
        }
        if !pending.is_empty() {
            if pending.len() != 1
                || pending[0].0 != selected_paths.namespace()
                || migration_record.is_none()
            {
                return recovery();
            }
            // Only startup compatibility replay; no adapter survives handoff.
            RuntimeStorageSession::new(&auth, &runtime, &journal, &staging).load()?;
        }
        let outcome = migrate_legacy_auth(
            &LegacyMigrationSource::new(records.legacy(), &split),
            &auth,
            &runtime,
            &journal,
        )?;
        let install = auth
            .load()?
            .ok_or(StorageError::RecoveryRequired("migration auth missing"))?;
        if marker.as_ref().is_some_and(|m| {
            digest(&install.install_secret).ok().as_ref() != Some(&m.install_sha256)
        }) {
            return recovery();
        }
        write_inventory_with_backup(
            root,
            &Inventory {
                schema_version: 1,
                namespaces,
                install_sha256: digest(&install.install_secret)?,
                fresh_transaction_id: None,
                committed: true,
                #[cfg(target_os = "macos")]
                vault_authority: None,
            },
            backup,
        )?;
        return Ok(PreparedRuntimeStorage {
            auth,
            runtime,
            retained: retained_runtime_stores(
                records,
                root,
                &occupied,
                selected_paths.namespace(),
            )?,
            migration: Some(outcome),
            can_admit_signed_out_android: false,
        });
    }
    if split_exists {
        return recovery();
    }
    if let Some(marker) = &marker {
        if marker.committed {
            let current =
                current_auth.ok_or(StorageError::RecoveryRequired("common auth anchor missing"))?;
            if digest(&current.install_secret)? != marker.install_sha256 {
                return recovery();
            }
            let expected_new_runtime = RuntimeStateV1::empty(&selected_paths, true);
            if occupied.iter().any(|namespace| {
                namespace != selected_paths.namespace() && !marker.namespaces.contains(namespace)
            }) || current_runtime.as_ref().is_some_and(|state| {
                !marker
                    .namespaces
                    .contains(&selected_paths.namespace().to_owned())
                    && state != &expected_new_runtime
            }) {
                return recovery();
            }
            if current_runtime.is_none()
                && (marker
                    .namespaces
                    .iter()
                    .any(|namespace| namespace == selected_paths.namespace())
                    || occupied.is_empty())
            {
                return recovery();
            }
            if !pending.is_empty() {
                let [(namespace, transaction)] = pending.as_slice() else {
                    return recovery();
                };
                let paths = paths_from_namespace(root, namespace)?;
                if (!windows && namespace != selected_paths.namespace())
                    || Some(&transaction.transaction_id) != marker.fresh_transaction_id.as_ref()
                    || !marker.namespaces.contains(namespace)
                    || !occupied.contains(namespace)
                    || transaction.runtime.slot != paths.slot()
                    || transaction.runtime.runtime_version != paths.runtime_version()
                    || digest(&transaction.auth.install_secret)? != marker.install_sha256
                {
                    return recovery();
                }
                // A committed staging residue must never rewind newer broker data.
                ProtectedTransactionStore::new(
                    records.record(&format!("{namespace}:pending-write-v1")),
                    paths,
                )
                .clear()?;
            }
            if current_runtime.is_none() {
                runtime.save(&expected_new_runtime)?;
            }
            // Version changes select Latest, whose namespace can already exist.
            // Protect an empty desktop record before committing the selection,
            // so a restart cannot forget work in an older record.
            if selected == RuntimeSlot::Latest
                && retained_needs_cleanup
                && matches!(
                    manifest.latest().platform.as_str(),
                    "macos" | "linux" | "windows"
                )
            {
                if let Some(mut state) = current_runtime.filter(|state| {
                    !state.cleanup_only && state.auth_scope.is_none() && state.operationally_empty()
                }) {
                    state.cleanup_only = true;
                    runtime.save(&state)?;
                }
            }
            let next = Inventory {
                namespaces,
                ..marker.clone()
            };
            #[cfg(target_os = "macos")]
            let next = {
                let mut next = next;
                if let Some(authority) = next.vault_authority.as_mut().filter(|_| vault_active) {
                    authority
                        .required_namespaces
                        .insert(selected_paths.namespace().to_owned());
                }
                next
            };
            if let Some(migration) = &migration_record {
                journal.retain_completed_record(migration)?;
            }
            write_inventory_with_backup(root, &next, backup)?;
            return Ok(PreparedRuntimeStorage {
                auth,
                runtime,
                retained: retained_runtime_stores(
                    records,
                    root,
                    &occupied,
                    selected_paths.namespace(),
                )?,
                migration: None,
                can_admit_signed_out_android: signed_out_inventory
                    && migration_record.as_ref().is_none_or(|record| {
                        record.install_sha256 == marker.install_sha256
                            && marker.namespaces.contains(&record.runtime_namespace)
                    })
                    && marker
                        .namespaces
                        .iter()
                        .all(|namespace| occupied.contains(namespace)),
            });
        }
    }
    if migration_record.is_some() {
        return recovery();
    }
    let absent = digest(&Option::<()>::None)?;
    let transaction = if pending.is_empty() {
        if marker.is_some() || current_auth.is_some() || !occupied.is_empty() {
            return recovery();
        }
        let new_install = StoredAuth::new_install();
        let new_auth = AuthStoreV1::from_legacy(&new_install);
        let mut new_runtime = RuntimeStateV1::import_legacy(
            &new_install,
            StoredSplitTunnelState::default(),
            &selected_paths,
        );
        // Positively absent supported inventory permits a fresh empty record;
        // this is not resetting an imported cleanup barrier.
        new_runtime.cleanup_only = false;
        let transaction = PendingStorageTransaction {
            schema_version: 1,
            transaction_id: digest(&(&absent, &absent, digest(&new_auth)?, digest(&new_runtime)?))?,
            source_auth_sha256: absent.clone(),
            source_runtime_sha256: absent.clone(),
            auth: new_auth,
            runtime: new_runtime,
        };
        staging.save(&transaction)?;
        transaction
    } else {
        if pending.len() != 1 || pending[0].0 != selected_paths.namespace() {
            return recovery();
        }
        pending.remove(0).1
    };
    if transaction.source_auth_sha256 != absent
        || transaction.source_runtime_sha256 != absent
        || transaction.runtime.slot != selected_paths.slot()
        || transaction.runtime.runtime_version != selected_paths.runtime_version()
        || !transaction.runtime.operationally_empty()
        || transaction.runtime.cleanup_only
        || transaction.runtime.auth_scope.is_some()
        || transaction.auth.access_token.is_some()
        || transaction.auth.refresh_token.is_some()
        || transaction.auth.broker.is_some()
        || transaction.auth.confirmed_identity.is_some()
        || transaction.auth.auth_epoch != 0
        || transaction.auth.pending_resume.is_some()
        || transaction.auth.session_generation.is_some()
        || transaction.auth.logout_state != LogoutState::Active
        || occupied.iter().any(|v| v != selected_paths.namespace())
    {
        return recovery();
    }
    let install_sha256 = digest(&transaction.auth.install_secret)?;
    if marker.as_ref().is_some_and(|m| {
        m.install_sha256 != install_sha256
            || m.fresh_transaction_id.as_ref() != Some(&transaction.transaction_id)
    }) || current_auth
        .as_ref()
        .is_some_and(|a| a != &transaction.auth)
        || current_runtime
            .as_ref()
            .is_some_and(|r| r != &transaction.runtime)
    {
        return recovery();
    }
    let mut marker = Inventory {
        schema_version: 1,
        namespaces,
        install_sha256,
        fresh_transaction_id: Some(transaction.transaction_id.clone()),
        committed: false,
        #[cfg(target_os = "macos")]
        vault_authority: None,
    };
    write_inventory(root, &marker)?;
    auth.save(&transaction.auth)?;
    runtime.save(&transaction.runtime)?;
    if auth.load()?.as_ref() != Some(&transaction.auth)
        || runtime.load()?.as_ref() != Some(&transaction.runtime)
    {
        return recovery();
    }
    marker.committed = true;
    write_inventory_with_backup(root, &marker, backup)?;
    staging.clear()?;
    Ok(PreparedRuntimeStorage {
        auth,
        runtime,
        retained: Vec::new(),
        migration: None,
        can_admit_signed_out_android: false,
    })
}

fn retained_runtime_stores<F: ProtectedRecordFactory>(
    records: &F,
    root: &Path,
    occupied: &[String],
    selected_namespace: &str,
) -> Result<Vec<ProtectedRuntimeStore<F::Record>>, StorageError> {
    occupied
        .iter()
        .filter(|namespace| namespace.as_str() != selected_namespace)
        .map(|namespace| {
            Ok(ProtectedRuntimeStore::new(
                records.record(namespace),
                paths_from_namespace(root, namespace)?,
            ))
        })
        .collect()
}

#[cfg(all(test, target_os = "macos"))]
mod vault_inventory_tests {
    use super::*;

    #[test]
    fn macos_reads_durable_vault_authority_in_the_existing_inventory() {
        let root = tempfile::tempdir().unwrap();
        let namespace = "runtime/latest/state/0.4.3/state-v1.json";
        let payload = serde_json::json!({
            "schema_version": 1,
            "namespaces": [namespace],
            "install_sha256": "a".repeat(64),
            "fresh_transaction_id": null,
            "committed": true,
            "vault_authority": {
                "installation": "00112233-4455-6677-8899-aabbccddeeff",
                "phase": "active",
                "required_namespaces": [namespace]
            }
        });
        atomic_private_write(
            &inventory_path(root.path()),
            &encode_record(&payload, "runtime-inventory-v1").unwrap(),
        )
        .unwrap();
        assert_eq!(
            read_inventory(root.path()).unwrap().unwrap().namespaces,
            [namespace]
        );
    }
}
