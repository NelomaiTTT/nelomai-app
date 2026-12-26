use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use nelomai_contracts::ProbeResult;
pub use nelomai_contracts::{
    EgressMode as StoredEgressMode, Layer as StoredLayer, RouteMode as StoredRouteMode,
    TicConnectionMode as StoredTicConnectionMode,
};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use thiserror::Error;

mod auth;
#[cfg(target_os = "macos")]
pub mod macos_vault;
mod migration;
mod owner_lock;
pub use owner_lock::ContainerOwnerLock;
mod startup;
pub use startup::*;
mod runtime_state;
mod split_tunnel;
#[cfg(any(windows, test))]
mod windows_records;

pub use auth::*;
pub use migration::*;
pub use runtime_state::*;

pub use split_tunnel::{
    FileSplitTunnelStore, MemorySplitTunnelStore, SplitTunnelStore,
    StoredSplitTunnelDomainResolution, StoredSplitTunnelState,
};

const SERVICE_NAME: &str = "ru.nelomai.app";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StoredConnectionKind {
    Fixed,
    DynamicWarm,
    Pinned,
    /// Active single-channel session. Its configuration is for live recovery
    /// and pin changes only, never for a lease-only offline Start.
    SessionOnly(String),
    /// The panel still owns this saved Stray peer after Stop. No tunnel
    /// configuration is retained. Only an explicit Unpin may use this ID.
    PinReference,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredConnection {
    pub lease_id: String,
    #[serde(default)]
    pub pool_id: Option<String>,
    pub layer: StoredLayer,
    pub tic_connection_mode: StoredTicConnectionMode,
    pub route_mode: StoredRouteMode,
    #[serde(default)]
    pub egress_mode: StoredEgressMode,
    #[serde(default)]
    pub probe_url: Option<String>,
    pub kind: StoredConnectionKind,
    pub configuration: String,
    pub valid_until_unix: Option<i64>,
}

impl fmt::Debug for StoredConnection {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("StoredConnection")
            .field("lease_id", &self.lease_id)
            .field("pool_id", &self.pool_id)
            .field("layer", &self.layer)
            .field("tic_connection_mode", &self.tic_connection_mode)
            .field("route_mode", &self.route_mode)
            .field("egress_mode", &self.egress_mode)
            .field("probe_url", &self.probe_url)
            .field("kind", &self.kind)
            .field("configuration", &"<redacted>")
            .field("valid_until_unix", &self.valid_until_unix)
            .finish()
    }
}

fn default_allow_alternate() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StoredPendingStart {
    pub operation_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issued_lease_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native_start_attempted: Option<bool>,
    pub layer: StoredLayer,
    pub tic_connection_mode: StoredTicConnectionMode,
    pub route_mode: StoredRouteMode,
    #[serde(default)]
    pub egress_mode: StoredEgressMode,
    #[serde(default = "default_allow_alternate")]
    pub allow_alternate: bool,
    #[serde(default)]
    pub probes: Vec<ProbeResult>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub refresh_probes_on_retry: bool,
    #[serde(default)]
    pub recovery_contract_version: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redundancy_contract_version: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reserve_enabled: Option<bool>,
    #[serde(default)]
    pub request_fingerprint: Option<String>,
    #[serde(default)]
    pub cancel_operation_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredPendingStalledStop {
    pub operation_id: String,
    pub lease_id: String,
    pub contract_version: u32,
    pub request_fingerprint: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredPendingCompensationStop {
    /// A failed protected Start must restore a previously inactive guard.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub restore_killswitch_off: bool,
    /// Frozen request mode for compensation without a desktop Stop receipt.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub background_cleanup: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_operation_id: Option<String>,
    /// Stale panel ownership inferred before Start. Automatic replay still needs admission.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub inferred_release: bool,
    pub operation_id: String,
    pub lease_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_contract_version: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redundant_session_id: Option<String>,
    #[serde(default)]
    pub accept_warm: bool,
    #[serde(default)]
    pub failure_code: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredCompatibility {
    pub update_required: bool,
    pub observed_at_unix: i64,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct StoredAuth {
    pub install_secret: String,
    pub access_token: Option<String>,
    pub refresh_token: Option<String>,
    #[serde(default)]
    pub saved_connection: Option<StoredConnection>,
    #[serde(default)]
    pub pinned_connection: Option<StoredConnection>,
    #[serde(default)]
    pub pending_start: Option<StoredPendingStart>,
    #[serde(default)]
    pub pending_stalled_stop: Option<StoredPendingStalledStop>,
    #[serde(default)]
    pub pending_compensation_stop: Option<StoredPendingCompensationStop>,
    #[serde(default)]
    pub compatibility: Option<StoredCompatibility>,
}

impl fmt::Debug for StoredAuth {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("StoredAuth")
            .field("install_secret", &"<redacted>")
            .field(
                "access_token",
                &self.access_token.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "<redacted>"),
            )
            .field("saved_connection", &self.saved_connection)
            .field("pinned_connection", &self.pinned_connection)
            .field("pending_start", &self.pending_start)
            .field("pending_stalled_stop", &self.pending_stalled_stop)
            .field("pending_compensation_stop", &self.pending_compensation_stop)
            .field("compatibility", &self.compatibility)
            .finish()
    }
}

impl StoredAuth {
    pub fn new_install() -> Self {
        let mut bytes = [0_u8; 32];
        rand::rng().fill_bytes(&mut bytes);
        Self {
            install_secret: URL_SAFE_NO_PAD.encode(bytes),
            access_token: None,
            refresh_token: None,
            saved_connection: None,
            pinned_connection: None,
            pending_start: None,
            pending_stalled_stop: None,
            pending_compensation_stop: None,
            compatibility: None,
        }
    }
}

pub trait SecretStore: Send + Sync {
    fn load(&self) -> Result<Option<StoredAuth>, StorageError>;
    fn save(&self, auth: &StoredAuth) -> Result<(), StorageError>;
    fn delete(&self) -> Result<(), StorageError>;
}

/// Opaque protected records. Implementations must not substitute an empty record
/// for corrupt or unavailable storage. SystemSecretStore preserves the existing
/// platform keyring and Linux protected-fallback selection for these bytes.
pub trait ProtectedRecordStore: Send + Sync {
    fn load_record(&self) -> Result<Option<Vec<u8>>, StorageError>;
    fn save_record(&self, bytes: &[u8]) -> Result<(), StorageError>;
    fn delete_record(&self) -> Result<(), StorageError>;

    /// Replace a redundant copy using an independently validated original.
    fn repair_backup_record(&self, bytes: &[u8]) -> Result<(), StorageError> {
        self.save_record(bytes)
    }
}

#[derive(Debug, Error)]
pub enum StorageError {
    #[error("system credential store failed: {0}")]
    Keyring(String),
    #[error("Linux credential store is unavailable and no protected fallback was configured")]
    LinuxFallbackNotConfigured,
    #[error("protected fallback I/O failed: {0}")]
    Io(#[from] io::Error),
    #[error("stored credentials are invalid: {0}")]
    InvalidData(#[from] serde_json::Error),
    #[error("split-tunnel state exceeds the {limit_bytes}-byte limit")]
    SplitTunnelStateTooLarge { limit_bytes: usize },
    #[error("split-tunnel memory state is unavailable")]
    SplitTunnelStateLock,
    #[error("recoverable storage state error: {0}")]
    RecoveryRequired(&'static str),
}

pub struct SystemSecretStore {
    account: String,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    linux_fallback_dir: Option<PathBuf>,
    #[cfg(target_os = "macos")]
    user_keychain: Option<security_framework::os::macos::keychain::SecKeychain>,
}

impl SystemSecretStore {
    pub fn new(account: impl Into<String>, linux_fallback_dir: Option<PathBuf>) -> Self {
        Self {
            account: account.into(),
            linux_fallback_dir,
            #[cfg(target_os = "macos")]
            user_keychain: None,
        }
    }

    #[cfg(target_os = "macos")]
    fn in_user_keychain(
        account: String,
        keychain: security_framework::os::macos::keychain::SecKeychain,
    ) -> Self {
        debug_assert!(!account.is_empty());
        Self {
            account,
            linux_fallback_dir: None,
            user_keychain: Some(keychain),
        }
    }

    #[cfg(test)]
    fn serialized(auth: &StoredAuth) -> Result<Vec<u8>, StorageError> {
        Ok(serde_json::to_vec(auth)?)
    }

    #[cfg(windows)]
    fn load_native(&self) -> Result<Option<Vec<u8>>, NativeStoreError> {
        windows_records::load(&windows_records::WindowsEntries, &self.account)
            .map_err(NativeStoreError::Fatal)
    }

    #[cfg(windows)]
    fn save_native(&self, bytes: &[u8]) -> Result<(), NativeStoreError> {
        windows_records::save(&windows_records::WindowsEntries, &self.account, bytes)
            .map_err(NativeStoreError::Fatal)
    }

    #[cfg(windows)]
    fn delete_native(&self) -> Result<(), NativeStoreError> {
        windows_records::delete(&windows_records::WindowsEntries, &self.account)
            .map_err(NativeStoreError::Fatal)
    }

    #[cfg(not(any(windows, target_os = "android")))]
    fn load_native(&self) -> Result<Option<Vec<u8>>, NativeStoreError> {
        #[cfg(target_os = "macos")]
        if let Some(keychain) = self.user_keychain.as_ref() {
            return match keychain.find_generic_password(SERVICE_NAME, &self.account) {
                Ok((bytes, _)) => Ok(Some(bytes.to_owned())),
                Err(error) if error.code() == security_framework_sys::base::errSecItemNotFound => {
                    Ok(None)
                }
                Err(error) => Err(macos_keychain_error(error)),
            };
        }
        let entry =
            keyring::Entry::new(SERVICE_NAME, &self.account).map_err(NativeStoreError::from)?;
        match entry.get_secret() {
            Ok(value) => Ok(Some(value)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(error) => Err(NativeStoreError::from(error)),
        }
    }

    #[cfg(not(any(windows, target_os = "android")))]
    fn save_native(&self, bytes: &[u8]) -> Result<(), NativeStoreError> {
        #[cfg(target_os = "macos")]
        if let Some(keychain) = self.user_keychain.as_ref() {
            return keychain
                .set_generic_password(SERVICE_NAME, &self.account, bytes)
                .map_err(macos_keychain_error);
        }
        let entry =
            keyring::Entry::new(SERVICE_NAME, &self.account).map_err(NativeStoreError::from)?;
        entry.set_secret(bytes).map_err(NativeStoreError::from)
    }

    #[cfg(not(any(windows, target_os = "android")))]
    fn delete_native(&self) -> Result<(), NativeStoreError> {
        #[cfg(target_os = "macos")]
        if let Some(keychain) = self.user_keychain.as_ref() {
            return match keychain.find_generic_password(SERVICE_NAME, &self.account) {
                Ok((_, item)) => {
                    item.delete();
                    match self.load_native()? {
                        None => Ok(()),
                        Some(_) => Err(NativeStoreError::Fatal(StorageError::RecoveryRequired(
                            "legacy Keychain item could not be deleted",
                        ))),
                    }
                }
                Err(error) if error.code() == security_framework_sys::base::errSecItemNotFound => {
                    Ok(())
                }
                Err(error) => Err(macos_keychain_error(error)),
            };
        }
        let entry =
            keyring::Entry::new(SERVICE_NAME, &self.account).map_err(NativeStoreError::from)?;
        match entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(error) => Err(NativeStoreError::from(error)),
        }
    }

    #[cfg(target_os = "android")]
    fn android_entry(&self) -> Result<keyring_core::Entry, StorageError> {
        use std::sync::OnceLock;
        static INITIALIZED: OnceLock<Result<(), String>> = OnceLock::new();
        let initialized = INITIALIZED.get_or_init(|| {
            let store =
                android_native_keyring_store::Store::new().map_err(|error| error.to_string())?;
            keyring_core::set_default_store(store);
            Ok(())
        });
        initialized
            .as_ref()
            .map_err(|error| StorageError::Keyring(error.clone()))?;
        keyring_core::Entry::new(SERVICE_NAME, &self.account)
            .map_err(|error| StorageError::Keyring(error.to_string()))
    }

    #[cfg(target_os = "android")]
    fn load_native(&self) -> Result<Option<Vec<u8>>, NativeStoreError> {
        let entry = self.android_entry().map_err(NativeStoreError::Fatal)?;
        match entry.get_secret() {
            Ok(value) => Ok(Some(value)),
            Err(keyring_core::Error::NoEntry) => Ok(None),
            Err(error) => Err(NativeStoreError::Fatal(StorageError::Keyring(
                error.to_string(),
            ))),
        }
    }

    #[cfg(target_os = "android")]
    fn save_native(&self, bytes: &[u8]) -> Result<(), NativeStoreError> {
        self.android_entry()
            .map_err(NativeStoreError::Fatal)?
            .set_secret(bytes)
            .map_err(|error| NativeStoreError::Fatal(StorageError::Keyring(error.to_string())))
    }

    #[cfg(target_os = "android")]
    fn delete_native(&self) -> Result<(), NativeStoreError> {
        let entry = self.android_entry().map_err(NativeStoreError::Fatal)?;
        match entry.delete_credential() {
            Ok(()) | Err(keyring_core::Error::NoEntry) => Ok(()),
            Err(error) => Err(NativeStoreError::Fatal(StorageError::Keyring(
                error.to_string(),
            ))),
        }
    }

    #[cfg(target_os = "linux")]
    fn fallback(&self) -> Result<ProtectedFileStore, StorageError> {
        self.linux_fallback_dir
            .as_ref()
            .map(|directory| ProtectedFileStore::new(directory, &self.account))
            .ok_or(StorageError::LinuxFallbackNotConfigured)
    }

    fn load_validated(
        &self,
        validate: impl Fn(&[u8]) -> Result<(), StorageError>,
    ) -> Result<Option<Vec<u8>>, StorageError> {
        match self.load_native() {
            Ok(Some(value)) => {
                validate(&value)?;
                Ok(Some(value))
            }
            Ok(None) => {
                #[cfg(target_os = "linux")]
                if let Some(directory) = &self.linux_fallback_dir {
                    let fallback = ProtectedFileStore::new(directory, &self.account);
                    if let Some(value) = fallback.load_record()? {
                        // Preserve legacy behavior: invalid legacy JSON must not
                        // be moved out of the fallback before reporting failure.
                        validate(&value)?;
                        self.save_native(&value).map_err(|error| match error {
                            NativeStoreError::Unavailable => StorageError::Keyring(
                                "Secret Service became unavailable during migration".to_string(),
                            ),
                            NativeStoreError::Fatal(error) => error,
                        })?;
                        fallback.delete_record()?;
                        return Ok(Some(value));
                    }
                }
                Ok(None)
            }
            #[cfg(target_os = "linux")]
            Err(NativeStoreError::Unavailable) => self
                .fallback()?
                .load_record()?
                .map(|value| {
                    validate(&value)?;
                    Ok(value)
                })
                .transpose(),
            Err(NativeStoreError::Fatal(error)) => Err(error),
        }
    }
}

impl SecretStore for SystemSecretStore {
    fn load(&self) -> Result<Option<StoredAuth>, StorageError> {
        self.load_validated(|bytes| {
            serde_json::from_slice::<StoredAuth>(bytes)
                .map(|_| ())
                .map_err(StorageError::from)
        })?
        .map(|bytes| serde_json::from_slice(&bytes).map_err(StorageError::from))
        .transpose()
    }

    fn save(&self, auth: &StoredAuth) -> Result<(), StorageError> {
        self.save_record(&serde_json::to_vec(auth)?)
    }

    fn delete(&self) -> Result<(), StorageError> {
        self.delete_record()
    }
}

impl ProtectedRecordStore for SystemSecretStore {
    fn load_record(&self) -> Result<Option<Vec<u8>>, StorageError> {
        self.load_validated(|_| Ok(()))
    }

    fn save_record(&self, bytes: &[u8]) -> Result<(), StorageError> {
        match self.save_native(bytes) {
            Ok(()) => {
                #[cfg(target_os = "linux")]
                if let Some(directory) = &self.linux_fallback_dir {
                    ProtectedFileStore::new(directory, &self.account).delete_record()?;
                }
                Ok(())
            }
            #[cfg(target_os = "linux")]
            Err(NativeStoreError::Unavailable) => self.fallback()?.save_record(bytes),
            Err(NativeStoreError::Fatal(error)) => Err(error),
        }
    }

    #[cfg(windows)]
    fn repair_backup_record(&self, bytes: &[u8]) -> Result<(), StorageError> {
        windows_records::repair_backup(&windows_records::WindowsEntries, &self.account, bytes)
    }

    fn delete_record(&self) -> Result<(), StorageError> {
        match self.delete_native() {
            Ok(()) => {
                #[cfg(target_os = "linux")]
                if let Some(directory) = &self.linux_fallback_dir {
                    ProtectedFileStore::new(directory, &self.account).delete_record()?;
                }
                Ok(())
            }
            #[cfg(target_os = "linux")]
            Err(NativeStoreError::Unavailable) => self.fallback()?.delete_record(),
            Err(NativeStoreError::Fatal(error)) => Err(error),
        }
    }
}

enum NativeStoreError {
    #[cfg(target_os = "linux")]
    Unavailable,
    Fatal(StorageError),
}

#[cfg(target_os = "macos")]
fn macos_keychain_error(error: security_framework::base::Error) -> NativeStoreError {
    NativeStoreError::Fatal(StorageError::Keyring(format!(
        "native Keychain status {}",
        error.code()
    )))
}

#[cfg(not(target_os = "android"))]
impl From<keyring::Error> for NativeStoreError {
    fn from(error: keyring::Error) -> Self {
        #[cfg(target_os = "linux")]
        if matches!(
            error,
            keyring::Error::NoDefaultStore | keyring::Error::PlatformFailure(_)
        ) {
            return Self::Unavailable;
        }
        Self::Fatal(StorageError::Keyring(error.to_string()))
    }
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
struct ProtectedFileStore {
    directory: PathBuf,
    path: PathBuf,
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
impl ProtectedFileStore {
    fn new(directory: impl AsRef<Path>, account: &str) -> Self {
        let file_name = format!("{:x}.json", Sha256::digest(account.as_bytes()));
        Self {
            directory: directory.as_ref().to_path_buf(),
            path: directory.as_ref().join(file_name),
        }
    }

    fn load_record(&self) -> Result<Option<Vec<u8>>, StorageError> {
        match fs::read(&self.path) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    fn save_record(&self, bytes: &[u8]) -> Result<(), StorageError> {
        atomic_private_write(&self.path, bytes)
    }

    fn delete_record(&self) -> Result<(), StorageError> {
        match fs::remove_file(&self.path) {
            Ok(()) => sync_parent(&self.directory),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error.into()),
        }
    }

    #[cfg(test)]
    fn load(&self) -> Result<Option<StoredAuth>, StorageError> {
        self.load_record()?
            .map(|bytes| serde_json::from_slice(&bytes).map_err(StorageError::from))
            .transpose()
    }
    #[cfg(test)]
    fn save(&self, auth: &StoredAuth) -> Result<(), StorageError> {
        self.save_record(&serde_json::to_vec(auth)?)
    }
    #[cfg(test)]
    fn delete(&self) -> Result<(), StorageError> {
        self.delete_record()
    }
}

pub(crate) fn atomic_private_write(path: &Path, bytes: &[u8]) -> Result<(), StorageError> {
    use std::io::Write;
    let parent = path
        .parent()
        .ok_or(StorageError::RecoveryRequired("record has no parent"))?;
    create_protected_dir(parent)?;
    let mut temporary = tempfile::NamedTempFile::new_in(parent)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        temporary
            .as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    temporary.write_all(bytes)?;
    temporary.as_file_mut().sync_all()?;
    temporary
        .persist(path)
        .map_err(|error| StorageError::Io(error.error))?;
    sync_parent(parent)
}

fn sync_parent(path: &Path) -> Result<(), StorageError> {
    #[cfg(unix)]
    fs::File::open(path)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

#[cfg(unix)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn create_protected_dir(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
}

#[cfg(not(unix))]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn create_protected_dir(path: &Path) -> io::Result<()> {
    fs::create_dir_all(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn install_secret_has_expected_entropy_and_url_safe_shape() {
        let first = StoredAuth::new_install();
        let second = StoredAuth::new_install();
        assert_eq!(first.install_secret.len(), 43);
        assert_ne!(first.install_secret, second.install_secret);
        assert!(first
            .install_secret
            .chars()
            .all(|value| value.is_ascii_alphanumeric() || value == '_' || value == '-'));
    }

    #[test]
    fn legacy_credentials_load_with_empty_connection_state() {
        let legacy = json!({
            "install_secret": "legacy-install-secret",
            "access_token": "access-secret",
            "refresh_token": "refresh-secret"
        });
        let stored: StoredAuth = serde_json::from_value(legacy).unwrap();
        assert!(stored.saved_connection.is_none());
        assert!(stored.pinned_connection.is_none());
        assert!(stored.pending_start.is_none());
        assert!(stored.pending_stalled_stop.is_none());
        assert!(stored.pending_compensation_stop.is_none());
        assert!(stored.compatibility.is_none());
    }

    #[test]
    fn legacy_connection_state_defaults_to_ipv4_egress() {
        let legacy = json!({
            "install_secret": "legacy-install-secret",
            "access_token": "access-secret",
            "refresh_token": "refresh-secret",
            "saved_connection": {
                "lease_id": "11111111-1111-4111-8111-111111111111",
                "layer": "tic",
                "tic_connection_mode": "dynamic",
                "route_mode": "via_tak",
                "kind": "dynamic_warm",
                "configuration": "redacted",
                "valid_until_unix": 1800000000
            },
            "pending_start": {
                "operation_id": "22222222-2222-4222-8222-222222222222",
                "layer": "tic",
                "tic_connection_mode": "dynamic",
                "route_mode": "via_tak"
            }
        });
        let stored: StoredAuth = serde_json::from_value(legacy).unwrap();
        assert_eq!(
            stored.saved_connection.unwrap().egress_mode,
            StoredEgressMode::Ipv4
        );
        let pending = stored.pending_start.unwrap();
        assert_eq!(pending.egress_mode, StoredEgressMode::Ipv4);
        assert_eq!(pending.issued_lease_id, None);
        assert_eq!(pending.native_start_attempted, None);
        assert!(!pending.refresh_probes_on_retry);
        assert!(pending.allow_alternate);
        assert!(pending.probes.is_empty());
    }

    #[test]
    fn pending_start_allow_alternate_preserves_explicit_values() {
        for (allow_alternate, expected) in [(false, false), (true, true)] {
            let pending: StoredPendingStart = serde_json::from_value(json!({
                "operation_id": "22222222-2222-4222-8222-222222222222",
                "layer": "tic",
                "tic_connection_mode": "dynamic",
                "route_mode": "via_tak",
                "allow_alternate": allow_alternate
            }))
            .unwrap();

            assert_eq!(pending.allow_alternate, expected);
        }
    }

    #[test]
    fn legacy_compensation_stop_defaults_missing_failure_code_without_changing_warm_policy() {
        let pending: StoredPendingCompensationStop = serde_json::from_value(json!({
            "operation_id": "22222222-2222-4222-8222-222222222222",
            "lease_id": "11111111-1111-4111-8111-111111111111",
            "accept_warm": true
        }))
        .unwrap();

        assert!(pending.accept_warm);
        assert!(!pending.inferred_release);
        let encoded = serde_json::to_value(pending).unwrap();
        assert!(!encoded
            .as_object()
            .unwrap()
            .contains_key("recovery_contract_version"));
        assert!(!encoded
            .as_object()
            .unwrap()
            .contains_key("redundant_session_id"));
        assert!(encoded.as_object().unwrap().contains_key("failure_code"));
        assert!(encoded["failure_code"].is_null());
        assert!(encoded.get("inferred_release").is_none());
        assert!(encoded.get("background_cleanup").is_none());
        assert!(encoded.get("start_operation_id").is_none());
    }

    #[test]
    fn recovery_v2_compensation_identity_round_trips_without_configuration() {
        let pending = StoredPendingCompensationStop {
            restore_killswitch_off: false,
            background_cleanup: false,
            start_operation_id: None,
            inferred_release: true,
            operation_id: "22222222-2222-4222-8222-222222222222".to_string(),
            lease_id: "11111111-1111-4111-8111-111111111111".to_string(),
            recovery_contract_version: Some(2),
            redundant_session_id: Some("33333333-3333-4333-8333-333333333333".to_string()),
            accept_warm: true,
            failure_code: None,
        };

        let cancelled_start = StoredPendingCompensationStop {
            restore_killswitch_off: false,
            background_cleanup: true,
            start_operation_id: Some("44444444-4444-4444-8444-444444444444".to_string()),
            inferred_release: false,
            ..pending.clone()
        };
        for stop in [pending, cancelled_start] {
            let encoded = serde_json::to_string(&stop).unwrap();
            assert!(!encoded.contains("PrivateKey"));
            assert_eq!(
                serde_json::from_str::<StoredPendingCompensationStop>(&encoded).unwrap(),
                stop
            );
        }
    }

    #[test]
    fn debug_output_redacts_every_secret() {
        let mut stored = StoredAuth::new_install();
        stored.access_token = Some("access-secret".to_string());
        stored.refresh_token = Some("refresh-secret".to_string());
        stored.saved_connection = Some(StoredConnection {
            lease_id: "11111111-1111-4111-8111-111111111111".to_string(),
            pool_id: Some("7".to_string()),
            layer: StoredLayer::Stray,
            tic_connection_mode: StoredTicConnectionMode::Dynamic,
            route_mode: StoredRouteMode::Standalone,
            egress_mode: StoredEgressMode::Ipv4,
            probe_url: Some("https://5a.example.test/probe".to_string()),
            kind: StoredConnectionKind::Pinned,
            configuration: "PrivateKey = tunnel-secret".to_string(),
            valid_until_unix: None,
        });

        let debug = format!("{stored:?}");
        for secret in [
            &stored.install_secret,
            "access-secret",
            "refresh-secret",
            "tunnel-secret",
        ] {
            assert!(!debug.contains(secret));
        }
        assert!(debug.contains("<redacted>"));
    }

    #[test]
    fn saved_connection_survives_serialization_without_losing_lease_expiry() {
        let mut stored = StoredAuth::new_install();
        stored.saved_connection = Some(StoredConnection {
            lease_id: "11111111-1111-4111-8111-111111111111".to_string(),
            pool_id: Some("7".to_string()),
            layer: StoredLayer::Stray,
            tic_connection_mode: StoredTicConnectionMode::Dynamic,
            route_mode: StoredRouteMode::Standalone,
            egress_mode: StoredEgressMode::Ipv4,
            probe_url: Some("https://5a.example.test/probe".to_string()),
            kind: StoredConnectionKind::DynamicWarm,
            configuration: "[Interface]\nPrivateKey = secret\n".to_string(),
            valid_until_unix: Some(1_800_000_000),
        });
        stored.pinned_connection = Some(StoredConnection {
            lease_id: "22222222-2222-4222-8222-222222222222".to_string(),
            pool_id: Some("8".to_string()),
            layer: StoredLayer::Stray,
            tic_connection_mode: StoredTicConnectionMode::Dynamic,
            route_mode: StoredRouteMode::Standalone,
            egress_mode: StoredEgressMode::Ipv4,
            probe_url: Some("https://5b.example.test/probe".to_string()),
            kind: StoredConnectionKind::Pinned,
            configuration: "[Interface]\nPrivateKey = pinned-secret\n".to_string(),
            valid_until_unix: None,
        });
        stored.compatibility = Some(StoredCompatibility {
            update_required: false,
            observed_at_unix: 1_700_000_000,
        });

        let round_trip: StoredAuth =
            serde_json::from_slice(&SystemSecretStore::serialized(&stored).unwrap()).unwrap();
        assert_eq!(round_trip, stored);
    }

    #[test]
    fn protected_file_round_trip_uses_private_permissions() {
        let root = std::env::temp_dir().join(format!(
            "nelomai-client-storage-{}",
            StoredAuth::new_install().install_secret
        ));
        let store = ProtectedFileStore::new(&root, "test-account");
        let auth = StoredAuth::new_install();
        store.save(&auth).unwrap();
        assert_eq!(store.load().unwrap(), Some(auth));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&root).unwrap().permissions().mode() & 0o777,
                0o700
            );
            assert_eq!(
                fs::metadata(&store.path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }

        store.delete().unwrap();
        fs::remove_dir_all(root).unwrap();
    }
}
