use nelomai_contracts::{EgressMode, Layer, RouteMode, TicConnectionMode};
use serde::{Deserialize, Serialize};
use std::{
    fs, io,
    io::Write,
    net::{IpAddr, Ipv4Addr},
    path::{Path, PathBuf},
    sync::Mutex,
};
use tempfile::NamedTempFile;

#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsProvider {
    #[default]
    Auto,
    Google,
    Yandex,
    Quad9,
}

impl DnsProvider {
    pub fn servers(self) -> Vec<IpAddr> {
        let servers = match self {
            Self::Auto => vec![
                Ipv4Addr::new(8, 8, 8, 8),
                Ipv4Addr::new(77, 88, 8, 8),
                Ipv4Addr::new(9, 9, 9, 9),
                Ipv4Addr::new(8, 8, 4, 4),
            ],
            Self::Google => vec![Ipv4Addr::new(8, 8, 8, 8), Ipv4Addr::new(8, 8, 4, 4)],
            Self::Yandex => vec![Ipv4Addr::new(77, 88, 8, 8), Ipv4Addr::new(77, 88, 8, 1)],
            Self::Quad9 => vec![Ipv4Addr::new(9, 9, 9, 9), Ipv4Addr::new(149, 112, 112, 112)],
        };
        servers.into_iter().map(IpAddr::V4).collect()
    }
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize)]
#[serde(default)]
pub struct AppPreferences {
    pub close_to_tray: bool,
    pub dns_provider: DnsProvider,
    pub personal_tic_egress_mode: EgressMode,
    pub dynamic_tic_egress_mode: EgressMode,
    pub use_reserve_connection: bool,
}

impl Default for AppPreferences {
    fn default() -> Self {
        Self {
            close_to_tray: true,
            dns_provider: DnsProvider::Auto,
            personal_tic_egress_mode: EgressMode::Ipv4,
            dynamic_tic_egress_mode: EgressMode::Ipv4,
            use_reserve_connection: cfg!(target_os = "android"),
        }
    }
}

pub fn connection_egress_mode(
    layer: Layer,
    route_mode: RouteMode,
    connection_mode: TicConnectionMode,
    preferences: AppPreferences,
    confirmed_personal_egress_mode: EgressMode,
) -> EgressMode {
    if layer != Layer::Tic || route_mode != RouteMode::ViaTak {
        return EgressMode::Ipv4;
    }
    match connection_mode {
        TicConnectionMode::Personal => confirmed_personal_egress_mode,
        TicConnectionMode::Dynamic => preferences.dynamic_tic_egress_mode,
    }
}

pub struct AppPreferenceStore {
    path: PathBuf,
    current: Mutex<AppPreferences>,
}

impl AppPreferenceStore {
    /// Locked host startup only. Legacy settings are copied, never moved, and
    /// an existing exact-runtime destination always wins (including on retry).
    pub fn open_runtime(path: &Path, legacy: &Path) -> io::Result<Self> {
        match fs::symlink_metadata(path) {
            Ok(metadata) if !metadata.file_type().is_file() => {
                return Err(io::Error::other(
                    "runtime preferences are not a regular file",
                ));
            }
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                match fs::read(legacy) {
                    Ok(bytes) => {
                        // Invalid legacy settings must not become a silently
                        // defaulted destination that hides a recoverable source.
                        serde_json::from_slice::<AppPreferences>(&bytes)
                            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
                        let parent = path
                            .parent()
                            .ok_or_else(|| io::Error::other("missing preference parent"))?;
                        fs::create_dir_all(parent)?;
                        let mut temporary = NamedTempFile::new_in(parent)?;
                        temporary.write_all(&bytes)?;
                        temporary.as_file().sync_all()?;
                        match temporary.persist_noclobber(path) {
                            Ok(_) => {}
                            Err(error) if error.error.kind() == io::ErrorKind::AlreadyExists => {}
                            Err(error) => return Err(error.error),
                        }
                        #[cfg(unix)]
                        fs::File::open(parent)?.sync_all()?;
                    }
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                    Err(error) => return Err(error),
                }
            }
            Err(error) => return Err(error),
        }
        Ok(Self {
            path: path.into(),
            current: Mutex::new(load(path)?),
        })
    }

    #[cfg(test)]
    pub fn new(path: impl Into<PathBuf>) -> Self {
        let path = path.into();
        let current = load(&path).unwrap_or_default();
        Self {
            path,
            current: Mutex::new(current),
        }
    }

    pub fn get(&self) -> AppPreferences {
        self.current
            .lock()
            .map(|preferences| *preferences)
            .unwrap_or_default()
    }

    pub fn set_close_to_tray(&self, enabled: bool) -> io::Result<AppPreferences> {
        let mut current = self
            .current
            .lock()
            .map_err(|_| io::Error::other("preference lock poisoned"))?;
        let preferences = AppPreferences {
            close_to_tray: enabled,
            ..*current
        };
        save(&self.path, preferences)?;
        *current = preferences;
        Ok(preferences)
    }

    pub fn set_dns_provider(&self, provider: DnsProvider) -> io::Result<AppPreferences> {
        let mut current = self
            .current
            .lock()
            .map_err(|_| io::Error::other("preference lock poisoned"))?;
        let preferences = AppPreferences {
            dns_provider: provider,
            ..*current
        };
        save(&self.path, preferences)?;
        *current = preferences;
        Ok(preferences)
    }

    pub fn set_tic_egress_mode(
        &self,
        connection_mode: TicConnectionMode,
        egress_mode: EgressMode,
    ) -> io::Result<AppPreferences> {
        let mut current = self
            .current
            .lock()
            .map_err(|_| io::Error::other("preference lock poisoned"))?;
        let preferences = match connection_mode {
            TicConnectionMode::Personal => AppPreferences {
                personal_tic_egress_mode: egress_mode,
                ..*current
            },
            TicConnectionMode::Dynamic => AppPreferences {
                dynamic_tic_egress_mode: egress_mode,
                ..*current
            },
        };
        save(&self.path, preferences)?;
        *current = preferences;
        Ok(preferences)
    }

    pub fn set_use_reserve_connection(&self, enabled: bool) -> io::Result<AppPreferences> {
        let mut current = self
            .current
            .lock()
            .map_err(|_| io::Error::other("preference lock poisoned"))?;
        let preferences = AppPreferences {
            use_reserve_connection: enabled,
            ..*current
        };
        save(&self.path, preferences)?;
        *current = preferences;
        Ok(preferences)
    }
}

fn load(path: &Path) -> io::Result<AppPreferences> {
    match fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(AppPreferences::default()),
        Err(error) => Err(error),
    }
}

fn save(path: &Path, preferences: impl Serialize) -> io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing parent path"))?;
    fs::create_dir_all(parent)?;
    let mut temporary = NamedTempFile::new_in(parent)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        temporary
            .as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    serde_json::to_writer(temporary.as_file_mut(), &preferences).map_err(io::Error::other)?;
    temporary.as_file_mut().flush()?;
    temporary.as_file().sync_all()?;
    temporary.persist(path).map_err(|error| error.error)?;
    Ok(())
}

#[cfg(desktop)]
#[derive(Clone, Copy, Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub(crate) struct KillSwitchPreference {
    pub enabled: bool,
    pub disclosed: bool,
}

#[cfg(all(desktop, windows))]
fn save_windows_killswitch(path: &Path, preference: KillSwitchPreference) -> io::Result<()> {
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing parent path"))?;
    fs::create_dir_all(parent)?;
    // The replacement must not inherit FILE_ATTRIBUTE_TEMPORARY.
    let mut temporary = tempfile::Builder::new().make_in(parent, |candidate| {
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(candidate)
    })?;
    serde_json::to_writer(temporary.as_file_mut(), &preference).map_err(io::Error::other)?;
    temporary.as_file_mut().flush()?;
    temporary.as_file().sync_all()?;
    let mut temporary_path = temporary.into_temp_path();
    nelomai_contracts::dispatcher::atomic_replace(&temporary_path, path)?;
    temporary_path.disable_cleanup(true);
    Ok(())
}

#[cfg(desktop)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum KillSwitchCommit {
    Superseded,
    Durable,
    VisibleOnly,
}

#[cfg(desktop)]
pub(crate) struct KillSwitchStore {
    path: PathBuf,
    value: Mutex<KillSwitchStoreState>,
    pub operation: tokio::sync::Mutex<()>,
}

#[cfg(desktop)]
struct KillSwitchStoreState {
    preference: KillSwitchPreference,
    stop_revision: u64,
}

#[cfg(desktop)]
impl KillSwitchStore {
    pub fn open(path: PathBuf) -> io::Result<Self> {
        let value = match fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.is_file() && metadata.len() <= 4096 => {
                serde_json::from_slice(&fs::read(&path)?).map_err(io::Error::other)?
            }
            Ok(_) => return Err(io::Error::other("invalid killswitch preferences")),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                KillSwitchPreference::default()
            }
            Err(error) => return Err(error),
        };
        Ok(Self {
            path,
            value: Mutex::new(KillSwitchStoreState {
                preference: value,
                stop_revision: 0,
            }),
            operation: tokio::sync::Mutex::new(()),
        })
    }

    pub fn get(&self) -> KillSwitchPreference {
        self.value
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .preference
    }

    pub fn stop_revision(&self) -> u64 {
        self.value
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .stop_revision
    }

    pub fn note_user_stop(&self) {
        // Stop waits only for a durable commit already in progress, never for
        // the async operation that is still checking or modifying the tunnel.
        let mut current = self
            .value
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        current.stop_revision = current.stop_revision.wrapping_add(1);
    }

    pub fn set_if_current(
        &self,
        stop_revision: u64,
        preference: KillSwitchPreference,
        publish: impl FnOnce(bool),
    ) -> io::Result<KillSwitchCommit> {
        #[cfg(not(windows))]
        let write_preference = save;
        #[cfg(windows)]
        let write_preference = save_windows_killswitch;
        self.set_if_current_with_io(
            stop_revision,
            preference,
            publish,
            write_preference,
            |path| {
                #[cfg(unix)]
                fs::File::open(
                    path.parent()
                        .ok_or_else(|| io::Error::other("missing killswitch preference parent"))?,
                )?
                .sync_all()?;
                #[cfg(not(unix))]
                let _ = path;
                Ok(())
            },
        )
    }

    fn set_if_current_with_io(
        &self,
        stop_revision: u64,
        preference: KillSwitchPreference,
        publish: impl FnOnce(bool),
        write_preference: impl Fn(&Path, KillSwitchPreference) -> io::Result<()>,
        sync_directory: impl Fn(&Path) -> io::Result<()>,
    ) -> io::Result<KillSwitchCommit> {
        let mut current = self
            .value
            .lock()
            .map_err(|_| io::Error::other("killswitch preferences unavailable"))?;
        if current.stop_revision != stop_revision {
            return Ok(KillSwitchCommit::Superseded);
        }
        write_preference(&self.path, preference)?;
        let commit = if let Err(error) = sync_directory(&self.path) {
            // The new value is already visible after rename. Only report an
            // uncommitted change if the previous value was put back on disk.
            if write_preference(&self.path, current.preference).is_ok() {
                let _ = sync_directory(&self.path);
                return Err(error);
            }
            KillSwitchCommit::VisibleOnly
        } else {
            KillSwitchCommit::Durable
        };
        current.preference = preference;
        publish(preference.enabled);
        Ok(commit)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(desktop)]
    #[test]
    fn killswitch_double_storage_fault_is_distinct_from_durable_commit() {
        use std::cell::Cell;

        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("killswitch.json");
        let store = KillSwitchStore::open(path.clone()).unwrap();
        let enabled = KillSwitchPreference {
            enabled: true,
            disclosed: true,
        };
        let durable = store.set_if_current(0, enabled, |_| {}).unwrap();
        let published = Cell::new(None);
        let uncertain = store.set_if_current_with_io(
            0,
            KillSwitchPreference {
                enabled: false,
                ..enabled
            },
            |enabled| published.set(Some(enabled)),
            |path, value| {
                if value.enabled {
                    Err(io::Error::other("preference rollback failed"))
                } else {
                    save(path, value)
                }
            },
            |_| {
                assert!(!KillSwitchStore::open(path.clone()).unwrap().get().enabled);
                Err(io::Error::other("parent directory sync failed"))
            },
        );
        assert_eq!(durable, KillSwitchCommit::Durable);
        assert_eq!(uncertain.unwrap(), KillSwitchCommit::VisibleOnly);
        assert_eq!(published.get(), Some(false));
        assert!(!KillSwitchStore::open(path).unwrap().get().enabled);
    }

    #[cfg(desktop)]
    #[test]
    fn killswitch_replacement_failure_leaves_no_temporary_file_and_does_not_publish() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("killswitch.json");
        let store = KillSwitchStore::open(path.clone()).unwrap();
        fs::create_dir(&path).unwrap();

        let result = store.set_if_current(
            0,
            KillSwitchPreference {
                enabled: true,
                disclosed: true,
            },
            |_| panic!("a failed replacement must not be published"),
        );

        assert!(result.is_err());
        assert!(!store.get().enabled);
        assert!(path.is_dir());
        let entries = root
            .path()
            .read_dir()
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect::<Vec<_>>();
        assert_eq!(entries, [path]);
    }

    #[cfg(desktop)]
    #[test]
    fn failed_directory_sync_restores_the_prior_killswitch_preference_on_disk() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("killswitch.json");
        let store = KillSwitchStore::open(path.clone()).unwrap();
        let enabled = KillSwitchPreference {
            enabled: true,
            disclosed: true,
        };
        assert_eq!(
            store.set_if_current(0, enabled, |_| {}).unwrap(),
            KillSwitchCommit::Durable
        );
        let sync_calls = std::cell::Cell::new(0);
        let result = store.set_if_current_with_io(
            0,
            KillSwitchPreference {
                enabled: false,
                ..enabled
            },
            |_| panic!("a restored preference must not be published"),
            save,
            |path| {
                let attempt = sync_calls.get();
                sync_calls.set(attempt + 1);
                let visible = KillSwitchStore::open(path.to_owned()).unwrap().get();
                if attempt == 0 {
                    assert!(!visible.enabled, "the failure must follow the rename");
                    Err(io::Error::other("injected directory sync failure"))
                } else {
                    assert!(visible.enabled);
                    Ok(())
                }
            },
        );
        assert!(result.is_err());
        assert!(store.get().enabled);
        assert!(KillSwitchStore::open(path).unwrap().get().enabled);
        assert_eq!(sync_calls.get(), 2);
    }

    #[cfg(desktop)]
    #[test]
    fn killswitch_preference_and_first_confirmation_survive_reopen() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("killswitch.json");
        let store = KillSwitchStore::open(path.clone()).unwrap();
        assert!(!store.get().enabled);
        assert!(!store.get().disclosed);
        store
            .set_if_current(
                0,
                KillSwitchPreference {
                    enabled: true,
                    disclosed: true,
                },
                |_| {},
            )
            .unwrap();
        let reopened = KillSwitchStore::open(path.clone()).unwrap();
        assert!(reopened.get().enabled);
        assert!(reopened.get().disclosed);
        reopened
            .set_if_current(
                0,
                KillSwitchPreference {
                    enabled: false,
                    disclosed: true,
                },
                |_| {},
            )
            .unwrap();
        let saved = KillSwitchStore::open(path).unwrap().get();
        assert!(!saved.enabled);
        assert!(saved.disclosed);
    }

    #[test]
    fn runtime_preferences_import_legacy_once_and_preserve_existing_destination() {
        let root = tempfile::tempdir().unwrap();
        let legacy = root.path().join("preferences.json");
        let destination = root
            .path()
            .join("runtime/stable/state/0.2.16/preferences-v1.json");
        let old = AppPreferenceStore::new(&legacy);
        old.set_close_to_tray(false).unwrap();
        old.set_dns_provider(DnsProvider::Quad9).unwrap();
        old.set_tic_egress_mode(TicConnectionMode::Dynamic, EgressMode::PreferIpv6)
            .unwrap();
        let original = fs::read(&legacy).unwrap();
        let imported = AppPreferenceStore::open_runtime(&destination, &legacy).unwrap();
        assert!(!imported.get().close_to_tray);
        assert_eq!(imported.get().dns_provider, DnsProvider::Quad9);
        assert_eq!(
            imported.get().dynamic_tic_egress_mode,
            EgressMode::PreferIpv6
        );
        assert_eq!(fs::read(&legacy).unwrap(), original);
        imported.set_dns_provider(DnsProvider::Google).unwrap();
        let existing = fs::read(&destination).unwrap();
        let restarted = AppPreferenceStore::open_runtime(&destination, &legacy).unwrap();
        assert_eq!(restarted.get().dns_provider, DnsProvider::Google);
        assert_eq!(fs::read(&destination).unwrap(), existing);
        assert_eq!(fs::read(&legacy).unwrap(), original);
    }

    #[test]
    fn interrupted_preferences_import_retries_without_replacing_source_or_destination() {
        let root = tempfile::tempdir().unwrap();
        let legacy = root.path().join("preferences.json");
        AppPreferenceStore::new(&legacy)
            .set_close_to_tray(false)
            .unwrap();
        let parent = root.path().join("runtime");
        fs::write(&parent, b"synthetic interruption").unwrap();
        let destination = parent.join("preferences-v1.json");
        assert!(AppPreferenceStore::open_runtime(&destination, &legacy).is_err());
        assert!(!AppPreferenceStore::new(&legacy).get().close_to_tray);
        fs::remove_file(&parent).unwrap();
        assert!(
            !AppPreferenceStore::open_runtime(&destination, &legacy)
                .unwrap()
                .get()
                .close_to_tray
        );
        // An invalid existing destination must not be overwritten from legacy.
        fs::write(&destination, b"existing invalid settings").unwrap();
        assert!(AppPreferenceStore::open_runtime(&destination, &legacy).is_err());
        assert_eq!(
            fs::read(&destination).unwrap(),
            b"existing invalid settings"
        );
    }

    #[test]
    fn preferences_default_and_persist_independently() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("preferences.json");
        let store = AppPreferenceStore::new(&path);
        assert!(store.get().close_to_tray);
        assert_eq!(store.get().dns_provider, DnsProvider::Auto);
        assert_eq!(
            store.get().use_reserve_connection,
            cfg!(target_os = "android")
        );

        store.set_close_to_tray(false).unwrap();
        store.set_dns_provider(DnsProvider::Quad9).unwrap();
        store.set_use_reserve_connection(true).unwrap();
        let restored = AppPreferenceStore::new(&path).get();
        assert!(!restored.close_to_tray);
        assert_eq!(restored.dns_provider, DnsProvider::Quad9);
        assert!(restored.use_reserve_connection);

        store.set_close_to_tray(true).unwrap();
        assert_eq!(store.get().dns_provider, DnsProvider::Quad9);
    }

    #[test]
    fn legacy_preferences_default_to_automatic_dns() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("preferences.json");
        fs::write(&path, br#"{"close_to_tray":false}"#).unwrap();

        let restored = AppPreferenceStore::new(&path).get();

        assert!(!restored.close_to_tray);
        assert_eq!(restored.dns_provider, DnsProvider::Auto);
        assert_eq!(
            restored.personal_tic_egress_mode,
            nelomai_contracts::EgressMode::Ipv4
        );
        assert_eq!(
            restored.dynamic_tic_egress_mode,
            nelomai_contracts::EgressMode::Ipv4
        );
        assert_eq!(restored.use_reserve_connection, cfg!(target_os = "android"));
    }

    #[test]
    fn personal_and_dynamic_tic_egress_modes_persist_independently() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("preferences.json");
        let store = AppPreferenceStore::new(&path);

        store
            .set_tic_egress_mode(
                nelomai_contracts::TicConnectionMode::Personal,
                nelomai_contracts::EgressMode::PreferIpv6,
            )
            .unwrap();
        assert_eq!(
            store.get().personal_tic_egress_mode,
            nelomai_contracts::EgressMode::PreferIpv6
        );
        assert_eq!(
            store.get().dynamic_tic_egress_mode,
            nelomai_contracts::EgressMode::Ipv4
        );

        store
            .set_tic_egress_mode(
                nelomai_contracts::TicConnectionMode::Dynamic,
                nelomai_contracts::EgressMode::PreferIpv6,
            )
            .unwrap();
        let restored = AppPreferenceStore::new(&path).get();
        assert_eq!(
            restored.personal_tic_egress_mode,
            nelomai_contracts::EgressMode::PreferIpv6
        );
        assert_eq!(
            restored.dynamic_tic_egress_mode,
            nelomai_contracts::EgressMode::PreferIpv6
        );
    }

    #[test]
    fn quick_toggle_forces_ipv4_outside_tic_via_tak() {
        let preferences = AppPreferences {
            dynamic_tic_egress_mode: EgressMode::PreferIpv6,
            ..AppPreferences::default()
        };

        assert_eq!(
            connection_egress_mode(
                nelomai_contracts::Layer::Stray,
                nelomai_contracts::RouteMode::Standalone,
                TicConnectionMode::Dynamic,
                preferences,
                EgressMode::Ipv4,
            ),
            EgressMode::Ipv4,
        );
        assert_eq!(
            connection_egress_mode(
                nelomai_contracts::Layer::Tic,
                nelomai_contracts::RouteMode::Standalone,
                TicConnectionMode::Dynamic,
                preferences,
                EgressMode::Ipv4,
            ),
            EgressMode::Ipv4,
        );
        assert_eq!(
            connection_egress_mode(
                nelomai_contracts::Layer::Tic,
                nelomai_contracts::RouteMode::ViaTak,
                TicConnectionMode::Dynamic,
                preferences,
                EgressMode::Ipv4,
            ),
            EgressMode::PreferIpv6,
        );
    }

    #[test]
    fn quick_toggle_uses_the_confirmed_binding_egress_for_personal_tic() {
        let preferences = AppPreferences {
            personal_tic_egress_mode: EgressMode::PreferIpv6,
            ..AppPreferences::default()
        };

        assert_eq!(
            connection_egress_mode(
                Layer::Tic,
                RouteMode::ViaTak,
                TicConnectionMode::Personal,
                preferences,
                EgressMode::Ipv4,
            ),
            EgressMode::Ipv4,
        );
    }

    #[test]
    fn automatic_dns_covers_fallbacks_and_manual_modes_stay_with_one_provider() {
        assert_eq!(
            DnsProvider::Auto.servers(),
            ["8.8.8.8", "77.88.8.8", "9.9.9.9", "8.8.4.4"]
                .map(|value| value.parse::<IpAddr>().unwrap())
        );
        assert_eq!(
            DnsProvider::Google.servers(),
            ["8.8.8.8", "8.8.4.4"].map(|value| value.parse::<IpAddr>().unwrap())
        );
        assert_eq!(
            DnsProvider::Yandex.servers(),
            ["77.88.8.8", "77.88.8.1"].map(|value| value.parse::<IpAddr>().unwrap())
        );
        assert_eq!(
            DnsProvider::Quad9.servers(),
            ["9.9.9.9", "149.112.112.112"].map(|value| value.parse::<IpAddr>().unwrap())
        );
    }
}
