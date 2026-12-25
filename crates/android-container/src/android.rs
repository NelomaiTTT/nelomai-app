use crate::owner_bootstrap::OwnerBootstrap;
use crate::owner_lifecycle::{OwnerEntry, OwnerLease};
use base64::Engine;
use jni::{
    objects::{GlobalRef, JObject, JString, JValue},
    sys::{jboolean, jint, jlong, jstring},
    JNIEnv, JavaVM,
};
use nelomai_client_api::ClientApi;
use nelomai_client_container::{
    host::{CommonHost, HostNativePorts, RuntimeAttachRequest, ShutdownAction, ShutdownConsent},
    ipc::{BackgroundAction, PrivateBackgroundDispatcher},
    BrokerError, LocalAuthStop, NativeAuthFailure, NativeAuthRequest, RuntimeClientProfile,
    RuntimeForceStop,
};
use nelomai_client_storage::SystemRecordFactory;
use std::{
    collections::HashMap,
    num::NonZeroU64,
    os::fd::{FromRawFd, OwnedFd},
    path::PathBuf,
    sync::{
        atomic::{AtomicI64, Ordering},
        Arc, Mutex, OnceLock,
    },
    time::Duration,
};

const OWNER_BOOTSTRAP_HEDGE_DELAY: Duration = Duration::from_millis(2_500);
const OWNER_BOOTSTRAP_REPLY_MARGIN: Duration = Duration::from_millis(250);

struct Host {
    owner: CommonHost,
    runtime: tokio::runtime::Runtime,
}
static HOSTS: OnceLock<Mutex<HashMap<i64, Arc<OwnerEntry<Host>>>>> = OnceLock::new();
static NEXT_HOST: AtomicI64 = AtomicI64::new(1);
static CONTEXT: OnceLock<GlobalRef> = OnceLock::new();

fn hosts() -> &'static Mutex<HashMap<i64, Arc<OwnerEntry<Host>>>> {
    HOSTS.get_or_init(Mutex::default)
}
fn host(id: i64) -> Result<OwnerLease<Host>, ()> {
    let entry = hosts()
        .lock()
        .map_err(|_| ())?
        .get(&id)
        .cloned()
        .ok_or(())?;
    entry.acquire()
}
fn string(env: &mut JNIEnv, value: JString) -> Result<String, ()> {
    let value: String = env.get_string(&value).map_err(|_| ())?.into();
    if value.len() > 65536 {
        return Err(());
    }
    Ok(value)
}
fn failure(env: &mut JNIEnv) {
    let _ = env.exception_clear();
    let _ = env.throw_new(
        "java/lang/IllegalStateException",
        "runtime_owner_unavailable",
    );
}

struct Callbacks {
    vm: Arc<JavaVM>,
    object: GlobalRef,
    stop_gate: Arc<tokio::sync::Mutex<()>>,
    revoke_gate: Arc<tokio::sync::Mutex<()>>,
    bootstrap: OwnerBootstrap,
}
enum Call {
    Revoke(u64),
    Stop(bool),
    StableStopWindow(Duration),
    Background(String, String),
    Storage(String, String, bool, bool),
    StorageAck,
    PushCleanup,
    Relaunch(u32),
    ReleaseOwnerReload(u32, bool),
    ConfirmRuntimeSwitch(u32, tokio::time::Instant),
    DelayedRuntimeSwitchFailed(u32),
}
impl Callbacks {
    fn provision_route(&self) -> Option<NonZeroU64> {
        let mut env = self.vm.attach_current_thread().ok()?;
        let result = env
            .call_method(self.object.as_obj(), "currentProvisionRoute", "()J", &[])
            .and_then(|value| value.j());
        if result.is_err() {
            let _ = env.exception_clear();
        }
        NonZeroU64::new(result.ok()? as u64)
    }

    fn apk(&self, method: &str, path: &str, version: &str, signer: &str) -> Result<bool, ()> {
        let mut env = self.vm.attach_current_thread().map_err(|_| ())?;
        let path = env.new_string(path).map_err(|_| ())?;
        let version = env.new_string(version).map_err(|_| ())?;
        let signer = env.new_string(signer).map_err(|_| ())?;
        let result = env
            .call_method(
                self.object.as_obj(),
                method,
                "(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)Z",
                &[
                    JValue::Object(&path),
                    JValue::Object(&version),
                    JValue::Object(&signer),
                ],
            )
            .and_then(|value| value.z());
        if result.is_err() {
            let _ = env.exception_clear();
        }
        result.map_err(|_| ())
    }

    fn call(&self, call: Call) -> Result<Option<String>, ()> {
        let mut env = self.vm.attach_current_thread().map_err(|_| ())?;
        let result = match call {
            Call::PushCleanup => env
                .call_method(self.object.as_obj(), "cleanupPush", "()Z", &[])
                .and_then(|v| v.z())
                .map(|ok| ok.then_some(None)),
            Call::Storage(slot, version, legacy, complete) => {
                let slot = env.new_string(slot).map_err(|_| ())?;
                let version = env.new_string(version).map_err(|_| ())?;
                env.call_method(
                    self.object.as_obj(),
                    "prepareNativeStorage",
                    "(Ljava/lang/String;Ljava/lang/String;ZZ)Z",
                    &[
                        JValue::Object(&slot),
                        JValue::Object(&version),
                        JValue::Bool(legacy.into()),
                        JValue::Bool(complete.into()),
                    ],
                )
                .and_then(|v| v.z())
                .map(|ok| ok.then_some(None))
            }
            Call::StorageAck => env
                .call_method(self.object.as_obj(), "acknowledgeNativeStorage", "()Z", &[])
                .and_then(|v| v.z())
                .map(|ok| ok.then_some(None)),
            Call::Revoke(epoch) => env
                .call_method(
                    self.object.as_obj(),
                    "prepareRevocation",
                    "(J)Z",
                    &[JValue::Long(epoch.try_into().map_err(|_| ())?)],
                )
                .and_then(|v| v.z())
                .map(|ok| ok.then_some(None)),
            Call::Stop(force) => env
                .call_method(
                    self.object.as_obj(),
                    "stopVpn",
                    "(Z)Z",
                    &[JValue::Bool(force.into())],
                )
                .and_then(|v| v.z())
                .map(|ok| ok.then_some(None)),
            Call::StableStopWindow(budget) => env
                .call_method(
                    self.object.as_obj(),
                    "stableStopWindow",
                    "(J)Z",
                    &[JValue::Long(budget.as_millis().try_into().map_err(|_| ())?)],
                )
                .and_then(|v| v.z())
                .map(|ok| ok.then_some(None)),
            Call::Relaunch(runtime_pid) => env
                .call_method(
                    self.object.as_obj(),
                    "relaunchRuntime",
                    "(I)Z",
                    &[JValue::Int(runtime_pid.try_into().map_err(|_| ())?)],
                )
                .and_then(|v| v.z())
                .map(|ok| ok.then_some(None)),
            Call::ReleaseOwnerReload(runtime_pid, success) => env
                .call_method(
                    self.object.as_obj(),
                    "releaseRuntimeOwnerReload",
                    "(IZ)Z",
                    &[
                        JValue::Int(runtime_pid.try_into().map_err(|_| ())?),
                        JValue::Bool(success.into()),
                    ],
                )
                .and_then(|v| v.z())
                .map(|ok| ok.then_some(None)),
            Call::ConfirmRuntimeSwitch(runtime_pid, deadline) => {
                let timeout_ms = deadline
                    .saturating_duration_since(tokio::time::Instant::now())
                    .as_millis()
                    .try_into()
                    .map_err(|_| ())?;
                env.call_method(
                    self.object.as_obj(),
                    "confirmRuntimeSwitch",
                    "(IJ)Z",
                    &[
                        JValue::Int(runtime_pid.try_into().map_err(|_| ())?),
                        JValue::Long(timeout_ms),
                    ],
                )
                .and_then(|v| v.z())
                .map(|ok| ok.then_some(None))
            }
            Call::DelayedRuntimeSwitchFailed(runtime_pid) => env
                .call_method(
                    self.object.as_obj(),
                    "delayedRuntimeSwitchFailed",
                    "(I)Z",
                    &[JValue::Int(runtime_pid.try_into().map_err(|_| ())?)],
                )
                .and_then(|v| v.z())
                .map(|ok| ok.then_some(None)),
            Call::Background(action, request) => {
                let action = env.new_string(action).map_err(|_| ())?;
                let request = env.new_string(request).map_err(|_| ())?;
                let reply = env
                    .call_method(
                        self.object.as_obj(),
                        "background",
                        "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;",
                        &[JValue::Object(&action), JValue::Object(&request)],
                    )
                    .and_then(|v| v.l());
                match reply {
                    Ok(value) => string(&mut env, JString::from(value))
                        .map(|v| Some(Some(v)))
                        .map_err(|_| jni::errors::Error::NullPtr("native response")),
                    Err(error) => Err(error),
                }
            }
        };
        if result.is_err() {
            let _ = env.exception_clear();
        }
        result.map_err(|_| ())?.ok_or(())
    }
}
#[derive(Clone)]
struct Native(Arc<Callbacks>);
impl nelomai_client_container::host::NativeRuntimeStorage for Native {
    fn prepare(
        &self,
        slot: nelomai_contracts::RuntimeSlot,
        version: &str,
        legacy: bool,
        complete: bool,
    ) -> Result<(), BrokerError> {
        let slot = match slot {
            nelomai_contracts::RuntimeSlot::Latest => "latest",
            nelomai_contracts::RuntimeSlot::Stable => "stable",
        };
        self.0
            .call(Call::Storage(slot.into(), version.into(), legacy, complete))
            .map(|_| ())
            .map_err(|_| BrokerError::RecoveryRequired)
    }
    fn acknowledge(&self) -> Result<(), BrokerError> {
        self.0
            .call(Call::StorageAck)
            .map(|_| ())
            .map_err(|_| BrokerError::RecoveryRequired)
    }
}
#[async_trait::async_trait]
impl nelomai_client_updater::AndroidApkInstaller for Native {
    async fn validate_apk(
        &self,
        path: &std::path::Path,
        version: &str,
        signer: &str,
    ) -> Result<(), nelomai_client_updater::UpdateBackendError> {
        let callback = self.0.clone();
        let path = path.to_string_lossy().into_owned();
        let version = version.to_owned();
        let signer = signer.to_owned();
        match tokio::task::spawn_blocking(move || {
            callback.apk("validateApk", &path, &version, &signer)
        })
        .await
        {
            Ok(Ok(true)) => Ok(()),
            _ => Err(nelomai_client_updater::UpdateBackendError::new(
                "apk_validation_failed",
            )),
        }
    }
    async fn install_apk(
        &self,
        path: &std::path::Path,
        version: &str,
        signer: &str,
    ) -> Result<bool, nelomai_client_updater::UpdateBackendError> {
        // Preserve false (user cancellation) separately from a JNI/opening error.
        let callback = self.0.clone();
        let path = path.to_string_lossy().into_owned();
        let version = version.to_owned();
        let signer = signer.to_owned();
        tokio::task::spawn_blocking(move || callback.apk("installApk", &path, &version, &signer))
            .await
            .map_err(|_| {
                nelomai_client_updater::UpdateBackendError::new("apk_installer_unavailable")
            })?
            .map_err(|_| {
                nelomai_client_updater::UpdateBackendError::new("apk_installer_unavailable")
            })
    }
}
impl Native {
    async fn call(&self, call: Call) -> Result<Option<String>, BrokerError> {
        let callback = self.0.clone();
        // Rust timeout cancels the waiter, not an executing JNI callback.
        // Each gate survives timeout of its Rust waiter. Stop and
        // revocation have independent budgets and can still run together.
        let in_flight = match &call {
            Call::Stop(_) => Some(callback.stop_gate.clone().lock_owned().await),
            Call::Revoke(_) => Some(callback.revoke_gate.clone().lock_owned().await),
            _ => None,
        };
        tokio::task::spawn_blocking(move || {
            let _in_flight = in_flight;
            callback.call(call)
        })
        .await
        .map_err(|_| BrokerError::RecoveryRequired)?
        .map_err(|_| BrokerError::RecoveryRequired)
    }
}
#[async_trait::async_trait]
impl ShutdownConsent for Native {
    async fn confirm(
        &self,
        action: ShutdownAction,
        runtime_pid: Option<u32>,
        deadline: Option<tokio::time::Instant>,
    ) -> bool {
        let (ShutdownAction::RuntimeSwitch, Some(runtime_pid), Some(deadline)) =
            (action, runtime_pid, deadline)
        else {
            return false;
        };
        self.call(Call::ConfirmRuntimeSwitch(runtime_pid, deadline))
            .await
            .is_ok()
    }

    fn delayed_runtime_switch_failed(&self, runtime_pid: u32) {
        // Enqueue on Android's main thread before releasing this attempt's gate.
        let _ = self.0.call(Call::DelayedRuntimeSwitchFailed(runtime_pid));
    }
}
#[async_trait::async_trait]
impl LocalAuthStop for Native {
    async fn stop_local(&self) -> Result<(), BrokerError> {
        // Password Login performs this stop before issuing new credentials.
        // Wait for any previously dispatched revocation to finish first.
        drop(self.0.revoke_gate.lock().await);
        self.call(Call::Stop(false)).await.map(|_| ())
    }
    async fn stop_local_until(&self, deadline: tokio::time::Instant) -> Result<(), BrokerError> {
        // Logout has already fenced auth and drives stop/revocation in parallel.
        tokio::time::timeout_at(deadline, self.call(Call::Stop(false)))
            .await
            .map_err(|_| BrokerError::Timeout)?
            .map(|_| ())
    }
    async fn prepare_revocation(&self, epoch: u64) -> Result<(), BrokerError> {
        self.call(Call::Revoke(epoch)).await.map(|_| ())
    }
}
#[async_trait::async_trait]
impl RuntimeForceStop for Native {
    fn stable_stop_window(&self, budget: Duration) {
        // Publish before the V1 frame, and clear even if its waiter is dropped.
        let _ = self.0.call(Call::StableStopWindow(budget));
    }

    async fn force_stop(&self, _: &str) -> Result<(), BrokerError> {
        self.call(Call::Stop(true)).await.map(|_| ())
    }
}
#[async_trait::async_trait]
impl nelomai_client_container::host::NativeRuntimeRelaunch for Native {
    async fn relaunch_runtime(&self, runtime_pid: u32) -> Result<(), BrokerError> {
        self.call(Call::Relaunch(runtime_pid)).await.map(|_| ())
    }
    async fn release_owner_reload(
        &self,
        runtime_pid: u32,
        success: bool,
    ) -> Result<(), BrokerError> {
        self.call(Call::ReleaseOwnerReload(runtime_pid, success))
            .await
            .map(|_| ())
    }
}
#[async_trait::async_trait]
impl PrivateBackgroundDispatcher for Native {
    async fn stop_report_attachment(
        &self,
        _: &nelomai_client_api::DiagnosticUploadRequest,
    ) -> Option<String> {
        let callbacks = self.0.clone();
        tokio::task::spawn_blocking(move || {
            let mut env = callbacks.vm.attach_current_thread().ok()?;
            let result = env
                .call_method(callbacks.object.as_obj(), "automaticLogcat", "()[B", &[])
                .and_then(|v| v.l())
                .and_then(|v| env.convert_byte_array(jni::objects::JByteArray::from(v)));
            if result.is_err() {
                let _ = env.exception_clear();
            }
            String::from_utf8(result.ok()?)
                .ok()
                .filter(|s| !s.is_empty())
        })
        .await
        .ok()
        .flatten()
    }

    async fn cleanup_push(&self) -> Result<(), BrokerError> {
        self.call(Call::PushCleanup).await.map(|_| ())
    }
    async fn prepare_revocation(&self, epoch: u64) -> Result<(), BrokerError> {
        self.call(Call::Revoke(epoch)).await.map(|_| ())
    }
    async fn prepare_stable_reentry(
        &self,
        request: NativeAuthRequest,
    ) -> Result<(), NativeAuthFailure> {
        let operation = request
            .operation_json()
            .map_err(|_| NativeAuthFailure::NotIssued)?;
        let payload = serde_json::json!({
            "owner_operation": operation,
            "install_secret": request.install_secret,
            "access_token": request.access.access_token(),
            "device_id": request.ticket.device_id,
        })
        .to_string();
        match crate::native_reply::decode_background_reply(
            self.call(Call::Background("prepare_stable_reentry".into(), payload))
                .await
                .map_err(|_| ()),
        )? {
            None => Ok(()),
            Some(_) => Err(NativeAuthFailure::OutcomeUnknown),
        }
    }

    async fn dispatch(
        &self,
        request: NativeAuthRequest,
        action: BackgroundAction,
    ) -> Result<Option<nelomai_client_api::TokenResponse>, NativeAuthFailure> {
        self.dispatch_background(request, action, None).await
    }

    async fn start_route(&self) -> Option<NonZeroU64> {
        let callbacks = self.0.clone();
        tokio::task::spawn_blocking(move || callbacks.provision_route())
            .await
            .ok()
            .flatten()
    }

    async fn read_start_bootstrap(
        &self,
        access: &nelomai_client_api::AccessSnapshot,
        deadline: tokio::time::Instant,
    ) -> Option<nelomai_contracts::Bootstrap> {
        self.0
            .bootstrap
            .fetch(access, deadline, None, || self.start_route())
            .await
            .ok()
    }

    async fn dispatch_observed_provision(
        &self,
        request: NativeAuthRequest,
        observed: Option<nelomai_contracts::ConnectionIntentCapability>,
    ) -> Result<Option<nelomai_client_api::TokenResponse>, NativeAuthFailure> {
        self.dispatch_background(request, BackgroundAction::Provision, Some(observed))
            .await
    }
}

impl Native {
    async fn dispatch_background(
        &self,
        request: NativeAuthRequest,
        action: BackgroundAction,
        observed: Option<Option<nelomai_contracts::ConnectionIntentCapability>>,
    ) -> Result<Option<nelomai_client_api::TokenResponse>, NativeAuthFailure> {
        let operation = request
            .operation_json()
            .map_err(|_| NativeAuthFailure::NotIssued)?;
        let capability = if matches!(action, BackgroundAction::Provision) {
            let capability = if let Some(value) = observed {
                value
            } else {
                // Owner-owned authenticated observation; the child cannot supply a
                // stale capability or another device's bootstrap to the native owner.
                let now_ms = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_err(|_| NativeAuthFailure::NotIssued)?
                    .as_millis()
                    .try_into()
                    .map_err(|_| NativeAuthFailure::NotIssued)?;
                let remaining =
                    Duration::from_millis(request.expires_at_unix_ms.saturating_sub(now_ms))
                        .min(Duration::from_secs(10));
                let deadline = tokio::time::Instant::now()
                    + remaining.saturating_sub(OWNER_BOOTSTRAP_REPLY_MARGIN);
                let bootstrap = self
                    .0
                    .bootstrap
                    .fetch(
                        &request.access,
                        deadline,
                        OWNER_BOOTSTRAP_HEDGE_DELAY,
                        || self.start_route(),
                    )
                    .await?;
                if Some(bootstrap.device.id.as_str()) != request.ticket.device_id.as_deref() {
                    return Err(NativeAuthFailure::NotIssued);
                }
                bootstrap.capabilities
            };
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|_| NativeAuthFailure::NotIssued)?
                .as_secs() as i64;
            let value = capability.as_ref();
            let enabled = value.is_some_and(|v| v.is_recovery_enabled_at(now));
            let revision = value.filter(|v| v.revision > 0).map_or(0, |v| v.revision);
            let expiry = if enabled {
                value.and_then(|v| v.expires_at_unix()).unwrap_or(1)
            } else {
                1
            };
            let expires_at = if enabled {
                value
                    .map(|v| v.expires_at.as_str())
                    .unwrap_or("1970-01-01T00:00:01Z")
            } else {
                "1970-01-01T00:00:01Z"
            };
            serde_json::json!({"revision":revision,"enabled":enabled,"expires_at_unix":expiry,"expires_at":expires_at,
                "dns46_dot": value.and_then(|v| v.dns46_dot.as_ref())})
        } else {
            serde_json::Value::Null
        };
        let action = match action {
            BackgroundAction::Provision => "provision",
            BackgroundAction::Recover => "recover",
            BackgroundAction::Status => "status",
            BackgroundAction::ReadStartBootstrap | BackgroundAction::ProvisionStart { .. } => {
                return Err(NativeAuthFailure::NotIssued)
            }
        };
        let payload = serde_json::json!({"owner_operation":operation, "install_secret":request.install_secret,
            "access_token":request.access.access_token(), "device_id":request.ticket.device_id,
            "identity":request.access.identity(), "expires_at_unix_ms":request.expires_at_unix_ms,"capability":capability}).to_string();
        crate::native_reply::decode_background_reply(
            self.call(Call::Background(action.into(), payload))
                .await
                .map_err(|_| ()),
        )
    }
}

#[no_mangle]
pub extern "system" fn Java_ru_nelomai_client_RuntimeNativeHost_nativeOpen(
    mut env: JNIEnv,
    _: JObject,
    context: JObject,
    data: JString,
    resources: JString,
    callbacks: JObject,
) -> jlong {
    let result = (|| -> Result<i64, ()> {
        let data = PathBuf::from(string(&mut env, data)?);
        let resources = PathBuf::from(string(&mut env, resources)?);
        let context = env.new_global_ref(context).map_err(|_| ())?;
        let vm = Arc::new(env.get_java_vm().map_err(|_| ())?);
        let native = Arc::new(Native(Arc::new(Callbacks {
            vm: vm.clone(),
            object: env.new_global_ref(callbacks).map_err(|_| ())?,
            stop_gate: Arc::new(tokio::sync::Mutex::new(())),
            revoke_gate: Arc::new(tokio::sync::Mutex::new(())),
            bootstrap: OwnerBootstrap::new("https://nelomai.ru".into()),
        })));
        let cache = env
            .call_method(context.as_obj(), "getCacheDir", "()Ljava/io/File;", &[])
            .and_then(|v| v.l())
            .map_err(|_| ())?;
        let cache = env
            .call_method(cache, "getAbsolutePath", "()Ljava/lang/String;", &[])
            .and_then(|v| v.l())
            .map_err(|_| ())?;
        let cache = PathBuf::from(string(&mut env, JString::from(cache))?).join("updates");
        let updater = Arc::new(
            nelomai_client_updater::AndroidUpdateBackend::new(
                cache,
                env!("CARGO_PKG_VERSION").into(),
                native.clone(),
            )
            .map_err(|_| ())?,
        );
        let key = option_env!("NELOMAI_RELEASE_MANIFEST_PUBLIC_KEY_B64")
            .map(|v| base64::engine::general_purpose::STANDARD.decode(v))
            .transpose()
            .map_err(|_| ())?;
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .worker_threads(2)
            .build()
            .map_err(|_| ())?;
        let owner = runtime.block_on(async {
            let owner = CommonHost::open(
                &data,
                &resources,
                key.as_deref(),
                "android",
                "aarch64",
                || {
                    CONTEXT.get_or_init(|| {
                        // Verified host factory is the first permitted Keystore init.
                        unsafe {
                            ndk_context::initialize_android_context(
                                vm.get_java_vm_pointer() as _,
                                context.as_obj().as_raw() as _,
                            );
                        }
                        context
                    });
                    SystemRecordFactory::new("primary", None)
                },
                ClientApi::new("https://nelomai.ru").map_err(|_| ())?,
                RuntimeClientProfile {
                    platform: nelomai_contracts::Platform::Android,
                    platform_version: None,
                    architecture: "aarch64".into(),
                },
                HostNativePorts {
                    stop: native.clone(),
                    force: native.clone(),
                    background: native.clone(),
                    updater: Some(updater),
                    storage: Some(native.clone()),
                    relaunch: Some(native.clone()),
                },
            )
            .map_err(|_| ())?;
            owner.set_shutdown_consent(native).map_err(|_| ())?;
            Ok::<_, ()>(owner)
        })?;
        let id = NEXT_HOST.fetch_add(1, Ordering::Relaxed);
        if id <= 0 {
            return Err(());
        }
        hosts()
            .lock()
            .map_err(|_| ())?
            .insert(id, Arc::new(OwnerEntry::new(Host { owner, runtime })));
        Ok(id)
    })();
    match result {
        Ok(id) => id,
        Err(_) => {
            failure(&mut env);
            0
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_ru_nelomai_client_RuntimeNativeHost_nativeSelection(
    mut env: JNIEnv,
    _: JObject,
    id: jlong,
) -> jstring {
    let result = (|| -> Result<_, ()> {
        let host = host(id)?;
        let (selection, authorization) = host
            .runtime
            .block_on(host.owner.android_selection())
            .map_err(|_| ())?;
        let mut selection = serde_json::to_value(selection).map_err(|_| ())?;
        selection["vpn_authorization"] = serde_json::to_value(authorization).map_err(|_| ())?;
        let json = serde_json::to_string(&selection).map_err(|_| ())?;
        env.new_string(json).map(|s| s.into_raw()).map_err(|_| ())
    })();
    match result {
        Ok(value) => value,
        Err(_) => {
            failure(&mut env);
            std::ptr::null_mut()
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_ru_nelomai_client_RuntimeNativeHost_nativeRuntimeDisconnected(
    _: JNIEnv,
    _: JObject,
    id: jlong,
) -> jboolean {
    host(id)
        .is_ok_and(|host| host.owner.android_runtime_disconnected())
        .into()
}

#[no_mangle]
pub extern "system" fn Java_ru_nelomai_client_RuntimeNativeHost_nativeUpdateUiForeground(
    _: JNIEnv,
    _: JObject,
    id: jlong,
) -> jboolean {
    host(id)
        .is_ok_and(|host| host.owner.update_ui_foreground())
        .into()
}

#[no_mangle]
pub extern "system" fn Java_ru_nelomai_client_RuntimeNativeHost_nativeAttach(
    mut env: JNIEnv,
    _: JObject,
    id: jlong,
    fd: jint,
    pid: jint,
    uid: jint,
    request: JString,
) -> jstring {
    // Own immediately, including every rejected identity or serialization path.
    let descriptor = (fd >= 0).then(|| unsafe { OwnedFd::from_raw_fd(fd) });
    let result = (|| -> Result<_, ()> {
        let descriptor = descriptor.ok_or(())?;
        let request: RuntimeAttachRequest =
            serde_json::from_str(&string(&mut env, request)?).map_err(|_| ())?;
        let host = host(id)?;
        let stream = std::os::unix::net::UnixStream::from(descriptor);
        stream.set_nonblocking(true).map_err(|_| ())?;
        let bootstrap = host.runtime.block_on(async {
            let stream = tokio::net::UnixStream::from_std(stream).map_err(|_| ())?;
            host.owner
                .attach_android(
                    stream,
                    pid.try_into().map_err(|_| ())?,
                    uid.try_into().map_err(|_| ())?,
                    unsafe { libc::getuid() },
                    &request,
                )
                .await
                .map_err(|_| ())
        })?;
        env.new_string(serde_json::to_string(&bootstrap).map_err(|_| ())?)
            .map(|s| s.into_raw())
            .map_err(|_| ())
    })();
    match result {
        Ok(value) => value,
        Err(_) => {
            failure(&mut env);
            std::ptr::null_mut()
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_ru_nelomai_client_RuntimeNativeHost_nativeClose(
    env: JNIEnv,
    _: JObject,
    id: jlong,
    late_ack: JObject,
) -> jboolean {
    let callback = env
        .get_java_vm()
        .and_then(|vm| env.new_global_ref(late_ack).map(|ack| (vm, ack)));
    let removed = hosts()
        .lock()
        .ok()
        .and_then(|mut registry| registry.remove(&id));
    let Some(host) = removed else {
        return 0;
    };
    // Closing fences calls that already obtained the registry entry, waits for
    // every active lease, and ACKs only after CommonHost/runtime destruction.
    host.close_with_late_ack(Duration::from_secs(2), move || {
        if let Ok((vm, ack)) = callback {
            if let Ok(mut env) = vm.attach_current_thread() {
                if env.call_method(ack.as_obj(), "run", "()V", &[]).is_err() {
                    let _ = env.exception_clear();
                }
            }
        }
    })
    .into()
}
