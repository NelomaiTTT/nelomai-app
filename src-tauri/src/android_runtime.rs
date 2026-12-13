//! One-shot admitted Android child endpoint, received before Tauri starts.
use jni::{
    objects::{GlobalRef, JClass, JObject, JString, JValue},
    sys::{jboolean, jint},
    JNIEnv, JavaVM,
};
use nelomai_client_container::host::RuntimeBootstrapV1;
use std::{
    num::NonZeroU64,
    os::fd::{FromRawFd, OwnedFd},
    sync::{LazyLock, Mutex, OnceLock},
};
use tokio::sync::watch;

static BOOTSTRAP: OnceLock<Mutex<Option<(OwnedFd, RuntimeBootstrapV1, u32)>>> = OnceLock::new();
static START_NETWORK_ENTRYPOINT: OnceLock<(JavaVM, GlobalRef)> = OnceLock::new();
pub(crate) static START_NETWORK_CHANGES: LazyLock<watch::Sender<()>> =
    LazyLock::new(|| watch::channel(()).0);
pub(crate) static START_NETWORK_AVAILABLE: LazyLock<watch::Sender<()>> =
    LazyLock::new(|| watch::channel(()).0);

pub(crate) fn current_start_network_route() -> Option<NonZeroU64> {
    route_identity("currentStartNetworkRoute")
}

pub(crate) fn current_start_probe_route() -> Option<NonZeroU64> {
    route_identity("currentStartProbeRoute")
}

fn route_identity(method: &str) -> Option<NonZeroU64> {
    let (vm, runtime) = START_NETWORK_ENTRYPOINT.get()?;
    let mut env = vm.attach_current_thread().ok()?;
    let route = env
        .call_method(runtime.as_obj(), method, "()J", &[])
        .and_then(|value| value.j());
    if route.is_err() {
        let _ = env.exception_clear();
    }
    NonZeroU64::new(route.ok()? as u64)
}

/// Read through the container class loader and its collector's rotation lock.
/// Diagnostics are optional: JNI failures must not prevent the existing report.
pub fn logcat_snapshot() -> Option<String> {
    let context = ndk_context::android_context();
    let vm = unsafe { JavaVM::from_raw(context.vm().cast()) }.ok()?;
    let mut env = vm.attach_current_thread().ok()?;
    let result = env.with_local_frame(16, |env| -> jni::errors::Result<String> {
        let context = unsafe { JObject::from_raw(context.context().cast()) };
        let loader = env
            .call_method(&context, "getClassLoader", "()Ljava/lang/ClassLoader;", &[])?
            .l()?;
        let name = env.new_string("ru.nelomai.runtime.v1.PersistentLogcat")?;
        let class = env
            .call_method(
                loader,
                "loadClass",
                "(Ljava/lang/String;)Ljava/lang/Class;",
                &[JValue::Object(&name)],
            )?
            .l()?;
        let files = env
            .call_method(&context, "getNoBackupFilesDir", "()Ljava/io/File;", &[])?
            .l()?;
        let path = env
            .call_method(files, "getAbsolutePath", "()Ljava/lang/String;", &[])?
            .l()?;
        let snapshot = env
            .call_static_method(
                JClass::from(class),
                "manualSnapshot",
                "(Ljava/lang/String;)Ljava/lang/String;",
                &[JValue::Object(&path)],
            )?
            .l()?;
        let text: String = env.get_string(&JString::from(snapshot))?.into();
        Ok(text)
    });
    if result.is_err() {
        let _ = env.exception_clear();
    }
    result
        .ok()
        .filter(|text| !text.is_empty() && text.len() <= 2 * 1024 * 1024)
}

pub fn take_bootstrap() -> std::io::Result<(OwnedFd, RuntimeBootstrapV1, u32)> {
    BOOTSTRAP
        .get()
        .ok_or_else(blocked)?
        .lock()
        .map_err(|_| blocked())?
        .take()
        .ok_or_else(blocked)
}
fn blocked() -> std::io::Error {
    std::io::Error::other("runtime_startup_blocked: Android owner admission is required")
}

fn attach(mut env: JNIEnv, runtime: JObject, fd: jint, bootstrap: JString, update_protocol: u32) {
    let descriptor = (fd >= 0).then(|| unsafe { OwnedFd::from_raw_fd(fd) });
    let result = (|| -> Result<(), ()> {
        let descriptor = descriptor.ok_or(())?;
        let value: String = env.get_string(&bootstrap).map_err(|_| ())?.into();
        if value.len() > 65536 {
            return Err(());
        }
        let bootstrap: RuntimeBootstrapV1 = serde_json::from_str(&value).map_err(|_| ())?;
        bootstrap
            .target
            .identity(bootstrap.session_generation)
            .map_err(|_| ())?;
        BOOTSTRAP
            .set(Mutex::new(Some((descriptor, bootstrap, update_protocol))))
            .map_err(|_| ())
    })();
    if result.is_err() {
        let _ = env.throw_new(
            "java/lang/IllegalStateException",
            "runtime_admission_rejected",
        );
    } else {
        // Keep the admitted object so both Latest and relocated Stable resolve
        // their own optional observer method even from a native worker.
        match env
            .get_java_vm()
            .and_then(|vm| env.new_global_ref(runtime).map(|runtime| (vm, runtime)))
        {
            Ok(entrypoint) => {
                let _ = START_NETWORK_ENTRYPOINT.set(entrypoint);
            }
            Err(_) => {
                let _ = env.exception_clear();
            }
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_ru_nelomai_client_RuntimeEntrypoint_attach(
    env: JNIEnv,
    runtime: JObject,
    fd: jint,
    bootstrap: JString,
) {
    attach(env, runtime, fd, bootstrap, 1)
}

#[no_mangle]
pub extern "system" fn Java_ru_nelomai_client_RuntimeEntrypoint_attachWithUpdates(
    env: JNIEnv,
    runtime: JObject,
    fd: jint,
    bootstrap: JString,
    protocol: jint,
) {
    attach(
        env,
        runtime,
        fd,
        bootstrap,
        if protocol == 2 { 2 } else { 1 },
    )
}

#[no_mangle]
pub extern "system" fn Java_ru_nelomai_client_RuntimeEntrypoint_updateUi(
    mut env: JNIEnv,
    _: JObject,
    foreground: jboolean,
    new_user_launch: jboolean,
    session: JString,
    reason: jint,
) {
    let session = if session.is_null() {
        None
    } else {
        match env.get_string(&session) {
            Ok(value) => Some(String::from(value)),
            Err(_) => return,
        }
    };
    if session.as_ref().is_some_and(|value| value.len() > 64) || !(0..=2).contains(&reason) {
        return;
    }
    crate::android_update_ui::submit(crate::android_update_ui::UiUpdate {
        foreground: foreground != 0,
        new_user_launch: new_user_launch != 0,
        launch_session_id: session,
        reason: reason as u8,
    });
}

#[no_mangle]
pub extern "system" fn Java_ru_nelomai_client_RuntimeEntrypoint_reportStartNetworkChange(
    _: JNIEnv,
    _: JObject,
) {
    START_NETWORK_CHANGES.send_replace(());
}

#[no_mangle]
pub extern "system" fn Java_ru_nelomai_client_RuntimeEntrypoint_reportStartNetworkUsable(
    _: JNIEnv,
    _: JObject,
) {
    START_NETWORK_AVAILABLE.send_replace(());
}

// Stable build generation emits only its namespaced export, never both slots.
#[no_mangle]
pub extern "C" fn nelomai_runtime_v1() -> u32 {
    1
}
