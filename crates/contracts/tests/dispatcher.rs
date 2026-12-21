use ed25519_dalek::{Signer, SigningKey};
use nelomai_contracts::dispatcher::*;
use nelomai_contracts::CONTAINER_MANIFEST_SIGNATURE_DOMAIN;
use serde_json::json;
use std::{fs, io, path::Path};
use tempfile::TempDir;

fn fixture() -> (TempDir, SigningKey) {
    let dir = tempfile::tempdir().unwrap();
    let key = SigningKey::from_bytes(&[81; 32]);
    let engine = dir
        .path()
        .join("engines/latest/0.2.16/nelomai-unix-service");
    fs::create_dir_all(engine.parent().unwrap()).unwrap();
    fs::write(engine, b"synthetic engine").unwrap();
    let bytes = serde_json::to_vec(&json!({
        "format_version":1,"container_version":"0.2.16","release_set_id":"test-0.2.16",
        "minimum_runtime_contract":1,"maximum_runtime_contract":1,
        "slots":[{"slot":"latest","manifest":{
            "format_version":1,"runtime_version":"0.2.16",
            "source_commit":"0123456789abcdef0123456789abcdef01234567",
            "platform":"macos","architecture":"aarch64","contract_version":1,
            "files":[{"path":"nelomai-unix-service","size_bytes":16,
                "sha256":digest(b"synthetic engine"),"role":"executable"}]
        }}]
    }))
    .unwrap();
    let mut message = CONTAINER_MANIFEST_SIGNATURE_DOMAIN.to_vec();
    message.extend(&bytes);
    fs::write(dir.path().join(MANIFEST_NAME), &bytes).unwrap();
    fs::write(
        dir.path().join(SIGNATURE_NAME),
        key.sign(&message).to_bytes(),
    )
    .unwrap();
    (dir, key)
}

#[test]
fn dispatcher_wire_rejects_paths_unknown_methods_and_oversize() {
    for value in [
        json!({"contract_version":1,"command":"version","executable":"/tmp/evil"}),
        json!({"contract_version":1,"command":"rebind_udp"}),
        json!({"contract_version":9,"command":"status"}),
    ] {
        assert!(decode_request(&encode_frame(&value).unwrap()).is_err());
    }
    assert!(decode_request(&vec![0; MAX_DISPATCHER_FRAME + 5]).is_err());
    assert!(decode_request(
        &encode_frame(&json!({"contract_version":1,"command":"version"})).unwrap()
    )
    .is_ok());
}

#[test]
fn installer_rejects_bad_signature_and_hash_without_publishing() {
    for signature_failure in [true, false] {
        let (source, key) = fixture();
        let target = tempfile::tempdir().unwrap();
        if signature_failure {
            fs::write(source.path().join(SIGNATURE_NAME), [0; 64]).unwrap();
        } else {
            fs::write(
                source
                    .path()
                    .join("engines/latest/0.2.16/nelomai-unix-service"),
                b"tampered",
            )
            .unwrap();
        }
        let installer = Installation::for_owner(
            target.path(),
            key.verifying_key().to_bytes(),
            "macos",
            "aarch64",
            current_owner(),
        );
        assert!(installer
            .install(
                source.path(),
                &std::env::current_exe().unwrap(),
                "501",
                &RealInstallIo
            )
            .is_err());
        assert!(!target.path().join(POINTER_NAME).exists());
    }
}

struct FailingIo {
    copy: bool,
}

#[test]
fn invalid_source_bytes_are_rejected_before_effectful_platform_copy_hooks() {
    struct Observe(std::cell::Cell<usize>);
    impl InstallIo for Observe {
        fn copy(&self, from: &Path, to: &Path) -> io::Result<()> {
            self.0.set(self.0.get() + 1);
            RealInstallIo.copy(from, to)
        }
        fn publish(&self, from: &Path, to: &Path) -> io::Result<()> {
            RealInstallIo.publish(from, to)
        }
    }
    let (source, key) = fixture();
    fs::write(
        source
            .path()
            .join("engines/latest/0.2.16/nelomai-unix-service"),
        b"tampered",
    )
    .unwrap();
    let target = tempfile::tempdir().unwrap();
    let installer = Installation::for_owner(
        target.path(),
        key.verifying_key().to_bytes(),
        "macos",
        "aarch64",
        current_owner(),
    );
    let calls = Observe(std::cell::Cell::new(0));
    assert!(installer
        .install(
            source.path(),
            &std::env::current_exe().unwrap(),
            "501",
            &calls
        )
        .is_err());
    assert_eq!(
        calls.0.get(),
        0,
        "invalid payload must not trigger exclusion/copy side effects"
    );
}

struct FailedDurability;
impl InstallIo for FailedDurability {
    fn copy(&self, from: &Path, to: &Path) -> io::Result<()> {
        RealInstallIo.copy(from, to)
    }
    fn publish(&self, from: &Path, to: &Path) -> io::Result<()> {
        RealInstallIo.publish(from, to)?;
        Err(io::Error::other("injected post-rename durability failure"))
    }
}

#[test]
fn pointer_failure_after_rename_restores_the_previous_generation() {
    let (source, key) = fixture();
    let target = tempfile::tempdir().unwrap();
    let installation = Installation::for_owner(
        target.path(),
        key.verifying_key().to_bytes(),
        "macos",
        "aarch64",
        current_owner(),
    );
    let broker = std::env::current_exe().unwrap();
    installation
        .install(source.path(), &broker, "501", &RealInstallIo)
        .unwrap();
    let before = fs::read(target.path().join(POINTER_NAME)).unwrap();
    assert!(installation
        .install(source.path(), &broker, "501", &FailedDurability)
        .is_err());
    assert_eq!(fs::read(target.path().join(POINTER_NAME)).unwrap(), before);
    assert!(installation.load().unwrap().engine_path().is_file());
}

#[test]
fn failed_platform_activation_restores_verified_previous_pointer_but_cannot_rollback_running_engine(
) {
    let (source, key) = fixture();
    let target = tempfile::tempdir().unwrap();
    let installation = Installation::for_owner(
        target.path(),
        key.verifying_key().to_bytes(),
        "macos",
        "aarch64",
        current_owner(),
    );
    let broker = std::env::current_exe().unwrap();
    installation
        .install(source.path(), &broker, "501", &RealInstallIo)
        .unwrap();
    let old = fs::read_to_string(target.path().join(POINTER_NAME)).unwrap();
    installation
        .install(source.path(), &broker, "501", &RealInstallIo)
        .unwrap();
    let new = fs::read_to_string(target.path().join(POINTER_NAME)).unwrap();
    fs::write(target.path().join(ACTIVE_ENGINE_NAME), b"active").unwrap();
    assert!(installation.rollback_activation(&new, Some(&old)).is_err());
    assert_eq!(
        fs::read_to_string(target.path().join(POINTER_NAME)).unwrap(),
        new
    );
    fs::remove_file(target.path().join(ACTIVE_ENGINE_NAME)).unwrap();
    installation.rollback_activation(&new, Some(&old)).unwrap();
    assert_eq!(
        fs::read_to_string(target.path().join(POINTER_NAME)).unwrap(),
        old
    );
    assert!(installation.load().is_ok());
}
impl InstallIo for FailingIo {
    fn copy(&self, from: &Path, to: &Path) -> io::Result<()> {
        if self.copy {
            Err(io::Error::other("injected copy failure"))
        } else {
            RealInstallIo.copy(from, to)
        }
    }
    fn publish(&self, _from: &Path, _to: &Path) -> io::Result<()> {
        Err(io::Error::other("injected swap failure"))
    }
}

#[test]
fn failed_replacement_and_running_engine_preserve_previous_pointer_and_files() {
    let (source, key) = fixture();
    let target = tempfile::tempdir().unwrap();
    let installer = Installation::for_owner(
        target.path(),
        key.verifying_key().to_bytes(),
        "macos",
        "aarch64",
        current_owner(),
    );
    let broker = std::env::current_exe().unwrap();
    installer
        .install(source.path(), &broker, "501", &RealInstallIo)
        .unwrap();
    let old = fs::read(target.path().join(POINTER_NAME)).unwrap();
    for copy in [true, false] {
        assert!(installer
            .install(source.path(), &broker, "501", &FailingIo { copy })
            .is_err());
        assert_eq!(fs::read(target.path().join(POINTER_NAME)).unwrap(), old);
        assert!(installer.load().unwrap().engine_path().is_file());
    }
    fs::write(target.path().join(ACTIVE_ENGINE_NAME), b"active").unwrap();
    assert!(installer
        .install(source.path(), &broker, "501", &RealInstallIo)
        .is_err());
    assert_eq!(fs::read(target.path().join(POINTER_NAME)).unwrap(), old);
}

#[test]
fn layout_rejects_symlinked_engine_and_mismatched_identity() {
    let (source, key) = fixture();
    let target = tempfile::tempdir().unwrap();
    let installer = Installation::for_owner(
        target.path(),
        key.verifying_key().to_bytes(),
        "macos",
        "aarch64",
        current_owner(),
    );
    installer
        .install(
            source.path(),
            &std::env::current_exe().unwrap(),
            "501",
            &RealInstallIo,
        )
        .unwrap();
    let layout = installer.load().unwrap();
    let mut wrong = layout.identity.clone();
    wrong.runtime_version = "0.2.15".into();
    assert!(layout.authorize(&wrong).is_err());
    wrong = layout.identity.clone();
    wrong.manifest_sha256 = "0".repeat(64);
    assert!(layout.authorize(&wrong).is_err());
    wrong = layout.identity.clone();
    wrong.slot = nelomai_contracts::RuntimeSlot::Stable;
    assert!(layout.authorize(&wrong).is_err());
    wrong = layout.identity.clone();
    wrong.runtime_contract_version = 2;
    assert!(layout.authorize(&wrong).is_err());
    wrong = layout.identity.clone();
    wrong.container_version = "0.3.0".into();
    assert!(layout.authorize(&wrong).is_err());
    #[cfg(unix)]
    {
        let path = layout.engine_path();
        fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink("/bin/sh", path).unwrap();
        assert!(installer.load().is_err());
    }
}

#[test]
fn mutation_lock_rejects_concurrent_owners() {
    let target = tempfile::tempdir().unwrap();
    let _guard = MutationGuard::acquire(target.path()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(target.path().join("mutation.lock"))
                .unwrap()
                .permissions()
                .mode()
                & 0o077,
            0,
            "unprivileged peers must not open the privileged mutation lock"
        );
    }
    assert!(MutationGuard::acquire(target.path()).is_err());
}

#[test]
fn mutation_lock_verifies_only_the_exact_retained_file_path() {
    let directory = tempfile::tempdir().unwrap();
    let first = directory.path().join("first.lock");
    let second = directory.path().join("second.lock");
    let guard = MutationGuard::at(&first).unwrap();
    let other = MutationGuard::at(&second).unwrap();
    assert!(guard.verify_at(&first).is_ok());
    assert!(guard.verify_at(&second).is_err());
    assert!(other.verify_at(&first).is_err());
    assert!(MutationGuard::at(&first).is_err());
    assert!(
        guard.verify_at(&first).is_ok(),
        "a rejected competing acquisition must not invalidate the owner"
    );
    drop(guard);
    assert!(MutationGuard::at(&first).is_ok());
}

#[test]
fn mutation_lock_cannot_attest_a_same_path_replacement() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("owner.lock");
    let retained = directory.path().join("retained.lock");
    let guard = MutationGuard::at(&path).unwrap();
    fs::rename(&path, &retained).unwrap();
    fs::write(&path, b"").unwrap();
    assert!(guard.verify_at(&path).is_err());
    assert!(guard.verify_at(&retained).is_err());
    assert!(MutationGuard::at(&retained).is_err());
}

#[test]
fn mutation_lock_rejects_hardlink_alias_at_creation_and_attestation() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("owner.lock");
    let alias = directory.path().join("alias.lock");
    let guard = MutationGuard::at(&path).unwrap();
    fs::hard_link(&path, &alias).unwrap();
    assert!(guard.verify_at(&path).is_err());
    assert!(guard.verify_at(&alias).is_err());
    drop(guard);
    assert!(MutationGuard::at(&path).is_err());
    assert!(MutationGuard::at(&alias).is_err());
}

#[cfg(unix)]
#[test]
fn mutation_lock_rejects_symlink_replacement_without_following_target() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("owner.lock");
    let retained = directory.path().join("retained.lock");
    let guard = MutationGuard::at(&path).unwrap();
    fs::rename(&path, &retained).unwrap();
    std::os::unix::fs::symlink(&retained, &path).unwrap();
    assert!(guard.verify_at(&path).is_err());
    assert!(MutationGuard::at(&path).is_err());
}

#[test]
fn mutation_lock_rejects_changed_file_contents_and_missing_path() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("owner.lock");
    let guard = MutationGuard::at(&path).unwrap();
    assert!(guard.verify_at(&path).is_ok());
    // Windows may deny a write into the locked range; that is also safe.
    if fs::write(&path, b"changed outside owner").is_ok() {
        assert!(guard.verify_at(&path).is_err());
    }
    drop(guard);
    let guard = MutationGuard::at(&path).unwrap();
    fs::remove_file(&path).unwrap();
    assert!(guard.verify_at(&path).is_err());
}

#[cfg(unix)]
#[test]
fn mutation_lock_refuses_hardlink_without_changing_target_permissions() {
    use std::os::unix::fs::PermissionsExt;
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("owner.lock");
    let alias = directory.path().join("alias.lock");
    fs::write(&path, b"unrelated").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
    fs::hard_link(&path, &alias).unwrap();
    assert!(MutationGuard::at(&alias).is_err());
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o640
    );
    assert_eq!(fs::read(&path).unwrap(), b"unrelated");
}

#[test]
fn broker_policy_rejects_same_hash_at_another_kernel_path_and_changed_installed_bytes() {
    let directory = tempfile::tempdir().unwrap();
    let broker = directory.path().join("broker");
    let runtime = directory.path().join("runtime");
    fs::write(&broker, b"same executable").unwrap();
    fs::write(&runtime, b"same executable").unwrap();
    let policy = BrokerPolicy {
        owner: "501".into(),
        executable: broker.clone(),
        sha256: digest(b"same executable"),
        manifest_sha256: "a".repeat(64),
    };
    policy.authorize("501", &broker).unwrap();
    assert!(policy.authorize("502", &broker).is_err());
    assert!(policy.authorize("501", &runtime).is_err());
    fs::write(&broker, b"replaced executable").unwrap();
    assert!(policy.authorize("501", &broker).is_err());
}

#[test]
fn broker_authorization_hashes_an_unchanged_file_once_and_rechecks_replacement() {
    let directory = tempfile::tempdir().unwrap();
    let broker = directory.path().join("broker");
    fs::write(&broker, b"signed broker bytes").unwrap();
    let policy = BrokerPolicy {
        owner: "501".into(),
        executable: broker.clone(),
        sha256: digest(b"signed broker bytes"),
        manifest_sha256: "a".repeat(64),
    };
    let mut cache = BrokerAuthorizationCache::default();

    cache.authorize(&policy, "501", &broker).unwrap();
    cache.authorize(&policy, "501", &broker).unwrap();
    assert_eq!(cache.full_digest_count(), 1);

    let mut changed_policy = policy.clone();
    changed_policy.manifest_sha256 = "b".repeat(64);
    cache.authorize(&changed_policy, "501", &broker).unwrap();
    assert_eq!(cache.full_digest_count(), 2);

    let replacement = directory.path().join("replacement");
    fs::write(&replacement, b"malicious replacement").unwrap();
    fs::rename(&replacement, &broker).unwrap();
    assert!(cache.authorize(&policy, "501", &broker).is_err());
    assert_eq!(cache.full_digest_count(), 3);
}

#[test]
fn broker_classifies_identity_digest_and_unavailable_denials() {
    let directory = tempfile::tempdir().unwrap();
    let broker = directory.path().join("broker");
    fs::write(&broker, b"verified").unwrap();
    let policy = BrokerPolicy {
        owner: "501".into(),
        executable: broker.clone(),
        sha256: digest(b"verified"),
        manifest_sha256: "a".repeat(64),
    };
    let mut cache = BrokerAuthorizationCache::default();
    assert!(cache.authorize_classified(&policy, "501", &broker).is_ok());
    for (owner, path, reason) in [
        ("502", broker.as_path(), BrokerDenial::UidMismatch),
        ("501", Path::new("/elsewhere"), BrokerDenial::PathMismatch),
    ] {
        assert_eq!(
            cache
                .authorize_classified(&policy, owner, path)
                .unwrap_err()
                .reason,
            reason
        );
        assert_eq!(
            policy.authorize_classified(owner, path).unwrap_err().reason,
            reason
        );
    }
    fs::write(&broker, b"different length").unwrap();
    assert_eq!(
        cache
            .authorize_classified(&policy, "501", &broker)
            .unwrap_err()
            .reason,
        BrokerDenial::ExecutableDigestMismatch
    );
    fs::remove_file(&broker).unwrap();
    assert_eq!(
        cache
            .authorize_classified(&policy, "501", &broker)
            .unwrap_err()
            .reason,
        BrokerDenial::ExecutableUnavailableOrChanged
    );
}

#[test]
fn inherited_scm_primitive_rejects_paths_and_unknown_operations() {
    for value in [
        serde_json::json!({"engine_primitive":"start_wireguard","executable":"C:/evil.exe"}),
        serde_json::json!({"engine_primitive":"install_arbitrary_service"}),
    ] {
        assert!(serde_json::from_value::<PrimitiveRequest>(value).is_err());
    }
}

#[test]
fn dispatcher_status_and_version_do_not_launch_or_modify_engine_state() {
    let (source, key) = fixture();
    let target = tempfile::tempdir().unwrap();
    let installation = Installation::for_owner(
        target.path(),
        key.verifying_key().to_bytes(),
        "macos",
        "aarch64",
        current_owner(),
    );
    installation
        .install(
            source.path(),
            &std::env::current_exe().unwrap(),
            "501",
            &RealInstallIo,
        )
        .unwrap();
    let mut dispatcher = ProcessDispatcher::new(installation).unwrap();
    let _held_mutation = MutationGuard::acquire(target.path()).unwrap();
    for command in [
        DispatcherRequest::Status {
            contract_version: 1,
        },
        DispatcherRequest::Version {
            contract_version: 1,
        },
    ] {
        let response = dispatcher.handle(command, &mut |_, _| {
            Err(io::Error::other("no platform mutation permitted"))
        });
        assert!(response.ok);
        assert!(!response.running);
        assert_eq!(response.identity.unwrap().runtime_version, "0.2.16");
    }
    assert!(!target.path().join(ACTIVE_ENGINE_NAME).exists());
}

#[cfg(unix)]
#[test]
fn passive_dispatcher_reads_require_owned_cleanup_after_dispatcher_restart() {
    use std::os::unix::fs::PermissionsExt;

    let (source, key) = process_fixture();
    let target = tempfile::tempdir().unwrap();
    let installation = Installation::for_owner(
        target.path(),
        key.verifying_key().to_bytes(),
        "macos",
        "aarch64",
        current_owner(),
    );
    installation
        .install(
            source.path(),
            &std::env::current_exe().unwrap(),
            "501",
            &RealInstallIo,
        )
        .unwrap();
    let identity = installation.load().unwrap().identity;
    let marker = target.path().join(ACTIVE_ENGINE_NAME);
    let persisted_tunnel = target.path().join("persisted-tunnel");
    let fail_stop = target.path().join("fail-stop");
    fs::write(&marker, serde_json::to_vec(&identity).unwrap()).unwrap();
    fs::write(&persisted_tunnel, "needs recovery").unwrap();
    let mut dispatcher = ProcessDispatcher::new(installation).unwrap();
    let mut primitive = |_, _: &Path| Err(io::Error::other("no SCM"));
    let lease = MutationGuard::at(&target.path().join("engine-owner.lock")).unwrap();
    let status = || DispatcherRequest::Status {
        contract_version: 1,
    };
    let version = || DispatcherRequest::Version {
        contract_version: 1,
    };

    let still_owned = dispatcher.handle(status(), &mut primitive);
    assert!(!still_owned.ok && !still_owned.running, "{still_owned:?}");
    assert!(marker.exists() && persisted_tunnel.exists());
    drop(lease);

    let engine = dispatcher.layout.engine_path();
    let executable = fs::metadata(&engine).unwrap().permissions();
    fs::set_permissions(&engine, fs::Permissions::from_mode(0o600)).unwrap();
    let failed_spawn = dispatcher.handle(version(), &mut primitive);
    assert!(
        !failed_spawn.ok && !failed_spawn.running,
        "{failed_spawn:?}"
    );
    assert!(marker.exists() && persisted_tunnel.exists());
    fs::set_permissions(&engine, executable).unwrap();

    fs::write(&fail_stop, "negative").unwrap();
    let pending = dispatcher.handle(version(), &mut primitive);
    assert!(!pending.ok && !pending.running, "{pending:?}");
    assert_eq!(
        pending.error.as_deref(),
        Some("dispatcher_recovery_pending")
    );
    assert_eq!(pending.identity.as_ref(), Some(&identity));
    assert!(marker.exists() && persisted_tunnel.exists());
    fs::remove_file(fail_stop).unwrap();

    for request in [version(), status()] {
        let stopped = dispatcher.handle(request, &mut primitive);
        assert!(stopped.ok && !stopped.running, "{stopped:?}");
        assert_eq!(stopped.identity.as_ref(), Some(&identity));
        assert!(!marker.exists() && !persisted_tunnel.exists());
    }
}

#[cfg(unix)]
fn process_fixture() -> (TempDir, SigningKey) {
    process_fixture_with_idle(false, false)
}

#[cfg(unix)]
fn process_fixture_with_idle(supports_idle: bool, invalid_tick_ack: bool) -> (TempDir, SigningKey) {
    let (directory, key) = fixture();
    let engine = br##"#!/usr/bin/python3
import json,struct,sys,os,fcntl,time,signal
root=sys.argv[2]
lease=open(root+'/engine-owner.lock','a')
fcntl.flock(lease,fcntl.LOCK_EX|fcntl.LOCK_NB)
with open(root+'/engine-pid','w') as pid: pid.write(str(os.getpid()))
while True:
    size=sys.stdin.buffer.read(4)
    if not size:
        expected=root+'/record-graceful-exit'
        if os.path.exists(expected) and open(expected).read()==str(os.getpid()):
            signal.alarm(12)
            open(root+'/graceful-engine-exit-started','w').close()
            while os.path.exists(root+'/hold-graceful-exit'): time.sleep(0.01)
            with open(root+'/graceful-engine-exit','w') as proof: proof.write(str(os.getpid()))
            os._exit(0)
        break
    value=json.loads(sys.stdin.buffer.read(struct.unpack('<I',size)[0]))
    if value.get('command')=='primitive' or value.get('dispatcher_control')=='tick':
        data=json.dumps({'engine_primitive':'rebind_service'}).encode()
        sys.stdout.buffer.write(struct.pack('<I',len(data))+data); sys.stdout.buffer.flush()
        size=sys.stdin.buffer.read(4)
        ack=json.loads(sys.stdin.buffer.read(struct.unpack('<I',size)[0]))
        value['probe']=ack.get('primitive_ok')
    if value.get('command')=='crash':
        if os.path.exists(root+'/hold-crash-exit'):
            os.close(1)
            while os.path.exists(root+'/hold-crash-exit'): time.sleep(0.001)
        os._exit(1)
    if value.get('command')=='hang':
        signal.alarm(10)
        if os.fork()==0:
            signal.alarm(10)
            time.sleep(60)
            os._exit(0)
        open(root+'/persisted-tunnel','w').write('needs recovery')
        time.sleep(60)
    if value.get('dispatcher_control') in ['ready','stop']:
        with open(root+'/engine-controls','a') as controls: controls.write(value['dispatcher_control']+'\n')
    if value.get('dispatcher_control')=='ready':
        if os.path.exists(root+'/fail-ready'):
            mode=open(root+'/fail-ready').read()
            if mode=='eof': os._exit(1)
            data={'negative':b'{"engine_ready":false}',
                  'missing':b'{}', 'malformed':b'not json'}[mode]
            sys.stdout.buffer.write(struct.pack('<I',len(data))+data); sys.stdout.buffer.flush()
            continue
        reply={'engine_ready':True}
        if SUPPORTS_IDLE: reply['supports_idle_tick']=True
    elif value.get('dispatcher_control')=='tick':
        reply={'engine_tick':True}
        if INVALID_TICK_ACK: reply['extra']=True
    elif value.get('dispatcher_control')=='stop':
        if os.path.exists(root+'/fail-stop'):
            mode=open(root+'/fail-stop').read()
            if mode=='close':
                os.close(1)
                continue
            data={'negative':b'{"engine_stopped":false}', 'malformed':b'not json'}[mode]
            sys.stdout.buffer.write(struct.pack('<I',len(data))+data); sys.stdout.buffer.flush()
            continue
        if os.path.exists(root+'/persisted-tunnel'): os.unlink(root+'/persisted-tunnel')
        reply={'engine_stopped':True}
    else: reply={'private_operation':value['command'],'preserved':value.get('probe')}
    data=json.dumps(reply).encode()
    sys.stdout.buffer.write(struct.pack('<I',len(data))+data); sys.stdout.buffer.flush()
"##;
    let engine = String::from_utf8(engine.to_vec())
        .unwrap()
        .replace(
            "SUPPORTS_IDLE",
            if supports_idle { "True" } else { "False" },
        )
        .replace(
            "INVALID_TICK_ACK",
            if invalid_tick_ack { "True" } else { "False" },
        );
    let engine = engine.as_bytes();
    fs::write(
        directory
            .path()
            .join("engines/latest/0.2.16/nelomai-unix-service"),
        engine,
    )
    .unwrap();
    let mut manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(directory.path().join(MANIFEST_NAME)).unwrap()).unwrap();
    manifest["slots"][0]["manifest"]["files"][0]["size_bytes"] = json!(engine.len());
    manifest["slots"][0]["manifest"]["files"][0]["sha256"] = json!(digest(engine));
    let bytes = serde_json::to_vec(&manifest).unwrap();
    let mut message = CONTAINER_MANIFEST_SIGNATURE_DOMAIN.to_vec();
    message.extend(&bytes);
    fs::write(directory.path().join(MANIFEST_NAME), bytes).unwrap();
    fs::write(
        directory.path().join(SIGNATURE_NAME),
        key.sign(&message).to_bytes(),
    )
    .unwrap();
    (directory, key)
}

#[cfg(unix)]
#[test]
fn idle_tick_negotiates_broker_without_launching_or_changing_old_engines() {
    for supports_idle in [false, true] {
        let (source, key) = process_fixture_with_idle(supports_idle, false);
        let target = tempfile::tempdir().unwrap();
        let installation = Installation::for_owner(
            target.path(),
            key.verifying_key().to_bytes(),
            "macos",
            "aarch64",
            current_owner(),
        );
        installation
            .install(
                source.path(),
                &std::env::current_exe().unwrap(),
                "501",
                &RealInstallIo,
            )
            .unwrap();
        let mut dispatcher = ProcessDispatcher::new(installation).unwrap();
        let identity = dispatcher.layout.identity.clone();
        let calls = std::cell::Cell::new(0);
        let mut primitive = |action, _: &Path| {
            assert!(matches!(action, EnginePrimitive::RebindService));
            calls.set(calls.get() + 1);
            Ok(())
        };
        dispatcher.idle_tick(&mut primitive).unwrap();
        assert!(!target.path().join(ACTIVE_ENGINE_NAME).exists());
        assert!(
            dispatcher
                .handle(
                    DispatcherRequest::Start {
                        contract_version: 1,
                        identity: identity.clone()
                    },
                    &mut primitive
                )
                .ok
        );
        assert_eq!(dispatcher.supports_idle_tick(), supports_idle);
        dispatcher.idle_tick(&mut primitive).unwrap();
        assert_eq!(calls.get(), usize::from(supports_idle));
        if supports_idle {
            let lock = MutationGuard::acquire(target.path()).unwrap();
            assert!(dispatcher.idle_tick(&mut primitive).is_err());
            drop(lock);
            dispatcher.idle_tick(&mut primitive).unwrap();
            assert_eq!(calls.get(), 2);
        }
        assert!(
            dispatcher
                .handle(
                    DispatcherRequest::Stop {
                        contract_version: 1,
                        identity
                    },
                    &mut primitive
                )
                .ok
        );
        let before = calls.get();
        dispatcher.idle_tick(&mut primitive).unwrap();
        assert_eq!(calls.get(), before);
        assert!(!target.path().join(ACTIVE_ENGINE_NAME).exists());
    }
}

#[cfg(unix)]
#[test]
fn malformed_idle_tick_ack_fences_channel() {
    let (source, key) = process_fixture_with_idle(true, true);
    let target = tempfile::tempdir().unwrap();
    let installation = Installation::for_owner(
        target.path(),
        key.verifying_key().to_bytes(),
        "macos",
        "aarch64",
        current_owner(),
    );
    installation
        .install(
            source.path(),
            &std::env::current_exe().unwrap(),
            "501",
            &RealInstallIo,
        )
        .unwrap();
    let mut dispatcher = ProcessDispatcher::new(installation).unwrap();
    let identity = dispatcher.layout.identity.clone();
    let mut primitive = |_, _: &Path| Ok(());
    assert!(
        dispatcher
            .handle(
                DispatcherRequest::Start {
                    contract_version: 1,
                    identity: identity.clone()
                },
                &mut primitive
            )
            .ok
    );
    assert!(dispatcher.idle_tick(&mut primitive).is_err());
    assert!(
        !dispatcher
            .handle(
                DispatcherRequest::Start {
                    contract_version: 1,
                    identity: identity.clone()
                },
                &mut primitive
            )
            .ok
    );
    assert!(
        dispatcher
            .handle(
                DispatcherRequest::Stop {
                    contract_version: 1,
                    identity
                },
                &mut primitive
            )
            .ok
    );
}

#[cfg(unix)]
#[test]
fn real_child_relay_preserves_private_operations_and_shared_mutation_exclusion() {
    let (source, key) = process_fixture();
    let target = tempfile::tempdir().unwrap();
    let installation = Installation::for_owner(
        target.path(),
        key.verifying_key().to_bytes(),
        "macos",
        "aarch64",
        current_owner(),
    );
    installation
        .install(
            source.path(),
            &std::env::current_exe().unwrap(),
            "501",
            &RealInstallIo,
        )
        .unwrap();
    let mut dispatcher = ProcessDispatcher::new(installation).unwrap();
    let identity = dispatcher.layout.identity.clone();
    let mut primitive = |_, _: &Path| Err(io::Error::other("no SCM on Unix"));
    assert!(
        dispatcher
            .handle(
                DispatcherRequest::Start {
                    contract_version: 1,
                    identity: identity.clone()
                },
                &mut primitive
            )
            .ok
    );
    let lock = MutationGuard::acquire(target.path()).unwrap();
    assert!(dispatcher
        .relay(
            &encode_frame(&json!({"command":"rebind_udp"})).unwrap(),
            &mut primitive
        )
        .is_err());
    drop(lock);
    for operation in [
        "metrics",
        "diagnostics",
        "physical_network_fingerprint",
        "defender_status",
        "rebind_udp",
    ] {
        let response = dispatcher
            .relay(
                &encode_frame(&json!({"command":operation,"probe":true})).unwrap(),
                &mut primitive,
            )
            .unwrap();
        let value: serde_json::Value =
            serde_json::from_slice(frame_body(&response, MAX_ENGINE_FRAME).unwrap()).unwrap();
        assert_eq!(
            value,
            json!({"private_operation":operation,"preserved":true})
        );
    }
    assert!(
        dispatcher
            .handle(
                DispatcherRequest::Stop {
                    contract_version: 1,
                    identity
                },
                &mut primitive
            )
            .ok
    );
    assert!(!target.path().join(ACTIVE_ENGINE_NAME).exists());
}

#[cfg(unix)]
#[test]
fn dispatcher_death_fixture_entry() {
    let Some(root) = std::env::var_os("NELOMAI_TEST_OWNED_DISPATCHER_ROOT") else {
        return;
    };
    let progress = Path::new(&root).join("fixture-progress");
    fs::write(&progress, "entered").unwrap();
    let installation = Installation::for_owner(
        Path::new(&root),
        SigningKey::from_bytes(&[81; 32]).verifying_key().to_bytes(),
        "macos",
        "aarch64",
        current_owner(),
    );
    let mut dispatcher = ProcessDispatcher::new(installation).unwrap();
    fs::write(&progress, "dispatcher-created").unwrap();
    let identity = if std::env::var_os("NELOMAI_TEST_STABLE").is_some() {
        dispatcher
            .installation
            .load_slot(nelomai_contracts::RuntimeSlot::Stable)
            .unwrap()
            .identity
    } else {
        dispatcher.layout.identity.clone()
    };
    fs::write(&progress, "identity-selected").unwrap();
    assert!(
        dispatcher
            .handle(
                DispatcherRequest::Start {
                    contract_version: 1,
                    identity
                },
                &mut |_, _| Ok(())
            )
            .ok
    );
    fs::write(&progress, "engine-ready").unwrap();
    let _ = dispatcher.relay(
        &encode_frame(&json!({"command":"hang"})).unwrap(),
        &mut |_, _| Ok(()),
    );
}

#[cfg(unix)]
#[test]
fn dispatcher_death_terminates_hung_owned_tree_and_recovers_persisted_state() {
    // A failed assertion must release the exact owned dispatcher handle so its
    // process guardian also terminates the synthetic descendants.
    struct OwnedFixture(std::process::Child);
    impl Drop for OwnedFixture {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    for stable in [false, true] {
        let (source, key) = if stable {
            two_slot_process_fixture()
        } else {
            process_fixture()
        };
        let target = tempfile::tempdir().unwrap();
        let installation = Installation::for_owner(
            target.path(),
            key.verifying_key().to_bytes(),
            "macos",
            "aarch64",
            current_owner(),
        );
        installation
            .install(
                source.path(),
                &std::env::current_exe().unwrap(),
                "501",
                &RealInstallIo,
            )
            .unwrap();
        let mut command = std::process::Command::new(std::env::current_exe().unwrap());
        if stable {
            command.env("NELOMAI_TEST_STABLE", "1");
        }
        let mut owner = OwnedFixture(
            command
                .args(["--exact", "dispatcher_death_fixture_entry", "--nocapture"])
                .env("NELOMAI_TEST_OWNED_DISPATCHER_ROOT", target.path())
                .spawn()
                .unwrap(),
        );
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !target.path().join("persisted-tunnel").exists() {
            let progress = fs::read_to_string(target.path().join("fixture-progress"))
                .unwrap_or_else(|_| "not-entered".into());
            assert!(
                owner.0.try_wait().unwrap().is_none(),
                "fixture exited before hung operation: stable={stable}, stage={progress}"
            );
            assert!(
                std::time::Instant::now() < deadline,
                "fixture never entered its hung operation: stable={stable}, stage={progress}"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(MutationGuard::at(&target.path().join("engine-owner.lock")).is_err());
        owner.0.kill().unwrap(); // exact owned dispatcher handle, no PID-file adoption
        owner.0.wait().unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            if let Ok(lease) = MutationGuard::at(&target.path().join("engine-owner.lock")) {
                drop(lease);
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "hung owned engine tree survived dispatcher death with lifetime lease"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(target.path().join(ACTIVE_ENGINE_NAME).exists());
        let mut restarted = ProcessDispatcher::new(installation).unwrap();
        assert_eq!(
            restarted.layout.identity.slot,
            if stable {
                nelomai_contracts::RuntimeSlot::Stable
            } else {
                nelomai_contracts::RuntimeSlot::Latest
            }
        );
        assert!(
            restarted
                .handle(
                    DispatcherRequest::Stop {
                        contract_version: 1,
                        identity: restarted.layout.identity.clone()
                    },
                    &mut |_, _| Ok(())
                )
                .ok
        );
        assert!(!target.path().join("persisted-tunnel").exists());
        assert!(!target.path().join(ACTIVE_ENGINE_NAME).exists());
    }
}

#[cfg(unix)]
#[test]
fn negative_stop_ack_retries_on_the_original_engine_and_fences_product_requests() {
    let (source, key) = process_fixture_with_idle(true, false);
    let target = tempfile::tempdir().unwrap();
    let installation = Installation::for_owner(
        target.path(),
        key.verifying_key().to_bytes(),
        "macos",
        "aarch64",
        current_owner(),
    );
    installation
        .install(
            source.path(),
            &std::env::current_exe().unwrap(),
            "501",
            &RealInstallIo,
        )
        .unwrap();
    let mut dispatcher = ProcessDispatcher::new(installation).unwrap();
    let identity = dispatcher.layout.identity.clone();
    let start = || DispatcherRequest::Start {
        contract_version: 1,
        identity: identity.clone(),
    };
    let stop = || DispatcherRequest::Stop {
        contract_version: 1,
        identity: identity.clone(),
    };
    let mut primitive = |_, _: &Path| Err(io::Error::other("no SCM"));
    assert!(dispatcher.handle(start(), &mut primitive).running);
    let pid_path = target.path().join("engine-pid");
    let original_pid = fs::read(&pid_path).unwrap();
    let marker = target.path().join(ACTIVE_ENGINE_NAME);
    let fail_stop = target.path().join("fail-stop");
    fs::write(&fail_stop, "negative").unwrap();
    let refused = dispatcher.handle(stop(), &mut primitive);
    assert!(refused.is_recovery_pending());
    assert_eq!(refused.identity.as_ref(), Some(&identity));

    let version = dispatcher.handle(
        DispatcherRequest::Version {
            contract_version: 1,
        },
        &mut primitive,
    );
    assert!(version.is_recovery_pending() && !version.running);
    assert_eq!(fs::read(&pid_path).unwrap(), original_pid);
    assert!(marker.exists());
    assert!(!dispatcher.supports_idle_tick());
    assert!(!dispatcher.handle(start(), &mut primitive).ok);
    assert!(dispatcher
        .relay(
            &encode_frame(&json!({"command":"primitive"})).unwrap(),
            &mut primitive,
        )
        .is_err());
    assert!(!dispatcher.handle(stop(), &mut primitive).ok);
    assert_eq!(fs::read(&pid_path).unwrap(), original_pid);

    fs::remove_file(fail_stop).unwrap();
    let stopped = dispatcher.handle(stop(), &mut primitive);
    assert!(stopped.ok && !stopped.running);
    assert_eq!(fs::read(&pid_path).unwrap(), original_pid);
    assert!(!marker.exists());
    assert!(dispatcher.handle(stop(), &mut primitive).ok);
}

#[cfg(target_os = "macos")]
fn macos_refused_stop_fixture() -> (TempDir, ProcessDispatcher, Vec<u8>) {
    let (source, key) = process_fixture();
    let target = tempfile::tempdir().unwrap();
    let installation = Installation::for_owner(
        target.path(),
        key.verifying_key().to_bytes(),
        "macos",
        "aarch64",
        current_owner(),
    );
    installation
        .install(
            source.path(),
            &std::env::current_exe().unwrap(),
            "501",
            &RealInstallIo,
        )
        .unwrap();
    let mut dispatcher = ProcessDispatcher::new(installation).unwrap();
    let identity = dispatcher.layout.identity.clone();
    let mut primitive = |_, _: &Path| Ok(());
    let started = dispatcher.handle(
        DispatcherRequest::Start {
            contract_version: 1,
            identity: identity.clone(),
        },
        &mut primitive,
    );
    assert!(started.ok && started.running, "{started:?}");
    let original_pid = fs::read(target.path().join("engine-pid")).unwrap();
    fs::write(target.path().join("record-graceful-exit"), &original_pid).unwrap();
    fs::write(target.path().join("fail-stop"), "negative").unwrap();
    let refused = dispatcher.handle(
        DispatcherRequest::Stop {
            contract_version: 1,
            identity,
        },
        &mut primitive,
    );
    assert!(!refused.ok, "{refused:?}");
    assert!(target.path().join(ACTIVE_ENGINE_NAME).exists());
    fs::write(target.path().join("hold-graceful-exit"), "retry pending").unwrap();
    (target, dispatcher, original_pid)
}

#[cfg(target_os = "macos")]
#[test]
fn macos_dispatcher_drop_keeps_the_refusing_engine_through_eof_cleanup() {
    let (target, dispatcher, original_pid) = macos_refused_stop_fixture();
    drop(dispatcher);
    assert!(target.path().join("graceful-engine-exit-started").exists());
    let lease = target.path().join("engine-owner.lock");
    assert!(
        MutationGuard::at(&lease).is_err(),
        "original lease was lost"
    );
    fs::remove_file(target.path().join("hold-graceful-exit")).unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    while MutationGuard::at(&lease).is_err() {
        assert!(std::time::Instant::now() < deadline, "engine did not exit");
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert_eq!(
        fs::read(target.path().join("graceful-engine-exit"))
            .expect("the original engine must complete EOF cleanup after dispatcher Drop"),
        original_pid
    );
    assert!(target.path().join(ACTIVE_ENGINE_NAME).exists());
}

#[cfg(target_os = "macos")]
#[test]
fn macos_dispatcher_recovery_waits_for_the_refusing_engine_after_reply_pipe_loss() {
    let (target, mut dispatcher, original_pid) = macos_refused_stop_fixture();
    let identity = dispatcher.layout.identity.clone();
    let stop = DispatcherRequest::Stop {
        contract_version: 1,
        identity: identity.clone(),
    };
    let version = DispatcherRequest::Version {
        contract_version: 1,
    };
    let mut primitive = |_, _: &Path| Ok(());
    let fail_stop = target.path().join("fail-stop");
    fs::write(&fail_stop, "close").unwrap();
    let lost_reply = dispatcher.handle(stop, &mut primitive);
    assert!(!lost_reply.ok, "{lost_reply:?}");
    fs::remove_file(fail_stop).unwrap();
    let marker = target.path().join(ACTIVE_ENGINE_NAME);
    let original_marker = fs::read(&marker).unwrap();
    for _ in 0..2 {
        let pending = dispatcher.handle(version.clone(), &mut primitive);
        assert!(
            pending.is_recovery_pending() && !pending.running,
            "{pending:?}"
        );
        assert_eq!(pending.identity.as_ref(), Some(&identity));
        assert_eq!(fs::read(&marker).unwrap(), original_marker);
    }
    assert!(target.path().join("graceful-engine-exit-started").exists());
    assert_eq!(
        fs::read(target.path().join("engine-pid")).unwrap(),
        original_pid
    );

    fs::remove_file(target.path().join("hold-graceful-exit")).unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    let recovered = loop {
        let response = dispatcher.handle(version.clone(), &mut primitive);
        if !response.is_recovery_pending() {
            break response;
        }
        assert!(std::time::Instant::now() < deadline, "engine did not exit");
        std::thread::sleep(std::time::Duration::from_millis(10));
    };
    assert!(recovered.ok && !recovered.running, "{recovered:?}");
    assert_eq!(
        fs::read(target.path().join("graceful-engine-exit"))
            .expect("the original engine must clean up before marker-based recovery"),
        original_pid
    );
    assert_ne!(
        fs::read(target.path().join("engine-pid")).unwrap(),
        original_pid
    );
    assert!(!marker.exists());
}

#[cfg(unix)]
#[test]
fn failed_ready_never_reports_running_and_preserves_marker_until_acknowledged_cleanup() {
    for mode in ["negative", "missing", "malformed", "eof"] {
        let (source, key) = process_fixture();
        let target = tempfile::tempdir().unwrap();
        let installation = Installation::for_owner(
            target.path(),
            key.verifying_key().to_bytes(),
            "macos",
            "aarch64",
            current_owner(),
        );
        installation
            .install(
                source.path(),
                &std::env::current_exe().unwrap(),
                "501",
                &RealInstallIo,
            )
            .unwrap();
        let mut dispatcher = ProcessDispatcher::new(installation).unwrap();
        let identity = dispatcher.layout.identity.clone();
        let mut primitive = |_, _: &Path| Err(io::Error::other("no SCM"));
        let start = || DispatcherRequest::Start {
            contract_version: 1,
            identity: identity.clone(),
        };
        let cleanup = || DispatcherRequest::Cleanup {
            contract_version: 1,
            identity: identity.clone(),
        };
        fs::write(target.path().join("fail-ready"), mode).unwrap();
        fs::write(target.path().join("persisted-tunnel"), "needs recovery").unwrap();
        assert!(!dispatcher.handle(start(), &mut primitive).ok, "{mode}");
        let status = dispatcher.handle(
            DispatcherRequest::Status {
                contract_version: 1,
            },
            &mut primitive,
        );
        assert!(
            !status.running,
            "failed READY must not report running: {mode}"
        );
        assert!(
            !status.ok,
            "failed recovery must not confirm absence: {mode}"
        );
        assert!(!dispatcher.supports_idle_tick());
        assert!(!dispatcher.handle(start(), &mut primitive).ok);
        assert!(dispatcher
            .relay(
                &encode_frame(&json!({"command":"primitive"})).unwrap(),
                &mut primitive
            )
            .is_err());
        let marker = target.path().join(ACTIVE_ENGINE_NAME);
        let marker_bytes = fs::read(&marker).unwrap();
        assert_eq!(
            serde_json::from_slice::<EngineIdentity>(&marker_bytes).unwrap(),
            identity
        );
        assert!(!dispatcher.handle(cleanup(), &mut primitive).ok);
        assert_eq!(fs::read(&marker).unwrap(), marker_bytes);
        assert!(target.path().join("persisted-tunnel").exists());
        fs::remove_file(target.path().join("fail-ready")).unwrap();
        assert!(dispatcher.handle(cleanup(), &mut primitive).ok, "{mode}");
        assert!(!marker.exists());
        assert!(!target.path().join("persisted-tunnel").exists());
    }
}

#[cfg(unix)]
#[test]
fn crashed_engine_direct_start_acknowledges_cleanup_before_fresh_engine_ready() {
    let (source, key) = process_fixture();
    let target = tempfile::tempdir().unwrap();
    let installation = Installation::for_owner(
        target.path(),
        key.verifying_key().to_bytes(),
        "macos",
        "aarch64",
        current_owner(),
    );
    installation
        .install(
            source.path(),
            &std::env::current_exe().unwrap(),
            "501",
            &RealInstallIo,
        )
        .unwrap();
    let mut dispatcher = ProcessDispatcher::new(installation).unwrap();
    let identity = dispatcher.layout.identity.clone();
    let mut primitive = |_, _: &Path| Err(io::Error::other("no SCM"));
    // WNOWAIT observes the exact original child without reaping the Child
    // still retained by ProcessDispatcher. Never retry Start to hide an exit race.
    let wait_for_exit = |pid: libc::pid_t| {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        loop {
            let mut status: libc::siginfo_t = unsafe { std::mem::zeroed() };
            assert_eq!(
                unsafe {
                    libc::waitid(
                        libc::P_PID,
                        pid as libc::id_t,
                        &mut status,
                        libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
                    )
                },
                0,
                "exact original child waitid: {}",
                io::Error::last_os_error()
            );
            if unsafe { status.si_pid() } == pid {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "original child {pid} did not exit"
            );
            std::thread::yield_now();
        }
    };
    assert!(
        dispatcher
            .handle(
                DispatcherRequest::Start {
                    contract_version: 1,
                    identity: identity.clone()
                },
                &mut primitive
            )
            .ok
    );
    let original_pid: libc::pid_t = fs::read_to_string(target.path().join("engine-pid"))
        .unwrap()
        .parse()
        .unwrap();
    fs::write(target.path().join("hold-crash-exit"), "hold original exit").unwrap();
    fs::write(target.path().join("persisted-tunnel"), "needs recovery").unwrap();
    assert!(dispatcher
        .relay(
            &encode_frame(&json!({"command":"crash"})).unwrap(),
            &mut primitive
        )
        .is_err());
    assert!(target.path().join(ACTIVE_ENGINE_NAME).exists());
    let mut original_status: libc::siginfo_t = unsafe { std::mem::zeroed() };
    assert_eq!(
        unsafe {
            libc::waitid(
                libc::P_PID,
                original_pid as libc::id_t,
                &mut original_status,
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            )
        },
        0,
        "exact original child waitid: {}",
        io::Error::last_os_error()
    );
    assert_eq!(
        unsafe { original_status.si_pid() },
        0,
        "EOF precedes original exit"
    );
    let still_live = dispatcher.handle(
        DispatcherRequest::Start {
            contract_version: 1,
            identity: identity.clone(),
        },
        &mut primitive,
    );
    assert!(
        !still_live.ok && !still_live.running,
        "EOF must not authorize recovery while original child is alive: {still_live:?}"
    );
    assert!(target.path().join("persisted-tunnel").exists());
    assert_eq!(
        fs::read_to_string(target.path().join("engine-controls")).unwrap(),
        "ready\n"
    );
    fs::remove_file(target.path().join("hold-crash-exit")).unwrap();
    wait_for_exit(original_pid);
    let restarted = dispatcher.handle(
        DispatcherRequest::Start {
            contract_version: 1,
            identity: identity.clone(),
        },
        &mut primitive,
    );
    assert!(
        restarted.ok && restarted.running,
        "direct Start must recover the exited original engine; response={restarted:?}"
    );
    assert!(!target.path().join("persisted-tunnel").exists());
    assert_eq!(
        fs::read_to_string(target.path().join("engine-controls")).unwrap(),
        "ready\nready\nstop\nready\n",
        "owned recovery must acknowledge Stop before fresh engine readiness"
    );
    assert_eq!(
        serde_json::from_slice::<EngineIdentity>(
            &fs::read(target.path().join(ACTIVE_ENGINE_NAME)).unwrap()
        )
        .unwrap(),
        identity
    );
    for request in [
        DispatcherRequest::Version {
            contract_version: 1,
        },
        DispatcherRequest::Status {
            contract_version: 1,
        },
    ] {
        assert!(
            dispatcher
                .handle(
                    DispatcherRequest::Start {
                        contract_version: 1,
                        identity: identity.clone(),
                    },
                    &mut primitive,
                )
                .ok
        );
        let original_pid = fs::read_to_string(target.path().join("engine-pid"))
            .unwrap()
            .parse()
            .unwrap();
        fs::write(target.path().join("persisted-tunnel"), "needs recovery").unwrap();
        assert_eq!(unsafe { libc::kill(original_pid, libc::SIGKILL) }, 0);
        wait_for_exit(original_pid);
        let stopped = dispatcher.handle(request, &mut primitive);
        assert!(stopped.ok && !stopped.running);
        assert_eq!(stopped.identity.as_ref(), Some(&identity));
        assert!(!target.path().join(ACTIVE_ENGINE_NAME).exists());
        assert!(!target.path().join("persisted-tunnel").exists());
        assert!(fs::read_to_string(target.path().join("engine-controls"))
            .unwrap()
            .ends_with("ready\nready\nstop\n"));
    }
    for mode in ["negative", "malformed"] {
        let start = || DispatcherRequest::Start {
            contract_version: 1,
            identity: identity.clone(),
        };
        assert!(dispatcher.handle(start(), &mut primitive).ok);
        fs::write(target.path().join("persisted-tunnel"), "needs recovery").unwrap();
        let original_pid = fs::read_to_string(target.path().join("engine-pid"))
            .unwrap()
            .parse()
            .unwrap();
        assert!(dispatcher
            .relay(
                &encode_frame(&json!({"command":"crash"})).unwrap(),
                &mut primitive
            )
            .is_err());
        wait_for_exit(original_pid);
        let marker = target.path().join(ACTIVE_ENGINE_NAME);
        let marker_bytes = fs::read(&marker).unwrap();
        fs::write(target.path().join("fail-stop"), mode).unwrap();
        assert!(!dispatcher.handle(start(), &mut primitive).ok, "{mode}");
        for request in [
            DispatcherRequest::Version {
                contract_version: 1,
            },
            DispatcherRequest::Status {
                contract_version: 1,
            },
        ] {
            let stopped = dispatcher.handle(request, &mut primitive);
            assert!(
                !stopped.ok && !stopped.running,
                "failed cleanup ACK must not confirm absence: {mode}"
            );
        }
        assert!(target.path().join("persisted-tunnel").exists());
        assert!(
            !dispatcher.handle(start(), &mut primitive).ok,
            "Start must not accept the live recovery child after {mode} cleanup ACK"
        );
        assert_eq!(fs::read(&marker).unwrap(), marker_bytes);
        fs::remove_file(target.path().join("fail-stop")).unwrap();
        assert!(
            dispatcher
                .handle(
                    DispatcherRequest::Cleanup {
                        contract_version: 1,
                        identity: identity.clone(),
                    },
                    &mut primitive
                )
                .ok
        );
        assert!(!marker.exists());
        assert!(!target.path().join("persisted-tunnel").exists());
    }
    assert!(
        dispatcher
            .handle(
                DispatcherRequest::Cleanup {
                    contract_version: 1,
                    identity
                },
                &mut primitive
            )
            .ok
    );
    assert!(!target.path().join(ACTIVE_ENGINE_NAME).exists());
}

#[test]
fn cleanup_removes_only_stopped_verified_previous_generations() {
    let (source, key) = fixture();
    let target = tempfile::tempdir().unwrap();
    let installation = Installation::for_owner(
        target.path(),
        key.verifying_key().to_bytes(),
        "macos",
        "aarch64",
        current_owner(),
    );
    let broker = std::env::current_exe().unwrap();
    let previous = installation
        .install(source.path(), &broker, "501", &RealInstallIo)
        .unwrap();
    let current = installation
        .install(source.path(), &broker, "501", &RealInstallIo)
        .unwrap();
    let unrelated = target.path().join("releases/unrelated");
    fs::create_dir(&unrelated).unwrap();
    let mut dispatcher = ProcessDispatcher::new(installation).unwrap();
    let response = dispatcher.handle(
        DispatcherRequest::Cleanup {
            contract_version: 1,
            identity: current.identity.clone(),
        },
        &mut |_, _| Err(io::Error::other("must not launch anything")),
    );
    assert!(response.ok);
    assert!(!previous.directory.exists());
    assert!(current.directory.exists());
    assert!(unrelated.exists());
}

fn current_owner() -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        fs::metadata(std::env::current_exe().unwrap())
            .unwrap()
            .uid()
    }
    #[cfg(not(unix))]
    {
        0
    }
}

#[cfg(unix)]
fn two_slot_process_fixture() -> (TempDir, SigningKey) {
    let (source, key) = process_fixture();
    let latest = source.path().join("engines/latest");
    let stable = source.path().join("engines/stable/0.2.16");
    fs::create_dir_all(&stable).unwrap();
    fs::copy(
        latest.join("0.2.16/nelomai-unix-service"),
        stable.join("nelomai-unix-service"),
    )
    .unwrap();
    fs::rename(latest.join("0.2.16"), latest.join("0.2.17")).unwrap();
    let mut manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(source.path().join(MANIFEST_NAME)).unwrap()).unwrap();
    let mut stable = manifest["slots"][0].clone();
    stable["slot"] = json!("stable");
    manifest["slots"][0]["manifest"]["runtime_version"] = json!("0.2.17");
    manifest["slots"].as_array_mut().unwrap().push(stable);
    manifest["stable_release_set_sha256"] = json!("b".repeat(64));
    manifest["stable_platform_manifest_sha256"] = json!("c".repeat(64));
    let bytes = serde_json::to_vec(&manifest).unwrap();
    let mut message = CONTAINER_MANIFEST_SIGNATURE_DOMAIN.to_vec();
    message.extend(&bytes);
    fs::write(source.path().join(MANIFEST_NAME), bytes).unwrap();
    fs::write(
        source.path().join(SIGNATURE_NAME),
        key.sign(&message).to_bytes(),
    )
    .unwrap();
    (source, key)
}

#[cfg(unix)]
#[test]
fn stable_selection_authenticates_latest_dispatcher_not_stable_engine_copy() {
    let (source, key) = two_slot_process_fixture();
    let latest = source
        .path()
        .join("engines/latest/0.2.17/nelomai-unix-service");
    let stable = source
        .path()
        .join("engines/stable/0.2.16/nelomai-unix-service");
    let stable_bytes = fs::read(&stable).unwrap();
    let mut latest_bytes = fs::read(&latest).unwrap();
    latest_bytes.extend_from_slice(b"\n# distinct signed latest dispatcher\n");
    fs::write(&latest, &latest_bytes).unwrap();
    let mut manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(source.path().join(MANIFEST_NAME)).unwrap()).unwrap();
    let entry = &mut manifest["slots"][0]["manifest"]["files"][0];
    entry["size_bytes"] = json!(latest_bytes.len());
    entry["sha256"] = json!(digest(&latest_bytes));
    let bytes = serde_json::to_vec(&manifest).unwrap();
    let mut message = CONTAINER_MANIFEST_SIGNATURE_DOMAIN.to_vec();
    message.extend(&bytes);
    fs::write(source.path().join(MANIFEST_NAME), bytes).unwrap();
    fs::write(
        source.path().join(SIGNATURE_NAME),
        key.sign(&message).to_bytes(),
    )
    .unwrap();
    let target = tempfile::tempdir().unwrap();
    let installation = Installation::for_owner(
        target.path(),
        key.verifying_key().to_bytes(),
        "macos",
        "aarch64",
        current_owner(),
    );
    installation
        .install(
            source.path(),
            &std::env::current_exe().unwrap(),
            "501",
            &RealInstallIo,
        )
        .unwrap();
    let layout = installation
        .load_slot(nelomai_contracts::RuntimeSlot::Stable)
        .unwrap();
    assert_eq!(fs::read(layout.engine_path()).unwrap(), stable_bytes);
    assert_eq!(fs::read(layout.dispatcher_path()).unwrap(), latest_bytes);
    assert_eq!(
        layout.dispatcher_payload_identity(),
        (latest_bytes.len() as u64, digest(&latest_bytes).as_str())
    );
    assert_ne!(digest(&stable_bytes), digest(&latest_bytes));
    // A correctly signed engine from the other slot is still the wrong
    // dispatcher image. Selecting Stable must not authorize this substitution.
    fs::set_permissions(
        layout.dispatcher_path(),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    fs::write(layout.dispatcher_path(), &stable_bytes).unwrap();
    assert!(installation
        .load_slot(nelomai_contracts::RuntimeSlot::Stable)
        .is_err());
    assert!(installation
        .load_slot(nelomai_contracts::RuntimeSlot::Latest)
        .is_err());
}

#[cfg(unix)]
#[test]
fn signed_stable_engine_can_start_only_after_previous_owner_stops() {
    let (source, key) = two_slot_process_fixture();
    let target = tempfile::tempdir().unwrap();
    let installation = Installation::for_owner(
        target.path(),
        key.verifying_key().to_bytes(),
        "macos",
        "aarch64",
        current_owner(),
    );
    installation
        .install(
            source.path(),
            &std::env::current_exe().unwrap(),
            "501",
            &RealInstallIo,
        )
        .unwrap();
    let mut dispatcher = ProcessDispatcher::new(installation).unwrap();
    let latest = dispatcher.layout.identity.clone();
    let mut stable = latest.clone();
    stable.slot = nelomai_contracts::RuntimeSlot::Stable;
    stable.runtime_version = "0.2.16".into();
    let mut primitive = |_, _: &Path| Err(blocked());
    let start = |identity| DispatcherRequest::Start {
        contract_version: 1,
        identity,
    };
    let stop = |identity| DispatcherRequest::Stop {
        contract_version: 1,
        identity,
    };
    assert!(
        dispatcher.handle(stop(stable.clone()), &mut primitive).ok,
        "bound stable cleanup before first Start must acknowledge fully idle installation"
    );
    assert!(dispatcher.handle(start(latest.clone()), &mut primitive).ok);
    assert!(!dispatcher.handle(start(stable.clone()), &mut primitive).ok);
    assert!(dispatcher.handle(stop(latest.clone()), &mut primitive).ok);
    assert!(
        dispatcher.handle(start(stable.clone()), &mut primitive).ok,
        "authenticated stable slot must launch after latest stop"
    );
    assert_eq!(dispatcher.layout.identity, stable);
    assert!(dispatcher
        .layout
        .engine_path()
        .ends_with("engines/stable/0.2.16/nelomai-unix-service"));
    assert!(
        !dispatcher.handle(stop(latest.clone()), &mut primitive).ok,
        "stale source stop cannot stop stable"
    );
    assert!(
        !dispatcher
            .handle(
                DispatcherRequest::Cleanup {
                    contract_version: 1,
                    identity: latest.clone()
                },
                &mut primitive
            )
            .ok
    );
    let stable_engine = dispatcher.layout.engine_path();
    let response = dispatcher
        .relay(
            &encode_frame(&json!({"command":"primitive"})).unwrap(),
            &mut |_, path| {
                assert_eq!(
                    path, stable_engine,
                    "SCM callback must receive selected stable path, never old latest path"
                );
                Ok(())
            },
        )
        .unwrap();
    let response: serde_json::Value =
        serde_json::from_slice(frame_body(&response, MAX_ENGINE_FRAME).unwrap()).unwrap();
    assert_eq!(response["preserved"], true);
    assert!(dispatcher.handle(stop(stable), &mut primitive).ok);
    assert!(dispatcher.handle(start(latest.clone()), &mut primitive).ok);
    assert!(dispatcher.handle(stop(latest), &mut primitive).ok);
}

#[cfg(unix)]
#[test]
fn engine_self_validation_resolves_signed_slot_and_rejects_other_executables() {
    let (source, key) = two_slot_process_fixture();
    let target = tempfile::tempdir().unwrap();
    let installation = Installation::for_owner(
        target.path(),
        key.verifying_key().to_bytes(),
        "macos",
        "aarch64",
        current_owner(),
    );
    let layout = installation
        .install(
            source.path(),
            &std::env::current_exe().unwrap(),
            "501",
            &RealInstallIo,
        )
        .unwrap();
    let stable = layout
        .directory
        .join("engines/stable/0.2.16/nelomai-unix-service");
    let resolved = installation
        .load_engine(&fs::canonicalize(&stable).unwrap())
        .unwrap();
    assert_eq!(
        resolved.identity.slot,
        nelomai_contracts::RuntimeSlot::Stable
    );
    assert_eq!(resolved.identity.runtime_version, "0.2.16");
    assert!(installation
        .load_engine(&std::env::current_exe().unwrap())
        .is_err());
    assert!(installation.load_engine(&layout.dispatcher_path()).is_err());
    let alias = target.path().join("engine-alias");
    std::os::unix::fs::symlink(&stable, &alias).unwrap();
    assert!(installation.load_engine(&alias).is_err());
    fs::set_permissions(&stable, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
    fs::write(&stable, b"tampered").unwrap();
    assert!(installation.load_engine(&stable).is_err());
}

#[test]
fn common_binding_blocks_start_before_binding_and_serializes_pre_auth_cleanup() {
    let binding = CommonEngineBinding::default();
    let retained = binding.clone();
    let identity = EngineIdentity {
        slot: nelomai_contracts::RuntimeSlot::Stable,
        runtime_version: "0.2.16".into(),
        runtime_contract_version: 1,
        container_version: "0.2.16".into(),
        manifest_sha256: "a".repeat(64),
    };
    assert!(binding.with_identity(false, |_| Ok(())).is_err());
    retained
        .with_identity(true, |current| {
            assert!(current.is_none());
            assert!(
                binding.bind(identity.clone()).is_err(),
                "binding must not overtake in-flight cleanup"
            );
            Ok(())
        })
        .unwrap();
    binding.bind(identity.clone()).unwrap();
    retained
        .with_identity(false, |current| {
            assert_eq!(current, Some(&identity));
            Ok(())
        })
        .unwrap();
    let mut pending = identity.clone();
    pending.slot = nelomai_contracts::RuntimeSlot::Latest;
    pending.runtime_version = "0.2.17".into();
    assert!(retained.bind(pending).is_err());
    assert!(binding.bind(identity.clone()).is_err());
    retained
        .with_identity(true, |current| {
            assert_eq!(current, Some(&identity));
            Ok(())
        })
        .unwrap();
}
