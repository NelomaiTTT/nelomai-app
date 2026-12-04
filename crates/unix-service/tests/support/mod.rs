use std::fs;
use std::{
    io::Write as _,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::Path,
};

pub(crate) fn owned_dispatcher() -> (
    tempfile::TempDir,
    std::sync::Arc<std::sync::Mutex<nelomai_contracts::dispatcher::ProcessDispatcher>>,
) {
    owned_dispatcher_with_slots(false)
}

pub(crate) fn owned_dispatcher_with_slots(
    two_slots: bool,
) -> (
    tempfile::TempDir,
    std::sync::Arc<std::sync::Mutex<nelomai_contracts::dispatcher::ProcessDispatcher>>,
) {
    use ed25519_dalek::{Signer, SigningKey};
    use nelomai_contracts::dispatcher as d;
    use serde_json::json;
    let mut temporary = tempfile::Builder::new();
    temporary.permissions(fs::Permissions::from_mode(0o700));
    let target = temporary.tempdir().unwrap();
    let source = temporary.tempdir().unwrap();
    let engine = source
        .path()
        .join("engines/latest/0.2.16/nelomai-unix-service");
    let engine_bytes = br#"#!/usr/bin/python3
import json,struct,sys,fcntl,os
lease=open(sys.argv[2]+'/engine-owner.lock','a')
fcntl.flock(lease,fcntl.LOCK_EX|fcntl.LOCK_NB)
while True:
    size=sys.stdin.buffer.read(4)
    if not size: break
    value=json.loads(sys.stdin.buffer.read(struct.unpack('<I',size)[0]))
    if value.get('dispatcher_control')=='ready': reply={'engine_ready':True}
    elif value.get('dispatcher_control')=='stop':
        import time
        if os.path.exists(sys.argv[2]+'/hold-test-stop'):
            open(sys.argv[2]+'/test-stop-entered','w').close()
            while os.path.exists(sys.argv[2]+'/hold-test-stop'): time.sleep(.01)
        if os.path.exists(sys.argv[2]+'/observe-test-stops'):
            with open(sys.argv[2]+'/test-stop-pids','a') as pids: pids.write(str(os.getpid())+'\n')
        reply={'engine_stopped':not os.path.exists(sys.argv[2]+'/refuse-test-stop')}
    else: reply={'protocolVersion':5,'ok':True,'state':'running','serviceVersion':os.path.basename(os.path.dirname(sys.argv[0]))}
    data=json.dumps(reply).encode()
    sys.stdout.buffer.write(struct.pack('<I',len(data))+data); sys.stdout.buffer.flush()
"#;
    write_fixture_engine(&engine, engine_bytes);
    let manifest = serde_json::to_vec(&json!({"format_version":1,"container_version":"0.2.16","release_set_id":"owned-test","minimum_runtime_contract":1,"maximum_runtime_contract":1,"slots":[{"slot":"latest","manifest":{"format_version":1,"runtime_version":"0.2.16","source_commit":"0123456789abcdef0123456789abcdef01234567","platform":std::env::consts::OS,"architecture":std::env::consts::ARCH,"contract_version":1,"files":[{"path":"nelomai-unix-service","role":"executable","size_bytes":engine_bytes.len(),"sha256":d::digest(engine_bytes)}]}}]})).unwrap();
    let manifest = if two_slots {
        let mut value: serde_json::Value = serde_json::from_slice(&manifest).unwrap();
        let mut stable = value["slots"][0].clone();
        stable["slot"] = json!("stable");
        value["slots"][0]["manifest"]["runtime_version"] = json!("0.2.17");
        value["slots"].as_array_mut().unwrap().push(stable);
        value["stable_release_set_sha256"] = json!("b".repeat(64));
        value["stable_platform_manifest_sha256"] = json!("c".repeat(64));
        fs::rename(
            source.path().join("engines/latest/0.2.16"),
            source.path().join("engines/latest/0.2.17"),
        )
        .unwrap();
        let stable = source.path().join("engines/stable/0.2.16");
        write_fixture_engine(&stable.join("nelomai-unix-service"), engine_bytes);
        serde_json::to_vec(&value).unwrap()
    } else {
        manifest
    };
    let key = SigningKey::from_bytes(&[82; 32]);
    let mut signed = nelomai_contracts::CONTAINER_MANIFEST_SIGNATURE_DOMAIN.to_vec();
    signed.extend(&manifest);
    fs::write(source.path().join(d::MANIFEST_NAME), manifest).unwrap();
    fs::write(
        source.path().join(d::SIGNATURE_NAME),
        key.sign(&signed).to_bytes(),
    )
    .unwrap();
    let uid = unsafe { libc::geteuid() };
    let test_executable = fs::canonicalize(std::env::current_exe().unwrap()).unwrap();
    let started = std::time::Instant::now();
    d::file_digest(&test_executable).unwrap();
    eprintln!(
        "dispatcher fixture client: {} bytes, hash {:?}",
        fs::metadata(&test_executable).unwrap().len(),
        started.elapsed()
    );
    let installation = d::Installation::for_owner(
        target.path(),
        key.verifying_key().to_bytes(),
        std::env::consts::OS,
        std::env::consts::ARCH,
        uid,
    );
    installation
        .install(
            source.path(),
            &std::env::current_exe().unwrap(),
            &uid.to_string(),
            &d::RealInstallIo,
        )
        .unwrap();
    let dispatcher = d::ProcessDispatcher::new(installation).unwrap();
    (
        target,
        std::sync::Arc::new(std::sync::Mutex::new(dispatcher)),
    )
}

fn write_fixture_engine(path: &Path, contents: &[u8]) {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path.parent().unwrap())
        .unwrap();
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap()
        .write_all(contents)
        .unwrap();
}
