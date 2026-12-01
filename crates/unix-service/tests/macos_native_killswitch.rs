//! Native traffic acceptance in a disposable macOS VM with two fixture AWG peers.
#![cfg(target_os = "macos")]

use nelomai_client_tunnel::{
    redundancy::{
        protocol::{Command, Member, Snapshot},
        session::SessionPhase,
        SessionScope, Slot,
    },
    DesktopTunnelOptions, KillSwitchAction, KillSwitchState, TunnelConfiguration, TunnelTransport,
};
use nelomai_contracts::{HealthProbeKind, RedundantHealthProbe, RuntimeSlot};
use nelomai_unix_service::{
    member_network::{actor::CompositeBackend, runtime::NativePairFactory},
    parse_configuration, PlatformBackend, ServiceTunnelBackend, ServiceTunnelState,
};
use std::{
    fs,
    io::{self, Read},
    net::{SocketAddr, TcpStream},
    path::{Path, PathBuf},
    process::Command as Process,
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

type Backend = CompositeBackend<PlatformBackend, NativePairFactory>;

fn env_path(name: &str) -> PathBuf {
    std::env::var_os(name).unwrap().into()
}

fn run(program: &str, args: &[&str]) -> String {
    let output = Process::new(program).args(args).output().unwrap();
    assert!(
        output.status.success(),
        "{program} {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

fn scope(generation: u64) -> SessionScope {
    SessionScope {
        runtime: RuntimeSlot::Latest,
        session_id: "badc0ded-0000-4000-8000-000000000001".into(),
        runtime_generation: 1,
        connection_generation: generation,
    }
}

fn member(control: &Path, slot: Slot) -> Member {
    let (name, lease) = match slot {
        Slot::A => ("a", "badc0ded-0000-4000-8000-000000000002"),
        Slot::B => ("b", "badc0ded-0000-4000-8000-000000000003"),
    };
    let config = fs::read_to_string(control.join(format!("{name}.awg.conf"))).unwrap();
    assert_eq!(
        parse_configuration(&config).unwrap().transport,
        TunnelTransport::AmneziaWg3
    );
    Member {
        slot,
        lease_id: lease.into(),
        configuration: TunnelConfiguration::new(config),
        probe: RedundantHealthProbe {
            kind: HealthProbeKind::DnsA,
            target_ipv4: "198.19.32.53".parse().unwrap(),
            query_name: "test.nelomai.invalid".into(),
            timeout_ms: 1000,
        },
    }
}

fn call(backend: &mut Backend, command: Command) -> Snapshot {
    backend
        .redundant(command)
        .unwrap_or_else(|error| panic!("{error:?}; {}", backend.diagnostics().unwrap_or_default()))
}

fn until(
    backend: &mut Backend,
    origin: Instant,
    predicate: impl Fn(&Snapshot) -> bool,
) -> Snapshot {
    let deadline = Instant::now() + Duration::from_secs(50);
    loop {
        backend
            .tick(origin.elapsed().as_millis() as u64)
            .unwrap_or_else(|error| {
                panic!("{error:?}; {}", backend.diagnostics().unwrap_or_default())
            });
        let snapshot = backend.current_redundancy_snapshot().unwrap();
        if predicate(&snapshot) {
            return snapshot;
        }
        assert!(
            Instant::now() < deadline,
            "{snapshot:?}; {}",
            backend.diagnostics().unwrap_or_default()
        );
        thread::sleep(Duration::from_millis(50));
    }
}

fn tcp(address: SocketAddr) -> io::Result<String> {
    let timeout = Duration::from_secs(1);
    let mut stream = TcpStream::connect_timeout(&address, timeout)?;
    stream.set_read_timeout(Some(timeout))?;
    let mut bytes = String::new();
    stream.read_to_string(&mut bytes)?;
    Ok(bytes)
}

fn data(reply: &str) {
    for address in ["198.19.32.53:47161", "[fd42:43::53]:47161"] {
        let address: SocketAddr = address.parse().unwrap();
        let started = Instant::now();
        loop {
            match tcp(address) {
                Ok(actual) if actual == reply => break,
                response if started.elapsed() > Duration::from_secs(10) => {
                    panic!("expected {reply:?} via {address}, got {response:?}");
                }
                _ => thread::sleep(Duration::from_millis(100)),
            }
        }
    }
}

fn signal(control: &Path, slot: &str, down: bool) {
    // Each transition gets a new acknowledgement name. A cached virtiofs
    // attribute for a previous acknowledgement cannot satisfy this request.
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let action = if down { "down" } else { "up" };
    let request = format!("request-{slot}-{}-{action}", now.as_nanos());
    fs::write(control.join(&request), []).unwrap();
    let receipt = control.join(format!("{request}.ready"));
    let started = Instant::now();
    loop {
        if fs::read(&receipt).is_ok_and(|body| body == b"ready") {
            return;
        }
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "{slot} {action} not confirmed"
        );
        thread::sleep(Duration::from_millis(50));
    }
}

fn start(backend: &mut Backend, control: &Path, scope: &SessionScope) {
    call(
        backend,
        Command::Start {
            scope: scope.clone(),
            primary: member(control, Slot::A),
            role_generation: 1,
            membership_generation: 1,
            warm_stop_v1: false,
            options: DesktopTunnelOptions::default(),
        },
    );
}

fn stop(backend: &mut Backend, scope: &SessionScope) {
    let status = call(
        backend,
        Command::Stop {
            scope: scope.clone(),
        },
    );
    assert_eq!(status.session.phase, SessionPhase::Stopped);
    assert!(!status.cleanup_pending);
}

fn pf_tokens() -> Vec<(u32, u64)> {
    run("/sbin/pfctl", &["-s", "References"])
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let pid = fields.next()?.parse().ok()?;
            let token = fields.nth(1)?.parse().ok()?;
            Some((pid, token))
        })
        .collect()
}

fn cold_split(backend: &mut Backend, control: &Path, direct: SocketAddr) {
    let baseline_refs = pf_tokens();
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let primary = member(control, Slot::A);
        let parsed = parse_configuration(primary.configuration.expose()).unwrap();
        assert_eq!(
            backend
                .start(&parsed, &DesktopTunnelOptions::default())
                .unwrap(),
            ServiceTunnelState::Running
        );
        data("A\n");
        assert_eq!(
            backend.killswitch(KillSwitchAction::Arm).unwrap(),
            KillSwitchState::Enforced
        );
        assert_eq!(backend.stop().unwrap(), ServiceTunnelState::Stopped);
        assert!(tcp(direct).is_err());
        let refs = pf_tokens();
        let owned: Vec<_> = refs
            .iter()
            .filter(|row| !baseline_refs.contains(row))
            .collect();
        assert_eq!(owned.len(), 1);
        assert_eq!(owned[0].0, std::process::id());

        let split = DesktopTunnelOptions {
            excluded_ipv4_cidrs: vec![format!("{}/32", direct.ip())],
            policy_hash: Some("macos-native-fixture".into()),
            ..Default::default()
        };
        backend.refresh_blocked_killswitch_split(&split).unwrap();
        assert_eq!(tcp(direct).unwrap(), "direct\n");
        assert_eq!(pf_tokens(), refs);
        backend
            .refresh_blocked_killswitch_split(&DesktopTunnelOptions::default())
            .unwrap();
        assert!(tcp(direct).is_err());
        assert_eq!(pf_tokens(), refs);
        println!("cold add and remove kept the same PF enable reference");

        // Drop only the reference created by this disposable fixture.
        assert!(Process::new("/sbin/pfctl")
            .args(["-X", &owned[0].1.to_string()])
            .output()
            .unwrap()
            .status
            .success());
        let anchor = || {
            run(
                "/sbin/pfctl",
                &["-a", "com.apple/000.nelomai-killswitch", "-sr"],
            )
        };
        let previous = anchor();
        assert!(!previous.is_empty());
        assert!(backend.refresh_blocked_killswitch_split(&split).is_err());
        assert_eq!(anchor(), previous);
        assert_eq!(pf_tokens(), baseline_refs);
        println!("cold update refused the lost reference without rearming or overwriting rules");
    }));
    let stopped = backend.stop();
    let released = backend.killswitch(KillSwitchAction::Release);
    if let Err(failure) = result {
        eprintln!("cleanup after cold-split test failure: {stopped:?}; {released:?}");
        std::panic::resume_unwind(failure);
    }
    assert_eq!(released.unwrap(), KillSwitchState::Off);
    assert_eq!(tcp(direct).unwrap(), "direct\n");
    assert_eq!(pf_tokens(), baseline_refs);
}

#[test]
#[ignore = "requires root, an isolated VirtualMac and real host-only AWG peers"]
fn native_macos_awg_failover_and_killswitch_lifecycle() {
    assert_eq!(std::env::var("NELOMAI_PF_QA").as_deref(), Ok("1"));
    assert_eq!(unsafe { libc::geteuid() }, 0);
    assert!(run("/usr/sbin/sysctl", &["-n", "hw.model"]).contains("VirtualMac"));
    let root = env_path("NELOMAI_PF_QA_ROOT");
    let binaries = env_path("NELOMAI_PF_QA_ENGINES");
    let control = env_path("NELOMAI_PF_QA_CONTROL");
    let direct = std::env::var("NELOMAI_PF_QA_DIRECT")
        .unwrap()
        .parse()
        .unwrap();
    let service = std::env::var("NELOMAI_PF_QA_NETWORK_SERVICE").unwrap();
    let mode = std::env::var("NELOMAI_PF_QA_MODE").unwrap();
    let foreign_destination = "203.0.113.199";
    let foreign_route = || {
        run("/sbin/route", &["-n", "get", "-inet", foreign_destination])
            .lines()
            .filter(|line| {
                ["destination:", "interface:"]
                    .iter()
                    .any(|prefix| line.trim_start().starts_with(prefix))
            })
            .collect::<Vec<_>>()
            .join("\n")
    };
    let dns = || run("/usr/sbin/networksetup", &["-getdnsservers", &service]);
    for name in ["single", "pair"] {
        if !root.join(name).exists() {
            fs::create_dir(root.join(name)).unwrap();
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(root.join(name), fs::Permissions::from_mode(0o700)).unwrap();
        }
    }
    let single = PlatformBackend::new(
        binaries.join("wireguard-go"),
        binaries.join("amneziawg-go"),
        root.join("single"),
    )
    .unwrap()
    .with_killswitch_control(501)
    .unwrap();
    let factory = NativePairFactory::new(&root.join("pair"), RuntimeSlot::Latest, &binaries)
        .unwrap()
        .with_killswitch(&root.join("single"), 501);
    let mut backend = CompositeBackend::new(RuntimeSlot::Latest, single, factory).unwrap();

    let boot = run("/usr/sbin/sysctl", &["-n", "kern.bootsessionuuid"]);
    if mode == "after-reboot" {
        assert_ne!(boot, fs::read_to_string(root.join("boot-before")).unwrap());
        assert_eq!(
            backend.killswitch(KillSwitchAction::Status).unwrap(),
            KillSwitchState::Off
        );
        assert_eq!(tcp(direct).unwrap(), "direct\n");
        println!("reboot cleared native enforcement and restored direct traffic");
        return;
    }
    let foreign_dns = dns();
    let foreign_native_route = foreign_route();
    assert!(foreign_native_route.contains(foreign_destination));
    assert_eq!(
        backend.killswitch(KillSwitchAction::Status).unwrap(),
        KillSwitchState::Off
    );
    assert_eq!(tcp(direct).unwrap(), "direct\n");
    if mode == "before-reboot" {
        let primary = member(&control, Slot::A);
        let parsed = parse_configuration(primary.configuration.expose()).unwrap();
        assert_eq!(
            backend
                .start(&parsed, &DesktopTunnelOptions::default())
                .unwrap(),
            ServiceTunnelState::Running
        );
        data("A\n");
        backend.killswitch(KillSwitchAction::Arm).unwrap();
        assert_eq!(backend.stop().unwrap(), ServiceTunnelState::Stopped);
        assert!(tcp(direct).is_err());
        assert_eq!(dns(), foreign_dns);
        assert_eq!(foreign_route(), foreign_native_route);
        fs::write(root.join("boot-before"), boot).unwrap();
        println!("ordinary AWG stopped with PF still enforced for reboot test");
        return;
    }
    if mode == "cold-only" {
        cold_split(&mut backend, &control, direct);
        assert_eq!(foreign_route(), foreign_native_route);
        assert_eq!(dns(), foreign_dns);
        return;
    }
    assert_eq!(mode, "live");

    let first = scope(1);
    let next = scope(2);
    let clock = Instant::now();
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        start(&mut backend, &control, &first);
        until(&mut backend, clock, |s| s.primary_ready);
        data("A\n");
        assert_eq!(tcp(direct).unwrap(), "direct\n");
        assert_eq!(
            backend.killswitch(KillSwitchAction::Arm).unwrap(),
            KillSwitchState::Enforced
        );
        assert!(tcp(direct).is_err());
        println!("armed after real AWG A readiness and IPv4/IPv6 payload");
        let before = backend.current_redundancy_snapshot().unwrap();
        call(
            &mut backend,
            Command::Attach {
                scope: first.clone(),
                member: member(&control, Slot::B),
                expected_revision: before.session.local_revision,
                expected_network_epoch: before.session.network_epoch,
                expected_membership_generation: before.session.membership_generation,
                membership_generation: 2,
            },
        );
        until(&mut backend, clock, |s| s.primary_ready && s.standby_ready);
        signal(&control, "a", true);
        let promotion = until(&mut backend, clock, |s| s.session.active == Slot::B);
        assert!(!promotion.session.role_confirmed);
        data("B\n");
        assert!(tcp(direct).is_err());
        println!("real AWG failover A to B retained PF for both address families");

        signal(&control, "b", true);
        assert!(tcp("198.19.32.53:47161".parse().unwrap()).is_err());
        assert!(tcp("[fd42:43::53]:47161".parse().unwrap()).is_err());
        assert!(tcp(direct).is_err());
        stop(&mut backend, &first);
        assert_eq!(
            backend.killswitch(KillSwitchAction::Status).unwrap(),
            KillSwitchState::Enforced
        );
        assert!(tcp(direct).is_err());
        assert_eq!(foreign_route(), foreign_native_route);
        assert_eq!(dns(), foreign_dns);
        println!("lost both AWG peers and tore down both members while PF kept blocking");

        let split = DesktopTunnelOptions {
            excluded_ipv4_cidrs: vec![format!("{}/32", direct.ip())],
            policy_hash: Some("macos-native-fixture".into()),
            ..Default::default()
        };
        backend.refresh_blocked_killswitch_split(&split).unwrap();
        assert_eq!(tcp(direct).unwrap(), "direct\n");
        backend
            .refresh_blocked_killswitch_split(&DesktopTunnelOptions::default())
            .unwrap();
        assert!(tcp(direct).is_err());
        println!("native cold split update applied and removed the scoped direct permit");

        signal(&control, "a", false);
        start(&mut backend, &control, &next);
        until(&mut backend, clock, |s| s.primary_ready);
        data("A\n");
        assert!(tcp(direct).is_err());
        println!("same-boot AWG recovery reopened new native members under existing PF");
        stop(&mut backend, &next);
        stop(&mut backend, &next);
        for _ in 0..2 {
            assert_eq!(
                backend.killswitch(KillSwitchAction::Release).unwrap(),
                KillSwitchState::Off
            );
        }
        assert_eq!(tcp(direct).unwrap(), "direct\n");
        assert_eq!(foreign_route(), foreign_native_route);
        assert_eq!(dns(), foreign_dns);
        println!("repeated local Stop restored direct traffic and preserved foreign route/DNS");
    }));
    let tear_down = backend.shutdown();
    let released = backend.killswitch(KillSwitchAction::Release);
    signal(&control, "a", false);
    signal(&control, "b", false);
    if let Err(failure) = result {
        eprintln!("cleanup after test failure: {tear_down:?}; {released:?}");
        std::panic::resume_unwind(failure);
    }
    tear_down.unwrap();
    assert_eq!(released.unwrap(), KillSwitchState::Off);
}
