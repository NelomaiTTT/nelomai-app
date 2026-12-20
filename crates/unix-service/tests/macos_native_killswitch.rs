//! Native traffic acceptance in a disposable macOS VM with two fixture AWG peers.
#![cfg(target_os = "macos")]

use ipnet::IpNet;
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
    net::{IpAddr, Ipv6Addr, SocketAddr, TcpStream},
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

fn guard_rules() -> String {
    run(
        "/sbin/pfctl",
        &["-a", "com.apple/000.nelomai-killswitch", "-sr"],
    )
}

fn assert_no_tunnel_permits() {
    let rules = guard_rules();
    assert!(rules.contains("block drop out quick all"));
    assert!(
        !rules
            .lines()
            .any(|rule| rule.starts_with("pass out quick on utun")),
        "stopped tunnel still has a PF permit:\n{rules}"
    );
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
        wait_for_data(address.parse().unwrap(), reply);
    }
}

fn wait_for_data(address: SocketAddr, reply: &str) {
    let started = Instant::now();
    loop {
        match tcp(address) {
            Ok(actual) if actual == reply => return,
            response if started.elapsed() > Duration::from_secs(10) => {
                panic!("expected {reply:?} via {address}, got {response:?}");
            }
            _ => thread::sleep(Duration::from_millis(100)),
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

fn ordinary_live_split(
    backend: &mut Backend,
    control: &Path,
    direct: SocketAddr,
    dns: impl Fn() -> String,
    foreign_route: impl Fn() -> String,
) {
    let route_interface = || {
        run("/sbin/route", &["-n", "get", "-inet", "198.19.32.53"])
            .lines()
            .find_map(|line| line.trim().strip_prefix("interface: "))
            .unwrap()
            .to_owned()
    };
    let workers = || {
        run("/bin/ps", &["-ax", "-o", "pid=,comm="])
            .lines()
            .filter(|line| line.ends_with("/amneziawg-go"))
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    let ipv6_route = || run("/sbin/route", &["-n", "get", "-inet6", "fd42:43::53"]);
    let ipv6_covering = || {
        let endpoint = "fd42:43::53".parse::<std::net::IpAddr>().unwrap();
        run("/usr/sbin/netstat", &["-rn", "-f", "inet6"])
            .lines()
            .filter(|line| {
                line.split_whitespace()
                    .next()
                    .and_then(|first| first.parse::<ipnet::IpNet>().ok())
                    .is_some_and(|network| network.contains(&endpoint))
            })
            .collect::<Vec<_>>()
            .join("\n")
    };
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        assert!(backend.supports_live_split_refresh());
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
        data("A\n");
        let interface = route_interface();
        assert!(interface.starts_with("utun"));
        let original_workers = workers();
        assert!(!original_workers.is_empty());
        let live_dns = dns();
        let route = foreign_route();
        let before_ipv6_route = ipv6_route();
        let before_ipv6_covering = ipv6_covering();
        let refs = pf_tokens();
        assert!(tcp(direct).is_err());
        let split = DesktopTunnelOptions {
            excluded_ipv4_cidrs: vec![format!("{}/32", direct.ip()), "198.19.32.53/32".into()],
            policy_hash: Some("macos-native-live-split".into()),
            ..Default::default()
        };
        for _ in 0..2 {
            backend.refresh_live_split(&split).unwrap();
            assert_ne!(route_interface(), interface);
            assert_eq!(tcp(direct).unwrap(), "direct\n");
            let ipv6 = tcp("[fd42:43::53]:47161".parse().unwrap());
            assert_eq!(
                ipv6.as_deref().ok(),
                Some("A\n"),
                "IPv6 probe {ipv6:?}; routing before:\n{before_ipv6_route}\n{before_ipv6_covering}\nRouting after:\n{}\n{}",
                ipv6_route(),
                ipv6_covering()
            );
            assert_eq!(backend.status().unwrap(), ServiceTunnelState::Running);
            assert_eq!(
                backend.killswitch(KillSwitchAction::Status).unwrap(),
                KillSwitchState::Enforced
            );
            assert_eq!(workers(), original_workers);
            assert_eq!(dns(), live_dns);
            assert_eq!(foreign_route(), route);
            assert_eq!(pf_tokens(), refs);
        }
        backend
            .refresh_live_split(&DesktopTunnelOptions::default())
            .unwrap();
        assert_eq!(route_interface(), interface);
        data("A\n");
        assert!(tcp(direct).is_err());
        assert_eq!(workers(), original_workers);
        assert_eq!(dns(), live_dns);
        assert_eq!(foreign_route(), route);
        assert_eq!(pf_tokens(), refs);
        println!("ordinary live split added and removed /32s with the same AWG worker, utun, DNS, foreign route and PF reference");
    }));
    let stopped = backend.stop();
    let released = backend.killswitch(KillSwitchAction::Release);
    if let Err(failure) = result {
        eprintln!("cleanup after live-split test failure: {stopped:?}; {released:?}");
        std::panic::resume_unwind(failure);
    }
    assert_eq!(stopped.unwrap(), ServiceTunnelState::Stopped);
    assert_eq!(released.unwrap(), KillSwitchState::Off);
    assert_eq!(tcp(direct).unwrap(), "direct\n");
}

fn ordinary_ipv4_lease_lan(backend: &mut Backend, control: &Path, direct: SocketAddr) {
    let direct_v6: SocketAddr = std::env::var("NELOMAI_PF_QA_DIRECT_LAN6")
        .unwrap()
        .parse()
        .unwrap();
    let tunnel_v4 = "198.19.32.53:47161".parse().unwrap();
    let read_foreign = || {
        [("inet", "203.0.113/25"), ("inet6", "2001:db8:26::/64")].map(|(family, prefix)| {
            run("/usr/sbin/netstat", &["-rn", "-f", family])
                .lines()
                .find(|row| {
                    let mut fields = row.split_whitespace();
                    let destination = fields.next();
                    (destination == Some(prefix)
                        || (family == "inet" && destination == Some("203.0.113.0/25")))
                        && fields.nth(1).is_some_and(|flags| !flags.contains('G'))
                        && fields.next() == Some("en0")
                })
                .unwrap_or_else(|| panic!("missing foreign on-link fixture prefix {prefix}"))
                .to_owned()
        })
    };
    let no_foreign_permits = || {
        let anchor = guard_rules();
        assert!(anchor.contains("block drop out quick all"));
        for address in ["203.0.113.1", "2001:db8:26::1"].map(|ip| ip.parse::<IpAddr>().unwrap()) {
            let permit = anchor
                .lines()
                .filter(|rule| rule.starts_with("pass out quick "))
                .find(|rule| {
                    if rule.starts_with("pass out quick on lo0 ")
                        || rule.starts_with("pass out quick on utun")
                    {
                        return false;
                    }
                    let mut fields = rule.split_whitespace();
                    let destination = fields
                        .find(|field| *field == "to")
                        .and_then(|_| fields.next());
                    match destination {
                        Some("any") | None => true,
                        Some(network) => network.parse::<IpNet>().map_or_else(
                            |_| network.parse::<IpAddr>() == Ok(address),
                            |net| net.contains(&address),
                        ),
                    }
                });
            assert!(
                permit.is_none(),
                "unexpected PF permit covering {address}: {permit:?}"
            );
        }
    };
    let baseline_refs = pf_tokens();
    let foreign_rows = read_foreign();
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        wait_for_data(direct_v6, "lan6\n");
        let primary = member(control, Slot::A);
        let mut parsed = parse_configuration(primary.configuration.expose()).unwrap();
        parsed.addresses.retain(|address| address.addr().is_ipv4());
        for peer in &mut parsed.peers {
            peer.allowed_ips.retain(|net| net.addr().is_ipv4());
        }
        let lan = DesktopTunnelOptions {
            exclude_local_networks: true,
            ..Default::default()
        };
        let closed = DesktopTunnelOptions::default();
        assert_eq!(
            backend.start(&parsed, &lan).unwrap(),
            ServiceTunnelState::Running
        );
        wait_for_data(tunnel_v4, "A\n");
        assert_eq!(
            backend.killswitch(KillSwitchAction::Arm).unwrap(),
            KillSwitchState::Enforced
        );
        wait_for_data(direct, "direct\n");
        wait_for_data(direct_v6, "lan6\n");
        no_foreign_permits();
        let refs = pf_tokens();
        println!("IPv4-only AWG Start retained verified IPv4 and IPv6 LAN permissions");

        backend.refresh_live_split(&closed).unwrap();
        assert!(tcp(direct).is_err());
        assert!(tcp(direct_v6).is_err());
        wait_for_data(tunnel_v4, "A\n");
        backend.refresh_live_split(&lan).unwrap();
        wait_for_data(direct, "direct\n");
        wait_for_data(direct_v6, "lan6\n");
        no_foreign_permits();
        assert_eq!(pf_tokens(), refs);
        println!(
            "live LAN toggle blocked then restored both families without changing the PF token"
        );

        assert_eq!(backend.stop().unwrap(), ServiceTunnelState::Stopped);
        assert_eq!(backend.stop().unwrap(), ServiceTunnelState::Stopped);
        backend.refresh_blocked_killswitch_split(&closed).unwrap();
        assert!(tcp(direct).is_err());
        assert!(tcp(direct_v6).is_err());
        backend.refresh_blocked_killswitch_split(&lan).unwrap();
        assert!(tcp(direct).is_err());
        assert!(tcp(direct_v6).is_err());
        let explicit = DesktopTunnelOptions {
            excluded_ipv4_cidrs: vec![format!("{}/32", direct.ip())],
            ..lan.clone()
        };
        backend.refresh_blocked_killswitch_split(&explicit).unwrap();
        wait_for_data(direct, "direct\n");
        assert!(tcp(direct_v6).is_err());
        backend.refresh_blocked_killswitch_split(&lan).unwrap();
        assert!(tcp(direct).is_err());
        no_foreign_permits();
        assert_eq!(pf_tokens(), refs);
        assert_eq!(read_foreign(), foreign_rows);
        println!("two Stops and blocked explicit split refresh preserved foreign routes and the PF token");
        assert_eq!(
            backend.start(&parsed, &lan).unwrap(),
            ServiceTunnelState::Running
        );
        wait_for_data(tunnel_v4, "A\n");
        wait_for_data(direct_v6, "lan6\n");
        let journal = env_path("NELOMAI_PF_QA_ROOT").join("single/killswitch/macos-pf.json");
        let withheld = journal.with_extension("qa-withheld");
        let rules = guard_rules();
        fs::rename(&journal, &withheld).unwrap();
        let unconfirmed = backend.stop();
        fs::rename(&withheld, &journal).unwrap();
        assert!(unconfirmed.is_err());
        assert_eq!(guard_rules(), rules);
        wait_for_data(tunnel_v4, "A\n");
        assert_eq!(backend.stop().unwrap(), ServiceTunnelState::Stopped);
        assert_no_tunnel_permits();
        assert_eq!(pf_tokens(), refs);
        println!("retained IPv4-only Start restored IPv6 LAN and retried Stop after journal loss");
        if std::env::var("NELOMAI_PF_QA_RENUMBER_LAN6").as_deref() == Ok("1") {
            blocked_ipv6_lan_renumber(backend, direct_v6);
        }
    }));
    let stopped = backend.stop();
    let released = backend.killswitch(KillSwitchAction::Release);
    if let Err(failure) = result {
        eprintln!("cleanup after LAN test failure: {stopped:?}; {released:?}");
        std::panic::resume_unwind(failure);
    }
    assert_eq!(stopped.unwrap(), ServiceTunnelState::Stopped);
    assert_eq!(released.unwrap(), KillSwitchState::Off);
    assert_eq!(pf_tokens(), baseline_refs);
    assert_eq!(read_foreign(), foreign_rows);
}

fn blocked_ipv6_lan_renumber(backend: &mut Backend, peer: SocketAddr) {
    let gateway = std::env::var("NELOMAI_PF_QA_RENUMBER_GATEWAY6").unwrap();
    assert!(matches!(gateway.split_once('%'), Some((ip, "en0"))
        if ip.parse::<Ipv6Addr>().is_ok_and(|ip| ip.is_unicast_link_local())));
    let destination = peer.ip().to_string();
    let setup = run("/sbin/ifconfig", &["en0"]);
    let existing: Vec<_> = setup
        .lines()
        .filter_map(
            |row| match row.split_whitespace().collect::<Vec<_>>().as_slice() {
                ["inet6", address, "prefixlen", "64", ..]
                    if format!("{address}/64")
                        .parse::<IpNet>()
                        .is_ok_and(|net| net.contains(&peer.ip())) =>
                {
                    Some(*address)
                }
                _ => None,
            },
        )
        .collect();
    let [address] = existing.as_slice() else {
        panic!("renumber fixture requires one assigned /64 address on en0");
    };
    let before = guard_rules();
    let remove = || run("/sbin/ifconfig", &["en0", "inet6", address, "delete"]);
    let assign = |length| {
        run(
            "/sbin/ifconfig",
            &["en0", "inet6", address, "prefixlen", length, "alias"],
        )
    };
    remove();
    let mut assigned = false;
    let mut routed = false;
    let probe = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        assign("128");
        assigned = true;
        let deadline = Instant::now() + Duration::from_secs(8);
        loop {
            let current = run("/sbin/ifconfig", &["en0"]);
            if current.lines().any(|row| {
                row.contains(&format!("{address} prefixlen 128"))
                    && !row.contains("tentative")
                    && !row.contains("duplicated")
            }) {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "IPv6 fixture address unavailable"
            );
            thread::sleep(Duration::from_millis(100));
        }
        // Keep a working gateway path to the host fixture after losing its
        // on-link prefix. The same probe must work after PF Release.
        run(
            "/sbin/route",
            &["-n", "add", "-inet6", "-host", &destination, &gateway],
        );
        routed = true;
        assert_eq!(guard_rules(), before);
        assert!(tcp(peer).is_err(), "retained PF permitted the obsolete /64");
        assert_eq!(
            backend.killswitch(KillSwitchAction::Release).unwrap(),
            KillSwitchState::Off
        );
        wait_for_data(peer, "lan6\n");
    }));
    if routed {
        run(
            "/sbin/route",
            &["-n", "delete", "-inet6", "-host", &destination, &gateway],
        );
    }
    if assigned {
        remove();
    }
    assign("64");
    if let Err(failure) = probe {
        std::panic::resume_unwind(failure);
    }
    println!("retained PF cut off the obsolete IPv6 /64 without a policy reload");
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
    if mode == "pre-route" {
        for paired in [false, true] {
            assert_eq!(
                backend.killswitch(KillSwitchAction::Status).unwrap(),
                KillSwitchState::Off
            );
            assert_eq!(tcp(direct).unwrap(), "direct\n");
            let options = DesktopTunnelOptions {
                protect_start: true,
                ..Default::default()
            };
            let primary = member(&control, Slot::A);
            let session = scope(1);
            let observer = thread::spawn(move || {
                let deadline = Instant::now() + Duration::from_secs(12);
                loop {
                    let route = run("/sbin/route", &["-n", "get", "198.19.32.53"]);
                    if route.contains("interface: utun") {
                        assert!(guard_rules().contains("block drop out quick all"));
                        assert!(tcp(direct).is_err());
                        break;
                    }
                    assert!(Instant::now() < deadline, "VPN route missing");
                    thread::sleep(Duration::from_millis(10));
                }
            });
            if paired {
                call(
                    &mut backend,
                    Command::Start {
                        scope: session.clone(),
                        primary,
                        role_generation: 1,
                        membership_generation: 1,
                        warm_stop_v1: false,
                        options,
                    },
                );
            } else {
                let parsed = parse_configuration(primary.configuration.expose()).unwrap();
                assert_eq!(
                    backend.start(&parsed, &options).unwrap(),
                    ServiceTunnelState::Running
                );
            }
            observer.join().unwrap();
            assert_eq!(
                backend.killswitch(KillSwitchAction::Status).unwrap(),
                KillSwitchState::Enforced
            );
            if paired {
                stop(&mut backend, &session);
            } else {
                backend.stop().unwrap();
            }
            assert_no_tunnel_permits();
            assert!(tcp(direct).is_err());
            assert_eq!(
                backend.killswitch(KillSwitchAction::Release).unwrap(),
                KillSwitchState::Off
            );
            assert_eq!(tcp(direct).unwrap(), "direct\n");
            println!("PF enforced at first observed route and after Stop, paired={paired}");
        }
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
    if mode == "ordinary-live" {
        ordinary_live_split(&mut backend, &control, direct, dns, foreign_route);
        assert_eq!(foreign_route(), foreign_native_route);
        assert_eq!(dns(), foreign_dns);
        return;
    }
    if mode == "ordinary-ipv4-lease-lan" {
        ordinary_ipv4_lease_lan(&mut backend, &control, direct);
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
        let active_rules = guard_rules();
        let active_refs = pf_tokens();
        let reserve = member(&control, Slot::B);
        let lease = reserve.lease_id.clone();
        call(
            &mut backend,
            Command::StageCandidate {
                scope: first.clone(),
                member: reserve,
                expected_revision: before.session.local_revision,
                expected_network_epoch: before.session.network_epoch,
                expected_membership_generation: before.session.membership_generation,
            },
        );
        let staged = backend.current_redundancy_snapshot().unwrap();
        assert_ne!(guard_rules(), active_rules);
        call(
            &mut backend,
            Command::RemoveStandby {
                scope: first.clone(),
                slot: Slot::B,
                lease_id: lease,
                expected_revision: staged.session.local_revision,
                expected_network_epoch: staged.session.network_epoch,
                expected_membership_generation: staged.session.membership_generation,
            },
        );
        let before = backend.current_redundancy_snapshot().unwrap();
        assert_eq!(before.session.active, Slot::A);
        assert_eq!(guard_rules(), active_rules);
        assert_eq!(pf_tokens(), active_refs);
        data("A\n");
        assert!(tcp(direct).is_err());
        println!("native standby removal restored exact A-only PF rules and token while A delivered traffic");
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
        assert_no_tunnel_permits();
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
        assert_no_tunnel_permits();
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
