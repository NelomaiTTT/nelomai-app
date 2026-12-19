use super::*;
use defguard_wireguard_rs::key::Key;
use std::{net::UdpSocket, sync::mpsc};

fn network_namespace() {
    assert_eq!(
        unsafe { libc::unshare(libc::CLONE_NEWNET | libc::CLONE_NEWNS) },
        0,
        "{}",
        std::io::Error::last_os_error()
    );
    // sysfs network devices belong to the network namespace in which it was
    // mounted. The backend reads the kernel's netdev_group ownership proof.
    for args in [
        &["--make-rprivate", "/"][..],
        &["-t", "sysfs", "sysfs", "/sys"],
    ] {
        assert!(Command::new("/usr/bin/mount")
            .args(args)
            .status()
            .unwrap()
            .success());
    }
    ip(&["link", "set", "lo", "up"]);
}

fn ip(args: &[&str]) -> String {
    let output = Command::new(ip_command().unwrap())
        .args(args)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

fn wireguard_configuration(
    own: &Key,
    peer: &Key,
    address: &str,
    remote_inner: &str,
    endpoint: &str,
    port: u16,
) -> ParsedConfiguration {
    crate::parse_configuration(&format!(
        "[Interface]\nPrivateKey = {own}\nAddress = {address}/32\nListenPort = {port}\n\
         [Peer]\nPublicKey = {}\nAllowedIPs = {remote_inner}/32\nEndpoint = {endpoint}\n",
        peer.public_key()
    ))
    .unwrap()
}

fn set_wireguard_endpoint(peer: &Key, endpoint: &str) {
    let adapter = ResourceMode::Single.linux_interface(TunnelTransport::WireGuard);
    set_endpoint_on(adapter, peer, endpoint);
}

fn set_endpoint_on(adapter: &str, peer: &Key, endpoint: &str) {
    assert!(Command::new("wg")
        .args([
            "set",
            adapter,
            "peer",
            &peer.public_key().to_string(),
            "endpoint",
            endpoint,
        ])
        .status()
        .unwrap()
        .success());
}

fn bridged_lan() {
    ip(&["link", "add", "ks-lan", "type", "bridge"]);
    ip(&[
        "link", "add", "ks-port", "type", "veth", "peer", "name", "ks-peer",
    ]);
    ip(&["link", "set", "ks-port", "master", "ks-lan"]);
    for link in ["ks-lan", "ks-port", "ks-peer"] {
        ip(&["link", "set", link, "up"]);
    }
    ip(&["address", "add", "198.18.5.1/24", "dev", "ks-lan"]);
}

#[test]
#[ignore = "requires Linux with nft, ip and CAP_SYS_ADMIN for private network namespaces"]
fn retained_guard_blocks_ipv4_routed_via_ipv6_on_the_lan() {
    network_namespace();
    bridged_lan();
    ip(&[
        "-6",
        "address",
        "add",
        "fd32:4::1/64",
        "dev",
        "ks-lan",
        "nodad",
    ]);
    let root = tempfile::tempdir().unwrap();
    let boot = boot_identity().unwrap();
    let mut guard = Guard::open(root.path(), &boot, 1000).unwrap();
    guard
        .apply(
            &PeerPolicy::from_endpoints(Vec::new(), Vec::new()).with_lan_bypasses(vec![
                crate::member_network::policy::LanBypass {
                    network: "198.18.5.0/24".parse().unwrap(),
                    interface: "ks-lan".into(),
                    ifindex: kernel_interface_index("ks-lan").unwrap(),
                },
            ]),
            &[],
        )
        .unwrap();
    drop(guard);
    ip(&[
        "-4",
        "route",
        "add",
        "198.18.5.3/32",
        "via",
        "inet6",
        "fd32:4::2",
        "dev",
        "ks-lan",
    ]);
    let socket = UdpSocket::bind("198.18.5.1:0").unwrap();
    assert_eq!(
        socket
            .send_to(b"routed", "198.18.5.3:49220")
            .unwrap_err()
            .raw_os_error(),
        Some(libc::EPERM)
    );
    let mut guard = Guard::open(root.path(), &boot, 1000).unwrap();
    assert_eq!(guard.status().unwrap(), KillSwitchState::Enforced);
    assert_eq!(
        socket
            .send_to(b"automatic", "198.18.5.4:49220")
            .unwrap_err()
            .raw_os_error(),
        Some(libc::EPERM)
    );
    guard
        .apply(
            &PeerPolicy::from_endpoints(Vec::new(), vec!["198.18.5.4/32".parse().unwrap()]),
            &[],
        )
        .unwrap();
    socket.send_to(b"explicit", "198.18.5.4:49220").unwrap();
    guard.release().unwrap();
}

#[test]
#[ignore = "requires Linux with nft, ip and CAP_SYS_ADMIN for private network namespaces"]
fn guard_reopens_and_releases_with_a_numeric_lan_interface_name() {
    network_namespace();
    bridged_lan();
    ip(&["link", "set", "ks-lan", "down"]);
    ip(&["link", "set", "ks-lan", "name", "123"]);
    ip(&["link", "set", "123", "up"]);
    let index = kernel_interface_index("123").unwrap();
    assert_ne!(index, 123);
    ip(&[
        "-6",
        "address",
        "add",
        "fd32:4::1/64",
        "dev",
        "123",
        "nodad",
    ]);
    let root = tempfile::tempdir().unwrap();
    let boot = boot_identity().unwrap();
    let open = || Guard::open(root.path(), &boot, 1000).unwrap();
    let mut guard = open();
    let policy = PeerPolicy::from_endpoints(Vec::new(), Vec::new()).with_lan_bypasses(vec![
        crate::member_network::policy::LanBypass {
            network: "fd32:4::/64".parse().unwrap(),
            interface: "123".into(),
            ifindex: index,
        },
    ]);
    guard.apply(&policy, &[]).unwrap();
    drop(guard);
    let mut guard = open();
    assert_eq!(guard.status().unwrap(), KillSwitchState::Enforced);
    guard.release().unwrap();
    // The old textual nft command interpreted this name as the index operand.
    ip(&["link", "add", &index.to_string(), "type", "dummy"]);
    guard.apply(&policy, &[]).unwrap();
    let socket = UdpSocket::bind("[fd32:4::1]:0").unwrap();
    socket.send_to(b"on link", "[fd32:4::2]:49220").unwrap();
    guard.release().unwrap();
    assert_eq!(guard.status().unwrap(), KillSwitchState::Off);
}

#[test]
#[ignore = "requires Linux with nft, ip and CAP_SYS_ADMIN for private network namespaces"]
fn repeated_guard_apply_requires_current_ipv6_lan_assignment() {
    network_namespace();
    bridged_lan();
    for address in ["fd32:4::1/64", "fd32:5::1/64"] {
        ip(&["-6", "address", "add", address, "dev", "ks-lan", "nodad"]);
    }
    let root = tempfile::tempdir().unwrap();
    let mut guard = Guard::open(root.path(), &boot_identity().unwrap(), 1000).unwrap();
    let ifindex = kernel_interface_index("ks-lan").unwrap();
    let policy = PeerPolicy::from_endpoints(Vec::new(), Vec::new()).with_lan_bypasses(
        ["fd32:4::/64", "fd32:5::/64"]
            .into_iter()
            .map(|network| crate::member_network::policy::LanBypass {
                network: network.parse().unwrap(),
                interface: "ks-lan".into(),
                ifindex,
            })
            .collect(),
    );
    guard.apply(&policy, &[]).unwrap();
    let socket = UdpSocket::bind("[fd32:5::1]:0").unwrap();
    let old_lan = || socket.send_to(b"old LAN", "[fd32:4::2]:49220");
    old_lan().unwrap();

    ip(&["-6", "address", "del", "fd32:4::1/64", "dev", "ks-lan"]);
    ip(&[
        "-6",
        "route",
        "add",
        "fd32:4::/64",
        "dev",
        "ks-lan",
        "proto",
        "static",
    ]);
    for rearm in [false, true] {
        if rearm {
            guard.release().unwrap();
        }
        guard.apply(&policy, &[]).unwrap();
        assert_eq!(old_lan().unwrap_err().raw_os_error(), Some(libc::EPERM));
        socket.send_to(b"current LAN", "[fd32:5::2]:49220").unwrap();
    }
    guard.release().unwrap();
}

#[test]
#[ignore = "requires Linux with nft, ip, WireGuard and CAP_SYS_ADMIN for private network namespaces"]
fn redundant_guard_refuses_a_member_whose_live_udp_peer_has_roamed() {
    exercise_primary_guard(false);
}

#[test]
#[ignore = "requires Linux with nft, ip, WireGuard and CAP_SYS_ADMIN for private network namespaces"]
fn protected_primary_blocks_direct_traffic_before_late_arm() {
    exercise_primary_guard(true);
}

fn exercise_primary_guard(protect_start: bool) {
    use crate::member_network::diagnostic::PairKillSwitchRefresh;
    use crate::member_network::session::NetworkPolicy;
    use nelomai_client_tunnel::redundancy::{
        network::{RouteScope, RouteValue},
        Slot,
    };
    use nelomai_contracts::{HealthProbeKind, RedundantHealthProbe, RuntimeSlot};
    use std::os::unix::fs::DirBuilderExt;

    network_namespace();
    bridged_lan();
    let root = tempfile::tempdir().unwrap();
    let pair_root = root.path().join("pair");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&pair_root)
        .unwrap();
    let scope = SessionScope {
        runtime: RuntimeSlot::Latest,
        runtime_generation: 1,
        session_id: "72cc17e2-0000-4000-8000-000000000001".into(),
        connection_generation: 1,
    };
    let boot = boot_identity().unwrap();
    let refresh = PairKillSwitchRefresh::default();
    let mut pair = crate::member_network::factory::open_linux_pair(
        &pair_root,
        scope.clone(),
        Path::new("/no-userspace-backend"),
    )
    .unwrap()
    .with_guard(
        Guard::open(root.path(), &boot, 1000).unwrap(),
        refresh.clone(),
    );
    let primary = Key::generate();
    let standby = Key::generate();
    let config_a = wireguard_configuration(
        &Key::generate(),
        &primary,
        "10.207.0.1",
        "10.207.0.2",
        "198.18.5.2:49218",
        49217,
    );
    let config_b = wireguard_configuration(
        &Key::generate(),
        &standby,
        "10.207.0.1",
        "10.207.0.2",
        "198.18.5.3:49220",
        49219,
    );
    let probe = |target: &str| RedundantHealthProbe {
        kind: HealthProbeKind::DnsA,
        target_ipv4: target.parse().unwrap(),
        query_name: "example.com".into(),
        timeout_ms: 1000,
    };
    let physical = "198.18.5.0/24".parse().unwrap();
    let policy = |endpoints: &[&str]| NetworkPolicy {
        exclusions: endpoints
            .iter()
            .map(|endpoint| endpoint.parse().unwrap())
            .collect(),
        existing: vec![physical],
        retained_routes: vec![RouteValue {
            scope: RouteScope::Global,
            destination: physical,
            interface: kernel_interface_index("ks-lan").unwrap(),
            gateway: None,
            metric: 0,
        }],
        split_bypasses: Vec::new(),
        lan_bypasses: Vec::new(),
        dns_services: Vec::new(),
        metric: 42,
    };
    let direct = UdpSocket::bind("198.18.5.1:0").unwrap();
    let send = || direct.send_to(b"direct", "198.18.5.4:49222");
    send().unwrap();
    pair.start_primary_with_guard(
        &scope,
        Slot::A,
        &config_a,
        probe("10.207.0.2"),
        policy(&["198.18.5.2/32"]),
        protect_start,
    )
    .unwrap();
    if protect_start {
        let mut guard = Guard::open(root.path(), &boot, 1000).unwrap();
        assert_eq!(guard.status().unwrap(), KillSwitchState::Enforced);
        assert_eq!(send().unwrap_err().raw_os_error(), Some(libc::EPERM));
        pair.arm_killswitch(&scope).unwrap();
        pair.close(&scope).unwrap();
        assert_eq!(send().unwrap_err().raw_os_error(), Some(libc::EPERM));
        guard.release().unwrap();
        send().unwrap();
        return;
    }
    let adapter = |slot| ResourceMode::Member(slot).linux_interface(TunnelTransport::WireGuard);
    set_endpoint_on(adapter(TunnelSlot::A), &primary, "198.18.5.4:49222");
    assert!(
        pair.arm_killswitch(&scope).is_err(),
        "Arm cannot approve a stale primary UDP tuple"
    );
    let mut guard = Guard::open(root.path(), &boot, 1000).unwrap();
    assert_eq!(guard.status().unwrap(), KillSwitchState::Off);

    set_endpoint_on(adapter(TunnelSlot::A), &primary, "198.18.5.2:49218");
    pair.arm_killswitch(&scope).unwrap();
    pair.add_standby(
        &scope,
        Slot::B,
        &config_b,
        probe("10.207.0.2"),
        policy(&["198.18.5.2/32", "198.18.5.3/32"]),
    )
    .unwrap();
    set_endpoint_on(adapter(TunnelSlot::B), &standby, "198.18.5.4:49222");
    assert!(
        pair.select_active(&scope, Slot::A).is_err(),
        "guard republish must also verify the still-live standby"
    );
    let events = refresh.take();
    assert_eq!(events.len(), 1);
    assert!(events[0].contains(
        "stage=kill_switch_refresh; origin=peer_endpoint; cause=member_endpoint_unconfirmed"
    ));
    assert_eq!(guard.status().unwrap(), KillSwitchState::Enforced);
    set_endpoint_on(adapter(TunnelSlot::A), &primary, "198.18.5.4:49222");
    pair.remove_standby(&scope, Slot::B).unwrap();
    assert_eq!(kernel_interface_index(adapter(TunnelSlot::B)).unwrap(), 0);
    pair.close(&scope).unwrap();
    assert_eq!(kernel_interface_index(adapter(TunnelSlot::A)).unwrap(), 0);
    assert_eq!(kernel_interface_index(adapter(TunnelSlot::B)).unwrap(), 0);
    guard.release().unwrap();
}

#[test]
#[ignore = "requires Linux with ip, WireGuard and CAP_SYS_ADMIN for private network namespaces"]
fn idle_ticks_keep_live_split_usable_after_unrelated_route_churn() {
    network_namespace();
    bridged_lan();
    let root = tempfile::tempdir().unwrap();
    let mut backend = LinuxBackend::new("/no-userspace-backend", root.path()).unwrap();
    let config = wireguard_configuration(
        &Key::generate(),
        &Key::generate(),
        "10.207.0.1",
        "10.207.0.2",
        "198.18.5.2:49218",
        49217,
    );
    let normal = DesktopTunnelOptions::default();
    backend.start(&config, &normal).unwrap();
    let owned = || ip(&["route", "show", "exact", "10.207.0.2/32"]);
    let original = owned();
    assert!(!original.is_empty());

    ip(&["route", "add", "198.18.6.10/32", "dev", "ks-lan"]);
    let foreign = || ip(&["route", "show", "exact", "198.18.6.10/32"]);
    let expected_foreign = foreign();
    assert!(!expected_foreign.is_empty());
    let batch = root.path().join("route-churn");
    std::fs::write(
        &batch,
        "route add 198.18.6.11/32 dev ks-lan\nroute del 198.18.6.11/32 dev ks-lan\n".repeat(16),
    )
    .unwrap();
    for tick in 1..=16 {
        ip(&["-batch", batch.to_str().unwrap()]);
        backend.tick(tick * 100).unwrap();
    }

    let excluding = DesktopTunnelOptions {
        policy_hash: Some("exclude-after-idle-churn".into()),
        excluded_ipv4_cidrs: vec!["10.207.0.2/32".into()],
        ..Default::default()
    };
    backend.refresh_live_split(&excluding).unwrap();
    assert!(owned().is_empty());
    backend.refresh_live_split(&normal).unwrap();
    assert_eq!(owned(), original);
    backend.stop().unwrap();
    assert_eq!(foreign(), expected_foreign);
}

#[test]
#[ignore = "requires Linux with nft, ip, WireGuard and CAP_SYS_ADMIN for private network namespaces"]
fn live_split_commits_the_current_wireguard_peer_permit() {
    network_namespace();
    bridged_lan();
    let root = tempfile::tempdir().unwrap();
    let mut backend = LinuxBackend::new("/no-userspace-backend", root.path())
        .and_then(|backend| backend.with_killswitch_control(1000))
        .unwrap();
    let peer = Key::generate();
    let config = wireguard_configuration(
        &Key::generate(),
        &peer,
        "10.207.0.1",
        "10.207.0.2",
        "198.18.5.2:49218",
        49217,
    );
    let previous = DesktopTunnelOptions {
        policy_hash: Some("allow-new-peer-before-roaming".into()),
        excluded_ipv4_cidrs: vec!["198.18.5.3/32".into()],
        ..Default::default()
    };
    backend.start(&config, &previous).unwrap();
    backend.killswitch(KillSwitchAction::Arm).unwrap();
    set_wireguard_endpoint(&peer, "198.18.5.3:49220");
    let socket = UdpSocket::bind("198.18.5.1:0").unwrap();
    socket.send_to(b"bypass", "198.18.5.3:49220").unwrap();
    backend
        .refresh_live_split(&DesktopTunnelOptions::default())
        .unwrap();
    let assert_scope = || {
        socket.send_to(b"current peer", "198.18.5.3:49220").unwrap();
        for rejected in ["198.18.5.2:49218", "198.18.5.3:49218"] {
            assert_eq!(
                socket
                    .send_to(b"blocked", rejected)
                    .unwrap_err()
                    .raw_os_error(),
                Some(libc::EPERM)
            );
        }
    };
    assert_scope();
    backend.tick(100).unwrap();
    assert_scope();
    backend.killswitch(KillSwitchAction::Release).unwrap();
    assert_eq!(
        backend.killswitch(KillSwitchAction::Arm).unwrap(),
        KillSwitchState::Enforced
    );
    assert_scope();
    backend.stop().unwrap();
}

#[test]
#[ignore = "requires Linux with nft, ip, WireGuard and CAP_SYS_ADMIN for private network namespaces"]
fn arm_requires_current_wireguard_peer_egress_outside_the_tunnel() {
    network_namespace();
    bridged_lan();
    let root = tempfile::tempdir().unwrap();
    let mut backend = LinuxBackend::new("/no-userspace-backend", root.path())
        .and_then(|backend| backend.with_killswitch_control(1000))
        .unwrap();
    let peer = Key::generate();
    let config = wireguard_configuration(
        &Key::generate(),
        &peer,
        "10.207.0.1",
        "10.207.0.2",
        "198.18.5.2:49218",
        49217,
    );
    backend
        .start(&config, &DesktopTunnelOptions::default())
        .unwrap();
    set_wireguard_endpoint(&peer, "10.207.0.2:49220");
    assert!(ip(&["route", "get", "10.207.0.2"])
        .contains(ResourceMode::Single.linux_interface(TunnelTransport::WireGuard)));
    assert_eq!(
        backend
            .killswitch(KillSwitchAction::Arm)
            .unwrap_err()
            .code(),
        "desktop_killswitch_unconfirmed"
    );
    assert_eq!(
        backend.killswitch(KillSwitchAction::Status).unwrap(),
        KillSwitchState::Off
    );

    set_wireguard_endpoint(&peer, "198.18.5.3:49220");
    assert_eq!(
        backend.killswitch(KillSwitchAction::Arm).unwrap(),
        KillSwitchState::Enforced
    );
    let socket = UdpSocket::bind("198.18.5.1:0").unwrap();
    socket
        .send_to(b"verified peer", "198.18.5.3:49220")
        .unwrap();
    assert_eq!(
        socket
            .send_to(b"stale peer", "198.18.5.2:49218")
            .unwrap_err()
            .raw_os_error(),
        Some(libc::EPERM)
    );

    set_wireguard_endpoint(&peer, "10.207.0.2:49220");
    assert_eq!(
        backend
            .killswitch(KillSwitchAction::Arm)
            .unwrap_err()
            .code(),
        "desktop_killswitch_unconfirmed"
    );
    assert_eq!(
        backend.killswitch(KillSwitchAction::Status).unwrap(),
        KillSwitchState::Enforced
    );
    socket
        .send_to(b"last confirmed peer", "198.18.5.3:49220")
        .unwrap();
    backend.stop().unwrap();
}

#[test]
#[ignore = "requires Linux with nft, ip, WireGuard and CAP_SYS_ADMIN for private network namespaces"]
fn protected_single_blocks_direct_traffic_before_route_setup() {
    network_namespace();
    bridged_lan();
    let root = tempfile::tempdir().unwrap();
    let mut backend = LinuxBackend::new("/no-userspace-backend", root.path())
        .and_then(|backend| backend.with_killswitch_control(1000))
        .unwrap();
    let peer = Key::generate();
    let config = wireguard_configuration(
        &Key::generate(),
        &peer,
        "10.207.0.1",
        "10.207.0.2",
        "198.18.5.2:49218",
        49217,
    );
    let direct = UdpSocket::bind("198.18.5.1:0").unwrap();
    let send = move || direct.send_to(b"direct", "198.18.5.4:49222");
    send().unwrap();
    backend.before_route_setup = Some(Box::new(move || {
        assert_eq!(send().unwrap_err().raw_os_error(), Some(libc::EPERM));
    }));
    let options = DesktopTunnelOptions {
        protect_start: true,
        ..Default::default()
    };
    backend.start(&config, &options).unwrap();
    assert!(backend.before_route_setup.is_none());
    assert_eq!(
        backend.killswitch(KillSwitchAction::Status).unwrap(),
        KillSwitchState::Enforced
    );
    backend.stop().unwrap();
    backend.killswitch(KillSwitchAction::Release).unwrap();
    UdpSocket::bind("198.18.5.1:0")
        .unwrap()
        .send_to(b"direct", "198.18.5.4:49222")
        .unwrap();
}

fn assert_retained_start_refuses_roamed_peer(after_filter: bool) {
    network_namespace();
    bridged_lan();
    let root = tempfile::tempdir().unwrap();
    let mut backend = LinuxBackend::new("/no-userspace-backend", root.path())
        .and_then(|backend| backend.with_killswitch_control(1000))
        .unwrap();
    let peer = Key::generate();
    let config = wireguard_configuration(
        &Key::generate(),
        &peer,
        "10.207.0.1",
        "10.207.0.2",
        "198.18.5.2:49218",
        49217,
    );
    let options = DesktopTunnelOptions::default();
    backend.start(&config, &options).unwrap();
    backend.killswitch(KillSwitchAction::Arm).unwrap();
    backend.stop().unwrap();
    assert_eq!(
        backend.killswitch(KillSwitchAction::Status).unwrap(),
        KillSwitchState::Enforced
    );

    let roam = Some(Box::new(move || {
        set_wireguard_endpoint(&peer, "198.18.5.3:49220");
    }) as Box<dyn FnOnce() + Send>);
    if after_filter {
        backend.after_retained_guard_apply = roam;
    } else {
        backend.before_retained_guard_apply = roam;
    }
    let result = backend.start(&config, &options);
    assert!(matches!(result, Err(error) if error.code() == "desktop_killswitch_unconfirmed"));
    assert_ne!(backend.status().unwrap(), ServiceTunnelState::Running);
    assert_eq!(
        backend.killswitch(KillSwitchAction::Status).unwrap(),
        KillSwitchState::Enforced
    );
    backend.stop().unwrap();
    backend.killswitch(KillSwitchAction::Release).unwrap();
}

#[test]
#[ignore = "requires Linux with nft, ip, WireGuard and CAP_SYS_ADMIN for private network namespaces"]
fn retained_start_refuses_a_peer_that_roamed_before_filter_apply() {
    assert_retained_start_refuses_roamed_peer(false);
}

#[test]
#[ignore = "requires Linux with nft, ip, WireGuard and CAP_SYS_ADMIN for private network namespaces"]
fn retained_start_refuses_a_peer_that_roamed_during_filter_apply() {
    assert_retained_start_refuses_roamed_peer(true);
}

#[test]
#[ignore = "requires Linux with nft, ip, WireGuard and CAP_SYS_ADMIN for private network namespaces"]
fn cold_status_and_retained_start_upgrade_legacy_flat_lan() {
    network_namespace();
    bridged_lan();
    let root = tempfile::tempdir().unwrap();
    let reopen = || {
        LinuxBackend::new("/no-userspace-backend", root.path())
            .and_then(|backend| backend.with_killswitch_control(1000))
            .unwrap()
    };
    let config = wireguard_configuration(
        &Key::generate(),
        &Key::generate(),
        "10.207.0.1",
        "10.207.0.2",
        "198.18.5.2:49218",
        49217,
    );
    let mut previous = reopen();
    previous
        .start(
            &config,
            &DesktopTunnelOptions {
                policy_hash: Some("legacy-flat-lan".into()),
                excluded_ipv4_cidrs: vec!["198.18.5.0/24".into()],
                ..Default::default()
            },
        )
        .unwrap();
    previous.killswitch(KillSwitchAction::Arm).unwrap();
    previous.stop().unwrap();
    drop(previous);

    // Older versions saved only the batch digest, and rendered both manual
    // and automatic LAN bypasses as the native prefix-only allow above.
    let journal = root.path().join("killswitch/linux-killswitch.json");
    let mut record: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&journal).unwrap()).unwrap();
    let claim = record["state"]["claim"].as_object_mut().unwrap();
    assert!(claim.remove("rule_hashes").is_some());
    assert!(claim.remove("lan_families").is_some());
    std::fs::write(&journal, serde_json::to_vec(&record).unwrap()).unwrap();

    let mut current = reopen();
    assert_eq!(
        current
            .killswitch(KillSwitchAction::Status)
            .unwrap_err()
            .code(),
        "legacy_linux_lan_policy_unconfirmed"
    );
    let socket = UdpSocket::bind("198.18.5.1:0").unwrap();
    socket
        .send_to(b"old flat LAN scope", "198.18.5.3:49220")
        .unwrap();
    assert_eq!(
        current
            .start(
                &config,
                &DesktopTunnelOptions {
                    exclude_local_networks: true,
                    ..Default::default()
                }
            )
            .unwrap(),
        ServiceTunnelState::Running
    );
    assert_eq!(
        current.killswitch(KillSwitchAction::Status).unwrap(),
        KillSwitchState::Enforced
    );
    assert_eq!(
        socket
            .send_to(b"removed LAN scope", "198.18.5.3:49220")
            .unwrap_err()
            .raw_os_error(),
        Some(libc::EPERM)
    );
    current.stop().unwrap();
    current.killswitch(KillSwitchAction::Release).unwrap();
    assert_eq!(
        reopen().killswitch(KillSwitchAction::Status).unwrap(),
        KillSwitchState::Off
    );
}

#[test]
#[ignore = "requires Linux with nft, ip, WireGuard and CAP_SYS_ADMIN for private network namespaces"]
fn live_split_refuses_to_acknowledge_a_peer_change_during_filter_apply() {
    network_namespace();
    bridged_lan();
    let root = tempfile::tempdir().unwrap();
    let mut backend = LinuxBackend::new("/no-userspace-backend", root.path())
        .and_then(|backend| backend.with_killswitch_control(1000))
        .unwrap();
    let peer = Key::generate();
    let config = wireguard_configuration(
        &Key::generate(),
        &peer,
        "10.207.0.1",
        "10.207.0.2",
        "198.18.5.2:49218",
        49217,
    );
    let original = DesktopTunnelOptions {
        policy_hash: Some("allow-roaming-candidate".into()),
        excluded_ipv4_cidrs: vec!["198.18.5.3/32".into()],
        ..Default::default()
    };
    backend.start(&config, &original).unwrap();
    backend.killswitch(KillSwitchAction::Arm).unwrap();
    backend.after_split_filter_apply = Some(Box::new(move || {
        set_wireguard_endpoint(&peer, "198.18.5.3:49220");
    }));
    let request = DesktopTunnelOptions::default();
    assert_eq!(
        backend.refresh_live_split(&request).unwrap_err().code(),
        "desktop_live_split_unconfirmed"
    );
    assert!(backend.ordinary_routes.rollback_pending());
    assert!(backend.killswitch(KillSwitchAction::Arm).is_err());
    backend.refresh_live_split(&request).unwrap();
    assert!(!backend.ordinary_routes.rollback_pending());
    let socket = UdpSocket::bind("198.18.5.1:0").unwrap();
    socket.send_to(b"current peer", "198.18.5.3:49220").unwrap();
    assert_eq!(
        socket
            .send_to(b"stale peer", "198.18.5.2:49218")
            .unwrap_err()
            .raw_os_error(),
        Some(libc::EPERM)
    );
    backend.stop().unwrap();
}

#[test]
#[ignore = "requires Linux with nft, ip, WireGuard and CAP_SYS_ADMIN for private network namespaces"]
fn live_split_rollback_renarrows_when_a_peer_changes_during_filter_restore() {
    network_namespace();
    bridged_lan();
    let root = tempfile::tempdir().unwrap();
    let mut backend = LinuxBackend::new("/no-userspace-backend", root.path())
        .and_then(|backend| backend.with_killswitch_control(1000))
        .unwrap();
    let peer = Key::generate();
    let mut config = wireguard_configuration(
        &Key::generate(),
        &peer,
        "10.207.0.1",
        "10.207.0.2",
        "198.18.5.2:49218",
        49217,
    );
    config.peers[0]
        .allowed_ips
        .push("10.207.0.3/32".parse().unwrap());
    let original = DesktopTunnelOptions {
        policy_hash: Some("allow-original-bypass".into()),
        excluded_ipv4_cidrs: vec!["198.18.5.4/32".into(), "10.207.0.3/32".into()],
        ..Default::default()
    };
    backend.start(&config, &original).unwrap();
    backend.killswitch(KillSwitchAction::Arm).unwrap();
    let socket = UdpSocket::bind("198.18.5.1:0").unwrap();
    let probe_bypass = || socket.send_to(b"original bypass", "198.18.5.4:49220");
    probe_bypass().unwrap();

    let roaming_peer = peer.clone();
    backend.after_split_filter_apply = Some(Box::new(move || {
        set_wireguard_endpoint(&roaming_peer, "198.18.5.3:49220");
    }));
    let interrupted = DesktopTunnelOptions {
        policy_hash: Some("retain-one-bypass".into()),
        excluded_ipv4_cidrs: vec!["10.207.0.3/32".into()],
        ..Default::default()
    };
    assert!(backend.refresh_live_split(&interrupted).is_err());
    assert!(backend.ordinary_routes.rollback_pending());

    backend.after_split_filter_restore = Some(Box::new(move || {
        set_wireguard_endpoint(&peer, "198.18.5.5:49220");
        // The fresh request conflicts before its own transaction begins.
        // Only final Restore can prove or retain the existing receipt.
        ip(&["route", "add", "10.207.0.3/32", "dev", "ks-lan"]);
    }));
    let request = DesktopTunnelOptions::default();
    assert!(backend.refresh_live_split(&request).is_err());
    assert!(backend.ordinary_routes.rollback_pending());
    assert!(backend.killswitch(KillSwitchAction::Arm).is_err());
    assert_eq!(
        probe_bypass().unwrap_err().raw_os_error(),
        Some(libc::EPERM)
    );

    assert!(ip(&["route", "show", "exact", "10.207.0.3/32"]).contains("ks-lan"));
    ip(&["route", "del", "10.207.0.3/32", "dev", "ks-lan"]);
    backend.refresh_live_split(&request).unwrap();
    assert!(!backend.ordinary_routes.rollback_pending());
    socket.send_to(b"current peer", "198.18.5.5:49220").unwrap();
    assert_eq!(
        socket
            .send_to(b"stale peer", "198.18.5.3:49220")
            .unwrap_err()
            .raw_os_error(),
        Some(libc::EPERM)
    );
    backend.stop().unwrap();
}

#[test]
#[ignore = "requires Linux with nft, ip, WireGuard, CAP_NET_ADMIN and CAP_SYS_ADMIN for private network namespaces"]
fn resumed_live_split_does_not_restore_stale_lan_permits() {
    network_namespace();
    bridged_lan();
    ip(&[
        "-6",
        "address",
        "add",
        "fd32:4::1/64",
        "dev",
        "ks-lan",
        "nodad",
    ]);
    ip(&[
        "-6",
        "address",
        "add",
        "fd32:5::1/64",
        "dev",
        "ks-lan",
        "nodad",
    ]);
    let root = tempfile::tempdir().unwrap();
    let mut backend = LinuxBackend::new("/no-userspace-backend", root.path())
        .and_then(|backend| backend.with_killswitch_control(1000))
        .unwrap();
    let mut config = wireguard_configuration(
        &Key::generate(),
        &Key::generate(),
        "10.207.0.1",
        "10.207.0.2",
        "198.18.5.2:49218",
        49217,
    );
    config.peers[0]
        .allowed_ips
        .push("10.207.0.3/32".parse().unwrap());
    let previous = DesktopTunnelOptions {
        protect_start: false,
        policy_hash: Some("allow-previous-lan".into()),
        exclude_local_networks: true,
        excluded_ipv4_cidrs: vec!["10.207.0.3/32".into()],
    };
    backend.start(&config, &previous).unwrap();
    backend.killswitch(KillSwitchAction::Arm).unwrap();
    let socket = UdpSocket::bind("[fd32:5::1]:0").unwrap();
    let probe = || socket.send_to(b"old LAN", "[fd32:4::2]:49220");
    probe().unwrap();
    let next = DesktopTunnelOptions {
        policy_hash: Some("disable-lan-and-retire-route".into()),
        excluded_ipv4_cidrs: vec!["10.207.0.2/32".into(), "10.207.0.3/32".into()],
        ..Default::default()
    };
    let batch = root.path().join("route-backlog");
    std::fs::write(
        &batch,
        "route add 198.18.6.11/32 dev ks-lan\nroute del 198.18.6.11/32 dev ks-lan\n".repeat(384),
    )
    .unwrap();
    backend.ordinary_routes.enlarge_test_route_queue();
    let peers: Vec<_> = backend
        .read_active_interface()
        .unwrap()
        .peers
        .into_values()
        .collect();
    let (name, index) = backend.nat_interface.as_ref().unwrap();
    let link = backend.ordinary_link.as_ref().unwrap();
    let device = OrdinaryRouteDevice {
        index: *index,
        name,
        priority: link.route_priority(*index).unwrap(),
    };
    let mut narrowed = backend.killswitch_policy.clone().unwrap();
    narrowed.lan.clear();
    let guard = backend.killswitch.as_mut().unwrap();
    assert!(backend
        .ordinary_routes
        .refresh(
            device,
            &peers,
            &next,
            || link.verify(device.index),
            |stage| {
                if matches!(stage, OrdinaryRouteFilter::ConfirmPeers) {
                    return Ok(());
                }
                if matches!(stage, OrdinaryRouteFilter::Apply(_)) {
                    ip(&["-batch", batch.to_str().unwrap()]);
                }
                guard
                    .replace_live_split(&narrowed, (device.name, device.index))
                    .map_err(killswitch_error)
            }
        )
        .is_err());
    assert!(backend.ordinary_routes.rollback_pending());
    assert_eq!(probe().unwrap_err().raw_os_error(), Some(libc::EPERM));
    ip(&["-6", "address", "del", "fd32:4::1/64", "dev", "ks-lan"]);
    ip(&[
        "-6",
        "route",
        "add",
        "fd32:4::/64",
        "dev",
        "ks-lan",
        "proto",
        "static",
    ]);
    ip(&["route", "add", "10.207.0.3/32", "dev", "ks-lan"]);
    for tick in 1..=4 {
        backend.tick(tick * 100).unwrap();
    }
    // The old route transaction is recoverable. The fresh request conflicts
    // with an unrelated physical host route before applying a new policy.
    assert!(backend
        .refresh_live_split(&DesktopTunnelOptions::default())
        .is_err());
    assert!(!backend.ordinary_routes.rollback_pending());
    assert!(ip(&["route", "show", "exact", "10.207.0.2/32"])
        .contains(ResourceMode::Single.linux_interface(TunnelTransport::WireGuard)));
    assert!(ip(&["route", "show", "exact", "10.207.0.3/32"]).contains("ks-lan"));
    assert_eq!(probe().unwrap_err().raw_os_error(), Some(libc::EPERM));
    backend.stop().unwrap();
}

#[test]
#[ignore = "requires Linux with ip, WireGuard and CAP_SYS_ADMIN for private network namespaces"]
fn failed_live_split_preserves_replacement_of_a_newly_added_route() {
    use std::cell::{Cell, RefCell};

    network_namespace();
    bridged_lan();
    let root = tempfile::tempdir().unwrap();
    let mut backend = LinuxBackend::new("/no-userspace-backend", root.path()).unwrap();
    let mut config = wireguard_configuration(
        &Key::generate(),
        &Key::generate(),
        "10.207.0.1",
        "10.207.0.2",
        "198.18.5.2:49218",
        49217,
    );
    config.peers[0]
        .allowed_ips
        .push("10.207.0.3/32".parse().unwrap());
    let old = DesktopTunnelOptions {
        policy_hash: Some("initial-split".into()),
        excluded_ipv4_cidrs: vec!["10.207.0.2/32".into()],
        ..Default::default()
    };
    let new = DesktopTunnelOptions {
        policy_hash: Some("updated-split".into()),
        excluded_ipv4_cidrs: vec!["10.207.0.3/32".into()],
        ..Default::default()
    };
    let snapshot = || ip(&["route", "show", "exact", "10.207.0.2/32"]);
    for (replace_with_mtu, replace_after_link_checks) in [
        (true, 0),
        (true, 1),
        (true, 2),
        (false, 0),
        (false, 1),
        (false, 2),
    ] {
        backend.start(&config, &old).unwrap();
        let (name, index) = backend.nat_interface.as_ref().unwrap();
        let link = backend.ordinary_link.as_ref().unwrap();
        let device = OrdinaryRouteDevice {
            index: *index,
            name,
            priority: link.route_priority(*index).unwrap(),
        };
        assert!(snapshot().is_empty());
        let peers: Vec<_> = backend
            .read_active_interface()
            .unwrap()
            .peers
            .into_values()
            .collect();
        let links_until_replace = Cell::new(None);
        let replacement = RefCell::new(None);
        let replace = || {
            assert!(snapshot().contains(device.name));
            let priority = device.priority.to_string();
            let row = [
                "10.207.0.2/32",
                "dev",
                device.name,
                "proto",
                "static",
                "scope",
                "link",
                "metric",
                &priority,
            ];
            if replace_with_mtu {
                ip(&[&["route", "replace"][..], &row, &["mtu", "1200"]].concat());
                assert!(snapshot().contains("mtu 1200"));
            } else {
                let first = snapshot();
                ip(&[&["route", "del"][..], &row].concat());
                ip(&[&["route", "add"][..], &row].concat());
                assert_eq!(snapshot(), first);
            }
            replacement.replace(Some(snapshot()));
        };
        assert!(backend
            .ordinary_routes
            .refresh(
                device,
                &peers,
                &new,
                || {
                    if let Some(remaining) = links_until_replace.get() {
                        if remaining == 1 {
                            links_until_replace.set(None);
                            replace();
                        } else {
                            links_until_replace.set(Some(remaining - 1));
                        }
                    }
                    link.verify(device.index)
                },
                |stage| {
                    if matches!(stage, OrdinaryRouteFilter::Apply(_)) {
                        if replace_after_link_checks == 0 {
                            replace();
                        } else {
                            links_until_replace.set(Some(replace_after_link_checks));
                        }
                        return Err(ServiceError::Backend("injected_nft_failure".into()));
                    }
                    Ok(())
                },
            )
            .is_err());
        assert_eq!(snapshot(), replacement.into_inner().unwrap());
        backend.stop().unwrap();
    }
}

#[test]
#[ignore = "requires Linux with ip, WireGuard and CAP_SYS_ADMIN for private network namespaces"]
fn live_split_retry_does_not_reacquire_a_recreated_route() {
    use std::cell::Cell;

    network_namespace();
    bridged_lan();
    let root = tempfile::tempdir().unwrap();
    let mut backend = LinuxBackend::new("/no-userspace-backend", root.path()).unwrap();
    let config = wireguard_configuration(
        &Key::generate(),
        &Key::generate(),
        "10.207.0.1",
        "10.207.0.2",
        "198.18.5.2:49218",
        49217,
    );
    backend
        .start(&config, &DesktopTunnelOptions::default())
        .unwrap();
    let (name, index) = backend.nat_interface.as_ref().unwrap();
    let link = backend.ordinary_link.as_ref().unwrap();
    let device = OrdinaryRouteDevice {
        index: *index,
        name,
        priority: link.route_priority(*index).unwrap(),
    };
    let peers: Vec<_> = backend
        .read_active_interface()
        .unwrap()
        .peers
        .into_values()
        .collect();
    let excluded = DesktopTunnelOptions {
        policy_hash: Some("retire-original-route".into()),
        excluded_ipv4_cidrs: vec!["10.207.0.2/32".into()],
        ..Default::default()
    };
    let priority = device.priority.to_string();
    let row = [
        "10.207.0.2/32",
        "dev",
        device.name,
        "proto",
        "static",
        "scope",
        "link",
        "metric",
        &priority,
    ];
    let snapshot = || ip(&["route", "show", "exact", "10.207.0.2/32"]);
    let initial = snapshot();
    assert!(!initial.is_empty());
    let change_pending = Cell::new(false);
    let replaced = Cell::new(false);
    assert!(backend
        .ordinary_routes
        .refresh(
            device,
            &peers,
            &excluded,
            || {
                if change_pending.replace(false) {
                    ip(&[&["route", "del"][..], &row].concat());
                    ip(&[&["route", "add"][..], &row].concat());
                    assert_eq!(snapshot(), initial);
                    replaced.set(true);
                }
                link.verify(device.index)
            },
            |stage| {
                if matches!(stage, OrdinaryRouteFilter::Narrow(_)) && !replaced.get() {
                    change_pending.set(true);
                }
                Ok(())
            },
        )
        .is_err());
    assert!(replaced.get());
    assert_eq!(snapshot(), initial);
    assert!(backend.refresh_live_split(&excluded).is_err());
    assert_eq!(snapshot(), initial);
    backend.stop().unwrap();
}

#[test]
#[ignore = "requires Linux with nft, ip and CAP_SYS_ADMIN for private network namespaces"]
fn failed_reconnect_keeps_only_currently_proven_lan_bypasses() {
    network_namespace();
    bridged_lan();
    ip(&[
        "-6",
        "address",
        "add",
        "fd32:4::1/64",
        "dev",
        "ks-lan",
        "nodad",
    ]);
    ip(&[
        "route",
        "add",
        "198.18.6.0/24",
        "dev",
        "ks-lan",
        "proto",
        "static",
    ]);
    let root = tempfile::tempdir().unwrap();
    let mut backend = LinuxBackend::new("/no-userspace-backend", root.path())
        .and_then(|backend| backend.with_killswitch_control(1000))
        .unwrap();
    let config = wireguard_configuration(
        &Key::generate(),
        &Key::generate(),
        "10.207.0.1",
        "10.207.0.2",
        "198.18.5.2:49218",
        49217,
    );
    let policy = PeerPolicy::from_endpoints(
        vec!["198.18.5.2:49218".parse().unwrap()],
        vec!["198.18.6.0/24".parse().unwrap()],
    );
    backend
        .killswitch
        .as_mut()
        .unwrap()
        .apply(&policy, &[])
        .unwrap();
    let socket = UdpSocket::bind("198.18.5.1:0").unwrap();
    let stale = || socket.send_to(b"previous", "198.18.6.3:49220");
    let socket6 = UdpSocket::bind("[fd32:4::1]:0").unwrap();
    let current = || socket6.send_to(b"current", "[fd32:4::3]:49220");
    assert_eq!(current().unwrap_err().raw_os_error(), Some(libc::EPERM));
    stale().unwrap();

    let options = DesktopTunnelOptions {
        exclude_local_networks: true,
        ..Default::default()
    };
    let adapter = ResourceMode::Single.linux_interface(TunnelTransport::WireGuard);
    ip(&["link", "add", adapter, "type", "dummy"]);
    let foreign_index = kernel_interface_index(adapter).unwrap();
    assert!(backend.start(&config, &options).is_err());
    assert_eq!(kernel_interface_index(adapter).unwrap(), foreign_index);
    assert_eq!(
        backend.killswitch(KillSwitchAction::Status).unwrap(),
        KillSwitchState::Enforced
    );
    current().unwrap();
    assert_eq!(stale().unwrap_err().raw_os_error(), Some(libc::EPERM));
    backend.killswitch(KillSwitchAction::Release).unwrap();
}

#[test]
#[ignore = "requires Linux with nft, ip, WireGuard and CAP_SYS_ADMIN for a private network namespace"]
fn ipv4_only_lease_keeps_verified_ipv6_lan() {
    network_namespace();
    bridged_lan();
    let (namespace, peer_tid) = mpsc::channel();
    let (move_complete, link_moved) = mpsc::channel();
    let (peer_alive, ready) = mpsc::channel();
    let (received, delivery) = mpsc::channel();
    let (test_complete, keep_peer_alive) = mpsc::channel();
    let peer = thread::spawn(move || {
        network_namespace();
        namespace
            .send(unsafe { libc::syscall(libc::SYS_gettid) })
            .unwrap();
        link_moved.recv_timeout(Duration::from_secs(10)).unwrap();
        ip(&["link", "set", "ks-peer", "up"]);
        ip(&[
            "-6",
            "address",
            "add",
            "fd32:4::2/64",
            "dev",
            "ks-peer",
            "nodad",
        ]);
        let socket = UdpSocket::bind("[fd32:4::2]:49220").unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(15)))
            .unwrap();
        peer_alive.send(()).unwrap();
        for _ in 0..2 {
            let mut payload = [0; 8];
            let (length, _) = socket.recv_from(&mut payload).unwrap();
            received.send(payload[..length].to_vec()).unwrap();
        }
        keep_peer_alive
            .recv_timeout(Duration::from_secs(30))
            .unwrap();
    });
    let tid = peer_tid
        .recv_timeout(Duration::from_secs(10))
        .unwrap()
        .to_string();
    ip(&["link", "set", "ks-peer", "netns", &tid]);
    move_complete.send(()).unwrap();
    ready.recv_timeout(Duration::from_secs(10)).unwrap();
    ip(&[
        "-6",
        "address",
        "add",
        "fd32:4::1/64",
        "dev",
        "ks-lan",
        "nodad",
        "noprefixroute",
    ]);
    // Match userspace Router Advertisement setup: the independent address
    // assignment and the on-link RA route are separate native observations.
    ip(&[
        "-6",
        "route",
        "add",
        "fd32:4::/64",
        "dev",
        "ks-lan",
        "proto",
        "ra",
    ]);
    ip(&[
        "-6",
        "route",
        "add",
        "fd32:5::/64",
        "dev",
        "ks-lan",
        "proto",
        "static",
    ]);
    let root = tempfile::tempdir().unwrap();
    let mut backend = LinuxBackend::new("/no-userspace-backend", root.path())
        .and_then(|backend| backend.with_killswitch_control(1000))
        .unwrap();
    let mut config = wireguard_configuration(
        &Key::generate(),
        &Key::generate(),
        "10.207.0.1",
        "10.207.0.2",
        "198.18.5.2:49218",
        49217,
    );
    config.peers[0].allowed_ips = vec!["0.0.0.0/0".parse().unwrap()];
    let options = DesktopTunnelOptions {
        exclude_local_networks: true,
        ..Default::default()
    };
    let socket = UdpSocket::bind("[fd32:4::1]:0").unwrap();
    let local = || socket.send_to(b"local", "[fd32:4::2]:49220");
    let foreign = || socket.send_to(b"foreign", "[fd32:5::2]:49220");
    backend.start(&config, &options).unwrap();
    let socket4 = UdpSocket::bind("198.18.5.1:0").unwrap();
    let local4 = || socket4.send_to(b"local", "198.18.5.3:49220");
    let route4 = || ip(&["-4", "route", "get", "198.18.5.3"]);
    assert!(route4().contains("dev ks-lan"));
    local4().unwrap();
    backend.killswitch(KillSwitchAction::Arm).unwrap();
    assert!(route4().contains("dev ks-lan"));
    assert_eq!(local4().unwrap_err().raw_os_error(), Some(libc::EPERM));
    local().unwrap();
    assert_eq!(
        delivery.recv_timeout(Duration::from_secs(5)).unwrap(),
        b"local"
    );
    assert_eq!(foreign().unwrap_err().raw_os_error(), Some(libc::EPERM));

    backend
        .refresh_live_split(&DesktopTunnelOptions::default())
        .unwrap();
    assert_eq!(local().unwrap_err().raw_os_error(), Some(libc::EPERM));
    backend.refresh_live_split(&options).unwrap();
    local().unwrap();
    assert_eq!(
        delivery.recv_timeout(Duration::from_secs(5)).unwrap(),
        b"local"
    );
    backend.stop().unwrap();
    drop(backend);
    // A cold guard must not allow a now-routed destination just because the
    // destination and its next hop are inside the old LAN on the same link.
    ip(&[
        "-6",
        "route",
        "add",
        "fd32:4::3/128",
        "via",
        "fd32:4::2",
        "dev",
        "ks-lan",
    ]);
    let cold_guard = Guard::open(root.path(), &boot_identity().unwrap(), 1000).unwrap();
    drop(cold_guard);
    assert_eq!(
        socket
            .send_to(b"routed", "[fd32:4::3]:49220")
            .unwrap_err()
            .raw_os_error(),
        Some(libc::EPERM)
    );
    // Unknown IPv6 policy invalidates its optional LAN proof, while the
    // required IPv4 policy and retained block can still be recovered.
    ip(&[
        "-6", "rule", "add", "priority", "900", "from", "all", "lookup", "200",
    ]);
    let mut backend = LinuxBackend::new("/no-userspace-backend", root.path())
        .and_then(|backend| backend.with_killswitch_control(1000))
        .unwrap();
    backend.start(&config, &options).unwrap();
    assert_eq!(
        backend.killswitch(KillSwitchAction::Status).unwrap(),
        KillSwitchState::Enforced
    );
    assert_eq!(local().unwrap_err().raw_os_error(), Some(libc::EPERM));
    backend.stop().unwrap();
    backend.killswitch(KillSwitchAction::Release).unwrap();
    test_complete.send(()).unwrap();
    peer.join().unwrap();
}

#[test]
#[ignore = "requires Linux with nft, ip, WireGuard and CAP_SYS_ADMIN for private network namespaces"]
fn ordinary_killswitch_keeps_foreign_routes_through_cold_stop_and_recovery() {
    // Both sides use private network namespaces. No guest or host rule, socket
    // or route is changed, and the peer never uses an external address.
    network_namespace();
    ip(&[
        "link", "add", "ks-wan", "type", "veth", "peer", "name", "ks-peer",
    ]);
    let root = tempfile::tempdir().unwrap();
    let local_key = Key::generate();
    let remote_key = Key::generate();
    let local = wireguard_configuration(
        &local_key,
        &remote_key,
        "10.207.0.1",
        "10.207.0.2",
        "198.18.5.2:49218",
        49217,
    );
    let remote = wireguard_configuration(
        &remote_key,
        &local_key,
        "10.207.0.2",
        "10.207.0.1",
        "198.18.5.1:49217",
        49218,
    );
    let (namespace, peer_tid) = mpsc::channel();
    let (move_complete, link_moved) = mpsc::channel();
    let (peer_alive, ready) = mpsc::channel();
    let (test_complete, keep_peer_alive) = mpsc::channel();
    let peer = thread::spawn(move || {
        network_namespace();
        namespace
            .send(unsafe { libc::syscall(libc::SYS_gettid) })
            .unwrap();
        link_moved.recv_timeout(Duration::from_secs(5)).unwrap();
        ip(&["address", "add", "198.18.5.2/24", "dev", "ks-peer"]);
        ip(&["link", "set", "ks-peer", "up"]);
        let mut transport = WGApi::<Kernel>::new("ks-server").unwrap();
        transport.create_interface().unwrap();
        let mut config = build_backend_configuration(&remote).unwrap().interface;
        config.name = "ks-server".into();
        transport.configure_interface(&config).unwrap();
        ip(&["route", "add", "10.207.0.1/32", "dev", "ks-server"]);
        let server = UdpSocket::bind("10.207.0.2:49219").unwrap();
        server
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        peer_alive.send(()).unwrap();
        for _ in 0..5 {
            let mut data = [0; 32];
            let (size, from) = server.recv_from(&mut data).unwrap();
            server.send_to(&data[..size], from).unwrap();
        }
        keep_peer_alive
            .recv_timeout(Duration::from_secs(10))
            .unwrap();
    });
    let tid = peer_tid
        .recv_timeout(Duration::from_secs(5))
        .unwrap()
        .to_string();
    ip(&["link", "set", "ks-peer", "netns", &tid]);
    move_complete.send(()).unwrap();
    ip(&["address", "add", "198.18.5.1/24", "dev", "ks-wan"]);
    ip(&["link", "set", "ks-wan", "up"]);
    ip(&[
        "route",
        "add",
        "198.18.5.3/32",
        "dev",
        "ks-wan",
        "metric",
        "31",
    ]);
    let foreign_route = || ip(&["route", "show", "exact", "198.18.5.3/32"]);
    let foreign = foreign_route();
    assert!(foreign.contains("metric 31"));
    ip(&[
        "rule",
        "add",
        "pref",
        "40000",
        "from",
        "198.18.5.1/32",
        "lookup",
        "200",
    ]);
    let foreign_rules = || ip(&["rule", "show"]);
    let rules = foreign_rules();
    assert!(rules.contains("40000:"));
    let physical = UdpSocket::bind("198.18.5.1:0").unwrap();
    let physical_send = || physical.send_to(b"direct", "198.18.5.3:49220");
    physical_send().unwrap();
    ready.recv_timeout(Duration::from_secs(5)).unwrap();

    let open = || {
        LinuxBackend::new("/no-userspace-backend", root.path())
            .and_then(|backend| backend.with_killswitch_control(1000))
            .unwrap()
    };
    let probe = || {
        let client = UdpSocket::bind("10.207.0.1:0").unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        client.send_to(b"vpn", "10.207.0.2:49219").unwrap();
        let mut data = [0; 8];
        let size = client.recv(&mut data).unwrap();
        assert_eq!(&data[..size], b"vpn");
    };
    let blocked = || {
        assert_eq!(
            physical_send().unwrap_err().raw_os_error(),
            Some(libc::EPERM)
        )
    };
    let mut backend = open();
    let options = DesktopTunnelOptions::default();
    let excluded = DesktopTunnelOptions {
        policy_hash: Some("new-split".into()),
        excluded_ipv4_cidrs: vec!["198.18.5.3/32".into()],
        ..Default::default()
    };
    assert_eq!(
        backend.killswitch(KillSwitchAction::Status).unwrap(),
        KillSwitchState::Off
    );
    backend.start(&local, &options).unwrap();
    probe();
    assert_eq!(
        backend.killswitch(KillSwitchAction::Arm).unwrap(),
        KillSwitchState::Enforced
    );
    probe();
    blocked();
    let adapter = ResourceMode::Single.linux_interface(TunnelTransport::WireGuard);
    let original = kernel_interface_index(adapter).unwrap();
    let live_split = DesktopTunnelOptions {
        policy_hash: Some("live-split".into()),
        excluded_ipv4_cidrs: vec!["10.207.0.2/32".into(), "198.18.5.3/32".into()],
        ..Default::default()
    };
    let active_route = || ip(&["route", "show", "exact", "10.207.0.2/32"]);
    let original_route = active_route();
    assert!(original_route.contains(adapter));
    let competing_route = ["10.207.0.2/32", "dev", "ks-wan", "metric", "31"];
    ip(&[&["route", "add"][..], &competing_route].concat());
    let conflicting_routes = active_route();
    assert!(conflicting_routes.contains("ks-wan"));
    assert!(backend.refresh_live_split(&live_split).is_err());
    assert_eq!(active_route(), conflicting_routes);
    blocked();
    ip(&[&["route", "del"][..], &competing_route].concat());

    // Fail after Linux has changed the routes and before the guard commits.
    // The local owner must restore its exact predecessor and hold the link.
    {
        let transport = backend.read_active_interface().unwrap();
        let peers: Vec<_> = transport.peers.into_values().collect();
        let link = backend.ordinary_link.as_ref().unwrap();
        let device = OrdinaryRouteDevice {
            index: original,
            name: adapter,
            priority: link.route_priority(original).unwrap(),
        };
        let mut phases = Vec::new();
        assert!(backend
            .ordinary_routes
            .refresh(
                device,
                &peers,
                &live_split,
                || link.verify(original),
                |stage| match stage {
                    OrdinaryRouteFilter::Narrow(_) => {
                        assert_eq!(active_route().is_empty(), !phases.is_empty());
                        phases.push("narrow");
                        Ok(())
                    }
                    OrdinaryRouteFilter::Apply(_) => {
                        assert!(active_route().is_empty());
                        phases.push("apply");
                        Err(ServiceError::Backend("injected_nft_failure".into()))
                    }
                    OrdinaryRouteFilter::Restore => {
                        assert_eq!(active_route(), original_route);
                        phases.push("restore");
                        Ok(())
                    }
                    OrdinaryRouteFilter::ConfirmPeers => Ok(()),
                }
            )
            .is_err());
        assert_eq!(phases, ["narrow", "apply", "narrow", "restore"]);
        assert_eq!(active_route(), original_route);
        assert_eq!(foreign_route(), foreign);
        blocked();
    }

    backend.refresh_live_split(&live_split).unwrap();
    assert_eq!(kernel_interface_index(adapter).unwrap(), original);
    assert!(active_route().is_empty());
    physical_send().unwrap();
    assert_eq!(foreign_route(), foreign);
    backend.refresh_live_split(&options).unwrap();
    backend.refresh_live_split(&options).unwrap();
    assert_eq!(kernel_interface_index(adapter).unwrap(), original);
    assert_eq!(backend.read_active_interface().unwrap().listen_port, 49217);
    assert_eq!(active_route(), original_route);
    blocked();
    probe();
    let unguarded = DesktopTunnelOptions {
        policy_hash: Some("unguarded-split".into()),
        excluded_ipv4_cidrs: vec!["10.207.0.2/32".into()],
        ..Default::default()
    };
    backend.killswitch(KillSwitchAction::Release).unwrap();
    backend.refresh_live_split(&unguarded).unwrap();
    assert_eq!(
        backend.killswitch(KillSwitchAction::Status).unwrap(),
        KillSwitchState::Off
    );
    backend.refresh_live_split(&options).unwrap();
    backend.killswitch(KillSwitchAction::Arm).unwrap();
    probe();
    {
        let transport = backend.read_active_interface().unwrap();
        let peers: Vec<_> = transport.peers.into_values().collect();
        let link = backend.ordinary_link.as_ref().unwrap();
        let device = OrdinaryRouteDevice {
            index: original,
            name: adapter,
            priority: link.route_priority(original).unwrap(),
        };
        let mut stages = 0;
        assert!(backend
            .ordinary_routes
            .refresh(
                device,
                &peers,
                &live_split,
                || link.verify(original),
                |stage| {
                    stages += 1;
                    match (stages, stage) {
                        (1, OrdinaryRouteFilter::Narrow(_)) => Ok(()),
                        (2, OrdinaryRouteFilter::Apply(_))
                        | (3, OrdinaryRouteFilter::Narrow(_)) => {
                            assert!(active_route().is_empty());
                            Err(ServiceError::Backend(
                                "injected_nft_readback_failure".into(),
                            ))
                        }
                        _ => panic!("rollback must wait for confirmed filter protection"),
                    }
                },
            )
            .is_err());
        assert_eq!(stages, 3);
        assert!(active_route().is_empty());
        assert_eq!(kernel_interface_index(adapter).unwrap(), original);
        assert!(backend.ordinary_routes.rollback_pending());
        assert!(backend.killswitch(KillSwitchAction::Arm).is_err());
        blocked();
    }
    let mut cold_guard = Guard::open(root.path(), &boot_identity().unwrap(), 1000).unwrap();
    assert_eq!(
        cold_guard
            .refresh_blocked_split(&excluded)
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::WouldBlock,
        "the cold dispatcher cannot assume an engine exit removed its tunnel"
    );
    drop(cold_guard);

    // Let a fresh helper recover the still-live link and stop it.
    drop(backend);
    assert_eq!(kernel_interface_index(adapter).unwrap(), original);
    let mut backend = open();
    backend.stop().unwrap();
    assert_eq!(kernel_interface_index(adapter).unwrap(), 0);
    assert_eq!(foreign_rules(), rules);
    assert_eq!(foreign_route(), foreign);
    drop(backend);
    blocked();
    let mut backend = open();
    assert_eq!(
        backend.killswitch(KillSwitchAction::Status).unwrap(),
        KillSwitchState::Enforced
    );
    assert_eq!(
        backend.refresh_blocked_killswitch_split(&excluded).unwrap(),
        KillSwitchState::Enforced
    );
    physical_send().unwrap();
    physical.send_to(b"kept peer", "198.18.5.2:49218").unwrap();
    assert_eq!(
        physical
            .send_to(b"other port", "198.18.5.2:49220")
            .unwrap_err()
            .raw_os_error(),
        Some(libc::EPERM)
    );
    let invalid = DesktopTunnelOptions {
        excluded_ipv4_cidrs: vec!["198.18.5.3/24".into()],
        ..excluded.clone()
    };
    assert!(backend.refresh_blocked_killswitch_split(&invalid).is_err());
    physical_send().unwrap();
    assert_eq!(foreign_route(), foreign);
    assert_eq!(foreign_rules(), rules);
    drop(backend);
    let mut backend = open();
    physical_send().unwrap();
    assert_eq!(
        backend.refresh_blocked_killswitch_split(&options).unwrap(),
        KillSwitchState::Enforced
    );
    blocked();
    backend.start(&local, &options).unwrap();
    probe();
    blocked();
    backend.stop().unwrap();
    assert_eq!(foreign_route(), foreign);
    for _ in 0..2 {
        assert_eq!(
            backend.killswitch(KillSwitchAction::Release).unwrap(),
            KillSwitchState::Off
        );
    }
    physical_send().unwrap();
    assert_eq!(foreign_route(), foreign);
    test_complete.send(()).unwrap();
    peer.join().unwrap();
}
