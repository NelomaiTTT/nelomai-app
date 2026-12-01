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
        for _ in 0..3 {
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

    // The automatic native Stop leaves enforcement, including on cold open.
    backend.stop().unwrap();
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
