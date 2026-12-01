use super::*;

#[test]
fn pf_guard_preserves_only_exact_recovery_tuples() {
    let policy = PeerPolicy::from_endpoints(
        vec![
            "203.0.113.17:4711".parse().unwrap(),
            "[2001:db8::17]:4712".parse().unwrap(),
        ],
        vec!["192.0.2.0/24".parse().unwrap()],
    );
    let links = [Link {
        name: "utun42".into(),
        index: 42,
        sources: vec!["2001:db8:500::2".parse().unwrap()],
    }];
    let rules = render(&policy, &links, 501, "nlm_1234");
    let canonical = Native::new()
        .dry_run(&rules)
        .expect("native pfctl parses both families without touching PF")
        .join("\n");
    assert!(canonical.contains("proto udp from any to 203.0.113.17 port = 4711 user = 0"));
    assert!(canonical.contains("proto udp from any to 2001:db8::17 port = 4712 user = 0"));
    assert!(canonical.contains("on utun42 inet6 from 2001:db8:500::2 to any no state"));
    assert!(canonical.contains(&format!(
        "proto tcp from any to {} port = 443 user = 501 no state",
        nelomai_contracts::PANEL_BACKUP_ADDRESS
    )));
    assert!(canonical.contains("inet from any to 192.0.2.0/24"));
    assert!(!canonical.contains("port = 53"));
    assert!(canonical.contains("block drop out quick all label \"nlm_1234\""));
}

#[test]
fn physical_and_floating_pf_states_prevent_arming() {
    for unsafe_state in [
        "en0 tcp 192.0.2.3:1234 -> 203.0.113.3:443 ESTABLISHED:ESTABLISHED",
        "all udp 192.0.2.3:1234 -> 203.0.113.3:53 MULTIPLE:MULTIPLE",
        "utun tcp 192.0.2.3:1234 -> 203.0.113.3:443 ESTABLISHED:ESTABLISHED",
    ] {
        assert!(!safe_states(unsafe_state));
    }
    assert!(safe_states(""));
    assert!(!safe_states(
        "utun19 tcp 192.0.2.3:1234 -> 203.0.113.3:443 ESTABLISHED:ESTABLISHED"
    ));
    assert!(safe_states(
        "lo0 tcp 127.0.0.1:1234 -> 127.0.0.1:443 ESTABLISHED:ESTABLISHED"
    ));
}

#[test]
fn a_foreign_quick_pass_cannot_precede_the_guard() {
    assert!(!safe_foreign_filter("pass out quick all no state", true));
    assert!(!safe_foreign_filter("pass in all keep state", false));
    assert!(!safe_foreign_filter(
        "block drop quick all label \"left in place\"",
        false
    ));
    assert!(!safe_foreign_filter(
        "pass out all flags any keep state",
        false
    ));
    assert!(safe_foreign_filter("block drop in quick all", false));
    assert!(safe_foreign_filter("pass out on lo0 all no state", false));
}

#[test]
fn interrupted_replacement_cannot_adopt_unrecognized_rules() {
    let policy = PeerPolicy::from_endpoints(vec!["203.0.113.17:4711".parse().unwrap()], Vec::new());
    let next = PeerPolicy::from_endpoints(vec!["203.0.113.17:4712".parse().unwrap()], Vec::new());
    let mut record = Record::new("41B16A60-F4F0-4E99-992D-8FCE1390B16E").unwrap();
    let native = Native::new();
    record.current.rules = native
        .dry_run(&render(&policy, &[], 501, &record.label))
        .unwrap();
    let pending = native
        .dry_run(&render(&next, &[], 501, &record.label))
        .unwrap();
    record.pending = Some(Projection {
        rules: pending.clone(),
        ..Projection::default()
    });

    assert!(record.valid());
    assert!(record.match_projection(&record.current.rules).is_ok());
    assert!(record.match_projection(&pending).is_ok());
    let mut foreign = pending;
    foreign.insert(0, "pass out quick all no state".into());
    assert!(record.match_projection(&foreign).is_err());
    let mut mismatched = record.current.rules.clone();
    mismatched.swap(0, 1);
    assert!(record.match_projection(&mismatched).is_err());
}

#[test]
#[ignore = "requires a disposable macOS VM, root, and a host-only TCP/UDP echo fixture"]
fn native_guard_blocks_established_flows_and_releases_only_its_reference() {
    use std::{
        io::{Read, Write},
        net::{TcpStream, UdpSocket},
        time::Duration,
    };
    assert_eq!(std::env::var("NELOMAI_PF_QA").as_deref(), Ok("1"));
    assert_eq!(unsafe { libc::geteuid() }, 0);
    let tcp_peer: SocketAddr = std::env::var("NELOMAI_PF_QA_TCP").unwrap().parse().unwrap();
    let udp_peer: SocketAddr = std::env::var("NELOMAI_PF_QA_UDP").unwrap().parse().unwrap();
    let transport: SocketAddr = std::env::var("NELOMAI_PF_QA_TRANSPORT")
        .unwrap()
        .parse()
        .unwrap();
    let relay_uid = std::env::var("NELOMAI_PF_QA_UID").unwrap().parse().unwrap();
    let boot = super::super::macos_boot_identity().unwrap();
    let root = tempfile::tempdir().unwrap();
    struct FixtureReference(Reference);
    impl Drop for FixtureReference {
        fn drop(&mut self) {
            let _ = Native::new().release_reference(&self.0);
        }
    }
    let native = Native::new();
    let fixture_reference = FixtureReference(
        native
            .acquire_reference(&native.prepare_reference().unwrap())
            .unwrap(),
    );
    struct TestGuard(Guard);
    impl Drop for TestGuard {
        fn drop(&mut self) {
            let _ = self.0.release();
        }
    }
    let mut guard = TestGuard(Guard::open(root.path(), &boot, relay_uid).unwrap());
    assert_eq!(guard.0.status().unwrap(), KillSwitchState::Off);

    let timeout = Duration::from_secs(2);
    let mut tcp = TcpStream::connect_timeout(&tcp_peer, timeout).unwrap();
    tcp.set_read_timeout(Some(timeout)).unwrap();
    tcp.set_write_timeout(Some(timeout)).unwrap();
    let tcp_echo = |tcp: &mut TcpStream| -> io::Result<()> {
        tcp.write_all(b"echo")?;
        let mut bytes = [0; 4];
        tcp.read_exact(&mut bytes)?;
        assert_eq!(&bytes, b"echo");
        Ok(())
    };
    let udp_echo = |socket: &UdpSocket| -> io::Result<()> {
        socket.send(b"echo")?;
        let mut bytes = [0; 4];
        assert_eq!(socket.recv(&mut bytes)?, 4);
        assert_eq!(&bytes, b"echo");
        Ok(())
    };
    let udp_client = |peer: SocketAddr| -> UdpSocket {
        let local = if peer.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        let socket = UdpSocket::bind(local).unwrap();
        socket.set_read_timeout(Some(timeout)).unwrap();
        socket.connect(peer).unwrap();
        socket
    };
    let plain = udp_client(udp_peer);
    let permit = udp_client(transport);
    tcp_echo(&mut tcp).expect("established TCP baseline");
    udp_echo(&plain).expect("established UDP baseline");
    udp_echo(&permit).expect("exact UDP recovery baseline");

    let policy = PeerPolicy::from_endpoints(vec![transport], Vec::new());
    let bypass = PeerPolicy::from_endpoints(
        vec![transport],
        vec![IpNet::from(tcp_peer.ip()), IpNet::from(udp_peer.ip())],
    );
    let before = Native::new().reference_count_for_test().unwrap();
    guard.0.apply(&policy, &[]).expect("arm the owned filter");
    assert_eq!(guard.0.status().unwrap(), KillSwitchState::Enforced);
    assert_eq!(
        Native::new().reference_count_for_test().unwrap(),
        before + 1
    );
    udp_echo(&permit).expect("exact UDP transport while blocked");
    assert!(tcp_echo(&mut tcp).is_err());
    assert!(udp_echo(&plain).is_err());

    let mut reopened = Guard::open(root.path(), &boot, relay_uid).unwrap();
    assert_eq!(reopened.status().unwrap(), KillSwitchState::Enforced);
    reopened.apply(&bypass, &[]).expect("hot split replacement");
    udp_echo(&plain).expect("split exception while blocked");
    reopened.apply(&policy, &[]).expect("hot split narrowing");
    assert!(udp_echo(&plain).is_err());

    reopened.release().expect("explicit local release");
    assert_eq!(reopened.status().unwrap(), KillSwitchState::Off);
    assert_eq!(Native::new().reference_count_for_test().unwrap(), before);
    assert_eq!(
        Native::new()
            .resolve_reference(&RefOwnership::Owned(fixture_reference.0.clone()))
            .unwrap(),
        Some(fixture_reference.0.clone())
    );
    tcp_echo(&mut tcp).expect("same established TCP flow after explicit Stop");
    udp_echo(&plain).expect("same established UDP flow after explicit Stop");
}

#[test]
#[ignore = "requires a disposable macOS VM, root, and a host-only TCP echo fixture"]
fn native_guard_rejects_an_existing_foreign_pf_state_without_deleting_it() {
    use std::{io::Write, net::TcpStream, time::Duration};

    assert_eq!(std::env::var("NELOMAI_PF_QA").as_deref(), Ok("1"));
    assert_eq!(unsafe { libc::geteuid() }, 0);
    let tcp_peer: SocketAddr = std::env::var("NELOMAI_PF_QA_TCP").unwrap().parse().unwrap();
    let transport: SocketAddr = std::env::var("NELOMAI_PF_QA_TRANSPORT")
        .unwrap()
        .parse()
        .unwrap();
    let relay_uid = std::env::var("NELOMAI_PF_QA_UID").unwrap().parse().unwrap();
    let boot = super::super::macos_boot_identity().unwrap();
    let root = tempfile::tempdir().unwrap();
    let mut guard = Guard::open(root.path(), &boot, relay_uid).unwrap();
    assert_eq!(guard.status().unwrap(), KillSwitchState::Off);

    struct FixtureState(Reference);
    impl Drop for FixtureState {
        fn drop(&mut self) {
            let native = Native::new();
            let _ = native.set_test_state_rule("");
            let _ = native.release_reference(&self.0);
        }
    }

    let native = Native::new();
    assert!(!native.test_state_rule_present().unwrap());
    let reference = native
        .acquire_reference(&native.prepare_reference().unwrap())
        .unwrap();
    let _fixture = FixtureState(reference);
    native
        .set_test_state_rule(&format!(
            "pass out quick {} proto tcp from any to {} port {} keep state\n",
            family(tcp_peer.ip()),
            tcp_peer.ip(),
            tcp_peer.port()
        ))
        .unwrap();
    let mut existing = TcpStream::connect_timeout(&tcp_peer, Duration::from_secs(2)).unwrap();
    existing.write_all(b"echo").unwrap();
    // Withdraw only the disposable fixture's rule, leaving its kernel state.
    // The guard's refusal now has to come from observed state, not the rule.
    native.set_test_state_rule("").unwrap();
    assert!(!native.test_state_rule_present().unwrap());
    assert!(native.test_state_visible(tcp_peer.ip()).unwrap());

    let policy = PeerPolicy::from_endpoints(vec![transport], Vec::new());
    assert!(guard.apply(&policy, &[]).is_err());
    assert_eq!(guard.status().unwrap(), KillSwitchState::Off);
    assert!(native.inspect_anchor().unwrap().is_empty());
    assert!(native.test_state_visible(tcp_peer.ip()).unwrap());
    guard.release().unwrap();
    assert!(native.test_state_visible(tcp_peer.ip()).unwrap());
}
