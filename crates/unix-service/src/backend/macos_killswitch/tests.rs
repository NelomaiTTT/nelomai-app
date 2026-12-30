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
fn pf_blocked_rules_preserve_only_explicit_split_exceptions() {
    let policy = PeerPolicy::from_endpoints(
        vec!["203.0.113.17:4711".parse().unwrap()],
        vec!["fd42:23::77/128".parse().unwrap()],
    )
    .with_lan_bypasses(vec![LanBypass {
        network: "fd42:23::/64".parse().unwrap(),
        interface: "en0".into(),
        ifindex: 5,
    }]);
    let label = "nlm_81818181818181818181818181818181";
    let active = Native::new()
        .dry_run(&render(&policy, &test_live_link(), 501, label))
        .unwrap();
    let rules = Native::new()
        .dry_run(&render(&policy, &[], 501, label))
        .unwrap();
    assert!(rules
        .iter()
        .any(|rule| rule == "pass out quick inet6 from any to fd42:23::77 no state"));
    assert!(!rules.iter().any(|rule| rule.contains(" on en0 ")));
    assert!(active.iter().any(|rule| lan_classifier(rule, label)));
    assert!(rule_subset(&rules, &active));
    assert_eq!(
        rules.last(),
        Some(&format!("block drop out quick all label \"{label}\""))
    );
}

#[test]
fn pf_status_requires_retired_rules_and_the_owned_reference() {
    use std::cell::{Cell, RefCell};

    let root = tempfile::tempdir().unwrap();
    let mut guard = test_guard(root.path());
    let policy = PeerPolicy::from_endpoints(
        vec!["203.0.113.17:4711".parse().unwrap()],
        vec!["198.51.100.77/32".parse().unwrap()],
    );
    let mut record = Record::new(&guard.boot).unwrap();
    let reference: Reference = serde_json::from_value(serde_json::json!({
        "token": 123,
        "timestamp": 456,
        "pid": 789,
        "name": "nelomai-unix-s"
    }))
    .unwrap();
    record.reference = RefOwnership::Owned(reference.clone());
    let native = Native::new();
    let links = test_live_link();
    let live = Projection {
        rules: native
            .dry_run(&render(&policy, &links, 501, &record.label))
            .unwrap(),
        links: links.into(),
        policy: Some(policy.clone()),
    };
    let blocked = Projection {
        rules: native
            .dry_run(&render(&policy, &[], 501, &record.label))
            .unwrap(),
        links: Vec::new(),
        policy: Some(policy),
    };
    for (committed, readback, lose_reference, enforced) in [
        (false, &[][..], false, false),
        (false, &live.rules, false, false),
        (true, &[][..], false, false),
        (true, &live.rules, false, false),
        (true, &blocked.rules, false, true),
        (true, &blocked.rules, true, false),
    ] {
        record.current = live.clone();
        guard.file.save_state(&record).unwrap();
        let actual = RefCell::new(live.rules.clone());
        let retirement_finished = Cell::new(false);
        let reference_present = Cell::new(true);
        let status = guard.status_with(
            || {
                if retirement_finished.get() && lose_reference {
                    reference_present.set(false);
                }
                Ok(actual.borrow().clone())
            },
            |_| Ok(false),
            || Ok(false),
            |ownership| {
                if reference_present.get()
                    && matches!(ownership, RefOwnership::Owned(owned) if owned == &reference)
                {
                    Ok(())
                } else {
                    Err(conflict())
                }
            },
            |guard| {
                if committed {
                    record.current = blocked.clone();
                    guard.file.save_state(&record)?;
                }
                *actual.borrow_mut() = readback.to_vec();
                retirement_finished.set(true);
                Ok(())
            },
        );
        if enforced {
            assert_eq!(status.unwrap(), KillSwitchState::Enforced);
        } else {
            assert!(
                status.is_err(),
                "unexpected Status after PF readback: {status:?}"
            );
        }
    }
}

#[test]
fn pf_rules_block_forward_nat_without_the_guard_journal() {
    let root = tempfile::tempdir().unwrap();
    let guard = test_guard(root.path());
    assert!(!guard.has_claim().unwrap());
    assert!(guard
        .blocks_forward_nat_with(|| Ok(vec!["block drop out quick all".into()]))
        .unwrap());
    assert!(!guard.blocks_forward_nat_with(|| Ok(Vec::new())).unwrap());
    assert!(guard.blocks_forward_nat_with(|| Err(conflict())).is_err());
}

fn test_guard(root: &Path) -> Guard {
    use std::os::unix::fs::PermissionsExt;

    fs::set_permissions(root, fs::Permissions::from_mode(0o700)).unwrap();
    Guard {
        file: ScopedJournal::open_named(
            root,
            SessionScope {
                runtime: RuntimeSlot::Latest,
                runtime_generation: 1,
                session_id: "00000000-0000-4000-8000-000000000012".into(),
                connection_generation: 1,
            },
            unsafe { libc::geteuid() },
            JOURNAL,
        )
        .unwrap(),
        boot: "01234567-89ab-cdef-0123-456789abcdef".into(),
        broker_uid: 501,
    }
}

#[test]
fn pf_enforcement_rejects_an_anchor_removed_during_environment_readback() {
    let rules = ["block drop out quick all".to_owned()];
    let actual = std::cell::Cell::new(rules.as_slice());
    let result = native::verify_enforcement_with(
        &rules,
        || {
            actual.set(&[]);
            Ok(false)
        },
        || Ok(actual.get().to_vec()),
        || Ok(()),
    );
    assert!(result.is_err());
}

#[test]
fn pf_legacy_projection_retains_its_proven_explicit_ipv4_host() {
    let label = "nlm_81818181818181818181818181818181";
    let legacy_policy = PeerPolicy::from_endpoints(
        vec!["203.0.113.17:4711".parse().unwrap()],
        vec![
            "192.0.2.0/24".parse().unwrap(),
            "198.51.100.77/32".parse().unwrap(),
        ],
    );
    let native = Native::new();
    let rules = native
        .dry_run(&render(&legacy_policy, &[], 501, label))
        .unwrap();
    let projection: Projection =
        serde_json::from_value(serde_json::json!({"rules": rules, "links": []})).unwrap();
    let retained = native
        .dry_run(&render(
            &projection.recovery_policy().unwrap(),
            &[],
            501,
            label,
        ))
        .unwrap();
    assert!(rule_subset(&retained, &projection.rules));
    assert!(retained
        .iter()
        .any(|rule| rule == "pass out quick inet from any to 198.51.100.77 no state"));
    assert!(!retained.iter().any(|rule| rule.contains("192.0.2.0/24")));
}

#[test]
fn pf_lan_permits_require_current_assignment_and_direct_egress() {
    let mut policy = PeerPolicy::from_endpoints(
        vec!["203.0.113.17:4711".parse().unwrap()],
        vec![
            "198.51.100.77/32".parse().unwrap(),
            "fd42:23::77/128".parse().unwrap(),
        ],
    )
    .with_lan_bypasses(vec![LanBypass {
        network: "fd42:23::/64".parse().unwrap(),
        interface: "en0".into(),
        ifindex: 5,
    }]);
    policy.lan_route_conflicts = ["fd42:23::44/128", "fd42:23::/64"]
        .into_iter()
        .map(|network| LanBypass {
            network: network.parse().unwrap(),
            interface: "en0".into(),
            ifindex: 5,
        })
        .collect();
    policy.validate().unwrap();
    let label = "nlm_81818181818181818181818181818181";
    let links = test_live_link();
    let rules = Native::new()
        .dry_run(&render(&policy, &links, 501, label))
        .unwrap();
    assert!(owned_rules(&rules, label));
    assert!(rules.iter().any(|rule| lan_classifier(rule, label)));
    let conflict = rules
        .iter()
        .position(|rule| {
            rule == &format!(
                "block drop out quick on en0 inet6 from any to fd42:23::44 label \"{label}\""
            )
        })
        .unwrap();
    let fence = rules
        .iter()
        .position(|rule| {
            rule == &format!(
                "block drop out quick on en0 inet6 from any to fd42:23::/64 label \"{label}\""
            )
        })
        .unwrap();
    let explicit = rules
        .iter()
        .position(|rule| rule == "pass out quick inet6 from any to fd42:23::77 no state")
        .unwrap();
    let permit = rules
        .iter()
        .position(|rule| {
            rule == &format!(
                "pass out quick on en0 inet6 from any to fd42:23::/64 no state tagged {label}"
            )
        })
        .unwrap();
    assert!(conflict < permit);
    assert!(explicit < fence && fence < permit);
    assert!(!rules
        .iter()
        .any(|rule| rule == "pass out quick inet6 from any to fd42:23::/64 no state"));
    assert!(rules
        .iter()
        .any(|rule| rule.starts_with("pass out quick inet from any to 198.51.100.77")));
    let stored = Projection {
        rules,
        links: links.into(),
        policy: Some(policy.clone()),
    };
    let recovered: Projection =
        serde_json::from_slice(&serde_json::to_vec(&stored).unwrap()).unwrap();
    assert!(recovered.valid(label));
    assert_eq!(recovered.recovery_policy().unwrap(), policy);
}

#[test]
fn active_lan_revalidation_applies_a_new_gateway_fence_without_republishing_other_permits() {
    use std::cell::Cell;

    let root = tempfile::tempdir().unwrap();
    let mut guard = test_guard(root.path());
    let lan = LanBypass {
        network: "fd42:23::/64".parse().unwrap(),
        interface: "en0".into(),
        ifindex: 5,
    };
    let routed = LanBypass {
        network: "fd42:23::44/128".parse().unwrap(),
        ..lan.clone()
    };
    let policy = PeerPolicy::from_endpoints(
        vec!["203.0.113.17:4711".parse().unwrap()],
        vec!["198.51.100.77/32".parse().unwrap()],
    )
    .with_lan_bypasses(vec![lan.clone()]);
    let mut record = Record::new(&guard.boot).unwrap();
    let links = test_live_link();
    record.current = Projection {
        rules: Native::new()
            .dry_run(&render(&policy, &links, 501, &record.label))
            .unwrap(),
        links: links.into(),
        policy: Some(policy.clone()),
    };
    guard.file.save_state(&record).unwrap();
    let applied = Cell::new(false);
    guard
        .revalidate_active_lan_with(
            || panic!("a committed journal can check the FIB before querying PF"),
            |candidates| {
                assert_eq!(candidates, std::slice::from_ref(&lan));
                (vec![lan.clone()], vec![routed.clone()])
            },
            |guard, updated, previous| {
                assert_eq!(previous, &record.current);
                assert_eq!(updated.peers, policy.peers);
                assert_eq!(updated.bypass, policy.bypass);
                assert_eq!(updated.lan_bypasses, [lan.clone()]);
                assert_eq!(updated.lan_route_conflicts, [routed.clone()]);
                let rules = render(updated, &previous.links, 501, &record.label);
                assert!(
                    rules.contains("block drop out quick on en0 inet6 from any to fd42:23::44/128")
                );
                record.current.rules = Native::new().dry_run(&rules)?;
                record.current.policy = Some(updated.clone());
                guard.file.save_state(&record)?;
                applied.set(true);
                Ok(())
            },
        )
        .unwrap();
    assert!(
        applied.get(),
        "LAN forwarding changed while the tunnel stayed active"
    );
    guard
        .revalidate_active_lan_with(
            || panic!("the unchanged projection needs no PF call"),
            |_| (vec![lan], vec![routed]),
            |_, _, _| panic!("already enforced"),
        )
        .unwrap();
}

#[test]
fn active_lan_revalidation_recovers_after_a_failed_census() {
    let root = tempfile::tempdir().unwrap();
    let mut guard = test_guard(root.path());
    let lan = LanBypass {
        network: "fd42:23::/64".parse().unwrap(),
        interface: "en0".into(),
        ifindex: 5,
    };
    let original = PeerPolicy::from_endpoints(
        vec!["203.0.113.17:4711".parse().unwrap()],
        vec!["198.51.100.77/32".parse().unwrap()],
    )
    .with_lan_bypasses(vec![lan.clone()]);
    let mut record = Record::new(&guard.boot).unwrap();
    let links = test_live_link();
    let dry_run = |policy: &PeerPolicy, label: &str| {
        Native::new().dry_run(&render(policy, &links, 501, label))
    };
    record.current = Projection {
        rules: dry_run(&original, &record.label).unwrap(),
        links: links.to_vec(),
        policy: Some(original.clone()),
    };
    guard.file.save_state(&record).unwrap();
    for current in [Vec::new(), vec![lan.clone()]] {
        guard
            .revalidate_active_lan_with(
                || panic!("the committed projection can check LAN before PF"),
                |requested| {
                    assert_eq!(requested, std::slice::from_ref(&lan));
                    (current.clone(), Vec::new())
                },
                |guard, updated, previous| {
                    assert_eq!(previous, &record.current);
                    assert_eq!(updated.lan_bypasses, current);
                    assert_eq!(updated.peers, original.peers);
                    assert_eq!(updated.bypass, original.bypass);
                    record.current.rules = dry_run(updated, &record.label)?;
                    record.current.policy = Some(updated.clone());
                    guard.file.save_state(&record)
                },
            )
            .unwrap();
    }
    assert_eq!(
        guard.read().unwrap().unwrap().current.policy,
        Some(original)
    );
}

#[test]
fn active_lan_revalidation_leaves_a_pending_retirement_unchanged() {
    let root = tempfile::tempdir().unwrap();
    let mut guard = test_guard(root.path());
    let mut record = Record::new(&guard.boot).unwrap();
    let policy = PeerPolicy::from_endpoints(vec!["203.0.113.17:4711".parse().unwrap()], vec![])
        .with_lan_bypasses(vec![LanBypass {
            network: "fd42:23::/64".parse().unwrap(),
            interface: "en0".into(),
            ifindex: 5,
        }]);
    let links = test_live_link();
    let native = Native::new();
    record.current = Projection {
        rules: native
            .dry_run(&render(&policy, &links, 501, &record.label))
            .unwrap(),
        links: links.into(),
        policy: Some(policy.clone()),
    };
    let mut retired_policy = policy;
    retired_policy.clear_lan();
    let retired = Projection {
        rules: native
            .dry_run(&render(&retired_policy, &[], 501, &record.label))
            .unwrap(),
        links: Vec::new(),
        policy: Some(retired_policy),
    };
    record.pending = Some(retired.clone());
    guard.file.save_state(&record).unwrap();
    for actual in [&record.current.rules, &retired.rules] {
        guard
            .revalidate_active_lan_with(
                || Ok(actual.clone()),
                |_| panic!("LAN maintenance must leave an unfinished retirement for Stop"),
                |_, _, _| panic!("LAN maintenance cannot reopen retired permissions"),
            )
            .unwrap();
    }
    assert_eq!(guard.read().unwrap().unwrap().pending, Some(retired));
}

fn test_live_link() -> [Link; 1] {
    [Link {
        name: "utun42".into(),
        index: 42,
        sources: vec!["2001:db8:500::2".parse().unwrap()],
    }]
}

#[test]
fn pf_lan_conflict_budget_withholds_only_affected_automatic_exceptions() {
    let lan = |network: &str| LanBypass {
        network: network.parse().unwrap(),
        interface: "en0".into(),
        ifindex: 5,
    };
    let mut policy = PeerPolicy::from_endpoints(
        vec!["203.0.113.17:4711".parse().unwrap()],
        vec!["10.1.1.1/32".parse().unwrap()],
    );
    let conflicts = (0..513)
        .map(|host| lan(&format!("10.1.{}.{}/32", host / 128, host % 128 * 2)))
        .collect();
    policy.replace_lan_proof(vec![lan("10.1.0.0/16"), lan("fd42:23::/64")], conflicts);
    policy.validate().unwrap();
    let label = "nlm_81818181818181818181818181818181";
    let rules = Native::new()
        .dry_run(&render(&policy, &test_live_link(), 501, label))
        .unwrap();
    assert!(rules
        .iter()
        .any(|rule| rule == "pass out quick inet from any to 10.1.1.1 no state"));
    assert!(rules
        .iter()
        .any(|rule| rule.contains("to fd42:23::/64 no state tagged")));
    assert!(!rules.iter().any(|rule| rule.contains(" on en0 inet ")));
}

#[test]
#[ignore = "requires root and a disposable macOS VM"]
fn native_guard_targeted_retirement_requires_enforcement() {
    assert_eq!(std::env::var("NELOMAI_PF_QA").as_deref(), Ok("1"));
    assert_eq!(unsafe { libc::geteuid() }, 0);
    let guest = std::process::Command::new("/usr/sbin/sysctl")
        .args(["-n", "hw.model"])
        .output()
        .unwrap();
    assert!(guest.status.success() && guest.stdout.starts_with(b"VirtualMac"));
    let relay_uid = std::env::var("NELOMAI_PF_QA_UID").unwrap().parse().unwrap();
    let boot = super::super::macos_boot_identity().unwrap();
    let root = tempfile::tempdir().unwrap();
    let mut guard = Guard::open(root.path(), &boot, relay_uid).unwrap();
    let primary = "203.0.113.17:4711".parse().unwrap();
    let standby = "203.0.113.18:4712".parse().unwrap();
    let policy = PeerPolicy::from_endpoints(vec![primary, standby], Vec::new());
    assert_eq!(guard.status().unwrap(), KillSwitchState::Off);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        guard.apply(&policy, &[]).unwrap();
        let owned = guard.read().unwrap().unwrap();
        let native = Native::new();
        let reference = native.resolve_reference(&owned.reference).unwrap().unwrap();
        native.release_reference(&reference).unwrap();
        assert!(guard.status().is_err());
        assert!(guard.retire_member(None, Some(standby)).is_err());
        guard.retain_blocked().unwrap();
    }));
    guard.release().unwrap();
    if let Err(failure) = result {
        std::panic::resume_unwind(failure);
    }
}

#[test]
fn pf_state_interfaces_preserve_loopback_and_require_a_valid_selector() {
    let loopback = "lo0 tcp 127.0.0.1:1234 -> 127.0.0.1:443 ESTABLISHED:ESTABLISHED";
    let floating = "ALL udp 192.0.2.3:1234 -> 203.0.113.3:53 MULTIPLE:MULTIPLE";
    let physical = "en0 tcp 192.0.2.3:1234 -> 203.0.113.3:443 ESTABLISHED:ESTABLISHED";
    let tunnel = "utun19 tcp 192.0.2.3:1234 <- 203.0.113.3:443 ESTABLISHED:ESTABLISHED";
    let output = [floating, physical, loopback, physical, tunnel].join("\n");
    assert_eq!(
        native::non_loopback_state_interfaces(&output).unwrap(),
        BTreeSet::from(["ALL", "en0", "utun19"])
    );
    assert!(native::non_loopback_state_interfaces("")
        .unwrap()
        .is_empty());
    assert!(native::non_loopback_state_interfaces(loopback)
        .unwrap()
        .is_empty());
    for unknown in ["-a tcp source -> destination", "lo0 tcp malformed", "en0"] {
        assert!(native::non_loopback_state_interfaces(unknown).is_err());
    }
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
fn native_guard_arm_retires_non_loopback_states_only() {
    use std::{
        io::{Read, Write},
        net::{TcpListener, TcpStream},
        time::Duration,
    };

    assert_eq!(std::env::var("NELOMAI_PF_QA").as_deref(), Ok("1"));
    assert_eq!(unsafe { libc::geteuid() }, 0);
    let guest = std::process::Command::new("/usr/sbin/sysctl")
        .args(["-n", "hw.model"])
        .output()
        .unwrap();
    assert!(guest.status.success() && guest.stdout.starts_with(b"VirtualMac"));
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
    let timeout = Duration::from_secs(2);
    let local = TcpListener::bind("127.0.0.1:0").unwrap();
    let local_endpoint = local.local_addr().unwrap();
    let loopback_rule = format!(
        "pass out quick on lo0 inet proto tcp from any to {} port {} keep state (if-bound)\n",
        local_endpoint.ip(),
        local_endpoint.port()
    );
    native
        .set_test_state_rule(&format!(
            "{loopback_rule}pass out quick {} proto tcp from any to {} port {} keep state\n",
            family(tcp_peer.ip()),
            tcp_peer.ip(),
            tcp_peer.port()
        ))
        .unwrap();
    let loopback = TcpStream::connect_timeout(&local_endpoint, timeout).unwrap();
    let _local_server = local.accept().unwrap();
    let mut existing = TcpStream::connect_timeout(&tcp_peer, timeout).unwrap();
    existing.write_all(b"echo").unwrap();
    let mut reply = [0; 4];
    existing.set_read_timeout(Some(timeout)).unwrap();
    existing.read_exact(&mut reply).unwrap();
    assert_eq!(&reply, b"echo");
    assert!(native.test_state_visible("ALL", tcp_peer).unwrap());
    assert!(native.test_state_visible("lo0", local_endpoint).unwrap());
    native
        .set_test_state_rule(&format!(
            "pass out quick on en0 {} proto tcp from any to {} port {} keep state (if-bound)\n",
            family(tcp_peer.ip()),
            tcp_peer.ip(),
            tcp_peer.port()
        ))
        .unwrap();
    let mut interface_bound = TcpStream::connect_timeout(&tcp_peer, timeout).unwrap();
    interface_bound.set_read_timeout(Some(timeout)).unwrap();
    interface_bound.write_all(b"echo").unwrap();
    interface_bound.read_exact(&mut reply).unwrap();
    assert_eq!(&reply, b"echo");
    assert!(native.test_state_visible("en0", tcp_peer).unwrap());

    let policy = PeerPolicy::from_endpoints(vec![transport], Vec::new());
    // Explicit Arm must still refuse active incompatible rules before clearing anything.
    assert!(guard.arm(&policy, &[]).is_err());
    assert!(native.test_state_visible("ALL", tcp_peer).unwrap());
    // Remove the fixture rules while the connections remain open.
    native.set_test_state_rule("").unwrap();
    assert!(!native.test_state_rule_present().unwrap());

    let error = guard.apply(&policy, &[]).unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::Unsupported);
    assert_eq!(error.to_string(), "macos_pf_states_unconfirmed");
    assert_eq!(guard.status().unwrap(), KillSwitchState::Off);
    assert!(native.inspect_anchor().unwrap().is_empty());
    assert!(native.test_state_visible("ALL", tcp_peer).unwrap());

    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        guard.arm(&policy, &[]).unwrap();
        assert_eq!(guard.status().unwrap(), KillSwitchState::Enforced);
        assert!(!native.test_state_visible("ALL", tcp_peer).unwrap());
        assert!(!native.test_state_visible("en0", tcp_peer).unwrap());
        assert!(native.test_state_visible("lo0", local_endpoint).unwrap());
        let references = native.reference_count_for_test().unwrap();
        guard.arm(&policy, &[]).unwrap();
        assert_eq!(native.reference_count_for_test().unwrap(), references);
        for connection in [&mut existing, &mut interface_bound] {
            let echo = connection
                .write_all(b"echo")
                .and_then(|_| connection.read_exact(&mut reply));
            assert!(echo.is_err(), "preexisting TCP flow bypassed Kill Switch");
        }
    }));
    guard.release().unwrap();
    if let Err(failure) = result {
        std::panic::resume_unwind(failure);
    }
    assert_eq!(guard.status().unwrap(), KillSwitchState::Off);
    assert!(Native::new()
        .test_state_visible("lo0", local_endpoint)
        .unwrap());
    drop(loopback);
}

#[test]
fn sharing_requires_a_stateless_return_path_and_both_inbound_blocks() {
    let policy = PeerPolicy::from_endpoints(vec!["192.0.2.1:51820".parse().unwrap()], Vec::new());
    let body = sharing_guard(&policy);
    assert!(!body.contains("keep state"));
    assert!(body.contains("from 192.0.2.1 port 51820"));
    assert!(body
        .lines()
        .filter(|r| r.starts_with("pass"))
        .all(|r| r.starts_with("pass in quick on en0 inet ") && r.ends_with("no state")));
    let rules = body.lines().map(str::to_owned).collect::<Vec<_>>();
    for omitted in [None, Some(IGMP_BLOCK), Some(SHARING_BLOCK)] {
        let actual = rules
            .iter()
            .filter(|r| Some(r.as_str()) != omitted)
            .cloned()
            .collect::<Vec<_>>();
        let result =
            native::verify_enforcement_with(&actual, || Ok(true), || Ok(actual.clone()), || Ok(()));
        assert_eq!(result.is_ok(), omitted.is_none());
    }
}
