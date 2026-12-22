//! Native entry execution, with external source/file ACK fixtures only.
use super::*;
use crate::{
    member_actor::PairFactory,
    member_owner::Journal,
    windows::{
        member_carrier_factory_test_os::{ChildCurrentCheckReport, Fixture, NativePublication},
        member_files::{MemberFiles, PrivateFile},
        member_pair::NativePairFactory,
    },
};
use nelomai_client_tunnel::{
    redundancy::{
        protocol::{Command, Member},
        Slot,
    },
    DesktopTunnelOptions, TunnelConfiguration,
};
use nelomai_contracts::{
    dispatcher::TunnelSlot, HealthProbeKind, RedundantHealthProbe, RuntimeSlot,
};
use sha2::{Digest, Sha256};

#[test]
fn carrier_factory_selects_new_path_for_supported_pair() {
    // Each unknown publication retains the original process KeyLock. Run each
    // case in its OWN child; process exit is not a synthesized cleanup receipt.
    // libtest names start at the crate's modules; module_path! includes the
    // crate name. Each resolver lane also exercises its distinct adapter
    // reference and pre-create table failure in fresh children. Retain the
    // exact count checks below.
    let child_module = module_path!()
        .split_once("::")
        .expect("crate-qualified module")
        .1;
    let child_test = format!("{child_module}::carrier_factory_actual_cold_child");
    // Two Stop lifecycles each persist twelve stages, with independent
    // preflight/effect/postflight native reads plus final retirement. The
    // whole-case aperture must span these calls, not truncate the fourth stage.
    // Every individual call still has the production 30s watchdog; this bound
    // only terminates this fixture's OWN child and never attests cleanup.
    let default_case_budget =
        std::time::Duration::from_millis(crate::member_native_deadline::HARD_BUDGET_MS * 96);
    let cases = [
        "primary",
        "standby",
        "retire-stop",
        "worker-hot-pair-stop",
        "hot-pair-stop",
        "network-route-postflight",
        "metrics-post-read-error",
        "module-load-read-error",
        "module-load-read-unwind",
        "resolver-reference-error",
        "resolver-reference-unwind",
        "carrier-ack",
        "carrier-unwind",
        "member-ack",
        "member-unwind",
        "running-ack",
        "running-unwind",
        "cold",
        "primary-data-denial",
        "creator-ack",
        "initial-native-ack",
        "initial-native-unwind",
        "fresh-ack",
        "starting-ack",
    ];
    let selected = match std::env::var("NELOMAI_FACTORY_SYSTEM_CASE") {
        Ok(case) => {
            assert!(
                cases.contains(&case.as_str()),
                "unknown native factory case"
            );
            Some(case)
        }
        Err(std::env::VarError::NotPresent) => None,
        Err(_) => panic!("invalid native factory case"),
    };
    let mut completed = 0;
    for case in cases
        .into_iter()
        .filter(|case| selected.as_deref().is_none_or(|selected| *case == selected))
        .flat_map(|case| {
            let partials = match case {
                "resolver-reference-error" => {
                    Some(["adapter-reference-error", "absence-table-error"])
                }
                "resolver-reference-unwind" => {
                    Some(["adapter-reference-unwind", "absence-table-unwind"])
                }
                _ => None,
            };
            std::iter::once(case).chain(partials.into_iter().flatten())
        })
    {
        if case == "worker-hot-pair-stop" {
            println!("actual native factory {case}: start");
            super::super::member_worker_factory_native_tests::check_hot_pair_stop_budget();
            completed += 1;
            continue;
        }
        // The case spans preparation, many independently supervised cleanup
        // calls and a second session. This outer bound is not a native Calling
        // budget: every actual call keeps its unchanged 30s watchdog. Owned
        // files also prevent a full pipe from blocking the child before exit.
        // Standby includes two Stop lifecycles, A→B→A, replacement and
        // rebind. A slow hosted runner was still verifying final key absence
        // at 53 minutes. Give the complete sequence headroom, never a single
        // native call or Stop retry. Keep the SYSTEM and Actions limits above it.
        let case_budget = if case == "standby" {
            std::time::Duration::from_secs(70 * 60)
        } else {
            default_case_budget
        };
        let output_dir = tempfile::tempdir().unwrap();
        let stdout_path = output_dir.path().join("stdout");
        let stderr_path = output_dir.path().join("stderr");
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                &child_test,
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("NELOMAI_FACTORY_OS_CASE", case)
            .stdout(std::fs::File::create(&stdout_path).unwrap())
            .stderr(std::fs::File::create(&stderr_path).unwrap())
            .spawn()
            .unwrap();
        let started = std::time::Instant::now();
        let (status, timed_out) = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break (status, false);
            }
            if started.elapsed() > case_budget {
                child.kill().unwrap();
                break (child.wait().unwrap(), true);
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        };
        let elapsed = started.elapsed();
        let stdout = std::fs::read_to_string(stdout_path).unwrap();
        let stderr = std::fs::read_to_string(stderr_path).unwrap();
        let runtime_auth = stderr
            .lines()
            .filter(|line| line.contains("runtime begin installed payload authentication"))
            .count();
        let source_auth = stderr
            .lines()
            .filter(|line| line.contains("source begin installed payload authentication"))
            .count();
        let current_check_footers = stderr
            .lines()
            .filter_map(|line| {
                line.strip_prefix(
                    "actual native factory current checks runtime_current_check_attempts=",
                )
            })
            .collect::<Vec<_>>();
        let current_checks = match current_check_footers.as_slice() {
            [footer] => footer
                .split_once(" source_current_check_attempts=")
                .and_then(|(runtime, source)| {
                    Some((runtime.parse::<u64>().ok()?, source.parse::<u64>().ok()?))
                }),
            _ => None,
        };
        let (runtime_current_checks, source_current_checks) = current_checks
            .map(|(runtime, source)| (runtime.to_string(), source.to_string()))
            .unwrap_or_else(|| ("unknown".into(), "unknown".into()));
        let lifetime_rechecks = stderr
            .lines()
            .filter(|line| line.contains("installation lifetime recheck"))
            .count();
        let final_inventory_rechecks = stderr
            .lines()
            .filter(|line| line.contains("installation final inventory recheck"))
            .count();
        println!(
            "actual native factory cost case={case} runtime_full_auth_attempts={runtime_auth} source_full_auth_attempts={source_auth} runtime_current_check_attempts={runtime_current_checks} source_current_check_attempts={source_current_checks} installed_lifetime_recheck_attempts={lifetime_rechecks} installed_final_inventory_recheck_attempts={final_inventory_rechecks} elapsed_ms={}",
            elapsed.as_millis()
        );
        assert!(
            !timed_out,
            "actual native factory {case} exceeded whole-case {case_budget:?}: {stdout} {stderr}"
        );
        assert!(
            status.success(),
            "actual native factory {case} status={status}: {stdout} {stderr}"
        );
        assert!(
            stdout.contains("1 passed; 0 failed"),
            "empty child selection at {case}"
        );
        if case == "absence-table-error" {
            for marker in [
                "actual native original full-mask 15 capture SACL audit ACE count 1",
                "actual native SACL original disposition and close absence ACK",
            ] {
                assert!(stderr.contains(marker), "missing {marker}: {stderr}");
            }
            assert!(
                stderr.contains("actual native surviving original key disposition ACK"),
                "surviving original key disposition was not acknowledged: {stderr}"
            );
        }
        if matches!(
            case,
            "primary" | "standby" | "retire-stop" | "hot-pair-stop" | "running-ack"
        ) {
            let mut completed = 0;
            for after_dns in stderr.split("network DNS cleanup end").skip(1) {
                let (boundary, _) = after_dns
                    .split_once("network routes cleanup begin")
                    .expect("routes must follow completed DNS cleanup");
                assert!(
                    boundary.contains("cleanup Calling authentication completed"),
                    "routes reused the DNS Calling window: {boundary}"
                );
                completed += 1;
            }
            assert!(completed > 0, "missing actual DNS/routes cleanup evidence");
        }
        // Keep meaningful native step/ACK evidence on successful runs as well.
        // Authentication remains real; its repeated timing labels need not
        // obscure the actual lifecycle in the parent output.
        for line in stderr.lines().filter(|line| {
            !line.contains("runtime begin installed payload authentication")
                && !line.contains("runtime end installed payload authentication")
                && !line.contains("source begin installed payload authentication")
                && !line.contains("source end installed payload authentication")
                && !line.starts_with("actual native factory current checks ")
                && !line.contains("installation lifetime recheck")
        }) {
            println!("{line}");
        }
        completed += 1;
    }
    let expected = match selected.as_deref() {
        Some("resolver-reference-error" | "resolver-reference-unwind") => 3,
        Some(_) => 1,
        None => cases.len() + 4,
    };
    assert_eq!(completed, expected);
    println!(
        "actual native factory coverage case={} completed={completed}",
        selected.as_deref().unwrap_or("all")
    );
}

#[test]
#[ignore = "executed exactly by the bounded native factory parent, one OS case per process"]
fn carrier_factory_actual_cold_child() {
    let _current_check_report = ChildCurrentCheckReport::new();
    let case = std::env::var("NELOMAI_FACTORY_OS_CASE").expect("bounded factory parent required");
    let module_partial = matches!(
        case.as_str(),
        "module-load-read-error" | "module-load-read-unwind"
    );
    let full_primary = matches!(
        case.as_str(),
        "primary" | "standby" | "retire-stop" | "hot-pair-stop"
    );
    let route_partial = case == "network-route-postflight";
    let metrics_partial = case == "metrics-post-read-error";
    let resolver_partial = matches!(
        case.as_str(),
        "resolver-reference-error" | "resolver-reference-unwind"
    );
    let absence_partial = matches!(
        case.as_str(),
        "absence-table-error" | "absence-table-unwind"
    );
    let adapter_partial = matches!(
        case.as_str(),
        "adapter-reference-error" | "adapter-reference-unwind"
    );
    let native_partial = match case.as_str() {
        "carrier-ack" => Some((NativePublication::Carrier, false)),
        "carrier-unwind" => Some((NativePublication::Carrier, true)),
        "member-ack" => Some((NativePublication::Member, false)),
        "member-unwind" => Some((NativePublication::Member, true)),
        "running-ack" => Some((NativePublication::Running, false)),
        "running-unwind" => Some((NativePublication::Running, true)),
        "metrics-post-read-error" => Some((NativePublication::MetricsPostRead, false)),
        _ => None,
    };
    let native_path = module_partial
        || resolver_partial
        || adapter_partial
        || absence_partial
        || full_primary
        || route_partial
        || native_partial.is_some();
    let preparation_succeeds =
        native_path || matches!(case.as_str(), "cold" | "primary-data-denial");
    let fixture = if native_path {
        Fixture::new_native_modules()
    } else {
        Fixture::new()
    }
    .expect("external signed/private fixture");
    let mut factory: NativePairFactory<NativeSessionFiles> = fixture.factory().unwrap();
    // A prior partial child deliberately leaves its original registry keys.
    // Distinct cases and repeat sessions must never reuse those carrier GUIDs.
    let session_ids = [0u8, 1].map(|round| {
        let mut hash = Sha256::new();
        hash.update(b"nelomai-native-factory-test-session/v1\0");
        hash.update(case.as_bytes());
        hash.update([round]);
        let mut bytes: [u8; 16] = hash.finalize()[..16].try_into().unwrap();
        bytes[6] = (bytes[6] & 0x0f) | 0x40;
        bytes[8] = (bytes[8] & 0x3f) | 0x80;
        let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
        format!(
            "{}-{}-{}-{}-{}",
            &hex[..8],
            &hex[8..12],
            &hex[12..16],
            &hex[16..20],
            &hex[20..]
        )
    });
    let scope = SessionScope {
        runtime: RuntimeSlot::Latest,
        runtime_generation: 2,
        session_id: session_ids[0].clone(),
        connection_generation: 3,
    };
    let primary = Member { slot: Slot::A, lease_id: "22222222-2222-4222-8222-222222222222".into(),
        configuration: TunnelConfiguration::new("[Interface]\nPrivateKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\nAddress = 10.7.0.2/32\nDNS = 1.1.1.1\n[Peer]\nPublicKey = AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=\nAllowedIPs = 198.51.100.0/24\nEndpoint = 192.0.2.11:51820\nPersistentKeepalive = 25\n".into()),
        probe: RedundantHealthProbe { kind: HealthProbeKind::DnsA, target_ipv4: "198.51.100.53".parse().unwrap(), query_name: "example.com".into(), timeout_ms: 2000 } };
    let mut command = Command::Start {
        scope: scope.clone(),
        primary,
        role_generation: 1,
        membership_generation: 1,
        warm_stop_v1: true,
        options: DesktopTunnelOptions::default(),
    };
    match case.as_str() {
        _ if preparation_succeeds => (),
        "creator-ack" => fixture.lose_ack(PrivateFile::NativeCreator, false),
        "initial-native-ack" => fixture.lose_ack(PrivateFile::NativeCarrierReceipts, false),
        "initial-native-unwind" => fixture.lose_ack(PrivateFile::NativeCarrierReceipts, true),
        "fresh-ack" => fixture.lose_ack(PrivateFile::Pair, false),
        "starting-ack" => fixture.lose_ack(PrivateFile::Session, false),
        _ => panic!("unknown bounded case"),
    }
    let mut retained = None;
    eprintln!("actual factory {case}: prepare_retained_into");
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        factory.prepare_retained_into(&mut retained, RuntimeSlot::Latest, &command, 7)
    }));
    if let Ok(Err(error)) = &result {
        eprintln!("actual factory {case}: preparation error {error:?}");
    }
    if preparation_succeeds {
        result
            .expect("actual cold prepare unwound")
            .expect("actual cold factory preparation");
    } else {
        assert!(
            result.is_err() || result.unwrap().is_err(),
            "external ACK did not fault at {case}"
        );
    }
    let mut original = retained.expect("factory lost its actual SessionControl before DLL");
    assert_eq!(original.snapshot().session.scope, scope);
    assert_eq!(original.snapshot().session.phase, SessionPhase::Starting);
    eprintln!("actual factory {case}: retained Starting");
    fixture.verify_files().unwrap();
    if resolver_partial {
        fixture.lose_resolver_reference_postflight(case == "resolver-reference-unwind");
        let Command::Start {
            primary, options, ..
        } = &command
        else {
            unreachable!()
        };
        let started = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            original.start_primary(primary, options)
        }));
        assert!(
            started.is_err() || started.unwrap().is_err(),
            "resolver fault accepted"
        );
        assert!(original.snapshot().cleanup_pending);
        fixture.require_retained_resolver_reference();
        assert!(
            original.start_primary(primary, options).is_err(),
            "uncertain resolver retried"
        );
        fixture.require_retained_resolver_reference();
        let stopped = original.execute(
            Command::Stop {
                scope: scope.clone(),
            },
            8,
        );
        assert!(stopped.is_err(), "uncertain resolver became completed Stop");
        assert!(original.snapshot().cleanup_pending);
        fixture.require_retained_resolver_reference();
        // Process exit is not a completed release or protected retirement ACK.
        std::mem::forget(original);
        std::mem::forget(factory);
        return;
    }
    if adapter_partial || absence_partial {
        let unwind = matches!(
            case.as_str(),
            "adapter-reference-unwind" | "absence-table-unwind"
        );
        fixture.lose_precreate_postflight(unwind, absence_partial);
        let Command::Start {
            primary, options, ..
        } = &command
        else {
            unreachable!()
        };
        let started = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            original.start_primary(primary, options)
        }));
        if unwind {
            assert!(
                started.is_err(),
                "actual pre-create boundary did not unwind"
            );
        } else {
            assert!(
                matches!(started, Ok(Err(_))),
                "actual pre-create error accepted"
            );
        }
        if !absence_partial || original.snapshot().cleanup_pending {
            assert!(original.snapshot().cleanup_pending);
            if !absence_partial || unwind {
                fixture.require_retained_precreate_originals();
            }
            assert!(
                original.start_primary(primary, options).is_err(),
                "failed pre-create boundary retried"
            );
            if !absence_partial || unwind {
                fixture.require_retained_precreate_originals();
            }
        } else {
            assert_eq!(original.snapshot().session.phase, SessionPhase::Stopped);
        }
        let stopped = original.execute(
            Command::Stop {
                scope: scope.clone(),
            },
            8,
        );
        if stopped.is_err() {
            assert!(original.snapshot().cleanup_pending);
            if !absence_partial || unwind {
                fixture.require_retained_precreate_originals();
            }
        }
        if absence_partial && !unwind {
            // No adapter/reference attempt: actual original key/module cleanup
            // must complete; process exit is never a substitute release ACK.
            let stopped = stopped.expect("actual post-key/pre-C Stop completion");
            assert_eq!(stopped.session.phase, SessionPhase::Stopped);
            assert!(!stopped.cleanup_pending);
            let repeated = original
                .execute(Command::Stop { scope }, 8)
                .expect("actual post-key/pre-C repeated Stop");
            assert_eq!(repeated, stopped);
            return;
        }
        assert!(
            stopped.is_err(),
            "uncertain pre-create outcome became completed Stop"
        );
        assert!(original.snapshot().cleanup_pending);
        // An unwind permanently revokes this original supervisor. Retention
        // passes without declaring cleanup complete or replacing its runtime.
        // No adapter CloseACK exists, and process exit supplies no release ACK.
        std::mem::forget(original);
        std::mem::forget(factory);
        return;
    }
    if let Some((target, unwind)) = native_partial {
        fixture.lose_native_publication_ack(target, unwind);
        let Command::Start {
            primary, options, ..
        } = &command
        else {
            unreachable!()
        };
        eprintln!("actual factory {case}: primary through {target:?} boundary");
        let started = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            original.start_primary(primary, options)
        }));
        if metrics_partial {
            assert!(started.is_ok(), "ordinary metrics error must not unwind");
        }
        assert!(
            started.is_err() || started.unwrap().is_err(),
            "external native boundary fault accepted"
        );
        let snapshot = original.snapshot();
        eprintln!(
            "actual native boundary fault {target:?} unwind={unwind} phase={:?} cleanup_pending={}",
            snapshot.session.phase, snapshot.cleanup_pending
        );
        // SAME control reaches Stopped only after actual native terminal close;
        // aggregate cleanup_pending can still require a protected Session save.
        fixture.require_native_publication_fault(
            target,
            unwind || snapshot.session.phase != SessionPhase::Stopped,
        );
        if !snapshot.cleanup_pending {
            assert_eq!(
                snapshot.session.phase,
                SessionPhase::Stopped,
                "owner discarded without actual completion"
            );
        }
    }
    if route_partial {
        fixture.lose_route_postflight();
        let Command::Start {
            primary, options, ..
        } = &command
        else {
            unreachable!()
        };
        assert!(
            original.start_primary(primary, options).is_err(),
            "post-create table fault accepted"
        );
        fixture.require_route_postflight_fault();
        let snapshot = original.snapshot();
        assert!(matches!(
            snapshot.session.phase,
            SessionPhase::Stopping | SessionPhase::Stopped
        ));
        if !snapshot.cleanup_pending {
            assert_eq!(snapshot.session.phase, SessionPhase::Stopped);
        }
    }
    if full_primary {
        let Command::Start {
            primary, options, ..
        } = &command
        else {
            unreachable!()
        };
        eprintln!("actual factory {case}: primary Start");
        let started = original.start_primary(primary, options);
        if started.is_err() {
            fixture.trace_pair_stage();
        }
        let running = started.expect("actual native primary Start");
        assert_eq!(running.session.scope, scope);
        assert_eq!(running.session.phase, SessionPhase::Running);
        assert!(!running.cleanup_pending);
        fixture.require_package_source_read();
    }
    if module_partial {
        eprintln!("actual factory {case}: primary through audited module load");
        fixture.lose_inventory_after_load(case == "module-load-read-unwind");
        let Command::Start {
            primary, options, ..
        } = &command
        else {
            unreachable!()
        };
        let started = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            original.start_primary(primary, options)
        }));
        assert!(started.is_err() || started.unwrap().is_err());
        let snapshot = original.snapshot();
        fixture.require_original_load_and_fault(snapshot.cleanup_pending);
        if case == "module-load-read-unwind" {
            assert!(snapshot.cleanup_pending);
        } else if !snapshot.cleanup_pending {
            // start_primary already called the actual original Stop on Err.
            // Only its real native/protected completion may discard the owner.
            assert_eq!(snapshot.session.phase, SessionPhase::Stopped);
        }
    }
    if case == "primary-data-denial" {
        let Command::Start {
            primary, options, ..
        } = &command
        else {
            unreachable!()
        };
        assert!(
            original.start_primary(primary, options).is_err(),
            "signed DATA must not become an executable carrier package"
        );
        fixture.require_package_source_read();
        let snapshot = original.snapshot();
        if !snapshot.cleanup_pending {
            // A rejected package can finish its actual original Stop before
            // Start returns Err. The retained control must then be terminal;
            // the explicit Stop/repeat preparation below still checks completion.
            assert_eq!(snapshot.session.phase, SessionPhase::Stopped);
        }
    }
    let mut original_now = 8;
    let hot_pair = if case == "hot-pair-stop" {
        // Attach through the SAME factory/control. Keep both native owners hot;
        // no RetireInactive or replacement may remove B before full Stop.
        fixture.external_health(None);
        let Command::Start { primary, .. } = &command else {
            unreachable!()
        };
        let before = original.snapshot();
        let attached = original
            .execute(
                Command::Attach {
                    scope: scope.clone(),
                    member: Member {
                        slot: Slot::B,
                        lease_id: "33333333-3333-4333-8333-333333333333".into(),
                        configuration: TunnelConfiguration::new(
                            primary
                                .configuration
                                .expose()
                                .replace("192.0.2.11", "192.0.2.12"),
                        ),
                        probe: primary.probe.clone(),
                    },
                    expected_revision: before.session.local_revision,
                    expected_network_epoch: before.session.network_epoch,
                    expected_membership_generation: 1,
                    membership_generation: 2,
                },
                8,
            )
            .expect("actual full-Stop reserve Attach B");
        assert_eq!(attached.session.membership_generation, 2);
        for tick in 1..=20 {
            let now = 8 + tick * 5000;
            original_now = now;
            original.tick(now).expect("actual hot pair health tick");
            original.tick(now).expect("actual hot pair probe replies");
            let current = original.snapshot();
            if current.primary_ready && current.standby_ready {
                break;
            }
        }
        let current = original.snapshot();
        assert_eq!(current.session.phase, SessionPhase::Running);
        assert_eq!(current.session.active, Slot::A);
        assert!(current.primary_ready && current.standby_ready);
        assert!(!current.cleanup_pending && !current.retirement_pending);
        let pair = fixture
            .trace_pair_stage()
            .expect("actual hot A+B Pair before Stop");
        let identities = [0, 1].map(|slot| {
            pair.members[slot]
                .as_ref()
                .unwrap()
                .owner
                .proof
                .unwrap()
                .interface
        });
        assert_ne!(identities[0].guid, identities[1].guid);
        assert_ne!(identities[0].luid, identities[1].luid);
        assert_ne!(identities[0].index, identities[1].index);
        let rows = crate::windows::member_carrier_provider::native::table()
            .expect("actual hot A+B MIB before Stop");
        for identity in identities {
            assert_eq!(
                rows.iter()
                    .filter(|row| row.identity.guid == identity.guid
                        && row.identity.luid == identity.luid
                        && row.identity.index == identity.index)
                    .count(),
                1
            );
        }
        Some(identities)
    } else {
        None
    };
    eprintln!("actual factory {case}: original Stop");
    let stop_started = std::time::Instant::now();
    let observe_done = Arc::new(AtomicBool::new(false));
    let observer = hot_pair.map(|identities| {
        let done = observe_done.clone();
        std::thread::spawn(move || {
            // Read GetIfTable2 only: the observer never opens adapter handles
            // and cannot supply a cleanup ACK to the production owner.
            let mut first_absent = [None; 2];
            loop {
                let finished = done.load(std::sync::atomic::Ordering::Acquire);
                let mut absent = [false; 2];
                match crate::windows::member_carrier_provider::native::table() {
                    Ok(rows) => {
                        for (slot, (identity, alias)) in identities.iter().zip(["nelomai-a", "nelomai-b"]).enumerate() {
                            absent[slot] = !rows.iter().any(|row| {
                                row.identity.guid == identity.guid
                                    || row.identity.luid == identity.luid
                                    || row.identity.index == identity.index
                                    || row.identity.name.eq_ignore_ascii_case(alias)
                            });
                            if absent[slot] && first_absent[slot].is_none() {
                                let elapsed = stop_started.elapsed();
                                first_absent[slot] = Some(elapsed);
                                eprintln!("actual hot pair Stop slot={alias} identity={identity:?} first_mib_absent_ms={}", elapsed.as_millis());
                            }
                        }
                    }
                    Err(error) => eprintln!("actual hot pair Stop MIB read UNKNOWN: {error:?}"),
                }
                if finished {
                    return (first_absent, absent);
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
        })
    });
    let mut stopped = original.execute(
        Command::Stop {
            scope: scope.clone(),
        },
        original_now,
    );
    if let Err(error) = &stopped {
        eprintln!("actual factory {case}: Stop error {error:?}");
        fixture.trace_pair_stage();
    }
    if case == "module-load-read-unwind" {
        // Native supervisor permanently revokes uncertain unwind timing.
        // Preserve the actual returned owner; never turn revocation/exit into
        // permission to unload or into successful protected completion.
        assert!(stopped.is_err());
        assert!(original.snapshot().cleanup_pending);
        fixture.require_original_load_and_fault(true);
        std::mem::forget(original);
        std::mem::forget(factory);
        return;
    }
    if matches!(case.as_str(), "cold" | "primary-data-denial")
        || module_partial
        || full_primary
        || route_partial
        || metrics_partial
    {
        // Legacy A+B cleanup authenticates and retires two native members.
        // This is the fixture's retry budget. The shipping worker has its own
        // 5s check and every native effect keeps its production watchdog.
        let retry_budget = if hot_pair.is_some() {
            std::time::Duration::from_secs(120)
        } else {
            std::time::Duration::from_secs(90)
        };
        let retry_started = std::time::Instant::now();
        while stopped.is_err()
            && original.snapshot().cleanup_pending
            && retry_started.elapsed() <= retry_budget
        {
            assert_eq!(original.snapshot().session.phase, SessionPhase::Stopping);
            let now = original_now + stop_started.elapsed().as_millis() as u64;
            match original.tick(now) {
                Ok(_) => {
                    let snapshot = original.snapshot();
                    if !snapshot.cleanup_pending {
                        stopped = Ok(snapshot);
                    }
                }
                Err(error) => {
                    eprintln!("actual factory {case}: Stop tick error {error:?}");
                    assert!(original.snapshot().cleanup_pending);
                    fixture.trace_pair_stage();
                    stopped = Err(error);
                }
            }
            if original.snapshot().cleanup_pending {
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
        }
        let stop_elapsed = stop_started.elapsed();
        observe_done.store(true, std::sync::atomic::Ordering::Release);
        let hot_pair_removal =
            observer.map(|observer| observer.join().expect("actual MIB observer"));
        if let Some((first_absent, absent)) = hot_pair_removal {
            eprintln!("actual hot pair Stop complete elapsed_ms={} result={stopped:?} first_mib_absent_ms={:?} final_mib_absent={absent:?}", stop_elapsed.as_millis(), first_absent.map(|time| time.map(|time| time.as_millis())));
            for (slot, identity) in hot_pair.unwrap().into_iter().enumerate() {
                eprintln!("actual hot pair Stop slot={} identity={identity:?} first_mib_absent_ms={:?} final_mib_absent={}", ["nelomai-a", "nelomai-b"][slot], first_absent[slot].map(|time| time.as_millis()), absent[slot]);
            }
            assert_eq!(
                absent, [true; 2],
                "exact original A+B MIB absence not confirmed"
            );
            assert!(first_absent.into_iter().all(|elapsed| elapsed.is_some()));
        }
        if metrics_partial {
            // The same retained owner has attempted real Stop. A later C failure
            // must not hide A's outcome or turn cleanup_pending into completion.
            let pair = fixture.trace_pair_stage();
            let release_probes_completed = pair.as_ref().is_some_and(|record| {
                matches!(
                    record.phase,
                    crate::member_carrier_pair::Phase::Closing
                        | crate::member_carrier_pair::Phase::Stopped
                ) && record.stop_stage >= 2
            });
            eprintln!(
                "actual metrics boundary cleanup case={case} stop_result={stopped:?} cleanup_pending={} release_probes_completed={release_probes_completed} held_probe_close_ack={release_probes_completed}",
                original.snapshot().cleanup_pending,
            );
            let guid = 0xb75141b9_108e_4bf9_5a47_7af4a3ddcd39_u128.to_be_bytes();
            let a_absent = match crate::windows::member_carrier_provider::native::table() {
                Ok(rows) => {
                    let matching = rows
                        .iter()
                        .filter(|row| {
                            row.identity.guid == guid
                                || row.identity.name.eq_ignore_ascii_case("nelomai-a")
                        })
                        .take(9)
                        .map(|row| {
                            (
                                &row.identity.guid,
                                row.identity.index,
                                row.identity.luid,
                                &row.identity.name,
                                row.identity.guid == guid,
                                row.identity.name.eq_ignore_ascii_case("nelomai-a"),
                            )
                        })
                        .collect::<Vec<_>>();
                    if matching.len() > 8 {
                        eprintln!("actual metrics boundary A table case={case} requested_guid={guid:?} UNKNOWN: matching-row bound exceeded");
                        None
                    } else {
                        let exact_guid_present = matching.iter().any(|row| row.4);
                        eprintln!("actual metrics boundary A table case={case} requested_guid={guid:?} exact_guid_present={exact_guid_present} matching_rows(guid,index,luid,name,guid_match,name_match)={matching:?}");
                        Some(matching.is_empty())
                    }
                }
                Err(error) => {
                    eprintln!("actual metrics boundary A table case={case} requested_guid={guid:?} UNKNOWN: {error:?}");
                    None
                }
            };
            let completed = stopped.as_ref().is_ok_and(|snapshot| {
                snapshot.session.phase == SessionPhase::Stopped && !snapshot.cleanup_pending
            });
            if !completed {
                // Preserve original native owners on incomplete Stop until child exit.
                std::mem::forget(original);
                std::mem::forget(factory);
            }
            // Real ReleaseProbes completion follows same-original
            // RetiredProbeRead verification and native closesocket ACK.
            assert!(
                release_probes_completed,
                "held native socket close not acknowledged"
            );
            assert_eq!(a_absent, Some(true), "exact A absence not confirmed");
            assert!(completed, "actual retained Stop remains incomplete");
            return;
        }
        assert!(retry_started.elapsed() <= retry_budget);
        let stopped = stopped.expect("actual retained native Stop");
        assert_eq!(stopped.session.phase, SessionPhase::Stopped);
        assert!(!stopped.cleanup_pending);
        if hot_pair.is_some() {
            let pair = fixture
                .trace_pair_stage()
                .expect("actual hot pair terminal Stop");
            pair.validate()
                .expect("actual hot pair terminal invariants");
            assert_eq!(pair.scope, scope);
            assert_eq!(pair.phase, crate::member_carrier_pair::Phase::Stopped);
            assert!(pair.pending.is_none());
            assert_eq!(
                pair.guard,
                crate::member_carrier_guard::Model::empty(scope.clone()).unwrap()
            );
        }
        if full_primary {
            let repeated = original
                .execute(
                    Command::Stop {
                        scope: scope.clone(),
                    },
                    original_now,
                )
                .expect("actual native primary repeated Stop");
            assert_eq!(repeated, stopped);
        }
        if module_partial {
            // A post-LoadLibrary error/unwind must clean the SAME native
            // returned module. Do not call process exit a release ACK.
            return;
        }
        // CompositeBackend drops its terminal previous control before calling
        // this factory for the next session. Exercise that production order.
        drop(original);
        // SAME factory, real new Startup and KeyLock after exact old completion.
        // Only the full primary case establishes the actual process code PIN.
        // Its repeat must still create a NEW session through the SAME factory.
        let Command::Start { scope: next, .. } = &mut command else {
            unreachable!()
        };
        next.session_id = session_ids[1].clone();
        next.connection_generation += 1;
        let next = next.clone();
        let mut retained_members = if !full_primary {
            let mut files = MemberFiles::new().expect("actual retained member files");
            let records = [TunnelSlot::A, TunnelSlot::B].map(|slot| {
                let record = files.load(slot).expect("actual predecessor member journal");
                if let Some(record) = &record {
                    assert_eq!(record.phase, crate::member_owner::Phase::Stopped);
                    assert_ne!(record.intent.scope, next);
                }
                record
            });
            Some((files, records))
        } else {
            None
        };
        eprintln!("actual factory {case}: repeat prepare");
        let mut second = factory
            .prepare(RuntimeSlot::Latest, &command, 9)
            .expect("actual repeat factory preparation");
        assert_eq!(second.snapshot().session.scope, next);
        assert_eq!(second.snapshot().session.phase, SessionPhase::Starting);
        let mut second_now = 9;
        let Command::Start {
            primary, options, ..
        } = &command
        else {
            unreachable!()
        };
        if full_primary {
            eprintln!("actual factory {case}: repeat primary Start");
            let running = second
                .start_primary(primary, options)
                .expect("actual native repeat primary Start");
            assert_eq!(running.session.scope, next);
            assert_eq!(running.session.phase, SessionPhase::Running);
            assert!(!running.cleanup_pending);
        }
        let mut retired_observation = None;
        if matches!(case.as_str(), "standby" | "retire-stop") {
            // SAME production SessionControl/factory/C. Only external health
            // samples and DNS datagram replies are inputs; native owners,
            // selection, WFP, routes and generation transitions remain real.
            fixture.external_health(None);
            let initial = fixture.trace_pair_stage().expect("repeat primary Pair");
            let carrier = initial.carrier.expect("repeat original C");
            let addresses = initial.addresses;
            let mut reserve_lease = "33333333-3333-4333-8333-333333333333".to_string();
            let reserve = |lease: &str| Member {
                slot: Slot::B,
                lease_id: lease.into(),
                configuration: TunnelConfiguration::new(primary.configuration.expose().replace(
                    "192.0.2.11",
                    if lease.starts_with("4444") {
                        "192.0.2.13"
                    } else {
                        "192.0.2.12"
                    },
                )),
                probe: primary.probe.clone(),
            };
            let before = second.snapshot();
            let attached = second
                .execute(
                    Command::Attach {
                        scope: next.clone(),
                        member: reserve(&reserve_lease),
                        expected_revision: before.session.local_revision,
                        expected_network_epoch: before.session.network_epoch,
                        expected_membership_generation: 1,
                        membership_generation: 2,
                    },
                    second_now,
                )
                .expect("actual reserve Attach B");
            assert_eq!(attached.session.membership_generation, 2);
            let paired = fixture.trace_pair_stage().expect("actual attached Pair");
            let a = paired.members[0]
                .as_ref()
                .unwrap()
                .owner
                .proof
                .unwrap()
                .interface;
            let b = paired.members[1]
                .as_ref()
                .unwrap()
                .owner
                .proof
                .unwrap()
                .interface;
            assert_ne!(a.guid, b.guid);
            assert_ne!(a.luid, b.luid);
            assert_ne!(a.index, b.index);
            for (failed, expected) in [
                (None, Slot::A),
                (Some(Slot::A), Slot::B),
                (Some(Slot::B), Slot::A),
            ] {
                eprintln!("actual reserve health phase begin failed={failed:?} expected_active={expected:?}");
                fixture.external_health(failed);
                for _ in 0..if failed.is_none() { 20 } else { 100 } {
                    second_now += if failed.is_none() { 5000 } else { 1000 };
                    second.tick(second_now).expect("actual reserve health tick");
                    if failed.is_none() {
                        // Fixture replies are synchronous. Read them before the
                        // 2s ticket expires; three batches still need 15s dwell.
                        second
                            .tick(second_now)
                            .expect("actual reserve ready probe completion tick");
                    }
                    let current = second.snapshot();
                    if current.session.active == expected
                        && current.primary_ready
                        && (failed.is_some() || current.standby_ready)
                    {
                        break;
                    }
                }
                let current = second.snapshot();
                eprintln!("actual reserve health phase complete failed={failed:?} expected_active={expected:?} snapshot={current:?}");
                assert_eq!(
                    current.session.active, expected,
                    "actual A/B/A native switch"
                );
                assert!(current.primary_ready);
                if failed.is_some() {
                    assert!(!current.session.role_confirmed);
                    let active = current.leases[usize::from(expected == Slot::B)].clone();
                    let confirmed = second
                        .execute(
                            Command::ConfirmRole {
                                scope: next.clone(),
                                expected_revision: current.session.local_revision,
                                expected_network_epoch: current.session.network_epoch,
                                response: nelomai_contracts::RedundantRoleResponse {
                                    api_version: nelomai_contracts::ApiVersion::V1,
                                    request_id: "native-fixture-role".into(),
                                    action: nelomai_contracts::RedundantRoleAction::Accepted,
                                    local_active_lease_id: active.clone().unwrap(),
                                    session: nelomai_contracts::RedundantSessionView {
                                        session_id: next.session_id.clone(),
                                        state: nelomai_contracts::RedundantSessionState::Connected,
                                        active_lease_id: active,
                                        slot_a_lease_id: current.current_leases[0].clone(),
                                        slot_b_lease_id: current.current_leases[1].clone(),
                                        standby_desired: true,
                                        role_generation: current.session.role_generation + 1,
                                        membership_generation: 2,
                                        reason: None,
                                    },
                                },
                            },
                            second_now,
                        )
                        .expect("actual role generation ACK");
                    assert!(confirmed.session.role_confirmed);
                }
                let pair = fixture.trace_pair_stage().expect("actual switched Pair");
                assert_eq!(pair.carrier, Some(carrier));
                assert_eq!(pair.addresses, addresses);
                assert_eq!(
                    pair.members[0]
                        .as_ref()
                        .unwrap()
                        .owner
                        .proof
                        .unwrap()
                        .interface,
                    a
                );
                assert_eq!(
                    pair.members[1]
                        .as_ref()
                        .unwrap()
                        .owner
                        .proof
                        .unwrap()
                        .interface,
                    b
                );
            }
            fixture.external_health(None);
            let current = second.snapshot();
            assert_eq!(current.session.role_generation, 3);
            if case == "retire-stop" {
                // Do not enumerate PnP before Retire; keep only the
                // SAME Pair proof and one fresh read-only MIB observation.
                let rows = crate::windows::member_carrier_provider::native::table()
                    .expect("actual B MIB before Retire");
                assert_eq!(
                    rows.iter()
                        .filter(|row| row.identity.guid == b.guid
                            && row.identity.luid == b.luid
                            && row.identity.index == b.index)
                        .count(),
                    1
                );
                eprintln!("actual RetireB before Retire B={b:?} exact_MIB_present=true pre_Retire_PnP_census=false");
            }
            let retirement_started = std::time::Instant::now();
            let physical_before = second
                .physical_network_fingerprint()
                .expect("actual physical fingerprint before B retirement");
            let mut retired = second
                .execute(
                    Command::RetireInactive {
                        scope: next.clone(),
                        slot: Slot::B,
                        lease_id: reserve_lease.clone(),
                        expected_revision: current.session.local_revision,
                        expected_network_epoch: current.session.network_epoch,
                        expected_membership_generation: 2,
                    },
                    second_now,
                )
                .expect("actual inactive B retirement acknowledged");
            let retired_elapsed = retirement_started.elapsed();
            eprintln!(
                "actual RetireB returned elapsed_ms={} retirement_pending={} snapshot={retired:?}",
                retired_elapsed.as_millis(),
                retired.retirement_pending
            );
            if case == "retire-stop" {
                match crate::windows::member_carrier_provider::native::table() {
                    Ok(rows) => {
                        let related = rows
                            .iter()
                            .filter(|row| {
                                row.identity.guid == b.guid
                                    || row.identity.luid == b.luid
                                    || row.identity.index == b.index
                                    || row.identity.name.eq_ignore_ascii_case("nelomai-b")
                            })
                            .map(|row| &row.identity)
                            .collect::<Vec<_>>();
                        eprintln!("actual RetireB first post-Retire MIB observed_ms={} retirement_pending={} B={b:?} related_rows={related:?} B_MIB_absent={}", retirement_started.elapsed().as_millis(), retired.retirement_pending, related.is_empty());
                    }
                    Err(error) => eprintln!(
                        "actual RetireB first post-Retire MIB UNKNOWN B={b:?} error={error:?}"
                    ),
                }
            }
            if retired.retirement_pending {
                assert!(!retired.cleanup_pending);
                assert_eq!(retired.session.phase, SessionPhase::Running);
                assert_eq!(retired.session.active, Slot::A);
                assert!(retired.primary_ready);
                assert!(!retired.standby_ready);
                assert_eq!(retired.leases, current.leases);
                assert_eq!(retired.current_leases, current.current_leases);
                assert_eq!(retired.session.installed, current.session.installed);
                assert_eq!(retired.session.committed, current.session.committed);
                assert_eq!(
                    second.physical_network_fingerprint().unwrap(),
                    physical_before,
                    "owned B rundown is not a physical network change"
                );
                let pending_pair = fixture
                    .trace_pair_stage()
                    .expect("actual pending Retire Pair");
                assert_eq!(
                    pending_pair.operation,
                    Some(crate::member_carrier_pair::Operation::Retire(Slot::B))
                );
                assert_eq!(
                    pending_pair.pending,
                    Some(crate::member_carrier_pair::Effect::MemberStop(Slot::B))
                );
                assert_eq!(pending_pair.carrier, Some(carrier));
                assert!(
                    pending_pair.members == paired.members,
                    "pending preserves both original Pair owners"
                );
                assert!(pending_pair.guard.permits);
                assert_eq!(pending_pair.guard.active, Some(Slot::A));
                assert!(pending_pair.guard.members[1]
                    .as_ref()
                    .unwrap()
                    .probes
                    .is_empty());
                assert_eq!(
                    pending_pair.guard.members[1]
                        .as_ref()
                        .unwrap()
                        .identity
                        .proof,
                    b
                );
                let mut files = MemberFiles::new().expect("actual retirement member files");
                let stopping = files
                    .load(TunnelSlot::B)
                    .unwrap()
                    .expect("actual original B journal");
                assert_eq!(stopping.phase, crate::member_owner::Phase::Stopping);
                assert_eq!(
                    stopping.intent,
                    paired.members[1].as_ref().unwrap().owner.intent
                );
                assert_eq!(
                    stopping.proof,
                    paired.members[1].as_ref().unwrap().owner.proof
                );
                assert!(stopping.retired_proof.is_none(), "pending is not Closed");
                if case == "standby" {
                    // This is a test aperture, not a native completion deadline or an
                    // assumed upper bound on MIB rundown. Each original Calling keeps
                    // the production 30s limit and must authenticate C/A and exact B.
                    let rundown_started = std::time::Instant::now();
                    let rundown_now = second_now;
                    let mut checked_lingering = false;
                    while retired.retirement_pending {
                        assert!(
                            rundown_started.elapsed() < std::time::Duration::from_secs(300),
                            "native rundown did not complete in the factory test aperture"
                        );
                        std::thread::sleep(std::time::Duration::from_millis(500));
                        second_now = rundown_now + rundown_started.elapsed().as_millis() as u64;
                        second
                            .tick(second_now)
                            .expect("actual same-owner retirement continuation tick");
                        retired = second.snapshot();
                        if retired.retirement_pending
                            && !checked_lingering
                            && rundown_started.elapsed() >= std::time::Duration::from_secs(30)
                        {
                            assert_eq!(retired.session.phase, SessionPhase::Running);
                            assert_eq!(retired.session.active, Slot::A);
                            assert_eq!(retired.leases, current.leases);
                            assert!(!retired.cleanup_pending);
                            assert_eq!(
                                second.physical_network_fingerprint().unwrap(),
                                physical_before
                            );
                            checked_lingering = true;
                        }
                    }
                    eprintln!(
                        "actual original B rundown completed after {:?}",
                        rundown_started.elapsed()
                    );
                }
            }
            if !retired.retirement_pending {
                assert!(!retired.cleanup_pending);
                assert_eq!(retired.session.phase, SessionPhase::Running);
                assert_eq!(retired.session.active, Slot::A);
                assert_eq!(retired.leases[1], None);
                assert_eq!(retired.current_leases, current.current_leases);
                assert!(!retired.session.installed[1]);
                assert!(!retired.session.committed[1]);
                let mut files = MemberFiles::new().expect("actual retirement member files");
                let closed = files
                    .load(TunnelSlot::B)
                    .unwrap()
                    .expect("actual SAME B stopped journal");
                assert_eq!(closed.phase, crate::member_owner::Phase::Stopped);
                assert_eq!(
                    closed.intent,
                    paired.members[1].as_ref().unwrap().owner.intent
                );
                assert!(closed.proof.is_none());
                assert_eq!(
                    closed.retired_proof,
                    paired.members[1].as_ref().unwrap().owner.proof
                );
                assert_eq!(
                    second.physical_network_fingerprint().unwrap(),
                    physical_before,
                    "exact owned B absence preserves the physical fingerprint"
                );
                crate::windows::member_owner::require_reboot_guids_absent(TunnelSlot::B, &[b.guid])
                    .expect("actual old B MIB GUID/alias absent before replacement");
                let completed = fixture
                    .trace_pair_stage()
                    .expect("actual completed retirement Pair");
                assert!(completed.members[1].is_none());
                assert!(completed.operation.is_none());
                assert!(completed.pending.is_none());
                assert!(completed.guard.permits);
                assert_eq!(completed.guard.active, Some(Slot::A));
            }
            if case == "retire-stop" {
                // Full Stop runs for either rooted Retire outcome. SCM lookup
                // is diagnostic only; marked-for-delete is not absence or failure.
                let scm_absent = crate::windows::install::open_slot_service(
                    TunnelSlot::B,
                    paired.members[1].as_ref().unwrap().owner.intent.transport,
                    windows_service::service::ServiceAccess::QUERY_STATUS,
                )
                .map(|service| service.is_none());
                let before_stop = crate::windows::member_carrier_provider::native::table()
                    .expect("actual B MIB before retire-stop full Stop");
                let related = before_stop
                    .iter()
                    .filter(|row| {
                        row.identity.guid == b.guid
                            || row.identity.luid == b.luid
                            || row.identity.index == b.index
                            || row.identity.name.eq_ignore_ascii_case("nelomai-b")
                    })
                    .map(|row| &row.identity)
                    .collect::<Vec<_>>();
                let absent_before_stop = related.is_empty();
                eprintln!("actual RetireB before full Stop observed_ms={} retirement_pending={} B={b:?} related_rows={related:?} B_MIB_absent={absent_before_stop} scm_name_absent={scm_absent:?} PnP_assertion=false", retirement_started.elapsed().as_millis(), retired.retirement_pending);
                assert_eq!(second.snapshot().session.phase, SessionPhase::Running);
                assert_eq!(second.snapshot().session.active, Slot::A);
                retired_observation = Some((b, absent_before_stop, retirement_started));
            } else {
                reserve_lease = "44444444-4444-4444-8444-444444444444".into();
                let stale = second.execute(
                    Command::StageCandidate {
                        scope: next.clone(),
                        member: reserve(&reserve_lease),
                        expected_revision: current.session.local_revision,
                        expected_network_epoch: current.session.network_epoch,
                        expected_membership_generation: 2,
                    },
                    second_now,
                );
                assert!(stale.is_err());
                let staged = second
                    .execute(
                        Command::StageCandidate {
                            scope: next.clone(),
                            member: reserve(&reserve_lease),
                            expected_revision: retired.session.local_revision,
                            expected_network_epoch: retired.session.network_epoch,
                            expected_membership_generation: 2,
                        },
                        second_now,
                    )
                    .expect("actual replacement StageCandidate B");
                let committed = second
                    .execute(
                        Command::CommitCandidate {
                            scope: next.clone(),
                            slot: Slot::B,
                            expected_revision: staged.session.local_revision,
                            expected_network_epoch: staged.session.network_epoch,
                            session: nelomai_contracts::RedundantSessionView {
                                session_id: next.session_id.clone(),
                                state: nelomai_contracts::RedundantSessionState::Connected,
                                active_lease_id: staged.leases[0].clone(),
                                slot_a_lease_id: staged.leases[0].clone(),
                                slot_b_lease_id: Some(reserve_lease.clone()),
                                standby_desired: true,
                                role_generation: 3,
                                membership_generation: 3,
                                reason: None,
                            },
                        },
                        second_now,
                    )
                    .expect("actual replacement CommitCandidate");
                assert_eq!(committed.session.membership_generation, 3);
                assert_eq!(committed.session.active, Slot::A);
                let replacement = fixture.trace_pair_stage().expect("actual replacement Pair");
                assert_eq!(replacement.carrier, Some(carrier));
                assert_eq!(replacement.addresses, addresses);
                assert_eq!(
                    replacement.members[0]
                        .as_ref()
                        .unwrap()
                        .owner
                        .proof
                        .unwrap()
                        .interface,
                    a
                );
                assert_ne!(
                    replacement.members[1]
                        .as_ref()
                        .unwrap()
                        .owner
                        .proof
                        .unwrap()
                        .process,
                    paired.members[1]
                        .as_ref()
                        .unwrap()
                        .owner
                        .proof
                        .unwrap()
                        .process
                );
                assert_ne!(
                    replacement.members[1]
                        .as_ref()
                        .unwrap()
                        .owner
                        .intent
                        .config_sha256,
                    paired.members[1]
                        .as_ref()
                        .unwrap()
                        .owner
                        .intent
                        .config_sha256
                );
                second_now += 1;
                let rebound = second
                    .execute(
                        Command::NetworkChanged {
                            scope: next.clone(),
                        },
                        second_now,
                    )
                    .expect("actual same-owner NetworkChanged after replacement");
                assert_eq!(rebound.session.phase, SessionPhase::Running);
                assert_eq!(rebound.session.active, Slot::A);
                assert_eq!(rebound.session.membership_generation, 3);
                assert!(!rebound.cleanup_pending);
                let rebound = fixture.trace_pair_stage().expect("actual rebound Pair");
                assert_eq!(rebound.carrier, replacement.carrier);
                assert_eq!(rebound.addresses, replacement.addresses);
                for slot in 0..2 {
                    let before = &replacement.members[slot].as_ref().unwrap().owner;
                    let after = &rebound.members[slot].as_ref().unwrap().owner;
                    assert!(after == before, "NetworkChanged changed original owner");
                    assert_eq!(after.proof, before.proof); // SAME interface and full PID/creation proof.
                }
                second_now += 500;
                second
                    .tick(second_now)
                    .expect("actual health tick resumes after NetworkChanged");
                assert_eq!(second.snapshot().session.phase, SessionPhase::Running);
                assert_eq!(second.snapshot().session.active, Slot::A);
                assert!(!second.snapshot().cleanup_pending);
            }
        }
        second_now += 1;
        eprintln!("actual factory {case}: repeat Stop");
        let stop_started = std::time::Instant::now();
        let retired_removal = retired_observation.map(|(b, absent_before_stop, retirement_started)| {
            let observe_done = Arc::new(AtomicBool::new(false));
            let done = observe_done.clone();
            let observer = std::thread::spawn(move || {
                let mut first_absent = absent_before_stop.then_some(std::time::Duration::ZERO);
                loop {
                    let finished = done.load(std::sync::atomic::Ordering::Acquire);
                    let absent = match crate::windows::member_carrier_provider::native::table() {
                        Ok(rows) => !rows.iter().any(|row| {
                            row.identity.guid == b.guid
                                || row.identity.luid == b.luid
                                || row.identity.index == b.index
                                || row.identity.name.eq_ignore_ascii_case("nelomai-b")
                        }),
                        Err(error) => {
                            eprintln!("actual RetireB then StopA MIB UNKNOWN B={b:?} error={error:?}");
                            false
                        }
                    };
                    if absent && first_absent.is_none() {
                        let elapsed = stop_started.elapsed();
                        first_absent = Some(elapsed);
                        eprintln!("actual RetireB then StopA first_B_MIB_absent_ms={} since_Retire_ms={} B={b:?}", elapsed.as_millis(), retirement_started.elapsed().as_millis());
                    }
                    if finished {
                        return (first_absent, absent);
                    }
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
            });
            (observe_done, observer, b, absent_before_stop)
        });
        let mut stopped = second.execute(
            Command::Stop {
                scope: next.clone(),
            },
            second_now,
        );
        if let Err(error) = &stopped {
            eprintln!("actual factory {case}: repeat Stop error {error:?}");
            fixture.trace_pair_stage();
        }
        let retry_started = std::time::Instant::now();
        while stopped.is_err()
            && second.snapshot().cleanup_pending
            && retry_started.elapsed() <= std::time::Duration::from_secs(90)
        {
            assert_eq!(second.snapshot().session.phase, SessionPhase::Stopping);
            let now = second_now + stop_started.elapsed().as_millis() as u64;
            match second.tick(now) {
                Ok(_) => {
                    let snapshot = second.snapshot();
                    if !snapshot.cleanup_pending {
                        stopped = Ok(snapshot);
                    }
                }
                Err(error) => {
                    eprintln!("actual factory {case}: repeat Stop tick error {error:?}");
                    assert!(second.snapshot().cleanup_pending);
                    fixture.trace_pair_stage();
                    stopped = Err(error);
                }
            }
            if second.snapshot().cleanup_pending {
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
        }
        if let Some((observe_done, observer, b, absent_before_stop)) = retired_removal {
            observe_done.store(true, std::sync::atomic::Ordering::Release);
            let (first_absent, absent) = observer.join().expect("actual B MIB observer");
            eprintln!("actual RetireB then StopA full_Stop_ms={} first_B_MIB_absent_ms={:?} final_B_MIB_absent={absent} B_absent_before_Stop={absent_before_stop} B={b:?} result={stopped:?}", stop_started.elapsed().as_millis(), first_absent.map(|elapsed| elapsed.as_millis()));
            if stopped.is_err() || second.snapshot().cleanup_pending {
                // Retain SAME original owners on incomplete cleanup; exit is no ACK.
                std::mem::forget(second);
                std::mem::forget(factory);
                panic!("actual RetireB then StopA remains incomplete");
            }
            assert!(
                first_absent.is_some() && absent,
                "exact original B MIB absence not confirmed"
            );
        }
        if hot_pair.is_some() {
            eprintln!(
                "actual hot pair repeat Stop complete elapsed_ms={} result={stopped:?}",
                stop_started.elapsed().as_millis()
            );
        }
        let stopped = stopped.expect("actual repeat native Stop");
        assert_eq!(stopped.session.phase, SessionPhase::Stopped);
        assert!(!stopped.cleanup_pending);
        if full_primary {
            let pair = fixture
                .trace_pair_stage()
                .expect("actual protected final Stopped Pair");
            pair.validate().expect("actual terminal Pair invariants");
            assert_eq!(pair.scope, next);
            assert_eq!(pair.phase, crate::member_carrier_pair::Phase::Stopped);
            assert!(pair.pending.is_none());
            assert_eq!(
                pair.guard,
                crate::member_carrier_guard::Model::empty(next.clone()).unwrap()
            );
        }
        let repeated = second
            .execute(Command::Stop { scope: next }, second_now)
            .expect("actual second repeated Stop");
        assert_eq!(repeated, stopped);
        if let Some((files, records)) = &mut retained_members {
            for (slot, record) in [TunnelSlot::A, TunnelSlot::B].into_iter().zip(records) {
                assert_eq!(
                    files
                        .load(slot)
                        .expect("actual preserved predecessor journal"),
                    *record,
                    "cold repeat Stop changed its predecessor journal"
                );
            }
        }
    } else {
        match stopped {
            Ok(snapshot) => {
                assert_eq!(snapshot.session.phase, SessionPhase::Stopped);
                assert!(!snapshot.cleanup_pending);
            }
            Err(_) => {
                assert!(original.snapshot().cleanup_pending);
                if let Some((target, unwind)) = native_partial {
                    fixture.require_native_publication_fault(
                        target,
                        unwind || original.snapshot().session.phase != SessionPhase::Stopped,
                    );
                }
                // Unknown native/record ACK remains with the original owner.
                // Process exit is not an invented successful disposition.
                std::mem::forget(original);
                std::mem::forget(factory);
            }
        }
    }
}
