//! One native acceptance scenario through the actual production actor/factory.
use super::member_carrier_factory_test_os::Fixture;
use crate::{
    member_actor::CompositeBackend, ServiceError, ServiceTunnelBackend, ServiceTunnelState,
};
use nelomai_client_tunnel::{
    redundancy::{
        protocol::{Command, Member},
        session::SessionPhase,
        SessionScope, Slot,
    },
    DesktopTunnelOptions, TunnelConfiguration, TunnelTransport,
};
use nelomai_contracts::{HealthProbeKind, RedundantHealthProbe, RuntimeSlot};
use std::{
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{FILETIME, WAIT_OBJECT_0, WAIT_TIMEOUT},
    NetworkManagement::IpHelper::{
        GetIpInterfaceEntry, InitializeIpInterfaceEntry, MIB_IPINTERFACE_ROW,
    },
    Networking::WinSock::AF_INET,
    System::Threading::{
        GetProcessTimes, OpenProcess, QueryFullProcessImageNameW, WaitForSingleObject,
        PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
    },
};

// One-shot interruption of the external cleanup/pipe boundary. Native effects
// still use the production actor, original worker and retained OS handles.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum StopFault {
    RoutesCleanup,
    StopReply,
    GracefulPnpCensus,
    FirstColdPnpCensus,
    NextColdPnpCensus,
    GuardWithdrawal,
    DnsCommitAck,
    ExitAfterStartRejection,
    IndependentPathPostRead,
    PlanningFirstTableRead,
    PlanningIpv6TableRead,
    UnjournaledFullTableRead,
    CandidateBeforeAttach,
    CandidateAfterAttach,
    CandidateJournalAck,
    ClosingWorkerJournalAck,
    TerminalWorkerJournalAck,
    StartInterfaceIdentityRead,
    StartInterfaceBeforePublish,
    StartInterfacePublishAck,
    RouteBudgetExhausted,
    GuardWithdrawalBudgetExhausted,
}
thread_local! {
    pub(crate) static STOP_FAULT: std::cell::Cell<Option<StopFault>> = const { std::cell::Cell::new(None) };
}

pub(crate) fn take_stop_fault(expected: StopFault) -> bool {
    STOP_FAULT.with(|fault| {
        if fault.get() != Some(expected) {
            return false;
        }
        fault.set(None);
        true
    })
}

thread_local! {
    static FAIL_STOP_ADAPTER_READ: std::cell::Cell<Option<u32>> = const { std::cell::Cell::new(None) };
    static FAIL_STOP_WINTUN_READ: std::cell::Cell<Option<u32>> = const { std::cell::Cell::new(None) };
    static STOP_ROUTE_IDENTITY_ACTIVE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

pub(super) fn during_stop_route_identity<T>(verify: impl FnOnce() -> T) -> T {
    struct Reset<'a>(&'a std::cell::Cell<bool>, bool);
    impl Drop for Reset<'_> {
        fn drop(&mut self) {
            self.0.set(self.1);
        }
    }
    STOP_ROUTE_IDENTITY_ACTIVE.with(|active| {
        let _reset = Reset(active, active.replace(true));
        verify()
    })
}

pub(super) fn fail_stop_adapter_read(index: u32) -> bool {
    let take_index = |fault: &std::cell::Cell<Option<u32>>| {
        if fault.get() == Some(index) {
            fault.set(None);
            return true;
        }
        false
    };
    FAIL_STOP_ADAPTER_READ.with(take_index)
        || (STOP_ROUTE_IDENTITY_ACTIVE.with(|active| active.get())
            && FAIL_STOP_WINTUN_READ.with(take_index))
}

pub(super) fn interrupt_start_interface_read(index: u32) {
    if take_stop_fault(StopFault::StartInterfaceIdentityRead) {
        FAIL_STOP_ADAPTER_READ.with(|fault| fault.set(Some(index)));
    }
}

thread_local! {
    static PLANNING_PEER: std::cell::RefCell<Option<crate::member_routes::Row>> = const { std::cell::RefCell::new(None) };
    static RETAINED_PATH: std::cell::RefCell<Option<crate::member_routes::Row>> = const { std::cell::RefCell::new(None) };
}

pub(super) fn observed_retained_path(row: &crate::member_routes::Row) {
    RETAINED_PATH.with_borrow_mut(|path| {
        if path.as_ref() == Some(row) {
            path.take();
        }
    });
}

// Arm the IPv6 failure only after the actual outer IPv4 census decoded the
// exact row written by the external peer-route owner.
pub(super) fn observed_planning_ipv4(rows: &[crate::member_routes::Row]) {
    PLANNING_PEER.with_borrow_mut(|peer| {
        if peer.as_ref().is_some_and(|row| rows.contains(row)) {
            peer.take();
            STOP_FAULT
                .with(|f| assert!(f.replace(Some(StopFault::PlanningIpv6TableRead)).is_none()));
        }
    });
}

// Only armed during the first cold factory attempt. Observe the changed peer's
// complete native row, then interrupt the postcheck's historical Wintun read.
struct ColdRouteFault {
    changed: crate::member_routes::Row,
    historical: (ipnet::IpNet, u32),
    observed: bool,
}

thread_local! {
    static COLD_ROUTE_FAULT: std::cell::RefCell<Option<ColdRouteFault>> = const { std::cell::RefCell::new(None) };
}

pub(super) fn observed_cold_rows(
    keys: &[(ipnet::IpNet, u32)],
    rows: &[Vec<crate::member_routes::Row>],
) {
    COLD_ROUTE_FAULT.with_borrow_mut(|fault| {
        if let Some(fault) = fault {
            let changed = &fault.changed;
            fault.observed = keys == [(changed.route.destination, changed.route.interface)]
                && rows.len() == 1
                && rows[0].as_slice() == std::slice::from_ref(changed);
        }
    });
}

pub(super) fn fail_cold_nested_read(destination: ipnet::IpNet, index: u32) -> bool {
    COLD_ROUTE_FAULT.with_borrow_mut(|fault| {
        if fault
            .as_ref()
            .is_some_and(|f| f.observed && f.historical == (destination, index))
        {
            fault.take();
            return true;
        }
        false
    })
}

#[derive(serde::Serialize, serde::Deserialize)]
struct ColdPeerBaseline {
    scope: SessionScope,
    destination: ipnet::IpNet,
    adapter: crate::member_owner::InterfaceProof,
}

impl ColdPeerBaseline {
    fn before_start(scope: &SessionScope, endpoint: &str) -> Self {
        let ip = endpoint
            .parse::<std::net::SocketAddrV4>()
            .unwrap()
            .ip()
            .to_owned();
        let uplink = super::member_routes::best_route(ip.into()).unwrap();
        let physical = super::member_physical::read_identity(uplink.route.interface).unwrap();
        assert_eq!(physical.luid, uplink.luid);
        let baseline = Self {
            scope: scope.clone(),
            destination: ipnet::IpNet::from(std::net::IpAddr::V4(ip)),
            adapter: crate::member_owner::InterfaceProof {
                index: physical.index,
                luid: physical.luid,
                guid: physical.guid,
            },
        };
        assert!(
            baseline.rows().is_empty(),
            "crash fixture requires an initially absent lab peer /32"
        );
        baseline
    }

    fn rows(&self) -> Vec<crate::member_routes::Row> {
        use crate::member_routes::RowIo;
        let id = self.adapter;
        let expected = crate::member_physical::InterfaceIdentity {
            index: id.index,
            luid: id.luid,
            guid: id.guid,
        };
        assert_eq!(
            super::member_physical::read_identity(id.index).unwrap(),
            expected
        );
        let rows = super::member_routes::NativeRowIo
            .read(self.destination, id.index)
            .unwrap();
        assert_eq!(
            super::member_physical::read_identity(id.index).unwrap(),
            expected
        );
        rows
    }

    fn worker(&self) -> super::member_worker::Record {
        let state = super::member_carrier_factory_test_os::state().unwrap();
        let bytes =
            std::fs::read(state.join(super::member_files::PrivateFile::Worker.name())).unwrap();
        let record: super::member_worker::Record = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(record.scope, self.scope);
        record
    }

    fn original(
        &self,
        worker: &super::member_worker::Record,
        partial_fib: bool,
    ) -> crate::member_routes::Row {
        use crate::member_routes::{NativeProof, Row};
        use nelomai_client_tunnel::redundancy::network::NetworkValue;
        let id = self.adapter;
        assert_ne!(worker.interface.unwrap().index, id.index);
        assert!(worker
            .physical
            .iter()
            .any(|p| (p.interface, p.luid, p.guid) == (id.index, id.luid, id.guid)));
        let view = worker.network.read_view().unwrap();
        let owned = view.current().find_map(|value| match value {
            NetworkValue::Route(r)
                if (r.destination, r.interface) == (self.destination, id.index) =>
            {
                Some(r)
            }
            _ => None,
        });
        let route = if partial_fib {
            // The test writer's tuple is now evidence in the observation
            // intent. The cold owner must not recover deletion authority.
            assert!(owned.is_none());
            view.recorded_routes()
                .find(|r| (r.destination, r.interface) == (self.destination, id.index))
        } else {
            owned
        }
        .expect("original peer route recorded for this fixture");
        Row::static_route(
            route.clone(),
            NativeProof {
                index: id.index,
                luid: id.luid,
            },
        )
    }

    fn fail_live_refresh_after_ipv4(
        &self,
        refresh: impl FnOnce() -> Result<
            nelomai_client_tunnel::redundancy::protocol::Snapshot,
            ServiceError,
        >,
    ) {
        use crate::member_routes::RowIo;
        let original = self.original(&self.worker(), false);
        assert_eq!(self.rows().as_slice(), std::slice::from_ref(&original));
        let mut changed = original.clone();
        changed.route.metric = changed.route.metric.checked_add(1).unwrap();
        let mut fib = super::member_routes::NativeRowIo;
        fib.set(&changed)
            .expect("external writer changes its lab peer /32");
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            PLANNING_PEER.with_borrow_mut(|peer| *peer = Some(changed.clone()));
            let result = refresh();
            assert!(
                PLANNING_PEER.with_borrow_mut(|p| p.take().is_none()),
                "outer IPv4 census did not observe the external peer /32"
            );
            assert!(
                STOP_FAULT.with(|f| f.take().is_none()),
                "outer IPv6 query never reached the injected failure"
            );
            result.expect_err("RefreshSplitTunnel accepted a partial FIB snapshot");
        }));
        PLANNING_PEER.with_borrow_mut(|peer| peer.take());
        STOP_FAULT.with(|f| f.take());
        assert_eq!(self.rows().as_slice(), std::slice::from_ref(&changed));
        if let Err(failure) = outcome {
            fib.delete(&changed)
                .expect("test writer releases its exact changed tuple");
            std::panic::resume_unwind(failure);
        }
        fib.set(&original)
            .expect("external writer restores the identical peer tuple before engine death");
        assert_eq!(self.rows().as_slice(), std::slice::from_ref(&original));
    }

    fn check_cold_recovery(&self, fixture: &Fixture, endpoint: &str, partial_fib: bool) {
        use crate::{member_actor::PairFactory, member_routes::RowIo};
        use nelomai_client_tunnel::redundancy::network::NetworkValue;
        assert_eq!(
            self.destination,
            ipnet::IpNet::from(endpoint.parse::<std::net::SocketAddr>().unwrap().ip())
        );
        let worker = self.worker();
        let original = self.original(&worker, partial_fib);
        let tun = worker.interface.unwrap();
        let view = worker.network.read_view().unwrap();
        let historical = "198.51.100.0/24".parse().unwrap();
        assert!(view.current().any(|value| matches!(value, NetworkValue::Route(r) if (r.destination, r.interface) == (historical, tun.index))));
        let mut changed = original.clone();
        changed.route.metric = changed.route.metric.checked_add(1).unwrap();

        let mut fib = super::member_routes::NativeRowIo;
        assert_eq!(self.rows(), [original.clone()]);
        let mut test_row = if partial_fib {
            &original
        } else {
            fib.set(&changed)
                .expect("test writer changes its lab peer /32");
            &changed
        };
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            assert_eq!(self.rows().as_slice(), std::slice::from_ref(test_row));
            let mut first = fixture.worker_factory().unwrap();
            if !partial_fib {
                COLD_ROUTE_FAULT.with_borrow_mut(|f| {
                    *f = Some(ColdRouteFault {
                        changed: changed.clone(),
                        historical: (historical, tun.index),
                        observed: false,
                    })
                });
            }
            let interrupted = first.recover(RuntimeSlot::Latest);
            drop(first);
            assert_eq!(
                self.rows().as_slice(),
                std::slice::from_ref(test_row),
                "first cold recovery deleted the external /32"
            );
            if partial_fib {
                interrupted.expect_err("cold recovery released a still-present fenced peer /32");
            } else {
                assert!(COLD_ROUTE_FAULT.with_borrow_mut(|f| f.take().is_none()), "cold postcheck never queried the historical Wintun row after observing the changed /32");
                interrupted.expect_err("cold recovery acknowledged the failed identity postcheck");
                fib.set(&original)
                    .expect("test writer restores the original tuple");
                test_row = &original;
            }
            assert_eq!(self.rows().as_slice(), std::slice::from_ref(test_row));
            let retried = fixture
                .worker_factory()
                .unwrap()
                .recover(RuntimeSlot::Latest);
            assert_eq!(
                self.rows().as_slice(),
                std::slice::from_ref(test_row),
                "fresh cold recovery deleted the test writer's identical /32"
            );
            retried
                .expect_err("cold recovery released the scope before observing peer route absence");
            let pending = self.worker();
            let view = pending.network.read_view().unwrap();
            assert!(view.stopping() && view.current().next().is_none() && view.pending().is_none());
            let expected = serde_json::json!([{"before": original.route, "after": null}]);
            if partial_fib {
                assert_eq!(
                    serde_json::to_value(&worker.network).unwrap()["route_intents"],
                    expected,
                    "partial FIB read lost the persisted physical peer fence before the crash"
                );
            }
            assert_eq!(
                serde_json::to_value(&pending.network).unwrap()["route_intents"],
                expected,
                "cold retry must leave only the restored peer /32 awaiting absence"
            );
        }));
        COLD_ROUTE_FAULT.with_borrow_mut(|f| f.take());
        // A failed assertion may interrupt either half of the metric change.
        // Delete only the last full tuple that this test successfully wrote.
        if self.rows().as_slice() == std::slice::from_ref(test_row) {
            fib.delete(test_row)
                .expect("test writer releases its exact tuple");
            assert!(self.rows().is_empty());
        }
        if let Err(failure) = outcome {
            std::panic::resume_unwind(failure);
        }
        if partial_fib {
            eprintln!("partial IPv4/IPv6 planning census: first and repeated cold recovery preserved the external peer /32 on its original adapter");
        } else {
            eprintln!("cold recovery preserved the restored peer /32 after the nested Wintun query failed");
        }
    }
}

fn assert_primary_dns_policy(
    base: &crate::member_dns::DnsPolicy,
    candidate: &crate::member_dns::DnsPolicy,
) {
    use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::*;

    let mut engine = std::ptr::null_mut();
    assert_eq!(
        unsafe {
            FwpmEngineOpen0(
                std::ptr::null(),
                10,
                std::ptr::null(),
                std::ptr::null(),
                &mut engine,
            )
        },
        0
    );
    let mut filters = Vec::new();
    for filter in &candidate.filters {
        let mut raw = std::ptr::null_mut();
        let code = unsafe {
            FwpmFilterGetByKey0(
                engine,
                &super::member_carrier_guard::guid(filter.policy.key),
                &mut raw,
            )
        };
        let matches = unsafe {
            raw.as_ref().is_some_and(|raw| {
                super::member_carrier_guard::decode_dns_filter(raw, filter).is_ok()
            })
        };
        if !raw.is_null() {
            unsafe { FwpmFreeMemory0(&mut raw as *mut _ as _) };
        }
        filters.push((code, matches));
    }
    assert_eq!(unsafe { FwpmEngineClose0(engine) }, 0);
    assert_eq!(filters.len(), base.filters.len() + 1);
    assert!(filters[..base.filters.len()]
        .iter()
        .all(|filter| *filter == (0, true)));
    assert_eq!(
        filters[base.filters.len()].0,
        windows_sys::Win32::Foundation::FWP_E_FILTER_NOT_FOUND as u32,
        "candidate still has a live DNS allowance after rollback"
    );
}

// Split the same prepare/start calls made by CompositeBackend so another
// installation can win the alias after preflight and before the real Go RPC.
fn prepare_competing_start(
    start: Command,
    exit_after_reply: bool,
) -> (std::sync::mpsc::Sender<()>, std::thread::JoinHandle<()>) {
    use super::member_files::{MemberFiles, PrivateFile, SessionFileIo};
    use crate::member_actor::PairFactory;
    let (ready, prepared) = std::sync::mpsc::channel();
    let (run, resume) = std::sync::mpsc::channel();
    let thread = std::thread::spawn(move || {
        let fixture = Fixture::new_worker_modules().unwrap();
        let mut factory = fixture.worker_factory().unwrap();
        let mut pair = None;
        factory
            .prepare_retained_into(&mut pair, RuntimeSlot::Latest, &start, 0)
            .expect("competing Start passed preflight and published its own claim");
        let mut pair = pair.unwrap();
        let Command::Start {
            scope,
            primary,
            options,
            ..
        } = start
        else {
            unreachable!()
        };
        ready.send(()).unwrap();
        resume.recv_timeout(Duration::from_secs(45)).unwrap();
        if exit_after_reply {
            eprintln!("post-rejection exit fixture {:?}", fixture.original_root());
            STOP_FAULT.with(|fault| fault.set(Some(StopFault::ExitAfterStartRejection)));
        }
        assert!(pair.start_primary(&primary, &options).is_err());
        assert!(
            STOP_FAULT.with(|fault| fault.take().is_none()),
            "missing real pre-adapter rejection"
        );
        let stop = || Command::Stop {
            scope: scope.clone(),
        };
        let terminal = pair.execute(stop(), 0)
            .expect("scoped Stop after a real pre-effect Go Start rejection with the foreign adapter still live");
        assert_eq!(terminal.session.phase, SessionPhase::Stopped);
        assert!(!terminal.cleanup_pending);
        assert_eq!(pair.execute(stop(), 0).unwrap().session, terminal.session);
        let mut private = MemberFiles::new().unwrap();
        let record: super::member_worker::Record = private
            .transaction(|files| {
                let bytes = files.read(PrivateFile::Worker)?.unwrap();
                serde_json::from_slice(&bytes).map_err(std::io::Error::other)
            })
            .unwrap();
        assert_eq!(record.scope, scope);
        assert!(record.process.is_some() && record.interface.is_none());
        assert!(record.rejected_before_adapter().unwrap());
        let mut changed = record.clone();
        changed.process.as_mut().unwrap().creation_time ^= 1;
        assert!(changed.rejected_before_adapter().is_err());
        let mut legacy = serde_json::to_value(&record).unwrap();
        legacy
            .as_object_mut()
            .unwrap()
            .remove("start_rejected_before_adapter");
        let legacy: super::member_worker::Record = serde_json::from_value(legacy).unwrap();
        assert!(!legacy.rejected_before_adapter().unwrap());
        assert!(serde_json::to_value(&legacy)
            .unwrap()
            .get("start_rejected_before_adapter")
            .is_none());
        let index: serde_json::Value = private
            .transaction(|files| {
                let bytes = files.read(PrivateFile::Index)?.unwrap();
                serde_json::from_slice(&bytes).map_err(std::io::Error::other)
            })
            .unwrap();
        assert_eq!(index.get("active"), Some(&serde_json::Value::Null));
        drop(pair);
        drop(factory);
        let mut fresh = fixture.worker_factory().unwrap();
        fresh.recover(RuntimeSlot::Latest).expect("fresh factory rechecks the durable disposition with the other installation still running");
        if exit_after_reply {
            eprintln!("post-rejection exit fixture passed two scoped Stops, index release and fresh factory recovery with the foreign adapter live");
        }
    });
    prepared.recv_timeout(Duration::from_secs(45)).unwrap();
    (run, thread)
}

// Pair commands must never enter the unused single-tunnel backend.
struct SingleStopped;
impl ServiceTunnelBackend for SingleStopped {
    fn supports_killswitch(&self) -> bool {
        true
    }
    fn start(
        &mut self,
        _: &str,
        _: &DesktopTunnelOptions,
        _: TunnelTransport,
    ) -> Result<ServiceTunnelState, ServiceError> {
        panic!("pair entered single Start")
    }
    fn stop(&mut self) -> Result<ServiceTunnelState, ServiceError> {
        panic!("pair entered single Stop")
    }
    fn status(&mut self) -> Result<ServiceTunnelState, ServiceError> {
        Ok(ServiceTunnelState::Stopped)
    }
}

#[test]
#[ignore = "requires an isolated Windows VM, signed AWG worker fixture and external test peers"]
fn worker_factory_killswitch_arms_and_recovers_through_real_wintun() {
    use super::killswitch;
    use nelomai_client_tunnel::{KillSwitchAction, KillSwitchState};
    use std::net::{IpAddr, SocketAddr, TcpStream, UdpSocket};

    assert_eq!(killswitch::status().unwrap(), KillSwitchState::Off);
    struct Guard;
    impl Drop for Guard {
        fn drop(&mut self) {
            let _ = killswitch::release();
        }
    }
    let _guard = Guard;
    let sink: IpAddr = std::env::var("NELOMAI_WFP_TEST_SINK")
        .unwrap()
        .parse()
        .unwrap();
    let direct = SocketAddr::new(sink, 41677);
    let tcp = || TcpStream::connect_timeout(&direct, Duration::from_secs(2));
    tcp().expect("direct path works before initial Start");
    let fixture = Fixture::new_worker_modules().expect("authenticated worker fixture");
    let factory = fixture
        .worker_factory()
        .unwrap()
        .with_killswitch_images(Some(killswitch::Images::test_images()));
    let mut actor = CompositeBackend::new(RuntimeSlot::Latest, SingleStopped, factory).unwrap();

    let peers: serde_json::Value = serde_json::from_slice(
        &std::fs::read(std::env::var_os("NELOMAI_WORKER_PROOF_PEERS_JSON").unwrap()).unwrap(),
    )
    .unwrap();
    let primary_address = peers[0]["endpoint"].as_str().unwrap();
    let primary_key = peers[0]["public_key"].as_str().unwrap();
    let probe = RedundantHealthProbe {
        kind: HealthProbeKind::DnsA,
        target_ipv4: "198.51.100.53".parse().unwrap(),
        query_name: "example.com".into(),
        timeout_ms: 2000,
    };
    let elapsed = Instant::now();
    for pass in 1..=2 {
        let scope = SessionScope {
            runtime: RuntimeSlot::Latest,
            runtime_generation: 2,
            session_id: format!("{:08x}-0000-4000-8000-{:012x}", std::process::id(), pass),
            connection_generation: pass,
        };
        let session = actor.redundant(Command::Start {
            scope: scope.clone(),
            primary: Member {
                slot: Slot::A,
                lease_id: format!("22222222-2222-4222-8222-{pass:012x}"),
                configuration: TunnelConfiguration::new(format!(
                    "[Interface]\nPrivateKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\nAddress = 10.7.0.2/32\nDNS = 1.1.1.1\nMTU = 1280\nJc = 2\nJmin = 40\nJmax = 80\nS1 = 12\nS2 = 12\nS3 = 12\nS4 = 12\nH1 = 111111\nH2 = 222222\nH3 = 333333\nH4 = 444444\nHeaderProtectionKey = AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=\nContentPaddingAddition = 0-32\n[Peer]\nPublicKey = {primary_key}\nAllowedIPs = 198.51.100.0/24\nEndpoint = {primary_address}\nPersistentKeepalive = 1\n"
                )),
                probe: probe.clone(),
            },
            role_generation: 1,
            membership_generation: 1,
            warm_stop_v1: true,
            options: DesktopTunnelOptions::default(),
        }).expect("scoped real AWG Start");
        assert_eq!(session.session.phase, SessionPhase::Running);
        let deadline = Instant::now() + Duration::from_secs(25);
        loop {
            actor.tick(elapsed.elapsed().as_millis() as u64).unwrap();
            let status = actor
                .redundant(Command::Status {
                    scope: scope.clone(),
                })
                .unwrap();
            if status.primary_ready {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "authenticated AWG readiness deadline"
            );
            std::thread::sleep(Duration::from_millis(25));
        }
        let result = (|| {
            assert_eq!(
                actor.killswitch(KillSwitchAction::Arm).unwrap(),
                KillSwitchState::Enforced
            );
            assert!(tcp().is_err(), "WFP blocked the known direct TCP baseline");
            let socket = UdpSocket::bind("0.0.0.0:0")?;
            socket.connect((probe.target_ipv4, 53))?;
            socket.set_read_timeout(Some(Duration::from_secs(3)))?;
            let dns = b"\xcd\x38\x01\0\0\x01\0\0\0\0\0\0\x07example\x03com\0\0\x01\0\x01";
            socket.send(dns)?;
            let mut answer = [0; 512];
            let mut positive = false;
            // The test peer deliberately sends one negative response before
            // the positive answer over the same authenticated transport.
            for _ in 0..2 {
                let bytes = socket.recv(&mut answer)?;
                if bytes >= 12
                    && answer[..2] == dns[..2]
                    && answer[2] & 0x80 != 0
                    && answer[3] & 0x0f == 0
                    && answer[6..8] == [0, 1]
                {
                    positive = true;
                    break;
                }
            }
            assert!(
                positive,
                "received the positive authenticated DNS answer over the real Wintun route"
            );
            Ok::<_, std::io::Error>(())
        })();
        let stopped = actor
            .redundant(Command::Stop {
                scope: scope.clone(),
            })
            .expect("exact scoped worker Stop");
        assert_eq!(stopped.session.phase, SessionPhase::Stopped);
        assert!(!stopped.cleanup_pending);
        let repeated = actor
            .redundant(Command::Stop { scope })
            .expect("repeated Stop of the same retired worker");
        assert_eq!(repeated.session.phase, SessionPhase::Stopped);
        assert!(!repeated.cleanup_pending);
        result.expect("data over armed AWG across initial and recovered sessions");
        eprintln!("AWG pass {pass} passed readiness, protected data flow and exact worker Stop");
        assert_eq!(killswitch::status().unwrap(), KillSwitchState::Enforced);
        assert!(
            tcp().is_err(),
            "automatic tunnel teardown retained the direct block"
        );
        if pass == 1 {
            let options = DesktopTunnelOptions {
                excluded_ipv4_cidrs: vec![format!("{}/32", direct.ip())],
                policy_hash: Some("native-blocked-split".into()),
                ..Default::default()
            };
            assert_eq!(
                killswitch::update_blocked_split(&options).unwrap(),
                KillSwitchState::Enforced
            );
            tcp().expect("explicit split exception works after the real adapter is gone");
            assert_eq!(
                killswitch::update_blocked_split(&DesktopTunnelOptions::default()).unwrap(),
                KillSwitchState::Enforced
            );
            assert!(
                tcp().is_err(),
                "removing the split exception restores the block"
            );
        }
    }
    assert_eq!(killswitch::release().unwrap(), KillSwitchState::Off);
    tcp().expect("explicit release restored the independent TCP baseline");
}

#[test]
#[ignore = "requires elevated clean Windows VM and signed worker fixture inputs"]
fn worker_factory_initial_publication_failure_retains_scoped_cleanup() {
    use super::member_files::{MemberFiles, PrivateFile, SessionFileIo};
    let mut pending = Vec::new();
    for (case, (unwind, foreign, closing_unwind)) in [
        (false, false, None),
        (true, false, None),
        (false, true, None),
        (true, true, None),
        (false, false, Some(false)),
        (true, false, Some(true)),
    ]
    .into_iter()
    .enumerate()
    {
        let fixture = Fixture::new_worker_modules().expect("signed private runtime fixture");
        let mut actor = CompositeBackend::new(
            RuntimeSlot::Latest,
            SingleStopped,
            fixture.worker_factory().unwrap(),
        )
        .unwrap();
        let scope = SessionScope {
            runtime: RuntimeSlot::Latest,
            runtime_generation: 2,
            session_id: format!(
                "7ef40200-0000-4000-8000-{:012x}",
                u64::from(std::process::id()) * 8 + case as u64
            ),
            connection_generation: 1,
        };
        let command = Command::Start {
                scope: scope.clone(),
                primary: Member {
                    slot: Slot::A,
                    lease_id: "22222222-2222-4222-8222-222222222222".into(),
                    configuration: TunnelConfiguration::new("[Interface]\nPrivateKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\nAddress = 10.7.0.2/32\n[Peer]\nPublicKey = AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=\nAllowedIPs = 198.51.100.0/24\nEndpoint = 192.0.2.1:51820\n".into()),
                    probe: RedundantHealthProbe { kind: HealthProbeKind::DnsA, target_ipv4: "198.51.100.53".parse().unwrap(), query_name: "example.com".into(), timeout_ms: 2000 },
                },
                role_generation: 1,
                membership_generation: 1,
                warm_stop_v1: true,
                options: DesktopTunnelOptions::default(),
        };
        let mut fresh = serde_json::to_value(&command).unwrap();
        fresh["scope"]["connection_generation"] = 2.into();
        fresh["scope"]["session_id"] = "7ef40201-0000-4000-8000-000000000001".into();
        let fresh: Command = serde_json::from_value(fresh).unwrap();
        fresh.validate(RuntimeSlot::Latest).unwrap();
        fixture.lose_ack(PrivateFile::Worker, unwind);
        let start =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| actor.redundant(command)));
        assert!(start.is_err() || start.unwrap().is_err(), "unwind={unwind}");
        fixture
            .verify_files()
            .expect("actual Worker publication fault reached");
        let status = actor
            .redundant(Command::Status {
                scope: scope.clone(),
            })
            .unwrap();
        assert!(status.cleanup_pending);
        assert_ne!(status.session.phase, SessionPhase::Running);
        assert_eq!(status.session.installed, [false, false]);
        let directory = super::member_carrier_factory_test_os::state().unwrap();
        let before: serde_json::Value = serde_json::from_slice(
            &std::fs::read(directory.join("nelomai-redundant-worker.json")).unwrap(),
        )
        .unwrap();
        assert!(before["process"].is_null() && before["interface"].is_null());
        assert!(
            observe_worker(None).is_err(),
            "child spawned before cold publication ACK"
        );
        assert!(!super::member_carrier_provider::native::table()
            .unwrap()
            .iter()
            .any(|r| r.identity.name.starts_with("NeloWorker-")));
        assert!(
            actor.redundant(fresh).is_err(),
            "fresh pair replaced pending owner"
        );
        let foreign_bytes = if foreign {
            let mut replacement = before.clone();
            replacement["requested_guid"][0] =
                (replacement["requested_guid"][0].as_u64().unwrap() ^ 1).into();
            let bytes = serde_json::to_vec(&replacement).unwrap();
            MemberFiles::new()
                .unwrap()
                .transaction(|files| {
                    let expected = files.read(PrivateFile::Worker)?.unwrap();
                    files.compare_exchange(PrivateFile::Worker, Some(&expected), &bytes)
                })
                .unwrap();
            Some(bytes)
        } else {
            None
        };
        if let Some(unwind) = closing_unwind {
            fixture.lose_ack(PrivateFile::Worker, unwind);
        }
        let stop_at = Instant::now();
        let first = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            actor.redundant(Command::Stop {
                scope: scope.clone(),
            })
        }));
        let first_ok = first.as_ref().is_ok_and(|result| result.is_ok());
        if closing_unwind.is_some() {
            assert!(!first_ok, "Closing publication ACK fault was ignored");
            fixture
                .verify_files()
                .expect("actual Closing publication fault reached");
            let closing: serde_json::Value = serde_json::from_slice(
                &std::fs::read(directory.join("nelomai-redundant-worker.json")).unwrap(),
            )
            .unwrap();
            assert_eq!(closing["closing"], true);
            assert_eq!(closing["stopped"], false);
        }
        // Retain the same owner on any first-call failure; never replace it.
        let stopped = match first {
            Ok(result) if result.is_ok() => result,
            _ => actor.redundant(Command::Stop {
                scope: scope.clone(),
            }),
        };
        let elapsed = stop_at.elapsed();
        eprintln!(
            "worker cold publication unwind={unwind} foreign={foreign} closing_unwind={closing_unwind:?} first_ok={first_ok} local Stop={elapsed:?} scoped Stop={stopped:?}"
        );
        assert!(
            elapsed <= Duration::from_secs(7),
            "cold scoped Stop elapsed {elapsed:?}"
        );
        if let Some(bytes) = foreign_bytes {
            assert!(stopped.is_err(), "foreign Worker predecessor terminalized");
            assert!(
                actor
                    .redundant(Command::Status { scope })
                    .unwrap()
                    .cleanup_pending
            );
            assert_eq!(
                std::fs::read(directory.join("nelomai-redundant-worker.json")).unwrap(),
                bytes,
                "cleanup overwrote foreign Worker bytes"
            );
            continue;
        }
        let stopped = match stopped {
            Ok(stopped) => stopped,
            Err(_) => {
                let retained = actor.redundant(Command::Status { scope }).unwrap();
                assert!(retained.cleanup_pending);
                assert_ne!(retained.session.phase, SessionPhase::Running);
                pending.push((unwind, closing_unwind));
                continue;
            }
        };
        if closing_unwind.is_none() {
            assert!(
                first_ok,
                "cold scoped Stop required a terminal publication retry"
            );
        }
        assert_eq!(stopped.session.phase, SessionPhase::Stopped);
        assert!(!stopped.cleanup_pending);
        let after: serde_json::Value = serde_json::from_slice(
            &std::fs::read(directory.join("nelomai-redundant-worker.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(after["stopped"], true);
        assert!(after["process"].is_null() && after["interface"].is_null());
        let repeat_at = Instant::now();
        let repeated = actor.redundant(Command::Stop { scope });
        let repeat_elapsed = repeat_at.elapsed();
        eprintln!("worker cold publication unwind={unwind} repeated Stop={repeated:?} elapsed={repeat_elapsed:?}");
        assert!(repeat_elapsed <= Duration::from_secs(7));
        let repeated = repeated.expect("same original completed scope accepts repeated Stop");
        assert_eq!(repeated.session, stopped.session);
        assert!(!repeated.cleanup_pending);
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(
                &std::fs::read(directory.join("nelomai-redundant-worker.json")).unwrap()
            )
            .unwrap(),
            after,
            "repeated Stop rewrote terminal Worker state"
        );
    }
    assert!(pending.is_empty(), "same retained cold owner cannot terminalize lost Worker publication ACK: unwind={pending:?}");
}

#[test]
#[ignore = "requires elevated Windows, signed worker fixture and external peers"]
fn worker_factory_recovers_interrupted_terminal_publication() {
    let test_exe = std::env::current_exe().unwrap();
    let runner = format!(
        "{}::worker_factory_start_stop_fresh_child_repeat",
        module_path!().split_once("::").unwrap().1
    );
    for window in ["worker", "marker"] {
        let output = tempfile::tempdir().unwrap();
        let ready = output.path().join("root.json");
        let mut child = std::process::Command::new(&test_exe)
            .args([
                "--exact",
                &runner,
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("NELOMAI_WORKER_ENGINE_CRASH", "1")
            .env("NELOMAI_WORKER_ENGINE_CRASH_ROLE", "engine")
            .env("NELOMAI_WORKER_TERMINAL_WINDOW", window)
            .env("NELOMAI_WORKER_ENGINE_CRASH_READY", &ready)
            .env_remove("NELOMAI_WORKER_ENGINE_CRASH_ROOT")
            .spawn()
            .unwrap();
        assert!(
            child.wait().unwrap().success(),
            "preparing {window} crash window"
        );
        let root: std::path::PathBuf =
            serde_json::from_slice(&std::fs::read(ready).unwrap()).unwrap();
        let state = root.parent().unwrap().join("state");
        let read = |name| -> serde_json::Value {
            serde_json::from_slice(&std::fs::read(state.join(name)).unwrap()).unwrap()
        };
        let worker = read("nelomai-redundant-worker.json");
        assert_eq!(worker["stopped"], true);
        let scope = &worker["scope"];
        assert_eq!(
            &read("nelomai-redundant-index.json")["active"]["scope"],
            scope
        );
        let marker = terminal_marker(&serde_json::from_value(scope.clone()).unwrap()).name();
        let before = std::fs::read(state.join(&marker)).ok();
        assert_eq!(before.is_some(), window == "marker");
        let recovered = std::process::Command::new(&test_exe)
            .args([
                "--exact",
                &runner,
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("NELOMAI_WORKER_ENGINE_CRASH", "1")
            .env("NELOMAI_WORKER_ENGINE_CRASH_ROLE", "recover")
            .env("NELOMAI_WORKER_TERMINAL_WINDOW", window)
            .env("NELOMAI_WORKER_ENGINE_CRASH_ROOT", root)
            .env("NELOMAI_WORKER_ENGINE_CRASH_TEST_EXE", &test_exe)
            .env(
                "NELOMAI_WORKER_ENGINE_CRASH_ENGINE_PID",
                child.id().to_string(),
            )
            .status()
            .unwrap();
        assert!(
            recovered.success(),
            "fresh actor failed after {window} checkpoint"
        );
        let after = std::fs::read(state.join(marker)).unwrap();
        if let Some(before) = before {
            assert_eq!(before, after, "recovery replaced a permanent marker");
        }
        assert_eq!(
            read("nelomai-redundant-index.json")["active"],
            serde_json::Value::Null
        );
        assert_ne!(&read("nelomai-redundant-worker.json")["scope"], scope);
    }
}

fn terminal_marker(scope: &SessionScope) -> super::member_files::PrivateFile {
    use sha2::{Digest, Sha256};
    super::member_files::PrivateFile::Completed(
        Sha256::digest(serde_json::to_vec(scope).unwrap()).into(),
    )
}

#[test]
#[ignore = "requires elevated clean Windows VM and NELOMAI_FACTORY_RUNTIME_DIRECTORY with signed fixture inputs"]
fn worker_factory_start_stop_fresh_child_repeat() {
    let crash = std::env::var("NELOMAI_WORKER_ENGINE_CRASH").ok();
    assert!(
        crash
            .as_deref()
            .is_none_or(|value| matches!(value, "1" | "partial-fib")),
        "unknown crash scenario"
    );
    let partial_fib = crash.as_deref() == Some("partial-fib");
    let role = std::env::var("NELOMAI_WORKER_ENGINE_CRASH_ROLE").ok();
    assert!(
        role.as_deref()
            .is_none_or(|value| crash.is_some() && ["engine", "recover"].contains(&value)),
        "unknown crash role"
    );
    if crash.is_some() && role.is_none() {
        // Parent retains the actual original engine Child HANDLE. Killing it
        // executes no Rust Drop/Stop and releases its real KILL_ON_JOB_CLOSE Job.
        let output = tempfile::tempdir().unwrap();
        let ready = output.path().join("ready.json");
        let test_exe = std::env::current_exe().unwrap();
        let child_test = format!(
            "{}::worker_factory_start_stop_fresh_child_repeat",
            module_path!().split_once("::").unwrap().1
        );
        let stdout = output.path().join("engine.stdout");
        let stderr = output.path().join("engine.stderr");
        let mut engine = std::process::Command::new(&test_exe)
            .args([
                "--exact",
                &child_test,
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("NELOMAI_WORKER_ENGINE_CRASH_ROLE", "engine")
            .env("NELOMAI_WORKER_ENGINE_CRASH_READY", &ready)
            .env_remove("NELOMAI_WORKER_ENGINE_CRASH_ROOT")
            .stdout(std::fs::File::create(&stdout).unwrap())
            .stderr(std::fs::File::create(&stderr).unwrap())
            .spawn()
            .unwrap();
        let clock = Instant::now();
        while !ready.is_file() {
            if engine.try_wait().unwrap().is_some() || clock.elapsed() > Duration::from_secs(30) {
                let _ = engine.kill();
                let _ = engine.wait();
                eprintln!(
                    "engine readiness stdout={} stderr={}",
                    std::fs::read_to_string(&stdout).unwrap(),
                    std::fs::read_to_string(&stderr).unwrap()
                );
                panic!("actual engine did not durably reach Running");
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        assert!(std::fs::metadata(&ready).unwrap().len() <= 16384);
        let ready: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&ready).unwrap()).unwrap();
        let root = std::path::PathBuf::from(ready["root"].as_str().unwrap());
        let executable = std::path::PathBuf::from(ready["executable"].as_str().unwrap());
        let state = root.parent().unwrap().join("state");
        let worker = observe_worker(Some((&state, &executable)))
            .expect("independent original live worker observer");
        assert_eq!(
            unsafe { WaitForSingleObject(engine.as_raw_handle(), 0) },
            WAIT_TIMEOUT
        );
        // Reproduce cold cleanup while the trigger-start service is naturally
        // idle. Query only: this test never stops or reconfigures the service.
        let idle = (|| -> std::io::Result<Duration> {
            use windows_service::service::{ServiceAccess, ServiceState};
            use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
            let manager =
                ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
                    .map_err(std::io::Error::other)?;
            let service = manager
                .open_service("NetSetupSvc", ServiceAccess::QUERY_STATUS)
                .map_err(std::io::Error::other)?;
            let waiting = Instant::now();
            while service
                .query_status()
                .map_err(std::io::Error::other)?
                .current_state
                != ServiceState::Stopped
            {
                if engine.try_wait()?.is_some() {
                    return Err(std::io::Error::other("original engine exited before idle"));
                }
                if waiting.elapsed() >= Duration::from_secs(300) {
                    return Err(std::io::Error::other("NetSetupSvc natural idle deadline"));
                }
                std::thread::sleep(Duration::from_millis(250));
            }
            if engine.try_wait()?.is_some()
                || unsafe { WaitForSingleObject(worker.1.as_raw_handle(), 0) } != WAIT_TIMEOUT
            {
                return Err(std::io::Error::other("original pair exited before idle"));
            }
            Ok(waiting.elapsed())
        })();
        let idle = idle.unwrap_or_else(|error| {
            let _ = engine.kill();
            let _ = engine.wait();
            panic!("cannot establish cold cleanup idle precondition: {error}");
        });
        eprintln!("NetSetupSvc naturally stopped before engine death after {idle:?}");
        assert_eq!(
            unsafe { WaitForSingleObject(engine.as_raw_handle(), 0) },
            WAIT_TIMEOUT
        );
        let clock = Instant::now();
        engine
            .kill()
            .expect("terminate only our original engine Child");
        let engine_status = engine.wait().unwrap();
        assert_eq!(
            unsafe { WaitForSingleObject(engine.as_raw_handle(), 0) },
            WAIT_OBJECT_0
        );
        let worker_wait = unsafe { WaitForSingleObject(worker.1.as_raw_handle(), 7000) };
        assert_eq!(
            worker_wait, WAIT_OBJECT_0,
            "original Job did not stop original worker after engine death"
        );
        let worker_pid = worker.0;
        // Production engine death drops every original worker process HANDLE.
        // Release this test-only observer only after actual original exit proof;
        // keep the separate original engine Child/HANDLE through recovery.
        drop(worker);
        let worker_json: serde_json::Value = serde_json::from_slice(
            &std::fs::read(state.join("nelomai-redundant-worker.json")).unwrap(),
        )
        .unwrap();
        let network: nelomai_client_tunnel::redundancy::network::NetworkJournal =
            serde_json::from_value(worker_json["network"].clone()).unwrap();
        for value in network.read_view().unwrap().current() {
            if let nelomai_client_tunnel::redundancy::network::NetworkValue::Route(route) = value {
                let rows = crate::member_routes::RowIo::read(
                    &mut super::member_routes::NativeRowIo,
                    route.destination,
                    route.interface,
                );
                eprintln!("after engine death addressed native route={route:?} rows={rows:?}");
            }
        }
        let interface: crate::member_owner::InterfaceProof =
            serde_json::from_value(worker_json["interface"].clone()).unwrap();
        let rows = super::member_carrier_provider::native::table().unwrap();
        let exact_rows = rows
            .iter()
            .filter(|row| {
                row.identity.guid == interface.guid
                    || row.identity.index == interface.index
                    || row.identity.luid == interface.luid
            })
            .collect::<Vec<_>>();
        let scope: SessionScope = serde_json::from_value(worker_json["scope"].clone()).unwrap();
        let baseline: ColdPeerBaseline = serde_json::from_value(ready["peer_before_start"].clone())
            .expect("original engine's pre-Start peer baseline");
        assert_eq!(baseline.scope, scope);
        let guard_absent = super::member_worker_guard::Guard::open(
            crate::member_worker_guard::Model::empty(scope.clone()),
        )
        .and_then(|mut guard| guard.close(false, None));
        eprintln!("actual engine crash engine_pid={} engine_status={engine_status:?} worker_pid={} worker_wait={worker_wait} Worker={worker_json} exact_MIB={exact_rows:?} WFP_absence={guard_absent:?}", engine.id(), worker_pid);
        eprintln!(
            "engine stdout={} stderr={}",
            std::fs::read_to_string(&stdout).unwrap(),
            std::fs::read_to_string(&stderr).unwrap()
        );
        let stdout = output.path().join("recover.stdout");
        let stderr = output.path().join("recover.stderr");
        let mut recovery = std::process::Command::new(&test_exe)
            .args([
                "--exact",
                &child_test,
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("NELOMAI_WORKER_ENGINE_CRASH_ROLE", "recover")
            .env("NELOMAI_WORKER_ENGINE_CRASH_ROOT", &root)
            .env(
                "NELOMAI_WORKER_ENGINE_CRASH_PEER",
                serde_json::to_string(&baseline).unwrap(),
            )
            .env("NELOMAI_WORKER_ENGINE_CRASH_TEST_EXE", &test_exe)
            .env(
                "NELOMAI_WORKER_ENGINE_CRASH_ENGINE_PID",
                engine.id().to_string(),
            )
            .stdout(std::fs::File::create(&stdout).unwrap())
            .stderr(std::fs::File::create(&stderr).unwrap())
            .spawn()
            .unwrap();
        let status = loop {
            if let Some(status) = recovery.try_wait().unwrap() {
                break status;
            }
            if clock.elapsed() > Duration::from_secs(85) {
                recovery.kill().unwrap();
                break recovery.wait().unwrap();
            }
            std::thread::sleep(Duration::from_millis(25));
        };
        eprintln!(
            "fresh factory recovery status={status:?} elapsed={:?} stdout={} stderr={}",
            clock.elapsed(),
            std::fs::read_to_string(&stdout).unwrap(),
            std::fs::read_to_string(&stderr).unwrap()
        );
        let after: serde_json::Value = serde_json::from_slice(
            &std::fs::read(state.join("nelomai-redundant-worker.json")).unwrap(),
        )
        .unwrap();
        eprintln!(
            "after fresh process Worker={after} MIB={:?}",
            super::member_carrier_provider::native::table().unwrap()
        );
        assert!(
            status.success(),
            "fresh process cannot recover engine crash and complete fresh Start/Stop/repeat"
        );
        assert_eq!(after["stopped"], true);
        assert_ne!(after["scope"], worker_json["scope"]);
        assert_ne!(
            after["process"], worker_json["process"],
            "fresh factory reused original process proof"
        );
        assert!(
            super::member_carrier_provider::native::table()
                .unwrap()
                .iter()
                .all(|row| row.identity.guid != interface.guid
                    && row.identity.index != interface.index
                    && row.identity.luid != interface.luid),
            "old exact GUID/LUID/index remained or was reused"
        );
        super::member_worker_guard::Guard::open(crate::member_worker_guard::Model::empty(scope))
            .and_then(|mut guard| guard.close(false, None))
            .expect("old exact WFP scope remained after fresh recovery");
        return;
    }
    // This signed fixture contains ONLY service, worker and Wintun. The old
    // C/A/B selector must reject its missing member DLLs before native effects.
    let fixture = Fixture::new_worker_modules().expect("signed private runtime fixture");
    if role.as_deref() == Some("recover")
        && std::env::var_os("NELOMAI_WORKER_TERMINAL_WINDOW").is_some()
    {
        use super::member_files::PrivateFile;
        let state = super::member_carrier_factory_test_os::state().unwrap();
        let index = std::fs::read(state.join(PrivateFile::Index.name())).unwrap();
        let worker = std::fs::read(state.join(PrivateFile::Worker.name())).unwrap();
        let record: super::member_worker::Record = serde_json::from_slice(&worker).unwrap();
        let marker = state.join(terminal_marker(&record.scope).name());
        let previous_marker = std::fs::read(&marker).ok();
        STOP_FAULT.with(|fault| fault.set(Some(StopFault::FirstColdPnpCensus)));
        let interrupted = CompositeBackend::new(
            RuntimeSlot::Latest,
            SingleStopped,
            fixture.worker_factory().unwrap(),
        );
        assert!(
            interrupted.is_err(),
            "cold retirement ignored the second scoped PnP census"
        );
        assert!(
            STOP_FAULT.with(|fault| fault.take().is_none()),
            "second scoped PnP census was skipped"
        );
        assert_eq!(
            std::fs::read(state.join(PrivateFile::Index.name())).unwrap(),
            index,
            "cold release preceded fresh PnP absence"
        );
        assert_eq!(
            std::fs::read(state.join(PrivateFile::Worker.name())).unwrap(),
            worker
        );
        let retained_marker =
            std::fs::read(marker).expect("exact marker precedes final index release");
        if let Some(previous) = previous_marker {
            assert_eq!(retained_marker, previous);
        }
    }
    // External OS double publishes only UDP endpoints and public keys. Keep
    // crypto and raw DNS inside the actual production worker/actor path.
    let peer_file =
        std::env::var_os("NELOMAI_WORKER_PROOF_PEERS_JSON").expect("external peer ready JSON");
    assert!(std::fs::metadata(&peer_file).unwrap().len() <= 4096);
    let peers: serde_json::Value =
        serde_json::from_slice(&std::fs::read(peer_file).unwrap()).unwrap();
    assert_eq!(
        peers.as_array().unwrap().len(),
        3,
        "three independent external peers"
    );
    let endpoints = [
        peers[0]["endpoint"].as_str().unwrap(),
        peers[1]["endpoint"].as_str().unwrap(),
        peers[2]["endpoint"].as_str().unwrap(),
    ];
    let public = [
        peers[0]["public_key"].as_str().unwrap(),
        peers[1]["public_key"].as_str().unwrap(),
        peers[2]["public_key"].as_str().unwrap(),
    ];
    if role.as_deref() == Some("recover")
        && std::env::var_os("NELOMAI_WORKER_TERMINAL_WINDOW").is_none()
    {
        if let Some(baseline) = std::env::var_os("NELOMAI_WORKER_ENGINE_CRASH_PEER") {
            let baseline: ColdPeerBaseline =
                serde_json::from_str(baseline.to_str().unwrap()).unwrap();
            baseline.check_cold_recovery(&fixture, endpoints[0], partial_fib);
        }
    }
    let mut actor = CompositeBackend::new(
        RuntimeSlot::Latest,
        SingleStopped,
        fixture.worker_factory().unwrap(),
    )
    .unwrap();
    let mut previous_process = None;
    let rounds = match role.as_deref() {
        Some("engine") => 1..2,
        Some("recover") => 2..4,
        _ => 0..6,
    };
    let journal_rounds = role
        .is_none()
        .then_some([13, 10, 6, 11, 7, 8, 9, 12, 14])
        .into_iter()
        .flatten();
    for round in journal_rounds.chain(rounds) {
        let scope = SessionScope {
            runtime: RuntimeSlot::Latest,
            runtime_generation: 2,
            session_id: format!(
                "{:08x}-0000-4000-8000-{:012x}",
                std::process::id(),
                u64::from(std::process::id()) * 2 + round
            ),
            connection_generation: round + 1,
        };

        let mut allowed = "198.51.100.0/24".to_owned();
        if round == 14 {
            use std::fmt::Write as _;
            for index in 0..300 {
                write!(allowed, ",198.18.{}.{}/32", index / 128, 2 * (index % 128)).unwrap();
            }
        }
        let primary = Member { slot: Slot::A, lease_id: format!("22222222-2222-4222-8222-{:012x}", round + 1),
            configuration: TunnelConfiguration::new(format!("[Interface]\nPrivateKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\nAddress = 10.7.0.2/32\nDNS = 1.1.1.1\nMTU = 1280\nJc = 2\nJmin = 40\nJmax = 80\nS1 = 12\nS2 = 12\nS3 = 12\nS4 = 12\nH1 = 111111\nH2 = 222222\nH3 = 333333\nH4 = 444444\nHeaderProtectionKey = AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=\nContentPaddingAddition = 0-32\n[Peer]\nPublicKey = {}\nAllowedIPs = {allowed}\nEndpoint = {}\nPersistentKeepalive = 1\n",public[0],endpoints[0])),
            probe: RedundantHealthProbe { kind: HealthProbeKind::DnsA, target_ipv4: "198.51.100.53".parse().unwrap(), query_name: "example.com".into(), timeout_ms: 2000 } };
        let standby = Member {
            slot: Slot::B,
            lease_id: format!("33333333-3333-4333-8333-{:012x}", round + 1),
            configuration: TunnelConfiguration::new(
                primary
                    .configuration
                    .expose()
                    .replace(
                        "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
                        "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=",
                    )
                    .replace(public[0], public[1])
                    .replace(endpoints[0], endpoints[1]),
            ),
            probe: primary.probe.clone(),
        };
        let primary_lease = primary.lease_id.clone();
        let fresh = Member {
            slot: Slot::A,
            lease_id: "44444444-4444-4444-8444-444444444444".into(),
            configuration: TunnelConfiguration::new(
                primary
                    .configuration
                    .expose()
                    .replace(
                        "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
                        "BQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQU=",
                    )
                    .replace(public[0], public[2])
                    .replace(endpoints[0], endpoints[2]),
            ),
            probe: primary.probe.clone(),
        };
        // Capture the addressed rows on the original adapters before this
        // session starts, including any pre-existing route to the peer.
        let baseline = matches!(round, 4 | 5 | 11).then(|| {
            use crate::member_routes::RowIo;
            let peer = endpoints[0].parse::<std::net::SocketAddr>().unwrap().ip();
            let keys: Vec<_> = super::member_carrier_provider::native::table()
                .unwrap()
                .iter()
                .flat_map(|row| {
                    [ipnet::IpNet::from(peer), "198.51.100.0/24".parse().unwrap()]
                        .map(|prefix| (prefix, row.identity.index))
                })
                .collect();
            let rows = super::member_routes::NativeRowIo.read_many(&keys).unwrap();
            (keys, rows)
        });
        let cold_peer = (role.as_deref() == Some("engine")
            && std::env::var_os("NELOMAI_WORKER_TERMINAL_WINDOW").is_none())
        .then(|| ColdPeerBaseline::before_start(&scope, endpoints[0]));
        let start_at = Instant::now();
        if round == 3 {
            STOP_FAULT.with(|fault| fault.set(Some(StopFault::DnsCommitAck)));
        }
        let start = Command::Start {
            scope: scope.clone(),
            primary,
            role_generation: 1,
            membership_generation: 1,
            warm_stop_v1: true,
            options: DesktopTunnelOptions::default(),
        };
        if round == 13 {
            use crate::member_routes::{NativeProof, Row, RowIo};
            use nelomai_client_tunnel::redundancy::network::NetworkValue;
            let peer = ColdPeerBaseline::before_start(&scope, endpoints[0]);
            let physical = super::member_physical::capture(&[])
                .unwrap()
                .resolve_bypass(peer.destination)
                .unwrap();
            assert_eq!(physical.proof.identity.index, peer.adapter.index);
            assert_eq!(physical.proof.identity.luid, peer.adapter.luid);
            let mut route = physical.row.route;
            route.destination = peer.destination;
            let external = Row::static_route(
                route,
                NativeProof {
                    index: peer.adapter.index,
                    luid: peer.adapter.luid,
                },
            );
            let mut fib = super::member_routes::NativeRowIo;
            fib.create(&external)
                .expect("fixture installs its peer /32");
            let started = actor.redundant(start);
            let before = peer.rows();
            if before.as_slice() == std::slice::from_ref(&external) {
                fib.delete(&external)
                    .expect("fixture withdraws its peer /32");
            }
            let stop = || Command::Stop {
                scope: scope.clone(),
            };
            let result = started.and_then(|running| {
                actor.redundant(Command::RefreshSplitTunnel {
                    scope: scope.clone(),
                    expected_revision: running.session.local_revision,
                    expected_network_epoch: running.session.network_epoch,
                    expected_role_generation: running.session.role_generation,
                    expected_membership_generation: running.session.membership_generation,
                    options: DesktopTunnelOptions {
                        policy_hash: Some("native-peer-path-replacement".into()),
                        ..Default::default()
                    },
                })
            });
            let refreshed_rows = peer.rows();
            let state = super::member_carrier_factory_test_os::state().unwrap();
            let worker_record = std::fs::read(state.join("nelomai-redundant-worker.json"))
                .ok()
                .and_then(|bytes| {
                    serde_json::from_slice::<super::member_worker::Record>(&bytes).ok()
                });
            let has_owned_bypass = worker_record.as_ref().is_some_and(|record| {
                record
                    .network
                    .read_view()
                    .unwrap()
                    .current()
                    .any(|v| matches!(v, NetworkValue::Route(r) if *r == external.route))
            });
            // Fail the independent NIC proof after its addressed read. No owned
            // row has been read by this precheck, so Stop can still retire it.
            let rejected = result.as_ref().ok().map(|running| {
                STOP_FAULT.with(|f| f.set(Some(StopFault::IndependentPathPostRead)));
                let rejected = actor.redundant(Command::RefreshSplitTunnel {
                    scope: scope.clone(),
                    expected_revision: running.session.local_revision,
                    expected_network_epoch: running.session.network_epoch,
                    expected_role_generation: running.session.role_generation,
                    expected_membership_generation: running.session.membership_generation,
                    options: DesktopTunnelOptions::default(),
                });
                (rejected.is_err(), STOP_FAULT.with(|f| f.take().is_none()))
            });
            let wintun = worker_record.as_ref().unwrap().interface.unwrap();
            assert_ne!(wintun.index, peer.adapter.index);
            FAIL_STOP_WINTUN_READ.with(|fault| fault.set(Some(wintun.index)));
            let wintun_interrupted = actor.redundant(stop());
            let wintun_fault_reached = FAIL_STOP_WINTUN_READ.with(|fault| fault.take().is_none());
            let after_wintun_interruption = peer.rows();
            FAIL_STOP_ADAPTER_READ.with(|fault| fault.set(Some(peer.adapter.index)));
            let interrupted = actor.redundant(stop());
            let fault_reached = FAIL_STOP_ADAPTER_READ.with(|fault| fault.take().is_none());
            let after_interruption = peer.rows();
            let stopped = actor.redundant(stop());
            let repeated = actor.redundant(stop());
            // An old build may leave the test-owned /32 fenced. Release only
            // the exact fixture tuple on the original adapter, then unwind.
            if repeated.is_err()
                && has_owned_bypass
                && refreshed_rows.as_slice() == std::slice::from_ref(&external)
                && peer.rows().as_slice() == std::slice::from_ref(&external)
            {
                fib.delete(&external)
                    .expect("fixture releases its exact peer /32");
                actor.redundant(stop()).expect("Stop after fixture release");
            }
            assert!(
                wintun_fault_reached && wintun_interrupted.is_err(),
                "Wintun precheck interruption was not observed"
            );
            assert_eq!(
                after_wintun_interruption.as_slice(),
                std::slice::from_ref(&external)
            );
            // Only the fixed worker can reach the independent physical proof on retry.
            let stopped =
                stopped.expect("retry Stop after Wintun and physical adapter precheck failures");
            assert!(
                fault_reached && interrupted.is_err(),
                "physical adapter precheck interruption was not observed"
            );
            assert_eq!(
                after_interruption.as_slice(),
                std::slice::from_ref(&external)
            );
            assert_eq!(before, [external.clone()]);
            result.expect(
                "Refresh replaces the retired external /32 through the same physical adapter",
            );
            assert!(
                has_owned_bypass,
                "Refresh must journal the newly created peer /32"
            );
            assert_eq!(
                rejected,
                Some((true, true)),
                "expected the independent path precheck to fail"
            );
            assert_eq!(refreshed_rows, [external]);
            assert_eq!(stopped.session.phase, SessionPhase::Stopped);
            assert!(!stopped.cleanup_pending);
            assert_eq!(stopped.session, repeated.unwrap().session);
            assert!(
                peer.rows().is_empty(),
                "repeated Stop must retire the owned replacement"
            );
            eprintln!("Wintun precheck failure before Stop route read: retry deleted only the acknowledged peer /32");
            eprintln!("adapter precheck failure before Stop route read: retry deleted only the acknowledged peer /32");
            eprintln!("refresh replaced retired external peer route and repeated Stop retired its owned replacement");
            continue;
        }
        let competing = (round == 6).then(|| {
            [false, true].map(|exit_after_reply| {
                let mut command = serde_json::to_value(&start).unwrap();
                command["scope"]["connection_generation"] =
                    (scope.connection_generation + 101 + u64::from(exit_after_reply)).into();
                prepare_competing_start(serde_json::from_value(command).unwrap(), exit_after_reply)
            })
        });
        let mut started = actor.redundant(start);
        eprintln!("round={round} Start={:?}", start_at.elapsed());
        if round == 14 {
            let original = started.as_ref().expect("Start with the large Windows plan");
            let path = super::member_carrier_factory_test_os::state()
                .unwrap()
                .join("nelomai-redundant-worker.json");
            let read_worker = || -> serde_json::Value {
                serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap()
            };
            let before = read_worker();
            let route_count = before["network"]["owned"].as_array().unwrap().len();
            assert!(route_count >= 301, "large plan was truncated");
            let oversized = actor.redundant(Command::RefreshSplitTunnel {
                scope: scope.clone(),
                expected_revision: original.session.local_revision,
                expected_network_epoch: original.session.network_epoch,
                expected_role_generation: original.session.role_generation,
                expected_membership_generation: original.session.membership_generation,
                options: DesktopTunnelOptions {
                    excluded_ipv4_cidrs: (0..220)
                        .map(|index| format!("203.0.113.{index}/32"))
                        .collect(),
                    policy_hash: Some("native-capacity-rejection".into()),
                    ..Default::default()
                },
            });
            assert!(oversized.is_err(), "oversized refresh was admitted");
            assert_eq!(actor.current_redundancy_snapshot().as_ref(), Some(original));
            assert_eq!(read_worker(), before, "refresh changed the retained plan");
            let stage = |member| Command::StageCandidate {
                scope: scope.clone(),
                member,
                expected_revision: original.session.local_revision,
                expected_network_epoch: original.session.network_epoch,
                expected_membership_generation: original.session.membership_generation,
            };
            let dns_candidate = Member {
                slot: standby.slot,
                lease_id: standby.lease_id.clone(),
                configuration: TunnelConfiguration::new(
                    standby
                        .configuration
                        .expose()
                        .replace(endpoints[1], "203.0.113.53:53"),
                ),
                probe: standby.probe.clone(),
            };
            STOP_FAULT.with(|fault| fault.set(Some(StopFault::DnsCommitAck)));
            let rejected = actor.redundant(stage(dns_candidate));
            let fault = STOP_FAULT.with(|fault| fault.take());
            let after = actor.current_redundancy_snapshot().expect("original scope");
            let after_record = read_worker();
            let attached = (after == *original).then(|| actor.redundant(stage(standby)));
            let stop = || Command::Stop {
                scope: scope.clone(),
            };
            let mut stopped = None;
            for _ in 0..4 {
                if let Ok(snapshot) = actor.redundant(stop()) {
                    if snapshot.session.phase == SessionPhase::Stopped && !snapshot.cleanup_pending
                    {
                        stopped = Some(snapshot);
                        break;
                    }
                }
            }
            assert!(
                rejected.is_err() && fault.is_none(),
                "large plan did not reach the DNS fault"
            );
            assert_eq!(after, *original);
            for field in ["process", "interface", "network", "physical"] {
                assert_eq!(
                    after_record[field], before[field],
                    "rollback changed {field}"
                );
            }
            let attached = attached
                .expect("original session stayed available")
                .expect("large plan accepted a second stage");
            assert_eq!(attached.session.active, Slot::A);
            assert_eq!(attached.session.installed, [true, true]);
            let stopped = stopped.expect("large plan cleaned the same live owner");
            assert_eq!(actor.redundant(stop()).unwrap(), stopped);
            eprintln!(
                "candidate rollback and repeated Stop verified with {route_count} native routes"
            );
            continue;
        }
        if round == 12 {
            use super::member_files::{MemberFiles, PrivateFile, SessionFileIo};
            use nelomai_client_tunnel::redundancy::protocol::Snapshot;
            let running = started
                .as_ref()
                .expect("primary before refresh journal fault");
            let mut private = MemberFiles::new().unwrap();
            let mut read_worker = || {
                private
                    .transaction(|f| f.read(PrivateFile::Worker))
                    .unwrap()
                    .unwrap()
            };
            let original = read_worker();
            let (_, worker) = observe_worker(None).unwrap();
            let refresh = |snapshot: &Snapshot, options| Command::RefreshSplitTunnel {
                scope: scope.clone(),
                expected_revision: snapshot.session.local_revision,
                expected_network_epoch: snapshot.session.network_epoch,
                expected_role_generation: snapshot.session.role_generation,
                expected_membership_generation: snapshot.session.membership_generation,
                options,
            };
            let stop = || Command::Stop {
                scope: scope.clone(),
            };
            let retried = (|| {
                let options = DesktopTunnelOptions {
                    excluded_ipv4_cidrs: vec!["203.0.113.111/32".into()],
                    policy_hash: Some("native-refresh-unread".into()),
                    ..Default::default()
                };
                STOP_FAULT.with(|fault| fault.set(Some(StopFault::PlanningFirstTableRead)));
                let result = actor.redundant(refresh(running, options.clone()));
                if !STOP_FAULT.with(|fault| fault.take().is_none()) || result.is_ok() {
                    return Err("first-table fault did not reject the live refresh");
                }
                let status = actor
                    .redundant(Command::Status {
                        scope: scope.clone(),
                    })
                    .map_err(|_| "status after unread refresh failed")?;
                if &status != running {
                    return Err(
                        "unread refresh changed the running A snapshot or requested cleanup",
                    );
                }
                if read_worker() != original {
                    return Err("unread refresh changed the protected Worker record");
                }
                let retried = actor
                    .redundant(refresh(running, options))
                    .map_err(|_| "same-revision retry after unread refresh failed")?;
                let mut expected = running.clone();
                expected.session.local_revision += 1;
                if retried != expected
                    || unsafe { WaitForSingleObject(worker.as_raw_handle(), 0) } != WAIT_TIMEOUT
                {
                    return Err("refresh retry changed the original worker or session identity");
                }
                Ok(retried)
            })();
            let retried = retried.unwrap_or_else(|failure| {
                let _ = actor.redundant(stop());
                let repeated = actor.redundant(stop());
                panic!("{failure}; repeated scoped Stop: {repeated:?}");
            });
            eprintln!("unread split refresh retained active A and retried at the same revision");
            let before = read_worker();
            fixture.lose_ack(PrivateFile::Worker, false);
            assert!(actor
                .redundant(refresh(&retried, DesktopTunnelOptions::default()))
                .is_err());
            let attempted = private
                .transaction(|f| f.read(PrivateFile::Worker))
                .unwrap()
                .unwrap();
            assert_ne!(
                attempted, before,
                "refresh must publish its own changed Worker bytes"
            );
            let mut foreign: serde_json::Value = serde_json::from_slice(&attempted).unwrap();
            assert!(foreign["network"]["route_intents"]
                .as_array()
                .is_some_and(|v| !v.is_empty()));
            foreign["requested_guid"][0] =
                (foreign["requested_guid"][0].as_u64().unwrap() ^ 1).into();
            let foreign = serde_json::to_vec(&foreign).unwrap();
            private
                .transaction(|files| {
                    files.compare_exchange(PrivateFile::Worker, Some(&attempted), &foreign)
                })
                .unwrap();
            assert!(actor.redundant(stop()).is_err());
            private
                .transaction(|files| {
                    assert_eq!(
                        files.read(PrivateFile::Worker)?.as_deref(),
                        Some(foreign.as_slice())
                    );
                    files.compare_exchange(PrivateFile::Worker, Some(&foreign), &attempted)
                })
                .unwrap();
            let stopped = actor
                .redundant(stop())
                .expect("Stop recovers its own refresh checkpoint");
            assert_eq!(stopped.session.phase, SessionPhase::Stopped);
            assert!(!stopped.cleanup_pending);
            assert_eq!(actor.redundant(stop()).unwrap().session, stopped.session);
            eprintln!("refresh WAL ACK loss recovered after scoped Stop preserved foreign bytes");
            continue;
        }
        if round == 11 {
            use crate::member_routes::RowIo;
            let running = started
                .as_ref()
                .expect("primary before physical route conflict");
            let path = super::member_carrier_factory_test_os::state()
                .unwrap()
                .join("nelomai-redundant-worker.json");
            let record: super::member_worker::Record =
                serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
            let (adapter, original, _) = replace_fixture_peer_route(
                endpoints[0],
                baseline.as_ref().unwrap(),
                record.interface.unwrap().index,
                &record.network,
            );
            let staged = actor.redundant(Command::StageCandidate {
                scope: scope.clone(),
                member: standby,
                expected_revision: running.session.local_revision,
                expected_network_epoch: running.session.network_epoch,
                expected_membership_generation: running.session.membership_generation,
            });
            let mut fib = super::member_routes::NativeRowIo;
            fib.set(&original)
                .expect("external writer restores its original metric");
            let stop = || Command::Stop {
                scope: scope.clone(),
            };
            let _ = actor.redundant(stop());
            let repeated = actor.redundant(stop());
            assert_eq!(
                super::member_physical::read_identity(adapter.index).unwrap(),
                adapter
            );
            let observed = fib.read(original.route.destination, adapter.index).unwrap();
            if observed.as_slice() == std::slice::from_ref(&original) {
                fib.delete(&original)
                    .expect("external writer retires its own route");
            }
            let terminal = actor
                .redundant(stop())
                .expect("scoped Stop after owner release");
            assert_eq!(terminal.session.phase, SessionPhase::Stopped);
            assert!(
                staged.is_err(),
                "StageCandidate accepted a changed physical bypass"
            );
            assert_eq!(
                observed,
                [original],
                "Stop deleted a foreign route after StageCandidate observed its changed metric"
            );
            let repeated = repeated.expect("repeated Stop finishes while the foreign route exists");
            assert_eq!(repeated.session, terminal.session);
            assert!(!repeated.cleanup_pending);
            eprintln!("StageCandidate and repeated Stop preserved the external peer route");
            continue;
        }
        if round == 10 {
            use windows_sys::Win32::System::Threading::{TerminateProcess, PROCESS_TERMINATE};
            started.as_ref().expect("primary start before worker crash");
            let file = super::member_carrier_factory_test_os::state()
                .unwrap()
                .join("nelomai-redundant-worker.json");
            let read = || {
                serde_json::from_slice::<super::member_worker::Record>(
                    &std::fs::read(&file).unwrap(),
                )
                .unwrap()
            };
            let live = read();
            assert!(live.address.is_some() && live.dns.is_some());
            let (pid, observed) = observe_worker(None).unwrap();
            let handle = unsafe { OpenProcess(PROCESS_TERMINATE, 0, pid) };
            assert!(!handle.is_null());
            let kill = unsafe { OwnedHandle::from_raw_handle(handle) };
            assert_eq!(
                unsafe { WaitForSingleObject(observed.as_raw_handle(), 0) },
                WAIT_TIMEOUT
            );
            assert_ne!(unsafe { TerminateProcess(kill.as_raw_handle(), 1) }, 0);
            assert_eq!(
                unsafe { WaitForSingleObject(observed.as_raw_handle(), 7000) },
                WAIT_OBJECT_0
            );
            let stop = || Command::Stop {
                scope: scope.clone(),
            };
            let _ = actor.redundant(stop());
            let stopped = actor
                .redundant(stop())
                .expect("repeat Stop must clean DNS/address after only the Go worker exited");
            assert_eq!(stopped.session.phase, SessionPhase::Stopped);
            assert!(!stopped.cleanup_pending);
            let retired = read();
            assert!(retired.stopped && retired.address.is_none() && retired.dns.is_none());
            assert!(retired.network.read_view().unwrap().is_empty());
            assert_eq!(actor.redundant(stop()).unwrap().session, stopped.session);
            continue;
        }
        if round == 3 {
            let fault_reached = STOP_FAULT.with(|fault| fault.take().is_none());
            let stopped = actor.redundant(Command::Stop {
                scope: scope.clone(),
            });
            assert!(
                fault_reached && started.is_err(),
                "DNS commit ACK fault was not observed"
            );
            assert!(
                !stopped
                    .expect("same original partial DNS scope cleanup")
                    .cleanup_pending
            );
            // Independent BFE lookup after original-handle close. Never remove
            // by key or reopen a replacement policy to make this assertion pass.
            use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::*;
            let model = crate::member_dns::dns_policy(&scope, 1, &[], &[], &[]).unwrap();
            let mut engine = std::ptr::null_mut();
            assert_eq!(
                unsafe {
                    FwpmEngineOpen0(
                        std::ptr::null(),
                        10,
                        std::ptr::null(),
                        std::ptr::null(),
                        &mut engine,
                    )
                },
                0
            );
            let mut raw = std::ptr::null_mut();
            let code = unsafe {
                FwpmSubLayerGetByKey0(
                    engine,
                    &super::member_carrier_guard::guid(model.sublayer.key),
                    &mut raw,
                )
            };
            if !raw.is_null() {
                unsafe { FwpmFreeMemory0(&mut raw as *mut _ as _) }
            };
            let close = unsafe { FwpmEngineClose0(engine) };
            assert_eq!(close, 0);
            assert_eq!(
                code,
                windows_sys::Win32::Foundation::FWP_E_SUBLAYER_NOT_FOUND as u32
            );
            continue;
        }
        if round == 6 {
            let original = started
                .as_ref()
                .expect("primary start before journal fault");
            // A different service installation sees this live adapter as foreign.
            // Keep the alias (first eight digits) and change the requested GUID.
            let mut other_scope = scope.clone();
            other_scope.connection_generation += 100;
            let primary = Member {
                slot: Slot::A,
                lease_id: standby.lease_id.clone(),
                configuration: TunnelConfiguration::new(standby.configuration.expose().to_owned()),
                probe: standby.probe.clone(),
            };
            let alias = format!("NeloWorker-{}", &scope.session_id[..8]);
            let foreign_row = || {
                super::member_carrier_provider::native::table()
                    .unwrap()
                    .into_iter()
                    .find(|row| row.identity.name == alias)
                    .expect("original live adapter")
            };
            let before = foreign_row();
            let competed = competing.unwrap().map(|(run, worker)| {
                run.send(()).unwrap();
                worker.join()
            });
            assert_eq!(foreign_row(), before);
            let collision = std::thread::spawn(move || {
                use super::member_files::{MemberFiles, PrivateFile, SessionFileIo};
                let isolated = Fixture::new_worker_modules().unwrap();
                let mut service = CompositeBackend::new(
                    RuntimeSlot::Latest,
                    SingleStopped,
                    isolated.worker_factory().unwrap(),
                )
                .unwrap();
                let rejected = service.redundant(Command::Start {
                    scope: other_scope,
                    primary,
                    role_generation: 1,
                    membership_generation: 1,
                    warm_stop_v1: true,
                    options: DesktopTunnelOptions::default(),
                });
                assert!(rejected.is_err());
                let mut private = MemberFiles::new().unwrap();
                let published = private
                    .transaction(|files| {
                        Ok((
                            files.read(PrivateFile::Index)?,
                            files.read(PrivateFile::Worker)?,
                        ))
                    })
                    .unwrap();
                assert!(
                    published == (None, None) && service.current_redundancy_snapshot().is_none(),
                    "pre-existing foreign alias left a protected Worker/Index or a pending session"
                );
            })
            .join();
            assert_eq!(foreign_row(), before);
            STOP_FAULT.with(|fault| fault.set(Some(StopFault::CandidateJournalAck)));
            let rejected = actor.redundant(Command::StageCandidate {
                scope: scope.clone(),
                member: Member {
                    slot: standby.slot,
                    lease_id: standby.lease_id.clone(),
                    configuration: TunnelConfiguration::new(
                        standby
                            .configuration
                            .expose()
                            .replace(endpoints[1], "203.0.113.53:53"),
                    ),
                    probe: standby.probe.clone(),
                },
                expected_revision: original.session.local_revision,
                expected_network_epoch: original.session.network_epoch,
                expected_membership_generation: original.session.membership_generation,
            });
            assert!(rejected.is_err());
            assert!(STOP_FAULT.with(|fault| fault.take().is_none()));
            let stopped = actor
                .redundant(Command::Stop {
                    scope: scope.clone(),
                })
                .expect("same scope Stop after lost candidate journal ACK");
            assert_eq!(stopped.session.phase, SessionPhase::Stopped);
            assert!(!stopped.cleanup_pending);
            eprintln!(
                "candidate journal rollback completed same-scope Stop after lost publication ACK"
            );
            collision.expect("foreign adapter preflight");
            for result in competed {
                result.expect("foreign adapter after preflight");
            }
            continue;
        }
        if round == 9 {
            let original = started.as_ref().expect("start before uncertain attach");
            STOP_FAULT.with(|fault| fault.set(Some(StopFault::CandidateAfterAttach)));
            let rejected = actor.redundant(Command::StageCandidate {
                scope: scope.clone(),
                member: standby,
                expected_revision: original.session.local_revision,
                expected_network_epoch: original.session.network_epoch,
                expected_membership_generation: original.session.membership_generation,
            });
            assert!(rejected.is_err());
            assert!(STOP_FAULT.with(|fault| fault.take().is_none()));
            let status = actor
                .redundant(Command::Status {
                    scope: scope.clone(),
                })
                .unwrap();
            assert_ne!(
                status.session.phase,
                SessionPhase::Running,
                "uncertain attach reopened the old pair"
            );
            let stopped = actor
                .redundant(Command::Stop {
                    scope: scope.clone(),
                })
                .unwrap();
            assert_eq!(stopped.session.phase, SessionPhase::Stopped);
            assert!(!stopped.cleanup_pending);
            eprintln!("uncertain candidate attach required scoped Stop");
            continue;
        }
        if round == 8 {
            started
                .as_ref()
                .expect("start before graceful PnP census interruption");
            let (_, worker) = observe_worker(None).unwrap();
            let stop = || Command::Stop {
                scope: scope.clone(),
            };
            STOP_FAULT.with(|fault| fault.set(Some(StopFault::GracefulPnpCensus)));
            assert!(
                actor.redundant(stop()).is_err(),
                "graceful Stop ignored uncertain PnP state"
            );
            assert!(
                STOP_FAULT.with(|fault| fault.take().is_none()),
                "positive Go close ACK skipped PnP census"
            );
            assert_eq!(
                unsafe { WaitForSingleObject(worker.as_raw_handle(), 0) },
                WAIT_OBJECT_0
            );
            let pending = actor
                .redundant(Command::Status {
                    scope: scope.clone(),
                })
                .unwrap();
            assert!(pending.cleanup_pending);
            assert_eq!(pending.session.phase, SessionPhase::Stopping);
            let state = super::member_carrier_factory_test_os::state().unwrap();
            assert!(!state.join(terminal_marker(&scope).name()).exists());
            let saved: super::member_worker::Record = serde_json::from_slice(
                &std::fs::read(state.join("nelomai-redundant-worker.json")).unwrap(),
            )
            .unwrap();
            assert!(!saved.stopped);
            let stopped = actor
                .redundant(stop())
                .expect("repeat graceful Stop after PnP query failure");
            assert_eq!(stopped.session.phase, SessionPhase::Stopped);
            assert!(!stopped.cleanup_pending);
            super::member_carrier_provider::native::inspect_absent(
                saved.requested_guid,
                &format!("NeloWorker-{}", &scope.session_id[..8]),
            )
            .expect("graceful retry left the old device");
            assert_eq!(actor.redundant(stop()).unwrap().session, stopped.session);
            continue;
        }
        if round == 7 {
            use super::member_files::{MemberFiles, PrivateFile, SessionFileIo};
            started
                .as_ref()
                .expect("primary start before Stop journal fault");
            let stop = || Command::Stop {
                scope: scope.clone(),
            };
            let (_, process) = observe_worker(None).unwrap();
            STOP_FAULT.with(|fault| fault.set(Some(StopFault::ClosingWorkerJournalAck)));
            assert!(actor.redundant(stop()).is_err());
            assert!(STOP_FAULT.with(|fault| fault.take().is_none()));
            assert_eq!(
                unsafe { WaitForSingleObject(process.as_raw_handle(), 0) },
                WAIT_TIMEOUT,
                "lost Closing acknowledgement killed the original before retry"
            );
            STOP_FAULT.with(|fault| fault.set(Some(StopFault::TerminalWorkerJournalAck)));
            assert!(actor.redundant(stop()).is_err());
            assert!(STOP_FAULT.with(|fault| fault.take().is_none()));

            let mut private = MemberFiles::new().unwrap();
            let attempted = private
                .transaction(|files| files.read(PrivateFile::Worker))
                .unwrap()
                .unwrap();
            let mut foreign: serde_json::Value = serde_json::from_slice(&attempted).unwrap();
            assert_eq!(foreign["stopped"], true, "terminal checkpoint reached disk");
            foreign["requested_guid"][0] =
                (foreign["requested_guid"][0].as_u64().unwrap() ^ 1).into();
            let foreign = serde_json::to_vec(&foreign).unwrap();
            private
                .transaction(|files| {
                    files.compare_exchange(PrivateFile::Worker, Some(&attempted), &foreign)
                })
                .unwrap();
            assert!(actor.redundant(stop()).is_err());
            let pending = actor
                .redundant(Command::Status {
                    scope: scope.clone(),
                })
                .unwrap();
            assert_eq!(pending.session.phase, SessionPhase::Stopping);
            assert!(pending.cleanup_pending);
            private
                .transaction(|files| {
                    assert_eq!(
                        files.read(PrivateFile::Worker)?.as_deref(),
                        Some(foreign.as_slice())
                    );
                    files.compare_exchange(PrivateFile::Worker, Some(&foreign), &attempted)
                })
                .unwrap();

            let stopped = actor
                .redundant(stop())
                .expect("same scope Stop recovers its own terminal checkpoint");
            assert_eq!(stopped.session.phase, SessionPhase::Stopped);
            assert!(!stopped.cleanup_pending);
            let repeated = actor.redundant(stop()).unwrap();
            assert_eq!(repeated.session, stopped.session);
            assert!(!repeated.cleanup_pending);
            eprintln!("Stop repeated after loss of its terminal Worker journal ACK");
            continue;
        }
        if round == 0 {
            let original = started.as_ref().expect("primary start before candidate");
            let state = super::member_carrier_factory_test_os::state().unwrap();
            let path = state.join("nelomai-redundant-worker.json");
            let record = || -> serde_json::Value {
                serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap()
            };
            let before = record();
            use crate::member_routes::RowIo;
            use nelomai_client_tunnel::redundancy::network::{NetworkJournal, NetworkValue};
            let interface: crate::member_owner::InterfaceProof =
                serde_json::from_value(before["interface"].clone()).unwrap();
            let network: NetworkJournal =
                serde_json::from_value(before["network"].clone()).unwrap();
            let mut route_keys = network
                .read_view()
                .unwrap()
                .current()
                .filter_map(|value| match value {
                    NetworkValue::Route(route) => Some((route.destination, route.interface)),
                    _ => None,
                })
                .collect::<Vec<_>>();
            // This extra allowance has a real WFP filter and an addressed FIB row.
            // The fault precedes peer launch, so no datagram goes to this endpoint.
            let endpoint = "203.0.113.53".parse().unwrap();
            let uplink = super::member_routes::best_route(endpoint).unwrap();
            route_keys.push((ipnet::IpNet::from(endpoint), uplink.route.interface));
            let mut table = super::member_routes::NativeRowIo;
            let before_routes = table.read_many(&route_keys).unwrap();
            assert!(before_routes.last().unwrap().is_empty());
            let base_dns =
                crate::member_dns::dns_policy(&scope, interface.luid, &[], &[], &[]).unwrap();
            let candidate_dns = crate::member_dns::dns_policy(
                &scope,
                interface.luid,
                &[],
                &[(endpoint, uplink.luid)],
                b"fixture",
            )
            .unwrap();
            for injected in [
                StopFault::PlanningFirstTableRead,
                StopFault::DnsCommitAck,
                StopFault::DnsCommitAck,
                StopFault::CandidateBeforeAttach,
            ] {
                let candidate = Member {
                    slot: standby.slot,
                    lease_id: standby.lease_id.clone(),
                    configuration: TunnelConfiguration::new(
                        standby
                            .configuration
                            .expose()
                            .replace(endpoints[1], "203.0.113.53:53"),
                    ),
                    probe: standby.probe.clone(),
                };
                STOP_FAULT.with(|fault| fault.set(Some(injected)));
                let result = actor.redundant(Command::StageCandidate {
                    scope: scope.clone(),
                    member: candidate,
                    expected_revision: original.session.local_revision,
                    expected_network_epoch: original.session.network_epoch,
                    expected_membership_generation: original.session.membership_generation,
                });
                assert!(
                    STOP_FAULT.with(|fault| fault.take().is_none()),
                    "candidate did not reach {injected:?}"
                );
                assert!(
                    result.is_err(),
                    "candidate fault {injected:?} must reject the candidate"
                );
                let status = actor
                    .current_redundancy_snapshot()
                    .expect("same primary scope");
                assert_eq!(
                    status.session, original.session,
                    "candidate fault {injected:?} changed the active session"
                );
                assert!(!status.cleanup_pending);
                assert!(actor.metrics(false).is_ok());
                let after = record();
                for field in ["process", "interface", "network", "physical"] {
                    assert_eq!(
                        after[field], before[field],
                        "candidate left changed {field}"
                    );
                }
                assert_eq!(table.read_many(&route_keys).unwrap(), before_routes);
                assert_primary_dns_policy(&base_dns, &candidate_dns);
            }
            eprintln!("candidate rollback preserved original worker, Wintun, FIB and WFP after first-table, DNS and pre-attach faults");
            // The normal Attach and real peer probes below reuse this same A.
        }
        // During these ordinary live refreshes the outer journaled census is
        // allowed. Every later check of the retained path must be addressed.
        let check_retained = partial_fib && role.as_deref() == Some("engine");
        if check_retained {
            let baseline = cold_peer.as_ref().unwrap();
            let worker = baseline.worker();
            let retained = worker
                .physical
                .iter()
                .find(|p| {
                    (p.interface, p.luid, p.guid)
                        == (
                            baseline.adapter.index,
                            baseline.adapter.luid,
                            baseline.adapter.guid,
                        )
                        && p.route.destination.contains(&baseline.destination.addr())
                })
                .expect("retained physical path for the lab peer")
                .restore();
            RETAINED_PATH.with_borrow_mut(|p| *p = Some(retained.row));
            STOP_FAULT.with(|f| f.set(Some(StopFault::UnjournaledFullTableRead)));
        }
        let live_refresh = (|| -> Result<(), String> {
            let original = started.as_ref().map_err(|_| "Start failed")?.clone();
            let directory =
                super::member_carrier_factory_test_os::state().ok_or("private state missing")?;
            let record = || -> Result<serde_json::Value, String> {
                serde_json::from_slice(
                    &std::fs::read(directory.join("nelomai-redundant-worker.json"))
                        .map_err(|e| e.to_string())?,
                )
                .map_err(|e| e.to_string())
            };
            let before = record()?;
            let options = DesktopTunnelOptions {
                excluded_ipv4_cidrs: vec!["203.0.113.111/32".into()],
                policy_hash: Some("native-live-policy".into()),
                ..Default::default()
            };
            let mut current = original.clone();
            for (n, options) in [options, DesktopTunnelOptions::default()]
                .into_iter()
                .enumerate()
            {
                let updated = actor
                    .redundant(Command::RefreshSplitTunnel {
                        scope: scope.clone(),
                        expected_revision: current.session.local_revision,
                        expected_network_epoch: current.session.network_epoch,
                        expected_role_generation: current.session.role_generation,
                        expected_membership_generation: current.session.membership_generation,
                        options,
                    })
                    .map_err(|_| "native live refresh failed")?;
                let mut expected = current.clone();
                expected.session.local_revision += 1;
                if updated != expected {
                    return Err("live refresh changed pair identity/health/epoch".into());
                }
                let after = record()?;
                if before["process"] != after["process"]
                    || before["interface"] != after["interface"]
                {
                    return Err("live refresh replaced original process/TUN".into());
                }
                let network: nelomai_client_tunnel::redundancy::network::NetworkJournal =
                    serde_json::from_value(after["network"].clone()).map_err(|e| e.to_string())?;
                let added=network.read_view().map_err(|e|e.to_string())?.current().any(|value|matches!(value,nelomai_client_tunnel::redundancy::network::NetworkValue::Route(r) if r.destination.to_string()=="203.0.113.111/32"));
                if added != (n == 0) {
                    return Err("live refresh route add/remove missing".into());
                }
                if n == 1 && before["network"] != after["network"] {
                    return Err("live refresh lost original endpoint/data routes".into());
                }
                current = updated;
            }
            started = Ok(current);
            Ok(())
        })();

        if check_retained {
            let addressed = RETAINED_PATH.with_borrow_mut(|p| p.take().is_none());
            let no_census =
                STOP_FAULT.with(|f| f.take() == Some(StopFault::UnjournaledFullTableRead));
            if !addressed || !no_census || live_refresh.is_err() {
                let stop = actor.redundant(Command::Stop {
                    scope: scope.clone(),
                });
                panic!("live refresh retained-path verification: addressed={addressed} outside_planning_census={} result={live_refresh:?} scoped_stop={stop:?}", !no_census);
            }
            eprintln!("live refresh verified the original retained physical path with an addressed read and no full census outside planning");
        }
        if role.as_deref() == Some("engine")
            && std::env::var_os("NELOMAI_WORKER_TERMINAL_WINDOW").is_some()
        {
            started
                .as_ref()
                .expect("start before interrupted terminal publication");
            let (_, worker) = observe_worker(None).unwrap();
            match std::env::var("NELOMAI_WORKER_TERMINAL_WINDOW").as_deref() {
                Ok("worker") => {
                    STOP_FAULT.with(|fault| fault.set(Some(StopFault::TerminalWorkerJournalAck)))
                }
                Ok("marker") => fixture.lose_ack(terminal_marker(&scope), false),
                _ => panic!("unknown terminal publication window"),
            }
            assert!(actor
                .redundant(Command::Stop {
                    scope: scope.clone()
                })
                .is_err());
            assert!(STOP_FAULT.with(|fault| fault.take().is_none()));
            fixture.verify_files().unwrap();
            assert_eq!(
                unsafe { WaitForSingleObject(worker.as_raw_handle(), 0) },
                WAIT_OBJECT_0
            );
            let state = super::member_carrier_factory_test_os::state().unwrap();
            let saved: super::member_worker::Record = serde_json::from_slice(
                &std::fs::read(state.join("nelomai-redundant-worker.json")).unwrap(),
            )
            .unwrap();
            assert!(saved.stopped);
            super::member_carrier_provider::native::inspect_absent(
                saved.requested_guid,
                &format!("NeloWorker-{}", &scope.session_id[..8]),
            )
            .expect(
                "graceful Stop published terminal Worker while the original device still exists",
            );
            std::fs::write(
                std::env::var_os("NELOMAI_WORKER_ENGINE_CRASH_READY").unwrap(),
                serde_json::to_vec(fixture.original_root()).unwrap(),
            )
            .unwrap();
            // Simulate losing all original owners after this exact publication.
            std::process::exit(0);
        }
        if role.as_deref() == Some("engine") {
            if partial_fib {
                let snapshot = started.as_ref().expect("live refresh before engine crash");
                cold_peer
                    .as_ref()
                    .unwrap()
                    .fail_live_refresh_after_ipv4(|| {
                        actor.redundant(Command::RefreshSplitTunnel {
                            scope: scope.clone(),
                            expected_revision: snapshot.session.local_revision,
                            expected_network_epoch: snapshot.session.network_epoch,
                            expected_role_generation: snapshot.session.role_generation,
                            expected_membership_generation: snapshot.session.membership_generation,
                            options: DesktopTunnelOptions {
                                excluded_ipv4_cidrs: vec!["203.0.113.111/32".into()],
                                policy_hash: Some("native-partial-fib".into()),
                                ..Default::default()
                            },
                        })
                    });
            }
            assert_eq!(
                started.as_ref().expect("actual engine Start").session.phase,
                SessionPhase::Running
            );
            let state = super::member_carrier_factory_test_os::state().unwrap();
            let worker: serde_json::Value = serde_json::from_slice(
                &std::fs::read(state.join("nelomai-redundant-worker.json")).unwrap(),
            )
            .unwrap();
            assert_eq!(worker["guard"]["admitted"], true);
            assert!(!worker["process"].is_null() && !worker["interface"].is_null());
            assert!(!worker["dns"].is_null() && !worker["address"].is_null());
            let network: nelomai_client_tunnel::redundancy::network::NetworkJournal =
                serde_json::from_value(worker["network"].clone()).unwrap();
            assert!(network.read_view().unwrap().current().next().is_some());
            assert_eq!(worker["closing"], false);
            assert_eq!(worker["stopped"], false);
            let ready = serde_json::json!({"root":fixture.original_root(), "executable":super::member_carrier_factory_test_os::executable().unwrap(), "peer_before_start":cold_peer.unwrap()});
            let path = std::path::PathBuf::from(
                std::env::var_os("NELOMAI_WORKER_ENGINE_CRASH_READY").unwrap(),
            );
            let pending = path.with_extension("pending");
            // Parent observes readiness only after a complete durable publication.
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&pending)
                .unwrap();
            std::io::Write::write_all(&mut file, &serde_json::to_vec(&ready).unwrap()).unwrap();
            file.sync_all().unwrap();
            drop(file);
            std::fs::rename(&pending, &path).unwrap();
            eprintln!("actual engine durable Running Worker={worker}");
            loop {
                std::thread::park();
            }
        }
        // Extend the same actual actor route; no direct private Native calls.
        // These configured real Go devices need not be Healthy or handshaken.
        let starting_metrics = started.as_ref().ok().map(|_| actor.metrics(false));
        let attached = if round == 0 {
            Some(
                started
                    .as_ref()
                    .map_err(|_| "Start A failed")
                    .and_then(|state| {
                        actor
                            .redundant(Command::Attach {
                                scope: scope.clone(),
                                member: standby,
                                expected_revision: state.session.local_revision,
                                expected_network_epoch: state.session.network_epoch,
                                expected_membership_generation: state.session.membership_generation,
                                membership_generation: state.session.membership_generation + 1,
                            })
                            .map_err(|_| "actual worker factory Attach B failed")
                    }),
            )
        } else {
            None
        };
        let mut readiness = None;
        let mut promotion = None;
        let mut promoted_network = None;
        let mut replacement = None;
        let mut before_network = None;
        let mut primary_metrics = None;
        let mut promoted_metrics = None;
        if round == 0 && attached.as_ref().is_some_and(|result| result.is_ok()) {
            let clock = Instant::now();
            loop {
                if actor.tick(clock.elapsed().as_millis() as u64).is_err() {
                    break;
                }
                let status = actor.redundant(Command::Status {
                    scope: scope.clone(),
                });
                let ready = status
                    .as_ref()
                    .is_ok_and(|state| state.primary_ready && state.standby_ready);
                readiness = Some(status);
                if ready || clock.elapsed() >= Duration::from_secs(25) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(25)); // actual actor cadence
            }
            if readiness.as_ref().is_some_and(|result| {
                result
                    .as_ref()
                    .is_ok_and(|state| state.primary_ready && state.standby_ready)
            }) {
                // Retain diagnostics failures until AFTER exact scoped cleanup.
                primary_metrics = Some(actor.metrics(false));
                before_network =
                    super::member_carrier_factory_test_os::state().and_then(|directory| {
                        let value: serde_json::Value = serde_json::from_slice(
                            &std::fs::read(directory.join("nelomai-redundant-worker.json")).ok()?,
                        )
                        .ok()?;
                        let identity =
                            serde_json::from_value::<crate::member_owner::InterfaceProof>(
                                value.get("interface")?.clone(),
                            )
                            .ok()?;
                        let network = serde_json::from_value::<
                            nelomai_client_tunnel::redundancy::network::NetworkJournal,
                        >(value.get("network")?.clone())
                        .ok()?;
                        Some((identity, network))
                    });
                promotion = Some((|| -> std::io::Result<_> {
                    let address = peers[0]["control"]
                        .as_str()
                        .ok_or_else(|| std::io::Error::other("peer control missing"))?
                        .parse::<std::net::SocketAddr>()
                        .map_err(std::io::Error::other)?;
                    let token = peers[0]["token"]
                        .as_str()
                        .ok_or_else(|| std::io::Error::other("peer token missing"))?;
                    let control = std::net::UdpSocket::bind("0.0.0.0:0")?;
                    control.connect(address)?;
                    control.set_read_timeout(Some(Duration::from_secs(2)))?;
                    control.send(format!("close-a:{token}").as_bytes())?;
                    let mut reply = [0u8; 128];
                    let n = control.recv(&mut reply)?;
                    if &reply[..n] != format!("closed-a:{token}").as_bytes() {
                        return Err(std::io::Error::other("peer close ACK mismatch"));
                    }
                    let failed_at = clock.elapsed();
                    loop {
                        actor
                            .tick(clock.elapsed().as_millis() as u64)
                            .map_err(|_| std::io::Error::other("promotion tick failed"))?;
                        let status = actor
                            .redundant(Command::Status {
                                scope: scope.clone(),
                            })
                            .map_err(|_| std::io::Error::other("promotion status failed"))?;
                        if status.session.active == Slot::B && status.primary_ready {
                            return Ok(status);
                        }
                        if clock.elapsed().saturating_sub(failed_at) >= Duration::from_secs(15) {
                            return Err(std::io::Error::other("genuine B promotion deadline"));
                        }
                        std::thread::sleep(Duration::from_millis(25));
                    }
                })());
                if promotion.as_ref().is_some_and(|result| result.is_ok()) {
                    promoted_metrics = Some(actor.metrics(false));
                }
                replacement = Some((|| -> std::io::Result<_> {
                    let promoted = promotion
                        .as_ref()
                        .unwrap()
                        .as_ref()
                        .map_err(|_| std::io::Error::other("promotion failed"))?;
                    let value: serde_json::Value = serde_json::from_slice(&std::fs::read(
                        super::member_carrier_factory_test_os::state()
                            .ok_or_else(|| std::io::Error::other("private state missing"))?
                            .join("nelomai-redundant-worker.json"),
                    )?)?;
                    promoted_network = Some((
                        serde_json::from_value::<crate::member_owner::InterfaceProof>(
                            value["interface"].clone(),
                        )?,
                        serde_json::from_value::<
                            nelomai_client_tunnel::redundancy::network::NetworkJournal,
                        >(value["network"].clone())?,
                    ));
                    let active_lease = promoted.current_leases[1]
                        .clone()
                        .ok_or_else(|| std::io::Error::other("current B lease missing"))?;
                    let confirmed = actor
                        .redundant(Command::ConfirmRole {
                            scope: scope.clone(),
                            expected_revision: promoted.session.local_revision,
                            expected_network_epoch: promoted.session.network_epoch,
                            response: nelomai_contracts::RedundantRoleResponse {
                                api_version: nelomai_contracts::ApiVersion::V1,
                                request_id: "worker-fixture-role".into(),
                                action: nelomai_contracts::RedundantRoleAction::Accepted,
                                local_active_lease_id: active_lease.clone(),
                                session: nelomai_contracts::RedundantSessionView {
                                    session_id: scope.session_id.clone(),
                                    state: nelomai_contracts::RedundantSessionState::Connected,
                                    active_lease_id: Some(active_lease),
                                    slot_a_lease_id: promoted.current_leases[0].clone(),
                                    slot_b_lease_id: promoted.current_leases[1].clone(),
                                    standby_desired: true,
                                    role_generation: promoted.session.role_generation + 1,
                                    membership_generation: promoted.session.membership_generation,
                                    reason: None,
                                },
                            },
                        })
                        .map_err(|_| std::io::Error::other("canonical B role ACK failed"))?;
                    if !confirmed.session.role_confirmed {
                        return Err(std::io::Error::other("role remained unconfirmed"));
                    }
                    let retired = actor
                        .redundant(Command::RetireInactive {
                            scope: scope.clone(),
                            slot: Slot::A,
                            lease_id: primary_lease,
                            expected_revision: confirmed.session.local_revision,
                            expected_network_epoch: confirmed.session.network_epoch,
                            expected_membership_generation: confirmed.session.membership_generation,
                        })
                        .map_err(|_| std::io::Error::other("actual inactive retirement failed"))?;
                    if retired.session.active != Slot::B
                        || retired.session.installed != [false, true]
                        || !retired.primary_ready
                    {
                        return Err(std::io::Error::other("retirement interrupted active B"));
                    }
                    let staged = actor
                        .redundant(Command::StageCandidate {
                            scope: scope.clone(),
                            member: fresh,
                            expected_revision: retired.session.local_revision,
                            expected_network_epoch: retired.session.network_epoch,
                            expected_membership_generation: retired.session.membership_generation,
                        })
                        .map_err(|_| {
                            std::io::Error::other("actual fresh candidate attach failed")
                        })?;
                    let staged_at = clock.elapsed();
                    let ready = loop {
                        actor
                            .tick(clock.elapsed().as_millis() as u64)
                            .map_err(|_| {
                                std::io::Error::other("fresh candidate health tick failed")
                            })?;
                        let status = actor
                            .redundant(Command::Status {
                                scope: scope.clone(),
                            })
                            .map_err(|_| std::io::Error::other("fresh candidate status failed"))?;
                        if status.primary_ready && status.standby_ready {
                            break status;
                        }
                        if clock.elapsed().saturating_sub(staged_at) >= Duration::from_secs(25) {
                            return Err(std::io::Error::other(
                                "authentic fresh A readiness deadline",
                            ));
                        }
                        std::thread::sleep(Duration::from_millis(25));
                    };
                    if ready.session.active != Slot::B
                        || ready.session.committed != [false, true]
                        || ready.session.membership_generation
                            != staged.session.membership_generation
                    {
                        return Err(std::io::Error::other(
                            "candidate health changed role/membership",
                        ));
                    }
                    actor
                        .redundant(Command::CommitCandidate {
                            scope: scope.clone(),
                            slot: Slot::A,
                            expected_revision: ready.session.local_revision,
                            expected_network_epoch: ready.session.network_epoch,
                            session: nelomai_contracts::RedundantSessionView {
                                session_id: scope.session_id.clone(),
                                state: nelomai_contracts::RedundantSessionState::Connected,
                                active_lease_id: ready.current_leases[1].clone(),
                                slot_a_lease_id: ready.leases[0].clone(),
                                slot_b_lease_id: ready.current_leases[1].clone(),
                                standby_desired: true,
                                role_generation: ready.session.role_generation,
                                membership_generation: ready.session.membership_generation + 1,
                                reason: None,
                            },
                        })
                        .map_err(|_| {
                            std::io::Error::other("canonical healthy candidate commit failed")
                        })
                })());
            }
        }
        let during = super::member_carrier_provider::native::table().unwrap();
        let retained = super::member_carrier_factory_test_os::state().and_then(|directory| {
            let value: serde_json::Value = serde_json::from_slice(
                &std::fs::read(directory.join("nelomai-redundant-worker.json")).ok()?,
            )
            .ok()?;
            let identity = serde_json::from_value::<crate::member_owner::InterfaceProof>(
                value.get("interface")?.clone(),
            )
            .ok()?;
            let network = serde_json::from_value::<
                nelomai_client_tunnel::redundancy::network::NetworkJournal,
            >(value.get("network")?.clone())
            .ok()?;
            Some((identity, network))
        });
        let interface_settings = retained.as_ref().and_then(|(proof, _)| {
            let mut row = MIB_IPINTERFACE_ROW::default();
            unsafe { InitializeIpInterfaceEntry(&mut row) };
            row.Family = AF_INET;
            row.InterfaceIndex = proof.index;
            row.InterfaceLuid.Value = proof.luid;
            (unsafe { GetIpInterfaceEntry(&mut row) } == 0
                && row.InterfaceIndex == proof.index
                && unsafe { row.InterfaceLuid.Value } == proof.luid)
                .then_some((row.NlMtu, row.DadTransmits))
        });
        // Read-only independent observer. This HANDLE cannot authorize cleanup;
        // production retains its OWN original Child HANDLE from process creation.
        let observed = observe_worker(None);
        // Opt-in regression: let the trigger-start service stop naturally while
        // this actual worker owns its TUN. Removing the cleanup wake must then
        // fail the existing bounded Stop and exact interface absence assertions.
        let idle_service = (crash.is_none()
            && matches!(round, 0 | 2)
            && std::env::var("NELOMAI_WORKER_WAIT_NETSETUP_IDLE").as_deref() == Ok("1"))
        .then(|| -> std::io::Result<Duration> {
            use windows_service::service::{ServiceAccess, ServiceState};
            use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
            let manager =
                ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
                    .map_err(std::io::Error::other)?;
            let service = manager
                .open_service("NetSetupSvc", ServiceAccess::QUERY_STATUS)
                .map_err(std::io::Error::other)?;
            let waiting = Instant::now();
            while service
                .query_status()
                .map_err(std::io::Error::other)?
                .current_state
                != ServiceState::Stopped
            {
                if waiting.elapsed() >= Duration::from_secs(300) {
                    return Err(std::io::Error::other("NetSetupSvc natural idle deadline"));
                }
                std::thread::sleep(Duration::from_millis(250));
            }
            eprintln!(
                "NetSetupSvc naturally stopped before worker Stop after {:?}",
                waiting.elapsed()
            );
            Ok(waiting.elapsed())
        });
        // Always attempt the actual scoped cleanup before asserting a red Start.
        let fault = match round {
            0 => StopFault::RoutesCleanup,
            1 => StopFault::StopReply,
            4 => StopFault::RouteBudgetExhausted,
            5 => StopFault::GuardWithdrawalBudgetExhausted,
            _ => StopFault::GuardWithdrawal,
        };
        STOP_FAULT.with(|value| value.set(Some(fault)));
        let stop_at = Instant::now();
        let interrupted = actor.redundant(Command::Stop {
            scope: scope.clone(),
        });
        let first_elapsed = stop_at.elapsed();
        let interruption_reached = STOP_FAULT.with(|value| value.take().is_none());
        let pending = actor.redundant(Command::Status {
            scope: scope.clone(),
        });
        // TerminateProcess is asynchronous when the close deadline is exhausted.
        // Observe its completion outside both measured Stop attempts; retain
        // immediate liveness checks for the worker-preserving fault cases.
        let observe_exit_ms = if fault == StopFault::GuardWithdrawalBudgetExhausted {
            7_000
        } else {
            0
        };
        let first_wait = observed.as_ref().ok().map(|(_, process)| unsafe {
            WaitForSingleObject(process.as_raw_handle(), observe_exit_ms)
        });
        let foreign = (round == 4).then(|| {
            let (tun, network) = retained.as_ref().unwrap();
            let (adapter, _, replacement) = replace_fixture_peer_route(
                endpoints[0],
                baseline.as_ref().unwrap(),
                tun.index,
                network,
            );
            (adapter, replacement)
        });
        let outstanding = (round == 5).then(|| {
            let path = super::member_carrier_factory_test_os::state()
                .unwrap()
                .join("nelomai-redundant-worker.json");
            let record: super::member_worker::Record =
                serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
            let count = record.network.read_view().unwrap().current().count();
            (record.scope, record.closing, count)
        });
        let repeat_at = Instant::now();
        let stopped = actor.redundant(Command::Stop {
            scope: scope.clone(),
        });
        let elapsed = repeat_at.elapsed();
        if let Some((adapter, foreign)) = foreign {
            use crate::member_routes::RowIo;
            let mut fib = super::member_routes::NativeRowIo;
            assert_eq!(
                super::member_physical::read_identity(adapter.index).unwrap(),
                adapter
            );
            let rows = fib.read(foreign.route.destination, adapter.index).unwrap();
            assert_eq!(
                rows.as_slice(),
                std::slice::from_ref(&foreign),
                "Stop touched the external writer's route"
            );
            // Only the test writer retires its own exact replacement.
            fib.delete(&foreign).unwrap();
            eprintln!("repeated Stop preserved the foreign route on the original adapter");
        }
        let start_failure = started.as_ref().err().map(|error| match error {
            ServiceError::PairOperation(failure) => failure.to_string(),
            _ => error.code().to_owned(),
        });
        assert!(
            interruption_reached,
            "native {fault:?} interruption not reached; Start failure={start_failure:?}"
        );
        if fault == StopFault::RouteBudgetExhausted {
            let deferred = interrupted.expect("deferred Stop reports the retained owner");
            assert_eq!(deferred.session.scope, scope);
            assert_eq!(deferred.session.phase, SessionPhase::Stopping);
            assert!(deferred.cleanup_pending);
        } else {
            assert!(
                interrupted.is_err(),
                "native {fault:?} interruption ACK was ignored"
            );
        }
        let pending = pending.expect("same scope retained after interrupted Stop");
        assert_eq!(pending.session.phase, SessionPhase::Stopping);
        assert!(pending.cleanup_pending);
        assert_eq!(
            first_wait,
            Some(if matches!(round, 0 | 4) {
                WAIT_TIMEOUT
            } else {
                WAIT_OBJECT_0
            }),
            "original worker lifecycle after {fault:?}"
        );
        assert!(
            first_elapsed <= Duration::from_secs(7),
            "interrupted Stop elapsed {first_elapsed:?}"
        );
        eprintln!("worker factory round={round} local Stop={elapsed:?}");
        let after = super::member_carrier_provider::native::table().unwrap();
        let started = started.expect("actual worker factory Start A");
        let stopped = stopped.expect("actual worker factory Stop");
        if let Some((owner, closing, remaining)) = outstanding {
            assert_eq!(owner, scope);
            assert!(
                closing && remaining > 0,
                "forced exit must leave routes for the retry"
            );
        }
        if let Some((keys, before)) = baseline {
            use crate::member_routes::RowIo;
            assert_eq!(
                super::member_routes::NativeRowIo.read_many(&keys).unwrap(),
                before,
                "scoped retry must restore the original adapters' FIB rows"
            );
        }
        if let Some(idle_service) = idle_service {
            idle_service.expect("NetSetupSvc naturally stopped before scoped cleanup");
        }
        assert!(
            elapsed <= Duration::from_secs(7),
            "local Stop elapsed {elapsed:?}"
        );
        assert_eq!(started.session.phase, SessionPhase::Running);
        assert_eq!(
            interface_settings.map(|value| value.0),
            Some(1280),
            "actual owned Windows MTU"
        );
        assert_eq!(
            interface_settings.map(|value| value.1),
            Some(0),
            "actual owned Windows IPv4 DadTransmits"
        );
        assert_eq!(stopped.session.phase, SessionPhase::Stopped);
        assert!(!stopped.cleanup_pending);
        live_refresh.expect("same process/TUN live route add/remove through actual actor");
        starting_metrics
            .expect("A-only metrics attempted after Start")
            .expect("actual worker A-only metrics");
        assert!(
            actor.metrics(false).is_err(),
            "stopped pair exposed metrics"
        );
        let repeated = actor
            .redundant(Command::Stop {
                scope: scope.clone(),
            })
            .expect("same interrupted scope terminal repeat Stop");
        assert_eq!(repeated.session, stopped.session);
        assert!(!repeated.cleanup_pending);
        if let Some(attached) = attached {
            let attached = attached.expect("actual worker factory Attach B");
            assert_eq!(attached.session.phase, SessionPhase::Running);
            assert_eq!(attached.session.active, Slot::A);
            assert_eq!(attached.session.installed, [true, true]);
            assert_eq!(attached.session.membership_generation, 2);
        }
        if round == 0 {
            let primary_metrics = primary_metrics
                .expect("A metrics attempted before promotion")
                .expect("actual worker A metrics");
            let promoted_metrics = promoted_metrics
                .expect("B metrics attempted after promotion")
                .expect("actual worker B metrics");
            assert!(primary_metrics
                .latest_handshake_epoch_millis
                .is_some_and(|value| value > 0));
            assert!(promoted_metrics
                .latest_handshake_epoch_millis
                .is_some_and(|value| value > 0));
            // One retained TUN: user IP byte totals survive the A -> B switch.
            assert!(promoted_metrics.received_bytes >= primary_metrics.received_bytes);
            assert!(promoted_metrics.sent_bytes >= primary_metrics.sent_bytes);
            assert!(
                primary_metrics.probe_target.is_none() && promoted_metrics.probe_target.is_none()
            );
            let readiness = readiness
                .expect("health/probe tick completed")
                .expect("production actor health tick");
            assert!(
                readiness.primary_ready && readiness.standby_ready,
                "missing authentic per-slot sample/raw DNS readiness"
            );
            assert_eq!(readiness.session.active, Slot::A);
            let promotion = promotion
                .expect("external A outage after readiness")
                .expect("production actor promoted B");
            assert_eq!(promotion.session.active, Slot::B);
            assert!(promotion.primary_ready);
            assert_eq!(promotion.session.installed, [true, true]);
            assert!(!promotion.cleanup_pending);
            let replacement = replacement
                .expect("retirement and replacement attempted")
                .expect("actual fresh candidate behind original TUN");
            assert_eq!(replacement.session.active, Slot::B);
            assert_eq!(replacement.session.installed, [true, true]);
            assert_eq!(replacement.session.committed, [true, true]);
            assert_eq!(replacement.session.membership_generation, 3);
            assert_eq!(
                replacement.current_leases[0].as_deref(),
                Some("44444444-4444-4444-8444-444444444444")
            );
            assert!(replacement.primary_ready);
            assert!(replacement.standby_ready);
            assert!(!replacement.cleanup_pending);
        }
        let (identity, network) = retained.expect("original worker interface/network");
        let network = network.read_view().unwrap();
        assert!(network.pending().is_none());
        assert_eq!(
            network.recorded_active(),
            Some(if round == 0 { Slot::B } else { Slot::A })
        );
        if round == 0 {
            let (before_identity, before) =
                before_network.expect("exact pre-promotion interface/network facts");
            let (promoted_identity, promoted) =
                promoted_network.expect("exact post-promotion facts before retirement");
            assert_eq!(
                promoted_identity, before_identity,
                "promotion replaced original GUID/LUID/index"
            );
            assert_eq!(
                identity, promoted_identity,
                "replacement changed original TUN"
            );
            let before = before.read_view().unwrap();
            let promoted = promoted.read_view().unwrap();
            assert_eq!(
                serde_json::to_vec(&promoted.current().collect::<Vec<_>>()).unwrap(),
                serde_json::to_vec(&before.current().collect::<Vec<_>>()).unwrap(),
                "promotion mutated exact route bytes"
            );
        }
        let endpoints =
            endpoints.map(|endpoint| endpoint.parse::<std::net::SocketAddr>().unwrap().ip());
        let mut expected_routes = vec![
            ipnet::IpNet::from(endpoints[0]),
            "198.51.100.0/24".parse().unwrap(),
        ];
        if round == 0 {
            expected_routes.push(ipnet::IpNet::from(endpoints[1]));
        }
        for destination in expected_routes {
            assert!(network.current().any(|value| matches!(value, nelomai_client_tunnel::redundancy::network::NetworkValue::Route(route) if route.destination==destination)), "original owned route disappeared: {destination}");
        }
        assert_eq!(
            during
                .iter()
                .filter(|row| row.identity.guid == identity.guid
                    && row.identity.luid == identity.luid
                    && row.identity.index == identity.index)
                .count(),
            1,
            "one independently matched real TUN"
        );
        assert!(
            after.iter().all(|row| row.identity.guid != identity.guid
                && row.identity.luid != identity.luid
                && row.identity.index != identity.index),
            "original exact GUID/LUID/index remained or was reused"
        );
        let (pid, process) =
            observed.expect("signed worker child was not selected by actual factory");
        assert_eq!(
            unsafe { WaitForSingleObject(process.as_raw_handle(), 0) },
            WAIT_OBJECT_0,
            "Stop ACK preceded original process exit"
        );
        assert_ne!(
            previous_process.as_ref().map(|(pid, _handle)| *pid),
            Some(pid),
            "repeat reused the old worker process"
        );
        previous_process = Some((pid, process));
    }
    if crash.is_none() {
        // The default native gate also executes actual engine death and two
        // fresh sessions under a new process using the same protected root.
        let test_exe = std::env::current_exe().unwrap();
        let child_test = format!(
            "{}::worker_factory_start_stop_fresh_child_repeat",
            module_path!().split_once("::").unwrap().1
        );
        let result = std::process::Command::new(test_exe)
            .args([
                "--exact",
                &child_test,
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("NELOMAI_WORKER_ENGINE_CRASH", "1")
            .env_remove("NELOMAI_WORKER_ENGINE_CRASH_ROLE")
            .status()
            .unwrap();
        assert!(
            result.success(),
            "default native engine-crash recovery failed"
        );
    }
}

fn replace_fixture_peer_route(
    endpoint: &str,
    baseline: &(
        Vec<(ipnet::IpNet, u32)>,
        Vec<Vec<crate::member_routes::Row>>,
    ),
    tunnel_index: u32,
    network: &nelomai_client_tunnel::redundancy::network::NetworkJournal,
) -> (
    crate::member_physical::InterfaceIdentity,
    crate::member_routes::Row,
    crate::member_routes::Row,
) {
    use crate::member_routes::{NativeProof, Row, RowIo};
    use nelomai_client_tunnel::redundancy::network::NetworkValue;
    let peer = ipnet::IpNet::from(endpoint.parse::<std::net::SocketAddr>().unwrap().ip());
    let view = network.read_view().unwrap();
    let route = view
        .current()
        .find_map(|v| match v {
            NetworkValue::Route(r) if r.destination == peer && r.interface != tunnel_index => {
                Some(r)
            }
            _ => None,
        })
        .expect("owned bypass for the lab peer");
    let (keys, before) = baseline;
    let index = route.interface;
    let n = keys.iter().position(|key| *key == (peer, index)).unwrap();
    assert!(
        before[n].is_empty(),
        "fixture may replace only a row created by this Start"
    );
    let adapter = super::member_physical::read_identity(index).unwrap();
    let mut replacement = Row::static_route(
        route.clone(),
        NativeProof {
            index,
            luid: adapter.luid,
        },
    );
    let mut fib = super::member_routes::NativeRowIo;
    assert_eq!(fib.read(peer, index).unwrap(), [replacement.clone()]);
    let original = replacement.clone();
    replacement.route.metric = replacement.route.metric.checked_add(1).unwrap();
    fib.set(&replacement)
        .expect("independent writer changes the peer bypass metric");
    (adapter, original, replacement)
}

fn observe_worker(
    context: Option<(&std::path::Path, &std::path::Path)>,
) -> std::io::Result<(u32, OwnedHandle)> {
    let directory = context
        .map(|(state, _)| state.to_owned())
        .or_else(super::member_carrier_factory_test_os::state)
        .ok_or_else(|| std::io::Error::other("fixture state absent"))?;
    let value: serde_json::Value = serde_json::from_slice(&std::fs::read(
        directory.join("nelomai-redundant-worker.json"),
    )?)?;
    let pid = value
        .get("process")
        .and_then(|p| p.get("pid"))
        .and_then(serde_json::Value::as_u64)
        .and_then(|pid| u32::try_from(pid).ok())
        .filter(|pid| *pid != 0)
        .ok_or_else(|| std::io::Error::other("worker process missing"))?;
    let handle = unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
            0,
            pid,
        )
    };
    if handle.is_null() {
        return Err(std::io::Error::last_os_error());
    }
    let process = unsafe { OwnedHandle::from_raw_handle(handle) };
    let (mut created, mut exited, mut kernel, mut user) = (
        FILETIME::default(),
        FILETIME::default(),
        FILETIME::default(),
        FILETIME::default(),
    );
    if unsafe {
        GetProcessTimes(
            process.as_raw_handle(),
            &mut created,
            &mut exited,
            &mut kernel,
            &mut user,
        )
    } == 0
        || value["process"]["creation_time"].as_u64()
            != Some((u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime))
    {
        return Err(std::io::Error::other(
            "original worker creation time mismatch",
        ));
    }
    let mut image = vec![0u16; 32768];
    let mut length = image.len() as u32;
    if unsafe {
        QueryFullProcessImageNameW(process.as_raw_handle(), 0, image.as_mut_ptr(), &mut length)
    } == 0
    {
        return Err(std::io::Error::last_os_error());
    }
    let image = String::from_utf16(&image[..length as usize]).map_err(std::io::Error::other)?;
    let expected = context
        .map(|(_, executable)| executable.to_owned())
        .or_else(super::member_carrier_factory_test_os::executable)
        .ok_or_else(|| std::io::Error::other("fixture executable absent"))?
        .with_file_name("nelomai-windows-worker.exe");
    if std::fs::canonicalize(&image)? != std::fs::canonicalize(&expected)?
        || unsafe { WaitForSingleObject(process.as_raw_handle(), 0) } != WAIT_TIMEOUT
    {
        return Err(std::io::Error::other(
            "worker image or live HANDLE mismatch",
        ));
    }
    Ok((pid, process))
}

#[test]
#[ignore = "requires elevated Windows and a private signed worker runtime fixture"]
fn worker_factory_repeats_stop_after_initial_interface_checkpoint_failure() {
    use super::member_carrier_provider::native::table;
    use super::member_files::{MemberFiles, PrivateFile, SessionFileIo};
    let mut failures = Vec::new();
    for (case, fault) in [
        StopFault::StartInterfaceIdentityRead,
        StopFault::StartInterfaceBeforePublish,
        StopFault::StartInterfacePublishAck,
    ]
    .into_iter()
    .enumerate()
    {
        let fixture = Fixture::new_worker_modules().unwrap();
        let mut actor = CompositeBackend::new(
            RuntimeSlot::Latest,
            SingleStopped,
            fixture.worker_factory().unwrap(),
        )
        .unwrap();
        let scope = SessionScope {
            runtime: RuntimeSlot::Latest,
            runtime_generation: 2,
            session_id: format!(
                "{:08x}-0000-4000-8000-{:012x}",
                0x7ef40203 + case,
                std::process::id()
            ),
            connection_generation: 1,
        };
        let before = table().unwrap();
        STOP_FAULT.with(|slot| slot.set(Some(fault)));
        let started = actor.redundant(Command::Start {
            scope: scope.clone(),
            primary: Member {
                slot: Slot::A,
                lease_id: "22222222-2222-4222-8222-222222222222".into(),
                configuration: TunnelConfiguration::new("[Interface]\nPrivateKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\nAddress = 10.7.0.2/32\n[Peer]\nPublicKey = AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=\nAllowedIPs = 198.51.100.0/24\nEndpoint = 192.0.2.1:51820\n".into()),
                probe: RedundantHealthProbe {
                    kind: HealthProbeKind::DnsA,
                    target_ipv4: "198.51.100.53".parse().unwrap(),
                    query_name: "example.com".into(),
                    timeout_ms: 2000,
                },
            },
            role_generation: 1,
            membership_generation: 1,
            warm_stop_v1: true,
            options: DesktopTunnelOptions::default(),
        });
        assert!(started.is_err(), "Start ignored {fault:?}");
        assert!(STOP_FAULT.with(|slot| slot.take().is_none()), "{fault:?}");
        assert!(FAIL_STOP_ADAPTER_READ.with(|slot| slot.take().is_none()));
        let inspect = || {
            MemberFiles::new()
                .unwrap()
                .transaction(|files| {
                    Ok((
                        files.read(PrivateFile::Worker)?.unwrap(),
                        files.read(PrivateFile::Index)?.unwrap(),
                        files.read(terminal_marker(&scope))?,
                    ))
                })
                .unwrap()
        };
        let (worker, _, _) = inspect();
        let record: super::member_worker::Record = serde_json::from_slice(&worker).unwrap();
        assert_eq!(record.scope, scope);
        assert!(record.process.is_some() && record.network.read_view().unwrap().is_empty());
        let already_absent = record.verify_device_absent().is_ok();
        let stop = || Command::Stop {
            scope: scope.clone(),
        };
        let stopped = actor.redundant(stop());
        let (worker, index, marker) = inspect();
        let record: super::member_worker::Record = serde_json::from_slice(&worker).unwrap();
        let after = table().unwrap();
        assert!(
            before
                .iter()
                .all(|row| after.iter().any(|other| other.identity == row.identity)),
            "{fault:?} changed an unrelated adapter"
        );
        if let Err(error) = stopped {
            failures.push((
                fault,
                already_absent,
                error,
                record.interface,
                record.stopped,
            ));
            continue;
        }
        let stopped = stopped.unwrap();
        assert_eq!(stopped.session.phase, SessionPhase::Stopped);
        assert!(!stopped.cleanup_pending);
        assert_eq!(actor.redundant(stop()).unwrap(), stopped);
        assert!(record.stopped && marker.is_some());
        assert_eq!(
            record.interface.is_some(),
            fault == StopFault::StartInterfacePublishAck
        );
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&index).unwrap()["active"],
            serde_json::Value::Null,
        );
        assert!(super::member_worker::absent(record.requested_guid, record.interface).unwrap());
        record.verify_device_absent().unwrap();
    }
    assert!(failures.is_empty(), "repeated Stop failed: {failures:?}");
}

// Run in the SYSTEM factory harness after the legacy A/B/C child exits. The
// full Stop latency requirement follows the factory shipped by run_engine_mode.
pub(in crate::windows) fn check_hot_pair_stop_budget() {
    use super::member_files::{MemberFiles, PrivateFile, SessionFileIo};
    use super::member_session::prepare_worker_for_slot;

    let fixture = Fixture::new_worker_modules().expect("signed private worker runtime fixture");
    let mut actor = CompositeBackend::new(
        RuntimeSlot::Latest,
        SingleStopped,
        fixture.worker_factory().unwrap(),
    )
    .unwrap();
    let scope = SessionScope {
        runtime: RuntimeSlot::Latest,
        runtime_generation: 2,
        session_id: format!("7ef40208-0000-4000-8000-{:012x}", std::process::id()),
        connection_generation: 1,
    };
    let primary = Member {
        slot: Slot::A,
        lease_id: "22222222-2222-4222-8222-222222222222".into(),
        configuration: TunnelConfiguration::new("[Interface]\nPrivateKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\nAddress = 10.7.0.2/32\n[Peer]\nPublicKey = AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=\nAllowedIPs = 198.51.100.0/24\nEndpoint = 192.0.2.1:51820\n".into()),
        probe: RedundantHealthProbe {
            kind: HealthProbeKind::DnsA,
            target_ipv4: "198.51.100.53".parse().unwrap(),
            query_name: "example.com".into(),
            timeout_ms: 2000,
        },
    };
    let standby = Member {
        slot: Slot::B,
        lease_id: "33333333-3333-4333-8333-333333333333".into(),
        configuration: TunnelConfiguration::new(
            primary
                .configuration
                .expose()
                .replace(
                    "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
                    "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=",
                )
                .replace(
                    "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=",
                    "BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ=",
                )
                .replace("192.0.2.1:51820", "192.0.2.2:51820"),
        ),
        probe: primary.probe.clone(),
    };
    let started = actor
        .redundant(Command::Start {
            scope: scope.clone(),
            primary,
            role_generation: 1,
            membership_generation: 1,
            warm_stop_v1: true,
            options: DesktopTunnelOptions::default(),
        })
        .expect("actual worker Start A");
    assert_eq!(started.session.phase, SessionPhase::Running);
    let attached = actor.redundant(Command::Attach {
        scope: scope.clone(),
        member: standby,
        expected_revision: started.session.local_revision,
        expected_network_epoch: started.session.network_epoch,
        expected_membership_generation: started.session.membership_generation,
        membership_generation: 2,
    });
    let (_, worker) = observe_worker(None).expect("original worker process");
    let state = super::member_carrier_factory_test_os::state().unwrap();
    let record: super::member_worker::Record = serde_json::from_slice(
        &std::fs::read(state.join("nelomai-redundant-worker.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(record.scope, scope);
    let interface = record.interface.expect("original worker MIB identity");
    assert!(!super::member_worker::absent(record.requested_guid, Some(interface)).unwrap());
    assert!(prepare_worker_for_slot(RuntimeSlot::Stable).is_err());

    let stop = || Command::Stop {
        scope: scope.clone(),
    };
    let stop_at = Instant::now();
    let stopped = actor.redundant(stop());
    let elapsed = stop_at.elapsed();
    eprintln!(
        "actual worker A+B full Stop elapsed_ms={}",
        elapsed.as_millis()
    );
    let attached = attached.expect("actual worker Attach B");
    assert_eq!(attached.session.phase, SessionPhase::Running);
    assert_eq!(attached.session.installed, [true; 2]);
    let stopped = stopped.expect("actual worker Stop A+B");
    assert_eq!(stopped.session.phase, SessionPhase::Stopped);
    assert!(!stopped.cleanup_pending);
    assert_eq!(
        unsafe { WaitForSingleObject(worker.as_raw_handle(), 0) },
        WAIT_OBJECT_0
    );
    assert!(super::member_worker::absent(record.requested_guid, Some(interface)).unwrap());
    assert_eq!(actor.redundant(stop()).unwrap(), stopped);
    assert!(
        elapsed <= Duration::from_secs(5),
        "actual worker A+B full Stop exceeded five seconds: {elapsed:?}"
    );

    drop(actor);
    let read = || {
        MemberFiles::new()
            .unwrap()
            .transaction(|files| {
                Ok((
                    files.read(PrivateFile::Worker)?,
                    files.read(PrivateFile::Index)?,
                    files.read(terminal_marker(&scope))?,
                ))
            })
            .unwrap()
    };
    let (terminal, index, marker) = read();
    assert!(terminal.is_some() && marker.is_some());
    prepare_worker_for_slot(RuntimeSlot::Latest).unwrap();
    assert_eq!(read(), (terminal, index.clone(), marker.clone()));
    prepare_worker_for_slot(RuntimeSlot::Stable).unwrap();
    prepare_worker_for_slot(RuntimeSlot::Stable).unwrap();
    assert_eq!(read(), (None, index, marker));
}

#[test]
#[ignore = "requires elevated Windows and a private signed worker runtime fixture"]
fn cold_recovery_retires_interrupted_pre_adapter_rejection() {
    use super::member_files::{MemberFiles, PrivateFile, SessionFileIo};
    use crate::member_actor::PairFactory;
    use serde_json::{json, Value};

    // Real, exited process identities stand in for the creator and rejecting
    // worker. The retained Start rejection itself is covered by round 6.
    let exited = || {
        let mut child = std::process::Command::new("cmd.exe")
            .args(["/D", "/C", "exit 0"])
            .spawn()
            .unwrap();
        assert!(child.wait().unwrap().success());
        let mut times = [FILETIME::default(); 4];
        assert_ne!(
            unsafe {
                GetProcessTimes(
                    child.as_raw_handle(),
                    &mut times[0],
                    &mut times[1],
                    &mut times[2],
                    &mut times[3],
                )
            },
            0
        );
        json!({"pid": child.id(), "creation_time":
            (u64::from(times[0].dwHighDateTime) << 32) | u64::from(times[0].dwLowDateTime)})
    };
    let creator = exited();
    let worker = exited();
    let mut failures = Vec::new();
    for legacy_pending in [false, true] {
        let fixture = Fixture::new_worker_modules().unwrap();
        let scope = SessionScope {
            runtime: RuntimeSlot::Latest,
            runtime_generation: 2,
            session_id: format!("7ef40202-0000-4000-8000-{:012x}", std::process::id()),
            connection_generation: 1 + u64::from(legacy_pending),
        };
        let start = Command::Start {
            scope: scope.clone(),
            primary: Member {
                slot: Slot::A,
                lease_id: "22222222-2222-4222-8222-222222222222".into(),
                configuration: TunnelConfiguration::new(
                    "[Interface]\nAddress = 10.7.0.2/32".into(),
                ),
                probe: RedundantHealthProbe {
                    kind: HealthProbeKind::DnsA,
                    target_ipv4: "198.51.100.53".parse().unwrap(),
                    query_name: "example.com".into(),
                    timeout_ms: 2000,
                },
            },
            role_generation: 1,
            membership_generation: 1,
            warm_stop_v1: true,
            options: DesktopTunnelOptions::default(),
        };
        {
            let mut factory = fixture.worker_factory().unwrap();
            let mut pair = None;
            factory
                .prepare_retained_into(&mut pair, scope.runtime, &start, 0)
                .unwrap();
            let stopping = pair
                .unwrap()
                .execute(
                    Command::PrepareStop {
                        scope: scope.clone(),
                    },
                    0,
                )
                .unwrap();
            assert_eq!(stopping.session.phase, SessionPhase::Stopping);
        }
        let observe = || {
            MemberFiles::new()
                .unwrap()
                .transaction(|f| {
                    Ok((
                        f.read(PrivateFile::Worker)?.unwrap(),
                        f.read(PrivateFile::Index)?.unwrap(),
                        f.read(terminal_marker(&scope))?,
                    ))
                })
                .unwrap()
        };
        let replace = |before: &[u8], record: Value| {
            let record: super::member_worker::Record = serde_json::from_value(record).unwrap();
            let bytes = serde_json::to_vec(&record).unwrap();
            MemberFiles::new()
                .unwrap()
                .transaction(|f| f.compare_exchange(PrivateFile::Worker, Some(before), &bytes))
                .unwrap();
            bytes
        };
        let (mut prior, active_index, marker) = observe();
        assert_eq!(
            serde_json::from_slice::<Value>(&active_index).unwrap()["active"]["scope"],
            json!(scope)
        );
        assert!(marker.is_none());
        let mut closing: Value = serde_json::from_slice(&prior).unwrap();
        assert_eq!(closing["stopped"], false);
        closing["closing"] = true.into();
        closing["creator"] = creator.clone();
        closing["process"] = worker.clone();
        closing["start_rejected_before_adapter"] = worker.clone();
        if legacy_pending {
            closing["network"]["stopping"] = true.into();
            closing["network"]["pending"] = json!({"target": [], "active": null});
            // Neighbouring checkpoints still carry an obligation or a role.
            let route = json!({"destination":"198.51.100.7/32",
                "scope":{"WindowsInterface":7},"interface":7,"gateway":null,"metric":17});
            let entry = json!({"original":null,"current":{"Route":route}});
            for (pointer, value) in [
                ("/network/stopping", json!(false)),
                ("/network/owned", json!([entry.clone()])),
                ("/network/active", json!("A")),
                (
                    "/network/route_intents",
                    json!([{"before":route,"after":null}]),
                ),
                ("/network/pending/target", json!([entry])),
                ("/network/pending/active", json!("B")),
                ("/network/pending/windows_deletes_journaled", json!(true)),
            ] {
                let mut invalid = closing.clone();
                let (parent, field) = pointer.rsplit_once('/').unwrap();
                invalid.pointer_mut(parent).unwrap()[field] = value;
                prior = replace(&prior, invalid);
                let result = fixture.worker_factory().unwrap().recover(scope.runtime);
                assert!(result.is_err(), "accepted {pointer}");
                assert_eq!(
                    observe(),
                    (prior.clone(), active_index.clone(), None),
                    "{pointer}"
                );
            }
        }
        replace(&prior, closing.clone());
        if legacy_pending {
            closing["network"]["pending"] = Value::Null;
            let normalized: super::member_worker::Record = serde_json::from_value(closing).unwrap();
            let normalized_bytes = serde_json::to_vec(&normalized).unwrap();
            fixture.lose_ack(PrivateFile::Worker, false);
            let result = fixture.worker_factory().unwrap().recover(scope.runtime);
            result.expect_err("cold recovery accepted an unacknowledged normalization");
            fixture.verify_files().expect("normalization CAS reached");
            assert_eq!(
                observe(),
                (normalized_bytes, active_index.clone(), None),
                "unacknowledged normalization changed the recovery disposition"
            );
        }
        if let Err(error) = fixture.worker_factory().unwrap().recover(scope.runtime) {
            let (bytes, index, marker) = observe();
            let checkpoint: Value = serde_json::from_slice(&bytes).unwrap();
            eprintln!(
                "cold rejection fixture root={:?} legacy_pending={legacy_pending} scope={}",
                fixture.original_root(),
                json!(scope)
            );
            assert_eq!(index, active_index);
            assert!(marker.is_none());
            failures.push(format!(
                "legacy_pending={legacy_pending}, {error:?}, persisted network={}",
                checkpoint["network"]
            ));
            continue;
        }
        let completed = observe();
        assert_eq!(
            serde_json::from_slice::<Value>(&completed.1).unwrap()["active"],
            Value::Null
        );
        assert!(completed.2.is_some());
        fixture
            .worker_factory()
            .unwrap()
            .recover(scope.runtime)
            .expect("repeat cold recovery");
        assert_eq!(
            observe(),
            completed,
            "completed disposition changed on retry"
        );
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
