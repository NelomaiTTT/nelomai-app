use super::*;
use std::io::{Read, Write};
use std::net::{TcpStream, UdpSocket};
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(2);

fn tcp(peer: SocketAddr) -> io::Result<TcpStream> {
    let stream = TcpStream::connect_timeout(&peer, TIMEOUT)?;
    stream.set_read_timeout(Some(TIMEOUT))?;
    stream.set_write_timeout(Some(TIMEOUT))?;
    Ok(stream)
}

fn udp(peer: SocketAddr) -> io::Result<UdpSocket> {
    let socket = UdpSocket::bind(if peer.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    })?;
    socket.connect(peer)?;
    socket.set_read_timeout(Some(TIMEOUT))?;
    Ok(socket)
}

fn tcp_echo(stream: &mut TcpStream, message: &[u8]) -> io::Result<()> {
    stream.write_all(message)?;
    let mut echoed = vec![0; message.len()];
    stream.read_exact(&mut echoed)?;
    assert_eq!(echoed, message);
    Ok(())
}

fn udp_echo(socket: &UdpSocket, message: &[u8]) -> io::Result<()> {
    socket.send(message)?;
    let mut echoed = [0; 128];
    let length = socket.recv(&mut echoed)?;
    assert_eq!(&echoed[..length], message);
    Ok(())
}

struct Cleanup;
impl Drop for Cleanup {
    fn drop(&mut self) {
        let _ = release();
    }
}

#[test]
#[ignore = "requires an isolated Windows guest and a dedicated TCP/UDP echo endpoint"]
fn wfp_native_acceptance() {
    let mode = std::env::var("NELOMAI_WFP_TEST_MODE").expect("explicit Windows guest test mode");
    if mode == "cleanup" {
        assert_eq!(release().unwrap(), KillSwitchState::Off);
        return;
    }
    let sink: IpAddr = std::env::var("NELOMAI_WFP_TEST_SINK")
        .expect("dedicated isolated-lab echo endpoint")
        .parse()
        .unwrap();
    let tcp_peer = SocketAddr::new(sink, 41677);
    let udp_peer = SocketAddr::new(sink, 41678);
    let recovery_peer = SocketAddr::new(sink, 41679);
    if mode == "retained" {
        assert_eq!(status().unwrap(), KillSwitchState::Enforced);
        let image = std::env::current_exe().unwrap();
        assert!(retained_peer_policy(recovery_peer, Some(&image))
            .unwrap()
            .is_some());
        assert!(retained_peer_policy(udp_peer, Some(&image))
            .unwrap()
            .is_none());
        assert!(tcp(tcp_peer).is_err());
        assert!(udp_echo(&udp(udp_peer).unwrap(), b"forbidden-retained").is_err());
        udp_echo(&udp(recovery_peer).unwrap(), b"retained-recovery").unwrap();
        return;
    }
    assert_eq!(status().unwrap(), KillSwitchState::Off);
    let mut established_tcp = tcp(tcp_peer).expect("working physical TCP baseline");
    let established_udp = udp(udp_peer).expect("working physical UDP baseline");
    tcp_echo(&mut established_tcp, b"baseline-tcp").unwrap();
    udp_echo(&established_udp, b"baseline-udp").unwrap();
    if mode == "off" {
        return;
    }
    assert!(matches!(
        mode.as_str(),
        "cycle" | "leave" | "live" | "stopped-release" | "automatic-lan"
    ));
    let image = std::env::current_exe().unwrap();
    let images = Images {
        control: [image.clone(), image.clone()],
        engine: image.clone(),
        wireguard_driver: None,
    };
    let cleanup = Cleanup;
    let live_link = (mode == "live").then(|| {
        use windows_sys::Win32::NetworkManagement::IpHelper::{
            GetIfEntry2, IF_TYPE_SOFTWARE_LOOPBACK, MIB_IF_ROW2,
        };
        assert_eq!(std::env::var("COMPUTERNAME").as_deref(), Ok("NELOMAI033"));
        let mut row = MIB_IF_ROW2 {
            InterfaceIndex: 1,
            ..Default::default()
        };
        assert_eq!(unsafe { GetIfEntry2(&mut row) }, NO_ERROR);
        assert_eq!(row.Type, IF_TYPE_SOFTWARE_LOOPBACK);
        Link {
            luid: unsafe { row.InterfaceLuid.Value },
            index: row.InterfaceIndex,
        }
    });
    replace(
        &images,
        live_link,
        &[],
        &[recovery_peer],
        Some(&image),
        true,
        None,
    )
    .expect("native WFP arm");
    assert_eq!(status().unwrap(), KillSwitchState::Enforced);
    assert!(retained_peer_policy(recovery_peer, Some(&image))
        .unwrap()
        .is_some());
    assert!(retained_peer_policy(udp_peer, Some(&image))
        .unwrap()
        .is_none());
    assert!(retained_peer_policy(recovery_peer, None).unwrap().is_none());
    if mode == "leave" {
        std::mem::forget(cleanup);
        return;
    }

    assert!(tcp(tcp_peer).is_err(), "new direct TCP must be blocked");
    assert!(tcp_echo(&mut established_tcp, b"forbidden-established-tcp").is_err());
    assert!(udp_echo(&established_udp, b"forbidden-established-udp").is_err());
    assert!(udp_echo(&udp(udp_peer).unwrap(), b"forbidden-new-udp").is_err());
    udp_echo(&udp(recovery_peer).unwrap(), b"armed-recovery").unwrap();

    if mode == "automatic-lan" {
        let interface = crate::split_bypasses::live_lan_scopes()
            .unwrap()
            .into_iter()
            .find(|scope| scope.prefix.contains(&sink))
            .expect("the isolated echo fixture must be on a verified local subnet");
        let scope = LanScope {
            prefix: sink.into(),
            ..interface
        };
        let explicit = "2001:db8:40::1/128".parse().unwrap();
        let previous = retained_peer_policy(recovery_peer, Some(&image))
            .unwrap()
            .unwrap();
        let replace_lan = |scope| {
            replace_scoped(
                &images,
                None,
                &Bypasses {
                    explicit: vec![explicit],
                    lan: vec![scope],
                    automatic_lan: true,
                },
                &[recovery_peer],
                Some(&image),
                false,
                Some(previous),
            )
        };
        assert!(replace_lan(LanScope {
            index: scope.index + 1,
            ..scope
        })
        .is_err());
        assert!(tcp(tcp_peer).is_err());
        assert!(replace_lan(LanScope {
            compartment: scope.compartment + 1,
            ..scope
        })
        .is_err());
        assert!(tcp(tcp_peer).is_err());
        replace_lan(scope).unwrap();
        tcp_echo(&mut tcp(tcp_peer).unwrap(), b"verified-lan").unwrap();

        let discovery =
            revalidate_automatic_lan(|| Err(io::Error::other("fixture LAN census failed")));
        assert!(discovery.is_err());
        assert_eq!(status().unwrap(), KillSwitchState::Enforced);
        assert!(
            tcp(tcp_peer).is_err(),
            "failed census removed the LAN permit"
        );
        assert_eq!(
            retained_peer_policy(recovery_peer, Some(&image)).unwrap(),
            Some(previous)
        );
        udp_echo(&udp(recovery_peer).unwrap(), b"retained-recovery").unwrap();
        Engine::open()
            .unwrap()
            .transaction(FWPM_TXN_READ_ONLY, |engine| {
                let generation = engine.read_sublayer()?.ok_or_else(unconfirmed)?;
                assert_eq!(generation.automatic_lan, Some(true));
                let mut explicit_rows = 0;
                engine.inspect_priorities(generation, |rule, index| {
                    let layer = layer_for_filter(rule, index).unwrap();
                    match filter_role(rule, layer, index < LAYERS.len() as u32).unwrap() {
                        FilterRole::Split(prefix) if prefix == explicit => explicit_rows += 1,
                        FilterRole::Lan(..) => {
                            panic!("a stale LAN permit survived the failed census")
                        }
                        _ => (),
                    }
                })?;
                assert_eq!(explicit_rows, 4);
                Ok(())
            })
            .unwrap();

        revalidate_automatic_lan(|| Ok(vec![scope])).unwrap();
        tcp_echo(&mut tcp(tcp_peer).unwrap(), b"reverified-lan").unwrap();
        return;
    }

    if mode == "stopped-release" {
        let _custody = super::super::member_carrier_factory_test_os::Fixture::new().unwrap();
        assert_eq!(
            super::super::service::release_stopped_killswitch().unwrap(),
            KillSwitchState::Off
        );
        tcp_echo(&mut tcp(tcp_peer).unwrap(), b"stopped-release-tcp").unwrap();
        udp_echo(&udp(udp_peer).unwrap(), b"stopped-release-udp").unwrap();
        return;
    }

    if let Some(link) = live_link {
        let recovery_policy = retained_peer_policy(recovery_peer, Some(&image))
            .unwrap()
            .unwrap();
        let desired = [sink.into()];
        let mut receipt = None;
        assert!(stage_live_bypasses(
            Link {
                index: link.index + 1,
                ..link
            },
            &desired,
            &mut receipt
        )
        .is_err());
        assert!(receipt.is_none());
        stage_live_bypasses(link, &desired, &mut receipt).unwrap();
        assert_eq!(receipt.as_ref().unwrap().previous, Bypasses::default());
        assert!(!receipt.as_ref().unwrap().write_attempted);
        assert!(
            tcp(tcp_peer).is_err(),
            "preflight does not open a new exception"
        );
        set_live_bypasses(link, &desired, receipt.as_mut().unwrap()).unwrap();
        assert!(receipt.as_ref().unwrap().write_attempted);
        assert_eq!(
            retained_peer_policy(recovery_peer, Some(&image)).unwrap(),
            Some(recovery_policy)
        );
        assert!(replace(
            &images,
            Some(link),
            &desired,
            &[udp_peer],
            Some(&image),
            false,
            Some(recovery_policy),
        )
        .is_err());
        replace(
            &images,
            Some(link),
            &desired,
            &[recovery_peer],
            Some(&image),
            false,
            Some(recovery_policy),
        )
        .unwrap();
        assert_eq!(
            retained_peer_policy(recovery_peer, Some(&image)).unwrap(),
            Some(recovery_policy)
        );
        tcp_echo(&mut tcp(tcp_peer).unwrap(), b"live-split-allowed").unwrap();
        let mut receipt = None;
        stage_live_bypasses(link, &[], &mut receipt).unwrap();
        assert_eq!(
            receipt.as_ref().unwrap().previous,
            Bypasses::explicit(&desired)
        );
        assert!(receipt.as_ref().unwrap().write_attempted);
        assert!(tcp(tcp_peer).is_err(), "revocation applies during staging");
        stage_live_bypasses(link, &[], &mut receipt).unwrap();
        assert_eq!(
            receipt.as_ref().unwrap().previous,
            Bypasses::explicit(&desired)
        );
        set_live_bypasses(link, &[], receipt.as_mut().unwrap()).unwrap();
        udp_echo(
            &udp(recovery_peer).unwrap(),
            b"live-split-retained-recovery",
        )
        .unwrap();
        assert_eq!(release().unwrap(), KillSwitchState::Off);
        assert!(retained_peer_policy(recovery_peer, Some(&image))
            .unwrap()
            .is_none());
        tcp_echo(&mut tcp(tcp_peer).unwrap(), b"release-tcp").unwrap();
        assert!(replace(
            &images,
            Some(link),
            &desired,
            &[recovery_peer],
            Some(&image),
            false,
            Some(recovery_policy),
        )
        .is_err());
        replace(
            &images,
            Some(link),
            &[],
            &[recovery_peer],
            Some(&image),
            true,
            None,
        )
        .unwrap();
        assert_ne!(
            retained_peer_policy(recovery_peer, Some(&image)).unwrap(),
            Some(recovery_policy)
        );
        assert_eq!(release().unwrap(), KillSwitchState::Off);
        return;
    }

    assert_eq!(
        update_bypasses(&[sink.into()]).unwrap(),
        KillSwitchState::Enforced
    );
    tcp_echo(&mut tcp(tcp_peer).unwrap(), b"split-allowed-tcp").unwrap();
    udp_echo(&udp(udp_peer).unwrap(), b"split-allowed-udp").unwrap();
    assert_eq!(update_bypasses(&[]).unwrap(), KillSwitchState::Enforced);
    assert!(tcp(tcp_peer).is_err());
    assert!(udp_echo(&udp(udp_peer).unwrap(), b"forbidden-after-split").is_err());
    udp_echo(&udp(recovery_peer).unwrap(), b"split-retained-recovery").unwrap();

    // Simulate a partially removed policy without touching the base blocks.
    let permit = filter_key(LAYERS.len() as u32);
    Engine::open()
        .unwrap()
        .transaction(0, |engine| {
            check(unsafe { FwpmFilterDeleteByKey0(engine.0, &permit) })
        })
        .unwrap();
    assert_eq!(status().unwrap(), KillSwitchState::Enforced);
    assert!(tcp(tcp_peer).is_err());
    assert_eq!(release().unwrap(), KillSwitchState::Off);
    assert_eq!(release().unwrap(), KillSwitchState::Off);
    tcp_echo(&mut tcp(tcp_peer).unwrap(), b"release-tcp").unwrap();
    udp_echo(&udp(udp_peer).unwrap(), b"release-udp").unwrap();
}
