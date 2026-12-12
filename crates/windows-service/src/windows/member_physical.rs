//! Read-only IPHelper discovery used by the native pair factory.

use super::member_routes::{decode_address, decode_prefix, decode_row};
use crate::{
    member_physical::{
        ConnectedLanPath, Family, InterfaceIdentity, InterfaceRecord, PhysicalProof, PhysicalRoute,
        PhysicalSnapshot,
    },
    member_routes::{Row, MAX_TABLE_ROWS},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    io, ptr,
};
use windows_sys::Win32::{
    Foundation::{ERROR_NOT_FOUND, NO_ERROR},
    NetworkManagement::{
        IpHelper::{
            FreeMibTable, GetIfEntry2, GetIpForwardTable2, GetIpInterfaceEntry,
            GetUnicastIpAddressTable, MIB_IF_ROW2, MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2,
            MIB_IPINTERFACE_ROW, MIB_UNICASTIPADDRESS_ROW, MIB_UNICASTIPADDRESS_TABLE,
        },
        Ndis::NET_LUID_LH,
    },
    Networking::WinSock::{
        IpDadStateDeprecated, IpDadStatePreferred, ADDRESS_FAMILY, AF_INET, AF_INET6, AF_UNSPEC,
    },
};

/// The owned list comes from the member owner, not discovery/name adoption.
/// Reads both families even when the caller currently needs only an IPv4 host.
/// IPHelper has no atomic route+interface snapshot; races observed during this
/// capture fail closed. Callers still need fresh verification before mutation.
pub(crate) fn capture(owned: &[InterfaceIdentity]) -> io::Result<PhysicalSnapshot> {
    capture_rows(owned, full_route_table()?)
}

pub(super) fn connected_lan_prefixes(snapshot: &PhysicalSnapshot) -> io::Result<Vec<ipnet::IpNet>> {
    Ok(snapshot.connected_lan_prefixes(&assigned_lan_prefixes(snapshot)?))
}

/// Firewall projection requires a full, current route census. Bind each result
/// to the actual outgoing interface, including for overlapping IPv6 zones.
pub(crate) fn connected_lan_paths(
    snapshot: &PhysicalSnapshot,
) -> io::Result<Vec<ConnectedLanPath>> {
    let paths = snapshot
        .connected_lan_paths(&assigned_lan_prefixes(snapshot)?)
        .map_err(io::Error::other)?;
    let mut verified = BTreeSet::new();
    for path in &paths {
        let interface = path.interface;
        if verified.insert(interface.index) && read_identity(interface.index)? != interface {
            return Err(invalid());
        }
    }
    Ok(paths)
}

fn assigned_lan_prefixes(
    snapshot: &PhysicalSnapshot,
) -> io::Result<BTreeSet<(u32, u64, ipnet::IpNet)>> {
    let mut raw = ptr::null_mut::<MIB_UNICASTIPADDRESS_TABLE>();
    let code = unsafe { GetUnicastIpAddressTable(AF_UNSPEC, &mut raw) };
    let _memory = TableMemory(raw.cast());
    if code == ERROR_NOT_FOUND {
        return Ok(BTreeSet::new());
    }
    status(code)?;
    if raw.is_null() {
        return Err(invalid());
    }
    let count = unsafe { ptr::addr_of!((*raw).NumEntries).read() } as usize;
    if count > MAX_TABLE_ROWS {
        return Err(invalid());
    }
    if count == 0 {
        return Ok(BTreeSet::new());
    }
    let first = unsafe { ptr::addr_of!((*raw).Table).cast::<MIB_UNICASTIPADDRESS_ROW>() };
    let rows = unsafe { std::slice::from_raw_parts(first, count) };
    let mut assigned = BTreeSet::new();
    for row in rows {
        let family = match unsafe { row.Address.si_family } {
            AF_INET => Family::V4,
            AF_INET6 => Family::V6,
            _ => continue,
        };
        let index = row.InterfaceIndex;
        let luid = unsafe { row.InterfaceLuid.Value };
        let Some(proof) = snapshot.proofs().get(&(family, index)) else {
            continue;
        };
        if luid != proof.identity.luid {
            return Err(invalid());
        }
        if row.ValidLifetime == 0
            || (row.DadState != IpDadStatePreferred && row.DadState != IpDadStateDeprecated)
            || row.OnLinkPrefixLength == 0
        {
            continue;
        }
        let address = decode_address(&row.Address, index)?;
        if address.is_unspecified() || address.is_loopback() || address.is_multicast() {
            continue;
        }
        let prefix = ipnet::IpNet::new(address, row.OnLinkPrefixLength).map_err(|_| invalid())?;
        assigned.insert((index, luid, prefix.trunc()));
    }
    Ok(assigned)
}

/// Only the outer planning census can certify that its failed first query
/// preceded every FIB observation. A nested identity check cannot do so.
pub(crate) fn capture_for_plan(owned: &[InterfaceIdentity]) -> io::Result<PhysicalSnapshot> {
    capture_rows(owned, read_route_table(Some(owned))?)
}

fn capture_rows(owned: &[InterfaceIdentity], rows: Vec<Row>) -> io::Result<PhysicalSnapshot> {
    let mut keys = BTreeMap::new();
    for row in &rows {
        let key = (
            Family::of(row.route.destination.addr()),
            row.route.interface,
        );
        if row.route.interface == 0
            || row.luid == 0
            || keys
                .insert(key, row.luid)
                .is_some_and(|old| old != row.luid)
        {
            return Err(invalid());
        }
    }
    let mut interfaces = Vec::with_capacity(keys.len());
    for ((family, index), luid) in keys {
        interfaces.push(read_interface(family, index, luid)?);
    }
    PhysicalSnapshot::new(rows, interfaces, owned).map_err(io::Error::other)
}

/// Route tables only, from both families. No NIC inventory or path selection.
/// Keep duplicate/competing rows; table order is not an ownership fact.
pub(crate) fn full_route_table() -> io::Result<Vec<Row>> {
    #[cfg(test)]
    if super::member_worker_factory_native_tests::take_stop_fault(
        super::member_worker_factory_native_tests::StopFault::UnjournaledFullTableRead,
    ) {
        return Err(io::Error::other(
            "unexpected full FIB read outside planning",
        ));
    }
    read_route_table(None)
}

pub(super) fn ipv4_route_prefixes(
    observe: impl FnMut(&MIB_IPFORWARD_ROW2),
) -> io::Result<Vec<ipnet::Ipv4Net>> {
    Ok(read_family(Family::V4, false, &[], observe)?
        .into_iter()
        .filter_map(|row| match row.route.destination {
            ipnet::IpNet::V4(network) => Some(network),
            ipnet::IpNet::V6(_) => None,
        })
        .collect())
}

fn read_route_table(planning_tunnel: Option<&[InterfaceIdentity]>) -> io::Result<Vec<Row>> {
    let skip_tunnel = planning_tunnel.unwrap_or_default();
    let mut rows = read_family(Family::V4, planning_tunnel.is_some(), skip_tunnel, |_| {})?;
    #[cfg(test)]
    if planning_tunnel.is_some() {
        super::member_worker_factory_native_tests::observed_planning_ipv4(&rows);
    }
    rows.extend(read_family(Family::V6, false, skip_tunnel, |_| {})?);
    rows.sort_by_key(|r| {
        (
            (r.route.destination, r.route.interface),
            r.route.gateway,
            r.route.metric,
            r.luid,
        )
    });
    Ok(rows)
}

/// Re-enumerates both families and interface evidence on EVERY invocation.
/// Exact Row metadata must survive; no equivalence/adoption by interface index,
/// alias, next-hop or metric, and no route/interface/DNS writes of any kind.
pub(crate) fn verify(expected: &PhysicalRoute, owned: &[InterfaceIdentity]) -> io::Result<()> {
    capture(owned)?.verify(expected).map_err(io::Error::other)
}

/// Worker path revalidation runs outside the planning census's route journal.
/// Query just this native key and its interface, including the family metric.
pub(crate) fn read_worker_path(
    expected: &PhysicalRoute,
    owned: &[InterfaceIdentity],
) -> io::Result<Row> {
    let row = super::member_routes::read_retained(&expected.row)?;
    #[cfg(test)]
    super::member_worker_factory_native_tests::observed_retained_path(&row);
    if row.luid != expected.proof.identity.luid || !expected.same_native_key(&row.route) {
        return Err(invalid());
    }
    // Reuse the physical-interface classification and family metric checks for
    // the observed row, including when its native metadata changed.
    let observed = PhysicalRoute {
        proof: expected.proof,
        row,
    };
    capture_rows(owned, vec![observed.row.clone()])?
        .verify(&observed)
        .map_err(io::Error::other)?;
    Ok(observed.row)
}

fn native_family(family: Family) -> ADDRESS_FAMILY {
    match family {
        Family::V4 => AF_INET,
        Family::V6 => AF_INET6,
    }
}
fn invalid() -> io::Error {
    io::Error::other("physical_discovery_invalid")
}
fn status(code: u32) -> io::Result<()> {
    if code == NO_ERROR {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code as i32))
    }
}

struct TableMemory(*mut std::ffi::c_void);
impl Drop for TableMemory {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { FreeMibTable(self.0) };
        }
    }
}
fn read_family(
    family: Family,
    first_planning_query: bool,
    skip_tunnel: &[InterfaceIdentity],
    observe: impl FnMut(&MIB_IPFORWARD_ROW2),
) -> io::Result<Vec<Row>> {
    let mut raw = ptr::null_mut();
    let mut query = || unsafe { GetIpForwardTable2(native_family(family), &mut raw) };
    #[cfg(test)]
    let mut query = || {
        use super::member_worker_factory_native_tests::{take_stop_fault, StopFault};
        if (first_planning_query && take_stop_fault(StopFault::PlanningFirstTableRead))
            || (family == Family::V6 && take_stop_fault(StopFault::PlanningIpv6TableRead))
        {
            windows_sys::Win32::Foundation::ERROR_NOT_ENOUGH_MEMORY
        } else {
            query()
        }
    };
    let code = query();
    let _memory = TableMemory(raw.cast());
    if code == ERROR_NOT_FOUND {
        return Ok(Vec::new());
    }
    status(code).map_err(|error| {
        if first_planning_query {
            io::Error::new(
                error.kind(),
                nelomai_client_tunnel::redundancy::network::WindowsRouteNotRead(error),
            )
        } else {
            error
        }
    })?;
    #[cfg(test)]
    super::member_carrier_factory_test_os::native_table_read(false)?;
    // Allocation belongs to IPHelper and remains live until decoding completes.
    unsafe { decode_table(raw, family, skip_tunnel, observe) }
}

/// Safety: non-null `raw` must point to an SDK table allocation valid for its
/// declared count (or a test-owned equivalent). Use raw field addresses to honor
/// SDK padding and avoid constructing a one-row reference for an empty table.
unsafe fn decode_table(
    raw: *const MIB_IPFORWARD_TABLE2,
    family: Family,
    skip_tunnel: &[InterfaceIdentity],
    mut observe: impl FnMut(&MIB_IPFORWARD_ROW2),
) -> io::Result<Vec<Row>> {
    if raw.is_null() {
        return Err(invalid());
    }
    let count = unsafe { ptr::addr_of!((*raw).NumEntries).read() } as usize;
    if count > MAX_TABLE_ROWS {
        return Err(invalid());
    }
    if count == 0 {
        return Ok(Vec::new());
    }
    let first = unsafe { ptr::addr_of!((*raw).Table).cast::<MIB_IPFORWARD_ROW2>() };
    let rows = unsafe { std::slice::from_raw_parts(first, count) };
    let mut result = Vec::with_capacity(count);
    for raw in rows {
        // The planning WAL covers physical routes. Leave Wintun prefixes,
        // gateways and metadata unobserved even if the next family fails.
        let luid = unsafe { raw.InterfaceLuid.Value };
        if let Some(tunnel) = skip_tunnel
            .iter()
            .find(|id| id.index == raw.InterfaceIndex || id.luid == luid)
        {
            if (raw.InterfaceIndex, luid) != (tunnel.index, tunnel.luid) {
                return Err(invalid());
            }
            continue;
        }
        let prefix = decode_prefix(raw)?;
        if Family::of(prefix.addr()) != family {
            return Err(invalid());
        }
        result.push(decode_row(raw, prefix)?);
        observe(raw);
    }
    Ok(result)
}

fn read_interface(family: Family, index: u32, luid: u64) -> io::Result<InterfaceRecord> {
    // Query by index, then compare LUID and GUID: never silently follow a LUID
    // to a different index or reuse an index that now belongs to another NIC.
    let mut before = MIB_IF_ROW2 {
        InterfaceIndex: index,
        ..Default::default()
    };
    status(unsafe { GetIfEntry2(&mut before) })?;
    let mut ip = MIB_IPINTERFACE_ROW {
        Family: native_family(family),
        InterfaceIndex: index,
        InterfaceLuid: NET_LUID_LH { Value: luid },
        ..Default::default()
    };
    status(unsafe { GetIpInterfaceEntry(&mut ip) })?;
    let record = decode_interface(&before, &ip, family, index, luid)?;
    let mut after = MIB_IF_ROW2 {
        InterfaceIndex: index,
        ..Default::default()
    };
    status(unsafe { GetIfEntry2(&mut after) })?;
    if decode_interface(&after, &ip, family, index, luid)? != record {
        return Err(invalid());
    }
    Ok(record)
}

/// Identity-only cleanup proof: losing/changing a default gateway or interface
/// metric does not revoke authority over an exact journal-owned bypass row.
/// No route selection, physical classification or mutation is performed here.
pub(crate) fn read_identity(index: u32) -> io::Result<InterfaceIdentity> {
    let identity = read_identity_sample(index)?;
    if read_identity_sample(index)? != identity {
        return Err(invalid());
    }
    Ok(identity)
}
pub(crate) fn read_identity_sample(index: u32) -> io::Result<InterfaceIdentity> {
    if index == 0 {
        return Err(invalid());
    }
    let mut row = MIB_IF_ROW2 {
        InterfaceIndex: index,
        ..Default::default()
    };
    let query = |row: &mut MIB_IF_ROW2| unsafe { GetIfEntry2(row) };
    #[cfg(test)]
    let query = |row: &mut MIB_IF_ROW2| {
        if super::member_worker_factory_native_tests::fail_stop_adapter_read(index) {
            windows_sys::Win32::Foundation::ERROR_NOT_ENOUGH_MEMORY
        } else {
            query(row)
        }
    };
    status(query(&mut row))?;
    let identity = decode_identity(&row)?;
    if identity.index != index {
        return Err(invalid());
    }
    Ok(identity)
}
pub(super) fn read_identity_by_luid(luid: u64, require_up: bool) -> io::Result<InterfaceIdentity> {
    let mut row = MIB_IF_ROW2::default();
    row.InterfaceLuid.Value = luid;
    status(unsafe { GetIfEntry2(&mut row) })?;
    worker_identity(&row, require_up)
}

fn worker_identity(row: &MIB_IF_ROW2, require_up: bool) -> io::Result<InterfaceIdentity> {
    use windows_sys::Win32::NetworkManagement::Ndis::NET_IF_OPER_STATUS_UP;
    let identity = decode_identity(row)?;
    if require_up && row.OperStatus != NET_IF_OPER_STATUS_UP {
        return Err(crate::member_diagnostic::context(
            "worker_link_down",
            io::ErrorKind::NotConnected.into(),
        ));
    }
    Ok(identity)
}
fn decode_identity(row: &MIB_IF_ROW2) -> io::Result<InterfaceIdentity> {
    let mut guid = [0; 16];
    guid[..4].copy_from_slice(&row.InterfaceGuid.data1.to_be_bytes());
    guid[4..6].copy_from_slice(&row.InterfaceGuid.data2.to_be_bytes());
    guid[6..8].copy_from_slice(&row.InterfaceGuid.data3.to_be_bytes());
    guid[8..].copy_from_slice(&row.InterfaceGuid.data4);
    let identity = InterfaceIdentity {
        index: row.InterfaceIndex,
        luid: unsafe { row.InterfaceLuid.Value },
        guid,
    };
    if identity.index == 0 || identity.luid == 0 || identity.guid == [0; 16] {
        return Err(invalid());
    }
    Ok(identity)
}

fn decode_interface(
    row: &MIB_IF_ROW2,
    ip: &MIB_IPINTERFACE_ROW,
    family: Family,
    index: u32,
    luid: u64,
) -> io::Result<InterfaceRecord> {
    if index == 0
        || luid == 0
        || row.InterfaceIndex != index
        || ip.InterfaceIndex != index
        || unsafe { row.InterfaceLuid.Value } != luid
        || unsafe { ip.InterfaceLuid.Value } != luid
        || ip.Family != native_family(family)
    {
        return Err(invalid());
    }
    let end = row.Alias.iter().position(|c| *c == 0).ok_or_else(invalid)?;
    let alias = String::from_utf16(&row.Alias[..end]).map_err(|_| invalid())?;
    let mut guid = [0; 16];
    guid[..4].copy_from_slice(&row.InterfaceGuid.data1.to_be_bytes());
    guid[4..6].copy_from_slice(&row.InterfaceGuid.data2.to_be_bytes());
    guid[6..8].copy_from_slice(&row.InterfaceGuid.data3.to_be_bytes());
    guid[8..].copy_from_slice(&row.InterfaceGuid.data4);
    if guid == [0; 16] {
        return Err(invalid());
    }
    Ok(InterfaceRecord {
        proof: PhysicalProof {
            identity: InterfaceIdentity { index, luid, guid },
            family,
            metric: ip.Metric,
        },
        alias,
        if_type: row.Type,
        tunnel_type: row.TunnelType,
        oper_status: row.OperStatus,
        // SDK layout: HardwareInterface is bit 0, Filter bit 1, EndPoint bit 7.
        // https://learn.microsoft.com/en-us/windows/win32/api/netioapi/ns-netioapi-mib_if_row2
        status_flags: row.InterfaceAndOperStatusFlags._bitfield,
    })
}

#[cfg(test)]
mod tests {
    use super::super::lan_watch::LanWatch;
    use super::*;
    use std::{
        net::{IpAddr, Ipv4Addr},
        thread,
        time::{Duration, Instant},
    };
    use windows_sys::{
        core::GUID,
        Win32::{
            NetworkManagement::IpHelper::{
                CreateIpForwardEntry2, DeleteIpForwardEntry2, GetBestRoute2, GetIpForwardEntry2,
                IP_ADDRESS_PREFIX,
            },
            Networking::WinSock::{
                IN6_ADDR, IN6_ADDR_0, IN_ADDR, IN_ADDR_0, MIB_IPPROTO_NETMGMT, SOCKADDR_IN,
                SOCKADDR_IN6, SOCKADDR_IN6_0, SOCKADDR_INET,
            },
        },
    };

    fn fixture_address(address: IpAddr, interface: InterfaceIdentity) -> SOCKADDR_INET {
        match address {
            IpAddr::V4(address) => SOCKADDR_INET {
                Ipv4: SOCKADDR_IN {
                    sin_family: AF_INET,
                    sin_addr: IN_ADDR {
                        S_un: IN_ADDR_0 {
                            S_addr: u32::from_ne_bytes(address.octets()),
                        },
                    },
                    ..Default::default()
                },
            },
            IpAddr::V6(address) => SOCKADDR_INET {
                Ipv6: SOCKADDR_IN6 {
                    sin6_family: AF_INET6,
                    sin6_addr: IN6_ADDR {
                        u: IN6_ADDR_0 {
                            Byte: address.octets(),
                        },
                    },
                    Anonymous: SOCKADDR_IN6_0 {
                        sin6_scope_id: if address.is_unicast_link_local() {
                            interface.index
                        } else {
                            0
                        },
                    },
                    ..Default::default()
                },
            },
        }
    }

    fn fixture_selected(destination: IpAddr, interface: InterfaceIdentity) -> Row {
        let luid = NET_LUID_LH {
            Value: interface.luid,
        };
        let address = fixture_address(destination, interface);
        let mut row = MIB_IPFORWARD_ROW2::default();
        let mut source = SOCKADDR_INET::default();
        status(unsafe {
            GetBestRoute2(
                &luid,
                interface.index,
                ptr::null(),
                &address,
                0,
                &mut row,
                &mut source,
            )
        })
        .unwrap();
        assert_eq!(row.InterfaceIndex, interface.index);
        assert_eq!(unsafe { row.InterfaceLuid.Value }, interface.luid);
        decode_row(&row, decode_prefix(&row).unwrap()).unwrap()
    }

    struct FixtureRoute(MIB_IPFORWARD_ROW2);
    impl Drop for FixtureRoute {
        fn drop(&mut self) {
            let mut observed = self.0;
            if unsafe { GetIpForwardEntry2(&mut observed) } == NO_ERROR
                && observed.Protocol == self.0.Protocol
                && observed.Metric == self.0.Metric
            {
                let _ = unsafe { DeleteIpForwardEntry2(&self.0) };
            }
        }
    }

    fn require_route_notification(watch: &LanWatch, family: Family, operation: &str) {
        let deadline = Instant::now() + Duration::from_secs(2);
        while !watch.changed_during_readback() {
            let remaining = deadline.saturating_duration_since(Instant::now());
            assert!(
                !remaining.is_zero(),
                "no {family:?} {operation} notification"
            );
            thread::park_timeout(remaining);
        }
        println!("{family:?} {operation} notified by IP Helper");
    }

    #[test]
    #[ignore = "requires an isolated Windows VM and explicit FIB-mutation opt-in"]
    fn native_lan_paths_keep_ipv4_and_ipv6_on_link_peers() {
        assert_eq!(
            std::env::var("NELOMAI_NATIVE_LAN_PATHS").as_deref(),
            Ok("1")
        );
        assert_eq!(std::env::var("COMPUTERNAME").as_deref(), Ok("NELOMAI033"));
        let read_paths = || connected_lan_paths(&capture(&[]).unwrap()).unwrap();
        let watch = LanWatch::start();
        for family in [Family::V4, Family::V6] {
            let snapshot = capture(&[]).unwrap();
            let baseline = connected_lan_paths(&snapshot).unwrap();
            let gateways: BTreeSet<_> = snapshot
                .rows()
                .iter()
                .filter_map(|row| row.route.gateway)
                .collect();
            let (path, target, gateway, peer) = baseline
                .iter()
                .filter(|path| Family::of(path.prefix.addr()) == family)
                .find_map(|path| {
                    let addresses = match path.prefix {
                        ipnet::IpNet::V4(prefix) => prefix
                            .hosts()
                            .rev()
                            .take(32)
                            .map(IpAddr::V4)
                            .collect::<Vec<_>>(),
                        ipnet::IpNet::V6(prefix) => prefix
                            .hosts()
                            .skip(16)
                            .take(32)
                            .map(IpAddr::V6)
                            .collect(),
                    };
                    let mut addresses = addresses.into_iter().filter(|address| {
                        !gateways.contains(address)
                            && !matches!(address, IpAddr::V4(address) if *address == Ipv4Addr::BROADCAST)
                            && !snapshot.rows().iter().any(|row| {
                                row.route.destination == ipnet::IpNet::from(*address)
                            })
                    });
                    Some((*path, addresses.next()?, addresses.next()?, addresses.next()?))
                })
                .unwrap_or_else(|| panic!("no unoccupied physical LAN peers for {family:?}"));
            let permits = |paths: &[ConnectedLanPath], destination| {
                paths.iter().any(|candidate| {
                    candidate.interface == path.interface && candidate.prefix.contains(&destination)
                })
            };
            assert_eq!(fixture_selected(target, path.interface).route.gateway, None);
            assert_eq!(fixture_selected(peer, path.interface).route.gateway, None);
            let destination = ipnet::IpNet::from(target);
            let route = MIB_IPFORWARD_ROW2 {
                InterfaceIndex: path.interface.index,
                InterfaceLuid: NET_LUID_LH {
                    Value: path.interface.luid,
                },
                DestinationPrefix: IP_ADDRESS_PREFIX {
                    Prefix: fixture_address(target, path.interface),
                    PrefixLength: destination.prefix_len(),
                },
                NextHop: fixture_address(gateway, path.interface),
                ValidLifetime: u32::MAX,
                PreferredLifetime: u32::MAX,
                Metric: 48_719,
                Protocol: MIB_IPPROTO_NETMGMT,
                ..Default::default()
            };
            println!("{family:?} route fixture {destination} via {gateway}");
            watch.begin_readback();
            status(unsafe { CreateIpForwardEntry2(&route) }).unwrap();
            let owned = FixtureRoute(route);
            require_route_notification(&watch, family, "route creation");
            let selected = fixture_selected(target, path.interface).route;
            assert_eq!(selected.destination, destination);
            assert_eq!(selected.gateway, Some(gateway));
            let projected = read_paths();
            assert!(!permits(&projected, target));
            assert!(permits(&projected, peer));

            watch.begin_readback();
            drop(owned);
            require_route_notification(&watch, family, "route removal");
            let mut observed = route;
            assert_eq!(
                unsafe { GetIpForwardEntry2(&mut observed) },
                ERROR_NOT_FOUND
            );
            assert_eq!(fixture_selected(target, path.interface).route.gateway, None);
            assert!(permits(&read_paths(), target));
        }
    }

    fn raw_interface() -> (MIB_IF_ROW2, MIB_IPINTERFACE_ROW) {
        let mut row = MIB_IF_ROW2 {
            InterfaceIndex: 7,
            InterfaceLuid: NET_LUID_LH { Value: 700 },
            InterfaceGuid: GUID::from_u128(0x12345678_1234_4321_abcd_123456789abc),
            Type: 6,
            OperStatus: 1,
            ..Default::default()
        };
        row.InterfaceAndOperStatusFlags._bitfield = 1;
        row.Alias[..8].copy_from_slice(&[69, 116, 104, 101, 114, 110, 101, 116]);
        let ip = MIB_IPINTERFACE_ROW {
            Family: AF_INET,
            InterfaceIndex: 7,
            InterfaceLuid: NET_LUID_LH { Value: 700 },
            Metric: 9,
            ..Default::default()
        };
        (row, ip)
    }

    #[test]
    fn disabled_worker_cannot_supply_health_but_retains_cleanup_identity() {
        let (mut row, _) = raw_interface();
        let identity = worker_identity(&row, true).unwrap();
        row.OperStatus = 2; // IfOperStatusDown
        assert!(worker_identity(&row, true).is_err());
        assert_eq!(worker_identity(&row, false).unwrap(), identity);
        row.InterfaceIndex = 0;
        assert!(worker_identity(&row, false).is_err());
    }

    #[test]
    fn decode_interface_retains_canonical_guid_identity_and_family_metric() {
        let (row, ip) = raw_interface();
        let record = decode_interface(&row, &ip, Family::V4, 7, 700).unwrap();
        assert_eq!(
            record.proof.identity.guid,
            0x12345678_1234_4321_abcd_123456789abcu128.to_be_bytes()
        );
        assert_eq!(record.proof.identity.index, 7);
        assert_eq!(record.proof.identity.luid, 700);
        assert_eq!(record.proof.metric, 9);
        assert_eq!(record.alias, "Ethernet");
        assert_eq!(record.status_flags, 1);
    }

    #[test]
    fn mismatched_interface_family_index_luid_and_invalid_alias_are_errors() {
        for mutation in 0..6 {
            let (mut row, mut ip) = raw_interface();
            match mutation {
                0 => ip.Family = AF_INET6,
                1 => row.InterfaceIndex = 8,
                2 => row.InterfaceLuid = NET_LUID_LH { Value: 701 },
                3 => ip.InterfaceLuid = NET_LUID_LH { Value: 701 },
                4 => row.Alias.fill(65),
                _ => row.Alias[0] = 0xd800,
            }
            assert!(decode_interface(&row, &ip, Family::V4, 7, 700).is_err());
        }
    }

    #[test]
    fn planning_decoder_skips_only_the_original_tunnel_before_reading_route_metadata() {
        let tunnel = [InterfaceIdentity {
            index: 7,
            luid: 700,
            guid: [7; 16],
        }];
        let mut table = MIB_IPFORWARD_TABLE2 {
            NumEntries: 1,
            ..Default::default()
        };
        table.Table[0].InterfaceIndex = 7;
        table.Table[0].InterfaceLuid.Value = 700;
        // The destination and next hop are deliberately undecodable. A full
        // capture must inspect them. A physical-only plan never does.
        for family in [Family::V4, Family::V6] {
            assert!(unsafe { decode_table(&table, family, &[], |_| {}) }.is_err());
            assert!(unsafe { decode_table(&table, family, &tunnel, |_| {}) }
                .expect("planning decoded a route on the original Wintun")
                .is_empty());
        }
        let address = SOCKADDR_INET {
            Ipv4: SOCKADDR_IN {
                sin_family: AF_INET,
                ..Default::default()
            },
        };
        table.Table[0].DestinationPrefix.Prefix = address;
        table.Table[0].NextHop = address;
        for (index, luid) in [(7, 701), (8, 700)] {
            table.Table[0].InterfaceIndex = index;
            table.Table[0].InterfaceLuid.Value = luid;
            assert!(
                unsafe { decode_table(&table, Family::V4, &tunnel, |_| {}) }.is_err(),
                "reused index or LUID"
            );
        }
        table.Table[0].InterfaceIndex = 8;
        table.Table[0].InterfaceLuid.Value = 800;
        table.Table[0].Metric = 42;
        let physical = unsafe { decode_table(&table, Family::V4, &tunnel, |_| {}) }.unwrap();
        assert_eq!(physical.len(), 1);
        assert_eq!(physical[0].route.metric, 42);
    }

    #[test]
    fn table_decoder_checks_null_count_and_family_before_returning_rows() {
        assert!(unsafe { decode_table(ptr::null(), Family::V4, &[], |_| {}) }.is_err());
        let mut table = MIB_IPFORWARD_TABLE2::default();
        assert!(unsafe { decode_table(&table, Family::V4, &[], |_| {}) }
            .unwrap()
            .is_empty());
        table.NumEntries = MAX_TABLE_ROWS as u32 + 1;
        assert!(unsafe { decode_table(&table, Family::V4, &[], |_| {}) }.is_err());
        table.NumEntries = 1;
        let address = SOCKADDR_INET {
            Ipv4: SOCKADDR_IN {
                sin_family: AF_INET,
                sin_addr: IN_ADDR {
                    S_un: IN_ADDR_0 { S_addr: 0 },
                },
                ..Default::default()
            },
        };
        table.Table[0].InterfaceIndex = 7;
        table.Table[0].InterfaceLuid = NET_LUID_LH { Value: 700 };
        table.Table[0].DestinationPrefix.Prefix = address;
        table.Table[0].NextHop = address;
        table.Table[0].Metric = 19;
        table.Table[0].Protocol = 16;
        table.Table[0].ValidLifetime = 30;
        let rows = unsafe { decode_table(&table, Family::V4, &[], |_| {}) }.unwrap();
        assert_eq!(rows[0].route.metric, 19);
        assert_eq!(rows[0].protocol, 16);
        assert_eq!(rows[0].valid_lifetime, 30);
        assert!(unsafe { decode_table(&table, Family::V6, &[], |_| {}) }.is_err());
    }

    #[test]
    fn table_decoder_reports_valid_rows_before_a_later_malformed_row() {
        #[repr(C)]
        struct TwoRows {
            count: u32,
            rows: [MIB_IPFORWARD_ROW2; 2],
        }
        let address = SOCKADDR_INET {
            Ipv4: SOCKADDR_IN {
                sin_family: AF_INET,
                ..Default::default()
            },
        };
        let mut table = TwoRows {
            count: 2,
            rows: [MIB_IPFORWARD_ROW2::default(); 2],
        };
        table.rows[0].DestinationPrefix.Prefix = address;
        table.rows[0].NextHop = address;
        table.rows[0].InterfaceIndex = 7;
        table.rows[0].InterfaceLuid.Value = 700;
        table.rows[1].InterfaceIndex = 8;
        assert_eq!(
            std::mem::offset_of!(TwoRows, rows),
            std::mem::offset_of!(MIB_IPFORWARD_TABLE2, Table)
        );
        let mut observed = Vec::new();
        let decoded = unsafe {
            decode_table(ptr::from_ref(&table).cast(), Family::V4, &[], |row| {
                observed.push(row.InterfaceIndex)
            })
        };
        assert!(decoded.is_err());
        assert_eq!(observed, [7]);
    }
}
