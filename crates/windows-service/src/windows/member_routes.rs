//! IP Helper transport for the portable addressed route adapter. Unwired: no
//! interface discovery, policy planning, automatic mutation, or Drop cleanup.
//!
//! Native keys are prefix+interface+next-hop, not prefix+metric:
//! https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-setipforwardentry2
//! Allocation/padding contract:
//! https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-getipforwardtable2

use crate::member_routes::{conflict, validate_route, NativeProof, Row, RowIo, MAX_TABLE_ROWS};
use ipnet::IpNet;
use nelomai_client_tunnel::redundancy::network::{RouteScope, RouteValue, WindowsRouteNotRead};
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    ptr,
};
use windows_sys::Win32::{
    Foundation::{ERROR_NOT_FOUND, ERROR_OBJECT_ALREADY_EXISTS, NO_ERROR},
    NetworkManagement::{
        IpHelper::{
            CreateIpForwardEntry2, DeleteIpForwardEntry2, FreeMibTable, GetBestRoute2,
            GetIpForwardEntry2, GetIpForwardTable2, InitializeIpForwardEntry, SetIpForwardEntry2,
            IP_ADDRESS_PREFIX, MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2,
        },
        Ndis::NET_LUID_LH,
    },
    Networking::WinSock::{
        NlroManual, AF_INET, AF_INET6, IN6_ADDR, IN6_ADDR_0, IN_ADDR, IN_ADDR_0,
        MIB_IPPROTO_NETMGMT, SOCKADDR_IN, SOCKADDR_IN6, SOCKADDR_IN6_0, SOCKADDR_INET,
    },
};

/// Use only inside MemberRoutes with the owning member's live IdentityCheck.
/// The caller holds the privileged mutation lock across read/CAS/readback.
pub struct NativeRowIo;

/// Unbound route selection, as used by a member's outer UDP socket. Constraining
/// the interface here would conceal a competing route/loop through a VPN NIC.
pub(crate) fn best_route(address: IpAddr) -> io::Result<Row> {
    let destination = encode_address(address, 0);
    let mut route = MIB_IPFORWARD_ROW2::default();
    let mut source = SOCKADDR_INET::default();
    status(unsafe {
        GetBestRoute2(
            ptr::null(),
            0,
            ptr::null(),
            &destination,
            0,
            &mut route,
            &mut source,
        )
    })?;
    decode_row(&route, decode_prefix(&route)?)
}

/// Read only the retained forwarding path. Other gateways at this prefix
/// have independent native keys, and unrelated bypasses must stay unobserved.
pub(super) fn read_retained(row: &Row) -> io::Result<Row> {
    read_retained_with(row, |raw| unsafe { GetIpForwardEntry2(raw) })
}

fn read_retained_with(
    row: &Row,
    query: impl FnOnce(&mut MIB_IPFORWARD_ROW2) -> u32,
) -> io::Result<Row> {
    let route = &row.route;
    validate_route(route, route.destination, route.interface)?;
    if row.luid == 0 {
        return Err(conflict());
    }
    let mut raw = MIB_IPFORWARD_ROW2::default();
    set_route_key(&mut raw, route, row.luid);
    status(query(&mut raw))?;
    decode_row(&raw, decode_prefix(&raw)?)
}

impl RowIo for NativeRowIo {
    fn read(&mut self, destination: IpNet, index: u32) -> io::Result<Vec<Row>> {
        #[cfg(test)]
        if super::member_worker_factory_native_tests::fail_cold_nested_read(destination, index) {
            let error = io::Error::from_raw_os_error(
                windows_sys::Win32::Foundation::ERROR_NOT_ENOUGH_MEMORY as i32,
            );
            return Err(io::Error::new(error.kind(), WindowsRouteNotRead(error)));
        }
        Ok(self.read_many(&[(destination, index)])?.pop().unwrap())
    }
    fn read_many(&mut self, keys: &[(IpNet, u32)]) -> io::Result<Vec<Vec<Row>>> {
        read_route_tables(keys, |family, table| unsafe {
            GetIpForwardTable2(family, table)
        })
    }
    fn create(&mut self, row: &Row) -> io::Result<()> {
        let row = encode_row(row)?;
        status(unsafe { CreateIpForwardEntry2(&row) })?;
        #[cfg(test)]
        super::member_carrier_factory_test_os::route_created();
        Ok(())
    }
    fn create_conflict(error: &io::Error) -> bool {
        error.raw_os_error() == Some(ERROR_OBJECT_ALREADY_EXISTS as i32)
    }
    fn delete(&mut self, row: &Row) -> io::Result<()> {
        let row = encode_row(row)?;
        // Missing is a race/lost-ACK error, not unconditional success.
        status(unsafe { DeleteIpForwardEntry2(&row) })
    }
    fn set(&mut self, row: &Row) -> io::Result<()> {
        let row = encode_row(row)?;
        status(unsafe { SetIpForwardEntry2(&row) })
    }
}

fn read_route_tables(
    keys: &[(IpNet, u32)],
    mut query: impl FnMut(
        windows_sys::Win32::Networking::WinSock::ADDRESS_FAMILY,
        *mut *mut MIB_IPFORWARD_TABLE2,
    ) -> u32,
) -> io::Result<Vec<Vec<Row>>> {
    if keys.iter().any(|(d, i)| *i == 0 || *d != d.trunc()) {
        return Err(conflict());
    }
    let mut result = vec![Vec::new(); keys.len()];
    let families = [true, false].into_iter().filter(|ipv4| {
        keys.iter()
            .any(|(destination, _)| destination.addr().is_ipv4() == *ipv4)
    });
    for (position, ipv4) in families.enumerate() {
        let mut raw = ptr::null_mut();
        let code = query(if ipv4 { AF_INET } else { AF_INET6 }, &mut raw);
        let memory = TableMemory(raw);
        if code == ERROR_NOT_FOUND {
            continue;
        }
        status(code).map_err(|error| {
            // ERROR_NOT_FOUND from a previous family already observed absence.
            if position == 0 {
                io::Error::new(error.kind(), WindowsRouteNotRead(error))
            } else {
                error
            }
        })?;
        if memory.0.is_null() {
            return Err(conflict());
        }
        // Preserve SDK alignment/padding and the zero-entry allocation contract.
        let count = unsafe { ptr::addr_of!((*memory.0).NumEntries).read() } as usize;
        if count > MAX_TABLE_ROWS {
            return Err(conflict());
        }
        if count == 0 {
            continue;
        }
        let first = unsafe { ptr::addr_of!((*memory.0).Table).cast::<MIB_IPFORWARD_ROW2>() };
        for raw in unsafe { std::slice::from_raw_parts(first, count) } {
            if !keys
                .iter()
                .any(|(d, i)| d.addr().is_ipv4() == ipv4 && raw.InterfaceIndex == *i)
            {
                continue;
            }
            let prefix = decode_prefix(raw)?;
            if prefix.addr().is_ipv4() != ipv4 {
                return Err(conflict());
            }
            for (n, (destination, index)) in keys.iter().enumerate() {
                if raw.InterfaceIndex == *index && prefix == *destination {
                    result[n].push(decode_row(raw, prefix)?);
                    if result[n].len() > 1 {
                        return Err(conflict());
                    }
                }
            }
        }
    }
    #[cfg(test)]
    super::member_worker_factory_native_tests::observed_cold_rows(keys, &result);
    Ok(result)
}

struct TableMemory(*mut MIB_IPFORWARD_TABLE2);
impl Drop for TableMemory {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { FreeMibTable(self.0.cast()) };
        }
    }
}
fn status(code: u32) -> io::Result<()> {
    if code == NO_ERROR {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code as i32))
    }
}

pub(crate) fn decode_prefix(raw: &MIB_IPFORWARD_ROW2) -> io::Result<IpNet> {
    let address = decode_address(&raw.DestinationPrefix.Prefix, raw.InterfaceIndex)?;
    let prefix = IpNet::new(address, raw.DestinationPrefix.PrefixLength).map_err(|_| conflict())?;
    if prefix != prefix.trunc() {
        return Err(conflict());
    }
    Ok(prefix)
}
pub(crate) fn decode_row(raw: &MIB_IPFORWARD_ROW2, destination: IpNet) -> io::Result<Row> {
    let next = decode_address(&raw.NextHop, raw.InterfaceIndex)?;
    if next.is_ipv4() != destination.addr().is_ipv4() {
        return Err(conflict());
    }
    Ok(Row {
        route: RouteValue {
            destination,
            scope: RouteScope::WindowsInterface(raw.InterfaceIndex),
            interface: raw.InterfaceIndex,
            gateway: (!next.is_unspecified()).then_some(next),
            metric: raw.Metric,
        },
        luid: unsafe { raw.InterfaceLuid.Value },
        protocol: raw.Protocol,
        origin: raw.Origin,
        site_prefix_length: raw.SitePrefixLength,
        valid_lifetime: raw.ValidLifetime,
        preferred_lifetime: raw.PreferredLifetime,
        flags: [
            raw.Loopback as u8,
            raw.AutoconfigureAddress as u8,
            raw.Publish as u8,
            raw.Immortal as u8,
        ],
        // Age is intentionally excluded: it changes as an owned row ages.
    })
}
fn encode_row(row: &Row) -> io::Result<MIB_IPFORWARD_ROW2> {
    let r = &row.route;
    validate_route(r, r.destination, r.interface)?;
    if row.luid == 0
        || row
            != &Row::static_route(
                r.clone(),
                NativeProof {
                    index: r.interface,
                    luid: row.luid,
                },
            )
    {
        return Err(conflict());
    }
    let mut raw = MIB_IPFORWARD_ROW2::default();
    unsafe { InitializeIpForwardEntry(&mut raw) };
    set_route_key(&mut raw, r, row.luid);
    raw.Metric = r.metric;
    raw.Protocol = MIB_IPPROTO_NETMGMT;
    // Do not inherit InitializeIpForwardEntry's flag/sentinel defaults.
    raw.SitePrefixLength = 0;
    raw.ValidLifetime = u32::MAX;
    raw.PreferredLifetime = u32::MAX;
    raw.Loopback = false;
    raw.AutoconfigureAddress = false;
    raw.Publish = false;
    raw.Immortal = false;
    raw.Origin = NlroManual; // readback enforced; Origin/Age are stack-owned.
    Ok(raw)
}

fn set_route_key(raw: &mut MIB_IPFORWARD_ROW2, route: &RouteValue, luid: u64) {
    raw.InterfaceIndex = route.interface;
    raw.InterfaceLuid = NET_LUID_LH { Value: luid };
    raw.DestinationPrefix = IP_ADDRESS_PREFIX {
        Prefix: encode_address(route.destination.addr(), route.interface),
        PrefixLength: route.destination.prefix_len(),
    };
    let unspecified = if route.destination.addr().is_ipv4() {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    } else {
        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
    };
    raw.NextHop = encode_address(route.gateway.unwrap_or(unspecified), route.interface);
}

pub(super) fn encode_address(address: IpAddr, index: u32) -> SOCKADDR_INET {
    match address {
        IpAddr::V4(ip) => SOCKADDR_INET {
            Ipv4: SOCKADDR_IN {
                sin_family: AF_INET,
                sin_addr: IN_ADDR {
                    S_un: IN_ADDR_0 {
                        S_addr: u32::from_ne_bytes(ip.octets()),
                    },
                },
                ..Default::default()
            },
        },
        IpAddr::V6(ip) => SOCKADDR_INET {
            Ipv6: SOCKADDR_IN6 {
                sin6_family: AF_INET6,
                sin6_addr: IN6_ADDR {
                    u: IN6_ADDR_0 { Byte: ip.octets() },
                },
                Anonymous: SOCKADDR_IN6_0 {
                    sin6_scope_id: if ip.is_unicast_link_local() { index } else { 0 },
                },
                ..Default::default()
            },
        },
    }
}
pub(super) fn decode_address(raw: &SOCKADDR_INET, index: u32) -> io::Result<IpAddr> {
    match unsafe { raw.si_family } {
        AF_INET => {
            let r = unsafe { raw.Ipv4 };
            if r.sin_port != 0 || r.sin_zero != [0; 8] {
                return Err(conflict());
            }
            Ok(IpAddr::V4(Ipv4Addr::from(
                unsafe { r.sin_addr.S_un.S_addr }.to_ne_bytes(),
            )))
        }
        AF_INET6 => {
            let r = unsafe { raw.Ipv6 };
            let scope = unsafe { r.Anonymous.sin6_scope_id };
            let ip = Ipv6Addr::from(unsafe { r.sin6_addr.u.Byte });
            // Zone zero is implicit in InterfaceIndex; a nonzero zone must
            // identify that same interface and only a link-local address.
            if r.sin6_port != 0
                || r.sin6_flowinfo != 0
                || (scope != 0 && (scope != index || !ip.is_unicast_link_local()))
            {
                return Err(conflict());
            }
            Ok(IpAddr::V6(ip))
        }
        _ => Err(conflict()),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn retained_lookup_requests_one_exact_path_and_preserves_its_native_metadata() {
        for (prefix, gateway) in [
            ("0.0.0.0/0", Some("192.0.2.1")),
            ("0.0.0.0/0", Some("192.0.2.2")),
            ("2001:db8::/64", Some("fe80::1")),
            ("192.0.2.0/24", None),
            ("fe80::/64", None),
        ] {
            let destination: IpNet = prefix.parse().unwrap();
            let gateway = gateway.map(|s| s.parse().unwrap());
            let proof = NativeProof {
                index: 7,
                luid: 700,
            };
            let mut path = Row::static_route(
                RouteValue {
                    destination,
                    scope: RouteScope::WindowsInterface(7),
                    interface: 7,
                    gateway,
                    metric: 17,
                },
                proof,
            );
            // Physical routes may be learned from DHCP or the local stack.
            path.protocol = 19;
            path.site_prefix_length = 3;
            path.flags[3] = 1;
            let seen = read_retained_with(&path, |raw| {
                assert_eq!(decode_prefix(raw).unwrap(), destination);
                assert_eq!(raw.InterfaceIndex, 7);
                assert_eq!(unsafe { raw.InterfaceLuid.Value }, 700);
                let hop = decode_address(&raw.NextHop, 7).unwrap();
                assert_eq!((!hop.is_unspecified()).then_some(hop), gateway);
                assert_eq!(hop.is_ipv4(), destination.addr().is_ipv4());
                raw.Metric = 17;
                raw.Protocol = 19;
                raw.SitePrefixLength = 3;
                raw.ValidLifetime = u32::MAX;
                raw.PreferredLifetime = u32::MAX;
                raw.Immortal = true;
                NO_ERROR
            })
            .unwrap();
            assert_eq!(seen, path);
            let err = read_retained_with(&path, |_| ERROR_NOT_FOUND).unwrap_err();
            assert_eq!(err.raw_os_error(), Some(ERROR_NOT_FOUND as i32));
        }
    }

    #[test]
    fn unread_marker_requires_failure_of_the_first_requested_family() {
        use windows_sys::Win32::Foundation::ERROR_NOT_ENOUGH_MEMORY;
        for (prefixes, expected, first_absent) in [
            (
                vec!["198.51.100.7/32", "203.0.113.8/32"],
                vec![AF_INET],
                false,
            ),
            (
                vec!["2001:db8::1/128", "2001:db8::2/128"],
                vec![AF_INET6],
                false,
            ),
            (
                vec!["2001:db8::1/128", "198.51.100.7/32"],
                vec![AF_INET, AF_INET6],
                true,
            ),
        ] {
            let keys = prefixes
                .into_iter()
                .map(|p| (p.parse().unwrap(), 7))
                .collect::<Vec<_>>();
            let mut called = Vec::new();
            let error = read_route_tables(&keys, |family, _| {
                called.push(family);
                if first_absent && called.len() == 1 {
                    ERROR_NOT_FOUND
                } else {
                    ERROR_NOT_ENOUGH_MEMORY
                }
            })
            .unwrap_err();
            assert_eq!(called, expected);
            assert_eq!(
                error
                    .get_ref()
                    .is_some_and(|e| e.is::<WindowsRouteNotRead>()),
                !first_absent
            );
        }
    }
    use super::*;
    // Pure conversion tests only. No IP Helper entry points (even Initialize)
    // are called; these compile in the Windows cross-check, never run on host.
    #[test]
    fn address_roundtrips_and_rejects_foreign_zone_and_family() {
        for ip in ["10.1.2.3", "2001:db8::1", "fe80::1", "0.0.0.0", "::"] {
            let ip: IpAddr = ip.parse().unwrap();
            assert_eq!(decode_address(&encode_address(ip, 7), 7).unwrap(), ip);
        }
        let mut raw = encode_address("fe80::1".parse().unwrap(), 8);
        assert!(decode_address(&raw, 7).is_err());
        raw.si_family = 999;
        assert!(decode_address(&raw, 7).is_err());
    }
    #[test]
    fn family_mismatch_and_noncanonical_prefix_fail() {
        let mut raw = MIB_IPFORWARD_ROW2 {
            InterfaceIndex: 7,
            DestinationPrefix: IP_ADDRESS_PREFIX {
                Prefix: encode_address("10.0.0.0".parse().unwrap(), 7),
                PrefixLength: 8,
            },
            NextHop: encode_address("::".parse().unwrap(), 7),
            ..Default::default()
        };
        assert!(decode_row(&raw, decode_prefix(&raw).unwrap()).is_err());
        raw.DestinationPrefix.Prefix = encode_address("10.1.1.1".parse().unwrap(), 7);
        assert!(decode_prefix(&raw).is_err());
        raw.DestinationPrefix.PrefixLength = 99;
        assert!(decode_prefix(&raw).is_err());
    }
}
