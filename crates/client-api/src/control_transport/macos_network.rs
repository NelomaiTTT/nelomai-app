//! Darwin control transport. Enumerate hardware and routes afresh at every
//! DNS / TCP boundary. No DNS, sockets, or configuration writes in this layer.
use super::{
    checked_snapshot, choose_default, has_source, invalid, native_links, physical_name,
    unavailable, valid_address, Interface, Snapshot,
};
use libc::rt_msghdr2 as Header;
use std::{
    collections::BTreeMap,
    ffi::{c_char, c_void, CStr},
    io,
    mem::size_of,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    ptr,
};

pub(super) fn snapshot() -> io::Result<Snapshot> {
    let links = native_links(&hardware()?)?;
    let ipv4 = select(&dump(libc::AF_INET)?, &links, false)?;
    let ipv6 = select(&dump(libc::AF_INET6)?, &links, true)?;
    checked_snapshot(ipv4, ipv6)
}

type Ref = *const c_void;

#[link(name = "SystemConfiguration", kind = "framework")]
extern "C" {
    fn SCNetworkInterfaceCopyAll() -> Ref;
    fn SCNetworkInterfaceGetBSDName(interface: Ref) -> Ref;
    fn SCNetworkInterfaceGetLocalizedDisplayName(interface: Ref) -> Ref;
    fn SCNetworkInterfaceGetInterfaceType(interface: Ref) -> Ref;
    static kSCNetworkInterfaceTypeEthernet: Ref;
    static kSCNetworkInterfaceTypeIEEE80211: Ref;
}

#[link(name = "CoreFoundation", kind = "framework")]
extern "C" {
    fn CFRelease(value: Ref);
    fn CFArrayGetCount(array: Ref) -> isize;
    fn CFArrayGetValueAtIndex(array: Ref, index: isize) -> Ref;
    fn CFEqual(a: Ref, b: Ref) -> u8;
    fn CFStringGetLength(value: Ref) -> isize;
    fn CFStringGetCString(value: Ref, buffer: *mut c_char, size: isize, encoding: u32) -> u8;
}

// The array owns the interfaces and their borrowed properties until the
// strings have been copied, including on early returns.
struct Interfaces(Ref);
impl Drop for Interfaces {
    fn drop(&mut self) {
        unsafe { CFRelease(self.0) };
    }
}

unsafe fn string(value: Ref) -> io::Result<String> {
    const UTF8: u32 = 0x0800_0100;
    let mut buffer = [0u8; 1024];
    if value.is_null()
        || unsafe {
            CFStringGetCString(
                value,
                buffer.as_mut_ptr().cast(),
                buffer.len() as isize,
                UTF8,
            )
        } == 0
    {
        return Err(invalid());
    }
    let text = CStr::from_bytes_until_nul(&buffer)
        .map_err(|_| invalid())?
        .to_str()
        .map_err(|_| invalid())?;
    if text.is_empty()
        || text.encode_utf16().count() as isize != unsafe { CFStringGetLength(value) }
    {
        return Err(invalid());
    }
    Ok(text.to_owned())
}

fn hardware() -> io::Result<BTreeMap<String, String>> {
    let array = unsafe { SCNetworkInterfaceCopyAll() };
    if array.is_null() {
        return Err(unavailable());
    }
    let array = Interfaces(array);
    let mut ports = BTreeMap::new();
    for i in 0..unsafe { CFArrayGetCount(array.0) } {
        let item = unsafe { CFArrayGetValueAtIndex(array.0, i) };
        if item.is_null() {
            return Err(invalid());
        }
        let name = unsafe { SCNetworkInterfaceGetBSDName(item) };
        if name.is_null() {
            // No BSD interface to match against getifaddrs.
            continue;
        }
        let name = unsafe { string(name)? };
        if !physical_name(&name)? {
            continue;
        }
        let kind = unsafe { SCNetworkInterfaceGetInterfaceType(item) };
        if kind.is_null() {
            return Err(invalid());
        }
        if unsafe {
            CFEqual(kind, kSCNetworkInterfaceTypeEthernet) == 0
                && CFEqual(kind, kSCNetworkInterfaceTypeIEEE80211) == 0
        } {
            return Err(io::ErrorKind::Unsupported.into());
        }
        let port = unsafe { string(SCNetworkInterfaceGetLocalizedDisplayName(item))? };
        if ports.insert(name, port).is_some() {
            return Err(invalid());
        }
    }
    Ok(ports)
}

// Same NET_RT_DUMP2 layout, size limit and retry policy as the macOS
// service's member_network/macos/routing.rs. Never consume a partial table.
fn dump(family: i32) -> io::Result<Vec<u8>> {
    const NET_RT_DUMP2: i32 = 7;
    let mut mib = [libc::CTL_NET, libc::PF_ROUTE, 0, family, NET_RT_DUMP2, 0];
    let mut read = |dest: *mut c_void, size: &mut usize| {
        if unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                mib.len() as _,
                dest,
                size,
                ptr::null_mut(),
                0,
            )
        } == 0
        {
            return Ok(());
        }
        let e = io::Error::last_os_error();
        match e.raw_os_error() {
            Some(libc::EINVAL | libc::ENOSYS | libc::ENOTSUP | libc::EAFNOSUPPORT) => {
                Err(io::ErrorKind::Unsupported.into())
            }
            _ => Err(e),
        }
    };
    for _ in 0..4 {
        let mut size = 0;
        read(ptr::null_mut(), &mut size)?;
        if size == 0 {
            return Ok(Vec::new());
        }
        if size > 16 * 1024 * 1024 {
            return Err(invalid());
        }
        let mut bytes = vec![0u8; size];
        match read(bytes.as_mut_ptr().cast(), &mut size) {
            Err(e) if e.raw_os_error() == Some(libc::ENOMEM) => continue,
            Err(e) => return Err(e),
            Ok(()) if size > bytes.len() => return Err(invalid()),
            Ok(()) => {
                bytes.truncate(size);
                return Ok(bytes);
            }
        }
    }
    Err(io::Error::other("native_route_table_changed"))
}

fn select(
    mut dump: &[u8],
    links: &BTreeMap<String, Interface>,
    ipv6: bool,
) -> io::Result<Option<Interface>> {
    let mut defaults = Vec::new();
    while !dump.is_empty() {
        if dump.len() < size_of::<Header>() {
            return Err(invalid());
        }
        // Darwin route messages are 4-byte aligned and may not be aligned
        // for Header. All its fields are integers or arrays of integers.
        let header = unsafe { ptr::read_unaligned(dump.as_ptr().cast::<Header>()) };
        let len = usize::from(header.rtm_msglen);
        if len < size_of::<Header>()
            || len > dump.len()
            || header.rtm_version != libc::RTM_VERSION as u8
            || header.rtm_type != libc::RTM_GET2 as u8
        {
            return Err(invalid());
        }
        let mut fields = &dump[size_of::<Header>()..len];
        dump = &dump[len..];
        let flags = header.rtm_flags;
        if flags & libc::RTF_HOST != 0
            || (flags & libc::RTF_WASCLONED != 0
                && header.rtm_parentflags & libc::RTF_PRCLONING != 0)
        {
            continue; // protocol clones are omitted by netstat -rn
        }
        let Some(link) = links
            .values()
            .find(|i| i.index == u32::from(header.rtm_index))
        else {
            continue;
        };
        let mut addresses = [None; libc::RTAX_MAX as usize];
        for (bit, field) in addresses.iter_mut().enumerate() {
            if header.rtm_addrs & (1 << bit) != 0 {
                let len = usize::from(*fields.first().ok_or_else(invalid)?);
                *field = Some(fields.get(..len).ok_or_else(invalid)?);
                fields = fields
                    .get(len.max(4).next_multiple_of(4)..)
                    .ok_or_else(invalid)?;
            }
        }
        if !ip(addresses[0].ok_or_else(invalid)?, ipv6)?.is_unspecified() {
            continue;
        }
        // Darwin shortens masks at the last nonzero byte. The default
        // can have sa_len=0, whereas split VPN routes have a nonzero mask.
        let mask = addresses[2].ok_or_else(invalid)?;
        let (offset, width) = if ipv6 { (8, 16) } else { (4, 4) };
        if mask.len() == 1 {
            return Err(invalid());
        }
        if mask.iter().skip(offset).take(width).any(|b| *b != 0) {
            continue;
        }
        if flags & libc::RTF_UP == 0
            || flags & (libc::RTF_REJECT | libc::RTF_BLACKHOLE | libc::RTF_CONDEMNED) != 0
        {
            return Err(invalid());
        }
        if !has_source(link, ipv6) {
            continue;
        }
        let mut interface = link.clone();
        interface.gateway = gateway(addresses[1].ok_or_else(invalid)?, flags, link.index, ipv6)?;
        defaults.push((flags & libc::RTF_IFSCOPE != 0, interface));
    }
    choose_default(defaults)
}

fn ip(bytes: &[u8], ipv6: bool) -> io::Result<IpAddr> {
    match (ipv6, bytes.get(1).copied().map(i32::from)) {
        (false, Some(libc::AF_INET)) if bytes.len() >= 8 => {
            Ok(Ipv4Addr::new(bytes[4], bytes[5], bytes[6], bytes[7]).into())
        }
        // A scope ID may be omitted, but never consume a partial one.
        (true, Some(libc::AF_INET6)) if matches!(bytes.len(), 24 | 28) => {
            Ok(Ipv6Addr::from(<[u8; 16]>::try_from(&bytes[8..24]).unwrap()).into())
        }
        _ => Err(invalid()),
    }
}

fn gateway(bytes: &[u8], flags: i32, index: u32, ipv6: bool) -> io::Result<Option<IpAddr>> {
    if bytes.get(1) == Some(&(libc::AF_LINK as u8)) {
        if flags & libc::RTF_GATEWAY != 0
            || bytes.len() < 8
            || bytes[5..8] != [0; 3]
            || u32::from(u16::from_ne_bytes([bytes[2], bytes[3]])) != index
        {
            return Err(invalid());
        }
        return Ok(None);
    }
    let mut address = ip(bytes, ipv6)?;
    if let IpAddr::V6(v) = address {
        let scope = bytes
            .get(24..28)
            .map(|s| u32::from_ne_bytes(s.try_into().unwrap()))
            .unwrap_or(0);
        if v.is_unicast_link_local() {
            // XNU may store the link-local zone in the address itself.
            let embedded = u32::from(v.segments()[1]);
            if [scope, embedded]
                .into_iter()
                .any(|zone| zone != 0 && zone != index)
            {
                return Err(invalid());
            }
            let mut raw = v.octets();
            raw[2..4].fill(0);
            address = Ipv6Addr::from(raw).into();
        } else if scope != 0 {
            return Err(invalid());
        }
    }
    valid_address(address)
        .then_some(Some(address))
        .ok_or_else(invalid)
}

#[cfg(test)]
mod tests {
    use super::super::{select_route, tests::links};
    use super::*;
    use std::mem::offset_of;

    fn address(ip: &str) -> Vec<u8> {
        let ip = ip.parse::<IpAddr>().unwrap();
        let mut bytes = vec![0; if ip.is_ipv4() { 16 } else { 28 }];
        bytes[0] = bytes.len() as u8;
        match ip {
            IpAddr::V4(v) => {
                bytes[1] = libc::AF_INET as u8;
                bytes[4..8].copy_from_slice(&v.octets());
            }
            IpAddr::V6(v) => {
                bytes[1] = libc::AF_INET6 as u8;
                bytes[8..24].copy_from_slice(&v.octets());
            }
        }
        bytes
    }

    fn route(index: u16, flags: i32, ip: &str, via: &[u8], mask: &[u8]) -> Vec<u8> {
        let mut row = vec![0; size_of::<Header>()];
        row[2] = libc::RTM_VERSION as u8;
        row[3] = libc::RTM_GET2 as u8;
        let at = offset_of!(Header, rtm_index);
        row[at..at + 2].copy_from_slice(&index.to_ne_bytes());
        let at = offset_of!(Header, rtm_flags);
        row[at..at + 4].copy_from_slice(&flags.to_ne_bytes());
        let at = offset_of!(Header, rtm_addrs);
        row[at..at + 4].copy_from_slice(
            &(libc::RTA_DST | libc::RTA_GATEWAY | libc::RTA_NETMASK).to_ne_bytes(),
        );
        row.extend(address(ip));
        row.extend(via);
        row.extend(mask);
        let len = row.len() as u16;
        row[..2].copy_from_slice(&len.to_ne_bytes());
        row
    }

    const UP: i32 = libc::RTF_UP | libc::RTF_GATEWAY;
    const DEFAULT: [u8; 4] = [0; 4];

    #[test]
    fn native_excludes_virtual_interfaces_and_competing_gateways() {
        for name in ["utun4", "bridge0", "lo0", "tap1", "awdl0"] {
            assert!(!physical_name(name).unwrap());
        }
        assert!(physical_name("en7").unwrap());
        let mut rows = route(6, UP, "0.0.0.0", &address("192.0.2.1"), &DEFAULT);
        rows.extend(route(6, UP, "0.0.0.0", &address("192.0.2.2"), &DEFAULT));
        assert!(select(&rows, &links(), false).is_err());
    }

    #[test]
    fn native_refuses_a_truncated_ipv6_zone_and_invalid_default_mask() {
        let mut gateway = address("fe80::1");
        gateway[0] = 26; // two bytes of a four-byte interface scope
        let row = route(6, UP, "::", &gateway, &DEFAULT);
        assert!(select(&row, &links(), true).is_err());
        let row = route(6, UP, "0.0.0.0", &address("192.0.2.1"), &[1, 0, 0, 0]);
        assert!(select(&row, &links(), false).is_err());
    }

    #[test]
    fn native_matches_default_selection_and_rejects_ambiguous_routes() {
        let mut rows = route(11, UP, "0.0.0.0", &address("10.7.0.1"), &DEFAULT);
        rows.extend(route(
            7,
            UP,
            "0.0.0.0",
            &address("192.0.3.1"),
            &[5, 0, 0, 0, 128, 0, 0, 0],
        ));
        rows.extend(route(
            7,
            UP | libc::RTF_IFSCOPE,
            "0.0.0.0",
            &address("192.0.3.1"),
            &DEFAULT,
        ));
        let table = "default 10.7.0.1 UGSc utun4\ndefault 192.0.3.1 UGScI en1\n";
        assert_eq!(
            select(&rows, &links(), false).unwrap(),
            select_route(table, &links(), false).unwrap()
        );
        let chosen = route(6, UP, "0.0.0.0", &address("192.0.2.1"), &DEFAULT);
        rows.extend_from_slice(&chosen);
        rows.extend_from_slice(&chosen);
        assert_eq!(
            select(&rows, &links(), false).unwrap(),
            select_route("default 192.0.2.1 UGScg en0", &links(), false).unwrap()
        );
        rows.extend(route(7, UP, "0.0.0.0", &address("192.0.3.1"), &DEFAULT));
        assert!(select(&rows, &links(), false).is_err());
    }

    #[test]
    fn native_verifies_v6_scope_and_needs_non_link_local_source() {
        let expected = select_route("default fe80::1%en0 UGcIg en0", &links(), true).unwrap();
        let row = |via: &[u8]| route(6, UP | libc::RTF_IFSCOPE, "::", via, &DEFAULT);
        let mut via = address("fe80::1");
        via[10..12].copy_from_slice(&6u16.to_be_bytes());
        assert_eq!(select(&row(&via), &links(), true).unwrap(), expected);
        let mut local = links();
        local.get_mut("en0").unwrap().addresses = vec!["fe80::4".parse().unwrap()];
        assert!(select(&row(&via), &local, true).unwrap().is_none());
        via[24..28].copy_from_slice(&7u32.to_ne_bytes());
        assert!(select(&row(&via), &links(), true).is_err());
        assert!(select(&row(&address("fe80:7::1")), &links(), true).is_err());
        assert!(select(&row(&address("192.0.2.1")), &links(), true).is_err());
    }

    #[test]
    fn native_rejects_bad_flags_bad_link_and_truncated_message() {
        let link = [8, libc::AF_LINK as u8, 6, 0, 0, 0, 0, 0];
        let row = |flags, via: &[u8]| route(6, flags, "0.0.0.0", via, &DEFAULT);
        let valid = row(libc::RTF_UP, &link);
        assert_eq!(
            select(&valid, &links(), false).unwrap(),
            select_route("default link#6 U en0", &links(), false).unwrap()
        );
        for flags in [
            0,
            libc::RTF_UP | libc::RTF_BLACKHOLE,
            libc::RTF_UP | libc::RTF_REJECT,
        ] {
            assert!(select(&row(flags, &link), &links(), false).is_err());
        }
        let mut wrong = link;
        wrong[2] = 7;
        assert!(select(&row(libc::RTF_UP, &wrong), &links(), false).is_err());
        for end in 1..valid.len() {
            assert!(select(&valid[..end], &links(), false).is_err());
        }
        let mut truncated = valid;
        truncated[size_of::<Header>()] = 255;
        assert!(select(&truncated, &links(), false).is_err());
    }
}
