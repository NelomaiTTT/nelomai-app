use super::{entries, invalid, nft_row, unambiguous_index_literals, Nft, LAN_CHAINS, TABLE};
use crate::{
    backend::linux_owner::trusted_ip_file, forward_nat::valid_token,
    member_network::diagnostic::FirewallCommandFailure, process::output_with_limit,
};
use serde_json::Value;
use std::{
    collections::HashMap,
    ffi::CString,
    fs::{self, File},
    io::{self, Seek, Write},
    os::{fd::FromRawFd, unix::fs::MetadataExt},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

// nft's JSON representation can be several times larger than its input.
// Leave room to inspect and remove a largest supported generated policy.
const MAX_INPUT: usize = 8 * 1024 * 1024;
const MAX_OUTPUT: usize = 32 * 1024 * 1024;
const COMMAND_BUDGET: Duration = Duration::from_secs(3);

#[derive(Default)]
pub(in crate::backend::linux_killswitch) struct NativeNft {
    deadline: Option<Instant>,
    numeric_oif_names: HashMap<u64, u32>,
}

impl NativeNft {
    pub(in crate::backend::linux_killswitch) fn executable() -> Option<&'static str> {
        ["/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft"]
            .into_iter()
            .find(|path| {
                fs::symlink_metadata(path).is_ok_and(|metadata| {
                    trusted_ip_file(metadata.is_file(), metadata.uid(), metadata.mode())
                })
            })
    }

    fn run(&self, args: &[&str], input: Option<&str>, deadline: Instant) -> io::Result<Vec<u8>> {
        let path = Self::executable()
            .ok_or_else(|| io::Error::other(FirewallCommandFailure::NftUnavailable))?;
        Self::run_at(path, args, input, deadline)
    }

    fn run_at(
        path: &str,
        args: &[&str],
        input: Option<&str>,
        deadline: Instant,
    ) -> io::Result<Vec<u8>> {
        let stdin = match input {
            Some(data) => Stdio::from(transaction_input(data.as_bytes())?),
            None => Stdio::null(),
        };
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "killswitch_nft_deadline",
            ));
        }
        let output = output_with_limit(
            Command::new(path)
                .env_clear()
                .env("LC_ALL", "C")
                .args(args)
                .stdin(stdin),
            remaining,
            Some(MAX_OUTPUT),
        )?;
        if !output.status.success() {
            return Err(io::Error::other(FirewallCommandFailure::NftExit(
                output.status,
            )));
        }
        Ok(output.stdout)
    }

    fn json(&self, args: &[&str], deadline: Instant) -> io::Result<Value> {
        serde_json::from_slice(&self.run(args, None, deadline)?).map_err(|_| invalid())
    }
}

impl Nft for NativeNft {
    fn begin_operation(&mut self) {
        self.deadline = Some(Instant::now() + COMMAND_BUDGET);
    }
    fn inspect(&mut self) -> io::Result<Option<Value>> {
        self.numeric_oif_names.clear();
        let deadline = self.deadline.ok_or_else(invalid)?;
        let listing = self.json(&["-j", "-a", "-n", "list", "tables"], deadline)?;
        let mut count = 0;
        for row in entries(&listing)? {
            let (kind, item) = nft_row(row)?;
            if kind == "metainfo" {
                continue;
            }
            if kind != "table" {
                return Err(invalid());
            }
            let family = item
                .get("family")
                .and_then(Value::as_str)
                .ok_or_else(invalid)?;
            let name = item
                .get("name")
                .and_then(Value::as_str)
                .ok_or_else(invalid)?;
            if family == "inet" && name == TABLE {
                count += 1;
            }
        }
        match count {
            0 => Ok(None),
            1 => {
                let mut table = self.json(
                    &["-j", "-a", "-n", "list", "table", "inet", TABLE],
                    deadline,
                )?;
                let rows = entries(&table)?;
                let needs_comments = rows.iter().any(|row| {
                    nft_row(row).is_ok_and(|(kind, fields)| {
                        matches!(kind, "table" | "chain") && fields.get("comment").is_none()
                    })
                });
                let needs_indexes = rows
                    .iter()
                    .any(|row| ambiguous_index(&row["rule"]).is_some());
                if needs_comments || needs_indexes {
                    // nftables 1.0.2 reports table and chain comments in text
                    // only. JSON also omits the distinction between an
                    // all-digit link name and an index for a vanished link.
                    let output = self.run(
                        &["-a", "-n", "list", "table", "inet", TABLE],
                        None,
                        deadline,
                    )?;
                    let text = std::str::from_utf8(&output).map_err(|_| invalid())?;
                    if needs_comments {
                        supply_comments(&mut table, text)?;
                    }
                    if needs_indexes {
                        self.resolve_printed_indexes(&mut table, text)?;
                    }
                }
                Ok(Some(table))
            }
            _ => Err(invalid()),
        }
    }

    fn apply(&mut self, input: &str) -> io::Result<()> {
        let input = unambiguous_index_literals(input);
        self.run(
            &["-f", "-"],
            Some(&input),
            self.deadline.ok_or_else(invalid)?,
        )?;
        Ok(())
    }

    fn interface_index(&self, name: &str) -> Option<u32> {
        let name = CString::new(name).ok()?;
        let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
        (index != 0).then_some(index)
    }

    fn numeric_oif_name(&self, handle: u64) -> Option<u32> {
        self.numeric_oif_names.get(&handle).copied()
    }
}

fn ambiguous_index(rule: &Value) -> Option<&str> {
    let first = rule.pointer("/expr/0/match")?;
    if first.pointer("/left/meta/key")?.as_str()? != "oif" {
        return None;
    }
    let value = first.get("right")?.as_str()?;
    value.parse::<u32>().ok()?;
    Some(value)
}

impl NativeNft {
    fn resolve_printed_indexes(&mut self, table: &mut Value, text: &str) -> io::Result<()> {
        let mut printed = HashMap::new();
        for line in text.lines().map(str::trim) {
            if let Some((body, handle)) = line
                .strip_prefix("oif ")
                .and_then(|line| line.rsplit_once(" # handle "))
            {
                let handle = handle.parse::<u64>().map_err(|_| invalid())?;
                if printed.insert(handle, body).is_some() {
                    return Err(invalid());
                }
            }
        }
        let rows = table
            .get_mut("nftables")
            .and_then(Value::as_array_mut)
            .ok_or_else(invalid)?;
        for rule in rows.iter_mut().filter_map(|row| row.get_mut("rule")) {
            let Some(value) = ambiguous_index(rule) else {
                continue;
            };
            let handle = rule["handle"].as_u64().ok_or_else(invalid)?;
            let comment = rule["comment"].as_str().ok_or_else(invalid)?;
            let body = printed.get(&handle).ok_or_else(invalid)?;
            let (body, rule_comment) = body.rsplit_once(" comment ").ok_or_else(invalid)?;
            if rule_comment
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                != Some(comment)
            {
                return Err(invalid());
            }
            let (operand, _) = body.split_once(' ').ok_or_else(invalid)?;
            let numeric = value.parse::<u32>().map_err(|_| invalid())?;
            let index = if operand == value {
                numeric
            } else if operand.strip_prefix('"').and_then(|s| s.strip_suffix('"')) == Some(value) {
                let index = self.interface_index(value).ok_or_else(invalid)?;
                if index != numeric && numeric.to_string() == value {
                    self.numeric_oif_names.insert(handle, numeric);
                }
                index
            } else {
                return Err(invalid());
            };
            *rule
                .pointer_mut("/expr/0/match/right")
                .ok_or_else(invalid)? = Value::from(index);
        }
        Ok(())
    }
}

fn supply_comments(table: &mut Value, text: &str) -> io::Result<()> {
    let rows = table
        .get_mut("nftables")
        .and_then(Value::as_array_mut)
        .ok_or_else(invalid)?;
    let lines: Vec<_> = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .collect();
    if lines.iter().any(|line| line.starts_with("flags ")) {
        return Err(invalid());
    }
    for row in rows {
        for kind in ["table", "chain"] {
            let Some(fields) = row.get_mut(kind) else {
                continue;
            };
            let fields = fields.as_object_mut().ok_or_else(invalid)?;
            let header = if kind == "table" {
                format!("table inet {TABLE}")
            } else {
                let name = fields
                    .get("name")
                    .and_then(Value::as_str)
                    .ok_or_else(invalid)?;
                if name != "output" && !LAN_CHAINS.contains(&name) {
                    return Err(invalid());
                }
                format!("chain {name}")
            };
            let handle = fields
                .get("handle")
                .and_then(Value::as_u64)
                .ok_or_else(invalid)?;
            let header = format!("{header} {{ # handle {handle}");
            let mut candidates = lines
                .windows(2)
                .filter_map(|pair| (pair[0] == header).then_some(pair[1]));
            let comment = candidates
                .next()
                .and_then(|line| line.strip_prefix("comment \""))
                .and_then(|value| value.strip_suffix('"'))
                .filter(|value| valid_token(value))
                .ok_or_else(invalid)?;
            if candidates.next().is_some() {
                return Err(invalid());
            }
            if let Some(existing) = fields.get("comment") {
                if existing.as_str() != Some(comment) {
                    return Err(invalid());
                }
            } else {
                fields.insert("comment".into(), Value::String(comment.into()));
            }
        }
    }
    Ok(())
}

fn transaction_input(input: &[u8]) -> io::Result<File> {
    if input.len() > MAX_INPUT {
        return Err(invalid());
    }
    // A bounded anonymous file avoids a blocking pipe or a named file with
    // policy data on disk. Pass it by descriptor to the allowlisted process.
    let descriptor =
        unsafe { libc::memfd_create(c"nelomai-killswitch".as_ptr(), libc::MFD_CLOEXEC) };
    if descriptor < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut file = unsafe { File::from_raw_fd(descriptor) };
    file.write_all(input)?;
    file.rewind()?;
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    #[test]
    fn largest_supported_policy_fits_the_native_batch_input() {
        use crate::backend::linux_killswitch::{create_batch, MAX_PREFIXES};
        let prefix: ipnet::IpNet = "1234:2345:3456:4567:5678:6789:789a:89ab/128"
            .parse()
            .unwrap();
        let mut protected = vec![prefix; MAX_PREFIXES - 1];
        protected.push("255.255.255.254/32".parse().unwrap());
        let bypass = vec![prefix; MAX_PREFIXES];
        let batch =
            create_batch("0123456789abcdef0123456789abcdef", &protected, &bypass, &[]).unwrap();
        assert!(transaction_input(batch.as_bytes()).is_ok());
    }

    #[test]
    fn bounded_batch_input_is_rewound_and_can_exceed_pipe_capacity() {
        let bytes = vec![b'x'; 128 * 1024];
        let mut file = transaction_input(&bytes).unwrap();
        let mut received = Vec::new();
        file.read_to_end(&mut received).unwrap();
        assert_eq!(received, bytes);
        assert!(transaction_input(&vec![0; MAX_INPUT + 1]).is_err());
    }
}

#[cfg(test)]
mod packet_tests {
    use super::super::{render_claim, Digest, Owner, RecoveryTraffic, Sha256};
    use super::*;
    use crate::backend::linux_boot_identity;
    use crate::member_network::policy::LanBypass;
    use ipnet::IpNet;
    use nelomai_client_tunnel::redundancy::SessionScope;
    use nelomai_contracts::RuntimeSlot;
    use std::{
        ffi::CString,
        net::UdpSocket,
        os::{
            fd::{AsRawFd, OwnedFd},
            unix::fs::PermissionsExt,
        },
    };

    #[test]
    #[ignore = "requires Linux with nft, ip and CAP_SYS_ADMIN for a fresh network namespace"]
    fn acknowledged_legacy_numeric_shadow_can_be_replaced_or_released() {
        assert_eq!(
            unsafe { libc::unshare(libc::CLONE_NEWNET) },
            0,
            "{}",
            io::Error::last_os_error()
        );
        ip(&["link", "set", "lo", "up"]);
        let tunnel = path(3, "nlm-awga", "ks-a-rx");
        let lan = path(4, "ks-lan", "ks-lan-rx");
        for ifindex in [tunnel.index, lan.index] {
            let shadow = ifindex.to_string();
            ip(&["link", "add", &shadow, "type", "dummy"]);
            assert_ne!(ifindex, index(&shadow));
        }

        let protected = ["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()];
        let links = [("nlm-awga", tunnel.index)];
        let lan_proofs = [LanBypass {
            network: "2001:db8:4::/64".parse().unwrap(),
            interface: "ks-lan".into(),
            ifindex: lan.index,
        }];
        let traffic = RecoveryTraffic {
            lan: &lan_proofs,
            ..Default::default()
        };
        let boot = linux_boot_identity().unwrap();
        for migrate in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
            let open = || {
                Owner::open(
                    dir.path(),
                    SessionScope {
                        runtime: RuntimeSlot::Latest,
                        runtime_generation: 1,
                        session_id: "00000000-0000-4000-8000-000000000011".into(),
                        connection_generation: 1,
                    },
                    unsafe { libc::geteuid() },
                    &boot,
                    NativeNft::default(),
                )
                .unwrap()
            };
            let mut original = open();
            let (mut claim, legacy_batch) =
                render_claim(&protected, &[], &links, traffic, None).unwrap();
            original.nft.begin_operation();
            // Write the original nft syntax without the new index literal normalization.
            original
                .nft
                .run(
                    &["-f", "-"],
                    Some(&legacy_batch),
                    Instant::now() + COMMAND_BUDGET,
                )
                .unwrap();
            let table = original.nft.inspect().unwrap().unwrap();
            let handle = entries(&table)
                .unwrap()
                .iter()
                .find_map(|row| row.pointer("/table/handle").and_then(Value::as_u64))
                .unwrap();
            claim.batch_hash = Sha256::digest(legacy_batch.as_bytes()).into();
            original.persist(Some(claim.clone())).unwrap();
            assert!(original.applied().is_err());
            assert!(original.disarm().is_err());
            claim.handle = Some(handle);
            original.persist(Some(claim)).unwrap();
            drop(original);

            assert_eq!(
                tunnel.send(false).unwrap_err().raw_os_error(),
                Some(libc::EPERM)
            );
            assert_eq!(
                lan.send(true).unwrap_err().raw_os_error(),
                Some(libc::EPERM)
            );
            let mut reopened = open();
            let status_error = super::super::super::status_error(reopened.status().unwrap_err());
            assert_eq!(
                status_error.code(),
                nelomai_client_tunnel::LEGACY_LINUX_OIF_POLICY
            );
            if migrate {
                assert!(reopened.applied().unwrap());
                reopened
                    .replace_policy(&protected, &[], &links, traffic)
                    .unwrap();
                assert!(reopened.status().unwrap());
                tunnel.observe(false);
                lan.observe(true);

                // A rewrite of the same handle and comment cannot make a
                // freshly acknowledged guard eligible for legacy recovery.
                reopened.nft.begin_operation();
                let table = reopened.nft.inspect().unwrap().unwrap();
                let rule = entries(&table)
                    .unwrap()
                    .iter()
                    .filter_map(|row| row.get("rule"))
                    .find(|row| {
                        row.pointer("/expr/1/match/right").and_then(Value::as_str)
                            == Some("nlm-awga")
                    })
                    .unwrap();
                let handle = rule["handle"].as_u64().unwrap();
                let comment = rule["comment"].as_str().unwrap();
                let rewrite = |index: &str| {
                    format!("replace rule inet {TABLE} output handle {handle} oif {index} oifname \"nlm-awga\" accept comment \"{comment}\"\n")
                };
                reopened
                    .nft
                    .run(
                        &["-f", "-"],
                        Some(&rewrite(&tunnel.index.to_string())),
                        Instant::now() + COMMAND_BUDGET,
                    )
                    .unwrap();
                let status_error =
                    super::super::super::status_error(reopened.status().unwrap_err());
                assert_eq!(status_error.code(), "desktop_killswitch_unconfirmed");
                assert!(reopened.disarm().is_err());
                assert!(reopened
                    .replace_policy(&protected, &[], &links, traffic)
                    .is_err());
                reopened
                    .nft
                    .run(
                        &["-f", "-"],
                        Some(&rewrite(&format!("\"{:016}\"", tunnel.index))),
                        Instant::now() + COMMAND_BUDGET,
                    )
                    .unwrap();
            }
            reopened.disarm().unwrap();
            assert!(!open().status().unwrap());
        }
    }

    #[test]
    #[ignore = "requires Linux with nft, ip and CAP_SYS_ADMIN for a fresh network namespace"]
    fn native_guard_blocks_physical_ipv4_and_ipv6_until_explicit_stop() {
        // Abort before configuring anything unless we have a private network
        // namespace. Every child inherits it from this test thread.
        assert_eq!(
            unsafe { libc::unshare(libc::CLONE_NEWNET) },
            0,
            "{}",
            io::Error::last_os_error()
        );
        ip(&["link", "set", "lo", "up"]);
        let physical = path(2, "ks-physical", "ks-phy-rx");
        let primary = path(3, "nlm-awga", "ks-a-rx");
        let standby = path(4, "nlm-awgb", "ks-b-rx");
        for device in [&physical, &primary, &standby] {
            for ipv6 in [false, true] {
                device.observe(ipv6);
            }
        }

        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let boot = linux_boot_identity().unwrap();
        let open = || {
            super::super::Owner::open(
                dir.path(),
                SessionScope {
                    runtime: RuntimeSlot::Latest,
                    runtime_generation: 1,
                    session_id: "00000000-0000-4000-8000-000000000011".into(),
                    connection_generation: 1,
                },
                unsafe { libc::geteuid() },
                &boot,
                NativeNft::default(),
            )
            .unwrap()
        };
        let mut unrelated = NativeNft::default();
        unrelated.begin_operation();
        unrelated.apply("create table inet ks_foreign\n").unwrap();

        let links = [("nlm-awga", primary.index), ("nlm-awgb", standby.index)];
        let protected: [IpNet; 2] = ["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()];
        let mut guard = open();
        guard.arm(&protected, &[], &links).unwrap();
        drop(guard);
        let mut reopened = open();
        reopened.arm(&protected, &[], &links).unwrap();
        for ipv6 in [false, true] {
            assert_eq!(
                physical.send(ipv6).unwrap_err().raw_os_error(),
                Some(libc::EPERM)
            );
            primary.observe(ipv6);
            standby.observe(ipv6);
        }

        // A fresh device with the reserved name does not inherit the
        // permission after either owned member disappears.
        ip(&["link", "del", "nlm-awga"]);
        ip(&["link", "del", "nlm-awgb"]);
        let replacement = path(3, "nlm-awga", "ks-a-rx");
        assert_ne!(replacement.index, primary.index);
        for ipv6 in [false, true] {
            assert_eq!(
                replacement.send(ipv6).unwrap_err().raw_os_error(),
                Some(libc::EPERM)
            );
            assert_eq!(
                physical.send(ipv6).unwrap_err().raw_os_error(),
                Some(libc::EPERM)
            );
        }
        reopened.disarm().unwrap();
        reopened.disarm().unwrap();
        for ipv6 in [false, true] {
            physical.observe(ipv6);
        }
        let current = unrelated
            .json(&["-j", "list", "tables"], Instant::now() + COMMAND_BUDGET)
            .unwrap();
        let names: Vec<_> = entries(&current)
            .unwrap()
            .iter()
            .filter_map(|row| row.pointer("/table/name").and_then(Value::as_str))
            .collect();
        assert_eq!(names, ["ks_foreign"]);
    }

    fn ip(args: &[&str]) {
        let path = ["/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip"]
            .into_iter()
            .find(|path| std::path::Path::new(path).is_file())
            .expect("iproute2 unavailable");
        let output = Command::new(path).args(args).output().unwrap();
        assert!(
            output.status.success(),
            "ip {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    fn index(name: &str) -> u32 {
        let name = CString::new(name).unwrap();
        let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
        assert_ne!(index, 0);
        index
    }

    struct PathFixture {
        subnet: u8,
        index: u32,
        peer_index: u32,
    }

    fn path(subnet: u8, name: &str, peer: &str) -> PathFixture {
        ip(&["link", "add", name, "type", "veth", "peer", "name", peer]);
        let mac = format!("02:00:00:00:{subnet:02x}:02");
        ip(&["link", "set", peer, "address", &mac]);
        ip(&["link", "set", peer, "up"]);
        ip(&["link", "set", name, "up"]);
        ip(&[
            "-4",
            "address",
            "add",
            &format!("192.0.{subnet}.1/24"),
            "dev",
            name,
        ]);
        ip(&[
            "-6",
            "address",
            "add",
            &format!("2001:db8:{subnet}::1/64"),
            "dev",
            name,
            "nodad",
        ]);
        ip(&[
            "-4",
            "neigh",
            "replace",
            &format!("192.0.{subnet}.2"),
            "lladdr",
            &mac,
            "dev",
            name,
            "nud",
            "permanent",
        ]);
        ip(&[
            "-6",
            "neigh",
            "replace",
            &format!("2001:db8:{subnet}::2"),
            "lladdr",
            &mac,
            "dev",
            name,
            "nud",
            "permanent",
        ]);
        PathFixture {
            subnet,
            index: index(name),
            peer_index: index(peer),
        }
    }

    impl PathFixture {
        fn send(&self, ipv6: bool) -> io::Result<usize> {
            let subnet = self.subnet;
            let (source, destination) = if ipv6 {
                (
                    format!("[2001:db8:{subnet}::1]:0"),
                    format!("[2001:db8:{subnet}::2]:33441"),
                )
            } else {
                (
                    format!("192.0.{subnet}.1:0"),
                    format!("192.0.{subnet}.2:33441"),
                )
            };
            UdpSocket::bind(source)?.send_to(b"nelomai-test", destination)
        }

        fn observe(&self, ipv6: bool) {
            let ether_type: u16 = if ipv6 { 0x86dd } else { 0x0800 };
            let socket = unsafe {
                libc::socket(
                    libc::AF_PACKET,
                    libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
                    i32::from(ether_type.to_be()),
                )
            };
            assert!(socket >= 0, "{}", io::Error::last_os_error());
            let socket = unsafe { OwnedFd::from_raw_fd(socket) };
            let mut addr: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
            addr.sll_family = libc::AF_PACKET as _;
            addr.sll_protocol = ether_type.to_be();
            addr.sll_ifindex = self.peer_index.try_into().unwrap();
            let bind = unsafe {
                libc::bind(
                    socket.as_raw_fd(),
                    (&addr as *const libc::sockaddr_ll).cast(),
                    std::mem::size_of_val(&addr) as _,
                )
            };
            assert_eq!(bind, 0, "{}", io::Error::last_os_error());
            self.send(ipv6).unwrap();
            let deadline = Instant::now() + Duration::from_secs(2);
            let mut buffer = [0; 2048];
            loop {
                let remaining = deadline.saturating_duration_since(Instant::now());
                let mut poll = libc::pollfd {
                    fd: socket.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                assert_eq!(
                    unsafe { libc::poll(&mut poll, 1, remaining.as_millis() as i32) },
                    1,
                    "test datagram did not reach veth peer"
                );
                let len = unsafe {
                    libc::recv(
                        socket.as_raw_fd(),
                        buffer.as_mut_ptr().cast(),
                        buffer.len(),
                        libc::MSG_DONTWAIT,
                    )
                };
                if len > 0 && buffer[..len as usize].ends_with(b"nelomai-test") {
                    break;
                }
            }
        }
    }
}

#[cfg(test)]
mod command_diagnostics_tests {
    use super::*;
    use crate::member_network::diagnostic::{PairFailure, Stage};

    #[test]
    fn nft_command_records_signal_termination() {
        let error = NativeNft::run_at(
            "/bin/sh",
            &["-c", "kill -TERM $$"],
            None,
            Instant::now() + COMMAND_BUDGET,
        )
        .unwrap_err();
        assert_eq!(
            PairFailure::from_io(Stage::FirewallRules, &error).to_string(),
            "stage=firewall_rules; origin=firewall_rules; cause=linux_nft_command_signaled; native_status=Some(15)"
        );
    }

    #[test]
    fn nft_command_failure_retains_the_exit_code_without_process_text() {
        let error = NativeNft::run_at(
            "/bin/sh",
            &["-c", "echo private-output >&2; exit 23"],
            None,
            Instant::now() + COMMAND_BUDGET,
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Other);
        assert_eq!(
            PairFailure::from_io(Stage::FirewallRules, &error).to_string(),
            "stage=firewall_rules; origin=firewall_rules; cause=linux_nft_command_failed; native_status=Some(23)"
        );
    }
}
