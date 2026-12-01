use super::{entries, invalid, nft_row, Nft, TABLE};
use crate::{backend::linux_owner::trusted_ip_file, process::output_with_limit};
use serde_json::Value;
use std::{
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
        let path =
            Self::executable().ok_or_else(|| io::Error::other("killswitch_nft_unavailable"))?;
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
            return Err(io::Error::other("killswitch_nft_failed"));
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
            1 => self
                .json(
                    &["-j", "-a", "-n", "list", "table", "inet", TABLE],
                    deadline,
                )
                .map(Some),
            _ => Err(invalid()),
        }
    }

    fn apply(&mut self, input: &str) -> io::Result<()> {
        self.run(
            &["-f", "-"],
            Some(input),
            self.deadline.ok_or_else(invalid)?,
        )?;
        Ok(())
    }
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
    use super::*;
    use crate::backend::linux_boot_identity;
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
