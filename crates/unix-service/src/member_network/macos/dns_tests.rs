use super::*;
use nelomai_client_tunnel::redundancy::Slot;

const SERVICE: &str = "USB LAN";
const VPN: &str = "192.0.2.53";

#[derive(Default)]
struct Store(NetworkJournal);
impl NetworkJournalStore for Store {
    fn save(&mut self, journal: &NetworkJournal) -> io::Result<()> {
        self.0 = journal.clone();
        Ok(())
    }
}

fn owner(commands: Fixture) -> NetworkOwner<MacNetwork<Fixture>, Store> {
    NetworkOwner::fresh(MacNetwork { commands }, Store::default())
}

#[derive(Default)]
struct Fixture {
    servers: Vec<IpAddr>,
    native_reads: usize,
    cli_reads: usize,
    writes: Vec<Vec<String>>,
    fallback: bool,
    replaced: bool,
    edited: bool,
    ignore_write: bool,
}

impl MacNetworkCommands for Fixture {
    fn explicit_dns(&mut self, service: &str) -> io::Result<Option<(String, Vec<IpAddr>)>> {
        assert_eq!(service, SERVICE);
        self.native_reads += 1;
        if self.fallback {
            return Ok(None);
        }
        let id = if self.replaced && self.native_reads > 1 {
            "two"
        } else {
            "one"
        };
        if self.edited && self.native_reads > 1 {
            self.servers = vec!["192.0.2.99".parse().unwrap()];
        }
        Ok(Some((id.into(), self.servers.clone())))
    }

    fn run(&mut self, program: &str, args: &[String]) -> io::Result<String> {
        assert_eq!(program, "/usr/sbin/networksetup");
        assert_eq!(args[1], SERVICE);
        match args[0].as_str() {
            "-getdnsservers" => {
                self.cli_reads += 1;
                if self.servers.is_empty() {
                    return Ok(format!("There aren't any DNS Servers set on {SERVICE}.\n"));
                }
                Ok(self
                    .servers
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join("\n"))
            }
            "-setdnsservers" => {
                self.writes.push(args[2..].to_vec());
                if !self.ignore_write {
                    self.servers = if args[2..] == ["Empty"] {
                        Vec::new()
                    } else {
                        args[2..].iter().map(|s| s.parse().unwrap()).collect()
                    };
                }
                Ok(String::new())
            }
            _ => panic!("unexpected networksetup operation"),
        }
    }

    fn interface_name(&self, _: u32) -> io::Result<String> {
        unreachable!()
    }
    fn interface_index(&self, _: &str) -> io::Result<u32> {
        unreachable!()
    }
}

fn dns(servers: Vec<IpAddr>) -> NetworkValue {
    NetworkValue::Dns(DnsValue {
        service: SERVICE.into(),
        servers,
    })
}

#[test]
fn native_reads_keep_empty_and_ordered_dns_and_one_write_per_change() {
    for original in [vec![], vec!["2001:db8::1", "192.0.2.1", "2001:db8::2"]] {
        let baseline = original
            .iter()
            .map(|s| s.parse().unwrap())
            .collect::<Vec<_>>();
        let mut owner = owner(Fixture {
            servers: baseline.clone(),
            ..Default::default()
        });
        owner
            .select(Slot::A, vec![dns(vec![VPN.parse().unwrap()])])
            .unwrap();
        let reads_before = owner.system_mut().commands.native_reads;
        owner.cleanup_after_links_closed().unwrap();
        let commands = &owner.system_mut().commands;
        assert_eq!(commands.servers, baseline);
        let expected = if original.is_empty() {
            vec!["Empty"]
        } else {
            original
        };
        assert_eq!(commands.writes, [vec![VPN], expected]);
        assert_eq!(commands.cli_reads, 0);
        // Initial observation, final check before writing, and verification.
        assert!(commands.native_reads >= reads_before + 3);
    }
}

#[test]
fn changed_service_or_manual_edit_during_prepare_blocks_the_write() {
    for replaced in [false, true] {
        let mut system = MacNetwork {
            commands: Fixture {
                replaced,
                edited: !replaced,
                ..Default::default()
            },
        };
        let before = dns(vec![]);
        let after = dns(vec![VPN.parse().unwrap()]);
        let mut prepared = false;
        let result = system.compare_exchange_prepared(
            &before.key(),
            Some(&before),
            Some(&after),
            Some(&mut || {
                prepared = true;
                Ok(())
            }),
        );
        assert!(prepared);
        assert!(matches!(result, Err(RouteRefreshError::Unchanged(e))
            if e.get_ref().is_some_and(|s| s.is::<NetworkPreconditionChanged>())));
        assert!(system.commands.writes.is_empty());
    }
}

#[test]
fn unsupported_native_read_preserves_legacy_cli_and_detects_ignored_writes() {
    for fallback in [false, true] {
        let mut owner = owner(Fixture {
            fallback,
            ignore_write: true,
            ..Default::default()
        });
        assert!(owner
            .select(Slot::A, vec![dns(vec![VPN.parse().unwrap()])])
            .is_err());
        let commands = &owner.system_mut().commands;
        assert_eq!(commands.cli_reads > 0, fallback);
        assert_eq!(commands.writes, [vec![VPN]]);
    }
}

#[test]
fn stop_refuses_to_replace_a_manual_server_list() {
    let mut owner = owner(Fixture::default());
    owner
        .select(Slot::A, vec![dns(vec![VPN.parse().unwrap()])])
        .unwrap();
    let external = vec!["192.0.2.88".parse::<IpAddr>().unwrap()];
    owner.system_mut().commands.servers = external.clone();
    assert!(owner.cleanup_after_links_closed().is_err());
    assert_eq!(owner.system_mut().commands.servers, external);
    assert_eq!(owner.system_mut().commands.writes, [vec![VPN]]);
}

#[test]
fn ignored_restore_is_not_acknowledged_and_can_retry_after_restart() {
    let mut owner = owner(Fixture::default());
    owner
        .select(Slot::A, vec![dns(vec![VPN.parse().unwrap()])])
        .unwrap();
    owner.system_mut().commands.ignore_write = true;
    assert!(owner.cleanup_after_links_closed().is_err());
    assert!(owner.has_resources());
    let (mut system, store) = owner.into_parts();
    let saved = serde_json::to_vec(&store.0).unwrap();
    system.commands.ignore_write = false;
    system.commands.fallback = true;
    let mut restarted = NetworkOwner::recover(
        system,
        Store::default(),
        serde_json::from_slice(&saved).unwrap(),
    )
    .unwrap();
    restarted.cleanup_after_links_closed().unwrap();
    restarted.cleanup_after_links_closed().unwrap();
    assert!(!restarted.has_resources());
    let commands = &restarted.system_mut().commands;
    assert!(commands.servers.is_empty());
    assert!(commands.cli_reads > 0);
    assert_eq!(commands.writes, [vec![VPN], vec!["Empty"], vec!["Empty"]]);
}

#[cfg(target_os = "macos")]
#[test]
#[ignore = "read-only comparison against enabled services on this Mac"]
fn explicit_dns_matches_networksetup_read_only() {
    let mut system = MacNetwork {
        commands: NativeMacCommands,
    };
    let names = system
        .commands
        .run(
            "/usr/sbin/networksetup",
            &["-listallnetworkservices".into()],
        )
        .unwrap();
    let mut verified = 0;
    let mut fallback = 0;
    for service in names
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.starts_with('*') && !s.starts_with("An asterisk"))
    {
        let (NetworkValue::Dns(observed), id) = system.read_dns(service).unwrap() else {
            panic!("expected DNS observation");
        };
        let cli = system
            .commands
            .run(
                "/usr/sbin/networksetup",
                &["-getdnsservers".into(), service.into()],
            )
            .unwrap();
        let expected = cli
            .lines()
            .map(str::trim)
            .filter(|line| {
                !line.is_empty() && !line.starts_with("There aren't any DNS Servers set")
            })
            .map(str::parse::<IpAddr>)
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        // Keep host identifiers, service names and addresses out of test output.
        assert!(
            observed.servers == expected,
            "explicit server list differed"
        );
        let Some(id) = id else {
            fallback += 1;
            continue;
        };
        assert!(!id.is_empty());
        let later = system.commands.explicit_dns(service).unwrap();
        assert!(
            later == Some((id, expected)),
            "service changed during comparison"
        );
        verified += 1;
    }
    println!("Verified {verified} explicit DNS lists, {fallback} require fallback");
    assert!(verified > 0);
}
