//! Render the Linux killswitch transaction. Native application and
//! lifecycle ownership are separate from rendering the policy.

use super::forward_nat_reply::owned_name;
use crate::forward_nat::valid_token;
use ipnet::IpNet;
use std::{fmt::Write as _, io, net::SocketAddr};

const TABLE: &str = "nelomai_killswitch";
const MAX_PREFIXES: usize = 16_384;
const MAX_PEERS: usize = 16;

#[derive(Clone, Copy, Default)]
pub(super) struct RecoveryTraffic<'a> {
    pub(super) peers: &'a [SocketAddr],
    pub(super) panel_uid: Option<u32>,
}

/// Pass the original protected destinations and the effective, explicitly
/// authorized split exclusions. An existing physical route is not an
/// exclusion. Interface names and indexes come from current native ownership
/// proof; this function validates their representation, not their ownership.
#[cfg(test)]
fn create_batch(
    owner: &str,
    protected: &[IpNet],
    bypass: &[IpNet],
    interfaces: &[(&str, u32)],
) -> io::Result<String> {
    render_batch(
        owner,
        protected,
        bypass,
        interfaces,
        RecoveryTraffic::default(),
    )
}

fn render_batch(
    owner: &str,
    protected: &[IpNet],
    bypass: &[IpNet],
    interfaces: &[(&str, u32)],
    traffic: RecoveryTraffic<'_>,
) -> io::Result<String> {
    if !valid_token(owner)
        || protected.len() > MAX_PREFIXES
        || bypass.len() > MAX_PREFIXES
        || !protected.iter().any(|net| matches!(net, IpNet::V4(_)))
        || !protected.iter().any(|net| matches!(net, IpNet::V6(_)))
        || protected
            .iter()
            .chain(bypass)
            .any(|net| *net != net.trunc())
        || traffic.panel_uid == Some(0)
        || traffic.peers.len() > MAX_PEERS
        || traffic.peers.iter().any(|peer| !valid_peer(*peer))
        || interfaces.len() > 2
        || interfaces
            .iter()
            .enumerate()
            .any(|(position, &(name, index))| {
                !owned_name(name)
                    || !(1..=i32::MAX as u32).contains(&index)
                    || interfaces[..position]
                        .iter()
                        .any(|&(other_name, other_index)| {
                            name == other_name || index == other_index
                        })
            })
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid_killswitch_policy",
        ));
    }

    // One nftables transaction. Exclusive table creation must fail on a
    // collision, before any rules are appended to a preexisting table.
    let mut batch = format!(
        "create table inet {TABLE} {{ comment \"{owner}\"; }}\n\
         add chain inet {TABLE} output {{ type filter hook output priority filter; policy accept; comment \"{owner}\"; }}\n"
    );
    let mut position = 0;
    let mut rule = |expression: std::fmt::Arguments<'_>| {
        writeln!(
            &mut batch,
            "add rule inet {TABLE} output {expression} comment \"{owner}:{position}\""
        )
        .unwrap();
        position += 1;
    };

    rule(format_args!("oifname \"lo\" accept"));
    for (name, index) in interfaces {
        rule(format_args!("oif {index} oifname \"{name}\" accept"));
    }
    // Narrow link-configuration traffic. There is no system-DNS or
    // established-flow exemption.
    rule(format_args!(
        "ip daddr 255.255.255.255 udp sport 68 udp dport 67 accept"
    ));
    rule(format_args!(
        "ip6 daddr ff02::1:2 udp sport 546 udp dport 547 accept"
    ));
    rule(format_args!("ip6 daddr {{ fe80::/10, ff02::/16 }} ip6 hoplimit 255 meta l4proto ipv6-icmp icmpv6 type {{ 133, 135, 136 }} accept"));
    for endpoint in traffic.peers {
        let address = endpoint.ip();
        let protocol = if address.is_ipv4() { "ip" } else { "ip6" };
        let port = endpoint.port();
        rule(format_args!(
            "{protocol} daddr {address} udp dport {port} accept"
        ));
    }
    if let Some(uid) = traffic.panel_uid {
        let panel = nelomai_contracts::PANEL_BACKUP_ADDRESS;
        rule(format_args!(
            "meta skuid {uid} ip daddr {panel} tcp dport 443 accept"
        ));
    }
    for (networks, verdict) in [(bypass, "accept"), (protected, "drop")] {
        for network in networks {
            let family = match network {
                IpNet::V4(_) => "ip",
                IpNet::V6(_) => "ip6",
            };
            rule(format_args!("{family} daddr {network} {verdict}"));
        }
    }
    Ok(batch)
}

fn valid_peer(peer: SocketAddr) -> bool {
    let address = peer.ip();
    peer.port() != 0
        && !address.is_unspecified()
        && !address.is_loopback()
        && !address.is_multicast()
        && match peer {
            SocketAddr::V4(peer) => !peer.ip().is_broadcast(),
            SocketAddr::V6(peer) => {
                peer.flowinfo() == 0 && peer.scope_id() == 0 && !peer.ip().is_unicast_link_local()
            }
        }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OWNER: &str = "0123456789abcdef0123456789abcdef";
    const CHAIN: &str = "add rule inet nelomai_killswitch output ";

    fn nets<const N: usize>(values: [&str; N]) -> [IpNet; N] {
        values.map(|value| value.parse().unwrap())
    }

    fn full_tunnel() -> [IpNet; 2] {
        nets(["0.0.0.0/0", "::/0"])
    }

    fn rules(batch: &str) -> Vec<&str> {
        batch
            .lines()
            .filter_map(|line| line.strip_prefix(CHAIN))
            .enumerate()
            .map(|(position, rule)| {
                rule.strip_suffix(&format!(" comment \"{OWNER}:{position}\""))
                    .unwrap()
            })
            .collect()
    }

    #[test]
    fn exclusive_inet_table_contains_only_the_owned_local_output_chain() {
        let batch = create_batch(OWNER, &full_tunnel(), &[], &[]).unwrap();
        let mut lines = batch.lines();
        assert_eq!(
            lines.next().unwrap(),
            format!("create table inet nelomai_killswitch {{ comment \"{OWNER}\"; }}")
        );
        assert_eq!(
            lines.next().unwrap(),
            format!("add chain inet nelomai_killswitch output {{ type filter hook output priority filter; policy accept; comment \"{OWNER}\"; }}")
        );
        assert!(lines.all(|line| line.starts_with(CHAIN)));
    }

    #[test]
    fn both_ready_members_are_matched_by_name_and_index_before_both_family_drops() {
        let batch = create_batch(
            OWNER,
            &full_tunnel(),
            &[],
            &[("nlm-awgb", 42), ("nlm-awga", 41)],
        )
        .unwrap();
        let rules = rules(&batch);
        assert!(rules.contains(&"oif 41 oifname \"nlm-awga\" accept"));
        assert!(rules.contains(&"oif 42 oifname \"nlm-awgb\" accept"));
        assert_eq!(
            &rules[rules.len() - 2..],
            ["ip daddr 0.0.0.0/0 drop", "ip6 daddr ::/0 drop"]
        );
    }

    #[test]
    fn total_loss_keeps_both_drops_and_only_explicit_split_exceptions() {
        let bypass = nets(["192.0.2.0/24", "2001:db8:1::/48"]);
        let batch = create_batch(OWNER, &full_tunnel(), &bypass, &[]).unwrap();
        let rules = rules(&batch);
        assert_eq!(
            rules,
            [
                "oifname \"lo\" accept",
                "ip daddr 255.255.255.255 udp sport 68 udp dport 67 accept",
                "ip6 daddr ff02::1:2 udp sport 546 udp dport 547 accept",
                "ip6 daddr { fe80::/10, ff02::/16 } ip6 hoplimit 255 meta l4proto ipv6-icmp icmpv6 type { 133, 135, 136 } accept",
                "ip daddr 192.0.2.0/24 accept",
                "ip6 daddr 2001:db8:1::/48 accept",
                "ip daddr 0.0.0.0/0 drop",
                "ip6 daddr ::/0 drop",
            ]
        );
    }

    #[test]
    fn one_ready_tunnel_keeps_the_configured_destination_scope() {
        let protected = nets(["198.51.100.0/24", "2001:db8:20::/48"]);
        let bypass = nets(["198.51.100.83/32"]);
        let batch = create_batch(OWNER, &protected, &bypass, &[("nlm-wg0", 37)]).unwrap();
        let rules = rules(&batch);
        assert!(rules.contains(&"oif 37 oifname \"nlm-wg0\" accept"));
        assert_eq!(
            &rules[rules.len() - 3..],
            [
                "ip daddr 198.51.100.83/32 accept",
                "ip daddr 198.51.100.0/24 drop",
                "ip6 daddr 2001:db8:20::/48 drop",
            ],
        );
    }

    #[test]
    fn split_exclusions_are_bounded_independently_of_the_protected_prefixes() {
        let mut bypass = vec!["192.0.2.0/24".parse().unwrap(); MAX_PREFIXES];
        assert!(create_batch(OWNER, &full_tunnel(), &bypass, &[]).is_ok());
        bypass.push(bypass[0]);
        assert_eq!(
            create_batch(OWNER, &full_tunnel(), &bypass, &[])
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput,
        );
    }

    #[test]
    fn recovery_allows_only_literal_udp_peers_and_the_panel_tls_tuple_for_the_broker() {
        let peers = [
            "198.51.100.10:51820".parse().unwrap(),
            "[2001:db8::10]:12345".parse().unwrap(),
        ];
        let batch = render_batch(
            OWNER,
            &full_tunnel(),
            &[],
            &[],
            RecoveryTraffic {
                peers: &peers,
                panel_uid: Some(1001),
            },
        )
        .unwrap();
        let rules = rules(&batch);
        assert!(rules.contains(&"ip daddr 198.51.100.10 udp dport 51820 accept"));
        assert!(rules.contains(&"ip6 daddr 2001:db8::10 udp dport 12345 accept"));
        let panel = format!(
            "meta skuid 1001 ip daddr {} tcp dport 443 accept",
            nelomai_contracts::PANEL_BACKUP_ADDRESS
        );
        assert!(rules.contains(&panel.as_str()));
        assert!(!rules.iter().any(|rule| rule.contains("dport 53 ")));
        assert!(render_batch(
            OWNER,
            &full_tunnel(),
            &[],
            &[],
            RecoveryTraffic {
                peers: &["0.0.0.0:51820".parse().unwrap()],
                panel_uid: None,
            }
        )
        .is_err());
    }

    #[test]
    fn rejects_ambiguous_links_and_inputs_that_would_widen_the_policy() {
        let protected = full_tunnel();
        for (protected, bypass, interfaces) in [
            (&protected[..1], &[][..], &[][..]),
            (&protected[..], &nets(["192.0.2.1/24"])[..], &[][..]),
            (&protected[..], &[][..], &[("en0", 10)][..]),
            (&protected[..], &[][..], &[("nlm-awga", 0)][..]),
            (
                &protected[..],
                &[][..],
                &[("nlm-awga", 10), ("nlm-awgb", 10)][..],
            ),
            (
                &protected[..],
                &[][..],
                &[("nlm-awga", 10), ("nlm-awga", 11)][..],
            ),
        ] {
            assert_eq!(
                create_batch(OWNER, protected, bypass, interfaces)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidInput,
            );
        }
        assert_eq!(
            create_batch("foreign\"\nflush ruleset", &protected, &[], &[])
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput,
        );
    }
}

mod owner;

#[cfg(target_os = "linux")]
mod service;
#[cfg(target_os = "linux")]
pub(crate) use service::{Guard, PeerPolicy};
