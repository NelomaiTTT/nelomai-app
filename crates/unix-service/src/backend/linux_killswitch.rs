//! Build the first Linux killswitch transaction. Native application and
//! lifecycle ownership are separate from rendering the policy.

use super::forward_nat_reply::owned_name;
use crate::forward_nat::valid_token;
use ipnet::IpNet;
use std::{fmt::Write as _, io};

const TABLE: &str = "nelomai_killswitch";
const MAX_PREFIXES: usize = 16_384;

/// Pass the original protected destinations and the effective, explicitly
/// authorized split exclusions. An existing physical route is not an
/// exclusion. Interface names and indexes come from current native ownership
/// proof; this function validates their representation, not their ownership.
fn create_batch(
    owner: &str,
    protected: &[IpNet],
    bypass: &[IpNet],
    interfaces: &[(&str, u32)],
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
