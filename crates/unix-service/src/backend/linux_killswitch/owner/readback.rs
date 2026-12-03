use super::Nft;
use crate::forward_nat::valid_name;
use ipnet::IpNet;
use serde_json::{Map, Value};
use std::{fmt::Write as _, net::IpAddr};

/// Called only after the complete native ruleset matches the saved digest.
#[cfg(target_os = "linux")]
pub(super) fn flat_destination_accept(row: &Value) -> bool {
    let Some([matcher, verdict]) = row
        .pointer("/rule/expr")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
    else {
        return false;
    };
    verdict.get("accept").is_some_and(Value::is_null)
        && matches!(
            matcher
                .pointer("/match/left/payload/protocol")
                .and_then(Value::as_str),
            Some("ip" | "ip6")
        )
        && matcher
            .pointer("/match/left/payload/field")
            .and_then(Value::as_str)
            == Some("daddr")
}

/// Reconstruct the generated rule text from nft's JSON representation.
/// Only equivalent native spellings of the matches we generate are accepted.
pub(super) fn expression(nft: &impl Nft, json: &Value) -> Option<String> {
    let (last, matches) = json.as_array()?.split_last()?;
    let verdict = match one_field(last)? {
        ("accept", Value::Null) => "accept".into(),
        ("drop", Value::Null) => "drop".into(),
        ("jump", target) => {
            let ("target", name) = one_field(target)? else {
                return None;
            };
            let name = name.as_str()?;
            super::LAN_CHAINS.contains(&name).then_some(())?;
            format!("jump {name}")
        }
        _ => return None,
    };
    let mut rule = String::new();
    for (position, statement) in matches.iter().enumerate() {
        let ("match", parts) = one_field(statement)? else {
            return None;
        };
        let parts = parts.as_object()?;
        if parts.len() != 3 {
            return None;
        }
        let operator = parts.get("op")?.as_str()?;
        let right = parts.get("right")?;
        let left = one_field(parts.get("left")?)?;
        if left.0 == "rt" {
            let family = routing_family(left.1)?;
            let zero = super::super::address_with_bit(family == "ip", 0);
            if operator != "!=" || right.as_str()?.parse::<IpAddr>().ok()? != zero {
                return None;
            }
            write!(rule, "rt {family} nexthop != {zero} ").ok()?;
            continue;
        }
        if operator != "==" && !(operator == "in" && set(right).is_some()) {
            return None;
        }
        match left {
            ("meta", key) => {
                let ("key", key) = one_field(key)? else {
                    return None;
                };
                match key.as_str()? {
                    "oifname" => {
                        let name = right.as_str()?;
                        if !valid_name(name) {
                            return None;
                        }
                        write!(rule, "oifname \"{name}\" ").ok()?;
                    }
                    "oif" => {
                        // nft prints interface indexes as names while the link
                        // exists, even when requested to use numeric output.
                        let index =
                            number(right).or_else(|| nft.interface_index(right.as_str()?))?;
                        if !(1..=i32::MAX as u32).contains(&index) {
                            return None;
                        }
                        write!(rule, "oif {index} ").ok()?;
                    }
                    "skuid" => write!(rule, "meta skuid {} ", number(right)?).ok()?,
                    "l4proto"
                        if (number(right) == Some(58)
                            || matches!(right.as_str(), Some("ipv6-icmp" | "icmpv6")))
                            && matches.get(position + 1).is_some_and(icmpv6_type_match) =>
                    {
                        // Some nft versions retain this redundant match.
                    }
                    _ => return None,
                }
            }
            ("payload", value) => {
                let (protocol, field) = payload_fields(value)?;
                match (protocol, field) {
                    ("ip" | "ip6", "daddr") => {
                        let ipv4 = protocol == "ip";
                        let address = if let Some(items) = set(right) {
                            let mut networks = items
                                .iter()
                                .map(|item| network(item, ipv4))
                                .collect::<Option<Vec<_>>>()?;
                            networks.sort_unstable();
                            format!(
                                "{{ {} }}",
                                networks
                                    .iter()
                                    .map(ToString::to_string)
                                    .collect::<Vec<_>>()
                                    .join(", ")
                            )
                        } else {
                            let net = network(right, ipv4)?;
                            if matches.len() == 1 || net.prefix_len() != net.max_prefix_len() {
                                net.to_string()
                            } else {
                                net.addr().to_string()
                            }
                        };
                        write!(rule, "{protocol} daddr {address} ").ok()?;
                    }
                    ("ip6", "hoplimit") | ("udp" | "tcp", "sport" | "dport") => {
                        write!(rule, "{protocol} {field} {} ", number(right)?).ok()?;
                    }
                    ("icmpv6", "type") => {
                        let mut types = set(right)?
                            .iter()
                            .map(icmpv6_type)
                            .collect::<Option<Vec<_>>>()?;
                        types.sort_unstable();
                        write!(
                            rule,
                            "meta l4proto ipv6-icmp icmpv6 type {{ {} }} ",
                            types
                                .iter()
                                .map(ToString::to_string)
                                .collect::<Vec<_>>()
                                .join(", ")
                        )
                        .ok()?;
                    }
                    _ => return None,
                }
            }
            _ => return None,
        }
    }
    rule.push_str(&verdict);
    Some(rule)
}

pub(super) fn lan_check(chain: &str, json: &Value) -> Option<String> {
    let ipv4 = match chain {
        "lan4" => true,
        "lan6" => false,
        _ => return None,
    };
    let family = super::super::ip_family(ipv4);
    let rules = json.as_array()?.as_slice();
    if let [verdict] = rules {
        return (one_field(verdict)? == ("accept", &Value::Null)).then(|| "accept".into());
    }
    let [destination, nexthop, verdict] = rules else {
        return None;
    };
    (one_field(verdict)? == ("return", &Value::Null)).then_some(())?;
    let (destination_mask, destination_set) = bit_check(destination, family, false)?;
    let (nexthop_mask, nexthop_set) = bit_check(nexthop, family, true)?;
    (destination_mask == nexthop_mask && destination_set != nexthop_set)
        .then(|| super::super::lan_mismatch(destination_mask, destination_set))
}

fn bit_check(rule: &Value, family: &str, routing: bool) -> Option<(IpAddr, bool)> {
    let ("match", parts) = one_field(rule)? else {
        return None;
    };
    let parts = parts.as_object()?;
    (parts.len() == 3).then_some(())?;
    let set = match parts.get("op")?.as_str()? {
        "==" => false,
        "!=" => true,
        _ => return None,
    };
    let left = parts.get("left")?;
    let right = parts.get("right")?;
    let ipv4 = family == "ip";
    let zero = super::super::address_with_bit(ipv4, 0);
    let (value, mask) = match one_field(left)? {
        ("&", operands) => {
            let [value, mask] = operands.as_array()?.as_slice() else {
                return None;
            };
            (right.as_str()?.parse::<IpAddr>().ok()? == zero).then_some(())?;
            (value, mask.as_str()?.parse::<IpAddr>().ok()?)
        }
        _ => {
            // nft turns the highest-bit mask into a one-bit prefix.
            let prefix = network(right, ipv4)?;
            (prefix.addr() == zero && prefix.prefix_len() == 1).then_some(())?;
            (
                left,
                super::super::address_with_bit(ipv4, 1 << if ipv4 { 31 } else { 127 }),
            )
        }
    };
    let valid_source = match one_field(value)? {
        ("rt", query) if routing => routing_family(query)? == family,
        ("payload", payload) if !routing => payload_fields(payload)? == (family, "daddr"),
        _ => false,
    };
    (valid_source && mask.is_ipv4() == ipv4).then_some((mask, set))
}

fn routing_family(value: &Value) -> Option<&str> {
    let fields = value.as_object()?;
    (fields.len() == 2 && fields.get("key")?.as_str()? == "nexthop").then_some(())?;
    let family = fields.get("family")?.as_str()?;
    matches!(family, "ip" | "ip6").then_some(family)
}

fn payload_fields(value: &Value) -> Option<(&str, &str)> {
    let fields = value.as_object()?;
    (fields.len() == 2).then_some(())?;
    Some((
        fields.get("protocol")?.as_str()?,
        fields.get("field")?.as_str()?,
    ))
}

fn icmpv6_type_match(value: &Value) -> bool {
    value
        .pointer("/match/left/payload")
        .and_then(payload_fields)
        == Some(("icmpv6", "type"))
}

fn icmpv6_type(value: &Value) -> Option<u32> {
    match value.as_str() {
        Some("nd-router-solicit") => Some(133),
        Some("nd-neighbor-solicit") => Some(135),
        Some("nd-neighbor-advert") => Some(136),
        _ => number(value),
    }
}

fn one_field(value: &Value) -> Option<(&str, &Value)> {
    let fields: &Map<_, _> = value.as_object()?;
    (fields.len() == 1).then_some(())?;
    fields
        .iter()
        .next()
        .map(|(key, value)| (key.as_str(), value))
}

fn number(value: &Value) -> Option<u32> {
    value
        .as_u64()
        .and_then(|number| u32::try_from(number).ok())
        .or_else(|| value.as_str()?.parse().ok())
}

fn set(value: &Value) -> Option<&[Value]> {
    let ("set", values) = one_field(value)? else {
        return None;
    };
    Some(values.as_array()?.as_slice())
}

fn network(value: &Value, ipv4: bool) -> Option<IpNet> {
    let net = if let Some(address) = value.as_str() {
        IpNet::from(address.parse::<IpAddr>().ok()?)
    } else {
        let ("prefix", prefix) = one_field(value)? else {
            return None;
        };
        let prefix = prefix.as_object()?;
        (prefix.len() == 2).then_some(())?;
        let address = prefix.get("addr")?.as_str()?.parse().ok()?;
        let length = u8::try_from(number(prefix.get("len")?)?).ok()?;
        IpNet::new(address, length).ok()?
    };
    (net == net.trunc() && net.addr().is_ipv4() == ipv4).then_some(net)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn lan_readback_recognizes_native_prefix_optimization_and_rejects_changed_checks() {
        let mut rule = json!([
            {"match": {
                "op": "==",
                "left": {"payload": {"protocol": "ip6", "field": "daddr"}},
                "right": {"prefix": {"addr": "::", "len": 1}}
            }},
            {"match": {
                "op": "!=",
                "left": {"rt": {"family": "ip6", "key": "nexthop"}},
                "right": {"prefix": {"addr": "::", "len": 1}}
            }},
            {"return": null}
        ]);
        let canonical = "ip6 daddr & 8000:: == :: rt ip6 nexthop & 8000:: != :: return";
        assert_eq!(lan_check("lan6", &rule).as_deref(), Some(canonical));
        assert_eq!(lan_check("lan4", &rule), None);

        rule[1]["match"]["left"] = json!({"&": [
            {"rt": {"family": "ip6", "key": "nexthop"}},
            "8000::"
        ]});
        rule[1]["match"]["right"] = json!("::");
        assert_eq!(lan_check("lan6", &rule).as_deref(), Some(canonical));
        rule[1]["match"]["left"]["&"][1] = json!("4000::");
        assert_eq!(lan_check("lan6", &rule), None);
        rule[1]["match"]["left"]["&"][1] = json!("8000::");
        rule[2] = json!({"accept": null});
        assert_eq!(lan_check("lan6", &rule), None);
    }
}
