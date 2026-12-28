//! Private pair route adapter. Not constructed by the service until Linux pair
//! lifecycle, resolver and reverse-path-filter ownership are connected.

use ipnet::IpNet;
use nelomai_client_tunnel::redundancy::{driver::RouteRefreshError, network::*};
use serde_json::{Map, Value};
use std::{io, net::IpAddr};

pub mod bindings;
mod dns;
mod physical;
pub use physical::PhysicalRoutes;
pub(crate) use physical::{ipv6_ra_lan_route, kernel_lan_route};
#[cfg(target_os = "linux")]
pub(crate) use physical::{optional_ipv6_lan, retain_current_ipv6_lan, SplitBypasses};

#[cfg(test)]
mod allocator_tests;

pub trait LinuxNetworkCommands {
    fn set_route_io_deadline(&mut self, _deadline: Option<std::time::Instant>) {}
    fn ip(&mut self, args: &[String]) -> io::Result<String>;
    fn busctl(&mut self, _args: &[String]) -> io::Result<String> {
        Err(io::ErrorKind::Unsupported.into())
    }
    fn interface_name(&self, index: u32) -> io::Result<String>;
    fn interface_index(&self, name: &str) -> io::Result<u32>;
}

/// Assigned by the privileged owner, never accepted from application IPC.
/// The enclosing session must persist these bindings with its native identity.
#[derive(Clone)]
pub struct MemberTable {
    pub interface: u32,
    pub name: String,
    pub table: u32,
    pub priority: u32,
}

pub struct LinuxNetwork<C> {
    pub commands: C,
    members: Vec<MemberTable>,
    allocator: Option<bindings::BindingAllocator>,
    closing: bool,
}

impl<C: LinuxNetworkCommands> LinuxNetwork<C> {
    /// Read-only preflight before any member launch or route mutation.
    pub fn resolve_policy(
        &mut self,
        options: &nelomai_client_tunnel::DesktopTunnelOptions,
        endpoints: &[IpAddr],
        owned: &[RouteValue],
    ) -> io::Result<super::session::NetworkPolicy> {
        self.verify_resolver()?;
        let physical = self.resolve_physical_routes(options, endpoints, owned)?;
        Ok(super::session::NetworkPolicy {
            exclusions: physical.exclusions,
            split_bypasses: physical.split_bypasses,
            lan_bypasses: physical.lan_bypasses,
            existing: physical.existing,
            retained_routes: physical.retained_routes,
            dns_services: Vec::new(),
            metric: 42,
        })
    }
    pub fn new(commands: C, members: impl IntoIterator<Item = MemberTable>) -> io::Result<Self> {
        let mut result = Self {
            commands,
            members: Vec::new(),
            allocator: None,
            closing: false,
        };
        for member in members {
            result.register_member(member)?;
        }
        Ok(result)
    }
    pub fn with_allocator(commands: C, allocator: bindings::BindingAllocator) -> io::Result<Self> {
        let mut result = Self::new(
            commands,
            allocator.bindings().iter().map(|b| MemberTable {
                interface: b.index,
                name: b.name.clone(),
                table: b.table,
                priority: b.priority,
            }),
        )?;
        result.closing = allocator.is_recovering();
        result.allocator = Some(allocator);
        Ok(result)
    }
    /// Register only after the privileged factory has persisted a freshly
    /// captured member identity and free table/priority assignment. No network
    /// commands here; empty/primary-only construction never waits for standby.
    /// Replacing a live binding is deliberately not an adoption/recovery path.
    pub fn register_member(&mut self, member: MemberTable) -> io::Result<()> {
        if self.allocator.is_some() || self.closing {
            return Err(invalid());
        }
        self.insert_member(member)
    }
    fn insert_member(&mut self, member: MemberTable) -> io::Result<()> {
        if self.members.len() >= 2
            || member.interface == 0
            || !valid_name(&member.name)
            || member.table <= 255
            || !(1..32766).contains(&member.priority)
            || self.members.iter().any(|m| {
                m.interface == member.interface
                    || m.name == member.name
                    || m.table == member.table
                    || m.priority == member.priority
            })
        {
            return Err(invalid());
        }
        self.members.push(member);
        Ok(())
    }
    pub fn member_rule(&self, interface: u32, ipv6: bool) -> io::Result<NetworkValue> {
        let m = self.member(interface)?;
        Ok(NetworkValue::BoundRule(BoundRuleValue {
            ipv6,
            priority: m.priority,
            table: m.table,
            interface,
        }))
    }
    fn member(&self, interface: u32) -> io::Result<&MemberTable> {
        self.members
            .iter()
            .find(|m| m.interface == interface)
            .ok_or_else(invalid)
    }
    fn table(&self, scope: RouteScope) -> io::Result<u32> {
        match scope {
            RouteScope::Global | RouteScope::LinuxMainPriority(_) => Ok(254),
            RouteScope::Member(i) => Ok(self.member(i)?.table),
            RouteScope::WindowsInterface(_) => Err(invalid()),
        }
    }
    fn name(&self, interface: u32) -> io::Result<String> {
        let name = self.commands.interface_name(interface)?;
        if !valid_name(&name) || self.commands.interface_index(&name)? != interface {
            return Err(invalid());
        }
        if self
            .members
            .iter()
            .any(|m| m.interface == interface && m.name != name)
        {
            return Err(invalid());
        }
        Ok(name)
    }
    fn rule_name(&self, interface: u32) -> io::Result<(&str, bool)> {
        let m = self.member(interface)?;
        match self.commands.interface_index(&m.name) {
            Ok(index) if index == interface => Ok((&m.name, false)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok((&m.name, true)),
            _ => Err(invalid()),
        }
    }
    fn read_route(
        &mut self,
        destination: IpNet,
        scope: RouteScope,
    ) -> io::Result<Option<NetworkValue>> {
        self.read_route_mode(destination, scope, false)
    }
    fn read_route_mode(
        &mut self,
        destination: IpNet,
        scope: RouteScope,
        retained: bool,
    ) -> io::Result<Option<NetworkValue>> {
        self.table(scope)?;
        let text = self.commands.ip(&[
            "-j".into(),
            "-N".into(),
            family(destination.addr().is_ipv6()).into(),
            "route".into(),
            "show".into(),
            "table".into(),
            "all".into(),
            "exact".into(),
            destination.to_string(),
        ])?;
        self.route_from_rows(destination, scope, retained, &rows(&text)?, true)
    }
    fn route_from_rows(
        &self,
        destination: IpNet,
        scope: RouteScope,
        retained: bool,
        rows: &[Value],
        exact: bool,
    ) -> io::Result<Option<NetworkValue>> {
        let table = self.table(scope)?;
        let mut result = None;
        let mut static_protocol = true;
        for row in rows {
            let row = row.as_object().ok_or_else(invalid)?;
            // A table-specific dump can fail when the table has never existed.
            // Dump all tables and filter, rather than treating command failures
            // as an empty routing table. Main table may be omitted by iproute2.
            let actual_table = if row.contains_key("table") {
                number(row, "table")?
            } else {
                254
            };
            if actual_table != table {
                continue;
            }
            let dst = string(row, "dst")?;
            let actual = if dst == "default" {
                if destination.addr().is_ipv4() {
                    "0.0.0.0/0"
                } else {
                    "::/0"
                }
                .parse()
                .map_err(|_| invalid())?
            } else {
                dst.parse::<IpNet>()
                    .or_else(|_| dst.parse::<IpAddr>().map(IpNet::from))
                    .map_err(|_| invalid())?
            };
            if actual != destination {
                // Exact queries must not disguise an unexpected row as absence.
                // A grouped dump legitimately includes unrelated destinations.
                if exact {
                    return Err(invalid());
                }
                continue;
            }
            let metric = row
                .get("metric")
                .map(|_| number(row, "metric"))
                .transpose()?
                .unwrap_or(0);
            if matches!(scope, RouteScope::LinuxMainPriority(priority) if metric != priority) {
                continue;
            }
            let mut accepted = vec![
                "dst", "dev", "gateway", "protocol", "scope", "metric", "flags", "type", "table",
                "pref",
            ];
            if retained {
                accepted.extend(["prefsrc", "expires", "metrics"]);
                physical::validate_metadata(row, destination)?;
            }
            only_keys(row, &accepted)?;
            if !retained {
                static_protocol = number(row, "protocol")? == 4;
            }
            if row.get("type").is_some_and(|v| v != "unicast")
                || row
                    .get("flags")
                    .is_some_and(|v| v.as_array().is_none_or(|a| !a.is_empty()))
                    && !(retained && ipv6_ra_lan_route(row, destination))
                || row.get("pref").is_some_and(|v| v != "medium")
                || (row.contains_key("table") && number(row, "table")? != table)
            {
                return Err(invalid());
            }
            let name = string(row, "dev")?;
            let interface = self.commands.interface_index(name)?;
            if self.name(interface)? != name
                || matches!(scope,RouteScope::Member(i) if i != interface)
            {
                return Err(invalid());
            }
            let gateway = row
                .get("gateway")
                .map(|v| {
                    v.as_str()
                        .ok_or_else(invalid)?
                        .parse::<IpAddr>()
                        .map_err(|_| invalid())
                })
                .transpose()?;
            if gateway.is_some_and(|g| g.is_ipv4() != destination.addr().is_ipv4()) {
                return Err(invalid());
            }
            if let Some(native_scope) = row.get("scope") {
                let expected = if gateway.is_none() { "link" } else { "global" };
                let expected_numeric = if gateway.is_none() { 253 } else { 0 };
                if native_scope != expected && number(row, "scope")? != expected_numeric {
                    return Err(invalid());
                }
            }
            if let Some(NetworkValue::Route(previous)) = &result {
                if !retained || previous.metric == metric {
                    return Err(invalid());
                }
                if previous.metric < metric {
                    continue;
                }
            }
            result = Some(NetworkValue::Route(RouteValue {
                destination,
                scope,
                interface,
                gateway,
                metric,
            }));
        }
        if !static_protocol {
            // A single, completely decoded native row with another protocol
            // proves that the static receipt has lost its precondition.
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                NetworkPreconditionChanged,
            ));
        }
        Ok(result)
    }
    fn verify_member_rule_row(
        &self,
        row: &serde_json::Map<String, Value>,
        member: &MemberTable,
    ) -> io::Result<()> {
        only_keys(
            row,
            &[
                "priority",
                "src",
                "table",
                "protocol",
                "oif",
                "oif_detached",
            ],
        )?;
        let (name, absent) = self.rule_name(member.interface)?;
        if string(row, "src")? != "all"
            || number(row, "table")? != member.table
            || number(row, "protocol")? != 4
            || string(row, "oif")? != name
            || row.contains_key("oif_detached") != absent
            || row.get("oif_detached").is_some_and(|v| !v.is_null())
        {
            return Err(invalid());
        }
        Ok(())
    }

    fn read_rule(&mut self, ipv6: bool, priority: u32) -> io::Result<Option<NetworkValue>> {
        let member = self
            .members
            .iter()
            .find(|m| m.priority == priority)
            .ok_or_else(invalid)?
            .clone();
        let text = self.commands.ip(&[
            "-j".into(),
            "-N".into(),
            family(ipv6).into(),
            "rule".into(),
            "show".into(),
        ])?;
        let mut result = None;
        for row in rows(&text)? {
            let row = row.as_object().ok_or_else(invalid)?;
            if number(row, "priority")? != priority {
                continue;
            }
            self.verify_member_rule_row(row, &member)?;
            if result
                .replace(self.member_rule(member.interface, ipv6)?)
                .is_some()
            {
                return Err(invalid());
            }
        }
        Ok(result)
    }
    fn validate(&self, value: &NetworkValue) -> io::Result<()> {
        match value {
            NetworkValue::Route(r) => {
                if self.member(r.interface).is_err()
                    || r.gateway.is_some()
                    || r.destination != r.destination.trunc()
                    || r.gateway
                        .is_some_and(|g| g.is_ipv4() != r.destination.addr().is_ipv4())
                    || matches!(r.scope,RouteScope::Member(i) if i!=r.interface)
                    || matches!(r.scope, RouteScope::LinuxMainPriority(priority) if priority != r.metric)
                {
                    return Err(invalid());
                }
                self.table(r.scope)?;
            }
            NetworkValue::BoundRule(r) if self.member_rule(r.interface, r.ipv6)? == *value => {}
            _ => return Err(invalid()),
        }
        Ok(())
    }
    fn mutate(&mut self, add: bool, value: &NetworkValue) -> io::Result<()> {
        let action = if add { "add" } else { "del" };
        let args = match value {
            NetworkValue::Route(r) => {
                let mut args = vec![
                    family(r.destination.addr().is_ipv6()).into(),
                    "route".into(),
                    action.into(),
                    r.destination.to_string(),
                    "table".into(),
                    self.table(r.scope)?.to_string(),
                    "dev".into(),
                    self.name(r.interface)?,
                    "metric".into(),
                    r.metric.to_string(),
                    "proto".into(),
                    "4".into(),
                ];
                if r.destination.addr().is_ipv4() {
                    args.extend(["scope".into(), "link".into()]);
                }
                args
            }
            NetworkValue::BoundRule(r) => vec![
                family(r.ipv6).into(),
                "rule".into(),
                action.into(),
                "priority".into(),
                r.priority.to_string(),
                "oif".into(),
                self.rule_name(r.interface)?.0.into(),
                "lookup".into(),
                r.table.to_string(),
                "protocol".into(),
                "4".into(),
            ],
            _ => return Err(invalid()),
        };
        self.commands.ip(&args)?;
        Ok(())
    }
}

impl<C: LinuxNetworkCommands> NetworkSystem for LinuxNetwork<C> {
    fn set_route_io_deadline(&mut self, deadline: Option<std::time::Instant>) {
        self.commands.set_route_io_deadline(deadline);
    }

    fn check_main_routes(
        &mut self,
        present: &[&RouteValue],
        target: &[&RouteValue],
        observe_lost: &mut dyn FnMut(&RouteValue),
    ) -> io::Result<()> {
        use std::collections::{HashMap, HashSet};
        let prefixes: HashSet<_> = present
            .iter()
            .chain(target)
            .map(|r| r.destination)
            .collect();
        let owned: HashMap<_, _> = present
            .iter()
            .map(|&r| ((r.destination, r.metric), r))
            .collect();
        let conflict = || io::Error::other("foreign_route_conflict");
        let mut conflicted = false;
        for ipv6 in [false, true] {
            if !prefixes
                .iter()
                .any(|prefix| prefix.addr().is_ipv6() == ipv6)
            {
                continue;
            }
            // Data AllowedIPs may include a family that physical endpoint
            // discovery did not need. Check its RPDB as part of FIB validation.
            self.verify_main_rules(ipv6)?;
            let text = self.commands.ip(&[
                "-j".into(),
                "-N".into(),
                family(ipv6).into(),
                "route".into(),
                "show".into(),
                "table".into(),
                "main".into(),
            ])?;
            let mut matching = HashMap::new();
            for row in rows(&text)? {
                let object = row.as_object().ok_or_else(invalid)?;
                let prefix = physical::destination(object, ipv6)?;
                if !prefixes.contains(&prefix) {
                    continue;
                }
                let metric = object
                    .get("metric")
                    .map(|_| number(object, "metric"))
                    .transpose()?
                    .unwrap_or(0);
                let key = (prefix, metric);
                if !owned.contains_key(&key) {
                    conflicted = true;
                    continue;
                }
                matching
                    .entry(key)
                    .and_modify(|row| *row = None)
                    .or_insert(Some(row));
            }
            for (&(prefix, metric), &expected) in &owned {
                if prefix.addr().is_ipv6() != ipv6 {
                    continue;
                }
                let lost = match matching.remove(&(prefix, metric)) {
                    None => true,
                    Some(None) => {
                        conflicted = true;
                        continue;
                    }
                    Some(Some(row)) => match self.route_from_rows(
                        prefix,
                        expected.scope,
                        false,
                        std::slice::from_ref(&row),
                        true,
                    ) {
                        Ok(value) => value != Some(NetworkValue::Route(expected.clone())),
                        Err(error)
                            if error
                                .get_ref()
                                .is_some_and(|error| error.is::<NetworkPreconditionChanged>()) =>
                        {
                            true
                        }
                        Err(_) => {
                            conflicted = true;
                            continue;
                        }
                    },
                };
                if lost {
                    observe_lost(expected);
                    conflicted = true;
                }
            }
        }
        if conflicted {
            Err(conflict())
        } else {
            Ok(())
        }
    }

    fn member_started(
        &mut self,
        slot: nelomai_client_tunnel::redundancy::Slot,
        interface: u32,
    ) -> io::Result<()> {
        if self.closing || self.allocator.as_ref().is_some_and(|a| a.is_recovering()) {
            return Err(invalid());
        }
        if self.allocator.is_none() {
            return self.member(interface).map(|_| ());
        }
        let name = self.name(interface)?;
        let slot = match slot {
            nelomai_client_tunnel::redundancy::Slot::A => {
                nelomai_contracts::dispatcher::TunnelSlot::A
            }
            nelomai_client_tunnel::redundancy::Slot::B => {
                nelomai_contracts::dispatcher::TunnelSlot::B
            }
        };
        if self
            .allocator
            .as_ref()
            .ok_or_else(invalid)?
            .bindings()
            .iter()
            .any(|b| b.slot == slot)
        {
            // This slot already has its durable reservation. Revalidate the
            // exact identity/journal without querying unrelated native tables.
            let occupied = bindings::Occupancy::parse("[]", "[]", "[]", "[]")?;
            let b = self
                .allocator
                .as_mut()
                .ok_or_else(invalid)?
                .reserve(slot, interface, &name, &occupied)?;
            let m = self.member(interface)?;
            return if m.name == b.name && m.table == b.table && m.priority == b.priority {
                Ok(())
            } else {
                Err(invalid())
            };
        }
        let mut dumps = Vec::with_capacity(4);
        for kind in ["route", "rule"] {
            for family in ["-4", "-6"] {
                let mut args = vec![
                    "-j".into(),
                    "-N".into(),
                    family.into(),
                    kind.into(),
                    "show".into(),
                ];
                if kind == "route" {
                    args.extend(["table".into(), "all".into()]);
                }
                dumps.push(self.commands.ip(&args)?);
            }
        }
        let occupied = bindings::Occupancy::parse(&dumps[0], &dumps[1], &dumps[2], &dumps[3])?;
        // Occupancy queries can be slow. Do not bind an identity replaced while
        // they ran; the native adapter will also recheck before each mutation.
        if self.name(interface)? != name {
            return Err(invalid());
        }
        let b = self
            .allocator
            .as_mut()
            .ok_or_else(invalid)?
            .reserve(slot, interface, &name, &occupied)?;
        if self.members.iter().any(|m| m.interface == interface) {
            let m = self.member(interface)?;
            if m.name != b.name || m.table != b.table || m.priority != b.priority {
                return Err(invalid());
            }
            return Ok(());
        }
        self.insert_member(MemberTable {
            interface,
            name: b.name,
            table: b.table,
            priority: b.priority,
        })
    }
    fn member_stopped(
        &mut self,
        slot: nelomai_client_tunnel::redundancy::Slot,
        interface: u32,
    ) -> io::Result<()> {
        if interface == 0 {
            return Err(invalid());
        }
        if let Some(allocator) = &mut self.allocator {
            let slot = match slot {
                nelomai_client_tunnel::redundancy::Slot::A => {
                    nelomai_contracts::dispatcher::TunnelSlot::A
                }
                nelomai_client_tunnel::redundancy::Slot::B => {
                    nelomai_contracts::dispatcher::TunnelSlot::B
                }
            };
            let binding = allocator
                .bindings()
                .iter()
                .find(|b| b.slot == slot)
                .cloned();
            let Some(binding) = binding else {
                // Retried acknowledgement of an already released member is
                // harmless, but must not alias the surviving member's index.
                return if self.members.iter().any(|m| m.interface == interface) {
                    Err(invalid())
                } else {
                    Ok(())
                };
            };
            if binding.index != interface {
                return Err(invalid());
            }
            // The caller confirmed exact native stop and route/rule/DNS
            // absence. Do not remove the published mapping before durable ack.
            allocator.release(&binding)?;
        }
        self.members.retain(|m| m.interface != interface);
        Ok(())
    }
    fn session_closed(&mut self) -> io::Result<()> {
        self.closing = true;
        if let Some(allocator) = &mut self.allocator {
            for binding in allocator.bindings().to_vec() {
                allocator.release(&binding)?;
                self.members.retain(|m| m.interface != binding.index);
            }
        }
        self.members.clear();
        Ok(())
    }
    fn dns_resources(
        &self,
        interface: u32,
        servers: &[IpAddr],
        services: &[String],
    ) -> io::Result<Vec<NetworkValue>> {
        self.member(interface)?;
        if !services.is_empty() {
            return Err(invalid());
        }
        if servers.is_empty() {
            return Ok(Vec::new());
        }
        Ok(vec![
            NetworkValue::LinkDns(LinkDnsValue {
                interface,
                servers: servers.to_vec(),
            }),
            NetworkValue::LinkDnsRoute(interface),
        ])
    }
    fn verify_physical_endpoint(
        &mut self,
        endpoint: IpAddr,
        retained: &[RouteValue],
    ) -> io::Result<()> {
        let expected = super::session::expected_egress(endpoint, retained)?;
        let text = self.commands.ip(&[
            "-j".into(),
            "-N".into(),
            family(endpoint.is_ipv6()).into(),
            "route".into(),
            "get".into(),
            endpoint.to_string(),
        ])?;
        let rows = rows(&text)?;
        let [row] = rows.as_slice() else {
            return Err(invalid());
        };
        let row = row.as_object().ok_or_else(invalid)?;
        let dst = string(row, "dst")?
            .parse::<IpAddr>()
            .map_err(|_| invalid())?;
        let gateway = row
            .get("gateway")
            .map(|_| {
                string(row, "gateway")?
                    .parse::<IpAddr>()
                    .map_err(|_| invalid())
            })
            .transpose()?;
        if dst != endpoint
            || self.name(expected.interface)? != string(row, "dev")?
            || gateway != expected.gateway
            || row.get("type").is_some_and(|v| v != "unicast")
            || row.get("table").is_some() && number(row, "table")? != 254
        {
            return Err(io::Error::other("physical_route_changed"));
        }
        Ok(())
    }

    fn verify_retained_route(&mut self, route: &RouteValue) -> io::Result<bool> {
        if route.scope != RouteScope::Global {
            return Err(invalid());
        }
        Ok(self.read_route_mode(route.destination, route.scope, true)?
            == Some(NetworkValue::Route(route.clone())))
    }
    fn route_resources(&self, mut route: RouteValue) -> io::Result<Vec<NetworkValue>> {
        if route.scope == RouteScope::Global {
            // Linux keys these rows by priority as well as prefix. Give each
            // interface a stable priority so promotion can add before delete.
            route.metric = route
                .metric
                .checked_add(route.interface)
                .ok_or_else(invalid)?;
            route.scope = RouteScope::LinuxMainPriority(route.metric);
        }
        let mut values = vec![NetworkValue::Route(route.clone())];
        self.validate(&values[0])?;
        if let RouteScope::Member(interface) = route.scope {
            values.push(self.member_rule(interface, route.destination.addr().is_ipv6())?);
        }
        Ok(values)
    }
    fn read(&mut self, key: &ResourceKey) -> io::Result<Option<NetworkValue>> {
        match key {
            ResourceKey::Route(destination, scope) => self.read_route(*destination, *scope),
            ResourceKey::BoundRule { ipv6, priority } => self.read_rule(*ipv6, *priority),
            ResourceKey::LinkDns(_) | ResourceKey::LinkDnsRoute(_) => self.read_link_dns(key),
            ResourceKey::Dns(_) => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "pair_dns_not_connected",
            )),
        }
    }
    fn read_many(&mut self, keys: &[ResourceKey]) -> io::Result<Vec<Option<NetworkValue>>> {
        let mut values = Vec::with_capacity(keys.len());
        self.read_many_observed(keys, &mut |_, value| values.push(value))?;
        Ok(values)
    }

    fn read_many_observed(
        &mut self,
        keys: &[ResourceKey],
        observe: &mut dyn FnMut(&ResourceKey, Option<NetworkValue>),
    ) -> io::Result<()> {
        // These dumps belong only to this read-only call. In particular, CAS
        // and each post-write read continue to issue fresh exact native reads.
        let mut snapshots: [Option<Vec<Value>>; 2] = [None, None];
        for key in keys {
            let value = if let ResourceKey::Route(destination, scope) = key {
                self.table(*scope)?;
                let ipv6 = destination.addr().is_ipv6();
                let snapshot = &mut snapshots[usize::from(ipv6)];
                if snapshot.is_none() {
                    let text = self.commands.ip(&[
                        "-j".into(),
                        "-N".into(),
                        family(ipv6).into(),
                        "route".into(),
                        "show".into(),
                        "table".into(),
                        "all".into(),
                    ])?;
                    *snapshot = Some(rows(&text)?);
                }
                self.route_from_rows(
                    *destination,
                    *scope,
                    false,
                    snapshot.as_ref().ok_or_else(invalid)?,
                    false,
                )
            } else {
                self.read(key)
            };
            match value {
                Ok(value) => observe(key, value),
                Err(error) => {
                    if error
                        .get_ref()
                        .is_some_and(|source| source.is::<NetworkPreconditionChanged>())
                    {
                        observe(key, None);
                    }
                    return Err(error);
                }
            }
        }
        Ok(())
    }
    fn compare_exchange(
        &mut self,
        key: &ResourceKey,
        before: Option<&NetworkValue>,
        after: Option<&NetworkValue>,
    ) -> io::Result<()> {
        self.compare_exchange_prepared(key, before, after, None)
            .map_err(Into::into)
    }

    fn compare_exchange_prepared(
        &mut self,
        key: &ResourceKey,
        before: Option<&NetworkValue>,
        after: Option<&NetworkValue>,
        prepare: Option<&mut dyn FnMut() -> io::Result<()>>,
    ) -> Result<(), RouteRefreshError> {
        let unchanged = RouteRefreshError::Unchanged;
        if matches!(key, ResourceKey::LinkDns(_) | ResourceKey::LinkDnsRoute(_)) {
            return self.compare_link_dns(key, before, after, prepare);
        }
        for value in [before, after].into_iter().flatten() {
            if value.key() != *key {
                return Err(unchanged(invalid()));
            }
            self.validate(value).map_err(unchanged)?;
        }
        if let Some(value) = after {
            match value {
                NetworkValue::Route(r) => {
                    self.name(r.interface).map_err(unchanged)?;
                }
                NetworkValue::BoundRule(r) => {
                    self.name(r.interface).map_err(unchanged)?;
                }
                _ => return Err(unchanged(invalid())),
            }
        }
        if before == after {
            return self.prepare_exchange(key, before, None);
        }
        self.prepare_exchange(key, before, prepare)?;
        if let Some(value) = before {
            self.mutate(false, value)?;
        }
        if let Some(value) = after {
            if let Err(error) = self.mutate(true, value) {
                if matches!(value, NetworkValue::Route(_))
                    && error.kind() == io::ErrorKind::AlreadyExists
                {
                    return Err(if before.is_none() {
                        unchanged(error)
                    } else {
                        RouteRefreshError::RouteAddConflict(error)
                    });
                }
                return Err(error.into());
            }
        }
        Ok(())
    }
}
fn family(ipv6: bool) -> &'static str {
    if ipv6 {
        "-6"
    } else {
        "-4"
    }
}
fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 15
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-.:".contains(&b))
}
fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid_linux_pair_network_state",
    )
}
fn rows(text: &str) -> io::Result<Vec<Value>> {
    if text.len() > 8 * 1024 * 1024 {
        return Err(invalid());
    }
    let rows: Vec<Value> = serde_json::from_str(text).map_err(|_| invalid())?;
    if rows.len() > 32768 {
        return Err(invalid());
    }
    Ok(rows)
}
fn string<'a>(row: &'a Map<String, Value>, key: &str) -> io::Result<&'a str> {
    row.get(key).and_then(Value::as_str).ok_or_else(invalid)
}
fn number(row: &Map<String, Value>, key: &str) -> io::Result<u32> {
    let value = row.get(key).ok_or_else(invalid)?;
    if let Some(n) = value.as_u64() {
        return u32::try_from(n).map_err(|_| invalid());
    }
    let text = value.as_str().ok_or_else(invalid)?;
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid());
    }
    text.parse().map_err(|_| invalid())
}
fn only_keys(row: &Map<String, Value>, keys: &[&str]) -> io::Result<()> {
    if row.keys().any(|k| !keys.contains(&k.as_str())) {
        Err(invalid())
    } else {
        Ok(())
    }
}

/// Uses the same allowlisted executable discovery and bounded subprocess seam
/// as the existing Linux route manager. Unit tests never construct this type.
#[cfg(target_os = "linux")]
pub struct NativeLinuxCommands {
    ip: std::path::PathBuf,
    ip_deadline: Option<std::time::Instant>,
}
#[cfg(target_os = "linux")]
impl NativeLinuxCommands {
    pub fn new() -> io::Result<Self> {
        Ok(Self {
            ip: crate::routes::ip_command()
                .map_err(|_| io::Error::other("ip_command_unavailable"))?,
            ip_deadline: None,
        })
    }

    fn command_timeout(&self) -> io::Result<std::time::Duration> {
        let timeout = self
            .ip_deadline
            .map_or(crate::process::COMMAND_TIMEOUT, |end| {
                end.saturating_duration_since(std::time::Instant::now())
                    .min(crate::process::COMMAND_TIMEOUT)
            });
        if timeout.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        Ok(timeout)
    }

    fn with_ip_budget(mut self, budget: std::time::Duration) -> Self {
        self.ip_deadline = Some(std::time::Instant::now() + budget);
        self
    }
}
#[cfg(target_os = "linux")]
impl LinuxNetworkCommands for NativeLinuxCommands {
    fn set_route_io_deadline(&mut self, deadline: Option<std::time::Instant>) {
        self.ip_deadline = deadline;
    }

    fn busctl(&mut self, args: &[String]) -> io::Result<String> {
        use std::os::unix::fs::MetadataExt;
        let program = ["/usr/bin/busctl", "/bin/busctl"]
            .into_iter()
            .find(|path| {
                std::fs::metadata(path).is_ok_and(|m| {
                    m.is_file() && m.uid() == 0 && m.mode() & 0o022 == 0 && m.mode() & 0o111 != 0
                })
            })
            .ok_or_else(|| io::Error::new(io::ErrorKind::Unsupported, "busctl_unavailable"))?;
        let output = crate::process::output_with_timeout(
            std::process::Command::new(program)
                .args([
                    "--system",
                    "--no-pager",
                    "--json=short",
                    "--timeout=5",
                    "--allow-interactive-authorization=no",
                ])
                .args(args)
                .env("LANG", "C")
                .env("LC_ALL", "C"),
            self.command_timeout()?,
        )?;
        if !output.status.success() {
            return Err(io::Error::other("linux_pair_resolver_command_failed"));
        }
        String::from_utf8(output.stdout).map_err(|_| invalid())
    }
    fn ip(&mut self, args: &[String]) -> io::Result<String> {
        let timeout = self.command_timeout()?;
        let output = crate::process::output_with_timeout(
            std::process::Command::new(&self.ip)
                .args(args)
                .env("LANG", "C")
                .env("LC_ALL", "C"),
            timeout,
        )?;
        if !output.status.success()
            && args.get(1).is_some_and(|resource| resource == "route")
            && args.get(2).is_some_and(|action| action == "add")
            && output
                .stderr
                .split(|byte| *byte == b'\n')
                .any(|line| line == b"RTNETLINK answers: File exists")
        {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        if !output.status.success() {
            return Err(io::Error::other("linux_pair_network_command_failed"));
        }
        String::from_utf8(output.stdout).map_err(|_| invalid())
    }
    fn interface_name(&self, index: u32) -> io::Result<String> {
        if index == 0 {
            return Err(invalid());
        }
        let mut buffer = [0 as libc::c_char; libc::IF_NAMESIZE];
        if unsafe { libc::if_indextoname(index, buffer.as_mut_ptr()) }.is_null() {
            let error = io::Error::last_os_error();
            return Err(
                if matches!(error.raw_os_error(), Some(libc::ENXIO | libc::ENODEV)) {
                    io::ErrorKind::NotFound.into()
                } else {
                    error
                },
            );
        }
        unsafe { std::ffi::CStr::from_ptr(buffer.as_ptr()) }
            .to_str()
            .map(str::to_string)
            .map_err(|_| invalid())
    }
    fn interface_index(&self, name: &str) -> io::Result<u32> {
        if !valid_name(name) {
            return Err(invalid());
        }
        let name = std::ffi::CString::new(name).map_err(|_| invalid())?;
        let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
        if index == 0 {
            let error = io::Error::last_os_error();
            return Err(
                if matches!(error.raw_os_error(), Some(libc::ENXIO | libc::ENODEV)) {
                    io::ErrorKind::NotFound.into()
                } else {
                    error
                },
            );
        }
        Ok(index)
    }
}

#[cfg(test)]
mod tests;
