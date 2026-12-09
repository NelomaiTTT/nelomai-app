//! Ordinary-mode routes use the same write-ahead owner and checked native
//! adapter as paired mode, but a separate journal and no DNS resources.
use crate::member_network::{
    journal::ScopedJournal,
    macos::{
        physical_endpoint, table_destination, AssignedLanPrefixes, MacNetwork, MacNetworkCommands,
        MacSplitBypasses,
    },
    policy::LanBypass,
};
use ipnet::IpNet;
use nelomai_client_tunnel::{
    intersect_route_prefixes,
    redundancy::{driver::RouteRefreshError, network::*, SessionScope, Slot},
    Ipv4RoutePlan,
};
use nelomai_contracts::RuntimeSlot;
use serde::{Deserialize, Serialize};
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::{
    collections::{BTreeSet, HashSet},
    fs, io,
    net::IpAddr,
    path::Path,
};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    boot: String,
    network: NetworkJournal,
}
struct Store {
    file: ScopedJournal<Record>,
    boot: String,
}
impl NetworkJournalStore for Store {
    fn save(&mut self, network: &NetworkJournal) -> io::Result<()> {
        self.file.save_state(&Record {
            boot: self.boot.clone(),
            network: network.clone(),
        })
    }
}

// Even a malformed journal must never confer resolver ownership on this path.
struct RoutesOnly<C>(MacNetwork<C>);
impl<C: MacNetworkCommands> NetworkSystem for RoutesOnly<C> {
    fn journal_each_write(&self) -> bool {
        true
    }

    fn observe_routes_on_close(&self) -> bool {
        true
    }

    fn batch_initial_route_adds(&self) -> bool {
        true
    }

    fn read(&mut self, key: &ResourceKey) -> io::Result<Option<NetworkValue>> {
        if !matches!(key, ResourceKey::Route(_, RouteScope::Global)) {
            return Err(invalid());
        }
        self.0.read(key)
    }
    fn read_many(&mut self, keys: &[ResourceKey]) -> io::Result<Vec<Option<NetworkValue>>> {
        if keys
            .iter()
            .any(|key| !matches!(key, ResourceKey::Route(_, RouteScope::Global)))
        {
            return Err(invalid());
        }
        self.0.read_many(keys)
    }

    fn read_many_observed(
        &mut self,
        keys: &[ResourceKey],
        observe: &mut dyn FnMut(&ResourceKey, Option<NetworkValue>),
    ) -> io::Result<()> {
        if keys
            .iter()
            .any(|key| !matches!(key, ResourceKey::Route(_, RouteScope::Global)))
        {
            return Err(invalid());
        }
        self.0.read_many_observed(keys, observe)
    }
    fn compare_exchange(
        &mut self,
        key: &ResourceKey,
        before: Option<&NetworkValue>,
        after: Option<&NetworkValue>,
    ) -> io::Result<()> {
        if !matches!(key, ResourceKey::Route(_, RouteScope::Global)) {
            return Err(invalid());
        }
        self.0.compare_exchange(key, before, after)
    }

    fn compare_exchange_prepared(
        &mut self,
        key: &ResourceKey,
        before: Option<&NetworkValue>,
        after: Option<&NetworkValue>,
        prepare: Option<&mut dyn FnMut() -> io::Result<()>>,
    ) -> Result<(), RouteRefreshError> {
        if !matches!(key, ResourceKey::Route(_, RouteScope::Global)) {
            return Err(RouteRefreshError::Unchanged(invalid()));
        }
        self.0
            .compare_exchange_prepared(key, before, after, prepare)
    }
}

pub(super) fn ordinary_journal_location(
    root: &Path,
    uid: u32,
) -> io::Result<(std::path::PathBuf, SessionScope)> {
    // The existing socket/runtime directory is intentionally searchable
    // (0755). Keep the journal in its own private child, without changing
    // socket access or weakening ScopedJournal's ownership checks.
    let metadata = fs::symlink_metadata(root)?;
    if !metadata.is_dir()
        || metadata.file_type().is_symlink()
        || metadata.uid() != uid
        || metadata.mode() & 0o022 != 0
    {
        return Err(invalid());
    }
    let private = root.join("ordinary-routing");
    match fs::DirBuilder::new().mode(0o700).create(&private) {
        Ok(()) => fs::File::open(root)?.sync_all()?,
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => (),
        Err(error) => return Err(error),
    }
    // Stable namespace for the existing private-file implementation. The
    // runtime root and distinct filename isolate ordinary mode; no pair's
    // session scope, journal, or DNS baseline is shared or adopted.
    let scope = SessionScope {
        runtime: RuntimeSlot::Latest,
        runtime_generation: 1,
        session_id: "00000000-0000-4000-8000-000000000001".into(),
        connection_generation: 1,
    };
    Ok((private, scope))
}

pub(super) struct OrdinaryRoutes<C> {
    owner: Option<NetworkOwner<RoutesOnly<C>, Store>>,
    installed: Option<Installed>,
}

struct Installed {
    interface: String,
    index: u32,
    allowed: Vec<IpNet>,
    endpoints: Vec<IpAddr>,
    plan: RoutePlan,
    rollback: Option<PendingRollback>,
}

#[derive(Default, PartialEq, Eq)]
struct RoutePlan {
    values: Vec<NetworkValue>,
    bypass: MacSplitBypasses,
}

struct PendingRollback {
    restricted: MacSplitBypasses,
    retired_on_restore: Vec<ResourceKey>,
    routes_applied: bool,
}
impl<C: MacNetworkCommands> OrdinaryRoutes<C> {
    pub(super) fn open(root: &Path, boot: &str, uid: u32, commands: C) -> io::Result<Self> {
        if !valid_boot(boot) {
            return Err(invalid());
        }
        let (private, scope) = ordinary_journal_location(root, uid)?;
        let file = ScopedJournal::open_named(&private, scope, uid, "ordinary-routes.json")?;
        let saved: Option<Record> = file.load()?;
        let mut store = Store {
            file,
            boot: boot.into(),
        };
        let network = match saved {
            Some(saved) => {
                if !valid_boot(&saved.boot) {
                    return Err(invalid());
                }
                if saved.boot.eq_ignore_ascii_case(boot) {
                    saved.network.unix_recovery()?
                } else {
                    // Routes are ephemeral across boots. Never query/delete
                    // rows through a reused native index from the old boot.
                    store.save(&NetworkJournal::default())?;
                    NetworkJournal::default()
                }
            }
            None => NetworkJournal::default(),
        };
        let owner = NetworkOwner::recover(RoutesOnly(MacNetwork { commands }), store, network)?;
        Ok(Self {
            owner: Some(owner),
            installed: None,
        })
    }

    pub(super) fn install(
        &mut self,
        interface: &str,
        allowed: &[IpNet],
        endpoints: &[IpAddr],
        split: &Ipv4RoutePlan,
    ) -> io::Result<MacSplitBypasses> {
        if self.has_resources() {
            return Err(io::Error::other("ordinary_route_cleanup_pending"));
        }
        // A successful Stop fences NetworkOwner permanently. A new ordinary
        // attempt may start only after that owner's resources are all gone.
        let (system, store) = self.owner.take().expect("route owner").into_parts();
        self.owner = Some(NetworkOwner::fresh(system, store));
        self.installed = None;
        let owner = self.owner.as_mut().expect("route owner");
        let native = &mut owner.system_mut().0;
        if !interface
            .strip_prefix("utun")
            .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
            || allowed.is_empty()
            || allowed.len() > 32768
            || endpoints.is_empty()
            || endpoints.len() > 32768
        {
            return Err(invalid());
        }
        let index = native.commands.interface_index(interface)?;
        let mut endpoints = endpoints.to_vec();
        endpoints.sort();
        endpoints.dedup();
        let physical = endpoints
            .iter()
            .map(|ip| physical_endpoint(&mut native.commands, *ip))
            .collect::<io::Result<Vec<_>>>()?;
        let mut installed = Installed {
            interface: interface.to_owned(),
            index,
            allowed: allowed.to_vec(),
            endpoints,
            plan: RoutePlan::default(),
            rollback: None,
        };
        let plan = plan_routes(&mut native.commands, &installed, split)?;
        // NetworkOwner rejects every preexisting data-route key (even an
        // identical utun row), before writing intent or changing any route.
        owner.select_with_outcome(Slot::A, plan.values.clone())?;
        verify_plan(owner, &installed, &plan, &physical)?;
        let bypass = plan.bypass.clone();
        installed.plan = plan;
        self.installed = Some(installed);
        Ok(bypass)
    }

    pub(super) fn refresh(
        &mut self,
        interface: &str,
        index: u32,
        split: &Ipv4RoutePlan,
        apply_guard: &mut impl FnMut(&MacSplitBypasses) -> io::Result<()>,
        verify_peers: &impl Fn() -> io::Result<()>,
    ) -> io::Result<MacSplitBypasses> {
        let installed = self.installed.as_mut().ok_or(io::ErrorKind::WouldBlock)?;
        if installed.interface != interface || installed.index != index {
            return Err(invalid());
        }
        let owner = self.owner.as_mut().expect("route owner");
        let commands = &mut owner.system_mut().0.commands;
        // A successful network rebind can legitimately move the endpoint
        // between physical interfaces. Pin the verified path for this change.
        let physical = installed
            .endpoints
            .iter()
            .map(|&endpoint| physical_endpoint(commands, endpoint))
            .collect::<io::Result<Vec<_>>>()?;
        if let Some(mut pending) = installed.rollback.take() {
            if let Err(error) = restore_previous(
                owner,
                installed,
                &physical,
                &mut pending,
                apply_guard,
                verify_peers,
            ) {
                installed.rollback = Some(pending);
                return Err(error);
            }
        }
        let previous = &installed.plan;
        verify_routes(owner, installed, previous)?;
        let commands = &mut owner.system_mut().0.commands;
        let proposed = plan_routes(commands, installed, split)?;
        if proposed == *previous {
            verify_plan(owner, installed, &proposed, &physical)?;
            verify_peers()?;
            apply_guard(&proposed.bypass)?;
            verify_peers()?;
            verify_plan(owner, installed, &proposed, &physical)?;
            return Ok(proposed.bypass);
        }
        let restricted = MacSplitBypasses {
            explicit: intersect_route_prefixes(
                previous.bypass.explicit.iter().copied(),
                proposed.bypass.explicit.iter().copied(),
            ),
            lan: proposed
                .bypass
                .lan
                .iter()
                .filter(|lan| previous.bypass.lan.binary_search(lan).is_ok())
                .cloned()
                .collect(),
        };
        let mut pending = PendingRollback {
            restricted,
            retired_on_restore: retired_keys(&proposed, previous),
            routes_applied: false,
        };
        verify_peers()?;
        let retired = retired_keys(previous, &proposed);
        let confirm = |owner: &mut NetworkOwner<RoutesOnly<C>, Store>| {
            verify_projection(owner, installed, &proposed, &physical, &retired)?;
            verify_peers()
        };
        let result = (|| {
            // Narrow before changing routes. Reopen requested exceptions only
            // after confirming their new FIB and the original peer endpoints.
            apply_guard(&pending.restricted)?;
            if proposed.values != previous.values {
                owner.select_guarded(Slot::A, proposed.values.clone(), true, verify_peers)?;
                pending.routes_applied = true;
            }
            confirm(owner)?;
            apply_guard(&proposed.bypass)?;
            confirm(owner)?;
            // The final UAPI round trip can outlast the FIB observation.
            // Read the installed and retired keys again before publishing.
            verify_projection(owner, installed, &proposed, &physical, &retired)
        })();
        if let Err(error) = result {
            if restore_previous(
                owner,
                installed,
                &physical,
                &mut pending,
                apply_guard,
                verify_peers,
            )
            .is_err()
            {
                installed.rollback = Some(pending);
            }
            return Err(error);
        }
        let bypass = proposed.bypass.clone();
        installed.plan = proposed;
        Ok(bypass)
    }

    pub(super) fn cleanup(&mut self) -> io::Result<()> {
        self.installed = None;
        if self.has_resources() {
            self.owner.as_mut().expect("route owner").cleanup()?;
        }
        Ok(())
    }

    pub(super) fn verify_live_projection(&mut self) -> io::Result<()> {
        let installed = self.installed.as_ref().ok_or_else(invalid)?;
        if installed.rollback.is_some() {
            return Err(io::Error::other("ordinary_route_rollback_pending"));
        }
        let owner = self.owner.as_mut().expect("route owner");
        verify_routes(owner, installed, &installed.plan)
    }

    pub(super) fn confirm_link_closed(&mut self) -> io::Result<()> {
        self.installed = None;
        self.owner
            .as_mut()
            .expect("route owner")
            .confirm_links_closed()
    }
    pub(super) fn has_resources(&self) -> bool {
        self.owner.as_ref().expect("route owner").has_resources()
    }
}

fn plan_routes<C: MacNetworkCommands>(
    commands: &mut C,
    installed: &Installed,
    split: &Ipv4RoutePlan,
) -> io::Result<RoutePlan> {
    let explicit: BTreeSet<_> = split
        .excluded_networks
        .iter()
        .copied()
        .map(IpNet::V4)
        .collect();
    let owned: std::collections::HashSet<_> = installed
        .plan
        .values
        .iter()
        .filter_map(|value| match value {
            NetworkValue::Route(route) => Some(route.destination),
            _ => None,
        })
        .collect();
    let owned_gateway = format!("link#{}", installed.index);
    let lan = AssignedLanPrefixes::read(commands, split.exclude_local_networks)?;
    let mut existing = Vec::new();
    let mut holes = explicit.clone();
    let mut lan_bypasses = BTreeSet::new();
    for (ipv4, family) in [(true, "inet"), (false, "inet6")] {
        let routes_required = installed
            .allowed
            .iter()
            .any(|net| net.addr().is_ipv4() == ipv4);
        if !routes_required && !split.exclude_local_networks {
            continue;
        }
        let table = match commands.run(
            "/usr/sbin/netstat",
            &["-rn".into(), "-f".into(), family.into()],
        ) {
            Ok(table) => table,
            Err(error) if routes_required => return Err(error),
            // With no tunnel routes in this family, missing proof means no LAN exception.
            Err(_) => continue,
        };
        for row in table.lines() {
            let mut fields = row.split_whitespace();
            if let (Some(dst), Some(gateway), Some(flags), Some(interface)) =
                (fields.next(), fields.next(), fields.next(), fields.next())
            {
                if !flags.contains('I') {
                    if let Some(net) = table_destination(dst, ipv4) {
                        // Darwin can render the same AF_LINK gateway by
                        // interface name, notably for IPv6.
                        if interface == installed.interface
                            && (gateway == owned_gateway || gateway == interface)
                            && !flags.contains('G')
                            && owned.contains(&net)
                        {
                            continue;
                        }
                        if routes_required {
                            existing.push(net);
                        }
                        if lan.contains_route(interface, gateway, flags, net) {
                            let ifindex = match commands.interface_index(interface) {
                                Ok(ifindex) => ifindex,
                                Err(error) if routes_required => return Err(error),
                                Err(_) => continue,
                            };
                            if routes_required {
                                holes.insert(net);
                            }
                            lan_bypasses.insert(LanBypass {
                                network: net,
                                interface: interface.to_owned(),
                                ifindex,
                            });
                        }
                    }
                }
            }
        }
    }
    let mut holes: Vec<_> = holes.into_iter().collect();
    holes.extend(installed.endpoints.iter().copied().map(IpNet::from));
    crate::member_network::macos::preserve_scoped_defaults(&mut holes);
    let destinations =
        nelomai_client_tunnel::redundancy::route_plan::tunnel_destinations_preserving(
            &installed.allowed,
            &holes,
            &existing,
        )?;
    let values = destinations
        .into_iter()
        .map(|destination| {
            NetworkValue::Route(RouteValue {
                destination,
                scope: RouteScope::Global,
                interface: installed.index,
                gateway: None,
                metric: 0,
            })
        })
        .collect();
    Ok(RoutePlan {
        values,
        bypass: MacSplitBypasses {
            explicit: explicit.into_iter().collect(),
            lan: lan_bypasses.into_iter().collect(),
        },
    })
}

fn verify_plan<C: MacNetworkCommands>(
    owner: &mut NetworkOwner<RoutesOnly<C>, Store>,
    installed: &Installed,
    plan: &RoutePlan,
    physical: &[RouteValue],
) -> io::Result<()> {
    verify_routes(owner, installed, plan)?;
    let commands = &mut owner.system_mut().0.commands;
    for expected in physical {
        if physical_endpoint(commands, expected.destination.addr())? != *expected {
            return Err(io::Error::other("ordinary_endpoint_route_changed"));
        }
    }
    Ok(())
}

fn restore_previous<C: MacNetworkCommands>(
    owner: &mut NetworkOwner<RoutesOnly<C>, Store>,
    installed: &Installed,
    physical: &[RouteValue],
    pending: &mut PendingRollback,
    apply_guard: &mut impl FnMut(&MacSplitBypasses) -> io::Result<()>,
    verify_peers: &impl Fn() -> io::Result<()>,
) -> io::Result<()> {
    // Keep only shared permits until the previous route and peer projection
    // has been proved. A roamed peer may use a prefix that this would restore.
    apply_guard(&pending.restricted)?;
    owner.resume_guarded_rollback(verify_peers)?;
    verify_peers()?;
    let previous = &installed.plan;
    if pending.routes_applied {
        owner.select_guarded(Slot::A, previous.values.clone(), true, verify_peers)?;
        pending.routes_applied = false;
    }
    let check_routes = |owner: &mut NetworkOwner<RoutesOnly<C>, Store>| {
        verify_projection(
            owner,
            installed,
            previous,
            physical,
            &pending.retired_on_restore,
        )
    };
    check_routes(owner)?;
    verify_peers()?;
    let restored = (|| {
        apply_guard(&previous.bypass)?;
        check_routes(owner)?;
        verify_peers()?;
        check_routes(owner)
    })();
    if restored.is_err() {
        // The old permits may already have reached PF. Shrink the scope
        // again while readback or the guarded endpoint remains uncertain.
        let _ = apply_guard(&pending.restricted);
    }
    restored
}

fn retired_keys(before: &RoutePlan, after: &RoutePlan) -> Vec<ResourceKey> {
    let remaining: HashSet<_> = after.values.iter().map(NetworkValue::key).collect();
    before
        .values
        .iter()
        .map(NetworkValue::key)
        .filter(|key| !remaining.contains(key))
        .collect()
}

fn verify_projection<C: MacNetworkCommands>(
    owner: &mut NetworkOwner<RoutesOnly<C>, Store>,
    installed: &Installed,
    plan: &RoutePlan,
    physical: &[RouteValue],
    retired: &[ResourceKey],
) -> io::Result<()> {
    verify_plan(owner, installed, plan, physical)?;
    if !retired.is_empty()
        && owner
            .system_mut()
            .read_many(retired)?
            .iter()
            .any(Option::is_some)
    {
        return Err(io::Error::other("ordinary_route_readback_failed"));
    }
    Ok(())
}

fn verify_routes<C: MacNetworkCommands>(
    owner: &mut NetworkOwner<RoutesOnly<C>, Store>,
    installed: &Installed,
    plan: &RoutePlan,
) -> io::Result<()> {
    if owner.active() != Some(Slot::A) {
        return Err(invalid());
    }
    let native = &mut owner.system_mut().0;
    if native.commands.interface_index(&installed.interface)? != installed.index {
        return Err(invalid());
    }
    owner.verify_unix_owned_routes(&plan.values)
}

fn valid_boot(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(i, b)| {
            if [8, 13, 18, 23].contains(&i) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
}
fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid_ordinary_route_state")
}

#[cfg(test)]
mod tests;
