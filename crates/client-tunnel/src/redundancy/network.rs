//! The session's single route/DNS owner. Platform adapters do exact native
//! compare-and-mutate under the existing privileged manager mutation lock.
//! Write-ahead state is required before side effects; unsuccessful rollback
//! cannot publish a usable active member or discard cleanup ownership.
use super::{driver::RouteRefreshError, Slot};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    io,
    net::IpAddr,
    time::Instant,
};

const ROUTE_BATCH_SIZE: usize = 32;
const MIN_ROUTE_BATCH_SIZE: usize = 8;
const LINUX_ACTIVATION_BUDGET: std::time::Duration = std::time::Duration::from_secs(10);

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum RouteScope {
    Global,
    Member(u32),
    /// In Linux's main FIB, two routes to the same prefix can coexist with
    /// distinct priorities. An active-member transition needs both rows until
    /// the new coverage is installed.
    LinuxMainPriority(u32),
    /// Windows route-table key includes the interface. This is globally visible,
    /// NOT an interface-bound probe route: only the guarded Windows owner may
    /// use it. Stable keys let a promotion update metrics without deleting a
    /// different logical row that aliases the same native destination/interface.
    WindowsInterface(u32),
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteValue {
    pub destination: IpNet,
    pub scope: RouteScope,
    pub interface: u32,
    pub gateway: Option<IpAddr>,
    pub metric: u32,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsValue {
    pub service: String,
    pub servers: Vec<IpAddr>,
}

/// DNS on a session-owned link, never on the physical uplink. Unlike DnsValue,
/// a preexisting value cannot be adopted. Empty means absence, not a baseline.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LinkDnsValue {
    pub interface: u32,
    pub servers: Vec<IpAddr>,
}

/// Linux RPDB selector for locally generated, device-bound probe sockets only.
/// Never a general source rule or a catch-all rule for user traffic.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BoundRuleValue {
    pub ipv6: bool,
    pub priority: u32,
    pub table: u32,
    pub interface: u32,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum NetworkValue {
    Route(RouteValue),
    Dns(DnsValue),
    BoundRule(BoundRuleValue),
    LinkDns(LinkDnsValue),
    /// Exactly the routing-only root domain (~.) on an owned link. Journal it
    /// separately because resolved's DNS and Domains setters are not atomic.
    LinkDnsRoute(u32),
}

#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub enum ResourceKey {
    Route(IpNet, RouteScope),
    Dns(String),
    BoundRule { ipv6: bool, priority: u32 },
    LinkDns(u32),
    LinkDnsRoute(u32),
}

impl ResourceKey {
    fn is_windows_route(&self) -> bool {
        matches!(self, Self::Route(_, RouteScope::WindowsInterface(_)))
    }
}

impl NetworkValue {
    pub fn key(&self) -> ResourceKey {
        match self {
            Self::Route(r) => ResourceKey::Route(r.destination, r.scope),
            Self::Dns(d) => ResourceKey::Dns(d.service.clone()),
            Self::LinkDns(d) => ResourceKey::LinkDns(d.interface),
            Self::LinkDnsRoute(i) => ResourceKey::LinkDnsRoute(*i),
            Self::BoundRule(r) => ResourceKey::BoundRule {
                ipv6: r.ipv6,
                priority: r.priority,
            },
        }
    }
    fn valid(&self) -> bool {
        match self {
            Self::LinkDns(d) => {
                d.interface != 0
                    && d.interface <= i32::MAX as u32
                    && !d.servers.is_empty()
                    && d.servers.len() <= 16
                    && d.servers
                        .iter()
                        .all(|s| !s.is_unspecified() && !s.is_multicast())
                    && d.servers.iter().collect::<HashSet<_>>().len() == d.servers.len()
            }
            Self::LinkDnsRoute(i) => *i != 0 && *i <= i32::MAX as u32,
            Self::BoundRule(r) => {
                r.interface != 0 && (1..32766).contains(&r.priority) && r.table > 255
            }
            Self::Route(r) => {
                r.interface != 0
                    && r.destination == r.destination.trunc()
                    && r.gateway
                        .is_none_or(|g| g.is_ipv4() == r.destination.addr().is_ipv4())
                    && match r.scope {
                        RouteScope::Global => true,
                        RouteScope::LinuxMainPriority(priority) => {
                            priority != 0 && r.metric == priority && r.gateway.is_none()
                        }
                        RouteScope::Member(i) | RouteScope::WindowsInterface(i) => i == r.interface,
                    }
            }
            Self::Dns(d) => {
                !d.service.is_empty()
                    && d.service.len() <= 256
                    && !d.service.chars().any(char::is_control)
                    && d.servers.len() <= 16
            }
        }
    }
}

pub trait NetworkSystem {
    /// Cap native calls across an initial route plan and its compensation.
    fn set_route_io_deadline(&mut self, _deadline: Option<Instant>) {}

    /// Unix journal owners record each route mutation before invoking the kernel.
    fn journal_each_write(&self) -> bool {
        false
    }

    /// The link owner retires these routes. A persisted global key cannot
    /// authorize deletion after the link has vanished or changed owners.
    fn observe_routes_on_close(&self) -> bool {
        false
    }

    /// Permit short write-ahead batches for a fresh activation whose routes
    /// are retired by closing the owned link.
    fn batch_initial_route_adds(&self) -> bool {
        false
    }

    /// Check the complete FIB rows at the prefixes of a staged Linux plan.
    /// Both priorities are allowed only while both are in the owner ledger.
    fn check_main_routes(
        &mut self,
        _present: &[&RouteValue],
        _target: &[&RouteValue],
        _observe_lost: &mut dyn FnMut(&RouteValue),
    ) -> io::Result<()> {
        Ok(())
    }

    /// Native identity was captured by the privileged member owner. Seal any
    /// platform table binding before generating route/rule/DNS resources.
    fn member_started(&mut self, _slot: Slot, _interface: u32) -> io::Result<()> {
        Ok(())
    }
    /// Release this binding only after the exact native member and its routes
    /// are gone. A failed release remains retryable and never releases a sibling.
    fn member_stopped(&mut self, _slot: Slot, _interface: u32) -> io::Result<()> {
        Ok(())
    }
    /// Invoked only AFTER both native members and all owned network resources
    /// are absent. A binding journal may now release its exact reservations.
    fn session_closed(&mut self) -> io::Result<()> {
        Ok(())
    }
    /// Pure platform expansion for the active member only. An inactive reserve
    /// must not acquire resolver ownership merely because its interface exists.
    fn dns_resources(
        &self,
        _interface: u32,
        servers: &[IpAddr],
        services: &[String],
    ) -> io::Result<Vec<NetworkValue>> {
        Ok(services
            .iter()
            .map(|service| {
                NetworkValue::Dns(DnsValue {
                    service: service.clone(),
                    servers: servers.to_vec(),
                })
            })
            .collect())
    }
    /// Read-only dependency check. Platforms may accept additional native
    /// metadata here (e.g. a kernel/DHCP route), but never in ownership CAS.
    fn verify_retained_route(&mut self, route: &RouteValue) -> io::Result<bool> {
        let value = NetworkValue::Route(route.clone());
        Ok(self.read(&value.key())? == Some(value))
    }
    /// Confirm how the kernel routes an unbound member transport socket after
    /// the committed data routes change. Native Unix implementations verify the
    /// selected physical link against their read-only discovery.
    fn verify_physical_endpoint(
        &mut self,
        _endpoint: IpAddr,
        _retained: &[RouteValue],
    ) -> io::Result<()> {
        Ok(())
    }
    /// Pure expansion of a route into the platform's separately journaled
    /// resources. Linux member routes need an oif rule as well as a private-table
    /// route; never create that rule as an invisible side effect of route CAS.
    fn route_resources(&self, route: RouteValue) -> io::Result<Vec<NetworkValue>> {
        Ok(vec![NetworkValue::Route(route)])
    }
    /// Must fail on ambiguous/multiple native matches, never select an arbitrary
    /// row. Missing resource is None, not a failed query disguised as absence.
    /// Windows backends may mark a failure before receiving any addressed
    /// FIB data with WindowsRouteNotRead. Other errors may hide a partial read.
    fn read(&mut self, key: &ResourceKey) -> io::Result<Option<NetworkValue>>;
    /// Read a group without mutation, preserving input order and result count.
    /// Overrides may share a fresh native dump only within this call. CAS and
    /// post-write reads must still inspect the current native state separately.
    fn read_many(&mut self, keys: &[ResourceKey]) -> io::Result<Vec<Option<NetworkValue>>> {
        keys.iter().map(|key| self.read(key)).collect()
    }
    /// Publish complete per-key observations even if a later read fails.
    /// Adapters may emit them in native batch order. An unread key is omitted.
    /// A proven foreign row may be reported as absence of the expected native
    /// form, followed by an error so callers cannot plan a write against it.
    fn read_many_observed(
        &mut self,
        keys: &[ResourceKey],
        observe: &mut dyn FnMut(&ResourceKey, Option<NetworkValue>),
    ) -> io::Result<()> {
        let current = self.read_many(keys)?;
        if current.len() != keys.len() {
            return Err(invalid());
        }
        for (key, value) in keys.iter().zip(current) {
            observe(key, value);
        }
        Ok(())
    }
    /// Compare against already-owned rows. A proven foreign replacement is
    /// absence of the owned row. WindowsRouteNotRead must cover the whole
    /// observation. A general read_many override may relay a later key's error.
    fn read_owned_routes(&mut self, keys: &[ResourceKey]) -> io::Result<Vec<Option<NetworkValue>>> {
        let result = self.read_many(keys);
        if keys.len() > 1 {
            result.map_err(WindowsRouteNotRead::without_marker)
        } else {
            result
        }
    }

    /// Recheck exact native identity, then mutate only that resource. A failure
    /// may have partially applied; the owner will inspect before compensating.
    fn compare_exchange(
        &mut self,
        key: &ResourceKey,
        before: Option<&NetworkValue>,
        after: Option<&NetworkValue>,
    ) -> io::Result<()>;
    /// A definite no-write error excludes this resource from rollback.
    fn compare_exchange_prepared(
        &mut self,
        key: &ResourceKey,
        before: Option<&NetworkValue>,
        after: Option<&NetworkValue>,
        prepare: Option<&mut dyn FnMut() -> io::Result<()>>,
    ) -> Result<(), RouteRefreshError> {
        self.prepare_exchange(key, before, prepare)?;
        self.compare_exchange(key, before, after)
            .map_err(Into::into)
    }

    fn prepare_exchange(
        &mut self,
        key: &ResourceKey,
        before: Option<&NetworkValue>,
        prepare: Option<&mut dyn FnMut() -> io::Result<()>>,
    ) -> Result<(), RouteRefreshError> {
        let check = |system: &mut Self| {
            if system.read(key)?.as_ref() != before {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    NetworkPreconditionChanged,
                ));
            }
            Ok(())
        };
        check(self).map_err(RouteRefreshError::Unchanged)?;
        if let Some(prepare) = prepare {
            prepare().map_err(RouteRefreshError::Unchanged)?;
            // Another owner may have changed the resource during the disk write.
            check(self).map_err(RouteRefreshError::Unchanged)?;
        }
        Ok(())
    }
}
pub trait NetworkJournalStore {
    /// The native Windows carrier store verifies the complete protected plan
    /// against its separate, same-owner kernel acknowledgements. Other
    /// Windows owners persist per-route receipts in this journal.
    fn uses_whole_windows_route_plan(&self) -> bool {
        false
    }

    /// A bounded store can check that a Windows route plan leaves room for a
    /// compensating native delete before the owner changes the FIB.
    fn check_windows_cleanup_capacity(&self, _checkpoint: NetworkJournal) -> io::Result<()> {
        Ok(())
    }

    /// Atomic durable private-file replacement. No side effect is permitted
    /// unless saving this journal succeeded; must not write an untrusted path.
    fn save(&mut self, value: &NetworkJournal) -> io::Result<()>;
}

/// The store rejected the size before publishing any bytes.
#[derive(Debug, thiserror::Error)]
#[error("network_route_journal_capacity")]
pub struct NetworkJournalTooLarge;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    original: Option<NetworkValue>,
    current: NetworkValue,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Pending {
    target: Vec<Entry>,
    active: Option<Slot>,
    /// No Windows row leaves owned without first fencing a per-key delete.
    /// Legacy whole-plan targets could already have dispatched that delete.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    windows_deletes_journaled: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RouteIntent {
    before: Option<RouteValue>,
    after: Option<RouteValue>,
}

impl RouteIntent {
    fn new(before: Option<&NetworkValue>, after: Option<&NetworkValue>) -> Self {
        let route = |value: Option<&NetworkValue>| match value {
            Some(NetworkValue::Route(route)) => Some(route.clone()),
            _ => None,
        };
        Self {
            before: route(before),
            after: route(after),
        }
    }

    fn key(&self) -> ResourceKey {
        let route = self
            .before
            .as_ref()
            .or(self.after.as_ref())
            .expect("route intent");
        ResourceKey::Route(route.destination, route.scope)
    }

    fn matches(&self, value: &NetworkValue) -> bool {
        matches!(value, NetworkValue::Route(route)
            if self.before.as_ref() == Some(route) || self.after.as_ref() == Some(route))
    }

    fn valid(&self) -> bool {
        let Some(route) = self.before.as_ref().or(self.after.as_ref()) else {
            return false;
        };
        let key = (route.destination, route.scope);
        self.before.iter().chain(&self.after).all(|route| {
            (route.destination, route.scope) == key && NetworkValue::Route(route.clone()).valid()
        })
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkJournal {
    owned: Vec<Entry>,
    active: Option<Slot>,
    pending: Option<Pending>,
    stopping: bool,
    /// A write may have occurred at these keys. Intent alone never confers deletion authority.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    route_intents: Vec<RouteIntent>,
}

/// Validated borrowed comparison DATA only. This exposes the complete durable
/// lists to an independent native readback; it does not establish ownership,
/// permission to resume, applied ACKs, or absence of foreign native resources.
/// There is no mutation, serialization, construction or effect API on the view.
pub struct NetworkReadView<'a> {
    journal: &'a NetworkJournal,
}
impl NetworkReadView<'_> {
    pub fn is_empty(&self) -> bool {
        self.journal.owned.is_empty()
            && self.journal.pending.is_none()
            && self.journal.route_intents.is_empty()
            && self.journal.active.is_none()
    }
    pub fn current(&self) -> impl Iterator<Item = &NetworkValue> {
        self.journal.owned.iter().map(|entry| &entry.current)
    }
    pub fn pending(&self) -> Option<impl Iterator<Item = &NetworkValue>> {
        self.journal
            .pending
            .as_ref()
            .map(|pending| pending.target.iter().map(|entry| &entry.current))
    }
    /// Possible Windows route obligations, including unconfirmed writes. An
    /// exact key here cannot also be independent proof of its own uplink.
    pub fn recorded_routes(&self) -> impl Iterator<Item = &RouteValue> {
        self.current()
            .chain(self.pending().into_iter().flatten())
            .filter_map(|value| match value {
                NetworkValue::Route(route) => Some(route),
                _ => None,
            })
            .chain(
                self.journal
                    .route_intents
                    .iter()
                    .flat_map(|intent| intent.before.iter().chain(&intent.after)),
            )
    }
    /// Recorded metadata, including during ambiguous/stopping transitions.
    /// Never use this as the usable/published active role; NetworkOwner::active
    /// keeps its existing cleanup fence unchanged.
    pub fn recorded_active(&self) -> Option<Slot> {
        self.journal.active
    }
    pub fn pending_active(&self) -> Option<Slot> {
        self.journal
            .pending
            .as_ref()
            .and_then(|pending| pending.active)
    }
    pub fn stopping(&self) -> bool {
        self.journal.stopping
    }
}

impl NetworkJournal {
    /// Discard the intermediate checkpoint produced by cleanup of an already
    /// empty network. The caller must independently prove no setup took effect.
    pub fn clear_empty_stop_checkpoint(&mut self) -> bool {
        if self.stopping
            && self.owned.is_empty()
            && self.active.is_none()
            && self.route_intents.is_empty()
            && self.pending.as_ref().is_some_and(|pending| {
                pending.target.is_empty()
                    && pending.active.is_none()
                    && !pending.windows_deletes_journaled
            })
        {
            self.pending = None;
            return true;
        }
        false
    }

    /// Size a cleanup checkpoint with the largest Windows delete intent.
    /// The caller supplies its route encoding and uses the result for sizing only.
    pub fn with_windows_cleanup_capacity(
        mut self,
        mut encoded_len: impl FnMut(&RouteValue) -> io::Result<usize>,
    ) -> io::Result<Self> {
        let mut largest = None;
        for entry in &self.owned {
            let NetworkValue::Route(route) = &entry.current else {
                continue;
            };
            if matches!(route.scope, RouteScope::WindowsInterface(_)) {
                let len = encoded_len(route)?;
                if largest.is_none_or(|(_, prior_len)| len > prior_len) {
                    largest = Some((&entry.current, len));
                }
            }
        }
        if let Some((value, _)) = largest {
            self.route_intents.push(RouteIntent::new(Some(value), None));
            self.pending = None;
            self.checkpoint_retained_resources(None);
        }
        Ok(self)
    }

    fn forget_route(&mut self, key: &ResourceKey) {
        self.owned.retain(|entry| &entry.current.key() != key);
        if let Some(pending) = &mut self.pending {
            pending.target.retain(|entry| &entry.current.key() != key);
        }
    }

    fn forget_unix_routes(&mut self, lost: &HashSet<ResourceKey>) {
        self.owned
            .retain(|entry| !lost.contains(&entry.current.key()));
        if let Some(pending) = &mut self.pending {
            pending
                .target
                .retain(|entry| !lost.contains(&entry.current.key()));
        }
        if lost.iter().any(|key| {
            matches!(
                key,
                ResourceKey::Route(_, RouteScope::Global | RouteScope::LinuxMainPriority(_))
            )
        }) {
            self.active = None;
        }
    }

    fn clear_route_intent(&mut self, key: &ResourceKey) {
        self.route_intents.retain(|intent| &intent.key() != key);
    }

    fn checkpoint_retained_resources(&mut self, active: Option<Slot>) {
        // Per-route intents account for every deletion of an owned Windows
        // row. The retained resources already live in owned.
        self.pending.get_or_insert_with(|| Pending {
            target: Vec::new(),
            active,
            windows_deletes_journaled: true,
        });
    }

    pub fn read_view(&self) -> io::Result<NetworkReadView<'_>> {
        validate_entries(&self.owned)?;
        if let Some(pending) = &self.pending {
            validate_entries(&pending.target)?;
        }
        let mut keys = HashSet::new();
        if self.route_intents.len() > 32768
            || !self
                .route_intents
                .iter()
                .all(|intent| intent.valid() && keys.insert(intent.key()))
        {
            return Err(invalid());
        }
        Ok(NetworkReadView { journal: self })
    }
    /// Only the Windows factory, after proving a different boot, may retire
    /// these nonpersistent IP Helper route rows without querying reused indices.
    /// Never discard a saved baseline, global DNS, or another platform's state.
    pub fn windows_boot_resources_are_ephemeral(&self) -> bool {
        self.route_intents.is_empty()
            && validate_entries(&self.owned).is_ok()
            && self
                .pending
                .as_ref()
                .is_none_or(|pending| validate_entries(&pending.target).is_ok())
            && self
                .owned
                .iter()
                .chain(self.pending.iter().flat_map(|p| &p.target))
                .all(|entry| {
                    entry.original.is_none()
                        && matches!(
                            entry.current,
                            NetworkValue::Route(RouteValue {
                                scope: RouteScope::WindowsInterface(_),
                                ..
                            })
                        )
                })
    }
    /// A Unix route has no durable creator ID. A persisted tuple can also
    /// describe a replacement installed while the service was down. On replay
    /// keep it as read-only evidence until the owned tunnel disappears.
    pub fn unix_recovery(mut self) -> io::Result<Self> {
        self.read_view()?;
        let mut indices = std::collections::HashMap::new();
        let uncertain: HashSet<_> = self.route_intents.iter().map(RouteIntent::key).collect();
        for (pending, entries) in [
            (false, self.owned.as_slice()),
            (
                true,
                self.pending
                    .as_ref()
                    .map_or(&[][..], |p| p.target.as_slice()),
            ),
        ] {
            for entry in entries {
                let NetworkValue::Route(route) = &entry.current else {
                    continue;
                };
                if matches!(route.scope, RouteScope::WindowsInterface(_)) {
                    return Err(invalid());
                }
                let key = entry.current.key();
                if uncertain.contains(&key) {
                    continue;
                }
                let index = *indices.entry(key).or_insert_with(|| {
                    self.route_intents.push(RouteIntent {
                        before: None,
                        after: None,
                    });
                    self.route_intents.len() - 1
                });
                let intent = &mut self.route_intents[index];
                if pending {
                    intent.after = Some(route.clone());
                } else {
                    intent.before = Some(route.clone());
                }
            }
        }
        self.owned
            .retain(|e| !matches!(e.current, NetworkValue::Route(_)));
        if let Some(pending) = &mut self.pending {
            pending
                .target
                .retain(|e| !matches!(e.current, NetworkValue::Route(_)));
        }
        self.read_view()?;
        Ok(self)
    }

    /// Cleanup-only projection for a trusted Unix factory which has proved a
    /// different OS boot. Native links, routes and per-link resolver state from
    /// that boot no longer confer authority; persistent service DNS still does.
    /// Never use this to skip cleanup within the same boot or on Windows.
    pub fn persistent_dns_cleanup(&self) -> io::Result<Self> {
        self.read_view()?;
        let dns = |entries: &[Entry]| {
            entries
                .iter()
                .filter(|entry| matches!(entry.current, NetworkValue::Dns(_)))
                .cloned()
                .collect::<Vec<_>>()
        };
        let owned = dns(&self.owned);
        let target = self
            .pending
            .as_ref()
            .map(|pending| dns(&pending.target))
            .unwrap_or_else(|| owned.clone());
        // Also reconcile a previous restoration whose ACK was lost. A value
        // equal to the saved baseline needs no write; a foreign value is never
        // restored over. Existing pending cleanup supplies that exact CAS logic.
        Ok(Self {
            owned,
            active: None,
            pending: Some(Pending {
                target,
                active: None,
                windows_deletes_journaled: false,
            }),
            stopping: true,
            route_intents: Vec::new(),
        })
    }
}

pub struct NetworkOwner<B, S> {
    system: B,
    store: S,
    journal: NetworkJournal,
    deferred_rollback: Option<DeferredRollback>,
    recovered: bool,
}

struct DeferredRollback {
    changes: Vec<Change>,
    attempted: usize,
    staged: usize,
    journal_each_write: bool,
}

impl<B: NetworkSystem, S: NetworkJournalStore> NetworkOwner<B, S> {
    pub fn fresh(system: B, store: S) -> Self {
        Self {
            system,
            store,
            journal: NetworkJournal::default(),
            deferred_rollback: None,
            recovered: false,
        }
    }

    /// The enclosing native session validates runtime/session/generation and
    /// interface identities before passing in this private persisted journal.
    pub fn recover(system: B, store: S, journal: NetworkJournal) -> io::Result<Self> {
        journal.read_view()?;
        let owner = Self {
            system,
            store,
            journal,
            deferred_rollback: None,
            recovered: true,
        };
        // Loading state is not permission to resume traffic or recreate old
        // interfaces. The enclosing lifecycle chooses reconciliation or Stop.
        Ok(owner)
    }

    pub fn active(&self) -> Option<Slot> {
        if self.cleanup_pending() {
            None
        } else {
            self.journal.active
        }
    }
    pub fn cleanup_pending(&self) -> bool {
        self.journal.pending.is_some()
            || !self.journal.route_intents.is_empty()
            || (self.journal.stopping && !self.journal.owned.is_empty())
    }
    pub fn has_resources(&self) -> bool {
        !self.journal.owned.is_empty()
            || self.journal.pending.is_some()
            || !self.journal.route_intents.is_empty()
    }
    /// Inspect all possible route keys before permitting an independent
    /// forwarding-path check during cleanup, including an intent-only key.
    pub fn has_recorded_route(
        &self,
        predicate: impl FnMut(&RouteValue) -> bool,
    ) -> io::Result<bool> {
        Ok(self.journal.read_view()?.recorded_routes().any(predicate))
    }
    /// Exact committed/pending route values, for owner-scoped physical-row
    /// exclusion. Keep before/after metadata at the same key distinct; never
    /// exclude a foreign row merely because its destination matches. No IO.
    pub fn excluded_routes(&self) -> Vec<RouteValue> {
        let mut seen = HashSet::new();
        self.journal
            .owned
            .iter()
            .chain(self.journal.pending.iter().flat_map(|p| p.target.iter()))
            .filter_map(|entry| match &entry.current {
                NetworkValue::Route(route)
                    if seen.insert((
                        route.destination,
                        route.scope,
                        route.interface,
                        route.gateway,
                        route.metric,
                    )) =>
                {
                    Some(route.clone())
                }
                _ => None,
            })
            .collect()
    }
    /// Read-only input to physical-uplink discovery. Never trust an app-provided
    /// exclusion of rows: include both committed and pending owned routes.
    pub fn owned_route_destinations(&self) -> Vec<IpNet> {
        let mut routes = self
            .journal
            .owned
            .iter()
            .chain(self.journal.pending.iter().flat_map(|p| p.target.iter()))
            .filter_map(|e| match &e.current {
                NetworkValue::Route(r) => Some(r.destination),
                _ => None,
            })
            .collect::<Vec<_>>();
        routes.sort();
        routes.dedup();
        routes
    }
    pub fn system_mut(&mut self) -> &mut B {
        &mut self.system
    }

    /// Verify the current route plan without restoring custody of a lost row.
    pub fn verify_unix_owned_routes(&mut self, expected: &[NetworkValue]) -> io::Result<()> {
        let keys: Vec<_> = expected.iter().map(NetworkValue::key).collect();
        let owned: HashMap<_, _> = self
            .journal
            .owned
            .iter()
            .map(|entry| (entry.current.key(), &entry.current))
            .collect();
        if expected
            .iter()
            .zip(&keys)
            .any(|(value, key)| !is_unix_route(key) || owned.get(key).copied() != Some(value))
        {
            return Err(conflict());
        }
        let (_, lost) = self.read_for_unix_custody(&keys)?;
        if lost {
            return Err(conflict());
        }
        Ok(())
    }

    fn read_for_unix_custody(
        &mut self,
        keys: &[ResourceKey],
    ) -> Result<(Vec<Option<NetworkValue>>, bool), RouteRefreshError> {
        use RouteRefreshError::{Uncertain, Unchanged};

        let owned: HashMap<_, _> = self
            .journal
            .owned
            .iter()
            .filter(|entry| matches!(entry.current, NetworkValue::Route(_)))
            .map(|entry| (entry.current.key(), &entry.current))
            .collect();
        let mut current = HashMap::new();
        let mut lost = HashSet::new();
        let read = self.system.read_many_observed(keys, &mut |key, value| {
            if is_unix_route(key)
                && owned
                    .get(key)
                    .is_some_and(|expected| value.as_ref() != Some(*expected))
            {
                lost.insert(key.clone());
            }
            current.insert(key.clone(), value);
        });
        let lost = self.forget_unix_route_receipts(&lost)?;
        read.map_err(|error| {
            if lost {
                Uncertain(error)
            } else {
                Unchanged(error)
            }
        })?;
        let values = keys
            .iter()
            .map(|key| current.remove(key).ok_or_else(invalid))
            .collect::<io::Result<Vec<_>>>()
            .map_err(|error| {
                if lost {
                    Uncertain(error)
                } else {
                    Unchanged(error)
                }
            })?;
        Ok((values, lost))
    }

    fn forget_unix_route_receipts(&mut self, lost: &HashSet<ResourceKey>) -> io::Result<bool> {
        if lost.is_empty() {
            return Ok(false);
        }
        self.journal.forget_unix_routes(lost);
        // A later matching tuple can be foreign. Revoke in memory before
        // saving so a storage error cannot leave this process able to delete it.
        self.store.save(&self.journal)?;
        Ok(true)
    }

    fn check_linux_main_routes(&mut self, target: &[&RouteValue]) -> io::Result<()> {
        let mut lost = HashSet::new();
        let result = self.system.check_main_routes(
            &main_route_values(&self.journal.owned),
            target,
            &mut |route| {
                lost.insert(ResourceKey::Route(route.destination, route.scope));
            },
        );
        self.forget_unix_route_receipts(&lost)?;
        result
    }

    pub fn into_parts(self) -> (B, S) {
        (self.system, self.store)
    }

    pub fn select(&mut self, active: Slot, values: Vec<NetworkValue>) -> io::Result<()> {
        self.select_plan(active, values, self.system.journal_each_write(), None, None)
            .map_err(Into::into)
    }

    /// Only initial Windows writes are interruptible. Never carry the Start
    /// check into rollback, cleanup, or a later route refresh.
    pub fn select_start(
        &mut self,
        active: Slot,
        values: Vec<NetworkValue>,
        check_start: &dyn Fn() -> io::Result<()>,
    ) -> io::Result<()> {
        self.select_plan(
            active,
            values,
            self.system.journal_each_write(),
            None,
            Some(check_start),
        )
        .map_err(Into::into)
    }

    /// Fence native writes with durable intents during a live refresh.
    pub fn select_with_outcome(
        &mut self,
        active: Slot,
        values: Vec<NetworkValue>,
    ) -> Result<(), RouteRefreshError> {
        self.select_plan(active, values, true, None, None)
    }

    /// Require current tunnel proof before compensating a partial live route
    /// change. A refused proof leaves the exact pending journal available.
    pub fn select_guarded(
        &mut self,
        active: Slot,
        values: Vec<NetworkValue>,
        journal_each_write: bool,
        verify_rollback: &dyn Fn() -> io::Result<()>,
    ) -> Result<(), RouteRefreshError> {
        self.select_plan(
            active,
            values,
            journal_each_write || self.system.journal_each_write(),
            Some(verify_rollback),
            None,
        )
    }

    pub fn resume_guarded_rollback(
        &mut self,
        verify: &dyn Fn() -> io::Result<()>,
    ) -> io::Result<()> {
        if self.deferred_rollback.is_none() {
            return Ok(());
        }
        if self.journal.stopping || self.journal.pending.is_none() {
            return Err(conflict());
        }
        verify()?;
        let pending = self.deferred_rollback.take().expect("pending rollback");
        let result = self.rollback(
            &pending.changes,
            pending.attempted,
            pending.staged,
            pending.journal_each_write,
        );
        if result.is_err() {
            self.deferred_rollback = Some(pending);
        }
        result
    }

    fn select_plan(
        &mut self,
        active: Slot,
        values: Vec<NetworkValue>,
        journal_each_write: bool,
        verify_rollback: Option<&dyn Fn() -> io::Result<()>>,
        check_start: Option<&dyn Fn() -> io::Result<()>>,
    ) -> Result<(), RouteRefreshError> {
        if self.journal.stopping || self.cleanup_pending() {
            return Err(io::Error::other("network_cleanup_pending").into());
        }
        // A slow first Linux activation must leave time for compensation
        // before the helper watchdog. Check between journaled batches; keep
        // rollback, live changes and Stop on their own existing budgets.
        let deadline = (self.journal.active.is_none()
            && values.iter().any(|value| {
                matches!(
                    value,
                    NetworkValue::Route(RouteValue {
                        scope: RouteScope::LinuxMainPriority(_),
                        ..
                    })
                )
            }))
        .then(|| Instant::now() + LINUX_ACTIVATION_BUDGET);
        self.transition(
            Some(active),
            values,
            journal_each_write,
            deadline,
            verify_rollback,
            check_start,
        )
    }

    /// Switch an independent crypto slot while retaining the exact shared
    /// native resources. The callback runs once, only after durable pending ACK.
    /// Any ambiguity retains pending for cleanup; it never restores the old role
    /// or reconciles/recreates a missing route.
    pub fn select_metadata(
        &mut self,
        expected: Slot,
        active: Slot,
        switch: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<()> {
        if self.journal.stopping
            || self.cleanup_pending()
            || self.journal.active != Some(expected)
            || expected == active
        {
            return Err(io::Error::other("network_metadata_fenced"));
        }
        validate_entries(&self.journal.owned)?;
        let expected: Vec<_> = self
            .journal
            .owned
            .iter()
            .map(|entry| entry.current.clone())
            .collect();
        self.verify_owned_routes(&expected, true)?;
        // Retain the write attempt before persistence, including lost ACKs or
        // unwind. Equality on subsequent readback is never an applied ACK.
        self.journal.checkpoint_retained_resources(Some(active));
        self.store.save(&self.journal)?;
        switch()?;
        self.verify_owned_routes(&expected, true)?;
        let mut committed = self.journal.clone();
        committed.active = Some(active);
        committed.pending = None;
        self.store.save(&committed)?;
        self.journal = committed;
        Ok(())
    }

    /// Stage only the candidate bypass. Loss of a retained route fences this
    /// attempt and retires deletion authority without recreating the route.
    pub fn stage_candidate_route(
        &mut self,
        active: Slot,
        route: Option<&RouteValue>,
    ) -> io::Result<()> {
        self.check_candidate_route_capacity(route)?;
        self.verify_candidate_baseline(active, None)?;
        if let Some(route) = route {
            let value = NetworkValue::Route(route.clone());
            let key = value.key();
            if !value.valid() || find(&self.journal.owned, &key).is_some() {
                return Err(conflict());
            }
            self.checkpoint_route_change(&key, None, Some(&value))?;
            self.verify_candidate_baseline(active, Some(&key))?;
            self.verify_owned_routes(std::slice::from_ref(&value), false)?;
        }
        Ok(())
    }

    /// Check the candidate together with the original routes and the Stop
    /// checkpoint. A caller can do this before publishing any new uplink.
    pub fn check_candidate_route_capacity(&self, route: Option<&RouteValue>) -> io::Result<()> {
        let mut checkpoint = self.journal.clone();
        if let Some(route) = route {
            checkpoint.owned.push(Entry {
                original: None,
                current: NetworkValue::Route(route.clone()),
            });
        }
        if checkpoint
            .owned
            .iter()
            .any(|entry| entry.current.key().is_windows_route())
        {
            self.store.check_windows_cleanup_capacity(checkpoint)?;
        }
        Ok(())
    }

    /// The Windows worker can check both route-only plans against a proposed
    /// uplink set before reconciliation writes either plan to the journal.
    pub fn check_windows_route_plan_capacity(&self, routes: &[NetworkValue]) -> io::Result<()> {
        let mut projected = self.journal.clone();
        self.store
            .check_windows_cleanup_capacity(projected.clone())?;
        projected.owned = routes
            .iter()
            .map(|value| Entry {
                original: None,
                current: value.clone(),
            })
            .collect();
        self.store.check_windows_cleanup_capacity(projected)
    }

    /// Remove only the positively owned candidate route. An unrelated row or
    /// an unconfirmed write never grants permission to delete a matching row.
    pub fn rollback_candidate_route(
        &mut self,
        active: Slot,
        route: Option<&RouteValue>,
    ) -> io::Result<()> {
        let value = route.cloned().map(NetworkValue::Route);
        let key = value.as_ref().map(NetworkValue::key);
        self.verify_candidate_baseline(active, key.as_ref())?;
        if let (Some(value), Some(key)) = (value.as_ref(), key.as_ref()) {
            if let Some(entry) = find(&self.journal.owned, key) {
                if &entry.current != value || entry.original.is_some() {
                    return Err(conflict());
                }
                if key.is_windows_route() || self.system.read(key)?.as_ref() == Some(value) {
                    self.checkpoint_route_change(key, Some(value), None)?;
                } else {
                    // The acknowledged row is gone. Leave any distinguishable
                    // replacement outside both rollback and scoped Stop.
                    self.journal.forget_route(key);
                    self.store.save(&self.journal)?;
                }
                self.verify_candidate_baseline(active, None)?;
            }
        }
        Ok(())
    }

    fn verify_candidate_baseline(
        &mut self,
        active: Slot,
        candidate: Option<&ResourceKey>,
    ) -> io::Result<()> {
        if self.journal.stopping || self.active() != Some(active) {
            return Err(conflict());
        }
        let expected: Vec<_> = self
            .journal
            .owned
            .iter()
            .filter(|entry| Some(&entry.current.key()) != candidate)
            .map(|entry| entry.current.clone())
            .collect();
        self.verify_owned_routes(&expected, true)
    }

    /// A read can revoke Windows deletion authority. Fence recovery before the
    /// snapshot, then checkpoint all its results together. The candidate is
    /// checked separately so a lost candidate checkpoint never fences the
    /// already verified primary routes on restart.
    fn verify_owned_routes(&mut self, expected: &[NetworkValue], retained: bool) -> io::Result<()> {
        if self.observe_owned_routes(expected, retained)? {
            Ok(())
        } else {
            Err(conflict())
        }
    }

    fn observe_owned_routes(
        &mut self,
        expected: &[NetworkValue],
        retained: bool,
    ) -> io::Result<bool> {
        if expected.is_empty() {
            return Ok(true);
        }
        self.observe_route_snapshot(expected, retained, |system, keys| {
            let actual = system.read_owned_routes(keys)?;
            if actual.len() != expected.len() {
                return Err(invalid());
            }
            let matches = actual
                .iter()
                .zip(expected)
                .map(|(actual, expected)| actual.as_ref() == Some(expected))
                .collect();
            Ok(((), matches))
        })
        .map(|(_, matched)| matched)
    }

    /// Physical discovery also observes owned bypasses. Publish the same
    /// recovery fence before its native snapshot and consume that exact
    /// snapshot's results before another observation can restore an old tuple.
    /// The inspector may report WindowsRouteNotRead only if the entire
    /// snapshot failed before the first native table was obtained.
    pub fn inspect_windows_routes<T>(
        &mut self,
        include: impl Fn(&RouteValue) -> bool,
        inspect: impl FnOnce(&[&RouteValue]) -> io::Result<(T, Vec<bool>)>,
    ) -> io::Result<T> {
        if self.journal.stopping || self.cleanup_pending() {
            return Err(conflict());
        }
        let expected: Vec<_> = self
            .journal
            .owned
            .iter()
            .filter(|entry| {
                matches!(&entry.current, NetworkValue::Route(r)
                if matches!(r.scope, RouteScope::WindowsInterface(_)) && include(r))
            })
            .map(|entry| entry.current.clone())
            .collect();
        let routes: Vec<_> = expected
            .iter()
            .filter_map(|value| match value {
                NetworkValue::Route(route) => Some(route),
                _ => None,
            })
            .collect();
        let (snapshot, matched) =
            self.observe_route_snapshot(&expected, true, |_, _| inspect(&routes))?;
        if !matched {
            return Err(conflict());
        }
        Ok(snapshot)
    }

    fn observe_route_snapshot<T>(
        &mut self,
        expected: &[NetworkValue],
        retained: bool,
        read: impl FnOnce(&mut B, &[ResourceKey]) -> io::Result<(T, Vec<bool>)>,
    ) -> io::Result<(T, bool)> {
        let keys: Vec<_> = expected.iter().map(NetworkValue::key).collect();
        let windows = keys.iter().any(ResourceKey::is_windows_route);
        let whole_windows_plan = windows && self.store.uses_whole_windows_route_plan();
        let previous = if windows && !whole_windows_plan {
            let mut checkpoint = self.journal.clone();
            let observed: HashSet<_> = keys.iter().filter(|key| key.is_windows_route()).collect();
            if checkpoint
                .route_intents
                .iter()
                .any(|intent| observed.contains(&intent.key()))
            {
                return Err(unconfirmed_route());
            }
            // The census may revoke these receipts. Store each addressed
            // tuple once as a read-only intent until the census is complete.
            checkpoint
                .owned
                .retain(|entry| !observed.contains(&entry.current.key()));
            if let Some(pending) = &mut checkpoint.pending {
                pending
                    .target
                    .retain(|entry| !observed.contains(&entry.current.key()));
            }
            checkpoint.route_intents.extend(
                expected
                    .iter()
                    .zip(&keys)
                    .filter(|(_, key)| key.is_windows_route())
                    .map(|(value, _)| RouteIntent::new(Some(value), None)),
            );
            if let Err(error) = self.store.save(&checkpoint) {
                // No observation was dispatched. Only this live owner knows
                // that the failed publication did not disprove its old rows.
                self.journal
                    .checkpoint_retained_resources(self.journal.active);
                return Err(error);
            }
            Some(std::mem::replace(&mut self.journal, checkpoint))
        } else {
            None
        };
        // A failed aggregate read can discard an earlier observation of
        // absence. Keep the durable fences until every key has a result.
        let (snapshot, matches) = match read(&mut self.system, &keys) {
            Err(error)
                if error
                    .get_ref()
                    .is_some_and(|e| e.is::<WindowsRouteNotRead>()) =>
            {
                if let Some(previous) = previous {
                    self.journal = previous;
                    self.save_observed_routes()?;
                }
                return Err(error);
            }
            result => result?,
        };
        if matches.len() != keys.len() {
            return Err(invalid());
        }
        if whole_windows_plan {
            // The native gate checks its own ACKs against the exact plan. A
            // mismatch aborts without dropping rows from the protected plan.
            return matches
                .into_iter()
                .all(|matched| matched)
                .then_some((snapshot, true))
                .ok_or_else(conflict);
        }
        if let Some(previous) = previous {
            self.journal = previous;
        }
        let mut matched = true;
        let mut lost = HashSet::new();
        for (key, is_match) in keys.iter().zip(matches) {
            if !is_match {
                matched = false;
                if key.is_windows_route() {
                    lost.insert(key);
                }
            }
        }
        if !lost.is_empty() {
            self.journal
                .owned
                .retain(|entry| !lost.contains(&entry.current.key()));
            if let Some(pending) = &mut self.journal.pending {
                pending
                    .target
                    .retain(|entry| !lost.contains(&entry.current.key()));
            }
            if retained {
                self.journal.active = None;
            }
        }
        if windows {
            self.save_observed_routes()?;
        }
        Ok((snapshot, matched))
    }

    fn save_observed_routes(&mut self) -> io::Result<()> {
        self.store.save(&self.journal).inspect_err(|_| {
            self.journal
                .checkpoint_retained_resources(self.journal.active);
        })
    }

    fn checkpoint_route_change(
        &mut self,
        key: &ResourceKey,
        before: Option<&NetworkValue>,
        after: Option<&NetworkValue>,
    ) -> io::Result<()> {
        let outcome = match self.apply_route_change(key, before, after, false, None) {
            Err(RouteRefreshError::Unchanged(error))
                if before.is_some()
                    && after.is_none()
                    && error
                        .get_ref()
                        .is_some_and(|source| source.is::<NetworkPreconditionChanged>()) =>
            {
                // A successful preflight read proved the owned candidate is
                // gone. A later identical row cannot restore its ownership.
                self.journal.forget_route(key);
                Ok(())
            }
            outcome => outcome,
        };
        // While the intent remains, its durable copy already fences cleanup.
        // Readback can disprove an intent even if the public outcome is an error.
        if !self
            .journal
            .route_intents
            .iter()
            .any(|intent| &intent.key() == key)
        {
            if let Err(error) = self.store.save(&self.journal) {
                // Do not allow another candidate while the durable checkpoint
                // could still contain the pre-operation intent.
                self.journal
                    .checkpoint_retained_resources(self.journal.active);
                return Err(error);
            }
        }
        outcome.map_err(Into::into)
    }

    /// Retire only owned routes, preserving every retained resource exactly.
    /// A failed delete/save leaves pending for cleanup, never a recreating rollback.
    pub fn retire_owned_route(
        &mut self,
        active: Slot,
        route: Option<&RouteValue>,
    ) -> io::Result<()> {
        if self.journal.stopping || self.cleanup_pending() || self.journal.active != Some(active) {
            return Err(io::Error::other("network_retirement_fenced"));
        }
        validate_entries(&self.journal.owned)?;
        let value = route.cloned().map(NetworkValue::Route);
        if let Some(value) = &value {
            if find(&self.journal.owned, &value.key()).is_some_and(|entry| entry.current != *value)
            {
                return Err(conflict());
            }
        }
        let target = self
            .journal
            .owned
            .iter()
            .filter(|entry| Some(&entry.current) != value.as_ref())
            .cloned()
            .collect::<Vec<_>>();
        let removed = self
            .journal
            .owned
            .iter()
            .filter(|entry| find(&target, &entry.current.key()).is_none())
            .cloned()
            .collect::<Vec<_>>();
        if removed.iter().any(|entry| {
            entry.original.is_some() || !matches!(entry.current, NetworkValue::Route(_))
        }) {
            return Err(invalid());
        }
        let retained: Vec<_> = target.iter().map(|entry| entry.current.clone()).collect();
        self.verify_owned_routes(&retained, true)?;
        self.journal.checkpoint_retained_resources(Some(active));
        self.store.save(&self.journal)?;
        for entry in removed {
            self.checkpoint_route_change(&entry.current.key(), Some(&entry.current), None)?;
        }
        self.verify_owned_routes(&retained, true)?;
        let committed = NetworkJournal {
            owned: target,
            active: Some(active),
            pending: None,
            stopping: false,
            route_intents: Vec::new(),
        };
        self.store.save(&committed)?;
        self.journal = committed;
        Ok(())
    }

    pub fn prepare(&mut self, values: Vec<NetworkValue>) -> io::Result<()> {
        if self.journal.active.is_some() || self.journal.stopping || self.cleanup_pending() {
            return Err(io::Error::other("network_prepare_fenced"));
        }
        self.transition(
            None,
            values,
            self.system.journal_each_write(),
            None,
            None,
            None,
        )
        .map_err(Into::into)
    }

    pub fn cleanup(&mut self) -> io::Result<()> {
        self.cleanup_with_deadline(None)
    }

    /// Stop at a row boundary and retain the remaining work for the next
    /// scoped Stop. The caller supplies its original operation-wide deadline.
    pub fn cleanup_until(&mut self, deadline: Instant) -> io::Result<()> {
        self.cleanup_with_deadline(Some(deadline))
    }

    fn cleanup_with_deadline(&mut self, deadline: Option<Instant>) -> io::Result<()> {
        // Local Stop fences any promotion even if persistence or cleanup fails.
        self.journal.stopping = true;
        self.deferred_rollback = None;
        check_deadline(deadline)?;
        if self.system.observe_routes_on_close() {
            self.journal = self.journal.clone().unix_recovery()?;
        }
        self.store.save(&self.journal)?;
        self.finish_cleanup(deadline)
    }

    fn finish_cleanup(&mut self, deadline: Option<Instant>) -> io::Result<()> {
        check_deadline(deadline)?;
        self.prepare_pending_cleanup(deadline)?;
        self.transition(
            None,
            Vec::new(),
            self.system.journal_each_write(),
            deadline,
            None,
            None,
        )?;
        self.settle_route_intents(deadline)
    }

    /// The caller verified that the original link owners have exited. On a
    /// platform that retires routes with its links, an identical row now
    /// belongs to the replacement link. Keep persistent DNS for cleanup.
    pub fn confirm_links_closed(&mut self) -> io::Result<()> {
        if self.system.observe_routes_on_close() && self.has_resources() {
            self.save_closed_links(false)?;
        }
        Ok(())
    }

    fn save_closed_links(&mut self, restoring: bool) -> io::Result<Option<Change>> {
        let mut next = self.journal.persistent_dns_cleanup()?;
        // The kernel has retired all owned routes. If the projection has
        // neither committed nor pending DNS, no persistent setup remains.
        next.clear_empty_stop_checkpoint();
        // Only a live, committed owner can combine the link retirement and
        // restore intent. Recovered or uncertain plans need full reconciliation.
        let restore = if cfg!(target_os = "macos")
            && restoring
            && !self.recovered
            && self.active().is_some()
            && self.deferred_rollback.is_none()
            && self.system.journal_each_write()
            && next.owned.len() == 1
            && next.owned[0].original.is_some()
        {
            changes(&next.owned, &[]).pop()
        } else {
            None
        };
        if restore.is_some() {
            // Same intent as transition(None, []): retain the exact before
            // value and baseline in owned until verified restoration.
            next.pending
                .as_mut()
                .expect("DNS projection")
                .target
                .clear();
        }
        self.store.save(&next)?;
        self.journal = next;
        self.deferred_rollback = None;
        Ok(restore)
    }

    fn restore_one_dns(&mut self, change: Change) -> io::Result<()> {
        let current = self.system.read(&change.key)?;
        if current != change.after {
            if current != change.before {
                return Err(conflict());
            }
            // The one-key preflight above cannot replace the adapter's live
            // CAS check or the independent post-write readback.
            let mut attempted = 0;
            self.apply_journaled_resource(&change, None, &mut attempted)?;
        }
        let stopped = NetworkJournal {
            stopping: true,
            ..NetworkJournal::default()
        };
        self.store.save(&stopped)?;
        self.journal = stopped;
        Ok(())
    }

    /// Like confirm_links_closed followed by cleanup, only after ALL native
    /// members closed. Reuse the acknowledged, DNS-only stopping checkpoint
    /// in this call only. A retry or restart must establish its own checkpoint.
    pub fn cleanup_after_links_closed(&mut self) -> io::Result<()> {
        if !self.system.observe_routes_on_close() || !self.has_resources() {
            return self.cleanup();
        }
        match self.save_closed_links(true) {
            Ok(Some(change)) => return self.restore_one_dns(change),
            Ok(None) => (),
            // Still attempt cleanup from the last known journal. Never turn
            // a lost retirement acknowledgement into a successful close.
            Err(error) => return self.cleanup().and(Err(error)),
        }
        if self.has_resources() {
            self.finish_cleanup(None)?;
        }
        Ok(())
    }

    /// Retire only the routes of a released inactive link. Leave other
    /// members' routes and the DNS baseline owned by the active session.
    pub fn confirm_link_closed(&mut self, interface: u32) -> io::Result<()> {
        if !self.system.observe_routes_on_close() {
            return Ok(());
        }
        self.journal.read_view()?;
        let mut next = self.journal.clone();
        let retain = |entry: &Entry| {
            !matches!(&entry.current,
            NetworkValue::Route(route) if route.interface == interface)
        };
        next.owned.retain(retain);
        if let Some(pending) = &mut next.pending {
            pending.target.retain(retain);
        }
        for intent in &mut next.route_intents {
            if intent
                .before
                .as_ref()
                .is_some_and(|route| route.interface == interface)
            {
                intent.before = None;
            }
            if intent
                .after
                .as_ref()
                .is_some_and(|route| route.interface == interface)
            {
                intent.after = None;
            }
        }
        next.route_intents
            .retain(|intent| intent.before.is_some() || intent.after.is_some());
        self.store.save(&next)?;
        self.journal = next;
        Ok(())
    }

    fn settle_route_intents(&mut self, deadline: Option<Instant>) -> io::Result<()> {
        if self.journal.route_intents.is_empty() {
            return Ok(());
        }
        let mut error = None;
        let mut expired = None;
        let mut inspected = 0;
        let mut retired = HashSet::new();
        let mut observe =
            |intent: &RouteIntent, current: io::Result<Option<NetworkValue>>| match current {
                Ok(Some(value)) if intent.matches(&value) => (),
                Ok(_) => {
                    retired.insert(intent.key());
                }
                Err(err) if is_replaced_windows_route(&intent.key(), &err) => {
                    retired.insert(intent.key());
                }
                Err(err) => {
                    error.get_or_insert(err);
                }
            };
        let batch_size = if deadline.is_some() {
            ROUTE_BATCH_SIZE
        } else {
            self.journal.route_intents.len()
        };
        'batches: for intents in self.journal.route_intents.chunks(batch_size) {
            if let Err(limit) = check_deadline(deadline) {
                expired = Some(limit);
                break;
            }
            let keys: Vec<_> = intents.iter().map(RouteIntent::key).collect();
            match self.system.read_owned_routes(&keys) {
                Ok(values) if values.len() == keys.len() => {
                    inspected += intents.len();
                    for (intent, current) in intents.iter().zip(values) {
                        observe(intent, Ok(current));
                    }
                }
                Ok(_) => return Err(invalid()),
                Err(_) => {
                    // Keep independent rows moving if a batch was ambiguous.
                    for (key, intent) in keys.iter().zip(intents) {
                        if let Err(limit) = check_deadline(deadline) {
                            expired = Some(limit);
                            break 'batches;
                        }
                        observe(intent, self.system.read(key));
                        inspected += 1;
                    }
                }
            }
        }
        let resume =
            expired.is_some() && inspected != 0 && inspected < self.journal.route_intents.len();
        if resume || !retired.is_empty() {
            let mut next = self.journal.clone();
            if resume {
                // An unresolved prefix must not consume every Stop attempt.
                // Order is durable progress only and grants no mutation rights.
                next.route_intents.rotate_left(inspected);
            }
            next.route_intents.retain(|i| !retired.contains(&i.key()));
            next.owned.retain(|e| !retired.contains(&e.current.key()));
            if let Some(pending) = &mut next.pending {
                pending
                    .target
                    .retain(|e| !retired.contains(&e.current.key()));
            }
            self.store.save(&next)?;
            self.journal = next;
        }
        if let Some(error) = expired.or(error) {
            return Err(error);
        }
        if !self.journal.route_intents.is_empty() {
            return Err(unconfirmed_route());
        }
        Ok(())
    }

    fn transition(
        &mut self,
        active: Option<Slot>,
        values: Vec<NetworkValue>,
        journal_each_write: bool,
        deadline: Option<Instant>,
        verify_rollback: Option<&dyn Fn() -> io::Result<()>>,
        check_start: Option<&dyn Fn() -> io::Result<()>>,
    ) -> Result<(), RouteRefreshError> {
        check_deadline(deadline)?;
        if values.len() > 32768 {
            return Err(RouteRefreshError::Unchanged(invalid()));
        }
        // An initial Windows bypass can outlive the worker. Keep its
        // acknowledged creation recoverable before dispatching another write.
        let target_has_windows_routes = values.iter().any(|value| value.key().is_windows_route());
        let journal_windows_receipts = !self.store.uses_whole_windows_route_plan();
        let starting_windows_routes =
            journal_windows_receipts && self.journal.active.is_none() && target_has_windows_routes;
        // Refresh and compensation must checkpoint the release of previously
        // owned Windows rows even if another writer immediately reinserts one.
        let journal_each_write = journal_each_write
            || starting_windows_routes
            || (journal_windows_receipts
                && self
                    .journal
                    .owned
                    .iter()
                    .any(|entry| entry.current.key().is_windows_route()));
        let reconciled = self.reconcile_missing_routes()?;
        let preflight_error = |error| {
            if reconciled {
                RouteRefreshError::Uncertain(error)
            } else {
                RouteRefreshError::Unchanged(error)
            }
        };
        let mut target = Vec::with_capacity(values.len());
        let mut keys = HashSet::new();
        let owned_by_key: HashMap<_, _> = self
            .journal
            .owned
            .iter()
            .map(|entry| (entry.current.key(), entry))
            .collect();
        for value in values {
            if !value.valid() || !keys.insert(value.key()) {
                return Err(preflight_error(invalid()));
            }
            let original = if let Some(entry) = owned_by_key.get(&value.key()) {
                entry.original.clone()
            } else if matches!(value, NetworkValue::Dns(_)) {
                let original = self.system.read(&value.key()).map_err(preflight_error)?;
                if original
                    .as_ref()
                    .is_some_and(|v| v.key() != value.key() || !v.valid())
                {
                    return Err(preflight_error(conflict()));
                }
                original
            } else {
                // New non-DNS resources require absence in the all-changes preflight.
                None
            };
            target.push(Entry {
                original,
                current: value,
            });
        }
        let mut changes = changes(&self.journal.owned, &target);
        let linux_target = main_route_values(&target);
        let linux_routes =
            !linux_target.is_empty() || !main_route_values(&self.journal.owned).is_empty();
        let journal_each_write = journal_each_write || linux_routes;
        let mut staged = 0;
        if !self.journal.stopping && (linux_routes || self.system.observe_routes_on_close()) {
            // Keep the old FIB coverage while staging new prefixes. This also
            // makes rollback restore removed prefixes before dropping their
            // replacements. Linux can stage the same prefix at a new priority.
            if linux_routes {
                self.check_linux_main_routes(&linux_target)?;
            }
            let stage_route = |change: &Change| {
                matches!(change.key, ResourceKey::Route(..)) && change.before.is_none()
            };
            changes.sort_by_key(|change| !stage_route(change));
            staged = changes.partition_point(stage_route);
        }
        // Detect foreign replacement before touching any other resource.
        // Owned Windows rows were just observed under a durable fence.
        // Their prepared CAS rechecks each row under its own write intent.
        let preflight: Vec<_> = changes
            .iter()
            .filter(|change| !(change.before.is_some() && change.key.is_windows_route()))
            .collect();
        if !preflight.is_empty() {
            let keys: Vec<_> = preflight.iter().map(|change| change.key.clone()).collect();
            let current = if preflight
                .iter()
                .any(|change| change.before.is_some() && is_unix_route(&change.key))
            {
                let (current, lost) = self.read_for_unix_custody(&keys)?;
                if lost {
                    return Err(conflict().into());
                }
                current
            } else {
                self.system.read_many(&keys).map_err(preflight_error)?
            };
            if current.len() != preflight.len() {
                return Err(preflight_error(invalid()));
            }
            for (change, current) in preflight.into_iter().zip(current) {
                if current != change.before {
                    if find(&self.journal.owned, &change.key).is_some() {
                        return Err(conflict().into());
                    }
                    return Err(preflight_error(conflict()));
                }
            }
        }
        let mut pending = self.journal.clone();
        pending.pending = Some(Pending {
            target: if journal_each_write {
                Vec::new()
            } else {
                target.clone()
            },
            active,
            windows_deletes_journaled: journal_each_write
                && self
                    .journal
                    .owned
                    .iter()
                    .chain(&target)
                    .any(|entry| entry.current.key().is_windows_route()),
        });
        check_deadline(deadline)?;
        if journal_windows_receipts && target_has_windows_routes && !self.journal.stopping {
            let mut checkpoint = pending.clone();
            checkpoint.owned = target.clone();
            self.store
                .check_windows_cleanup_capacity(checkpoint)
                .map_err(preflight_error)?;
        }
        let min_route_batch_size = if self.system.batch_initial_route_adds()
            && active.is_some()
            && self.journal.active.is_none()
            && self.journal.owned.is_empty()
            && !self.journal.stopping
        {
            2
        } else {
            MIN_ROUTE_BATCH_SIZE
        };
        self.store.save(&pending)?;
        self.journal = pending;
        let previous_active = self.journal.active;
        let mut attempted = 0;
        let result = (|| -> Result<(), RouteRefreshError> {
            if starting_windows_routes
                && active.is_some()
                && self.journal.owned.is_empty()
                && self.journal.route_intents.is_empty()
                && !self.journal.stopping
                && changes.len() > 1
                && changes.iter().all(|change| {
                    change.key.is_windows_route()
                        && change.before.is_none()
                        && change.after.is_some()
                })
            {
                self.create_windows_routes(&changes, &mut attempted, deadline, check_start)?;
            }
            let mut pending_delete_ack = false;
            loop {
                // A delete receipt can share the next intent only when this
                // same deadline check admits the next Windows delete.
                let budget = check_deadline(deadline);
                if pending_delete_ack
                    && (budget.is_err()
                        || !changes
                            .get(attempted)
                            .is_some_and(Change::is_windows_delete))
                {
                    self.store.save(&self.journal)?;
                    check_deadline(deadline)?;
                }
                budget?;
                pending_delete_ack = false;
                if linux_routes && staged != 0 && attempted == staged {
                    self.check_linux_main_routes(&linux_target)?;
                }
                let Some(change) = changes.get(attempted) else {
                    break;
                };
                if starting_windows_routes {
                    if let Some(check) = check_start {
                        check()?;
                    }
                }
                let route_count = if journal_each_write {
                    let end = if attempted < staged {
                        staged
                    } else {
                        changes.len()
                    };
                    changes[attempted..end]
                        .iter()
                        .take(ROUTE_BATCH_SIZE)
                        .take_while(|change| {
                            matches!(change.key, ResourceKey::Route(..))
                                && !(change.key.is_windows_route()
                                    && (starting_windows_routes || self.journal.stopping))
                        })
                        .count()
                } else {
                    0
                };
                if route_count >= min_route_batch_size {
                    self.apply_route_batch(
                        &changes[attempted..attempted + route_count],
                        &mut attempted,
                        deadline,
                    )?;
                    continue;
                }
                if journal_each_write && matches!(change.key, ResourceKey::Route(..)) {
                    self.apply_route_change(
                        &change.key,
                        change.before.as_ref(),
                        change.after.as_ref(),
                        false,
                        deadline,
                    )?;
                    attempted += 1;
                    pending_delete_ack = self.journal.stopping && change.is_windows_delete();
                } else if journal_each_write {
                    self.apply_journaled_resource(
                        change,
                        find(&target, &change.key),
                        &mut attempted,
                    )?;
                } else {
                    attempted += 1;
                    self.system.compare_exchange(
                        &change.key,
                        change.before.as_ref(),
                        change.after.as_ref(),
                    )?;
                    if self.system.read(&change.key)? != change.after {
                        return Err(io::Error::other("network_change_not_applied").into());
                    }
                }
            }
            if linux_routes && !self.journal.stopping && staged < changes.len() {
                self.check_linux_main_routes(&linux_target)?;
            }
            Ok(())
        })();
        if let Err(error) = result {
            if journal_each_write
                && (self.journal.stopping
                    || (previous_active.is_none() && self.system.observe_routes_on_close()))
            {
                // Stop is one-way. A failed initial activation on a platform
                // with link-owned routes also ends by closing that link.
                // The durable intent fences the last dispatched delete until
                // its receipt is saved. The untouched suffix remains owned.
                check_deadline(deadline)?;
                self.store.save(&self.journal)?;
            } else if self
                .rollback_or_defer(
                    DeferredRollback {
                        changes,
                        attempted,
                        staged,
                        journal_each_write,
                    },
                    verify_rollback,
                )
                .is_ok()
                && matches!(error, RouteRefreshError::Unchanged(_))
                && !reconciled
                && self.journal.active == previous_active
                && self.committed_resources_match()
            {
                return Err(error);
            }
            return Err(io::Error::from(error).into());
        }

        let committed = NetworkJournal {
            owned: target,
            active,
            pending: None,
            stopping: self.journal.stopping,
            route_intents: self.journal.route_intents.clone(),
        };
        if let Err(error) = self.store.save(&committed) {
            if !journal_each_write {
                // The save may already have published the new record. Rollback
                // republishes pending before making any compensating changes.
                let _ = self.rollback_or_defer(
                    DeferredRollback {
                        changes,
                        attempted,
                        staged,
                        journal_each_write,
                    },
                    verify_rollback,
                );
            }
            return Err(error.into());
        }
        self.journal = committed;
        Ok(())
    }

    fn rollback_or_defer(
        &mut self,
        pending: DeferredRollback,
        verify: Option<&dyn Fn() -> io::Result<()>>,
    ) -> io::Result<()> {
        if pending.attempted != 0 {
            if let Some(Err(error)) = verify.map(|verify| verify()) {
                self.deferred_rollback = Some(pending);
                return Err(error);
            }
        }
        self.rollback(
            &pending.changes,
            pending.attempted,
            pending.staged,
            pending.journal_each_write,
        )
    }

    fn committed_resources_match(&mut self) -> bool {
        let expected: Vec<_> = self
            .journal
            .owned
            .iter()
            .map(|entry| entry.current.clone())
            .collect();
        self.verify_owned_routes(&expected, true).is_ok()
    }

    // The full plan was checked for absence. Publish one intent at a time,
    // combining it with the preceding verified receipt. A crash can leave at
    // most one uncertain row. Never issue the next CAS before this save.
    fn create_windows_routes(
        &mut self,
        changes: &[Change],
        attempted: &mut usize,
        deadline: Option<Instant>,
        check_start: Option<&dyn Fn() -> io::Result<()>>,
    ) -> Result<(), RouteRefreshError> {
        for change in changes {
            // Until the next intent is saved, rollback knows exactly which
            // earlier writes were acknowledged. Never split intent and write.
            if let Some(check) = check_start {
                check()?;
            }
            let after = change.after.as_ref();
            self.journal
                .route_intents
                .push(RouteIntent::new(None, after));
            if let Err(error) = self.store.save(&self.journal) {
                self.journal.clear_route_intent(&change.key);
                return Err(error.into());
            }
            check_deadline(deadline)?;
            self.apply_route_change(&change.key, None, after, true, None)?;
            *attempted += 1;
        }
        self.store.save(&self.journal)?;
        Ok(())
    }

    fn apply_route_batch(
        &mut self,
        batch: &[Change],
        attempted: &mut usize,
        deadline: Option<Instant>,
    ) -> Result<(), RouteRefreshError> {
        let uncertain: HashSet<_> = self
            .journal
            .route_intents
            .iter()
            .map(RouteIntent::key)
            .collect();
        if batch.iter().any(|change| uncertain.contains(&change.key)) {
            return Err(unconfirmed_route().into());
        }
        // Until the checkpoint, recovery must treat the whole batch as uncertain,
        // including keys we may never have reached. Owned rows outside it retain
        // their ordinary cleanup authority.
        let previous_intents = self.journal.route_intents.len();
        self.journal.route_intents.extend(
            batch
                .iter()
                .map(|change| RouteIntent::new(change.before.as_ref(), change.after.as_ref())),
        );
        if let Err(error) = self.store.save(&self.journal) {
            self.journal.route_intents.truncate(previous_intents);
            if error
                .get_ref()
                .is_some_and(|cause| cause.is::<NetworkJournalTooLarge>())
            {
                // No batch checkpoint reached storage. The reserved room for
                // an individual Windows intent still allows a shrinking plan.
                for change in batch {
                    self.apply_route_change(
                        &change.key,
                        change.before.as_ref(),
                        change.after.as_ref(),
                        false,
                        None,
                    )?;
                    *attempted += 1;
                }
                self.store.save(&self.journal)?;
                return Ok(());
            }
            return Err(error.into());
        }
        // Remove just these old ownership rows in one pass. An interrupted
        // batch remains fenced by its durable intents. Definite no-writes and
        // untouched suffixes retain their original ownership below.
        let keys: HashSet<_> = batch.iter().map(|change| &change.key).collect();
        let mut originals = HashMap::new();
        self.journal.owned.retain(|entry| {
            let key = entry.current.key();
            if keys.contains(&key) {
                originals.insert(key, entry.clone());
                return false;
            }
            true
        });
        for (index, change) in batch.iter().enumerate() {
            if let Err(timeout) = check_deadline(deadline) {
                // No CAS has run for this suffix. Restore its receipts and
                // discard only its unissued intents before compensation.
                for untouched in &batch[index..] {
                    self.journal.clear_route_intent(&untouched.key);
                    self.journal.owned.extend(originals.remove(&untouched.key));
                }
                return Err(RouteRefreshError::Unchanged(timeout));
            }
            if let Err(error) = self.apply_route_change(
                &change.key,
                change.before.as_ref(),
                change.after.as_ref(),
                true,
                None,
            ) {
                // Only the still-running owner knows which later CAS calls were
                // never dispatched. Persist this knowledge before compensation.
                if matches!(error, RouteRefreshError::Unchanged(_)) {
                    self.journal.owned.extend(originals.remove(&change.key));
                }
                for untouched in &batch[index + 1..] {
                    self.journal.clear_route_intent(&untouched.key);
                    self.journal.owned.extend(originals.remove(&untouched.key));
                }
                return Err(error);
            }
            *attempted += 1;
        }
        self.store.save(&self.journal)?;
        Ok(())
    }

    fn apply_route_change(
        &mut self,
        key: &ResourceKey,
        before: Option<&NetworkValue>,
        after: Option<&NetworkValue>,
        prejournaled: bool,
        deadline: Option<Instant>,
    ) -> Result<(), RouteRefreshError> {
        let intent = RouteIntent::new(before, after);
        debug_assert_eq!(&intent.key(), key);
        let journal = &mut self.journal;
        let store = &mut self.store;
        if !prejournaled
            && journal
                .route_intents
                .iter()
                .any(|intent| &intent.key() == key)
        {
            return Err(unconfirmed_route().into());
        }

        let windows_owned = before.is_some() && key.is_windows_route();
        let windows_delete = windows_owned && after.is_none();
        if windows_owned && !prejournaled {
            // A proven replacement revokes ownership even when no delete is
            // dispatched. Fence a restart before reading that precondition.
            journal.route_intents.push(intent.clone());
            if let Err(error) = store.save(journal) {
                journal.clear_route_intent(key);
                return Err(RouteRefreshError::Unchanged(error));
            }
            if journal.stopping && windows_delete {
                if let Err(timeout) = check_deadline(deadline) {
                    // This intent was never dispatched. Retire it durably so
                    // recovery can still delete the untouched owned row.
                    journal.clear_route_intent(key);
                    store.save(journal)?;
                    return Err(timeout.into());
                }
            }
        }
        let mut prepare = || {
            journal.route_intents.push(intent.clone());
            store.save(journal)
        };
        let outcome = self.system.compare_exchange_prepared(
            key,
            before,
            after,
            (!prejournaled && !windows_owned)
                .then_some(&mut prepare as &mut dyn FnMut() -> io::Result<()>),
        );
        if before.is_some()
            && is_unix_route(key)
            && matches!(&outcome, Err(RouteRefreshError::Unchanged(error))
                if error.get_ref().is_some_and(|source| source.is::<NetworkPreconditionChanged>()))
        {
            journal.forget_unix_routes(&HashSet::from([key.clone()]));
            journal.clear_route_intent(key);
            store.save(journal)?;
            // This is a definite no-write, but the prior FIB was not intact.
            // An Unchanged outcome would permit restoring stale ownership.
            return Err(conflict().into());
        }
        let replaced = windows_owned
            && matches!(&outcome, Err(RouteRefreshError::Unchanged(error))
            if is_replaced_windows_route(key, error)
                || error.get_ref().is_some_and(|source| source.is::<NetworkPreconditionChanged>()));
        if (windows_delete && outcome.is_ok()) || replaced {
            // A native delete ACK (or a proven changed precondition) ends
            // ownership. A later identical row can belong to another writer.
            if !prejournaled {
                journal.forget_route(key);
            }
            journal.clear_route_intent(key);
            // Stop checkpoints this receipt in transition. Other paths,
            // including rollback and standby retirement, save it here.
            if !(prejournaled || journal.stopping && windows_delete) {
                store.save(journal)?;
            }
            return if windows_delete {
                Ok(())
            } else {
                Err(conflict().into())
            };
        }
        match outcome {
            // An incomplete snapshot is no proof that the previous Windows
            // row survived. A later equal tuple cannot reacquire authority.
            Err(RouteRefreshError::Unchanged(error))
                if windows_owned
                    && !error
                        .get_ref()
                        .is_some_and(|source| source.is::<WindowsRouteNotRead>()) =>
            {
                Err(error.into())
            }
            Ok(()) => {
                // The ACK retires the old ownership before any readback.
                if !prejournaled {
                    journal.forget_route(key);
                }
                let current = self.system.read(key)?;
                if current.as_ref() != after {
                    // A contradictory readback is not a confirmed route. Keep
                    // uncertainty only while either exact row can still exist.
                    if !current.as_ref().is_some_and(|value| intent.matches(value)) {
                        journal.clear_route_intent(key);
                    }
                    return Err(io::Error::other("network_change_not_applied").into());
                }
                journal.clear_route_intent(key);
                if let Some(current) = current {
                    journal.owned.push(Entry {
                        original: None,
                        current,
                    });
                }
                if !prejournaled
                    && ((key.is_windows_route() && journal.active.is_none())
                        || intent
                            .before
                            .iter()
                            .chain(&intent.after)
                            .any(|route| route.gateway.is_some()))
                {
                    // Initial Windows routes and uplink gateway routes need a
                    // durable receipt before the next native operation.
                    store.save(journal)?;
                }
                Ok(())
            }
            Err(RouteRefreshError::Unchanged(error)) => {
                journal.clear_route_intent(key);
                Err(RouteRefreshError::Unchanged(error))
            }
            Err(RouteRefreshError::RouteAddConflict(error)) => {
                if !prejournaled {
                    journal.forget_route(key);
                }
                journal.clear_route_intent(key);
                Err(RouteRefreshError::RouteAddConflict(error))
            }
            Err(error) => Err(error),
        }
    }

    fn apply_journaled_resource(
        &mut self,
        change: &Change,
        entry: Option<&Entry>,
        attempted: &mut usize,
    ) -> Result<(), RouteRefreshError> {
        let journal = &mut self.journal;
        let store = &mut self.store;
        let mut prepare = || {
            journal
                .pending
                .as_mut()
                .expect("transition pending")
                .target
                .extend(entry.cloned());
            store.save(journal)
        };
        let outcome = self.system.compare_exchange_prepared(
            &change.key,
            change.before.as_ref(),
            change.after.as_ref(),
            entry.map(|_| &mut prepare as &mut dyn FnMut() -> io::Result<()>),
        );
        if !matches!(outcome, Err(RouteRefreshError::Unchanged(_))) {
            *attempted += 1;
        }
        outcome?;
        if self.system.read(&change.key)? != change.after {
            return Err(io::Error::other("network_change_not_applied").into());
        }
        Ok(())
    }

    fn rollback(
        &mut self,
        changes: &[Change],
        attempted: usize,
        staged: usize,
        live: bool,
    ) -> io::Result<()> {
        let (started, unstarted) = changes.split_at(attempted);
        // The native carrier checks the complete plan against its own record.
        // Keep that plan for compensation and a later Stop, while reversing
        // only the writes actually attempted below.
        if !unstarted.is_empty() && !self.store.uses_whole_windows_route_plan() {
            let started_keys: HashSet<_> = started.iter().map(|change| &change.key).collect();
            let pending = self.journal.pending.as_mut().expect("transition pending");
            pending
                .target
                .retain(|entry| started_keys.contains(&entry.current.key()));
            pending.target.extend(
                self.journal
                    .owned
                    .iter()
                    .filter(|entry| !started_keys.contains(&entry.current.key()))
                    .filter(|entry| !live || !matches!(entry.current, NetworkValue::Route(_)))
                    .cloned(),
            );
        }
        // Retain the confirmed results and any outstanding intent before reversing writes.
        self.store.save(&self.journal)?;
        let mut error = None;
        let mut remaining = started;
        let staged = staged.min(attempted);
        while let Some((change, prior)) = remaining.split_last() {
            if staged != 0 && remaining.len() == staged {
                // A kernel write may have succeeded without an observable ACK.
                // Do not remove the staged coverage until the old rows are
                // verified, including the failing mutation outside `started`.
                if let Err(err) = self.verify_rollback_route_baseline(changes) {
                    error.get_or_insert(err);
                    break;
                }
            }
            if live {
                let boundary = if remaining.len() > staged { staged } else { 0 };
                let route_count = remaining[boundary..]
                    .iter()
                    .rev()
                    .take(ROUTE_BATCH_SIZE)
                    .take_while(|change| {
                        // An initial Windows rollback fences only the dispatched delete.
                        matches!(change.key, ResourceKey::Route(..))
                            && (self.journal.active.is_some() || !change.key.is_windows_route())
                    })
                    .count();
                if route_count >= MIN_ROUTE_BATCH_SIZE {
                    let (earlier, batch) = remaining.split_at(remaining.len() - route_count);
                    self.rollback_route_batch(batch, &mut error);
                    remaining = earlier;
                    continue;
                }
            }
            remaining = prior;
            let result = if live && matches!(change.key, ResourceKey::Route(..)) {
                self.rollback_route(change)
            } else {
                (|| {
                    let current = self.system.read(&change.key)?;
                    if current == change.before {
                        return Ok(());
                    }
                    if current != change.after && current.is_some() {
                        return Err(conflict());
                    }
                    self.system.compare_exchange(
                        &change.key,
                        current.as_ref(),
                        change.before.as_ref(),
                    )?;
                    if self.system.read(&change.key)? != change.before {
                        return Err(io::Error::other("network_rollback_not_applied"));
                    }
                    Ok(())
                })()
            };
            if let Err(e) = result {
                error.get_or_insert(e);
            }
        }
        if live {
            if let Err(err) = self.settle_route_intents(None) {
                error.get_or_insert(err);
            }
        }
        if let Some(error) = error {
            self.store.save(&self.journal)?;
            return Err(error);
        }
        let mut restored = self.journal.clone();
        restored.pending = None;
        if live
            && changes.iter().any(|change| {
                matches!(change.key, ResourceKey::Route(..))
                    && find(&restored.owned, &change.key).map(|entry| &entry.current)
                        != change.before.as_ref()
            })
        {
            restored.active = None;
        }
        self.store.save(&restored)?;
        self.journal = restored;
        Ok(())
    }

    fn verify_rollback_route_baseline(&mut self, changes: &[Change]) -> io::Result<()> {
        let old_routes: Vec<_> = changes
            .iter()
            .filter(|change| matches!(change.before, Some(NetworkValue::Route(_))))
            .collect();
        let owned: HashMap<_, _> = self
            .journal
            .owned
            .iter()
            .map(|entry| (entry.current.key(), &entry.current))
            .collect();
        if old_routes
            .iter()
            .any(|change| owned.get(&change.key).copied() != change.before.as_ref())
        {
            return Err(unconfirmed_route());
        }
        let keys: Vec<_> = old_routes.iter().map(|change| change.key.clone()).collect();
        let current = if keys.iter().any(is_unix_route) {
            let (current, lost) = self.read_for_unix_custody(&keys)?;
            if lost {
                return Err(unconfirmed_route());
            }
            current
        } else {
            self.system.read_many(&keys)?
        };
        if current.len() != keys.len()
            || current
                .iter()
                .zip(old_routes)
                .any(|(value, change)| value != &change.before)
        {
            return Err(unconfirmed_route());
        }
        Ok(())
    }

    fn rollback_route_batch(&mut self, forward: &[Change], error: &mut Option<io::Error>) {
        let mut reverse = Vec::new();
        for change in forward.iter().rev() {
            match self.prepare_route_rollback(change) {
                Ok(Some(change)) => reverse.push(change),
                Ok(None) => (),
                Err(err) => {
                    error.get_or_insert(err);
                }
            }
        }
        if reverse.is_empty() {
            return;
        }
        let mut applied = 0;
        if let Err(err) = self.apply_route_batch(&reverse, &mut applied, None) {
            error.get_or_insert_with(|| err.into());
            // Continue compensating independent rows after a failed native CAS.
            // The failing key may be uncertain and must never be retried here.
            for change in reverse.iter().skip(applied + 1) {
                if let Err(err) = self.apply_route_change(
                    &change.key,
                    change.before.as_ref(),
                    change.after.as_ref(),
                    false,
                    None,
                ) {
                    error.get_or_insert_with(|| err.into());
                }
            }
        }
    }

    fn rollback_route(&mut self, change: &Change) -> io::Result<()> {
        if let Some(reverse) = self.prepare_route_rollback(change)? {
            let result = self.apply_route_change(
                &reverse.key,
                reverse.before.as_ref(),
                reverse.after.as_ref(),
                false,
                None,
            );
            if result.is_err()
                && self.journal.active.is_none()
                && reverse.before.is_some()
                && reverse.after.is_none()
                && reverse.key.is_windows_route()
                && self
                    .journal
                    .route_intents
                    .iter()
                    .any(|intent| intent.key() == reverse.key)
            {
                // This failed initial delete is read-only on recovery. The
                // intent retains the tuple, so independent compensations can
                // continue without accumulating duplicate journal entries.
                self.journal.forget_route(&reverse.key);
            }
            result?;
        }
        Ok(())
    }

    fn prepare_route_rollback(&mut self, change: &Change) -> io::Result<Option<Change>> {
        if change.key.is_windows_route() {
            let owned = find(&self.journal.owned, &change.key);
            if self
                .journal
                .route_intents
                .iter()
                .any(|intent| intent.key() == change.key)
                || owned.map(|entry| &entry.current) != change.after.as_ref()
            {
                return Err(unconfirmed_route());
            }
            // The inverse prepared CAS performs the native observation under
            // its own intent, including when the acknowledged row disappeared.
            return Ok(Some(Change {
                key: change.key.clone(),
                before: change.after.clone(),
                after: change.before.clone(),
            }));
        }
        let (current, _) = self.read_for_unix_custody(std::slice::from_ref(&change.key))?;
        let current = current.into_iter().next().ok_or_else(invalid)?;
        let owned = find(&self.journal.owned, &change.key);
        if current.is_some() && current.as_ref() != owned.map(|entry| &entry.current) {
            // An exact copy of the retired before-value is also a foreign row.
            return Err(conflict());
        }
        if current == change.before {
            if current.is_none() {
                self.journal.forget_route(&change.key);
            }
            return Ok(None);
        }
        Ok(Some(Change {
            key: change.key.clone(),
            before: current,
            after: change.before.clone(),
        }))
    }

    fn reconcile_missing_routes(&mut self) -> Result<bool, RouteRefreshError> {
        // Stop observes each Windows row in its prepared delete. A running
        // refresh can share a snapshot, but must fence any evidence lost if a
        // later key or identity check invalidates the whole result.
        let mut reconciled = false;
        if !self.journal.stopping {
            let windows: Vec<_> = self
                .journal
                .owned
                .iter()
                .filter(|entry| entry.current.key().is_windows_route())
                .map(|entry| entry.current.clone())
                .collect();
            reconciled = !self.observe_owned_routes(&windows, false)?;
        }
        let expected: Vec<_> = self
            .journal
            .owned
            .iter()
            .filter(|entry| !entry.current.key().is_windows_route())
            .map(|entry| entry.current.clone())
            .collect();
        if expected.is_empty() {
            return Ok(reconciled);
        }
        let keys: Vec<_> = expected.iter().map(NetworkValue::key).collect();
        let (current, lost) = self.read_for_unix_custody(&keys)?;
        let mut absent_other = HashSet::new();
        for (expected, observed) in expected.iter().zip(current) {
            match observed {
                Some(value) if value == *expected => (),
                None if matches!(expected, NetworkValue::Route(_)) => (),
                None if !matches!(expected, NetworkValue::Dns(_)) => {
                    absent_other.insert(expected.key());
                }
                _ => return Err(conflict().into()),
            }
        }
        if !absent_other.is_empty() {
            self.journal
                .owned
                .retain(|entry| !absent_other.contains(&entry.current.key()));
            self.store.save(&self.journal)?;
            return Ok(true);
        }
        Ok(reconciled || lost)
    }

    fn prepare_pending_cleanup(&mut self, deadline: Option<Instant>) -> io::Result<()> {
        if self.journal.pending.is_none() && self.journal.route_intents.is_empty() {
            return Ok(());
        }
        let target = self
            .journal
            .pending
            .as_ref()
            .map_or(&[][..], |pending| pending.target.as_slice());
        let uncertain: HashSet<_> = self
            .journal
            .route_intents
            .iter()
            .map(RouteIntent::key)
            .collect();
        let prior: HashMap<_, _> = self
            .journal
            .owned
            .iter()
            .map(|entry| (entry.current.key(), entry))
            .collect();
        let planned: HashMap<_, _> = target
            .iter()
            .map(|entry| (entry.current.key(), entry))
            .collect();
        let guarded_deletes = self
            .journal
            .pending
            .as_ref()
            .is_none_or(|pending| pending.windows_deletes_journaled);
        let mut seen = HashSet::new();
        let mut owned = Vec::new();
        let mut intents = self.journal.route_intents.clone();
        for entry in self.journal.owned.iter().chain(target) {
            check_deadline(deadline)?;
            let key = entry.current.key();
            if uncertain.contains(&key) || !seen.insert(key.clone()) {
                continue;
            }
            let before = prior.get(&key).copied();
            let after = planned.get(&key).copied();
            if key.is_windows_route() && !self.store.uses_whole_windows_route_plan() {
                match (before, after) {
                    (Some(before), None) if guarded_deletes => owned.push(before.clone()),
                    (Some(before), Some(after)) if before == after => owned.push(before.clone()),
                    // Older whole-plan journals have no create/set receipt.
                    // Keep the possible values read-only through retry/restart.
                    _ => intents.push(RouteIntent::new(
                        before.map(|entry| &entry.current),
                        after.map(|entry| &entry.current),
                    )),
                }
                continue;
            }
            let original = before.unwrap_or(entry).original.clone();
            let current = self.system.read(&key)?;
            if current == original || (current.is_none() && !matches!(key, ResourceKey::Dns(..))) {
                continue;
            }
            let known_before = before.map(|e| &e.current).or(original.as_ref());
            let known_after = after.map(|e| &e.current).or(original.as_ref());
            if current.as_ref() != known_before && current.as_ref() != known_after {
                return Err(conflict());
            }
            owned.push(Entry {
                original,
                current: current.ok_or_else(conflict)?,
            });
        }
        let stopped = NetworkJournal {
            owned,
            active: None,
            pending: None,
            stopping: true,
            route_intents: intents,
        };
        self.store.save(&stopped)?;
        self.journal = stopped;
        Ok(())
    }
}

fn check_deadline(deadline: Option<Instant>) -> io::Result<()> {
    if deadline.is_some_and(|limit| Instant::now() >= limit) {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "network_operation_deadline",
        ));
    }
    Ok(())
}

fn main_route_values(entries: &[Entry]) -> Vec<&RouteValue> {
    entries
        .iter()
        .filter_map(|entry| match &entry.current {
            NetworkValue::Route(route)
                if matches!(route.scope, RouteScope::LinuxMainPriority(_)) =>
            {
                Some(route)
            }
            _ => None,
        })
        .collect()
}

struct Change {
    key: ResourceKey,
    before: Option<NetworkValue>,
    after: Option<NetworkValue>,
}

impl Change {
    fn is_windows_delete(&self) -> bool {
        self.key.is_windows_route() && self.before.is_some() && self.after.is_none()
    }
}

fn find<'a>(entries: &'a [Entry], key: &ResourceKey) -> Option<&'a Entry> {
    entries.iter().find(|e| &e.current.key() == key)
}
fn changes(before: &[Entry], after: &[Entry]) -> Vec<Change> {
    let mut changes = Vec::new();
    let before_keys: HashSet<_> = before.iter().map(|entry| entry.current.key()).collect();
    let after_by_key: HashMap<_, _> = after
        .iter()
        .map(|entry| (entry.current.key(), entry))
        .collect();
    // Default ordering is replacements and removals before additions. The
    // Unix route owner may stage additions with distinct native keys first.
    for entry in before {
        let key = entry.current.key();
        let next = after_by_key
            .get(&key)
            .map(|e| e.current.clone())
            .or_else(|| entry.original.clone());
        if next.as_ref() != Some(&entry.current) {
            changes.push(Change {
                key,
                before: Some(entry.current.clone()),
                after: next,
            });
        }
    }
    for entry in after {
        let key = entry.current.key();
        if !before_keys.contains(&key) && entry.original.as_ref() != Some(&entry.current) {
            changes.push(Change {
                key,
                before: entry.original.clone(),
                after: Some(entry.current.clone()),
            });
        }
    }
    changes
}
fn validate_entries(entries: &[Entry]) -> io::Result<()> {
    let mut keys = HashSet::new();
    if entries.len() > 32768 {
        return Err(invalid());
    }
    for entry in entries {
        if !entry.current.valid()
            || !keys.insert(entry.current.key())
            || entry.original.as_ref().is_some_and(|v| {
                !v.valid() || v.key() != entry.current.key() || !matches!(v, NetworkValue::Dns(_))
            })
        {
            return Err(invalid());
        }
    }
    Ok(())
}
fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid_network_state")
}
#[derive(Debug)]
pub struct RouteOwnershipUnconfirmed;

impl std::fmt::Display for RouteOwnershipUnconfirmed {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("network_route_ownership_unconfirmed")
    }
}

impl std::error::Error for RouteOwnershipUnconfirmed {}

fn unconfirmed_route() -> io::Error {
    io::Error::other(RouteOwnershipUnconfirmed)
}

/// A single addressed row on a verified Windows interface differs from the
/// owned native row. Ambiguous rows and failed observations use other errors.
#[derive(Debug, thiserror::Error)]
#[error("network_windows_route_replaced")]
pub struct WindowsRouteReplaced;

/// The addressed FIB query failed before returning any rows or absence.
/// A definite no-write error carrying this evidence permits a fresh retry.
#[derive(Debug, thiserror::Error)]
#[error(transparent)]
pub struct WindowsRouteNotRead(pub io::Error);

impl WindowsRouteNotRead {
    /// A later failure cannot certify that an earlier addressed read saw nothing.
    pub fn without_marker(error: io::Error) -> io::Error {
        match error.downcast::<Self>() {
            Ok(unread) => unread.0,
            Err(other) => other,
        }
    }
}

fn is_replaced_windows_route(key: &ResourceKey, error: &io::Error) -> bool {
    key.is_windows_route()
        && error
            .get_ref()
            .is_some_and(|e| e.is::<WindowsRouteReplaced>())
}

fn is_unix_route(key: &ResourceKey) -> bool {
    matches!(key, ResourceKey::Route(_, scope) if !matches!(scope, RouteScope::WindowsInterface(_)))
}

#[derive(Debug, thiserror::Error)]
#[error("network_resource_changed")]
pub struct NetworkPreconditionChanged;

fn conflict() -> io::Error {
    io::Error::new(io::ErrorKind::AlreadyExists, "network_resource_changed")
}
