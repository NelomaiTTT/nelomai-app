//! Native session composition. The health coordinator, not this route owner,
//! decides when a member is healthy. No GUI or IPC capability is enabled here.
use super::diagnostic::{
    context, DiagnosticJournal, DiagnosticNetwork, FailureSlot, PairFailure, PairKillSwitchRefresh,
    Stage,
};
use super::members::SessionMembers;
use super::policy::{LanBypass, PhysicalPolicyProvider};
use crate::{ParsedConfiguration, ServiceError, ServiceTunnelBackend};
#[cfg(target_os = "macos")]
use nelomai_client_tunnel::redundancy::session::{SessionPhase, SessionSnapshot};
use nelomai_client_tunnel::redundancy::{
    driver::RouteRefreshError,
    network::*,
    route_plan::{tunnel_destinations_preserving, unix_member_route_plan},
    SessionScope, Slot,
};
use nelomai_contracts::RedundantHealthProbe;
use std::{collections::HashSet, net::IpAddr};

/// Resolved by the privileged physical-network adapter BEFORE starting a member.
/// Never accept interface indexes, gateways or DNS service names from app IPC.
#[derive(Clone, Debug)]
pub struct NetworkPolicy {
    /// Destinations left to the OS routing table, including the pinned peer endpoints.
    pub exclusions: Vec<ipnet::IpNet>,
    /// Explicit direct destinations, excluding automatically inferred LANs.
    pub split_bypasses: Vec<ipnet::IpNet>,
    pub lan_bypasses: Vec<LanBypass>,
    /// Existing OS route prefixes whose original priority must survive CIDR subtraction.
    pub existing: Vec<ipnet::IpNet>,
    /// Physical egress dependencies read from the kernel; never owned or written.
    pub retained_routes: Vec<RouteValue>,
    pub dns_services: Vec<String>,
    pub metric: u32,
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[derive(Clone, Copy)]
enum GuardUpdate {
    Prepare,
    Arm,
    Publish,
    #[cfg(target_os = "linux")]
    RetireStandby,
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
impl GuardUpdate {
    fn verify_active_link(
        self,
        active: Option<Slot>,
        slots: impl IntoIterator<Item = Slot>,
    ) -> std::io::Result<()> {
        match (self, active) {
            (Self::Arm, None) => Err(guard_unavailable()),
            (Self::Arm | Self::Publish, Some(active)) => slots
                .into_iter()
                .any(|slot| slot == active)
                .then_some(())
                .ok_or_else(guard_unavailable),
            _ => Ok(()),
        }
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
#[test]
fn guard_publication_requires_the_selected_active_link() {
    assert!(GuardUpdate::Publish
        .verify_active_link(Some(Slot::A), [Slot::B])
        .is_err());
    assert!(GuardUpdate::Publish
        .verify_active_link(Some(Slot::A), [Slot::A])
        .is_ok());
    assert!(GuardUpdate::Publish.verify_active_link(None, []).is_ok());
    assert!(GuardUpdate::Prepare.verify_active_link(None, []).is_ok());
    assert!(GuardUpdate::Arm.verify_active_link(None, []).is_err());
    assert!(GuardUpdate::Arm
        .verify_active_link(Some(Slot::A), [Slot::B])
        .is_err());
    #[cfg(target_os = "linux")]
    assert!(GuardUpdate::RetireStandby
        .verify_active_link(Some(Slot::A), [])
        .is_ok());
}

pub struct SessionNetwork<B, N, S> {
    scope: SessionScope,
    members: SessionMembers<B>,
    network: NetworkOwner<DiagnosticNetwork<N>, DiagnosticJournal<S>>,
    failure: FailureSlot,
    policy: Option<NetworkPolicy>,
    dns: [Vec<IpAddr>; 2],
    endpoints: [Option<IpAddr>; 2],
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    guard: Option<crate::backend::platform_killswitch::Guard>,
    guard_refresh: PairKillSwitchRefresh,
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    guard_peers: [Option<std::net::SocketAddr>; 2],
    #[cfg(target_os = "macos")]
    pub(super) pf_retirement_pending: bool,
    closing: bool,
    closing_incomplete: bool,
    retired_interfaces: [Option<u32>; 2],
}

impl<B: ServiceTunnelBackend, N: NetworkSystem, S: NetworkJournalStore> SessionNetwork<B, N, S> {
    pub fn new(
        scope: SessionScope,
        backends: [B; 2],
        system: N,
        store: S,
    ) -> Result<Self, ServiceError> {
        Ok(Self {
            members: SessionMembers::new(scope.clone(), backends)?,
            scope,
            network: NetworkOwner::fresh(DiagnosticNetwork(system), DiagnosticJournal(store)),
            failure: FailureSlot::default(),
            policy: None,
            dns: [Vec::new(), Vec::new()],
            endpoints: [None, None],
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            guard: None,
            guard_refresh: PairKillSwitchRefresh::default(),
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            guard_peers: [None, None],
            #[cfg(target_os = "macos")]
            pf_retirement_pending: false,
            closing: false,
            closing_incomplete: false,
            retired_interfaces: [None, None],
        })
    }
    pub(crate) fn begin_operation(&self) {
        self.failure.clear();
        self.members.failure.clear();
    }
    pub(crate) fn operation_error(&self, stage: Stage, error: ServiceError) -> std::io::Error {
        // close() returns the native failure first if both cleanup paths fail.
        let native = self.members.failure.take();
        let network = self.failure.take();
        native
            .or(network)
            .unwrap_or_else(|| PairFailure::service(stage, &error))
            .into_io(stage)
    }
    pub fn active(&self) -> Option<Slot> {
        if self.closing {
            None
        } else {
            self.network.active()
        }
    }
    /// The factory must load `journal` from its private scope-bound store. This
    /// path never resumes data routing or reports stale native health as Running.
    pub fn recover_for_cleanup(
        scope: SessionScope,
        backends: [B; 2],
        system: N,
        store: S,
        journal: NetworkJournal,
    ) -> Result<Self, ServiceError> {
        Ok(Self {
            members: SessionMembers::recover_for_cleanup(scope.clone(), backends)?,
            scope,
            network: NetworkOwner::recover(
                DiagnosticNetwork(system),
                DiagnosticJournal(store),
                journal.unix_recovery().map_err(network_error)?,
            )
            .map_err(network_error)?,
            failure: FailureSlot::default(),
            policy: None,
            dns: [Vec::new(), Vec::new()],
            endpoints: [None, None],
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            guard: None,
            guard_refresh: PairKillSwitchRefresh::default(),
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            guard_peers: [None, None],
            #[cfg(target_os = "macos")]
            pf_retirement_pending: false,
            closing: true,
            closing_incomplete: true,
            retired_interfaces: [None, None],
        })
    }
    pub fn cleanup_pending(&self) -> bool {
        self.closing_incomplete
            || self.retired_interfaces.iter().any(Option::is_some)
            || self.network.cleanup_pending()
            || (self.closing
                && (self.network.has_resources()
                    || [Slot::A, Slot::B]
                        .into_iter()
                        .any(|s| self.members.cleanup_needed(s))))
    }
    pub(crate) fn tick_member_backends(&mut self, now: u64) -> Result<(), ServiceError> {
        if self.closing || self.network.active().is_none() {
            return Ok(());
        }
        self.members.tick_backends(&self.scope, now)
    }

    pub fn members(&self) -> &SessionMembers<B> {
        &self.members
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(crate) fn with_guard(
        mut self,
        guard: crate::backend::platform_killswitch::Guard,
        refresh: PairKillSwitchRefresh,
    ) -> Self {
        self.guard = Some(guard);
        self.guard_refresh = refresh;
        self
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub(crate) fn arm_killswitch(&mut self, scope: &SessionScope) -> std::io::Result<()> {
        self.check(scope)
            .map_err(|error| context(Stage::Policy, std::io::Error::other(error)))?;
        let policy = self
            .policy
            .as_ref()
            .ok_or_else(|| context(Stage::Policy, guard_unavailable()))?
            .clone();
        let active = self
            .active()
            .ok_or_else(|| context(Stage::NativeIdentity, guard_unavailable()))?;
        self.members
            .check_live(scope, active)
            .map_err(|error| context(Stage::NativeIdentity, std::io::Error::other(error)))?;
        self.members
            .prepare_killswitch(scope)
            .map_err(|error| context(Stage::ForwardNat, std::io::Error::other(error)))?;
        self.verify_endpoint_paths(&policy)
            .map_err(|error| context(Stage::RouteRead, error))?;
        self.sync_guard(
            &policy.split_bypasses,
            &policy.lan_bypasses,
            GuardUpdate::Arm,
        )?;
        self.verify_committed_endpoints(&policy)
            .map_err(|error| context(Stage::RouteRead, error))
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn sync_guard(
        &mut self,
        bypass: &[ipnet::IpNet],
        lan: &[LanBypass],
        update: GuardUpdate,
    ) -> std::io::Result<()> {
        use crate::backend::platform_killswitch::PeerPolicy;
        let arm = matches!(update, GuardUpdate::Arm | GuardUpdate::Prepare);
        let active = self.active();
        let Some(guard) = self.guard.as_mut() else {
            return if arm {
                Err(context(Stage::Firewall, guard_unavailable()))
            } else {
                Ok(())
            };
        };
        if !arm
            && !guard
                .has_claim()
                .map_err(|error| context(Stage::FirewallOwnership, error))?
        {
            return Ok(());
        }
        let links = [Slot::A, Slot::B]
            .into_iter()
            .filter_map(|slot| {
                if matches!(update, GuardUpdate::Prepare) {
                    return None;
                }
                if cfg!(target_os = "macos") && self.retired_interfaces[index(slot)].is_some() {
                    return None;
                }
                self.members.check_live(&self.scope, slot).ok()?;
                let index = self.members.view(slot)?.routes.interface;
                let mut buffer = [0; libc::IF_NAMESIZE];
                let name = unsafe { libc::if_indextoname(index, buffer.as_mut_ptr()) };
                if name.is_null() {
                    return None;
                }
                let name = unsafe { std::ffi::CStr::from_ptr(name) }.to_str().ok()?;
                self.members.check_live(&self.scope, slot).ok()?;
                Some((slot, name.to_owned(), index))
            })
            .collect::<Vec<_>>();
        // A selected link can disappear after the route commit. It must still
        // be present in the set verified before and after the guard write.
        update
            .verify_active_link(active, links.iter().map(|(slot, _, _)| *slot))
            .map_err(|error| context(Stage::NativeIdentity, error))?;
        let verify_peers = || {
            // Retirement removes the stopped standby's existing permission.
            // Cleanup cannot depend on the surviving member's live UAPI.
            if matches!(update, GuardUpdate::Arm | GuardUpdate::Publish) {
                self.members
                    .verify_guard_endpoints(
                        &self.scope,
                        &self.guard_peers,
                        links.iter().map(|(slot, _, _)| *slot),
                    )
                    .map_err(|error| context(Stage::PeerEndpoint, std::io::Error::other(error)))?;
            }
            Ok(())
        };
        verify_peers()?;
        let links = links
            .iter()
            .map(|(_, name, index)| (name.as_str(), *index))
            .collect::<Vec<_>>();
        let policy = PeerPolicy::from_endpoints(
            self.guard_peers.iter().flatten().copied().collect(),
            bypass.to_vec(),
        )
        .with_lan_bypasses(lan.to_vec());
        #[cfg(target_os = "linux")]
        let result = guard.apply(&policy, &links);
        #[cfg(target_os = "macos")]
        let result = if arm {
            guard.arm(&policy, &links)
        } else {
            guard.apply(&policy, &links)
        };
        result.map_err(|error| context(Stage::Firewall, error))?;
        verify_peers()
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn verify_live_guard_peers(&self, required: Slot) -> std::io::Result<()> {
        let Some(guard) = &self.guard else {
            return Ok(());
        };
        if !guard
            .has_claim()
            .map_err(|error| context(Stage::FirewallOwnership, error))?
        {
            return Ok(());
        }
        let live_slots = [Slot::A, Slot::B]
            .into_iter()
            .filter(|&slot| slot == required || self.members.check_live(&self.scope, slot).is_ok());
        self.members
            .verify_guard_endpoints(&self.scope, &self.guard_peers, live_slots)
            .map_err(|error| context(Stage::PeerEndpoint, std::io::Error::other(error)))
    }

    fn select_routes(
        &mut self,
        active: Slot,
        values: Vec<NetworkValue>,
        journal_each_write: bool,
        starting: bool,
    ) -> Result<(), RouteRefreshError> {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            let guard = &self.guard;
            let members = &self.members;
            let scope = &self.scope;
            let expected = &self.guard_peers;
            let guard_refresh = &self.guard_refresh;
            self.network
                .select_guarded(active, values, journal_each_write, &|| {
                    let result = (|| {
                        let claimed = guard
                            .as_ref()
                            .map(|guard| guard.has_claim())
                            .transpose()
                            .map_err(|error| context(Stage::FirewallOwnership, error))?;
                        if claimed == Some(true) {
                            let slots = [Slot::A, Slot::B]
                                .into_iter()
                                .filter(|&slot| slot == active || members.view(slot).is_some());
                            members
                                .verify_guard_endpoints(scope, expected, slots)
                                .map_err(|error| {
                                    context(Stage::PeerEndpoint, std::io::Error::other(error))
                                })?;
                        }
                        Ok(())
                    })();
                    // The route owner defers rollback and returns the original route error.
                    result.inspect_err(|error| {
                        if starting {
                            guard_refresh.record_start(error);
                        } else {
                            guard_refresh.record(error);
                        }
                    })
                })
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        if journal_each_write {
            self.network.select_with_outcome(active, values)
        } else {
            self.network.select(active, values).map_err(Into::into)
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn restrict_guard(&mut self, policy: &NetworkPolicy) -> std::io::Result<()> {
        let (eligible, lan) = self
            .policy
            .as_ref()
            .map(|old| {
                let eligible = nelomai_client_tunnel::intersect_route_prefixes(
                    old.split_bypasses.iter().copied(),
                    policy.split_bypasses.iter().copied(),
                );
                let lan: Vec<_> = old
                    .lan_bypasses
                    .iter()
                    .filter(|proof| policy.lan_bypasses.contains(proof))
                    .cloned()
                    .collect();
                (eligible, lan)
            })
            .unwrap_or_default();
        self.sync_guard(&eligible, &lan, GuardUpdate::Publish)
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn remember_guard_peer(&mut self, slot: Slot, endpoint: IpAddr, config: &ParsedConfiguration) {
        self.guard_peers[index(slot)] = Some(std::net::SocketAddr::new(
            endpoint,
            config.peers[0].endpoint.port(),
        ));
    }

    pub fn start_primary(
        &mut self,
        scope: &SessionScope,
        slot: Slot,
        config: &ParsedConfiguration,
        probe: RedundantHealthProbe,
        policy: NetworkPolicy,
    ) -> Result<(), ServiceError> {
        self.start_primary_with_guard(scope, slot, config, probe, policy, false)
    }

    pub(crate) fn start_primary_with_guard(
        &mut self,
        scope: &SessionScope,
        slot: Slot,
        config: &ParsedConfiguration,
        probe: RedundantHealthProbe,
        policy: NetworkPolicy,
        #[cfg_attr(
            not(any(target_os = "linux", target_os = "macos")),
            allow(unused_variables)
        )]
        protect_start: bool,
    ) -> Result<(), ServiceError> {
        self.check(scope)?;
        if self.policy.is_some() {
            return Err(fenced());
        }
        self.members.validate_start(scope, slot, config, &probe)?;
        validate_policy(&policy)?;
        self.verify_retained(&policy)?;
        let endpoint = validate_endpoint(config, &policy.exclusions)?;
        validate_dns(&config.dns)?;
        tunnel_destinations_preserving(
            &config.peers[0].allowed_ips,
            &policy.exclusions,
            &policy.existing,
        )
        .map_err(|e| self.failure.network(Stage::Network, e))?;
        self.network
            .system_mut()
            .verify_physical_endpoint(endpoint, &policy.retained_routes)
            .map_err(|e| self.failure.network(Stage::Network, e))?;
        // Retain the policy even on partial native start. Only scoped Stop can
        // dispose of those resources; a new Start must not adopt their remnants.
        self.policy = Some(policy);
        self.dns[index(slot)] = config.dns.clone();
        self.endpoints[index(slot)] = Some(endpoint);
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            self.remember_guard_peer(slot, endpoint, config);
            let policy = self.policy.as_ref().expect("prepared policy");
            let (bypass, lan) = (policy.split_bypasses.clone(), policy.lan_bypasses.clone());
            // Preserve a retained guard while launching the transport.
            let update = if cfg!(target_os = "linux") && protect_start {
                GuardUpdate::Prepare
            } else {
                GuardUpdate::Publish
            };
            self.sync_guard(&bypass, &lan, update)
                .map_err(|error| self.guard_selection_error(true, error))?;
        }
        let view = self.members.start(scope, slot, config, probe)?;
        self.network
            .system_mut()
            .member_started(slot, view.routes.interface)
            .map_err(|e| self.failure.network(Stage::Network, e))?;
        // The first macOS engine launch can need system network services.
        // Arm with no utun permits before select_active publishes any route.
        #[cfg(target_os = "macos")]
        if protect_start {
            let policy = self.policy.as_ref().expect("prepared policy");
            let bypass = policy.split_bypasses.clone();
            self.sync_guard(&bypass, &[], GuardUpdate::Prepare)
                .map_err(|error| self.guard_selection_error(true, error))?;
        }
        self.select_active_with_guard(scope, slot, true)
    }

    #[cfg(any(target_os = "linux", test))]
    pub(super) fn clear_activation_deadline(&mut self) {
        self.network.system_mut().set_route_io_deadline(None);
    }

    pub fn add_standby(
        &mut self,
        scope: &SessionScope,
        slot: Slot,
        config: &ParsedConfiguration,
        probe: RedundantHealthProbe,
        policy: NetworkPolicy,
    ) -> Result<(), ServiceError> {
        self.check(scope)?;
        let active = self.active().ok_or_else(fenced)?;
        if slot == active || self.retired_interfaces[index(slot)].is_some() {
            return Err(fenced());
        }
        self.members.validate_start(scope, slot, config, &probe)?;
        let endpoint = validate_endpoint(config, &policy.exclusions)?;
        validate_dns(&config.dns)?;
        // Carve the candidate endpoint out of the current active routes before
        // its transport socket starts. Preserve every already attached endpoint.
        let (_, values) = self.plan_policy_routes(scope, &policy)?;
        tunnel_destinations_preserving(
            &config.peers[0].allowed_ips,
            &policy.exclusions,
            &policy.existing,
        )
        .map_err(|e| self.failure.network(Stage::Network, e))?;
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        self.restrict_guard(&policy)
            .map_err(|error| self.guard_selection_error(false, error))?;
        self.select_routes(active, values, false, false)
            .map_err(|e| self.failure.network(Stage::Network, e.into()))?;
        self.verify_committed_endpoints(&policy)
            .map_err(|e| self.failure.network(Stage::Network, e))?;
        let candidate_egress = self
            .network
            .system_mut()
            .verify_physical_endpoint(endpoint, &policy.retained_routes);
        self.policy = Some(policy);
        // The primary's committed routes were verified. A candidate with a
        // foreign transport path can be rejected before it acquires a backend.
        candidate_egress.map_err(|e| self.failure.network(Stage::Network, e))?;
        self.endpoints[index(slot)] = Some(endpoint);
        self.dns[index(slot)] = config.dns.clone();
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            self.remember_guard_peer(slot, endpoint, config);
            let policy = self.policy.as_ref().expect("prepared policy");
            let (bypass, lan) = (policy.split_bypasses.clone(), policy.lan_bypasses.clone());
            self.sync_guard(&bypass, &lan, GuardUpdate::Publish)
                .map_err(|error| self.guard_selection_error(false, error))?;
        }
        let view = self.members.start(scope, slot, config, probe)?;
        self.network
            .system_mut()
            .member_started(slot, view.routes.interface)
            .map_err(|e| self.failure.network(Stage::Network, e))?;
        // Same active and DNS: adding B only installs B's scoped probe route.
        self.select_active(scope, active)
    }

    /// Caller must supply current-epoch health evidence before promotion.
    pub fn select_active(&mut self, scope: &SessionScope, slot: Slot) -> Result<(), ServiceError> {
        self.select_active_with_guard(scope, slot, false)
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn guard_selection_error(&self, starting: bool, error: std::io::Error) -> ServiceError {
        if starting {
            self.failure.kill_switch_start(Stage::Firewall, &error);
        } else {
            self.guard_refresh.record(&error);
        }
        guard_error(error)
    }

    fn select_active_with_guard(
        &mut self,
        scope: &SessionScope,
        slot: Slot,
        starting: bool,
    ) -> Result<(), ServiceError> {
        self.check(scope)?;
        if cfg!(target_os = "macos") && self.retired_interfaces[index(slot)].is_some() {
            return Err(fenced());
        }
        self.members.check_live(scope, slot)?;
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        self.verify_live_guard_peers(slot)
            .map_err(|error| self.guard_selection_error(starting, error))?;
        let policy = self.policy.clone().ok_or_else(fenced)?;
        let values = self.values(slot, &policy)?;
        self.select_routes(slot, values, false, starting)
            .map_err(|e| self.failure.network(Stage::Network, e.into()))?;
        self.verify_committed_endpoints(&policy)
            .map_err(|e| self.failure.network(Stage::Network, e))?;
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        self.sync_guard(
            &policy.split_bypasses,
            &policy.lan_bypasses,
            GuardUpdate::Publish,
        )
        .map_err(|error| self.guard_selection_error(starting, error))?;
        self.verify_committed_endpoints(&policy)
            .map_err(|e| self.failure.network(Stage::Network, e))?;
        Ok(())
    }

    /// A failed reserve does not tear down a working primary. Remove only the
    /// inactive member's PF permissions before closing the link on macOS, then
    /// clean its probe routes and table binding.
    /// A journal/rollback conflict is returned to the owner, never hidden as a
    /// successful detach. Endpoint exclusions stay in the plan until the next physical policy discovery.
    pub fn remove_standby(&mut self, scope: &SessionScope, slot: Slot) -> Result<(), ServiceError> {
        self.check(scope)?;
        let active = self.active().ok_or_else(fenced)?;
        if active == slot {
            return Err(fenced());
        }
        let i = index(slot);
        let interface = self
            .members
            .view(slot)
            .map(|view| view.routes.interface)
            .or(self.retired_interfaces[i]);
        #[cfg(target_os = "macos")]
        let protected = {
            let peer =
                self.guard_peers[i].filter(|peer| Some(*peer) != self.guard_peers[index(active)]);
            let protected = self
                .guard
                .as_mut()
                .map_or(Ok(false), |guard| guard.retire_member(interface, peer))
                .map_err(|error| self.guard_selection_error(false, error))?;
            self.guard_peers[i] = None;
            protected
        };
        self.retired_interfaces[i] = interface;
        self.members.stop(scope, slot)?;
        if let Some(interface) = self.retired_interfaces[i] {
            self.network
                .confirm_link_closed(interface)
                .map_err(|e| self.failure.network(Stage::Network, e))?;
        }
        self.dns[i].clear();
        self.endpoints[i] = None;
        #[cfg(target_os = "linux")]
        {
            self.guard_peers[i] = None;
            let policy = self.policy.as_ref().ok_or_else(fenced)?;
            let (bypass, lan) = (policy.split_bypasses.clone(), policy.lan_bypasses.clone());
            self.sync_guard(&bypass, &lan, GuardUpdate::RetireStandby)
                .map_err(|error| self.guard_selection_error(false, error))?;
        }
        let policy = self.policy.clone().ok_or_else(fenced)?;
        let values = self.values(active, &policy)?;
        self.select_routes(active, values, false, false)
            .map_err(|e| self.failure.network(Stage::Network, e.into()))?;
        if let Some(interface) = self.retired_interfaces[i] {
            self.network
                .system_mut()
                .member_stopped(slot, interface)
                .map_err(|e| self.failure.network(Stage::Network, e))?;
            self.retired_interfaces[i] = None;
        }
        #[cfg(target_os = "macos")]
        if protected {
            self.members.check_live(scope, active)?;
            self.guard
                .as_mut()
                .expect("guard used for retirement")
                .confirm_enforcement()
                .map_err(|error| self.guard_selection_error(false, error))?;
        }
        Ok(())
    }

    /// The coordinator invalidates all in-flight probes and health samples
    /// before invoking this operation. Verify the new physical path before rebinding.
    pub fn network_changed(
        &mut self,
        scope: &SessionScope,
        policy: NetworkPolicy,
    ) -> Result<(), ServiceError> {
        let (active, values) = self.plan_policy_routes(scope, &policy)?;
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        self.restrict_guard(&policy)
            .map_err(|error| self.guard_selection_error(false, error))?;
        self.select_routes(active, values, false, false)
            .map_err(|e| self.failure.network(Stage::Network, e.into()))?;
        self.verify_committed_endpoints(&policy)
            .map_err(|e| self.failure.network(Stage::Network, e))?;
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        self.sync_guard(
            &policy.split_bypasses,
            &policy.lan_bypasses,
            GuardUpdate::Publish,
        )
        .map_err(|error| self.guard_selection_error(false, error))?;
        self.verify_committed_endpoints(&policy)
            .map_err(|e| self.failure.network(Stage::Network, e))?;
        self.policy = Some(policy.clone());
        self.members.rebind(scope)?;
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        self.verify_live_guard_peers(active)
            .map_err(|error| self.guard_selection_error(false, error))?;
        self.verify_committed_endpoints(&policy)
            .map_err(|e| self.failure.network(Stage::Network, e))?;
        Ok(())
    }

    pub(super) fn plan_policy_routes(
        &mut self,
        scope: &SessionScope,
        policy: &NetworkPolicy,
    ) -> Result<(Slot, Vec<NetworkValue>), ServiceError> {
        self.check(scope)?;
        validate_policy(policy)?;
        if self
            .endpoints
            .iter()
            .flatten()
            .any(|e| !policy.exclusions.contains(&ipnet::IpNet::from(*e)))
        {
            return Err(ServiceError::InvalidRequest);
        }
        let active = self.active().ok_or_else(fenced)?;
        Ok((active, self.values(active, policy)?))
    }

    pub(super) fn replace_policy_routes(
        &mut self,
        active: Slot,
        values: Vec<NetworkValue>,
        policy: NetworkPolicy,
    ) -> Result<(), RouteRefreshError> {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        self.restrict_guard(&policy)
            .inspect_err(|error| self.guard_refresh.record(error))?;
        match self.select_routes(active, values, true, false) {
            Ok(()) => (),
            Err(error @ RouteRefreshError::Unchanged(_)) => {
                #[cfg(any(target_os = "linux", target_os = "macos"))]
                if let Some(previous) = self.policy.clone() {
                    // This route transaction proved the old FIB intact.
                    // Restore the associated exceptions before reporting rollback.
                    self.sync_guard(
                        &previous.split_bypasses,
                        &previous.lan_bypasses,
                        GuardUpdate::Publish,
                    )
                    .inspect_err(|error| self.guard_refresh.record(error))?;
                    self.verify_committed_endpoints(&previous)?;
                }
                return Err(error);
            }
            Err(error) => return Err(error),
        }
        self.verify_committed_endpoints(&policy)?;
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        self.sync_guard(
            &policy.split_bypasses,
            &policy.lan_bypasses,
            GuardUpdate::Publish,
        )
        .inspect_err(|error| self.guard_refresh.record(error))?;
        self.verify_committed_endpoints(&policy)?;
        self.policy = Some(policy);
        Ok(())
    }

    pub fn close(&mut self, scope: &SessionScope) -> Result<(), ServiceError> {
        let result = self.close_inner(
            scope,
            #[cfg(target_os = "macos")]
            None,
            #[cfg(target_os = "macos")]
            Self::retire_pf,
        );
        #[cfg(any(target_os = "linux", test))]
        if &self.scope == scope {
            // Even a failed cleanup must let the next scoped Stop retry.
            self.clear_activation_deadline();
        }
        result
    }

    #[cfg(target_os = "macos")]
    pub(super) fn close_prepared(
        &mut self,
        snapshot: &SessionSnapshot,
    ) -> Result<(), ServiceError> {
        self.close_inner(&snapshot.scope, Some(snapshot), Self::retire_pf)
    }

    #[cfg(target_os = "macos")]
    fn retire_pf(&mut self) -> std::io::Result<()> {
        self.guard
            .as_mut()
            .map_or(Ok(()), |guard| guard.retain_blocked())
    }

    #[cfg(all(test, target_os = "macos"))]
    pub(super) fn close_with_test_pf(
        &mut self,
        snapshot: &SessionSnapshot,
        retire: impl FnOnce() -> std::io::Result<()>,
    ) -> Result<(), ServiceError> {
        self.close_inner(&snapshot.scope, Some(snapshot), |_| retire())
    }

    fn close_inner(
        &mut self,
        scope: &SessionScope,
        #[cfg(target_os = "macos")] prepared: Option<&SessionSnapshot>,
        #[cfg(target_os = "macos")] retire: impl FnOnce(&mut Self) -> std::io::Result<()>,
    ) -> Result<(), ServiceError> {
        if &self.scope != scope {
            return Err(ServiceError::UnauthorizedClient);
        }
        #[cfg(target_os = "macos")]
        let prepared = prepared.filter(|snapshot| {
            snapshot.phase == SessionPhase::Stopping
                && snapshot.installed == [true; 2]
                && snapshot.committed == [true; 2]
                && snapshot.role_confirmed
                && self.active() == Some(snapshot.active)
                && !self.cleanup_pending()
                && !self.pf_retirement_pending
        });
        self.closing = true;
        self.closing_incomplete = true;
        #[cfg(target_os = "macos")]
        {
            // PF permits identify utuns by name. Retire the owned link rules
            // before closing a member whose name can be reused immediately.
            let retired = retire(self);
            self.pf_retirement_pending = retired.is_err() && self.members.holds_utun_custody();
            retired.map_err(|error| {
                PairFailure::from_io(Stage::KillSwitchRetain, &error).log_to_system();
                guard_error(error)
            })?;
        }
        // Cut native traffic before potentially slow DNS/route cleanup. Still
        // attempt both paths on failure and retain their independent journals.
        #[cfg(target_os = "macos")]
        let members = match prepared {
            Some(snapshot) => self.members.close_prepared(snapshot),
            None => self.members.close(scope),
        };
        #[cfg(not(target_os = "macos"))]
        let members = self.members.close(scope);
        let network = if members.is_ok() {
            self.network.cleanup_after_links_closed()
        } else {
            self.network.cleanup()
        }
        .map_err(|e| self.failure.network(Stage::Network, e));
        members.and(network)?;
        self.network
            .system_mut()
            .session_closed()
            .map_err(|e| self.failure.network(Stage::Network, e))?;
        self.closing_incomplete = false;
        self.retired_interfaces = [None, None];
        Ok(())
    }

    fn values(
        &mut self,
        active: Slot,
        policy: &NetworkPolicy,
    ) -> Result<Vec<NetworkValue>, ServiceError> {
        self.verify_retained(policy)?;
        let members = [Slot::A, Slot::B]
            .into_iter()
            .filter_map(|slot| {
                // A vanished old member must not prevent promotion by demanding a
                // new probe route to its nonexistent interface. Selected slot is
                // checked separately and may never be silently omitted.
                self.members.check_live(&self.scope, slot).ok()?;
                self.members.view(slot).map(|v| v.routes.clone())
            })
            .collect::<Vec<_>>();
        if policy
            .retained_routes
            .iter()
            .any(|r| members.iter().any(|m| m.interface == r.interface))
        {
            return Err(ServiceError::InvalidRequest);
        }
        let routes = unix_member_route_plan(
            active,
            &members,
            &policy.exclusions,
            &policy.existing,
            policy.metric,
        )
        .map_err(|e| self.failure.network(Stage::Network, e))?;
        let mut values = Vec::new();
        for route in routes {
            values.extend(
                self.network
                    .system_mut()
                    .route_resources(route)
                    .map_err(|e| self.failure.network(Stage::Network, e))?,
            );
        }
        if !self.dns[index(active)].is_empty() {
            let interface = self
                .members
                .view(active)
                .ok_or(ServiceError::InvalidRequest)?
                .routes
                .interface;
            values.extend(
                self.network
                    .system_mut()
                    .dns_resources(interface, &self.dns[index(active)], &policy.dns_services)
                    .map_err(|e| self.failure.network(Stage::Network, e))?,
            );
        }
        Ok(values)
    }
    fn verify_committed_endpoints(&mut self, policy: &NetworkPolicy) -> std::io::Result<()> {
        let result = self.verify_endpoint_paths(policy);
        if result.is_err() {
            // Data routes have already changed. Never publish an active
            // tunnel or permit another mutation over unverified transport.
            self.closing = true;
            self.closing_incomplete = true;
        }
        result
    }

    fn verify_endpoint_paths(&mut self, policy: &NetworkPolicy) -> std::io::Result<()> {
        for endpoint in self.endpoints.into_iter().flatten() {
            self.network
                .system_mut()
                .verify_physical_endpoint(endpoint, &policy.retained_routes)?;
        }
        Ok(())
    }

    fn verify_retained(&mut self, policy: &NetworkPolicy) -> Result<(), ServiceError> {
        for route in &policy.retained_routes {
            if !self
                .network
                .system_mut()
                .verify_retained_route(route)
                .map_err(|e| self.failure.network(Stage::Network, e))?
            {
                return Err(ServiceError::Backend("physical_route_changed".into()));
            }
        }
        Ok(())
    }
    fn check(&self, scope: &SessionScope) -> Result<(), ServiceError> {
        if &self.scope != scope {
            return Err(ServiceError::UnauthorizedClient);
        }
        if self.closing || self.network.cleanup_pending() {
            return Err(fenced());
        }
        Ok(())
    }
}
impl<B: ServiceTunnelBackend, N: super::policy::PhysicalPolicyProvider, S: NetworkJournalStore>
    SessionNetwork<B, N, S>
{
    /// Read-only discovery before any primary member or session routes start.
    pub fn resolve_primary_policy(
        &mut self,
        scope: &SessionScope,
        options: &nelomai_client_tunnel::DesktopTunnelOptions,
        endpoint: IpAddr,
    ) -> Result<NetworkPolicy, ServiceError> {
        self.check(scope)?;
        if self.policy.is_some() || self.network.has_resources() {
            return Err(fenced());
        }
        // A failed activation synchronously enters close() in SessionDriver.
        // Keep the same native I/O limit through rollback and that first Stop.
        #[cfg(any(target_os = "linux", test))]
        self.network.system_mut().set_route_io_deadline(Some(
            std::time::Instant::now() + std::time::Duration::from_secs(20),
        ));
        self.resolve_policy(options, &[endpoint])
    }

    /// Discover against both installed endpoints before standby/network changes.
    pub fn resolve_updated_policy(
        &mut self,
        scope: &SessionScope,
        options: &nelomai_client_tunnel::DesktopTunnelOptions,
        extra_endpoint: Option<IpAddr>,
    ) -> Result<NetworkPolicy, ServiceError> {
        self.check(scope)?;
        if self.active().is_none() {
            return Err(fenced());
        }
        let mut endpoints = self
            .endpoints
            .iter()
            .flatten()
            .copied()
            .chain(extra_endpoint)
            .collect::<Vec<_>>();
        endpoints.sort();
        endpoints.dedup();
        self.resolve_policy(options, &endpoints)
    }

    fn resolve_policy(
        &mut self,
        options: &nelomai_client_tunnel::DesktopTunnelOptions,
        endpoints: &[IpAddr],
    ) -> Result<NetworkPolicy, ServiceError> {
        options
            .validate()
            .map_err(|_| ServiceError::InvalidRequest)?;
        if endpoints.is_empty() || endpoints.len() > 2 {
            return Err(ServiceError::InvalidRequest);
        }
        // Only the durable owner may identify routes excluded from discovery.
        // User policy exclusions remain options, never ownership evidence.
        let owned = self.network.excluded_routes();
        self.network
            .system_mut()
            .resolve_policy(options, endpoints, &owned)
            .map_err(|e| self.failure.network(Stage::Network, e))
    }
}

pub(super) fn expected_egress(
    endpoint: IpAddr,
    retained: &[RouteValue],
) -> std::io::Result<&RouteValue> {
    retained
        .iter()
        .filter(|r| r.scope == RouteScope::Global && r.destination.contains(&endpoint))
        .max_by_key(|r| (r.destination.prefix_len(), std::cmp::Reverse(r.metric)))
        .ok_or_else(|| std::io::Error::other("physical_egress_unavailable"))
}

fn index(slot: Slot) -> usize {
    match slot {
        Slot::A => 0,
        Slot::B => 1,
    }
}
fn fenced() -> ServiceError {
    ServiceError::Backend("member_session_fenced".into())
}
fn network_error(_: std::io::Error) -> ServiceError {
    ServiceError::Backend("member_network_failed".into())
}
fn validate_endpoint(
    config: &ParsedConfiguration,
    exclusions: &[ipnet::IpNet],
) -> Result<IpAddr, ServiceError> {
    let endpoint = config
        .peers
        .first()
        .ok_or(ServiceError::InvalidConfiguration)?
        .endpoint
        .host()
        .parse::<IpAddr>()
        .map_err(|_| ServiceError::InvalidConfiguration)?;
    // Native adapter must pin a resolved address in the member configuration;
    // otherwise DNS rotation could send encrypted packets through the other VPN.
    if !exclusions.contains(&ipnet::IpNet::from(endpoint)) {
        return Err(ServiceError::InvalidRequest);
    }
    Ok(endpoint)
}
fn validate_policy(policy: &NetworkPolicy) -> Result<(), ServiceError> {
    let mut seen = HashSet::new();
    if policy.exclusions.len() > 16_384 || policy.retained_routes.len() > 16_384
        || policy.exclusions.iter().any(|n| *n != n.trunc())
        || policy.dns_services.len() > 64
        || policy.retained_routes.iter()
            .any(|r| {
                r.interface == 0
                    || !(r.scope == RouteScope::Global
                        || matches!(r.scope, RouteScope::Member(i)
                            if i == r.interface && r.destination.prefix_len() == 0 && r.metric == 0))
                    || r.destination != r.destination.trunc()
                    || r.gateway
                        .is_some_and(|g| g.is_ipv4() != r.destination.addr().is_ipv4())
                    || !seen.insert((r.destination, r.scope))
            })
    {
        return Err(ServiceError::InvalidRequest);
    }
    let mut names = HashSet::new();
    if policy.dns_services.iter().any(|s| {
        s.is_empty() || s.len() > 256 || s.chars().any(char::is_control) || !names.insert(s)
    }) {
        return Err(ServiceError::InvalidRequest);
    }
    Ok(())
}
fn validate_dns(servers: &[IpAddr]) -> Result<(), ServiceError> {
    if servers.len() > 16
        || servers
            .iter()
            .any(|s| s.is_unspecified() || s.is_multicast())
    {
        return Err(ServiceError::InvalidConfiguration);
    }
    Ok(())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn guard_unavailable() -> std::io::Error {
    std::io::Error::other("desktop_killswitch_unavailable")
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn guard_error(_: std::io::Error) -> ServiceError {
    ServiceError::Backend("desktop_killswitch_unconfirmed".into())
}
