//! Scoped bridge from Unix member/network ownership to the shared helper driver.
use super::diagnostic::{context, PairFailure, Stage};
use super::journal::ScopedJournal;
use super::session::SessionNetwork;
use crate::ServiceTunnelBackend;
use nelomai_client_tunnel::redundancy::{
    driver::{NativePair, RouteRefreshError, SessionStore},
    evidence::NativeHealthSample,
    network::{NetworkJournalStore, NetworkSystem},
    session::SessionSnapshot,
    NativeProbeSocket, SessionScope, Slot,
};
use std::{
    io,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

// Same wall-clock predicate as Android RedundantProductionAdapters.
const HANDSHAKE_FRESH_MS: u64 = 180_000;

pub struct SessionNativePair<B, N, S> {
    scope: SessionScope,
    network: SessionNetwork<B, N, S>,
    options: Option<nelomai_client_tunnel::DesktopTunnelOptions>,
    native_tick_clock: std::time::Instant,
}

impl<B: ServiceTunnelBackend, N: NetworkSystem, S: NetworkJournalStore> SessionNativePair<B, N, S> {
    pub fn new(scope: SessionScope, network: SessionNetwork<B, N, S>) -> io::Result<Self> {
        let pair = Self {
            scope,
            network,
            options: None,
            native_tick_clock: std::time::Instant::now(),
        };
        pair.check_scope(&pair.scope)?;
        Ok(pair)
    }
    /// The privileged actor uses this for primary/standby installation and
    /// physical-network changes; SessionNetwork keeps its own lifecycle fences.
    pub fn network_mut(
        &mut self,
        scope: &SessionScope,
    ) -> io::Result<&mut SessionNetwork<B, N, S>> {
        self.check_scope(scope)?;
        Ok(&mut self.network)
    }
    fn check_scope(&self, scope: &SessionScope) -> io::Result<()> {
        self.network.begin_operation();
        if !self.scope.validate()
            || scope != &self.scope
            || self.network.members().scope() != &self.scope
        {
            return Err(failed());
        }
        Ok(())
    }
    fn sample_at(&self, slot: Slot, epoch_ms: u64) -> Option<NativeHealthSample> {
        self.check_scope(&self.scope).ok()?;
        // Retiring a standby binding can require cleanup while the active
        // member remains usable. Only closing/unresolved data routing fences it.
        self.network.active()?;
        let members = self.network.members();
        members.check_live(&self.scope, slot).ok()?;
        let metrics = members.metrics(&self.scope, slot).ok()?;
        let counters = members.data_counters(&self.scope, slot).ok()?;
        let handshake_fresh = metrics
            .latest_handshake_epoch_millis
            .filter(|time| *time > 0)
            .and_then(|time| epoch_ms.checked_sub(time))
            .is_some_and(|age| age <= HANDSHAKE_FRESH_MS);
        Some(NativeHealthSample {
            admitted: true,
            closed: false,
            handshake_fresh,
            tx_packets: counters.sent_packets,
            rx_data_packets: counters.received_packets,
        })
    }
    fn open_probe_with<T>(
        &self,
        slot: Slot,
        open: impl FnOnce(
            &super::members::SessionMembers<B>,
            &SessionScope,
            Slot,
        ) -> Result<T, crate::ServiceError>,
    ) -> io::Result<(T, String)> {
        self.check_scope(&self.scope)?;
        if self.network.active().is_none() {
            return Err(failed());
        }
        let members = self.network.members();
        members
            .check_live(&self.scope, slot)
            .map_err(|e| self.network.operation_error(Stage::Probe, e))?;
        let query_name = members
            .view(slot)
            .ok_or_else(failed)?
            .probe
            .query_name
            .clone();
        let socket = open(members, &self.scope, slot)
            .map_err(|e| self.network.operation_error(Stage::Probe, e))?;
        members
            .check_live(&self.scope, slot)
            .map_err(|e| self.network.operation_error(Stage::Probe, e))?;
        Ok((socket, query_name))
    }
}

impl<B: ServiceTunnelBackend, N: super::policy::PhysicalPolicyProvider, S: NetworkJournalStore>
    nelomai_client_tunnel::redundancy::control::PairControl for SessionNativePair<B, N, S>
{
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    fn arm_killswitch(&mut self, scope: &SessionScope) -> io::Result<()> {
        self.check_scope(scope)?;
        self.network.arm_killswitch(scope)
    }

    fn metrics(&self, slot: Slot) -> io::Result<nelomai_client_tunnel::TunnelMetrics> {
        self.check_scope(&self.scope)?;
        if self.network.active() != Some(slot) {
            return Err(failed());
        }
        self.network
            .members()
            .metrics(&self.scope, slot)
            .map_err(|e| self.network.operation_error(Stage::Metrics, e))
    }
    fn physical_network_fingerprint(&self) -> io::Result<String> {
        self.check_scope(&self.scope)?;
        let active = self.network.active().ok_or_else(failed)?;
        self.network
            .members()
            .physical_network_fingerprint(&self.scope, active)
            .map_err(|e| self.network.operation_error(Stage::Fingerprint, e))
    }
    fn start_primary(
        &mut self,
        scope: &SessionScope,
        member: &nelomai_client_tunnel::redundancy::protocol::Member,
        options: &nelomai_client_tunnel::DesktopTunnelOptions,
    ) -> io::Result<()> {
        self.check_scope(scope)?;
        member
            .validate()
            .map_err(|e| context(Stage::Configuration, e))?;
        options.validate().map_err(|_| {
            PairFailure::service(Stage::Configuration, &crate::ServiceError::InvalidRequest)
                .into_io(Stage::Start)
        })?;
        if self.options.is_some() {
            return Err(failed());
        }
        let config = crate::parse_configuration(member.configuration.expose()).map_err(|_| {
            PairFailure::service(
                Stage::Configuration,
                &crate::ServiceError::InvalidConfiguration,
            )
            .into_io(Stage::Start)
        })?;
        let endpoint = member_endpoint(&config)?;
        let policy = self
            .network
            .resolve_primary_policy(scope, options, endpoint)
            .map_err(|e| self.network.operation_error(Stage::Start, e))?;
        // Preserve the options on a partially failed native Start for cleanup;
        // the enclosing control owner must not retry Start over these resources.
        self.options = Some(options.clone());
        self.network
            .start_primary_with_guard(
                scope,
                member.slot,
                &config,
                member.probe.clone(),
                policy,
                options.protect_start,
            )
            .map_err(|e| self.network.operation_error(Stage::Start, e))
    }
    fn attach(
        &mut self,
        scope: &SessionScope,
        member: &nelomai_client_tunnel::redundancy::protocol::Member,
    ) -> io::Result<()> {
        self.check_scope(scope)?;
        member
            .validate()
            .map_err(|e| context(Stage::Configuration, e))?;
        let options = self.options.as_ref().ok_or_else(failed)?;
        let config = crate::parse_configuration(member.configuration.expose()).map_err(|_| {
            PairFailure::service(
                Stage::Configuration,
                &crate::ServiceError::InvalidConfiguration,
            )
            .into_io(Stage::Attach)
        })?;
        let endpoint = member_endpoint(&config)?;
        let policy = self
            .network
            .resolve_updated_policy(scope, options, Some(endpoint))
            .map_err(|e| self.network.operation_error(Stage::Attach, e))?;
        self.network
            .add_standby(scope, member.slot, &config, member.probe.clone(), policy)
            .map_err(|e| self.network.operation_error(Stage::Attach, e))
    }
    fn remove_standby(&mut self, scope: &SessionScope, slot: Slot) -> io::Result<()> {
        self.check_scope(scope)?;
        self.network
            .remove_standby(scope, slot)
            .map_err(|e| self.network.operation_error(Stage::RemoveStandby, e))
    }
    fn complete_rebind(&mut self, scope: &SessionScope) -> io::Result<()> {
        self.check_scope(scope)?;
        for slot in [Slot::A, Slot::B] {
            if self.network.members().view(slot).is_some() {
                self.network
                    .members()
                    .check_live(scope, slot)
                    .map_err(|e| self.network.operation_error(Stage::NetworkChanged, e))?;
            }
        }
        if self.network.active().is_none() || self.network.cleanup_pending() {
            return Err(failed());
        }
        Ok(())
    }
    fn complete_start(&mut self, scope: &SessionScope) -> io::Result<()> {
        self.check_scope(scope)?;
        self.check_integrity()?;
        // Until the session journal and backend checks have both succeeded,
        // failure still leads to a synchronous Stop in this Start request.
        #[cfg(any(target_os = "linux", test))]
        self.network.clear_activation_deadline();
        Ok(())
    }
    fn rebind_pair(&mut self, scope: &SessionScope) -> io::Result<bool> {
        self.check_scope(scope)?;
        let options = self.options.as_ref().ok_or_else(failed)?;
        let policy = self
            .network
            .resolve_updated_policy(scope, options, None)
            .map_err(|e| self.network.operation_error(Stage::NetworkChanged, e))?;
        self.network
            .network_changed(scope, policy)
            .map_err(|e| self.network.operation_error(Stage::NetworkChanged, e))?;
        for slot in [Slot::A, Slot::B] {
            if self.network.members().view(slot).is_some() {
                self.network
                    .members()
                    .check_live(scope, slot)
                    .map_err(|e| self.network.operation_error(Stage::NetworkChanged, e))?;
            }
        }
        Ok(self.network.active().is_some())
    }
    fn refresh_split_tunnel(
        &mut self,
        scope: &SessionScope,
        options: &nelomai_client_tunnel::DesktopTunnelOptions,
    ) -> Result<(), RouteRefreshError> {
        self.check_scope(scope)
            .map_err(RouteRefreshError::Unchanged)?;
        let policy = self
            .network
            .resolve_updated_policy(scope, options, None)
            .map_err(|e| {
                RouteRefreshError::Unchanged(self.network.operation_error(Stage::Policy, e))
            })?;
        let (active, values) = self
            .network
            .plan_policy_routes(scope, &policy)
            .map_err(|e| {
                RouteRefreshError::Unchanged(self.network.operation_error(Stage::Policy, e))
            })?;
        self.network
            .replace_policy_routes(active, values, policy)
            .map_err(|e| {
                e.map_io_error(|error| {
                    PairFailure::io(Stage::Network, error).into_io(Stage::Policy)
                })
            })?;
        self.options = Some(options.clone());
        Ok(())
    }
    #[cfg(target_os = "macos")]
    fn pf_retirement_pending(&self) -> bool {
        self.network.pf_retirement_pending
    }
    fn cleanup_pending(&self) -> bool {
        self.network.cleanup_pending()
    }
}

fn member_endpoint(config: &crate::ParsedConfiguration) -> io::Result<std::net::IpAddr> {
    if config.peers.len() != 1 {
        return Err(failed());
    }
    config.peers[0]
        .endpoint
        .host()
        .parse()
        .map_err(|_| failed())
}

impl<B: ServiceTunnelBackend, N: NetworkSystem, S: NetworkJournalStore> NativePair
    for SessionNativePair<B, N, S>
{
    type Socket = NativeProbeSocket;
    fn check_integrity(&mut self) -> io::Result<()> {
        self.check_scope(&self.scope)?;
        let now = self
            .native_tick_clock
            .elapsed()
            .as_millis()
            .min(u64::MAX as u128) as u64;
        self.network
            .tick_member_backends(now)
            .map_err(|error| self.network.operation_error(Stage::Network, error))
    }
    fn sample(&mut self, slot: Slot) -> Option<NativeHealthSample> {
        let epoch_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()?
            .as_millis();
        self.sample_at(slot, u64::try_from(epoch_ms).ok()?)
    }
    fn open_probe(&mut self, slot: Slot) -> io::Result<(Self::Socket, String)> {
        self.open_probe_with(slot, |members, scope, slot| members.open_probe(scope, slot))
    }
    fn select_active(&mut self, scope: &SessionScope, slot: Slot) -> io::Result<()> {
        self.check_scope(scope)?;
        self.network
            .select_active(scope, slot)
            .map_err(|e| self.network.operation_error(Stage::Network, e))
    }
    #[cfg(target_os = "macos")]
    fn close_prepared(&mut self, snapshot: &SessionSnapshot) -> io::Result<()> {
        self.check_scope(&snapshot.scope)?;
        self.network
            .close_prepared(snapshot)
            .map_err(|e| self.network.operation_error(Stage::Stop, e))
    }
    fn close(&mut self, scope: &SessionScope) -> io::Result<()> {
        self.check_scope(scope)?;
        self.network
            .close(scope)
            .map_err(|e| self.network.operation_error(Stage::Stop, e))
    }
}

fn failed() -> io::Error {
    io::Error::other("member_pair_operation_failed")
}

const SESSION_FILE: &str = "redundant-state.json";

/// Root chooses the directory and scope. Seed a missing journal only here,
/// before returning it to SessionDriver. Reopening preserves the old snapshot;
/// the caller must pass that snapshot through SessionState::recover_for_cleanup.
pub fn open_session_store(
    root: &Path,
    scope: SessionScope,
    initial: &SessionSnapshot,
) -> io::Result<ScopedJournal<SessionSnapshot>> {
    open_session_store_for_owner(root, scope, initial, 0)
}

fn open_session_store_for_owner(
    root: &Path,
    scope: SessionScope,
    initial: &SessionSnapshot,
    uid: u32,
) -> io::Result<ScopedJournal<SessionSnapshot>> {
    if !scope.validate() || initial.scope != scope {
        return Err(journal_failed());
    }
    let mut store =
        ScopedJournal::<SessionSnapshot>::open_named(root, scope.clone(), uid, SESSION_FILE)
            .map_err(|e| context(Stage::SessionJournal, e))?;
    match store
        .load()
        .map_err(|e| context(Stage::SessionJournal, e))?
    {
        Some(saved) if saved.scope != scope => return Err(journal_failed()),
        Some(_) => (),
        None => store
            .save_state(initial)
            .map_err(|e| context(Stage::SessionJournal, e))?,
    }
    Ok(store)
}

impl SessionStore for ScopedJournal<SessionSnapshot> {
    fn save(&mut self, snapshot: &SessionSnapshot) -> io::Result<()> {
        // The root constructor validated the initial inner scope against the
        // journal envelope. Preserve that anchor: a driver cannot select a new
        // scope, nor recreate a missing journal from its supplied snapshot.
        let previous = self
            .load()
            .map_err(|e| context(Stage::SessionJournal, e))?
            .ok_or_else(journal_failed)?;
        if !snapshot.scope.validate() || snapshot.scope != previous.scope {
            return Err(journal_failed());
        }
        self.save_state(snapshot)
            .map_err(|e| context(Stage::SessionJournal, e))
    }

    #[cfg(target_os = "macos")]
    fn confirm_prepared_stop(&mut self, snapshot: &SessionSnapshot) -> io::Result<()> {
        use nelomai_client_tunnel::redundancy::session::SessionPhase;
        let previous = self.load().map_err(|e| context(Stage::SessionJournal, e))?;
        if snapshot.phase != SessionPhase::Stopping
            || !snapshot.scope.validate()
            || previous.as_ref() != Some(snapshot)
        {
            return Err(journal_failed());
        }
        Ok(())
    }
}

fn journal_failed() -> io::Error {
    context(
        Stage::SessionJournal,
        io::Error::new(io::ErrorKind::InvalidData, "journal_invalid"),
    )
}

#[cfg(test)]
mod tests {
    mod physical {
        include!("physical_tests.rs");
    }
    use super::super::{counters::DataCounters, session::NetworkPolicy};
    use super::*;
    use crate::{parse_configuration, ParsedConfiguration, ServiceError, ServiceTunnelState};
    use nelomai_client_tunnel::redundancy::{control::PairControl, protocol::Member};
    use nelomai_client_tunnel::{redundancy::network::*, DesktopTunnelOptions, TunnelMetrics};
    use nelomai_contracts::{
        dispatcher::TunnelSlot, HealthProbeKind, RedundantHealthProbe, RuntimeSlot,
    };
    use std::{cell::RefCell, collections::HashMap, rc::Rc};

    const NOW: u64 = 1_000_000;
    #[derive(Default)]
    struct State {
        route_deadline: Option<std::time::Instant>,
        failure: Option<&'static str>,
        #[cfg(target_os = "macos")]
        before_close: Option<Box<dyn FnOnce()>>,
        #[cfg(target_os = "macos")]
        member_scope: Option<SessionScope>,
        #[cfg(target_os = "macos")]
        prepared_slots: Vec<TunnelSlot>,
        stop_incomplete_a: bool,
        calls: Vec<&'static str>,
        bad_identity: bool,
        bad_identity_slot: Option<TunnelSlot>,
        absent_slot: Option<TunnelSlot>,
        probe_tx: [u64; 2],
        probe_rx: [u64; 2],
        stopped_slots: Vec<TunnelSlot>,
        metric_slots: Vec<TunnelSlot>,
        fingerprint_slots: Vec<TunnelSlot>,
        replace_on_fingerprint: bool,
        fail_fingerprint: bool,
        fingerprint_override: Option<String>,
        fail_metrics: bool,
        fail_counters: bool,
        replace_on_metrics: bool,
        replace_on_counters: bool,
        fail_binding_release: bool,
        handshake: Option<u64>,
        values: HashMap<ResourceKey, NetworkValue>,
    }
    struct Backend {
        slot: TunnelSlot,
        state: Rc<RefCell<State>>,
    }
    impl ServiceTunnelBackend for Backend {
        fn member_slot(&self) -> Option<TunnelSlot> {
            #[cfg(target_os = "macos")]
            if self.slot == TunnelSlot::B && self.state.borrow().failure == Some("wrong_slot") {
                return Some(TunnelSlot::A);
            }
            Some(self.slot)
        }
        #[cfg(target_os = "macos")]
        fn member_recovery_scope(&self) -> Option<SessionScope> {
            let state = self.state.borrow();
            let mut scope = state.member_scope.clone()?;
            if self.slot == TunnelSlot::B && state.failure == Some("wrong_scope") {
                scope.runtime_generation += 1;
            }
            Some(scope)
        }
        #[cfg(target_os = "macos")]
        fn holds_utun_custody(&self) -> bool {
            self.state.borrow().member_scope.is_some()
                && !(self.slot == TunnelSlot::B
                    && self.state.borrow().failure == Some("no_custody"))
        }
        #[cfg(target_os = "macos")]
        fn stop_prepared_member(
            &mut self,
            current: &SessionScope,
        ) -> Result<ServiceTunnelState, ServiceError> {
            assert_eq!(current, &scope());
            self.state.borrow_mut().prepared_slots.push(self.slot);
            self.stop()
        }
        fn member_interface_index(&self) -> Result<u32, ServiceError> {
            let mut s = self.state.borrow_mut();
            s.calls.push("identity");
            if s.bad_identity
                || s.bad_identity_slot == Some(self.slot)
                || s.absent_slot == Some(self.slot)
            {
                return Err(ServiceError::Backend("secret native details".into()));
            }
            Ok(if self.slot == TunnelSlot::A { 10 } else { 20 })
        }
        fn member_data_counters(&self) -> Result<DataCounters, ServiceError> {
            let mut s = self.state.borrow_mut();
            s.calls.push("counters");
            if s.fail_counters {
                return Err(ServiceError::Backend("secret counter details".into()));
            }
            if s.replace_on_counters {
                s.bad_identity = true;
            }
            Ok(DataCounters {
                sent_packets: 7 + s.probe_tx[usize::from(self.slot == TunnelSlot::B)],
                received_packets: 11 + s.probe_rx[usize::from(self.slot == TunnelSlot::B)],
            })
        }
        fn metrics(&self, probe: bool) -> Result<TunnelMetrics, ServiceError> {
            assert!(!probe);
            let mut s = self.state.borrow_mut();
            s.calls.push("metrics");
            s.metric_slots.push(self.slot);
            if s.fail_metrics {
                return Err(ServiceError::Backend("secret metrics details".into()));
            }
            if s.replace_on_metrics {
                s.bad_identity = true;
            }
            Ok(TunnelMetrics {
                received_bytes: if self.slot == TunnelSlot::A {
                    9_000_000
                } else {
                    19_000_000
                },
                sent_bytes: 8_000_000,
                latest_handshake_epoch_millis: s.handshake,
                probe_target: Some("UI must not choose probe".into()),
            })
        }
        fn physical_network_fingerprint(&self) -> Result<String, ServiceError> {
            let mut s = self.state.borrow_mut();
            s.calls.push("fingerprint");
            s.fingerprint_slots.push(self.slot);
            if s.fail_fingerprint {
                return Err(ServiceError::Backend("private fingerprint detail".into()));
            }
            if s.replace_on_fingerprint {
                s.bad_identity_slot = Some(TunnelSlot::B);
            }
            Ok(s.fingerprint_override
                .clone()
                .unwrap_or_else(|| "ab".repeat(32)))
        }
        fn start(
            &mut self,
            _: &ParsedConfiguration,
            _: &DesktopTunnelOptions,
        ) -> Result<ServiceTunnelState, ServiceError> {
            self.state.borrow_mut().calls.push("start");
            if self.state.borrow().failure == Some("native") {
                return Err(ServiceError::Backend("wireguard_go_start_timeout".into()));
            }
            Ok(ServiceTunnelState::Running)
        }
        fn stop(&mut self) -> Result<ServiceTunnelState, ServiceError> {
            let mut s = self.state.borrow_mut();
            #[cfg(target_os = "macos")]
            if let Some(check) = s.before_close.take() {
                check();
            }
            s.calls.push("stop");
            if s.stop_incomplete_a && self.slot == TunnelSlot::A {
                return Ok(ServiceTunnelState::Stopping);
            }
            if s.failure == Some("standby_stop_pending") && self.slot == TunnelSlot::B {
                return Ok(ServiceTunnelState::Stopping);
            }
            // Model the backend's exact ownership fence, including safe cleanup
            // of an absent owned member, but never a replacement interface.
            if s.bad_identity || s.bad_identity_slot == Some(self.slot) {
                return Err(ServiceError::Backend("foreign member".into()));
            }
            s.stopped_slots.push(self.slot);
            if s.absent_slot == Some(self.slot) {
                s.absent_slot = None;
            }
            Ok(ServiceTunnelState::Stopped)
        }
        fn status(&self) -> Result<ServiceTunnelState, ServiceError> {
            Ok(ServiceTunnelState::Running)
        }
    }
    struct Network(Rc<RefCell<State>>);
    impl NetworkSystem for Network {
        fn set_route_io_deadline(&mut self, deadline: Option<std::time::Instant>) {
            self.0.borrow_mut().route_deadline = deadline;
        }
        fn member_stopped(&mut self, slot: Slot, interface: u32) -> io::Result<()> {
            assert_eq!((slot, interface), (Slot::B, 20));
            let mut state = self.0.borrow_mut();
            state.calls.push("release B binding");
            if state.fail_binding_release {
                return Err(io::Error::other("binding release failed"));
            }
            Ok(())
        }
        fn read(&mut self, key: &ResourceKey) -> io::Result<Option<NetworkValue>> {
            let mut s = self.0.borrow_mut();
            s.calls.push("read network");
            Ok(s.values.get(key).cloned())
        }
        fn read_many(&mut self, keys: &[ResourceKey]) -> io::Result<Vec<Option<NetworkValue>>> {
            self.0.borrow_mut().calls.push("read route table");
            if self.0.borrow().failure == Some("route_table_read") {
                return Err(io::ErrorKind::TimedOut.into());
            }
            if self.0.borrow().failure == Some("foreign_new_route") {
                let destination = "198.51.101.0/24".parse().unwrap();
                let foreign = NetworkValue::Route(RouteValue {
                    destination,
                    interface: 6,
                    ..bypass()
                });
                return keys
                    .iter()
                    .map(|key| {
                        if *key == foreign.key() {
                            Ok(Some(foreign.clone()))
                        } else {
                            self.read(key)
                        }
                    })
                    .collect();
            }
            keys.iter().map(|key| self.read(key)).collect()
        }
        fn compare_exchange(
            &mut self,
            key: &ResourceKey,
            before: Option<&NetworkValue>,
            after: Option<&NetworkValue>,
        ) -> io::Result<()> {
            let mut s = self.0.borrow_mut();
            s.calls.push("write network");
            let origin = if matches!(key, ResourceKey::Dns(_)) {
                "dns"
            } else {
                "route"
            };
            if s.failure == Some(origin) {
                return Err(io::Error::from_raw_os_error(13));
            }
            if s.values.get(key) != before {
                return Err(io::Error::other("foreign route"));
            }
            if let Some(value) = after {
                s.values.insert(key.clone(), value.clone());
            } else {
                s.values.remove(key);
            }
            Ok(())
        }
        fn compare_exchange_prepared(
            &mut self,
            key: &ResourceKey,
            before: Option<&NetworkValue>,
            after: Option<&NetworkValue>,
            prepare: Option<&mut dyn FnMut() -> io::Result<()>>,
        ) -> Result<(), RouteRefreshError> {
            self.prepare_exchange(key, before, prepare)?;
            if self.0.borrow().failure == Some("reject_new_route_write")
                && before.is_none()
                && matches!(key, ResourceKey::Route(net, RouteScope::Global) if *net == "198.51.101.0/24".parse().unwrap())
            {
                self.0.borrow_mut().calls.push("rejected route write");
                return Err(RouteRefreshError::Unchanged(
                    io::ErrorKind::AlreadyExists.into(),
                ));
            }
            // This fixture rejects writes before changing its native map.
            self.compare_exchange(key, before, after)
                .map_err(RouteRefreshError::Unchanged)
        }
    }
    impl super::super::policy::PhysicalPolicyProvider for Network {
        fn resolve_policy(
            &mut self,
            options: &DesktopTunnelOptions,
            endpoints: &[std::net::IpAddr],
            _: &[nelomai_client_tunnel::redundancy::network::RouteValue],
        ) -> io::Result<NetworkPolicy> {
            self.0.borrow_mut().calls.push("resolve");
            if self.0.borrow().failure == Some("route") {
                assert!(
                    self.0.borrow().route_deadline.is_some(),
                    "unbounded primary discovery"
                );
            }
            if self.0.borrow().failure == Some("policy") {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "PrivateKey=secret /private/path 192.0.2.1",
                ));
            }
            Ok(NetworkPolicy {
                existing: vec![],
                exclusions: endpoints
                    .iter()
                    .copied()
                    .map(ipnet::IpNet::from)
                    .chain(
                        options
                            .excluded_ipv4_cidrs
                            .iter()
                            .map(|cidr| cidr.parse().unwrap()),
                    )
                    .collect(),
                retained_routes: if self.0.borrow().failure == Some("retained_preflight") {
                    vec![RouteValue {
                        destination: "203.0.113.0/24".parse().unwrap(),
                        ..bypass()
                    }]
                } else {
                    vec![]
                },
                dns_services: vec!["private service".into()],
                split_bypasses: Vec::new(),
                lan_bypasses: Vec::new(),
                metric: 10,
            })
        }
    }
    struct Store;
    impl NetworkJournalStore for Store {
        fn save(&mut self, _: &NetworkJournal) -> io::Result<()> {
            Ok(())
        }
    }

    struct DiagnosticStore(Rc<RefCell<State>>);
    impl NetworkJournalStore for DiagnosticStore {
        fn save(&mut self, _: &NetworkJournal) -> io::Result<()> {
            if self.0.borrow().failure == Some("journal") {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "PrivateKey=secret /private/path",
                ));
            }
            Ok(())
        }
    }

    type DiagnosticPair = SessionNativePair<Backend, Network, DiagnosticStore>;
    fn diagnostic_pair(state: &Rc<RefCell<State>>) -> DiagnosticPair {
        let backends = [TunnelSlot::A, TunnelSlot::B].map(|slot| Backend {
            slot,
            state: state.clone(),
        });
        let network = SessionNetwork::new(
            scope(),
            backends,
            Network(state.clone()),
            DiagnosticStore(state.clone()),
        )
        .unwrap();
        SessionNativePair::new(scope(), network).unwrap()
    }
    struct DiagnosticFactory {
        pair: Option<DiagnosticPair>,
        store: Option<ScopedJournal<SessionSnapshot>>,
    }
    impl super::super::actor::PairFactory for DiagnosticFactory {
        type Native = DiagnosticPair;
        type Store = ScopedJournal<SessionSnapshot>;
        fn recover(&mut self) -> Result<(), ServiceError> {
            Ok(())
        }
        fn prepare(
            &mut self,
            command: &nelomai_client_tunnel::redundancy::protocol::Command,
            now: u64,
        ) -> io::Result<
            nelomai_client_tunnel::redundancy::control::SessionControl<Self::Native, Self::Store>,
        > {
            nelomai_client_tunnel::redundancy::control::SessionControl::prepare(
                RuntimeSlot::Latest,
                command,
                self.pair.take().unwrap(),
                self.store.take().unwrap(),
                now,
            )
        }
    }
    struct Idle;
    impl ServiceTunnelBackend for Idle {
        fn start(
            &mut self,
            _: &ParsedConfiguration,
            _: &DesktopTunnelOptions,
        ) -> Result<ServiceTunnelState, ServiceError> {
            panic!("pair must not start ordinary backend")
        }
        fn stop(&mut self) -> Result<ServiceTunnelState, ServiceError> {
            panic!("pair must not stop ordinary backend")
        }
        fn status(&self) -> Result<ServiceTunnelState, ServiceError> {
            Ok(ServiceTunnelState::Stopped)
        }
    }

    #[test]
    fn diagnostic_propagation_distinguishes_native_policy_route_dns_and_journal() {
        for (injected, origin, cause, kind) in [
            (
                "native",
                "native_start",
                "native_timeout",
                io::ErrorKind::TimedOut,
            ),
            (
                "policy",
                "policy",
                "unsupported",
                io::ErrorKind::Unsupported,
            ),
            (
                "route",
                "route_apply",
                "permission_denied",
                io::ErrorKind::PermissionDenied,
            ),
            (
                "dns",
                "dns_apply",
                "permission_denied",
                io::ErrorKind::PermissionDenied,
            ),
            (
                "journal",
                "network_journal",
                "write_zero",
                io::ErrorKind::WriteZero,
            ),
        ] {
            let state = Rc::new(RefCell::new(State {
                failure: Some(injected),
                ..Default::default()
            }));
            let mut pair = diagnostic_pair(&state);
            let member = Member {
                slot: Slot::A,
                lease_id: "aaaaaaaa-0000-4000-8000-000000000001".into(),
                configuration: nelomai_client_tunnel::TunnelConfiguration::new("[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE=\nAddress = 10.8.0.2/32\nDNS = 1.1.1.1\n[Peer]\nPublicKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAI=\nAllowedIPs = 0.0.0.0/0\nEndpoint = 192.0.2.1:51820\n".into()),
                probe: probe(),
            };
            let error = pair
                .start_primary(&scope(), &member, &DesktopTunnelOptions::default())
                .unwrap_err();
            assert_eq!(error.kind(), kind, "{injected}");
            let text = error.to_string();
            assert!(
                text.contains(&format!("origin={origin}")),
                "{injected}: {text}"
            );
            assert!(
                text.contains(&format!("cause={cause}")),
                "{injected}: {text}"
            );
            if matches!(injected, "route" | "dns") {
                assert!(text.contains("native_status=Some(13)"), "{text}");
            }
            for secret in [
                "PrivateKey",
                "secret",
                "/private",
                "192.0.2",
                "private service",
            ] {
                assert!(!text.contains(secret), "{text}");
            }
            // A new operation must not inherit policy/native/network context.
            let mut wrong = scope();
            wrong.connection_generation += 1;
            let error = pair.select_active(&wrong, Slot::A).unwrap_err();
            assert!(!error.to_string().contains(&format!("origin={origin}")));
            state.borrow_mut().failure = None;
            pair.close(&scope()).unwrap();
            assert!(!pair.cleanup_pending());
            assert!(state.borrow().values.is_empty());

            // Repeat through the real shared coordinator and public actor, so
            // automatic cleanup cannot replace the initiating typed failure.
            use nelomai_client_tunnel::redundancy::protocol::Command;
            let state = Rc::new(RefCell::new(State {
                failure: Some(injected),
                ..Default::default()
            }));
            let dir = directory();
            let store = open_session_store_for_owner(dir.path(), scope(), &snapshot(), unsafe {
                libc::geteuid()
            })
            .unwrap();
            let factory = DiagnosticFactory {
                pair: Some(diagnostic_pair(&state)),
                store: Some(store),
            };
            let mut actor =
                super::super::actor::CompositeBackend::new(RuntimeSlot::Latest, Idle, factory)
                    .unwrap();
            let command = Command::Start {
                scope: scope(),
                primary: member,
                options: DesktopTunnelOptions::default(),
                role_generation: 1,
                membership_generation: 1,
                warm_stop_v1: true,
            };
            let error = actor.redundant(command).unwrap_err();
            assert_eq!(
                error,
                ServiceError::Backend("redundant_actor_failed".into())
            );
            assert_eq!(error.code(), "service_unavailable");
            let report: serde_json::Value =
                serde_json::from_str(&actor.diagnostics().unwrap()).unwrap();
            assert_eq!(report["failure"]["stage"], "start");
            assert_eq!(report["failure"]["origin"], origin);
            assert_eq!(report["failure"]["cause"], cause);
            assert_eq!(report["scope"]["connection_generation"], 3);
            assert!(report.to_string().len() < 1024);
            state.borrow_mut().failure = None;
            actor.redundant(Command::Stop { scope: scope() }).unwrap();
            let report: serde_json::Value =
                serde_json::from_str(&actor.diagnostics().unwrap()).unwrap();
            assert!(report["failure"].is_null());
            assert!(state.borrow().values.is_empty());
        }
    }

    #[test]
    fn cleanup_diagnostic_uses_returned_failure_and_never_leaks_into_next_operation() {
        let (mut pair, state) = setup();
        pair.network_mut(&scope())
            .unwrap()
            .add_standby(&scope(), Slot::B, &config(), probe(), policy())
            .unwrap();
        state.borrow_mut().stop_incomplete_a = true;
        state.borrow_mut().bad_identity_slot = Some(TunnelSlot::B);
        state.borrow_mut().failure = Some("route");
        let error = pair.close(&scope()).unwrap_err().to_string();
        assert!(error.contains("origin=native_stop"), "{error}");
        assert!(error.contains("cause=native_incomplete"), "{error}");
        // The secondary cleanup error must be discarded, not reused for retry.
        state.borrow_mut().stop_incomplete_a = false;
        state.borrow_mut().bad_identity_slot = None;
        state.borrow_mut().failure = Some("route");
        let error = pair.close(&scope()).unwrap_err().to_string();
        assert!(error.contains("origin=route_apply"), "{error}");
        assert!(error.contains("native_status=Some(13)"), "{error}");
        state.borrow_mut().failure = None;
        pair.close(&scope()).unwrap();
        assert!(!pair.cleanup_pending());
        let error = pair
            .select_active(&scope(), Slot::A)
            .unwrap_err()
            .to_string();
        assert!(
            !error.contains("route_apply") && !error.contains("native_stop"),
            "{error}"
        );
    }
    type Pair = SessionNativePair<Backend, Network, Store>;
    fn scope() -> SessionScope {
        SessionScope {
            runtime: RuntimeSlot::Latest,
            runtime_generation: 7,
            session_id: "72cc17e2-0000-4000-8000-000000000001".into(),
            connection_generation: 3,
        }
    }
    fn config() -> ParsedConfiguration {
        parse_configuration("[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE=\nAddress = 10.8.0.2/32\n[Peer]\nPublicKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAI=\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = 192.0.2.1:51820\n").unwrap()
    }
    fn probe() -> RedundantHealthProbe {
        RedundantHealthProbe {
            kind: HealthProbeKind::DnsA,
            target_ipv4: "9.9.9.9".parse().unwrap(),
            query_name: "health.example.net".into(),
            timeout_ms: 2000,
        }
    }
    fn bypass() -> RouteValue {
        RouteValue {
            destination: "192.0.2.1/32".parse().unwrap(),
            scope: RouteScope::Global,
            interface: 5,
            gateway: Some("192.0.2.254".parse().unwrap()),
            metric: 0,
        }
    }
    fn policy() -> NetworkPolicy {
        NetworkPolicy {
            exclusions: vec![bypass().destination],
            existing: vec![],
            retained_routes: vec![],
            dns_services: vec![],
            split_bypasses: Vec::new(),
            lan_bypasses: Vec::new(),
            metric: 10,
        }
    }
    fn setup() -> (Pair, Rc<RefCell<State>>) {
        let state = Rc::new(RefCell::new(State {
            handshake: Some(NOW - 1000),
            ..Default::default()
        }));
        let backends = [TunnelSlot::A, TunnelSlot::B].map(|slot| Backend {
            slot,
            state: state.clone(),
        });
        let mut network =
            SessionNetwork::new(scope(), backends, Network(state.clone()), Store).unwrap();
        network
            .start_primary(&scope(), Slot::A, &config(), probe(), policy())
            .unwrap();
        let pair = Pair::new(scope(), network).unwrap();
        state.borrow_mut().calls.clear();
        (pair, state)
    }

    fn command_member(slot: Slot) -> Member {
        Member { slot, lease_id: if slot==Slot::A {"72cc17e2-0000-4000-8000-000000000002"}else{"72cc17e2-0000-4000-8000-000000000003"}.into(), configuration: nelomai_client_tunnel::TunnelConfiguration::new("[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE=\nAddress = 10.8.0.2/32\n[Peer]\nPublicKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAI=\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = 192.0.2.1:51820\n".into()), probe:probe() }
    }
    fn unstarted() -> (Pair, Rc<RefCell<State>>) {
        let state = Rc::new(RefCell::new(State::default()));
        let backends = [TunnelSlot::A, TunnelSlot::B].map(|slot| Backend {
            slot,
            state: state.clone(),
        });
        let network =
            SessionNetwork::new(scope(), backends, Network(state.clone()), Store).unwrap();
        (Pair::new(scope(), network).unwrap(), state)
    }
    #[test]
    fn failed_activation_keeps_the_command_deadline_through_its_immediate_stop() {
        for (failure, saved) in [(Some("route"), false), (None, false), (None, true)] {
            let (mut pair, state) = unstarted();
            state.borrow_mut().failure = failure;
            let options = DesktopTunnelOptions {
                policy_hash: Some("policy".into()),
                ..Default::default()
            };
            let result =
                PairControl::start_primary(&mut pair, &scope(), &command_member(Slot::A), &options);
            assert_eq!(result.is_err(), failure.is_some());
            // The session journal is saved after route selection, before
            // complete_start. A failed save goes directly to scoped Stop.
            assert!(state.borrow().route_deadline.is_some());
            if saved {
                PairControl::complete_start(&mut pair, &scope()).unwrap();
                assert!(state.borrow().route_deadline.is_none());
            }
            state.borrow_mut().failure = None;
            NativePair::close(&mut pair, &scope()).unwrap();
            assert!(state.borrow().route_deadline.is_none());
        }
    }

    #[test]
    fn control_bridge_starts_primary_attaches_reserve_and_removes_only_reserve() {
        let (mut pair, state) = unstarted();
        let options = DesktopTunnelOptions {
            policy_hash: Some("policy".into()),
            ..Default::default()
        };
        PairControl::start_primary(&mut pair, &scope(), &command_member(Slot::A), &options)
            .unwrap();
        assert_eq!(pair.network.active(), Some(Slot::A));
        assert!(pair.network.members().view(Slot::B).is_none());
        assert_eq!(
            state
                .borrow()
                .calls
                .iter()
                .filter(|c| **c == "start")
                .count(),
            1
        );
        PairControl::attach(&mut pair, &scope(), &command_member(Slot::B)).unwrap();
        assert_eq!(pair.network.active(), Some(Slot::A));
        assert!(pair.network.members().view(Slot::B).is_some());
        PairControl::remove_standby(&mut pair, &scope(), Slot::B).unwrap();
        assert_eq!(pair.network.active(), Some(Slot::A));
        assert!(pair.network.members().view(Slot::B).is_none());
        assert!(!PairControl::cleanup_pending(&pair));
    }
    #[test]
    fn missing_retained_route_leaves_current_pair_retryable() {
        assert_failed_refresh_keeps_pair_retryable("retained_preflight", "read network");
    }

    #[test]
    fn route_table_read_error_leaves_pair_retryable() {
        assert_failed_refresh_keeps_pair_retryable("route_table_read", "read route table");
    }

    #[test]
    fn conflict_at_new_route_preserves_existing_pair() {
        assert_failed_refresh_keeps_pair_retryable("foreign_new_route", "read route table");
    }

    #[test]
    fn new_route_write_rejection_leaves_existing_pair_retryable() {
        assert_failed_refresh_keeps_pair_retryable(
            "reject_new_route_write",
            "rejected route write",
        );
    }

    fn assert_failed_refresh_keeps_pair_retryable(failure: &'static str, call: &'static str) {
        use nelomai_client_tunnel::redundancy::{control::SessionControl, protocol::Command};
        let (pair, native) = unstarted();
        struct SessionJournal;
        impl nelomai_client_tunnel::redundancy::driver::SessionStore for SessionJournal {
            fn save(&mut self, _: &SessionSnapshot) -> io::Result<()> {
                Ok(())
            }
        }
        let member = command_member(Slot::A);
        let options = DesktopTunnelOptions::default();
        let start = Command::Start {
            scope: scope(),
            primary: command_member(Slot::A),
            options: options.clone(),
            role_generation: 1,
            membership_generation: 1,
            warm_stop_v1: true,
        };
        let mut control =
            SessionControl::prepare(RuntimeSlot::Latest, &start, pair, SessionJournal, 0).unwrap();
        let before = control.start_primary(&member, &options).unwrap();
        assert!(before.session.role_confirmed && before.session.committed[0]);
        let refresh = || Command::RefreshSplitTunnel {
            scope: scope(),
            expected_revision: before.session.local_revision,
            expected_network_epoch: before.session.network_epoch,
            expected_role_generation: before.session.role_generation,
            expected_membership_generation: before.session.membership_generation,
            options: DesktopTunnelOptions {
                excluded_ipv4_cidrs: vec!["198.51.100.0/24".into()],
                policy_hash: Some("updated-policy".into()),
                ..options.clone()
            },
        };
        let routes = native.borrow().values.clone();
        native.borrow_mut().calls.clear();
        native.borrow_mut().failure = Some(failure);
        assert!(control.execute(refresh(), 1).is_err());
        assert!(native.borrow().calls.contains(&call));
        if failure != "reject_new_route_write" {
            assert!(!native.borrow().calls.contains(&"write network"));
        }
        assert_eq!(native.borrow().values, routes);
        let rejected = control.snapshot();
        native.borrow_mut().failure = None;
        let retry = control.execute(refresh(), 2);
        assert!(
            retry.is_ok(),
            "failed refresh fenced retry. Cleanup pending: {}, retry: {retry:?}",
            rejected.cleanup_pending
        );
    }

    #[test]
    fn split_policy_refresh_replaces_bypass_without_restarting_pair() {
        let (mut pair, state) = unstarted();
        let mut options = DesktopTunnelOptions {
            excluded_ipv4_cidrs: vec!["203.0.113.0/24".into()],
            policy_hash: Some("policy".into()),
            ..Default::default()
        };
        PairControl::start_primary(&mut pair, &scope(), &command_member(Slot::A), &options)
            .unwrap();
        let mut standby = command_member(Slot::B);
        standby.configuration = nelomai_client_tunnel::TunnelConfiguration::new(
            standby
                .configuration
                .expose()
                .replace("192.0.2.1", "192.0.2.2"),
        );
        PairControl::attach(&mut pair, &scope(), &standby).unwrap();
        let before = state.borrow().values.clone();
        let through_active = |values: &HashMap<ResourceKey, NetworkValue>, addr: &str| {
            let ip: std::net::IpAddr = addr.parse().unwrap();
            values.values().any(|v| matches!(v, NetworkValue::Route(r) if r.scope == RouteScope::Global && r.interface == 10 && r.destination.contains(&ip)))
        };
        assert!(!through_active(&before, "203.0.113.1"));
        assert!(through_active(&before, "198.51.100.1"));
        state.borrow_mut().calls.clear();

        options.excluded_ipv4_cidrs = vec!["198.51.100.0/24".into()];
        PairControl::refresh_split_tunnel(&mut pair, &scope(), &options).unwrap();
        assert_eq!(pair.network.active(), Some(Slot::A));
        assert!(pair.network.members().view(Slot::B).is_some());
        let state = state.borrow();
        assert!(through_active(&state.values, "203.0.113.1"));
        assert!(!through_active(&state.values, "198.51.100.1"));
        for endpoint in ["192.0.2.1", "192.0.2.2"] {
            assert!(!through_active(&state.values, endpoint));
        }
        assert!(!state
            .calls
            .iter()
            .any(|call| matches!(*call, "start" | "stop")));
    }

    #[test]
    fn control_bridge_rejects_wrong_scope_before_discovery_or_member_effects() {
        let (mut pair, state) = unstarted();
        let mut wrong = scope();
        wrong.connection_generation += 1;
        assert!(PairControl::start_primary(
            &mut pair,
            &wrong,
            &command_member(Slot::A),
            &DesktopTunnelOptions::default()
        )
        .is_err());
        assert!(PairControl::attach(&mut pair, &wrong, &command_member(Slot::B)).is_err());
        assert!(PairControl::remove_standby(&mut pair, &wrong, Slot::B).is_err());
        assert!(PairControl::rebind_pair(&mut pair, &wrong).is_err());
        assert!(state.borrow().calls.is_empty());
    }

    #[test]
    fn nat_integrity_keeps_native_health_and_promotion_available_after_member_loss() {
        for missing in [TunnelSlot::A, TunnelSlot::B] {
            let (mut pair, state) = setup();
            pair.network
                .add_standby(&scope(), Slot::B, &config(), probe(), policy())
                .unwrap();
            {
                let mut s = state.borrow_mut();
                s.calls.clear();
                s.absent_slot = Some(missing);
            }
            // This exact Unix bridge is invoked before the shared health tick.
            NativePair::check_integrity(&mut pair).unwrap();
            let (dead, survivor) = if missing == TunnelSlot::A {
                (Slot::A, Slot::B)
            } else {
                (Slot::B, Slot::A)
            };
            assert!(pair.sample_at(dead, NOW).is_none());
            assert!(pair.sample_at(survivor, NOW).is_some());
            NativePair::select_active(&mut pair, &scope(), survivor).unwrap();
            assert_eq!(pair.network.active(), Some(survivor));
            assert!(!state.borrow().calls.contains(&"stop"));
        }
    }

    #[test]
    fn readonly_diagnostics_follow_native_active_and_never_probe_or_mutate() {
        let (mut pair, state) = setup();
        pair.network
            .add_standby(&scope(), Slot::B, &config(), probe(), policy())
            .unwrap();
        state.borrow_mut().calls.clear();
        assert_eq!(
            PairControl::metrics(&pair, Slot::A).unwrap().received_bytes,
            9_000_000
        );
        assert_eq!(
            PairControl::physical_network_fingerprint(&pair).unwrap(),
            "ab".repeat(32)
        );
        assert_eq!(state.borrow().metric_slots, [TunnelSlot::A]);
        assert_eq!(state.borrow().fingerprint_slots, [TunnelSlot::A]);
        assert!(state
            .borrow()
            .calls
            .iter()
            .all(|c| matches!(*c, "identity" | "metrics" | "fingerprint")));
        NativePair::select_active(&mut pair, &scope(), Slot::B).unwrap();
        state.borrow_mut().calls.clear();
        assert!(PairControl::metrics(&pair, Slot::A).is_err());
        assert_eq!(
            PairControl::metrics(&pair, Slot::B).unwrap().received_bytes,
            19_000_000
        );
        assert_eq!(
            PairControl::physical_network_fingerprint(&pair).unwrap(),
            "ab".repeat(32)
        );
        assert_eq!(state.borrow().metric_slots, [TunnelSlot::A, TunnelSlot::B]);
        assert_eq!(
            state.borrow().fingerprint_slots,
            [TunnelSlot::A, TunnelSlot::B]
        );
        assert!(state
            .borrow()
            .calls
            .iter()
            .all(|c| matches!(*c, "identity" | "metrics" | "fingerprint")));
        NativePair::close(&mut pair, &scope()).unwrap();
        state.borrow_mut().calls.clear();
        assert!(PairControl::metrics(&pair, Slot::B).is_err());
        assert!(PairControl::physical_network_fingerprint(&pair).is_err());
        assert!(state.borrow().calls.is_empty());
    }

    #[test]
    fn physical_discovery_is_independent_of_member_identity_but_metrics_remain_fenced() {
        let (mut pair, state) = setup();
        pair.network
            .add_standby(&scope(), Slot::B, &config(), probe(), policy())
            .unwrap();
        let mut wrong = scope();
        wrong.connection_generation += 1;
        state.borrow_mut().calls.clear();
        assert!(pair.network.members().metrics(&wrong, Slot::A).is_err());
        assert!(pair
            .network
            .members()
            .physical_network_fingerprint(&wrong, Slot::A)
            .is_err());
        assert!(state.borrow().calls.is_empty());
        state.borrow_mut().replace_on_metrics = true;
        assert!(PairControl::metrics(&pair, Slot::A).is_err());
        state.borrow_mut().replace_on_metrics = false;
        state.borrow_mut().bad_identity = false;
        state.borrow_mut().bad_identity_slot = Some(TunnelSlot::B);
        assert_eq!(
            PairControl::physical_network_fingerprint(&pair).unwrap(),
            "ab".repeat(32)
        );
        assert_eq!(state.borrow().fingerprint_slots, [TunnelSlot::A]);
        let before = state.borrow().values.clone();
        assert!(NativePair::select_active(&mut pair, &scope(), Slot::B).is_err());
        assert!(PairControl::remove_standby(&mut pair, &scope(), Slot::B).is_err());
        assert_eq!(state.borrow().values, before);
        assert!(state.borrow().stopped_slots.is_empty());
        assert_eq!(pair.sample_at(Slot::B, NOW), None);
        assert!(pair
            .open_probe_with(Slot::B, |_, _, _| -> Result<(), ServiceError> {
                panic!("foreign member must never be probed")
            })
            .is_err());
        state.borrow_mut().bad_identity_slot = None;
        state.borrow_mut().replace_on_fingerprint = true;
        assert_eq!(
            PairControl::physical_network_fingerprint(&pair).unwrap(),
            "ab".repeat(32)
        );
        assert!(NativePair::select_active(&mut pair, &scope(), Slot::B).is_err());
        state.borrow_mut().bad_identity_slot = None;
        state.borrow_mut().replace_on_fingerprint = false;
        state.borrow_mut().fail_fingerprint = true;
        assert!(PairControl::physical_network_fingerprint(&pair).is_err());
    }

    #[test]
    fn fingerprint_failure_or_invalid_payload_never_becomes_an_empty_success() {
        let (pair, state) = setup();
        for invalid in [
            String::new(),
            "a".repeat(63),
            "AB".repeat(32),
            "z".repeat(64),
        ] {
            state.borrow_mut().fingerprint_override = Some(invalid);
            assert!(PairControl::physical_network_fingerprint(&pair).is_err());
        }
        state.borrow_mut().fingerprint_override = None;
        state.borrow_mut().fail_fingerprint = true;
        assert!(PairControl::physical_network_fingerprint(&pair).is_err());
        assert!(state
            .borrow()
            .calls
            .iter()
            .all(|c| matches!(*c, "identity" | "fingerprint")));
    }

    #[test]
    fn sample_uses_plaintext_packet_counters_and_fresh_native_handshake() {
        let (pair, state) = setup();
        assert_eq!(
            pair.sample_at(Slot::A, NOW),
            Some(NativeHealthSample {
                admitted: true,
                closed: false,
                handshake_fresh: true,
                tx_packets: 7,
                rx_data_packets: 11,
            })
        );
        assert!(state.borrow().calls.contains(&"metrics"));
        assert!(state.borrow().calls.contains(&"counters"));
        assert_eq!(pair.sample_at(Slot::B, NOW), None);
    }
    #[test]
    fn unavailable_identity_metrics_or_counters_never_produce_a_health_sample() {
        for failure in 0..5 {
            let (pair, state) = setup();
            match failure {
                0 => state.borrow_mut().bad_identity = true,
                1 => state.borrow_mut().fail_metrics = true,
                2 => state.borrow_mut().fail_counters = true,
                3 => state.borrow_mut().replace_on_metrics = true,
                _ => state.borrow_mut().replace_on_counters = true,
            }
            assert_eq!(pair.sample_at(Slot::A, NOW), None);
            let calls = &state.borrow().calls;
            if failure == 0 {
                assert!(!calls.contains(&"metrics") && !calls.contains(&"counters"));
            }
            if failure == 1 || failure == 3 {
                assert!(!calls.contains(&"counters"));
            }
        }
    }
    #[test]
    fn members_counter_read_is_fenced_before_and_after_native_read() {
        let (pair, state) = setup();
        let mut wrong = scope();
        wrong.connection_generation += 1;
        assert!(pair
            .network
            .members()
            .data_counters(&wrong, Slot::A)
            .is_err());
        assert!(state.borrow().calls.is_empty());
        assert!(pair
            .network
            .members()
            .data_counters(&scope(), Slot::B)
            .is_err());
        assert!(!state.borrow().calls.contains(&"counters"));
        state.borrow_mut().replace_on_counters = true;
        assert!(pair
            .network
            .members()
            .data_counters(&scope(), Slot::A)
            .is_err());
        assert_eq!(state.borrow().calls, ["identity", "counters", "identity"]);
    }
    #[test]
    fn handshake_freshness_matches_android_and_rejects_future_or_missing_time() {
        let (pair, state) = setup();
        for (time, fresh) in [
            (None, false),
            (Some(0), false),
            (Some(NOW + 1), false),
            (Some(NOW - 180_000), true),
            (Some(NOW - 180_001), false),
        ] {
            state.borrow_mut().handshake = time;
            assert_eq!(pair.sample_at(Slot::A, NOW).unwrap().handshake_fresh, fresh);
        }
    }
    #[test]
    fn wrapper_scope_is_checked_before_selection_close_or_mutable_access() {
        let (mut pair, state) = setup();
        let mut wrong = scope();
        wrong.connection_generation += 1;
        assert!(pair.network_mut(&wrong).is_err());
        assert!(pair.select_active(&wrong, Slot::A).is_err());
        assert!(pair.close(&wrong).is_err());
        assert!(state.borrow().calls.is_empty());
        // Also guard against a mismatched inner SessionNetwork after replacement.
        pair.scope = wrong;
        assert!(pair.select_active(&scope(), Slot::A).is_err());
        assert!(pair.close(&scope()).is_err());
        assert!(pair.sample_at(Slot::A, NOW).is_none());
        assert!(state.borrow().calls.is_empty());
    }
    #[test]
    fn constructor_rejects_mismatched_scope_without_native_calls() {
        let (pair, state) = setup();
        let mut wrong = scope();
        wrong.runtime_generation += 1;
        assert!(Pair::new(wrong, pair.network).is_err());
        assert!(state.borrow().calls.is_empty());
    }
    #[test]
    fn selection_and_close_use_the_existing_network_owner() {
        let (mut pair, state) = setup();
        pair.network_mut(&scope())
            .unwrap()
            .add_standby(&scope(), Slot::B, &config(), probe(), policy())
            .unwrap();
        pair.select_active(&scope(), Slot::B).unwrap();
        assert_eq!(pair.network.active(), Some(Slot::B));
        pair.close(&scope()).unwrap();
        assert!(state.borrow().values.is_empty());
        assert!(pair.sample_at(Slot::A, NOW).is_none());
        assert!(pair.sample_at(Slot::B, NOW).is_none());
    }

    #[cfg(target_os = "macos")]
    fn mac_prepared_pair() -> (Pair, Rc<RefCell<State>>, SessionSnapshot) {
        use nelomai_client_tunnel::redundancy::session::SessionPhase;
        let (mut pair, state) = setup();
        pair.network_mut(&scope())
            .unwrap()
            .add_standby(&scope(), Slot::B, &config(), probe(), policy())
            .unwrap();
        state.borrow_mut().member_scope = Some(scope());
        state.borrow_mut().calls.clear();
        let mut frozen = snapshot();
        frozen.phase = SessionPhase::Stopping;
        frozen.installed = [true; 2];
        frozen.committed = [true; 2];
        (pair, state, frozen)
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn mac_prepared_pair_closes_both_members_without_an_extra_live_probe() {
        for active in [Slot::A, Slot::B] {
            let (mut pair, state, mut frozen) = mac_prepared_pair();
            if active == Slot::B {
                pair.select_active(&scope(), active).unwrap();
                frozen.active = active;
                state.borrow_mut().calls.clear();
            }
            pair.close_prepared(&frozen).unwrap();
            assert!(!pair.network.cleanup_pending());
            assert!(state.borrow().values.is_empty());
            let state = state.borrow();
            assert_eq!(state.prepared_slots, [TunnelSlot::A, TunnelSlot::B]);
            assert_eq!(state.stopped_slots, state.prepared_slots);
            assert!(!state.calls.contains(&"identity"));
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn mac_prepared_pair_never_partially_admits_an_uncertain_owner() {
        use nelomai_client_tunnel::redundancy::session::SessionPhase;
        for fault in [
            "ordinary",
            "running",
            "missing",
            "candidate",
            "unconfirmed",
            "active",
            "retiring",
            "wrong_slot",
            "wrong_scope",
            "no_custody",
        ] {
            let (mut pair, state, mut frozen) = mac_prepared_pair();
            match fault {
                "running" => frozen.phase = SessionPhase::Running,
                "missing" => frozen.installed[1] = false,
                "candidate" => frozen.committed[1] = false,
                "unconfirmed" => frozen.role_confirmed = false,
                "active" => frozen.active = Slot::B,
                "retiring" => {
                    state.borrow_mut().failure = Some("standby_stop_pending");
                    assert!(PairControl::remove_standby(&mut pair, &scope(), Slot::B).is_err());
                    state.borrow_mut().failure = None;
                }
                _ => state.borrow_mut().failure = Some(fault),
            }
            if fault == "ordinary" {
                pair.close(&scope()).unwrap();
            } else {
                pair.close_prepared(&frozen).unwrap();
            }
            assert!(state.borrow().prepared_slots.is_empty(), "{fault}");
            assert_eq!(
                state.borrow().stopped_slots,
                [TunnelSlot::A, TunnelSlot::B],
                "{fault}"
            );
        }
        let (mut pair, state, mut foreign) = mac_prepared_pair();
        foreign.scope.connection_generation += 1;
        assert!(pair.close_prepared(&foreign).is_err());
        assert!(state.borrow().stopped_slots.is_empty());
        assert!(state.borrow().prepared_slots.is_empty());
        assert_eq!(pair.network.active(), Some(Slot::A));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn mac_prepared_pair_requires_pf_retirement_before_either_close() {
        for refuse in [false, true] {
            let (mut pair, state, frozen) = mac_prepared_pair();
            let result = pair.network.close_with_test_pf(&frozen, || {
                assert!(state.borrow().stopped_slots.is_empty());
                state.borrow_mut().calls.push("retire PF");
                if refuse {
                    Err(io::ErrorKind::PermissionDenied.into())
                } else {
                    Ok(())
                }
            });
            assert_eq!(state.borrow().calls.first(), Some(&"retire PF"));
            assert_eq!(result.is_err(), refuse);
            assert_eq!(pair.network.pf_retirement_pending, refuse);
            if refuse {
                assert!(state.borrow().prepared_slots.is_empty());
                assert!(state.borrow().stopped_slots.is_empty());
                assert!(pair.network.cleanup_pending());
                // Retrying cannot resurrect authority from a failed close.
                pair.close_prepared(&frozen).unwrap();
                assert!(state.borrow().prepared_slots.is_empty());
            } else {
                assert_eq!(
                    state.borrow().prepared_slots,
                    [TunnelSlot::A, TunnelSlot::B]
                );
            }
            assert_eq!(state.borrow().stopped_slots, [TunnelSlot::A, TunnelSlot::B]);
            assert!(!pair.network.cleanup_pending());
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn mac_prepared_pair_partial_close_retries_only_the_unfinished_member_normally() {
        for pending in [TunnelSlot::A, TunnelSlot::B] {
            let (mut pair, state, frozen) = mac_prepared_pair();
            if pending == TunnelSlot::A {
                state.borrow_mut().stop_incomplete_a = true;
            } else {
                state.borrow_mut().failure = Some("standby_stop_pending");
            }
            assert!(pair.close_prepared(&frozen).is_err());
            assert!(pair.network.cleanup_pending());
            assert_eq!(
                state.borrow().prepared_slots,
                [TunnelSlot::A, TunnelSlot::B]
            );
            assert_eq!(state.borrow().stopped_slots.len(), 1);
            state.borrow_mut().stop_incomplete_a = false;
            state.borrow_mut().failure = None;
            pair.close_prepared(&frozen).unwrap();
            assert!(!pair.network.cleanup_pending());
            pair.close(&scope()).unwrap();
            let state = state.borrow();
            assert_eq!(state.prepared_slots.len(), 2);
            assert_eq!(state.stopped_slots.len(), 2);
            assert_eq!(state.stopped_slots[1], pending);
            assert!(state.values.is_empty());
        }
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn pending_standby_stop_fences_promotion_and_keeps_active_a() {
        let (mut pair, state) = setup();
        pair.network_mut(&scope())
            .unwrap()
            .add_standby(&scope(), Slot::B, &config(), probe(), policy())
            .unwrap();
        state.borrow_mut().failure = Some("standby_stop_pending");
        assert!(PairControl::remove_standby(&mut pair, &scope(), Slot::B).is_err());
        assert!(pair.network.members().view(Slot::B).is_some());
        assert!(pair.network.cleanup_pending());
        assert!(pair.select_active(&scope(), Slot::B).is_err());
        assert_eq!(pair.network.active(), Some(Slot::A));
        assert!(pair.sample_at(Slot::A, NOW).is_some());

        state.borrow_mut().failure = None;
        PairControl::remove_standby(&mut pair, &scope(), Slot::B).unwrap();
        assert!(pair.network.members().view(Slot::B).is_none());
        assert!(!pair.network.cleanup_pending());
        assert_eq!(pair.network.active(), Some(Slot::A));
    }

    #[test]
    fn failed_retired_b_binding_release_keeps_a_sample_and_probe_available() {
        let (mut pair, state) = setup();
        pair.network_mut(&scope())
            .unwrap()
            .add_standby(&scope(), Slot::B, &config(), probe(), policy())
            .unwrap();
        state.borrow_mut().fail_binding_release = true;
        assert!(pair
            .network_mut(&scope())
            .unwrap()
            .remove_standby(&scope(), Slot::B)
            .is_err());
        assert!(pair.network.cleanup_pending());
        assert_eq!(pair.network.active(), Some(Slot::A));
        assert!(pair.network.members().view(Slot::B).is_none());
        assert_eq!(
            pair.sample_at(Slot::A, NOW),
            Some(NativeHealthSample {
                admitted: true,
                closed: false,
                handshake_fresh: true,
                tx_packets: 7,
                rx_data_packets: 11,
            })
        );
        let (_, name) = pair
            .open_probe_with(Slot::A, |members, selected, slot| {
                assert_eq!(selected, &scope());
                assert_eq!(slot, Slot::A);
                assert_eq!(members.view(slot).unwrap().routes.interface, 10);
                Ok(())
            })
            .unwrap();
        assert_eq!(name, "health.example.net");
        assert!(pair.sample_at(Slot::B, NOW).is_none());
        assert!(pair
            .open_probe_with::<()>(Slot::B, |_, _, _| panic!("retired B socket"))
            .is_err());
        state.borrow_mut().fail_binding_release = false;
        pair.network_mut(&scope())
            .unwrap()
            .remove_standby(&scope(), Slot::B)
            .unwrap();
        assert!(!pair.network.cleanup_pending());
        assert_eq!(pair.network.active(), Some(Slot::A));
    }
    #[test]
    fn probe_uses_contract_query_and_checks_ownership_around_socket_open() {
        let (pair, state) = setup();
        let ((), query) = pair
            .open_probe_with(Slot::A, |members, selected, slot| {
                assert_eq!(selected, &scope());
                assert_eq!(slot, Slot::A);
                assert_eq!(
                    members.view(slot).unwrap().probe.target_ipv4.to_string(),
                    "9.9.9.9"
                );
                Ok(())
            })
            .unwrap();
        assert_eq!(query, "health.example.net");
        assert!(pair
            .open_probe_with(Slot::A, |_, _, _| {
                state.borrow_mut().bad_identity = true;
                Ok(())
            })
            .is_err());
        assert!(pair
            .open_probe_with::<()>(Slot::A, |_, _, _| panic!("foreign socket"))
            .is_err());
    }
    #[test]
    fn native_errors_are_generic_and_do_not_expose_details() {
        let (mut pair, state) = setup();
        state.borrow_mut().bad_identity = true;
        let error = pair.select_active(&scope(), Slot::A).unwrap_err();
        assert!(!error.to_string().contains("secret"));
        let error = pair
            .open_probe_with::<()>(Slot::A, |_, _, _| {
                Err(ServiceError::Backend("secret".into()))
            })
            .unwrap_err();
        assert!(!error.to_string().contains("secret"));
    }

    #[test]
    fn probe_io_failure_keeps_errno_kind_and_existing_service_error() {
        let (pair, _) = setup();
        let error = pair
            .open_probe_with::<()>(Slot::A, |members, _, _| {
                let error = members.probe_error(io::Error::from_raw_os_error(13));
                assert_eq!(
                    error,
                    ServiceError::Backend("member_probe_socket_failed".into())
                );
                assert_eq!(error.code(), "service_unavailable");
                Err(error)
            })
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        let report = error.to_string();
        assert!(report.contains("origin=probe"), "{report}");
        assert!(report.contains("native_status=Some(13)"), "{report}");
    }

    fn snapshot() -> SessionSnapshot {
        use nelomai_client_tunnel::redundancy::session::{SessionPhase, SessionState};
        let mut state = SessionState::new(scope(), Slot::A, 1, 1).unwrap();
        state.primary_started(&scope()).unwrap();
        assert_eq!(state.snapshot().phase, SessionPhase::Running);
        state.snapshot()
    }
    fn directory() -> tempfile::TempDir {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }
    #[test]
    fn journal_scope_is_selected_before_first_write_and_mismatched_save_is_rejected() {
        let dir = directory();
        let uid = unsafe { libc::geteuid() };
        let mut wrong = snapshot();
        wrong.scope.connection_generation += 1;
        assert!(open_session_store_for_owner(dir.path(), scope(), &wrong, uid).is_err());
        assert!(!dir.path().join(SESSION_FILE).exists());
        let mut store =
            open_session_store_for_owner(dir.path(), scope(), &snapshot(), uid).unwrap();
        let original = std::fs::read(dir.path().join(SESSION_FILE)).unwrap();
        assert!(SessionStore::save(&mut store, &wrong).is_err());
        assert_eq!(
            std::fs::read(dir.path().join(SESSION_FILE)).unwrap(),
            original
        );
        assert_eq!(store.load().unwrap(), Some(snapshot()));
    }

    #[test]
    fn factory_boot_journal_and_driver_state_coexist_and_reopen_independently() {
        use super::super::factory::SessionDirectory;
        let dir = directory();
        let uid = unsafe { libc::geteuid() };
        let directory = SessionDirectory::open(dir.path(), scope(), "boot-one", uid).unwrap();
        assert!(!directory.recovering);
        let boot_before = std::fs::read(dir.path().join("redundant-session.json")).unwrap();
        let mut store =
            open_session_store_for_owner(dir.path(), scope(), &snapshot(), uid).unwrap();
        let mut stopped = snapshot();
        stopped.phase = nelomai_client_tunnel::redundancy::session::SessionPhase::Stopped;
        stopped.installed = [false, false];
        SessionStore::save(&mut store, &stopped).unwrap();
        assert_eq!(
            std::fs::read(dir.path().join("redundant-session.json")).unwrap(),
            boot_before
        );
        assert!(dir.path().join("redundant-state.json").is_file());
        assert!(
            SessionDirectory::open(dir.path(), scope(), "boot-one", uid)
                .unwrap()
                .recovering
        );
        let reopened = open_session_store_for_owner(dir.path(), scope(), &snapshot(), uid).unwrap();
        assert_eq!(reopened.load().unwrap(), Some(stopped));
        assert!(SessionDirectory::open(dir.path(), scope(), "boot-two", uid).is_err());
    }
    #[cfg(target_os = "macos")]
    #[test]
    fn mac_prepared_stop_keeps_the_confirmed_file_until_native_close() {
        use nelomai_client_tunnel::redundancy::{control::SessionControl, protocol::Command};
        use std::{fs, os::unix::fs::MetadataExt};

        let dir = directory();
        let uid = unsafe { libc::geteuid() };
        let store = open_session_store_for_owner(dir.path(), scope(), &snapshot(), uid).unwrap();
        let (pair, native) = unstarted();
        let options = DesktopTunnelOptions::default();
        let start = Command::Start {
            scope: scope(),
            primary: command_member(Slot::A),
            options: options.clone(),
            role_generation: 1,
            membership_generation: 1,
            warm_stop_v1: true,
        };
        let mut owner =
            SessionControl::prepare(RuntimeSlot::Latest, &start, pair, store, 0).unwrap();
        let running = owner
            .start_primary(&command_member(Slot::A), &options)
            .unwrap()
            .session;
        owner
            .execute(
                Command::Attach {
                    scope: scope(),
                    member: command_member(Slot::B),
                    expected_revision: running.local_revision,
                    expected_network_epoch: running.network_epoch,
                    expected_membership_generation: running.membership_generation,
                    membership_generation: running.membership_generation + 1,
                },
                10,
            )
            .unwrap();
        native.borrow_mut().member_scope = Some(scope());
        owner
            .execute(Command::PrepareStop { scope: scope() }, 100)
            .unwrap();
        let path = dir.path().join(SESSION_FILE);
        let frozen = fs::File::open(&path).unwrap();
        let inode = frozen.metadata().unwrap().ino();
        native.borrow_mut().before_close = Some(Box::new(move || {
            assert_eq!(fs::metadata(path).unwrap().ino(), inode);
        }));
        let stopped = owner
            .execute(Command::Stop { scope: scope() }, 101)
            .unwrap();
        assert!(native.borrow().before_close.is_none());
        assert_eq!(
            native.borrow().prepared_slots,
            [TunnelSlot::A, TunnelSlot::B]
        );
        let reopened = open_session_store_for_owner(dir.path(), scope(), &snapshot(), uid).unwrap();
        assert_eq!(reopened.load().unwrap(), Some(stopped.session));
        assert_eq!(frozen.metadata().unwrap().nlink(), 0);
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn mac_prepared_stop_requires_an_exact_durable_stopping_snapshot() {
        use nelomai_client_tunnel::redundancy::session::SessionPhase;
        let dir = directory();
        let uid = unsafe { libc::geteuid() };
        let mut store =
            open_session_store_for_owner(dir.path(), scope(), &snapshot(), uid).unwrap();
        let mut frozen = snapshot();
        assert!(store.confirm_prepared_stop(&frozen).is_err());
        frozen.phase = SessionPhase::Stopping;
        store.save_state(&frozen).unwrap();
        store.confirm_prepared_stop(&frozen).unwrap();
        let mut changed = frozen.clone();
        changed.local_revision += 1;
        assert!(store.confirm_prepared_stop(&changed).is_err());
        let mut foreign = frozen.clone();
        foreign.scope.runtime_generation += 1;
        assert!(store.confirm_prepared_stop(&foreign).is_err());
        assert_eq!(store.load().unwrap().as_ref(), Some(&frozen));
        std::fs::remove_file(dir.path().join(SESSION_FILE)).unwrap();
        assert!(store.confirm_prepared_stop(&frozen).is_err());
        assert!(!dir.path().join(SESSION_FILE).exists());
    }

    #[test]
    fn session_journal_preserves_existing_snapshot_and_validates_root_and_inner_scope() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir = directory();
        let uid = unsafe { libc::geteuid() };
        assert!(open_session_store_for_owner(
            dir.path(),
            scope(),
            &snapshot(),
            uid.wrapping_add(1)
        )
        .is_err());
        let mut store =
            open_session_store_for_owner(dir.path(), scope(), &snapshot(), uid).unwrap();
        let mut stopping = snapshot();
        stopping.phase = nelomai_client_tunnel::redundancy::session::SessionPhase::Stopping;
        SessionStore::save(&mut store, &stopping).unwrap();
        let reopened = open_session_store_for_owner(dir.path(), scope(), &snapshot(), uid).unwrap();
        assert_eq!(reopened.load().unwrap(), Some(stopping));
        assert_eq!(
            std::fs::metadata(dir.path().join(SESSION_FILE))
                .unwrap()
                .mode()
                & 0o777,
            0o600
        );
        if uid != 0 {
            assert!(open_session_store(dir.path(), scope(), &snapshot()).is_err());
        }
        let mut corrupt = snapshot();
        corrupt.scope.runtime_generation += 1;
        store.save_state(&corrupt).unwrap(); // Simulate an invalid old inner snapshot.
        assert!(open_session_store_for_owner(dir.path(), scope(), &snapshot(), uid).is_err());
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(open_session_store_for_owner(dir.path(), scope(), &snapshot(), uid).is_err());
    }
    #[test]
    fn missing_session_journal_cannot_be_reseeded_by_an_arbitrary_snapshot_save() {
        let dir = directory();
        let uid = unsafe { libc::geteuid() };
        let mut store =
            open_session_store_for_owner(dir.path(), scope(), &snapshot(), uid).unwrap();
        std::fs::rename(dir.path().join(SESSION_FILE), dir.path().join("saved.json")).unwrap();
        assert!(SessionStore::save(&mut store, &snapshot()).is_err());
        assert!(!dir.path().join(SESSION_FILE).exists());
        let raw =
            ScopedJournal::<SessionSnapshot>::open_named(dir.path(), scope(), uid, SESSION_FILE)
                .unwrap();
        let mut raw = raw;
        assert!(SessionStore::save(&mut raw, &snapshot()).is_err());
    }
    #[test]
    fn journal_failures_do_not_expose_paths_or_os_details() {
        let dir = directory();
        let error = match open_session_store_for_owner(
            &dir.path().join("secret-path"),
            scope(),
            &snapshot(),
            unsafe { libc::geteuid() },
        ) {
            Ok(_) => panic!("missing root accepted"),
            Err(error) => error,
        };
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        let report = error.to_string();
        assert!(report.contains("origin=session_journal"));
        assert!(report.contains("cause=not_found"));
        assert!(
            !report.contains("secret-path") && !report.contains(&dir.path().display().to_string())
        );
    }
}
