use super::install::state_directory;
use super::wide;
use crate::ServiceError;
use ipnet::Ipv4Net;
use nelomai_client_tunnel::{DesktopTunnelOptions, Ipv4RoutePlan};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ffi::c_void;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::Duration;
use windows_sys::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_NOT_FOUND, ERROR_OBJECT_ALREADY_EXISTS, HANDLE, NO_ERROR,
};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    CancelMibChangeNotify2, CreateIpForwardEntry2, DeleteIpForwardEntry2, FreeMibTable,
    GetBestRoute, GetBestRoute2, GetIfEntry2, GetIpForwardEntry2, GetIpForwardTable2,
    GetIpInterfaceEntry, MibDeleteInstance, NotifyRouteChange2, IF_TYPE_ETHERNET_CSMACD,
    IF_TYPE_IEEE80211, IF_TYPE_PPP, IF_TYPE_WWANPP, IF_TYPE_WWANPP2, IP_ADDRESS_PREFIX,
    MIB_IF_ROW2, MIB_IPFORWARDROW, MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2, MIB_IPINTERFACE_ROW,
    MIB_NOTIFICATION_TYPE,
};
use windows_sys::Win32::NetworkManagement::Ndis::{NET_IF_OPER_STATUS_UP, TUNNEL_TYPE_NONE};
use windows_sys::Win32::Networking::WinSock::{
    NlroManual, AF_INET, IN_ADDR, IN_ADDR_0, MIB_IPPROTO_LOCAL, MIB_IPPROTO_NETMGMT, SOCKADDR_IN,
    SOCKADDR_INET,
};
use windows_sys::Win32::Storage::FileSystem::{
    MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MOVE_FILE_FLAGS,
};

const ROUTE_STATE_FILE: &str = "routes-state.json";
const ROUTE_STATE_FORMAT: u16 = 2;
const ROUTE_METRIC: u32 = 42_760;
const ENDPOINT_ROUTE_METRIC: u32 = 1;
const MAX_STATE_SIZE: u64 = 8 * 1024 * 1024;
const MAX_ROUTES: usize = 16_384;
const LIVE_ADD_BATCH: usize = 64;
const PENDING_ROUTE_OFFSET: u16 = MAX_ROUTES as u16;
const MAX_WATCHED_ROUTES: usize = 2 * MAX_ROUTES;
const DELETE_NOTIFICATION_WAIT: Duration = Duration::from_millis(250);

#[derive(Clone, Deserialize, Hash, PartialEq, Eq, Serialize)]
struct OwnedRoute {
    destination: String,
    interface_index: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    interface_luid: Option<u64>,
    gateway: String,
    metric: u32,
}

#[derive(Clone, Default)]
pub(super) struct RetiredLiveRoutes(HashSet<OwnedRoute>);

impl RetiredLiveRoutes {
    pub(super) fn extend(&mut self, retired: Self) {
        self.0.extend(retired.0);
    }

    pub(super) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

#[derive(Clone, Default, Deserialize, Serialize)]
pub(super) struct OwnedRouteState {
    format_version: u16,
    policy_hash: Option<String>,
    routes: Vec<OwnedRoute>,
    #[serde(default)]
    pending_routes: Vec<OwnedRoute>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    uncertain_adds: Vec<OwnedRoute>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    retiring_routes: Vec<u16>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    retired_routes: Vec<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    live_refresh: Option<LiveRouteRefresh>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    live_owner: Option<LiveRouteOwner>,
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
pub(super) struct LiveRouteOwner {
    pub(super) process_id: u32,
    pub(super) process_created: u64,
    pub(super) luid: u64,
    pub(super) index: u32,
}

impl LiveRouteOwner {
    fn valid(self) -> bool {
        self.process_id != 0 && self.process_created != 0 && self.luid != 0 && self.index != 0
    }
}

#[derive(Clone, Copy)]
pub(super) enum LiveRouteRollback {
    Immediate,
    VerifyPeer,
}

impl LiveRouteRollback {
    pub(super) fn for_killswitch(enforced: bool) -> Self {
        if enforced {
            Self::VerifyPeer
        } else {
            Self::Immediate
        }
    }

    fn after_failure<E>(self, error: E, restore: impl FnOnce() -> Result<(), E>) -> E {
        match self {
            Self::Immediate => restore().err().unwrap_or(error),
            // The caller must attest the endpoint before restoring a guarded route.
            Self::VerifyPeer => error,
        }
    }
}

#[derive(Clone, Deserialize, Serialize)]
struct LiveRouteRefresh {
    owner: LiveRouteOwner,
    #[serde(
        default,
        rename = "uncertain_adds",
        skip_serializing_if = "Vec::is_empty"
    )]
    legacy_uncertain_adds: Vec<OwnedRoute>,
}

#[derive(Clone, Copy)]
struct WindowsEgress {
    interface_index: u32,
    interface_luid: u64,
    gateway: Ipv4Addr,
    source: Option<Ipv4Addr>,
}

impl WindowsEgress {
    fn luid(self) -> Option<u64> {
        (self.interface_luid != 0).then_some(self.interface_luid)
    }
}

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
struct RouteNotificationKey {
    index: u32,
    luid: u64,
    prefix: Ipv4Addr,
    length: u8,
    gateway: Ipv4Addr,
}

impl RouteNotificationKey {
    fn from_row(row: &MIB_IPFORWARD_ROW2) -> Option<Self> {
        Some(Self {
            index: row.InterfaceIndex,
            luid: unsafe { row.InterfaceLuid.Value },
            prefix: ipv4_from_sockaddr(&row.DestinationPrefix.Prefix)?,
            length: row.DestinationPrefix.PrefixLength,
            gateway: ipv4_from_sockaddr(&row.NextHop)?,
        })
    }
}

#[derive(Default)]
struct LocalDeleteAcks(RefCell<HashMap<RouteNotificationKey, Vec<LocalDeleteAck>>>);

struct LocalDeleteAck {
    route: OwnedRoute,
    row: MIB_IPFORWARD_ROW2,
}

impl LocalDeleteAcks {
    fn insert(&self, route: &OwnedRoute) -> Result<(), ServiceError> {
        let row = route_row(route)?;
        let key = RouteNotificationKey::from_row(&row)
            .ok_or_else(|| stable_error("route_state_invalid"))?;
        let mut grants = self.0.borrow_mut();
        let entry = grants.entry(key).or_default();
        if !entry.iter().any(|ack| &ack.route == route) {
            entry.push(LocalDeleteAck {
                route: route.clone(),
                row,
            });
        }
        Ok(())
    }

    fn contains(&self, route: &OwnedRoute) -> bool {
        route_watch_key(route).is_ok_and(|key| {
            self.0
                .borrow()
                .get(&key)
                .is_some_and(|grants| grants.iter().any(|ack| &ack.route == route))
        })
    }

    fn remove(&self, route: &OwnedRoute) {
        if let Ok(key) = route_watch_key(route) {
            self.remove_matching(key, |ack| &ack.route == route);
        }
    }

    fn remove_matching(
        &self,
        key: RouteNotificationKey,
        matches: impl Fn(&LocalDeleteAck) -> bool,
    ) -> bool {
        use std::collections::hash_map::Entry;
        if let Entry::Occupied(mut entry) = self.0.borrow_mut().entry(key) {
            let grants = entry.get_mut();
            let count = grants.len();
            grants.retain(|ack| !matches(ack));
            let removed = count != grants.len();
            if grants.is_empty() {
                entry.remove();
            }
            return removed;
        }
        false
    }

    fn observe(&self, row: &MIB_IPFORWARD_ROW2) -> bool {
        if self.0.borrow().is_empty() {
            return false;
        }
        let Some(key) = RouteNotificationKey::from_row(row) else {
            return false;
        };
        let matches = |ack: &LocalDeleteAck| route_rows_match(row, &ack.row);
        let exact = self.remove_matching(key, matches);
        let legacy =
            key.luid != 0 && self.remove_matching(RouteNotificationKey { luid: 0, ..key }, matches);
        exact || legacy
    }

    fn remove_deleted_keys(&self, deleted: &HashSet<RouteNotificationKey>) {
        self.0.borrow_mut().retain(|key, _| !deleted.contains(key));
    }

    fn clear(&self) {
        self.0.borrow_mut().clear();
    }
}

#[derive(Default)]
struct RouteDeletionReceipts {
    keys: HashMap<RouteNotificationKey, RouteDeletionState>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum RouteDeletionState {
    Tracked,
    Deleted,
    AwaitingDelete,
}

impl RouteDeletionReceipts {
    fn track(&mut self, key: RouteNotificationKey) -> bool {
        use std::collections::hash_map::Entry;
        if let Entry::Vacant(entry) = self.keys.entry(key) {
            entry.insert(RouteDeletionState::Tracked);
            true
        } else {
            false
        }
    }

    fn notify_delete(&mut self, key: RouteNotificationKey) -> bool {
        let completed = self.notify_key(key);
        // A pre-upgrade receipt identifies the link by index alone.
        if key.luid == 0 {
            return completed;
        }
        self.notify_key(RouteNotificationKey { luid: 0, ..key }) || completed
    }

    fn notify_key(&mut self, key: RouteNotificationKey) -> bool {
        if self.awaiting_delete(key) {
            self.forget(key);
            return true;
        }
        if let Some(state) = self.keys.get_mut(&key) {
            *state = RouteDeletionState::Deleted;
        }
        false
    }

    fn deleted(&self, key: RouteNotificationKey) -> bool {
        self.keys.get(&key) == Some(&RouteDeletionState::Deleted)
    }

    fn awaiting_delete(&self, key: RouteNotificationKey) -> bool {
        self.keys.get(&key) == Some(&RouteDeletionState::AwaitingDelete)
    }

    fn retirement_observed(&mut self, key: RouteNotificationKey, watching: bool) {
        match self.keys.get_mut(&key) {
            Some(state) if watching && *state != RouteDeletionState::Deleted => {
                *state = RouteDeletionState::AwaitingDelete;
            }
            _ => self.forget(key),
        }
    }

    fn forget(&mut self, key: RouteNotificationKey) {
        self.keys.remove(&key);
    }
}

#[derive(Default)]
struct RouteDeletionNotifications {
    receipts: Mutex<RouteDeletionReceipts>,
    delete_delivered: Condvar,
}

struct RouteDeleteWatch {
    notifications: Arc<RouteDeletionNotifications>,
    handle: HANDLE,
}

impl RouteDeleteWatch {
    fn unregistered() -> Self {
        Self {
            notifications: Arc::default(),
            handle: std::ptr::null_mut(),
        }
    }

    fn start(state: &OwnedRouteState) -> Self {
        let mut watch = Self::unregistered();
        // A cold receipt is still valid until this owner observes its loss.
        for (_, route) in state.indexed_routes() {
            if let Ok(key) = route_watch_key(route) {
                watch.track(key);
            }
        }
        let mut handle = std::ptr::null_mut();
        let result = unsafe {
            NotifyRouteChange2(
                AF_INET,
                Some(ordinary_route_changed),
                Arc::as_ptr(&watch.notifications).cast(),
                false,
                &mut handle,
            )
        };
        if result == NO_ERROR {
            watch.handle = handle;
        }
        watch
    }

    fn receipts(&self) -> MutexGuard<'_, RouteDeletionReceipts> {
        self.notifications
            .receipts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn track(&self, key: RouteNotificationKey) -> bool {
        self.receipts().track(key)
    }

    fn retirement_observed(&self, key: RouteNotificationKey) {
        self.receipts()
            .retirement_observed(key, !self.handle.is_null());
    }

    fn track_for_create(
        &self,
        key: RouteNotificationKey,
        timeout: Duration,
    ) -> Result<bool, ServiceError> {
        // Wait only on this key. An exclusive Create cannot acquire a new
        // receipt while the old Delete callback may be interpreted as its loss.
        let (mut receipts, _) = self
            .notifications
            .delete_delivered
            .wait_timeout_while(self.receipts(), timeout, |receipts| {
                receipts.awaiting_delete(key)
            })
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if receipts.awaiting_delete(key)
            || (!receipts.keys.contains_key(&key) && receipts.keys.len() >= MAX_WATCHED_ROUTES)
        {
            return Err(stable_error("desktop_live_split_unconfirmed"));
        }
        Ok(receipts.track(key))
    }

    fn delivered_deletions(&self) -> HashSet<RouteNotificationKey> {
        self.receipts()
            .keys
            .iter()
            .filter_map(|(&key, &state)| (state == RouteDeletionState::Deleted).then_some(key))
            .collect()
    }
}

impl Drop for RouteDeleteWatch {
    fn drop(&mut self) {
        if !self.handle.is_null() && unsafe { CancelMibChangeNotify2(self.handle) } != NO_ERROR {
            // A failed cancellation cannot prove that the callback is quiescent.
            std::mem::forget(Arc::clone(&self.notifications));
        }
    }
}

unsafe extern "system" fn ordinary_route_changed(
    context: *const c_void,
    row: *const MIB_IPFORWARD_ROW2,
    event: MIB_NOTIFICATION_TYPE,
) {
    if event != MibDeleteInstance {
        return;
    }
    let Some(row) = (unsafe { row.as_ref() }) else {
        return;
    };
    let Some(key) = RouteNotificationKey::from_row(row) else {
        return;
    };
    if let Some(notifications) = unsafe { context.cast::<RouteDeletionNotifications>().as_ref() } {
        let completed = notifications
            .receipts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .notify_delete(key);
        if completed {
            notifications.delete_delivered.notify_all();
        }
    }
}

pub(crate) struct WindowsRouteManager {
    state_path: PathBuf,
    state: OwnedRouteState,
    rollback_retired: RetiredLiveRoutes,
    route_deletions: RouteDeleteWatch,
    // Live receipts for the current route transition. The durable retirement
    // slots also record foreign loss and never authorize inverse Create.
    local_delete_acks: LocalDeleteAcks,
}

impl WindowsRouteManager {
    pub(crate) fn new() -> Result<Self, ServiceError> {
        let state_path = state_directory()?.join(ROUTE_STATE_FILE);
        let state = load_state(&state_path)?;
        let route_deletions = RouteDeleteWatch::start(&state);
        Ok(Self {
            state_path,
            state,
            rollback_retired: RetiredLiveRoutes::default(),
            route_deletions,
            local_delete_acks: LocalDeleteAcks::default(),
        })
    }

    pub(crate) fn apply(
        &mut self,
        options: &DesktopTunnelOptions,
        protected_endpoint: Option<IpAddr>,
    ) -> Result<(), ServiceError> {
        self.cleanup()?;
        let plan = Ipv4RoutePlan::from_options(options)
            .map_err(|error| stable_error(error.stable_code()))?;
        let endpoint = match protected_endpoint {
            Some(IpAddr::V4(endpoint)) => Some(endpoint),
            Some(IpAddr::V6(_)) => return Err(stable_error("endpoint_route_unavailable")),
            None => None,
        };
        if plan.excluded_networks.is_empty() && endpoint.is_none() {
            return Ok(());
        }
        let egress = self.discover_egress()?;
        let endpoint = endpoint.map(|endpoint| protected_endpoint_route(endpoint, egress));
        let desired = split_route_state(plan, endpoint.as_ref(), Some(egress))?;
        let routes = desired.routes;
        self.verify_routes_absent(&routes)?;
        self.state.policy_hash = desired.policy_hash;
        if let Err(error) = self
            .add_routes(&routes, &|| Ok(()))
            .and_then(|()| self.verify_owned_routes(&routes))
        {
            let _ = self.cleanup();
            return Err(error);
        }
        self.state.routes = std::mem::take(&mut self.state.pending_routes);
        if let Err(error) = self.persist() {
            let _ = self.cleanup();
            return Err(error);
        }
        Ok(())
    }

    pub(crate) fn verify_protected_endpoint(
        &self,
        protected_endpoint: Option<IpAddr>,
    ) -> Result<(), ServiceError> {
        let Some(endpoint) = protected_endpoint else {
            return Ok(());
        };
        let IpAddr::V4(endpoint) = endpoint else {
            return Err(stable_error("endpoint_route_unavailable"));
        };
        let destination = format!("{endpoint}/32");
        let Some((slot, expected)) = self.state.routes.iter().enumerate().find(|(_, route)| {
            route.destination == destination && route.metric == ENDPOINT_ROUTE_METRIC
        }) else {
            return Err(stable_error("endpoint_route_lost"));
        };
        if self.state.retired_routes.contains(&(slot as u16)) {
            return Err(stable_error("endpoint_route_lost"));
        }
        let expected_key = route_watch_key(expected)?;
        if self.route_deletions.receipts().deleted(expected_key) {
            // A read-only Status can be the last call before engine loss.
            // Keep the notification until the mutable owner also applies it.
            let mut observed = self.state.clone();
            let mut delivered = self.route_deletions.delivered_deletions();
            delivered.insert(expected_key);
            observed.record_route_deletions(&delivered);
            self.persist_state(&observed)?;
            return Err(stable_error("endpoint_route_lost"));
        }
        let selected = best_route(endpoint, |row| {
            self.local_delete_acks.observe(row);
        })?;
        if selected.interface_index != expected.interface_index
            || expected
                .interface_luid
                .is_some_and(|luid| luid != selected.interface_luid)
            || selected.gateway.to_string() != expected.gateway
        {
            return Err(stable_error("endpoint_route_lost"));
        }
        Ok(())
    }

    pub(super) fn refresh_live_split(
        &mut self,
        options: &DesktopTunnelOptions,
        protected_endpoint: Option<IpAddr>,
        owner: LiveRouteOwner,
        authorize: &impl Fn() -> Result<(), ServiceError>,
        rollback: LiveRouteRollback,
    ) -> Result<Option<OwnedRouteState>, ServiceError> {
        if matches!(rollback, LiveRouteRollback::VerifyPeer) && self.has_pending_live_refresh() {
            return Err(stable_error("desktop_live_split_unconfirmed"));
        }
        let retired = self.reconcile_live_routes(owner, authorize)?;
        self.rollback_retired.extend(retired);
        self.verify_protected_endpoint(protected_endpoint)?;
        let endpoint = self.state.routes.iter().find(|row| {
            row.metric == ENDPOINT_ROUTE_METRIC
                && protected_endpoint
                    .is_some_and(|endpoint| row.destination == format!("{endpoint}/32"))
        });
        let egress = (!options.excluded_ipv4_cidrs.is_empty())
            .then(|| self.discover_egress())
            .transpose()?;
        let plan = Ipv4RoutePlan::from_options(options)
            .map_err(|error| stable_error(error.stable_code()))?;
        let mut next = split_route_state(plan, endpoint, egress)?;
        next.live_owner = self.state.live_owner;
        // A pre-upgrade journal has no LUID. Keep its exact unchanged row;
        // a new create must never claim a route this plan did not write.
        for route in &mut next.routes {
            if let Some(previous) = self.state.routes.iter().find(|old| {
                old.interface_luid.is_none()
                    && old.destination == route.destination
                    && old.interface_index == route.interface_index
                    && old.gateway == route.gateway
                    && old.metric == route.metric
            }) {
                route.interface_luid = previous.interface_luid;
            }
        }
        let previous = self.state.clone();
        self.local_delete_acks.clear();
        let replaced = self.apply_live_routes(next, owner, authorize, rollback, false)?;
        Ok(replaced.then_some(previous))
    }

    /// Reverse a committed route projection after its enclosing operation failed.
    pub(super) fn replace_live_routes(
        &mut self,
        next: OwnedRouteState,
        owner: LiveRouteOwner,
        authorize: &impl Fn() -> Result<(), ServiceError>,
        rollback: LiveRouteRollback,
    ) -> Result<bool, ServiceError> {
        self.apply_live_routes(next, owner, authorize, rollback, true)
    }

    fn apply_live_routes(
        &mut self,
        next: OwnedRouteState,
        owner: LiveRouteOwner,
        authorize: &impl Fn() -> Result<(), ServiceError>,
        rollback: LiveRouteRollback,
        restore: bool,
    ) -> Result<bool, ServiceError> {
        if self.has_pending_live_refresh() {
            return Err(stable_error("desktop_live_split_unconfirmed"));
        }
        self.verify_retained_routes()?;
        let (add, remove) = route_changes(&self.state.routes, &next.routes);
        if restore {
            self.verify_restoration_acks(&add)?;
        }
        self.verify_routes_absent(&add)?;
        if add.is_empty() && remove.is_empty() && self.state.policy_hash == next.policy_hash {
            authorize()?;
            verify_selected_split_routes(&next.routes, &remove, owner, &self.local_delete_acks)?;
            return Ok(false);
        }
        self.state.live_refresh = Some(LiveRouteRefresh {
            owner,
            legacy_uncertain_adds: Vec::new(),
        });
        if let Err(error) = self.persist() {
            self.state.live_refresh = None;
            return Err(error);
        }

        let result = (|| {
            self.add_routes(&add, authorize)?;
            self.retire_routes(&remove, authorize, false)?;
            authorize()?;
            self.verify_owned_routes(&next.routes)?;
            self.verify_routes_absent(&remove)?;
            verify_selected_split_routes(&next.routes, &remove, owner, &self.local_delete_acks)?;
            authorize()?;
            let pending = std::mem::replace(&mut self.state, next);
            if let Err(error) = self.persist() {
                self.state = pending;
                return Err(error);
            }
            Ok(())
        })();
        if let Err(error) = result {
            return Err(rollback.after_failure(error, || {
                let retired = self.restore_live_routes(authorize)?;
                self.rollback_retired.extend(retired);
                Ok(())
            }));
        }
        Ok(true)
    }

    fn add_routes(
        &mut self,
        routes: &[OwnedRoute],
        authorize: &impl Fn() -> Result<(), ServiceError>,
    ) -> Result<(), ServiceError> {
        for batch in routes.chunks(LIVE_ADD_BATCH) {
            // The on-disk intent grants no delete authority if the process
            // exits before a native Create acknowledgement is recorded.
            self.state.uncertain_adds.extend_from_slice(batch);
            let persisted = self.persist();
            self.state.uncertain_adds.clear();
            persisted?;
            let created = (|| {
                for route in batch {
                    match self.create_owned_route(route, authorize)? {
                        NO_ERROR => self.state.pending_routes.push(route.clone()),
                        ERROR_OBJECT_ALREADY_EXISTS => return Err(stable_error("route_conflict")),
                        _ => {
                            self.state.uncertain_adds.push(route.clone());
                            return Err(stable_error("route_add_failed"));
                        }
                    }
                }
                Ok(())
            })();
            if let Err(error) = created {
                self.persist()?;
                return Err(error);
            }
        }
        if !routes.is_empty() {
            self.persist()?;
        }
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn live_routes_confirmed(&mut self, owner: LiveRouteOwner) -> bool {
        self.verify_live_projection(owner, &RetiredLiveRoutes::default())
            .is_ok()
    }

    pub(super) fn verify_live_projection(
        &mut self,
        owner: LiveRouteOwner,
        retired: &RetiredLiveRoutes,
    ) -> Result<(), ServiceError> {
        if self.has_pending_live_refresh() {
            return Err(stable_error("desktop_live_split_unconfirmed"));
        }
        let current: HashSet<_> = self.state.routes.iter().collect();
        let absent: Vec<_> = retired
            .0
            .iter()
            .filter(|route| !current.contains(route))
            .cloned()
            .collect();
        self.verify_retained_routes()?;
        self.verify_routes_absent(&absent)?;
        verify_selected_split_routes(&self.state.routes, &absent, owner, &self.local_delete_acks)
    }

    pub(super) fn retired_since(&self, previous: Option<&OwnedRouteState>) -> RetiredLiveRoutes {
        previous.map_or_else(RetiredLiveRoutes::default, |state| {
            RetiredLiveRoutes(
                route_changes(&state.routes, &self.state.routes)
                    .1
                    .into_iter()
                    .collect(),
            )
        })
    }

    pub(super) fn retiring_for(&self, next: &OwnedRouteState) -> RetiredLiveRoutes {
        RetiredLiveRoutes(
            route_changes(&self.state.routes, &next.routes)
                .1
                .into_iter()
                .collect(),
        )
    }

    pub(super) fn take_rollback_retired_routes(&mut self) -> RetiredLiveRoutes {
        std::mem::take(&mut self.rollback_retired)
    }

    pub(super) fn verify_retained_routes(&mut self) -> Result<(), ServiceError> {
        self.verify_owned_routes(&self.state.routes.clone())
    }

    fn verify_owned_routes(&mut self, routes: &[OwnedRoute]) -> Result<(), ServiceError> {
        let presence = self.observe_owned_routes(routes)?;
        if presence.iter().all(|&present| present) {
            Ok(())
        } else {
            Err(stable_error("route_conflict"))
        }
    }

    fn verify_restoration_acks<'a>(
        &self,
        routes: impl IntoIterator<Item = &'a OwnedRoute>,
    ) -> Result<(), ServiceError> {
        if routes
            .into_iter()
            .any(|route| !self.local_delete_acks.contains(route))
        {
            return Err(stable_error("desktop_live_split_unconfirmed"));
        }
        Ok(())
    }

    fn discover_egress(&self) -> Result<WindowsEgress, ServiceError> {
        discover_egress(|row| {
            self.local_delete_acks.observe(row);
        })
    }

    fn routes_presence(&self, routes: &[OwnedRoute]) -> Result<Vec<bool>, ServiceError> {
        routes_presence(routes, |row| {
            self.local_delete_acks.observe(row);
        })
    }

    fn verify_routes_absent(&self, routes: &[OwnedRoute]) -> Result<(), ServiceError> {
        if !routes.is_empty()
            && self
                .routes_presence(routes)?
                .into_iter()
                .any(|present| present)
        {
            return Err(stable_error("route_conflict"));
        }
        Ok(())
    }

    fn create_owned_route(
        &mut self,
        route: &OwnedRoute,
        authorize: &impl Fn() -> Result<(), ServiceError>,
    ) -> Result<u32, ServiceError> {
        let key = route_watch_key(route)?;
        // Watch before Create so a delete delivered before its return is kept.
        let tracked = self
            .route_deletions
            .track_for_create(key, DELETE_NOTIFICATION_WAIT)?;
        // The callback wait can outlast the original tunnel owner.
        let result = authorize().and_then(|()| create_route_native(route));
        if result.is_ok() {
            // Only a dispatched Create consumes this grant. A foreign row
            // or an unknown native outcome cannot authorize a second inverse.
            self.local_delete_acks.remove(route);
        }
        if tracked && !matches!(&result, Ok(NO_ERROR)) {
            self.route_deletions.receipts().forget(key);
        }
        result
    }

    fn record_route_deletions(&mut self) -> Vec<RouteNotificationKey> {
        let deleted = self.route_deletions.delivered_deletions();
        if !deleted.is_empty() {
            self.local_delete_acks.remove_deleted_keys(&deleted);
        }
        self.state.record_route_deletions(&deleted)
    }

    fn checkpoint_route_deletions(&mut self) -> Result<(), ServiceError> {
        let delivered = self.record_route_deletions();
        if !delivered.is_empty() {
            self.persist_route_observation(delivered)?;
        }
        Ok(())
    }

    fn persist_route_observation(
        &self,
        revoked: Vec<RouteNotificationKey>,
    ) -> Result<(), ServiceError> {
        self.persist()?;
        let mut receipts = self.route_deletions.receipts();
        for key in revoked {
            receipts.forget(key);
        }
        Ok(())
    }

    // Losing an exact row consumes its Create receipt, even if another
    // writer later restores every attribute. Fence the whole read on disk:
    // a crash before we checkpoint the result cannot revive those receipts.
    fn observe_owned_routes(&mut self, routes: &[OwnedRoute]) -> Result<Vec<bool>, ServiceError> {
        self.checkpoint_route_deletions()?;
        if routes.is_empty() {
            return Ok(Vec::new());
        }
        if !self.state.retiring_routes.is_empty() {
            return Err(stable_error("route_conflict"));
        }
        let indexed: HashMap<_, _> = self
            .state
            .indexed_routes()
            .map(|(slot, route)| (route, slot))
            .collect();
        if indexed.len() != self.state.routes.len() + self.state.pending_routes.len() {
            return Err(stable_error("route_state_invalid"));
        }
        let slots = routes
            .iter()
            .map(|route| {
                indexed
                    .get(route)
                    .copied()
                    .ok_or_else(|| stable_error("route_state_invalid"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let retired: HashSet<_> = self.state.retired_routes.iter().copied().collect();
        self.state
            .retiring_routes
            .extend(slots.iter().filter(|slot| !retired.contains(slot)));
        let fenced = !self.state.retiring_routes.is_empty();
        if fenced {
            let written = self.persist();
            self.state.retiring_routes.clear();
            written?;
        }
        let observed = self.routes_presence(routes);
        let delivered = self.record_route_deletions();
        let retired: HashSet<_> = self.state.retired_routes.iter().copied().collect();
        let mut conflict = false;
        if let Ok(presence) = &observed {
            for ((slot, route), &present) in slots.into_iter().zip(routes).zip(presence) {
                if retired.contains(&slot) {
                    conflict |= present;
                } else if !present {
                    self.local_delete_acks.remove(route);
                    self.state.retired_routes.push(slot);
                    self.route_deletions
                        .retirement_observed(route_watch_key(route)?);
                }
            }
        }
        // An unavailable table proves no loss. Persist all known outcomes
        // before reporting a conflict, including missing rows later in the batch.
        if fenced || !delivered.is_empty() {
            self.persist_route_observation(delivered)?;
        }
        if conflict {
            return Err(stable_error("route_conflict"));
        }
        observed
    }

    pub(super) fn live_owner(&self) -> Option<LiveRouteOwner> {
        self.state.live_owner
    }

    pub(super) fn has_pending_live_refresh(&self) -> bool {
        self.state.live_refresh.is_some()
            || !self.state.pending_routes.is_empty()
            || !self.state.uncertain_adds.is_empty()
            || !self.state.retired_routes.is_empty()
            || !self.state.retiring_routes.is_empty()
    }

    pub(super) fn bind_live_owner(&mut self, owner: LiveRouteOwner) -> Result<(), ServiceError> {
        if self.has_pending_live_refresh() {
            return Err(stable_error("desktop_live_split_unconfirmed"));
        }
        let previous = self.state.live_owner.replace(owner);
        if let Err(error) = self.persist() {
            self.state.live_owner = previous;
            return Err(error);
        }
        Ok(())
    }

    pub(super) fn reconcile_live_routes(
        &mut self,
        owner: LiveRouteOwner,
        authorize: &impl Fn() -> Result<(), ServiceError>,
    ) -> Result<RetiredLiveRoutes, ServiceError> {
        match &self.state.live_refresh {
            Some(refresh) if refresh.owner == owner => self.restore_live_routes(authorize),
            None if !self.has_pending_live_refresh() => Ok(RetiredLiveRoutes::default()),
            _ => Err(stable_error("desktop_live_split_unconfirmed")),
        }
    }

    fn restore_live_routes(
        &mut self,
        authorize: &impl Fn() -> Result<(), ServiceError>,
    ) -> Result<RetiredLiveRoutes, ServiceError> {
        let owner = self
            .state
            .live_refresh
            .as_ref()
            .ok_or_else(|| stable_error("desktop_live_split_unconfirmed"))?
            .owner;
        self.reconcile_interrupted_retirements()?;
        let pending = self.state.pending_routes.clone();
        self.retire_routes(&pending, authorize, false)?;
        self.restore_previous_routes(authorize)?;
        self.verify_retained_routes()?;
        self.verify_routes_absent(&pending)?;
        self.verify_no_uncertain_adds()?;
        authorize()?;
        verify_selected_split_routes(&self.state.routes, &pending, owner, &self.local_delete_acks)?;
        authorize()?;
        let rollback = self.state.clone();
        self.state.pending_routes.clear();
        self.state.uncertain_adds.clear();
        self.state.retired_routes.clear();
        self.state.live_refresh = None;
        if let Err(error) = self.persist() {
            self.state = rollback;
            return Err(error);
        }
        Ok(RetiredLiveRoutes(pending.into_iter().collect()))
    }

    fn reconcile_interrupted_retirements(&mut self) -> Result<(), ServiceError> {
        self.checkpoint_route_deletions()?;
        if self.state.retiring_routes.is_empty() {
            return Ok(());
        }
        // An interrupted operation grants no deletion authority. Either the
        // old route is gone, or the exact row could now belong to someone else.
        let routes = self
            .state
            .retiring_routes
            .iter()
            .map(|&slot| {
                self.state
                    .route_at(slot)
                    .cloned()
                    .ok_or_else(|| stable_error("route_state_invalid"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let presence = self.routes_presence(&routes)?;
        for ((slot, route), present) in std::mem::take(&mut self.state.retiring_routes)
            .into_iter()
            .zip(routes)
            .zip(presence)
        {
            if present {
                self.state.retiring_routes.push(slot);
            } else {
                self.state.retired_routes.push(slot);
                self.local_delete_acks.remove(&route);
                self.route_deletions
                    .retirement_observed(route_watch_key(&route)?);
            }
        }
        if self.state.retiring_routes.is_empty() {
            Ok(())
        } else {
            Err(stable_error("route_conflict"))
        }
    }

    fn retire_routes(
        &mut self,
        routes: &[OwnedRoute],
        authorize: &impl Fn() -> Result<(), ServiceError>,
        best_effort: bool,
    ) -> Result<(), ServiceError> {
        self.checkpoint_route_deletions()?;
        let retired = self
            .state
            .retired_routes
            .iter()
            .chain(&self.state.retiring_routes)
            .copied()
            .collect::<HashSet<_>>();
        let slots = self
            .state
            .indexed_routes()
            .map(|(slot, route)| (route, slot))
            .collect::<HashMap<_, _>>();
        if slots.len() != self.state.routes.len() + self.state.pending_routes.len() {
            return Err(stable_error("route_state_invalid"));
        }
        let remaining = routes
            .iter()
            .map(|route| {
                slots
                    .get(route)
                    .map(|&slot| (slot, route))
                    .ok_or_else(|| stable_error("route_state_invalid"))
            })
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .filter(|(slot, _)| !retired.contains(slot))
            .collect::<Vec<_>>();
        let mut first_error = None;
        for batch in remaining.chunks(LIVE_ADD_BATCH) {
            let start = self.state.retiring_routes.len();
            self.state
                .retiring_routes
                .extend(batch.iter().map(|(slot, _)| *slot));
            if let Err(error) = self.persist() {
                self.state.retiring_routes.truncate(start);
                return Err(error);
            }
            // The durable intent already excludes every row in the batch.
            // In memory, keep only rows actually dispatched without an ack.
            self.state.retiring_routes.truncate(start);
            for &(slot, route) in batch {
                if let Err(error) = authorize() {
                    self.persist()?;
                    return Err(error);
                }
                let error = match delete_route_native(
                    route,
                    |key| !self.route_deletions.receipts().deleted(key),
                    |row| {
                        self.local_delete_acks.observe(row);
                    },
                ) {
                    Ok(NativeRouteDelete::Removed(key)) => {
                        self.state.retired_routes.push(slot);
                        if !best_effort {
                            self.local_delete_acks.insert(route)?;
                        }
                        self.route_deletions.retirement_observed(key);
                        continue;
                    }
                    Ok(NativeRouteDelete::NoMatch(key)) => {
                        self.state.retired_routes.push(slot);
                        self.local_delete_acks.remove(route);
                        self.route_deletions.retirement_observed(key);
                        continue;
                    }
                    Err(error) => error,
                    Ok(NativeRouteDelete::Unconfirmed) => {
                        self.state.retiring_routes.push(slot);
                        stable_error("route_delete_failed")
                    }
                };
                if !best_effort {
                    self.persist()?;
                    return Err(error);
                }
                first_error.get_or_insert(error);
            }
        }
        // The next intent checkpoints the previous batch's completions. A
        // crash before that write still leaves the previous intent fenced.
        if !remaining.is_empty() {
            self.persist()?;
        }
        first_error.map_or(Ok(()), Err)
    }

    fn restore_previous_routes(
        &mut self,
        authorize: &impl Fn() -> Result<(), ServiceError>,
    ) -> Result<(), ServiceError> {
        if self.state.routes.is_empty() {
            return Ok(());
        }
        let presence = self.observe_owned_routes(&self.state.routes.clone())?;
        let mut missing = Vec::new();
        for (slot, (route, present)) in self.state.routes.iter().zip(presence).enumerate() {
            let slot = slot as u16;
            if !present {
                missing.push((slot, route.clone()));
            }
        }
        self.verify_restoration_acks(missing.iter().map(|(_, route)| route))?;
        for batch in missing.chunks(LIVE_ADD_BATCH) {
            let previous_retired = self.state.retired_routes.clone();
            let restoring = batch.iter().map(|(slot, _)| *slot).collect::<HashSet<_>>();
            self.state
                .retired_routes
                .retain(|route| !restoring.contains(route));
            self.state
                .retiring_routes
                .extend(batch.iter().map(|(slot, _)| *slot));
            if let Err(error) = self.persist() {
                self.state.retiring_routes.clear();
                self.state.retired_routes = previous_retired;
                return Err(error);
            }
            self.state.retiring_routes.clear();
            for (index, (slot, route)) in batch.iter().enumerate() {
                let restored = self.create_owned_route(route, authorize);
                match restored {
                    Ok(NO_ERROR) => continue,
                    Ok(ERROR_OBJECT_ALREADY_EXISTS) | Err(_) => {
                        self.state
                            .retired_routes
                            .extend(batch[index..].iter().map(|(slot, _)| *slot));
                    }
                    Ok(_) => {
                        self.state.retiring_routes.push(*slot);
                        self.state
                            .retired_routes
                            .extend(batch[index + 1..].iter().map(|(slot, _)| *slot));
                    }
                }
                self.persist()?;
                return Err(restored
                    .err()
                    .unwrap_or_else(|| stable_error("route_add_failed")));
            }
        }
        if !missing.is_empty() {
            self.persist()?;
        }
        Ok(())
    }

    fn verify_no_uncertain_adds(&self) -> Result<(), ServiceError> {
        self.verify_routes_absent(&self.state.uncertain_adds)
    }

    pub(crate) fn cleanup(&mut self) -> Result<(), ServiceError> {
        let uncertain_retirement = self.reconcile_interrupted_retirements().err();
        let routes = self
            .state
            .routes
            .iter()
            .chain(&self.state.pending_routes)
            .cloned()
            .collect::<Vec<_>>();
        self.retire_routes(&routes, &|| Ok(()), true)?;
        if let Some(error) = uncertain_retirement.or_else(|| self.verify_no_uncertain_adds().err())
        {
            self.persist()?;
            return Err(error);
        }
        remove_state(&self.state_path)?;
        self.state = OwnedRouteState {
            format_version: ROUTE_STATE_FORMAT,
            ..Default::default()
        };
        self.rollback_retired = RetiredLiveRoutes::default();
        self.local_delete_acks.clear();
        // A later Start has a fresh notification context. A completion from
        // this finished session cannot revoke its new route receipt.
        self.route_deletions = RouteDeleteWatch::start(&self.state);
        Ok(())
    }

    pub(crate) fn has_routes(&self) -> bool {
        !self.state.routes.is_empty()
            || !self.state.pending_routes.is_empty()
            || !self.state.uncertain_adds.is_empty()
            || self.state.live_refresh.is_some()
    }

    pub(crate) fn physical_network_fingerprint(&self) -> Result<String, ServiceError> {
        network_fingerprint(|row| {
            self.local_delete_acks.observe(row);
        })
    }

    fn persist(&self) -> Result<(), ServiceError> {
        self.persist_state(&self.state)
    }

    fn persist_state(&self, state: &OwnedRouteState) -> Result<(), ServiceError> {
        if !state.valid_capacity() {
            return Err(stable_error("route_state_too_large"));
        }
        let bytes =
            serde_json::to_vec(state).map_err(|_| stable_error("route_state_serialize_failed"))?;
        if bytes.len() as u64 > MAX_STATE_SIZE {
            return Err(stable_error("route_state_too_large"));
        }
        let temporary = self.state_path.with_extension("json.new");
        match fs::remove_file(&temporary) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(stable_error("route_state_write_failed")),
        }
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&temporary)
            .map_err(|_| stable_error("route_state_write_failed"))?;
        file.write_all(&bytes)
            .and_then(|_| file.sync_all())
            .map_err(|_| stable_error("route_state_write_failed"))?;
        let flags: MOVE_FILE_FLAGS = MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH;
        let activated = unsafe {
            MoveFileExW(
                wide(&temporary).as_ptr(),
                wide(&self.state_path).as_ptr(),
                flags,
            )
        };
        if activated == 0 {
            let _ = fs::remove_file(temporary);
            Err(stable_error("route_state_activate_failed"))
        } else {
            Ok(())
        }
    }
}

impl OwnedRouteState {
    fn record_route_deletions(
        &mut self,
        deleted: &HashSet<RouteNotificationKey>,
    ) -> Vec<RouteNotificationKey> {
        if deleted.is_empty() {
            return Vec::new();
        }
        let delivered: Vec<_> = self
            .indexed_routes()
            .filter_map(|(slot, route)| {
                let key = route_watch_key(route).ok()?;
                deleted.contains(&key).then_some((slot, key))
            })
            .collect();
        let revoked: HashSet<_> = delivered.iter().map(|&(slot, _)| slot).collect();
        self.retiring_routes.retain(|slot| !revoked.contains(slot));
        let mut retired: HashSet<_> = self.retired_routes.iter().copied().collect();
        self.retired_routes.extend(
            delivered
                .iter()
                .map(|&(slot, _)| slot)
                .filter(|&slot| retired.insert(slot)),
        );
        delivered.into_iter().map(|(_, key)| key).collect()
    }

    fn indexed_routes(&self) -> impl Iterator<Item = (u16, &OwnedRoute)> {
        self.routes
            .iter()
            .enumerate()
            .map(|(index, route)| (index as u16, route))
            .chain(
                self.pending_routes
                    .iter()
                    .enumerate()
                    .map(|(index, route)| (PENDING_ROUTE_OFFSET + index as u16, route)),
            )
    }

    fn route_at(&self, slot: u16) -> Option<&OwnedRoute> {
        if let Some(index) = slot.checked_sub(PENDING_ROUTE_OFFSET) {
            self.pending_routes.get(usize::from(index))
        } else {
            self.routes.get(usize::from(slot))
        }
    }

    fn valid_capacity(&self) -> bool {
        self.routes.len() <= MAX_ROUTES
            && self.pending_routes.len() + self.uncertain_adds.len() <= MAX_ROUTES
            && self
                .retiring_routes
                .iter()
                .chain(&self.retired_routes)
                .all(|&slot| self.route_at(slot).is_some())
            && self
                .retiring_routes
                .iter()
                .chain(&self.retired_routes)
                .collect::<HashSet<_>>()
                .len()
                == self.retiring_routes.len() + self.retired_routes.len()
            && self.live_refresh.as_ref().map_or_else(
                || {
                    self.routes.len() + self.pending_routes.len() + self.uncertain_adds.len()
                        <= MAX_ROUTES
                },
                |refresh| {
                    refresh.legacy_uncertain_adds.len() <= LIVE_ADD_BATCH
                        && (self.format_version == 1 || refresh.legacy_uncertain_adds.is_empty())
                },
            )
    }
}

fn split_route_state(
    plan: Ipv4RoutePlan,
    endpoint: Option<&OwnedRoute>,
    egress: Option<WindowsEgress>,
) -> Result<OwnedRouteState, ServiceError> {
    let mut routes = Vec::new();
    for network in plan.excluded_networks {
        let egress = egress.ok_or_else(|| stable_error("physical_egress_unavailable"))?;
        // The native tunnel covers a Windows default with two /1s.
        // A broad direct scope must still beat those entries by prefix length.
        let networks = if network.prefix_len() < 2 {
            network
                .subnets(2)
                .map_err(|_| ServiceError::InvalidRequest)?
                .collect()
        } else {
            vec![network]
        };
        for network in networks {
            let destination = network.to_string();
            if endpoint.is_some_and(|endpoint| endpoint.destination == destination) {
                continue;
            }
            routes.push(OwnedRoute {
                destination,
                interface_index: egress.interface_index,
                interface_luid: egress.luid(),
                gateway: egress.gateway.to_string(),
                metric: ROUTE_METRIC,
            });
        }
    }
    routes.extend(endpoint.cloned());
    if routes.len() > MAX_ROUTES {
        return Err(stable_error("route_plan_too_large"));
    }
    Ok(OwnedRouteState {
        format_version: ROUTE_STATE_FORMAT,
        policy_hash: plan.policy_hash,
        routes,
        ..Default::default()
    })
}

fn route_changes(
    previous: &[OwnedRoute],
    next: &[OwnedRoute],
) -> (Vec<OwnedRoute>, Vec<OwnedRoute>) {
    let previous_set: HashSet<_> = previous.iter().collect();
    let next_set: HashSet<_> = next.iter().collect();
    let add = next
        .iter()
        .filter(|route| !previous_set.contains(route))
        .cloned()
        .collect();
    let remove = previous
        .iter()
        .filter(|route| !next_set.contains(route))
        .cloned()
        .collect();
    (add, remove)
}

#[cfg(test)]
fn verify_routes(routes: &[OwnedRoute], expected: bool) -> Result<(), ServiceError> {
    if !routes.is_empty()
        && routes_presence(routes, |_| {})?
            .into_iter()
            .any(|present| present != expected)
    {
        return Err(stable_error("route_conflict"));
    }
    Ok(())
}

fn verify_selected_split_routes(
    direct: &[OwnedRoute],
    removed: &[OwnedRoute],
    owner: LiveRouteOwner,
    local_delete_acks: &LocalDeleteAcks,
) -> Result<(), ServiceError> {
    if direct.is_empty() && removed.is_empty() {
        return Ok(());
    }
    let indexed = |routes: &[OwnedRoute]| {
        routes
            .iter()
            .map(|route| {
                let prefix = route
                    .destination
                    .parse::<Ipv4Net>()
                    .map_err(|_| stable_error("route_conflict"))?;
                Ok((prefix, route.clone()))
            })
            .collect::<Result<BTreeMap<_, _>, ServiceError>>()
    };
    let direct = indexed(direct)?;
    let retired = indexed(removed)?;
    let prefixes = projection_route_prefixes(local_delete_acks)?;
    for destination in split_route_probes(
        prefixes
            .into_iter()
            .chain(direct.keys().chain(retired.keys()).copied()),
    ) {
        let host = Ipv4Net::new(destination, 32).expect("fixed host prefix");
        let mut ancestors = std::iter::successors(Some(host), Ipv4Net::supernet);
        let expected = ancestors.clone().find_map(|network| direct.get(&network));
        if expected.is_none() && !ancestors.any(|network| retired.contains_key(&network)) {
            continue;
        }
        let mut replacement = false;
        let (selected, _) = best_route_row(destination, |row| {
            replacement = local_delete_acks.observe(row);
        })?;
        if replacement {
            return Err(stable_error("route_conflict"));
        }
        let luid = unsafe { selected.InterfaceLuid.Value };
        let gateway = ipv4_from_sockaddr(&selected.NextHop);
        let expected_path = match expected {
            Some(route) => {
                route.interface_index == selected.InterfaceIndex
                    && route.interface_luid.is_none_or(|expected| expected == luid)
                    && gateway.is_some_and(|gateway| gateway.to_string() == route.gateway)
            }
            None => (owner.index, owner.luid) == (selected.InterfaceIndex, luid),
        };
        // Windows delivers its own addresses locally and keeps physically
        // connected subnets direct even when they overlap an exclusion.
        let local = selected.Protocol == MIB_IPPROTO_LOCAL
            && (selected.Loopback
                || (gateway == Some(Ipv4Addr::UNSPECIFIED)
                    && physical_interface_metric(&selected).is_some()));
        if !expected_path && !local {
            return Err(stable_error("route_conflict"));
        }
    }
    Ok(())
}

fn projection_route_prefixes(
    local_delete_acks: &LocalDeleteAcks,
) -> Result<Vec<Ipv4Net>, ServiceError> {
    let mut replacement = false;
    let prefixes = super::member_physical::ipv4_route_prefixes(|row| {
        replacement |= local_delete_acks.observe(row);
    })
    .map_err(|_| stable_error("route_table_unavailable"))?;
    if replacement {
        return Err(stable_error("route_conflict"));
    }
    Ok(prefixes)
}

fn split_route_probes(prefixes: impl IntoIterator<Item = Ipv4Net>) -> BTreeSet<Ipv4Addr> {
    // Longest-prefix and metric selection can change at either boundary of a
    // route. Check each resulting interval, including narrower foreign rows.
    // Address zero and the non-unicast / loopback ranges never need a probe.
    prefixes
        .into_iter()
        .flat_map(|network| {
            let start = u32::from(network.network()).max(1);
            let end = u32::from(network.broadcast()).checked_add(1);
            [Some(start), end].into_iter().flatten().map(Ipv4Addr::from)
        })
        .filter(|address| address.octets()[0] < 224 && !address.is_loopback())
        .collect()
}

fn protected_endpoint_route(endpoint: Ipv4Addr, egress: WindowsEgress) -> OwnedRoute {
    OwnedRoute {
        destination: format!("{endpoint}/32"),
        interface_index: egress.interface_index,
        interface_luid: egress.luid(),
        gateway: egress.gateway.to_string(),
        metric: ENDPOINT_ROUTE_METRIC,
    }
}

pub(crate) fn local_probe_network() -> Option<String> {
    network_fingerprint(|_| {}).ok()
}

fn network_fingerprint(
    mut observe: impl FnMut(&MIB_IPFORWARD_ROW2),
) -> Result<String, ServiceError> {
    let egress = discover_egress(&mut observe)?;
    let mut networks = local_networks(egress.interface_index, observe)?;
    routes_dedup(&mut networks);
    let networks = networks
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",");
    let material = format!(
        "windows\0{}\0{}\0{}\0{}",
        egress.interface_index,
        egress.gateway,
        egress
            .source
            .map(|value| value.to_string())
            .unwrap_or_default(),
        networks
    );
    let digest = Sha256::digest(material.as_bytes());
    Ok(digest.iter().map(|byte| format!("{byte:02x}")).collect())
}

fn discover_egress(
    mut observe: impl FnMut(&MIB_IPFORWARD_ROW2),
) -> Result<WindowsEgress, ServiceError> {
    let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    if unsafe { GetIpForwardTable2(AF_INET, &mut table) } != NO_ERROR || table.is_null() {
        return Err(stable_error("physical_egress_unavailable"));
    }
    let routes = unsafe {
        std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize)
    };
    for row in routes {
        observe(row);
    }
    let selected = routes
        .iter()
        .filter(|route| route.DestinationPrefix.PrefixLength == 0)
        .filter_map(|route| {
            let interface_metric = physical_interface_metric(route)?;
            egress_candidate(
                route,
                interface_metric,
                source_for_interface(route.InterfaceIndex, &mut observe),
            )
        })
        .min_by_key(|(metric, interface_index, _)| (*metric, *interface_index))
        .map(|(_, _, egress)| egress);
    unsafe { FreeMibTable(table.cast()) };
    selected.ok_or_else(|| stable_error("physical_egress_unavailable"))
}

fn egress_candidate(
    route: &MIB_IPFORWARD_ROW2,
    interface_metric: u32,
    source: Option<Ipv4Addr>,
) -> Option<(u32, u32, WindowsEgress)> {
    let gateway = ipv4_from_sockaddr(&route.NextHop)?;
    Some((
        route.Metric.saturating_add(interface_metric),
        route.InterfaceIndex,
        WindowsEgress {
            interface_index: route.InterfaceIndex,
            interface_luid: unsafe { route.InterfaceLuid.Value },
            gateway,
            source,
        },
    ))
}

fn best_route(
    destination: Ipv4Addr,
    observe: impl FnMut(&MIB_IPFORWARD_ROW2),
) -> Result<WindowsEgress, ServiceError> {
    let (route, source) = best_route_row(destination, observe)?;
    let gateway = ipv4_from_sockaddr(&route.NextHop)
        .ok_or_else(|| stable_error("endpoint_route_unavailable"))?;
    Ok(WindowsEgress {
        interface_index: route.InterfaceIndex,
        interface_luid: unsafe { route.InterfaceLuid.Value },
        gateway,
        source: ipv4_from_sockaddr(&source),
    })
}

fn best_route_row(
    destination: Ipv4Addr,
    mut observe: impl FnMut(&MIB_IPFORWARD_ROW2),
) -> Result<(MIB_IPFORWARD_ROW2, SOCKADDR_INET), ServiceError> {
    // GetBestRoute2 requires an interface. Select the IPv4 winner across all
    // interfaces first, then recover its modern row and LUID on that interface.
    let mut best = MIB_IPFORWARDROW::default();
    if unsafe { GetBestRoute(u32::from_ne_bytes(destination.octets()), 0, &mut best) } != NO_ERROR
        || best.dwForwardIfIndex == 0
    {
        return Err(stable_error("endpoint_route_unavailable"));
    }
    let destination = sockaddr(destination);
    let mut route = MIB_IPFORWARD_ROW2::default();
    let mut source = SOCKADDR_INET::default();
    let result = unsafe {
        GetBestRoute2(
            std::ptr::null(),
            best.dwForwardIfIndex,
            std::ptr::null(),
            &destination,
            0,
            &mut route,
            &mut source,
        )
    };
    if result == NO_ERROR {
        observe(&route);
    }
    if result != NO_ERROR
        || route.InterfaceIndex != best.dwForwardIfIndex
        || ipv4_from_sockaddr(&route.DestinationPrefix.Prefix)
            != Some(Ipv4Addr::from(best.dwForwardDest.to_ne_bytes()))
        || ipv4_from_sockaddr(&route.NextHop)
            != Some(Ipv4Addr::from(best.dwForwardNextHop.to_ne_bytes()))
        || u32::from(Ipv4Addr::from(best.dwForwardMask.to_ne_bytes())).count_ones()
            != u32::from(route.DestinationPrefix.PrefixLength)
    {
        return Err(stable_error("endpoint_route_unavailable"));
    }
    Ok((route, source))
}

fn physical_interface_metric(route: &MIB_IPFORWARD_ROW2) -> Option<u32> {
    let mut interface = MIB_IF_ROW2 {
        InterfaceLuid: route.InterfaceLuid,
        InterfaceIndex: route.InterfaceIndex,
        ..MIB_IF_ROW2::default()
    };
    if (unsafe { GetIfEntry2(&mut interface) }) != NO_ERROR
        || interface.OperStatus != NET_IF_OPER_STATUS_UP
        || interface.TunnelType != TUNNEL_TYPE_NONE
        || !matches!(
            interface.Type,
            IF_TYPE_ETHERNET_CSMACD
                | IF_TYPE_IEEE80211
                | IF_TYPE_PPP
                | IF_TYPE_WWANPP
                | IF_TYPE_WWANPP2
        )
    {
        return None;
    }
    let mut ip_interface = MIB_IPINTERFACE_ROW {
        Family: AF_INET,
        InterfaceLuid: route.InterfaceLuid,
        InterfaceIndex: route.InterfaceIndex,
        ..MIB_IPINTERFACE_ROW::default()
    };
    if unsafe { GetIpInterfaceEntry(&mut ip_interface) } != NO_ERROR {
        return None;
    }
    Some(ip_interface.Metric)
}

fn source_for_interface(
    interface_index: u32,
    observe: &mut impl FnMut(&MIB_IPFORWARD_ROW2),
) -> Option<Ipv4Addr> {
    let destination = sockaddr(Ipv4Addr::new(1, 1, 1, 1));
    let mut route = MIB_IPFORWARD_ROW2::default();
    let mut source = SOCKADDR_INET::default();
    let result = unsafe {
        GetBestRoute2(
            std::ptr::null(),
            interface_index,
            std::ptr::null(),
            &destination,
            0,
            &mut route,
            &mut source,
        )
    };
    if result != NO_ERROR {
        return None;
    }
    observe(&route);
    ipv4_from_sockaddr(&source)
}

fn local_networks(
    interface_index: u32,
    mut observe: impl FnMut(&MIB_IPFORWARD_ROW2),
) -> Result<Vec<Ipv4Net>, ServiceError> {
    let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    let result = unsafe { GetIpForwardTable2(AF_INET, &mut table) };
    if result != NO_ERROR || table.is_null() {
        return Err(stable_error("local_networks_unavailable"));
    }
    let routes = unsafe {
        std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize)
    };
    for row in routes {
        observe(row);
    }
    let mut networks = routes
        .iter()
        .filter(|route| route.InterfaceIndex == interface_index)
        .filter(|route| ipv4_from_sockaddr(&route.NextHop) == Some(Ipv4Addr::UNSPECIFIED))
        .filter_map(|route| {
            let address = ipv4_from_sockaddr(&route.DestinationPrefix.Prefix)?;
            let prefix = route.DestinationPrefix.PrefixLength;
            if prefix == 0 || prefix == 32 {
                return None;
            }
            let network = Ipv4Net::new(address, prefix).ok()?;
            let address = network.network();
            (!address.is_loopback() && !address.is_link_local() && !address.is_multicast())
                .then_some(network)
        })
        .collect::<Vec<_>>();
    unsafe { FreeMibTable(table.cast()) };
    routes_dedup(&mut networks);
    Ok(networks)
}

#[cfg(test)]
fn create_route(route: &OwnedRoute) -> Result<(), ServiceError> {
    if create_route_native(route)? == NO_ERROR {
        Ok(())
    } else {
        Err(stable_error("route_add_failed"))
    }
}

fn create_route_native(route: &OwnedRoute) -> Result<u32, ServiceError> {
    let row = route_row(route)?;
    if let Some(luid) = route.interface_luid {
        let mut current = MIB_IF_ROW2 {
            InterfaceLuid: row.InterfaceLuid,
            ..Default::default()
        };
        if unsafe { GetIfEntry2(&mut current) } != NO_ERROR
            || current.InterfaceIndex != route.interface_index
            || unsafe { current.InterfaceLuid.Value } != luid
            || current.OperStatus != NET_IF_OPER_STATUS_UP
        {
            return Err(stable_error("physical_egress_unavailable"));
        }
    }
    Ok(unsafe { CreateIpForwardEntry2(&row) })
}

fn routes_presence(
    routes: &[OwnedRoute],
    mut observe: impl FnMut(&MIB_IPFORWARD_ROW2),
) -> Result<Vec<bool>, ServiceError> {
    let expected = routes
        .iter()
        .map(route_row)
        .collect::<Result<Vec<_>, _>>()?;
    let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    if unsafe { GetIpForwardTable2(AF_INET, &mut table) } != NO_ERROR || table.is_null() {
        return Err(stable_error("route_table_unavailable"));
    }
    let routes = unsafe {
        std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize)
    };
    for row in routes {
        observe(row);
    }
    let presence = expected
        .iter()
        .map(|expected| {
            routes
                .iter()
                .any(|candidate| route_rows_match(candidate, expected))
        })
        .collect();
    unsafe { FreeMibTable(table.cast()) };
    Ok(presence)
}

fn route_rows_match(candidate: &MIB_IPFORWARD_ROW2, expected: &MIB_IPFORWARD_ROW2) -> bool {
    let expected_luid = unsafe { expected.InterfaceLuid.Value };
    candidate.InterfaceIndex == expected.InterfaceIndex
        && (expected_luid == 0 || unsafe { candidate.InterfaceLuid.Value } == expected_luid)
        && candidate.DestinationPrefix.PrefixLength == expected.DestinationPrefix.PrefixLength
        && ipv4_from_sockaddr(&candidate.DestinationPrefix.Prefix)
            == ipv4_from_sockaddr(&expected.DestinationPrefix.Prefix)
        && ipv4_from_sockaddr(&candidate.NextHop) == ipv4_from_sockaddr(&expected.NextHop)
        && candidate.Metric == expected.Metric
        && candidate.Protocol == expected.Protocol
        && candidate.SitePrefixLength == expected.SitePrefixLength
        && candidate.ValidLifetime == expected.ValidLifetime
        && candidate.PreferredLifetime == expected.PreferredLifetime
        && candidate.Loopback == expected.Loopback
        && candidate.AutoconfigureAddress == expected.AutoconfigureAddress
        && candidate.Publish == expected.Publish
        && candidate.Immortal == expected.Immortal
        && candidate.Origin == expected.Origin
}

fn route_watch_key(route: &OwnedRoute) -> Result<RouteNotificationKey, ServiceError> {
    RouteNotificationKey::from_row(&route_row(route)?)
        .ok_or_else(|| stable_error("route_state_invalid"))
}

enum NativeRouteDelete {
    Removed(RouteNotificationKey),
    NoMatch(RouteNotificationKey),
    Unconfirmed,
}

fn delete_route_native(
    route: &OwnedRoute,
    authorize_key: impl FnOnce(RouteNotificationKey) -> bool,
    observe: impl FnOnce(&MIB_IPFORWARD_ROW2),
) -> Result<NativeRouteDelete, ServiceError> {
    let row = route_row(route)?;
    let key =
        RouteNotificationKey::from_row(&row).ok_or_else(|| stable_error("route_state_invalid"))?;
    let mut current = row;
    let result = unsafe { GetIpForwardEntry2(&mut current) };
    if result == NO_ERROR {
        observe(&current);
    }
    match result {
        ERROR_FILE_NOT_FOUND | ERROR_NOT_FOUND => return Ok(NativeRouteDelete::NoMatch(key)),
        NO_ERROR if !route_rows_match(&current, &row) => {
            return Ok(NativeRouteDelete::NoMatch(key))
        }
        NO_ERROR => (),
        _ => return Err(stable_error("route_table_unavailable")),
    }
    if !authorize_key(key) {
        return Ok(NativeRouteDelete::NoMatch(key));
    }
    Ok(match unsafe { DeleteIpForwardEntry2(&row) } {
        NO_ERROR => NativeRouteDelete::Removed(key),
        ERROR_FILE_NOT_FOUND | ERROR_NOT_FOUND => NativeRouteDelete::NoMatch(key),
        _ => NativeRouteDelete::Unconfirmed,
    })
}

#[cfg(test)]
fn delete_route(route: &OwnedRoute) -> Result<(), ServiceError> {
    match delete_route_native(route, |_| true, |_| {})? {
        NativeRouteDelete::Removed(_) | NativeRouteDelete::NoMatch(_) => Ok(()),
        NativeRouteDelete::Unconfirmed => Err(stable_error("route_delete_failed")),
    }
}

fn route_row(route: &OwnedRoute) -> Result<MIB_IPFORWARD_ROW2, ServiceError> {
    let network = route
        .destination
        .parse::<Ipv4Net>()
        .map_err(|_| stable_error("route_state_invalid"))?;
    if network.to_string() != route.destination {
        return Err(stable_error("route_state_invalid"));
    }
    let gateway = route
        .gateway
        .parse::<Ipv4Addr>()
        .map_err(|_| stable_error("route_state_invalid"))?;
    // IP Helper readback canonicalizes the legacy default-initialized
    // IPv4 row. Use that shape explicitly: the native initializer writes
    // 0xff sentinels even into fields windows-sys represents as Rust bools.
    let mut row = MIB_IPFORWARD_ROW2 {
        InterfaceIndex: route.interface_index,
        DestinationPrefix: IP_ADDRESS_PREFIX {
            Prefix: sockaddr(network.network()),
            PrefixLength: network.prefix_len(),
        },
        NextHop: sockaddr(gateway),
        Metric: route.metric,
        Protocol: MIB_IPPROTO_NETMGMT,
        ValidLifetime: u32::MAX,
        PreferredLifetime: u32::MAX,
        AutoconfigureAddress: true,
        Origin: NlroManual,
        ..MIB_IPFORWARD_ROW2::default()
    };
    row.InterfaceLuid.Value = route.interface_luid.unwrap_or_default();
    Ok(row)
}

fn sockaddr(address: Ipv4Addr) -> SOCKADDR_INET {
    SOCKADDR_INET {
        Ipv4: SOCKADDR_IN {
            sin_family: AF_INET,
            sin_port: 0,
            sin_addr: IN_ADDR {
                S_un: IN_ADDR_0 {
                    S_addr: u32::from_ne_bytes(address.octets()),
                },
            },
            sin_zero: [0; 8],
        },
    }
}

fn ipv4_from_sockaddr(address: &SOCKADDR_INET) -> Option<Ipv4Addr> {
    let ipv4 = unsafe { address.Ipv4 };
    if ipv4.sin_family != AF_INET {
        return None;
    }
    Some(Ipv4Addr::from(unsafe {
        ipv4.sin_addr.S_un.S_addr.to_ne_bytes()
    }))
}

fn routes_dedup(networks: &mut Vec<Ipv4Net>) {
    networks.sort_unstable();
    networks.dedup();
}

fn load_state(path: &Path) -> Result<OwnedRouteState, ServiceError> {
    if !path.exists() {
        return Ok(OwnedRouteState {
            format_version: ROUTE_STATE_FORMAT,
            ..OwnedRouteState::default()
        });
    }
    let metadata =
        fs::symlink_metadata(path).map_err(|_| stable_error("route_state_read_failed"))?;
    if !metadata.file_type().is_file() || metadata.len() > MAX_STATE_SIZE {
        return Err(stable_error("route_state_invalid"));
    }
    let bytes = fs::read(path).map_err(|_| stable_error("route_state_read_failed"))?;
    let mut state: OwnedRouteState =
        serde_json::from_slice(&bytes).map_err(|_| stable_error("route_state_invalid"))?;
    if !matches!(state.format_version, 1 | ROUTE_STATE_FORMAT)
        || state
            .live_refresh
            .as_ref()
            .is_some_and(|refresh| !refresh.owner.valid())
        || state.live_owner.is_some_and(|owner| !owner.valid())
        || !state.valid_capacity()
    {
        return Err(stable_error("route_state_invalid"));
    }
    if state.format_version == 1 {
        if let Some(refresh) = &mut state.live_refresh {
            state.uncertain_adds = std::mem::take(&mut refresh.legacy_uncertain_adds);
            // An interrupted v1 refresh cannot say which acknowledged rows it
            // already removed. A matching row is no longer sufficient authority.
            state.retiring_routes = state.indexed_routes().map(|(slot, _)| slot).collect();
            state.retired_routes.clear();
        } else {
            // v1 ordinary Start put the entire route plan in the pending
            // array before the first Create. None of those rows carries a receipt.
            state.uncertain_adds = std::mem::take(&mut state.pending_routes);
        }
        if !state.valid_capacity() {
            return Err(stable_error("route_state_invalid"));
        }
    }
    // Older engines must refuse this journal once writes use retirement
    // receipts. They cannot infer deletion authority from the old arrays.
    state.format_version = ROUTE_STATE_FORMAT;
    Ok(state)
}

fn remove_state(path: &Path) -> Result<(), ServiceError> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(stable_error("route_state_remove_failed")),
    }
}

fn stable_error(code: &str) -> ServiceError {
    ServiceError::Backend(code.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inverse_requires_an_exact_live_delete_ack_before_restore() {
        let directory = tempfile::tempdir().unwrap();
        let route = OwnedRoute {
            destination: "203.0.113.7/32".into(),
            interface_index: 18,
            interface_luid: Some(81),
            gateway: "192.0.2.1".into(),
            metric: ENDPOINT_ROUTE_METRIC,
        };
        let mut manager = WindowsRouteManager {
            state_path: directory.path().join(ROUTE_STATE_FILE),
            state: OwnedRouteState {
                format_version: ROUTE_STATE_FORMAT,
                ..OwnedRouteState::default()
            },
            rollback_retired: RetiredLiveRoutes::default(),
            route_deletions: RouteDeleteWatch::unregistered(),
            local_delete_acks: LocalDeleteAcks::default(),
        };
        let previous = OwnedRouteState {
            routes: vec![route.clone()],
            ..manager.state.clone()
        };
        let owner = LiveRouteOwner {
            process_id: 1,
            process_created: 1,
            luid: 81,
            index: 18,
        };
        assert!(manager
            .replace_live_routes(
                previous,
                owner,
                &|| panic!("inverse must refuse before creating"),
                LiveRouteRollback::VerifyPeer
            )
            .is_err());

        manager.local_delete_acks.insert(&route).unwrap();
        assert!(manager.verify_restoration_acks([&route]).is_ok());
        let foreign_key = OwnedRoute {
            interface_luid: Some(82),
            ..route.clone()
        };
        assert!(manager
            .verify_restoration_acks([&route, &foreign_key])
            .is_err());
        assert!(manager.verify_restoration_acks([&route]).is_ok());
    }

    #[test]
    fn own_delete_notification_drains_before_reusing_a_route_receipt() {
        let endpoint = RouteNotificationKey {
            index: 18,
            luid: 81,
            prefix: Ipv4Addr::new(192, 0, 2, 253),
            length: 32,
            gateway: Ipv4Addr::new(192, 0, 2, 1),
        };
        let unrelated = RouteNotificationKey {
            prefix: Ipv4Addr::new(192, 0, 2, 7),
            ..endpoint
        };
        let watch = RouteDeleteWatch::unregistered();
        assert!(watch.track(endpoint));
        assert!(watch.track(unrelated));
        watch.receipts().retirement_observed(endpoint, true);
        watch.receipts().notify_delete(unrelated);
        assert!(watch
            .track_for_create(endpoint, std::time::Duration::ZERO)
            .is_err());
        assert!(watch.receipts().deleted(unrelated));

        watch.receipts().notify_delete(endpoint);
        assert!(watch
            .track_for_create(endpoint, std::time::Duration::ZERO)
            .unwrap());
        assert!(!watch.receipts().deleted(endpoint));
        watch.receipts().notify_delete(endpoint);
        assert!(watch.receipts().deleted(endpoint));

        // A notification arriving inside the Delete call also completes it.
        watch.receipts().retirement_observed(endpoint, true);
        assert!(watch
            .track_for_create(endpoint, std::time::Duration::ZERO)
            .unwrap());
        // A missing Windows notification registration creates no wait.
        watch.receipts().retirement_observed(endpoint, false);
        assert!(watch
            .track_for_create(endpoint, std::time::Duration::ZERO)
            .unwrap());
    }

    #[test]
    fn observed_loss_waits_before_even_a_deliberate_same_key_create() {
        let route = RouteNotificationKey {
            index: 18,
            luid: 81,
            prefix: Ipv4Addr::new(192, 0, 2, 253),
            length: 32,
            gateway: Ipv4Addr::new(192, 0, 2, 1),
        };
        let watch = RouteDeleteWatch::unregistered();
        assert!(watch.track(route));
        watch.receipts().retirement_observed(route, true);
        assert!(watch.track_for_create(route, Duration::ZERO).is_err());
        watch.receipts().notify_delete(route);
        assert!(watch.track_for_create(route, Duration::ZERO).unwrap());
        assert!(!watch.receipts().deleted(route));
    }

    #[test]
    fn delivered_endpoint_deletion_retires_the_receipt_before_repeat_stop() {
        let directory = tempfile::tempdir().unwrap();
        let state_path = directory.path().join(ROUTE_STATE_FILE);
        let endpoint = OwnedRoute {
            destination: "203.0.113.7/32".into(),
            interface_index: 18,
            interface_luid: Some(81),
            gateway: "192.0.2.1".into(),
            metric: ENDPOINT_ROUTE_METRIC,
        };
        let key = RouteNotificationKey::from_row(&route_row(&endpoint).unwrap()).unwrap();
        let watch = RouteDeleteWatch::unregistered();
        watch.track(key);
        let mut manager = WindowsRouteManager {
            state_path,
            state: OwnedRouteState {
                format_version: ROUTE_STATE_FORMAT,
                routes: vec![endpoint],
                ..OwnedRouteState::default()
            },
            rollback_retired: RetiredLiveRoutes::default(),
            route_deletions: watch,
            local_delete_acks: LocalDeleteAcks::default(),
        };
        manager.persist().unwrap();
        manager
            .route_deletions
            .receipts()
            .notify_delete(RouteNotificationKey { luid: 82, ..key });
        manager.checkpoint_route_deletions().unwrap();
        assert!(manager.state.retired_routes.is_empty());

        manager.route_deletions.receipts().notify_delete(key);
        assert!(manager
            .verify_protected_endpoint(Some(IpAddr::V4(key.prefix)))
            .is_err());
        // Model a cold reopen before Status can dispatch Stop.
        manager.state = load_state(&manager.state_path).unwrap();
        assert_eq!(manager.state.retired_routes, [0]);
        // The modeled endpoint never belongs to this process after its delete.
        // Stop and repeat Stop therefore finish without a native route write.
        manager.cleanup().unwrap();
        manager.cleanup().unwrap();
    }

    #[test]
    fn failed_guarded_refresh_leaves_pending_routes_for_verified_rollback() {
        let pending = std::cell::Cell::new(true);
        let restore = || {
            pending.set(false);
            Ok(())
        };

        let error =
            LiveRouteRollback::for_killswitch(true).after_failure("refresh failed", restore);
        assert_eq!(error, "refresh failed");
        assert!(pending.get());

        let error =
            LiveRouteRollback::for_killswitch(false).after_failure("refresh failed", restore);
        assert_eq!(error, "refresh failed");
        assert!(!pending.get());
        assert_eq!(
            LiveRouteRollback::Immediate.after_failure("refresh failed", || Err("rollback failed")),
            "rollback failed"
        );
    }

    #[test]
    fn legacy_journal_loads_into_the_retirement_aware_format() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join(ROUTE_STATE_FILE);
        fs::write(&path, br#"{"format_version":1,"routes":[]}"#).unwrap();
        let state = load_state(&path).unwrap();
        assert_eq!(state.format_version, ROUTE_STATE_FORMAT);
        assert!(state.retiring_routes.is_empty());
        assert!(state.retired_routes.is_empty());
    }

    #[test]
    fn interrupted_legacy_refresh_carries_no_delete_authority() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join(ROUTE_STATE_FILE);
        let row = serde_json::json!({
            "destination": "192.0.2.0/24",
            "interface_index": 12,
            "gateway": "192.168.1.1",
            "metric": ROUTE_METRIC,
        });
        let pending = serde_json::json!({
            "destination": "198.51.100.0/24",
            "interface_index": 12,
            "gateway": "192.168.1.1",
            "metric": ROUTE_METRIC,
        });
        let journal = serde_json::json!({
            "format_version": 1,
            "routes": [row],
            "pending_routes": [pending],
            "live_refresh": { "owner": { "process_id": 1, "process_created": 1, "luid": 1, "index": 1 } },
        });
        fs::write(&path, serde_json::to_vec(&journal).unwrap()).unwrap();
        let state = load_state(&path).unwrap();
        assert_eq!(state.retiring_routes, [0, PENDING_ROUTE_OFFSET]);
        assert!(state.retired_routes.is_empty());
    }

    #[test]
    fn legacy_ordinary_start_plan_is_only_an_uncertain_add() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join(ROUTE_STATE_FILE);
        fs::write(
            &path,
            br#"{"format_version":1,"routes":[],"pending_routes":[{"destination":"192.0.2.0/24","interface_index":12,"gateway":"192.168.1.1","metric":42760}]}"#,
        ).unwrap();
        let state = load_state(&path).unwrap();
        assert!(state.pending_routes.is_empty());
        assert_eq!(state.uncertain_adds[0].destination, "192.0.2.0/24");
    }

    #[test]
    fn two_full_route_generations_fit_with_all_retirement_receipts() {
        let large_rows = |second_octet| {
            (0..MAX_ROUTES)
                .map(|row| OwnedRoute {
                    destination: format!(
                        "190.{second_octet}.{}.{}/32",
                        100 + row / 156,
                        100 + row % 156
                    ),
                    interface_index: u32::MAX,
                    interface_luid: Some(u64::MAX),
                    gateway: "192.168.100.254".into(),
                    metric: u32::MAX,
                })
                .collect()
        };
        let state = OwnedRouteState {
            format_version: ROUTE_STATE_FORMAT,
            routes: large_rows(200),
            pending_routes: large_rows(201),
            live_refresh: Some(LiveRouteRefresh {
                owner: LiveRouteOwner {
                    process_id: 1,
                    process_created: 1,
                    luid: 1,
                    index: 1,
                },
                legacy_uncertain_adds: Vec::new(),
            }),
            retired_routes: (0..2 * PENDING_ROUTE_OFFSET - LIVE_ADD_BATCH as u16).collect(),
            retiring_routes: (2 * PENDING_ROUTE_OFFSET - LIVE_ADD_BATCH as u16
                ..2 * PENDING_ROUTE_OFFSET)
                .collect(),
            ..Default::default()
        };
        assert!(state.valid_capacity());
        let bytes = serde_json::to_vec(&state).unwrap();
        assert!(bytes.len() as u64 <= MAX_STATE_SIZE);
        let reloaded: OwnedRouteState = serde_json::from_slice(&bytes).unwrap();
        assert!(reloaded.valid_capacity());
        assert_eq!(
            reloaded
                .route_at(2 * PENDING_ROUTE_OFFSET - 1)
                .unwrap()
                .destination,
            "190.201.205.103/32"
        );
    }

    #[test]
    fn route_row_round_trips_exact_identity() {
        let route = OwnedRoute {
            destination: "203.0.113.0/24".to_string(),
            interface_index: 12,
            interface_luid: None,
            gateway: "192.168.1.1".to_string(),
            metric: ROUTE_METRIC,
        };
        let row = route_row(&route).unwrap();
        assert_eq!(row.InterfaceIndex, 12);
        assert_eq!(row.DestinationPrefix.PrefixLength, 24);
        assert_eq!(
            ipv4_from_sockaddr(&row.DestinationPrefix.Prefix),
            Some(Ipv4Addr::new(203, 0, 113, 0))
        );
        assert_eq!(
            ipv4_from_sockaddr(&row.NextHop),
            Some(Ipv4Addr::new(192, 168, 1, 1))
        );
        assert_eq!(row.Metric, ROUTE_METRIC);
        assert_eq!(row.SitePrefixLength, 0);
        assert_eq!(
            (row.ValidLifetime, row.PreferredLifetime),
            (u32::MAX, u32::MAX)
        );
        assert!(!row.Loopback && row.AutoconfigureAddress && !row.Publish && !row.Immortal);
        assert_eq!(row.Origin, NlroManual);
    }

    #[test]
    fn route_identity_rejects_metric_and_protocol_drift() {
        let route = OwnedRoute {
            destination: "203.0.113.0/24".to_string(),
            interface_index: 12,
            interface_luid: None,
            gateway: "192.168.1.1".to_string(),
            metric: ROUTE_METRIC,
        };
        let expected = route_row(&route).unwrap();
        let mut different_metric = expected;
        different_metric.Metric += 1;
        assert!(!route_rows_match(&different_metric, &expected));

        let mut different_protocol = expected;
        different_protocol.Protocol = windows_sys::Win32::Networking::WinSock::MIB_IPPROTO_OTHER;
        assert!(!route_rows_match(&different_protocol, &expected));
    }

    #[test]
    fn legacy_route_ownership_requires_unchanged_native_attributes() {
        let owned: OwnedRoute = serde_json::from_str(
            r#"{"destination":"192.0.2.0/24","interface_index":12,"gateway":"192.168.1.1","metric":42760}"#,
        )
        .unwrap();
        let expected = route_row(&owned).unwrap();
        let mut actual = expected;
        actual.InterfaceLuid.Value = 55;
        actual.Age = 38;
        assert!(route_rows_match(&actual, &expected));
        for changed in [
            MIB_IPFORWARD_ROW2 {
                Publish: !actual.Publish,
                ..actual
            },
            MIB_IPFORWARD_ROW2 {
                Immortal: !actual.Immortal,
                ..actual
            },
            MIB_IPFORWARD_ROW2 {
                SitePrefixLength: actual.SitePrefixLength ^ 1,
                ..actual
            },
            MIB_IPFORWARD_ROW2 {
                ValidLifetime: 600,
                ..actual
            },
            MIB_IPFORWARD_ROW2 {
                PreferredLifetime: 300,
                ..actual
            },
            MIB_IPFORWARD_ROW2 {
                Loopback: !actual.Loopback,
                ..actual
            },
            MIB_IPFORWARD_ROW2 {
                AutoconfigureAddress: !actual.AutoconfigureAddress,
                ..actual
            },
            MIB_IPFORWARD_ROW2 {
                Origin: 2,
                ..actual
            },
        ] {
            assert!(!route_rows_match(&changed, &expected));
        }
    }

    #[test]
    fn endpoint_route_replaces_an_exact_policy_route_with_a_priority_host_route() {
        let egress = WindowsEgress {
            interface_index: 18,
            interface_luid: 0,
            gateway: Ipv4Addr::new(192, 168, 50, 1),
            source: Some(Ipv4Addr::new(192, 168, 50, 2)),
        };
        let endpoint = protected_endpoint_route(Ipv4Addr::new(203, 0, 113, 7), egress);
        let options = DesktopTunnelOptions {
            excluded_ipv4_cidrs: vec![endpoint.destination.clone()],
            policy_hash: Some("fixture".into()),
            ..Default::default()
        };
        let plan = Ipv4RoutePlan::from_options(&options).unwrap();
        let routes = split_route_state(plan, Some(&endpoint), Some(egress))
            .unwrap()
            .routes;

        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].destination, "203.0.113.7/32");
        assert_eq!(routes[0].interface_index, 18);
        assert_eq!(routes[0].gateway, "192.168.50.1");
        assert_eq!(routes[0].metric, ENDPOINT_ROUTE_METRIC);
    }

    #[test]
    fn live_split_preserves_endpoint_while_preparing_only_changed_policy_rows() {
        let endpoint = OwnedRoute {
            destination: "203.0.113.7/32".into(),
            interface_index: 12,
            interface_luid: Some(11),
            gateway: "192.168.1.1".into(),
            metric: ENDPOINT_ROUTE_METRIC,
        };
        let retained = OwnedRoute {
            destination: "198.51.100.11/32".into(),
            metric: ROUTE_METRIC,
            ..endpoint.clone()
        };
        let removed = OwnedRoute {
            destination: "198.51.100.12/32".into(),
            ..retained.clone()
        };
        let options = DesktopTunnelOptions {
            excluded_ipv4_cidrs: vec![
                endpoint.destination.clone(),
                retained.destination.clone(),
                "198.51.100.18/32".into(),
            ],
            policy_hash: Some("new".into()),
            ..Default::default()
        };
        let desired = split_route_state(
            Ipv4RoutePlan::from_options(&options).unwrap(),
            Some(&endpoint),
            Some(WindowsEgress {
                interface_index: endpoint.interface_index,
                interface_luid: endpoint.interface_luid.unwrap(),
                gateway: endpoint.gateway.parse().unwrap(),
                source: None,
            }),
        )
        .unwrap();
        let (add, remove) = route_changes(
            &[retained.clone(), endpoint.clone(), removed.clone()],
            &desired.routes,
        );
        assert!(desired.routes.contains(&endpoint));
        assert!(desired.routes.contains(&retained));
        assert_eq!(add.len(), 1);
        assert_eq!(add[0].destination, "198.51.100.18/32");
        assert!(remove == [removed]);
    }

    #[test]
    fn broad_exclusions_beat_paired_defaults_and_probe_nested_foreign_routes() {
        let options = DesktopTunnelOptions {
            excluded_ipv4_cidrs: vec!["0.0.0.0/1".into()],
            policy_hash: Some("fixture".into()),
            ..Default::default()
        };
        let egress = WindowsEgress {
            interface_index: 12,
            interface_luid: 11,
            gateway: "192.168.1.1".parse().unwrap(),
            source: None,
        };
        let plan = Ipv4RoutePlan::from_options(&options).unwrap();
        let desired = split_route_state(plan, None, Some(egress)).unwrap();
        assert_eq!(
            desired
                .routes
                .iter()
                .map(|route| route.destination.as_str())
                .collect::<Vec<_>>(),
            ["0.0.0.0/2", "64.0.0.0/2"]
        );
        let probes = split_route_probes(
            ["0.0.0.0/2", "64.0.0.0/2", "63.1.2.3/32"]
                .map(|prefix| prefix.parse::<Ipv4Net>().unwrap()),
        );
        assert_eq!(
            probes,
            ["0.0.0.1", "63.1.2.3", "63.1.2.4", "64.0.0.0", "128.0.0.0"]
                .map(|address| address.parse::<Ipv4Addr>().unwrap())
                .into_iter()
                .collect()
        );
    }

    #[test]
    #[ignore = "requires an isolated Windows VM and explicit FIB-mutation opt-in"]
    fn native_live_split_rolls_back_and_preserves_foreign_routes() {
        assert_eq!(
            std::env::var("NELOMAI_NATIVE_LIVE_SPLIT").as_deref(),
            Ok("1")
        );
        assert_eq!(std::env::var("COMPUTERNAME").as_deref(), Ok("NELOMAI033"));
        struct Fixture {
            manager: WindowsRouteManager,
            foreign: Vec<OwnedRoute>,
        }
        impl Drop for Fixture {
            fn drop(&mut self) {
                let _ = self.manager.cleanup();
                for row in &self.foreign {
                    let _ = delete_route(row);
                }
                let _ = self.manager.cleanup();
            }
        }
        let directory = tempfile::tempdir().unwrap();
        let state_path = directory.path().join(ROUTE_STATE_FILE);
        let mut fixture = Fixture {
            manager: WindowsRouteManager {
                state: load_state(&state_path).unwrap(),
                state_path,
                rollback_retired: RetiredLiveRoutes::default(),
                route_deletions: RouteDeleteWatch::unregistered(),
                local_delete_acks: LocalDeleteAcks::default(),
            },
            foreign: Vec::new(),
        };
        let egress = discover_egress(|_| {}).unwrap();
        let row = |destination: &str, metric| OwnedRoute {
            destination: destination.into(),
            interface_index: egress.interface_index,
            interface_luid: egress.luid(),
            gateway: egress.gateway.to_string(),
            metric,
        };
        let old = row("192.0.2.243/32", ROUTE_METRIC);
        let added = row("192.0.2.240/31", ROUTE_METRIC);
        let foreign = row("192.0.2.249/32", ROUTE_METRIC + 7);
        let uncertain = row("192.0.2.251/32", ROUTE_METRIC);
        let endpoint = row("192.0.2.253/32", ENDPOINT_ROUTE_METRIC);
        let shadow_destination = Ipv4Addr::new(192, 0, 2, 241);
        let shadow_gateway = local_networks(egress.interface_index, |_| {})
            .unwrap()
            .into_iter()
            .find(|network| network.contains(&egress.gateway))
            .and_then(|network| {
                network
                    .hosts()
                    .find(|address| *address != egress.gateway && Some(*address) != egress.source)
            })
            .expect("fixture requires a second on-link next hop");
        let shadow = OwnedRoute {
            gateway: shadow_gateway.to_string(),
            ..row(&format!("{shadow_destination}/32"), ENDPOINT_ROUTE_METRIC)
        };
        verify_routes(
            &[
                old.clone(),
                added.clone(),
                foreign.clone(),
                uncertain.clone(),
                endpoint.clone(),
                shadow.clone(),
            ],
            false,
        )
        .unwrap();
        let options = |destinations: &[&OwnedRoute]| DesktopTunnelOptions {
            policy_hash: Some(
                destinations
                    .iter()
                    .map(|route| route.destination.as_str())
                    .collect::<Vec<_>>()
                    .join(","),
            ),
            excluded_ipv4_cidrs: destinations
                .iter()
                .map(|route| route.destination.clone())
                .collect(),
            ..Default::default()
        };
        let peer = Some("192.0.2.253".parse().unwrap());
        fixture.manager.apply(&options(&[&old]), peer).unwrap();
        // The FIB only sees the identical replacement, but the live route
        // owner received the original endpoint's deletion before Stop.
        fixture.manager.route_deletions = RouteDeleteWatch::start(&fixture.manager.state);
        fixture
            .manager
            .retire_routes(std::slice::from_ref(&endpoint), &|| Ok(()), false)
            .unwrap();
        fixture.manager.restore_previous_routes(&|| Ok(())).unwrap();
        let endpoint_key = route_watch_key(&endpoint).unwrap();
        delete_route(&endpoint).unwrap();
        create_route(&endpoint).unwrap();
        fixture.foreign.push(endpoint.clone());
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        while !fixture
            .manager
            .route_deletions
            .receipts()
            .deleted(endpoint_key)
        {
            assert!(
                std::time::Instant::now() < deadline,
                "missing endpoint delete notification"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert!(fixture.manager.verify_protected_endpoint(peer).is_err());
        fixture.manager.state = load_state(&fixture.manager.state_path).unwrap();
        fixture.manager.cleanup().unwrap();
        fixture.manager.cleanup().unwrap();
        verify_routes(std::slice::from_ref(&endpoint), true).unwrap();
        delete_route(&endpoint).unwrap();
        fixture.manager.route_deletions = RouteDeleteWatch::unregistered();
        fixture.manager.apply(&options(&[&old]), peer).unwrap();
        create_route(&foreign).unwrap();
        fixture.foreign.push(foreign.clone());
        let owner = LiveRouteOwner {
            process_id: std::process::id(),
            process_created: 1,
            luid: egress.interface_luid,
            index: egress.interface_index,
        };
        let authorize = || Ok(());
        // One snapshot observes a changed row and a missing row. Neither
        // exact replacement belongs to us after reload.
        delete_route(&old).unwrap();
        delete_route(&endpoint).unwrap();
        let changed = OwnedRoute {
            metric: ROUTE_METRIC + 1,
            ..old.clone()
        };
        create_route(&changed).unwrap();
        fixture.foreign.push(changed.clone());
        assert!(fixture.manager.verify_retained_routes().is_err());
        delete_route(&changed).unwrap();
        for route in [&old, &endpoint] {
            create_route(route).unwrap();
            fixture.foreign.push(route.clone());
        }
        fixture.manager.state = load_state(&fixture.manager.state_path).unwrap();
        fixture.manager.cleanup().unwrap();
        verify_routes(&[old.clone(), endpoint.clone()], true)
            .expect("Stop consumed a foreign replacement after observed route loss");
        delete_route(&old).unwrap();
        delete_route(&endpoint).unwrap();

        // During Refresh the same snapshot can span both generations.
        // Preserve the replacements, but still retire the intact endpoint.
        fixture.manager.apply(&options(&[&old]), peer).unwrap();
        fixture.manager.state.live_refresh = Some(LiveRouteRefresh {
            owner,
            legacy_uncertain_adds: Vec::new(),
        });
        fixture
            .manager
            .add_routes(std::slice::from_ref(&added), &authorize)
            .unwrap();
        delete_route(&added).unwrap();
        delete_route(&old).unwrap();
        assert!(fixture
            .manager
            .verify_owned_routes(&[added.clone(), endpoint.clone(), old.clone()])
            .is_err());
        for route in [&added, &old] {
            create_route(route).unwrap();
            fixture.foreign.push(route.clone());
        }
        fixture.manager.state = load_state(&fixture.manager.state_path).unwrap();
        assert!(fixture.manager.restore_live_routes(&authorize).is_err());
        fixture.manager.cleanup().unwrap();
        verify_routes(&[old.clone(), added.clone()], true).unwrap();
        verify_routes(std::slice::from_ref(&endpoint), false).unwrap();
        delete_route(&old).unwrap();
        delete_route(&added).unwrap();
        fixture.manager.apply(&options(&[&old]), peer).unwrap();

        // A missing old row without this refresh's Delete receipt cannot be
        // recreated by its partial rollback, even when the tuple is absent.
        delete_route(&old).unwrap();
        assert!(fixture.manager.restore_previous_routes(&authorize).is_err());
        verify_routes(std::slice::from_ref(&old), false).unwrap();
        fixture.manager.apply(&options(&[&old]), peer).unwrap();

        let prior = fixture
            .manager
            .refresh_live_split(
                &options(&[&added]),
                peer,
                owner,
                &authorize,
                LiveRouteRollback::VerifyPeer,
            )
            .unwrap()
            .unwrap();
        fixture
            .manager
            .replace_live_routes(prior, owner, &authorize, LiveRouteRollback::VerifyPeer)
            .unwrap();
        verify_routes(&[old.clone(), endpoint.clone()], true).unwrap();
        verify_routes(std::slice::from_ref(&added), false).unwrap();

        // A replacement may be present for only one of the FIB observations.
        // Remove it immediately after that read, before attempting the inverse.
        for read in ["projection", "census", "best-path", "unrelated-table"] {
            let prior = fixture
                .manager
                .refresh_live_split(
                    &options(&[&added]),
                    peer,
                    owner,
                    &authorize,
                    LiveRouteRollback::VerifyPeer,
                )
                .unwrap()
                .unwrap();
            let retired = fixture.manager.retired_since(Some(&prior));
            let removed = std::slice::from_ref(&old);
            fixture.manager.verify_routes_absent(removed).unwrap();
            create_route(&old).unwrap();
            fixture.foreign.push(old.clone());
            match read {
                "projection" => assert!(fixture
                    .manager
                    .verify_live_projection(owner, &retired)
                    .is_err()),
                "census" => {
                    assert!(projection_route_prefixes(&fixture.manager.local_delete_acks).is_err())
                }
                "best-path" => {
                    let destination = old.destination.parse::<Ipv4Net>().unwrap().addr();
                    best_route_row(destination, |row| {
                        fixture.manager.local_delete_acks.observe(row);
                    })
                    .unwrap();
                }
                "unrelated-table" => {
                    let presence = fixture
                        .manager
                        .routes_presence(std::slice::from_ref(&endpoint))
                        .unwrap();
                    assert_eq!(presence, [true]);
                }
                _ => unreachable!(),
            }
            assert!(!fixture.manager.local_delete_acks.contains(&old), "{read}");
            delete_route(&old).unwrap();
            assert!(fixture
                .manager
                .replace_live_routes(prior, owner, &authorize, LiveRouteRollback::VerifyPeer)
                .is_err());
            verify_routes(removed, false).unwrap();
            fixture.manager.apply(&options(&[&old]), peer).unwrap();
        }

        // The old route disappears after forward preflight. The new plan can
        // commit, but its reverse cannot invent a Delete ACK for this key.
        let removed_by_writer = std::cell::Cell::new(false);
        let prior = fixture
            .manager
            .refresh_live_split(
                &options(&[&added]),
                peer,
                owner,
                &|| {
                    if !removed_by_writer.replace(true) {
                        delete_route(&old)?;
                    }
                    Ok(())
                },
                LiveRouteRollback::VerifyPeer,
            )
            .unwrap()
            .unwrap();
        assert!(fixture
            .manager
            .replace_live_routes(prior, owner, &authorize, LiveRouteRollback::VerifyPeer)
            .is_err());
        verify_routes(std::slice::from_ref(&old), false).unwrap();
        verify_routes(std::slice::from_ref(&added), true).unwrap();
        fixture.manager.apply(&options(&[&old]), peer).unwrap();

        assert!(fixture
            .manager
            .refresh_live_split(
                &options(&[&added, &foreign]),
                peer,
                owner,
                &authorize,
                LiveRouteRollback::VerifyPeer,
            )
            .is_err());
        assert!(fixture.manager.has_pending_live_refresh());
        fixture.manager.state = load_state(&fixture.manager.state_path).unwrap();
        assert!(fixture.manager.has_pending_live_refresh());
        fixture
            .manager
            .reconcile_live_routes(owner, &authorize)
            .unwrap();

        assert!(fixture
            .manager
            .refresh_live_split(
                &options(&[&added, &foreign]),
                peer,
                owner,
                &authorize,
                LiveRouteRollback::Immediate,
            )
            .is_err());
        verify_routes(&[old.clone(), foreign.clone(), endpoint.clone()], true).unwrap();
        verify_routes(std::slice::from_ref(&added), false).unwrap();
        assert!(fixture.manager.live_routes_confirmed(owner));
        for expected_write in [true, false] {
            let previous = fixture
                .manager
                .refresh_live_split(
                    &options(&[&added]),
                    peer,
                    owner,
                    &authorize,
                    LiveRouteRollback::Immediate,
                )
                .unwrap();
            assert_eq!(previous.is_some(), expected_write);
            verify_routes(&[added.clone(), foreign.clone(), endpoint.clone()], true).unwrap();
            if let Some(previous) = previous.as_ref() {
                let retired = fixture.manager.retired_since(Some(previous));
                fixture
                    .manager
                    .verify_live_projection(owner, &retired)
                    .unwrap();
                // A competing writer can recreate this exact row while the
                // backend finishes its WFP transaction after the FIB write.
                create_route(&old).unwrap();
                fixture.foreign.push(old.clone());
                assert!(fixture
                    .manager
                    .verify_live_projection(owner, &retired)
                    .is_err());
                verify_routes(std::slice::from_ref(&old), true).unwrap();
                delete_route(&old).unwrap();
                fixture
                    .manager
                    .verify_live_projection(owner, &retired)
                    .unwrap();
            }
        }
        verify_routes(std::slice::from_ref(&old), false).unwrap();

        // A more-specific foreign path can win while the owned route is intact.
        let result = create_route_native(&shadow).unwrap();
        assert_eq!(result, NO_ERROR, "could not create fixture shadow route");
        fixture.foreign.push(shadow.clone());
        let (selected, _) = best_route_row(shadow_destination, |_| {}).unwrap();
        assert_eq!(selected.InterfaceIndex, egress.interface_index);
        assert_eq!(ipv4_from_sockaddr(&selected.NextHop), Some(shadow_gateway));
        create_route(&old).unwrap();
        fixture.manager.state.pending_routes.push(old.clone());
        fixture.manager.state.live_refresh = Some(LiveRouteRefresh {
            owner,
            legacy_uncertain_adds: Vec::new(),
        });
        fixture.manager.persist().unwrap();
        assert!(fixture.manager.restore_live_routes(&authorize).is_err());
        assert!(fixture.manager.state.live_refresh.is_some());
        verify_routes(&[added.clone(), shadow.clone()], true).unwrap();
        verify_routes(std::slice::from_ref(&old), false).unwrap();
        // The rollback retired this exact row before selected-path verification
        // failed. Reload the on-disk state and insert a competing replacement.
        fixture.manager.state = load_state(&fixture.manager.state_path).unwrap();
        create_route(&old).unwrap();
        fixture.foreign.push(old.clone());
        delete_route(&shadow).unwrap();
        assert!(fixture.manager.restore_live_routes(&authorize).is_err());
        verify_routes(std::slice::from_ref(&old), true).unwrap();
        delete_route(&old).unwrap();
        fixture.manager.restore_live_routes(&authorize).unwrap();
        assert!(fixture.manager.live_routes_confirmed(owner));

        // An unacknowledged Create cannot transfer ownership of a foreign
        // exact row. Once the row disappears, normal Refresh can retry.
        fixture.manager.state.live_refresh = Some(LiveRouteRefresh {
            owner,
            legacy_uncertain_adds: Vec::new(),
        });
        fixture.manager.state.uncertain_adds.push(uncertain.clone());
        fixture.manager.persist().unwrap();
        fixture.manager.state = load_state(&fixture.manager.state_path).unwrap();
        create_route(&uncertain).unwrap();
        fixture.foreign.push(uncertain.clone());
        assert!(fixture
            .manager
            .refresh_live_split(
                &options(&[&added]),
                peer,
                owner,
                &authorize,
                LiveRouteRollback::Immediate,
            )
            .is_err());
        verify_routes(std::slice::from_ref(&uncertain), true).unwrap();
        delete_route(&uncertain).unwrap();
        for _ in 0..2 {
            fixture
                .manager
                .refresh_live_split(
                    &options(&[&added]),
                    peer,
                    owner,
                    &authorize,
                    LiveRouteRollback::Immediate,
                )
                .unwrap();
            fixture.manager.state = load_state(&fixture.manager.state_path).unwrap();
            assert!(fixture.manager.live_routes_confirmed(owner));
        }

        // Simulate process loss after publishing an intent, before knowing
        // whether Create dispatched. Another owner supplied this exact row.
        fixture.manager.state.live_refresh = Some(LiveRouteRefresh {
            owner,
            legacy_uncertain_adds: Vec::new(),
        });
        fixture
            .manager
            .state
            .pending_routes
            .extend([uncertain.clone(), shadow.clone()]);
        fixture
            .manager
            .state
            .retiring_routes
            .push(PENDING_ROUTE_OFFSET);
        fixture.manager.state.uncertain_adds.push(old.clone());
        fixture
            .manager
            .state
            .retired_routes
            .push(PENDING_ROUTE_OFFSET + 1);
        fixture.manager.persist().unwrap();
        create_route(&old).unwrap();
        create_route(&shadow).unwrap();
        create_route(&uncertain).unwrap();
        fixture.manager.state = load_state(&fixture.manager.state_path).unwrap();
        assert!(fixture.manager.cleanup().is_err());
        verify_routes(
            &[foreign, uncertain.clone(), old.clone(), shadow.clone()],
            true,
        )
        .unwrap();
        verify_routes(&[added, endpoint], false).unwrap();
        delete_route(&uncertain).unwrap();
        delete_route(&old).unwrap();
        fixture.manager.cleanup().unwrap();
        verify_routes(&[shadow], true).unwrap();
    }

    #[test]
    fn on_link_default_route_is_a_valid_physical_egress() {
        let route = MIB_IPFORWARD_ROW2 {
            InterfaceIndex: 21,
            Metric: 7,
            NextHop: sockaddr(Ipv4Addr::UNSPECIFIED),
            ..Default::default()
        };

        let (_, _, egress) =
            egress_candidate(&route, 13, Some(Ipv4Addr::new(100, 64, 12, 34))).unwrap();

        assert_eq!(egress.interface_index, 21);
        assert_eq!(egress.gateway, Ipv4Addr::UNSPECIFIED);
        assert_eq!(egress.source, Some(Ipv4Addr::new(100, 64, 12, 34)));
    }
}
