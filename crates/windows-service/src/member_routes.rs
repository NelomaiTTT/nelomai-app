//! Addressed Windows routes, not policy discovery or probe isolation.
//!
//! The privileged owner must hold its mutation lock and persist NetworkOwner
//! intent before CAS. IP Helper has no atomic compare-and-swap against external
//! writers; every failure (including lost acknowledgements) needs owner readback.
//! Compatible static metadata is not ownership: never adopt a preexisting row.

#[cfg(any(windows, test))]
use crate::{member_owner::InterfaceProof, member_physical::InterfaceIdentity};
use ipnet::IpNet;
use nelomai_client_tunnel::redundancy::{
    driver::RouteRefreshError,
    network::{
        NetworkSystem, NetworkValue, ResourceKey, RouteScope, RouteValue, WindowsRouteNotRead,
        WindowsRouteReplaced,
    },
};
use std::{collections::BTreeMap, io};

pub const MAX_TABLE_ROWS: usize = 65_536;

/// Privileged, live owner evidence only; deliberately no serde/IPC support.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NativeProof {
    pub index: u32,
    pub luid: u64,
}

/// The retained child handle is signaled. This supplies no FIB evidence.
#[derive(Debug, thiserror::Error)]
#[error("member_worker_exited")]
pub(crate) struct WorkerExited;

/// A failed point lookup alone cannot prove that the retained adapter
/// disappeared. The full table must also rule out reuse of its identifiers.
#[cfg(any(windows, test))]
pub(crate) fn worker_mapping_failure(
    error: io::Error,
    absent: impl FnOnce() -> io::Result<bool>,
) -> io::Error {
    use windows_sys::Win32::Foundation::{
        ERROR_FILE_NOT_FOUND, ERROR_NOT_FOUND, ERROR_PATH_NOT_FOUND,
    };
    if matches!(
        error.raw_os_error().map(|n| n as u32),
        Some(ERROR_FILE_NOT_FOUND | ERROR_NOT_FOUND | ERROR_PATH_NOT_FOUND)
    ) && matches!(absent(), Ok(true))
    {
        return crate::member_diagnostic::context("worker_link_down", error);
    }
    error
}

/// The original worker mapping is checked independently of a route's target
/// interface. A failed lookup supplies no FIB evidence, but a missing or
/// changed mapping revokes the proof even if another lookup would fail.
#[cfg(any(windows, test))]
pub(crate) fn verify_worker_mapping(
    retained: InterfaceProof,
    mut read_index: impl FnMut(u32) -> io::Result<InterfaceIdentity>,
    read_luid: impl FnOnce(u64) -> io::Result<InterfaceIdentity>,
) -> io::Result<()> {
    use windows_sys::Win32::Foundation::{
        ERROR_FILE_NOT_FOUND, ERROR_INVALID_PARAMETER, ERROR_NOT_FOUND, ERROR_PATH_NOT_FOUND,
    };

    let verify = |sample: io::Result<InterfaceIdentity>| {
        let current =
            sample.map_err(|error| match error.raw_os_error().map(|code| code as u32) {
                Some(
                    ERROR_FILE_NOT_FOUND
                    | ERROR_PATH_NOT_FOUND
                    | ERROR_NOT_FOUND
                    | ERROR_INVALID_PARAMETER,
                )
                | None => error,
                Some(_) => io::Error::new(error.kind(), WindowsRouteNotRead(error)),
            })?;
        if current.index != retained.index
            || current.luid != retained.luid
            || current.guid != retained.guid
        {
            return Err(io::Error::other("worker_ownership_conflict"));
        }
        Ok(())
    };
    for _ in 0..2 {
        verify(read_index(retained.index))?;
    }
    verify(read_luid(retained.luid))
}

pub trait IdentityCheck {
    /// Revalidate the captured member identity, never discover/adopt by index.
    fn verify(&mut self, index: u32) -> io::Result<NativeProof>;
}
impl<F: FnMut(u32) -> io::Result<NativeProof>> IdentityCheck for F {
    fn verify(&mut self, index: u32) -> io::Result<NativeProof> {
        self(index)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Row {
    pub route: RouteValue,
    pub luid: u64,
    pub protocol: i32,
    pub origin: i32,
    pub site_prefix_length: u8,
    pub valid_lifetime: u32,
    pub preferred_lifetime: u32,
    /// Loopback, AutoconfigureAddress, Publish, Immortal (raw BOOLEAN values).
    pub flags: [u8; 4],
}
impl Row {
    pub fn static_route(route: RouteValue, proof: NativeProof) -> Self {
        Self {
            route,
            luid: proof.luid,
            protocol: 3,
            origin: 0,
            site_prefix_length: 0,
            valid_lifetime: u32::MAX,
            preferred_lifetime: u32::MAX,
            flags: [0; 4],
        }
    }
}

pub trait RowIo {
    /// Return ALL rows at destination+index, including foreign metadata and
    /// duplicate next hops. Query/malformed-data errors must not become absence.
    fn read(&mut self, destination: IpNet, index: u32) -> io::Result<Vec<Row>>;
    /// Ordered addressed rows from one fresh read-only batch. Native transport
    /// enumerates each requested family once; no table survives this call.
    /// WindowsRouteNotRead means no addressed row or absence was observed.
    fn read_many(&mut self, keys: &[(IpNet, u32)]) -> io::Result<Vec<Vec<Row>>> {
        keys.iter()
            .enumerate()
            .map(|(n, (d, i))| {
                let rows = self.read(*d, *i);
                if n == 0 {
                    rows
                } else {
                    rows.map_err(WindowsRouteNotRead::without_marker)
                }
            })
            .collect()
    }
    fn create(&mut self, row: &Row) -> io::Result<()>;
    fn create_conflict(error: &io::Error) -> bool {
        error.kind() == io::ErrorKind::AlreadyExists
    }
    fn delete(&mut self, row: &Row) -> io::Result<()>;
    fn set(&mut self, row: &Row) -> io::Result<()>;
}
/// Existing absent-interface cleanup seam. The owner must positively attest
/// exact native absence before AND after enumerating the addressed key. This
/// can prove an owned row vanished, never authorize writes to a missing/reused
/// interface or deletion of a foreign/stale row still present there.
#[cfg_attr(not(windows), allow(dead_code))] // Native caller; portable fake tests below.
pub(crate) fn read_absent_route(
    rows: &mut impl RowIo,
    key: &ResourceKey,
    mut confirm_absent: impl FnMut() -> io::Result<bool>,
) -> io::Result<Option<NetworkValue>> {
    let (destination, index) = route_key(key)?;
    if !confirm_absent()? {
        return Err(conflict());
    }
    if !rows.read(destination, index)?.is_empty() || !confirm_absent()? {
        return Err(conflict());
    }
    Ok(None)
}

/// Attest each distinct interface around ONE native enumeration. A `None`
/// proof attests exact absence and permits only empty rows, never mutation.
/// Proofs are discarded at return; later CAS/readback revalidate independently.
pub(crate) fn read_many_routes(
    rows: &mut impl RowIo,
    keys: &[ResourceKey],
    check: impl FnMut(u32) -> io::Result<Option<NativeProof>>,
) -> io::Result<Vec<Option<NetworkValue>>> {
    read_proven_routes(rows, keys, check, false)
}

/// The caller is checking previously owned rows. Distinguishable foreign
/// metadata at a verified key disproves ownership of only that row.
pub(crate) fn read_many_owned_routes(
    rows: &mut impl RowIo,
    keys: &[ResourceKey],
    check: impl FnMut(u32) -> io::Result<Option<NativeProof>>,
) -> io::Result<Vec<Option<NetworkValue>>> {
    read_proven_routes(rows, keys, check, true)
}

pub(crate) fn read_proven_routes(
    rows: &mut impl RowIo,
    keys: &[ResourceKey],
    mut check: impl FnMut(u32) -> io::Result<Option<NativeProof>>,
    owned_only: bool,
) -> io::Result<Vec<Option<NetworkValue>>> {
    let addressed = keys.iter().map(route_key).collect::<io::Result<Vec<_>>>()?;
    let mut proofs = BTreeMap::new();
    for (_, index) in &addressed {
        if let std::collections::btree_map::Entry::Vacant(entry) = proofs.entry(*index) {
            let proof = check(*index).map_err(pre_read_identity_error)?;
            if proof.is_some_and(|p| p.index != *index || p.luid == 0) {
                return Err(conflict());
            }
            entry.insert(proof);
        }
    }
    let current = rows.read_many(&addressed);
    // Reattest even when enumeration failed, just like read_proven.
    for (index, proof) in &proofs {
        if check(*index).map_err(|error| post_read_identity_error(&current, error))? != *proof {
            return Err(conflict());
        }
    }
    let current = current?;
    if current.len() != keys.len() {
        return Err(conflict());
    }
    current
        .into_iter()
        .zip(addressed)
        .map(|(rows, (destination, index))| {
            let proof = proofs[&index];
            let Some(proof) = proof else {
                return if rows.is_empty() {
                    Ok(None)
                } else {
                    Err(conflict())
                };
            };
            match owned_row(rows, destination, index, proof) {
                Err(error)
                    if owned_only
                        && error
                            .get_ref()
                            .is_some_and(|e| e.is::<WindowsRouteReplaced>()) =>
                {
                    Ok(None)
                }
                row => Ok(row?.map(|r| NetworkValue::Route(r.route))),
            }
        })
        .collect()
}

// A signaled child handle supplies no FIB observation of its own.
fn pre_read_identity_error(error: io::Error) -> io::Error {
    if error
        .get_ref()
        .is_some_and(|cause| cause.is::<WorkerExited>())
    {
        io::Error::other(WindowsRouteNotRead(error))
    } else {
        error
    }
}

// The identity check can query other FIB rows. Its unread marker applies to
// this operation only when the addressed query also failed before reading.
fn post_read_identity_error<T>(addressed: &io::Result<T>, error: io::Error) -> io::Error {
    if addressed.as_ref().is_err_and(|error| {
        error
            .get_ref()
            .is_some_and(|cause| cause.is::<WindowsRouteNotRead>())
    }) {
        return pre_read_identity_error(error);
    }
    WindowsRouteNotRead::without_marker(error)
}

/// Cold journal verification can read historical keys while attesting an
/// interface. An unread error must cover the entire addressed operation.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn scoped_route_read<T>(
    mut addressed: impl FnMut(&RouteValue) -> bool,
    read: impl FnOnce(&mut dyn FnMut(&RouteValue)) -> io::Result<T>,
) -> io::Result<T> {
    let mut read_addressed = false;
    let result = read(&mut |route| read_addressed |= addressed(route));
    if read_addressed {
        result.map_err(WindowsRouteNotRead::without_marker)
    } else {
        result
    }
}

fn owned_row(
    rows: Vec<Row>,
    destination: IpNet,
    index: u32,
    proof: NativeProof,
) -> io::Result<Option<Row>> {
    if rows.len() > 1 {
        return Err(conflict());
    }
    let row = rows.into_iter().next();
    if let Some(r) = &row {
        validate_route(&r.route, destination, index)?;
        if r.luid != proof.luid {
            return Err(conflict());
        }
        if r != &Row::static_route(r.route.clone(), proof) {
            return Err(io::Error::other(WindowsRouteReplaced));
        }
    }
    Ok(row)
}

pub struct MemberRoutes<R, I> {
    rows: R,
    identity: I,
}

/// An absent worker interface can satisfy the outer read without granting a
/// native delete. Once the row matches, require a present identity for CAS.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn delete_worker_route(
    worker: &mut (impl NetworkSystem + IdentityCheck),
    rows: impl RowIo,
    key: &ResourceKey,
    before: &NetworkValue,
    prepare: Option<&mut dyn FnMut() -> io::Result<()>>,
) -> Result<(), RouteRefreshError> {
    worker.prepare_exchange(key, Some(before), prepare)?;
    MemberRoutes::new(rows, |index| worker.verify(index)).delete_owned(key, before)
}

impl<R: RowIo, I: IdentityCheck> MemberRoutes<R, I> {
    /// Construction has no native effects. Identity is checked on every access.
    pub fn new(rows: R, identity: I) -> Self {
        Self { rows, identity }
    }

    fn verify(&mut self, index: u32, expected: Option<NativeProof>) -> io::Result<NativeProof> {
        let proof = self.identity.verify(index)?;
        if proof.index != index
            || index == 0
            || proof.luid == 0
            || expected.is_some_and(|p| p != proof)
        {
            return Err(conflict());
        }
        Ok(proof)
    }
    fn read_proven(
        &mut self,
        destination: IpNet,
        index: u32,
        expected: Option<NativeProof>,
    ) -> io::Result<(NativeProof, Option<Row>)> {
        let proof = self
            .verify(index, expected)
            .map_err(pre_read_identity_error)?;
        let rows = self.rows.read(destination, proof.index);
        self.verify(proof.index, Some(proof))
            .map_err(|error| post_read_identity_error(&rows, error))?;
        let row = owned_row(rows?, destination, proof.index, proof)?;
        Ok((proof, row))
    }
    fn delete_owned(
        &mut self,
        key: &ResourceKey,
        before: &NetworkValue,
    ) -> Result<(), RouteRefreshError> {
        let unchanged = RouteRefreshError::Unchanged;
        let (destination, index) = route_key(key).map_err(unchanged)?;
        let expected = route_value(Some(before), destination, index).map_err(unchanged)?;
        let (proof, current) = self
            .read_proven(destination, index, None)
            .map_err(unchanged)?;
        let row = current
            .filter(|row| Some(&row.route) == expected)
            .ok_or_else(|| unchanged(io::Error::other(WindowsRouteReplaced)))?;
        self.write(proof, Some(&row), &row, R::delete)
    }
    fn write(
        &mut self,
        proof: NativeProof,
        before: Option<&Row>,
        row: &Row,
        op: fn(&mut R, &Row) -> io::Result<()>,
    ) -> Result<(), RouteRefreshError> {
        let unchanged = RouteRefreshError::Unchanged;
        self.verify(proof.index, Some(proof))
            .map_err(pre_read_identity_error)
            .map_err(unchanged)?;
        // Process, journal and interface checks can all take time. IP Helper
        // addresses mutations by native key; it does not compare the metric
        // or other row metadata for us. Take the last FIB sample after them.
        let destination = row.route.destination;
        let rows = self
            .rows
            .read(destination, proof.index)
            .map_err(unchanged)?;
        let current = owned_row(rows, destination, proof.index, proof).map_err(unchanged)?;
        if current.as_ref() != before {
            return Err(unchanged(if before.is_some() {
                io::Error::other(WindowsRouteReplaced)
            } else {
                conflict()
            }));
        }
        let result = op(&mut self.rows, row);
        if before.is_none() && result.as_ref().is_err_and(R::create_conflict) {
            return result.map_err(unchanged);
        }
        // Even an error may have applied. Never suppress a lost identity/ACK.
        self.verify(proof.index, Some(proof))?;
        Ok(result?)
    }
}
impl<R: RowIo, I: IdentityCheck> NetworkSystem for MemberRoutes<R, I> {
    fn read(&mut self, key: &ResourceKey) -> io::Result<Option<NetworkValue>> {
        let (destination, index) = route_key(key)?;
        let (_, row) = self.read_proven(destination, index, None)?;
        Ok(row.map(|r| NetworkValue::Route(r.route)))
    }
    fn read_many(&mut self, keys: &[ResourceKey]) -> io::Result<Vec<Option<NetworkValue>>> {
        read_many_routes(&mut self.rows, keys, |index| {
            self.identity.verify(index).map(Some)
        })
    }
    fn read_owned_routes(&mut self, keys: &[ResourceKey]) -> io::Result<Vec<Option<NetworkValue>>> {
        read_many_owned_routes(&mut self.rows, keys, |index| {
            self.identity.verify(index).map(Some)
        })
    }
    fn compare_exchange_prepared(
        &mut self,
        key: &ResourceKey,
        before: Option<&NetworkValue>,
        after: Option<&NetworkValue>,
        prepare: Option<&mut dyn FnMut() -> io::Result<()>>,
    ) -> Result<(), RouteRefreshError> {
        if before.is_some() == after.is_some() {
            self.prepare_exchange(key, before, prepare)?;
            return self
                .compare_exchange(key, before, after)
                .map_err(Into::into);
        }
        // Check before writing a new intent. The typed read below already
        // checks the row and its identity after that write. When the journal
        // was prepared by the caller, there is no intervening write at all.
        if let Some(prepare) = prepare {
            if self
                .read(key)
                .map_err(RouteRefreshError::Unchanged)?
                .as_ref()
                != before
            {
                return Err(RouteRefreshError::Unchanged(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    nelomai_client_tunnel::redundancy::network::NetworkPreconditionChanged,
                )));
            }
            prepare().map_err(RouteRefreshError::Unchanged)?;
        }
        if let Some(before) = before {
            return self.delete_owned(key, before);
        }
        let absent = RouteRefreshError::Unchanged;
        let (destination, index) = route_key(key).map_err(absent)?;
        let desired = route_value(after, destination, index)
            .map_err(absent)?
            .ok_or_else(|| absent(conflict()))?;
        let (proof, current) = self.read_proven(destination, index, None).map_err(absent)?;
        if current.is_some() {
            return Err(absent(conflict()));
        }
        self.write(
            proof,
            None,
            &Row::static_route(desired.clone(), proof),
            R::create,
        )
    }

    fn compare_exchange(
        &mut self,
        key: &ResourceKey,
        before: Option<&NetworkValue>,
        after: Option<&NetworkValue>,
    ) -> io::Result<()> {
        let (destination, index) = route_key(key)?;
        let before = route_value(before, destination, index)?;
        let after = route_value(after, destination, index)?;
        let (proof, current) = self.read_proven(destination, index, None)?;
        if current.as_ref().map(|r| &r.route) != before {
            return Err(conflict());
        }
        if before == after {
            return Ok(());
        }
        let desired = after.map(|r| Row::static_route(r.clone(), proof));
        match (current.as_ref(), desired.as_ref()) {
            (None, Some(new)) => self.write(proof, None, new, R::create),
            (Some(old), None) => self.write(proof, Some(old), old, R::delete),
            (Some(old), Some(new)) if old.route.gateway == new.route.gateway => {
                self.write(proof, Some(old), new, R::set)
            }
            (Some(old), Some(new)) => {
                self.write(proof, Some(old), old, R::delete)?;
                // A gateway is part of the native key, unlike the stable journal
                // key. An intervening writer must not gain a second next hop.
                let (_, remaining) = self.read_proven(destination, index, Some(proof))?;
                if remaining.is_some() {
                    return Err(conflict());
                }
                self.write(proof, None, new, R::create)
            }
            (None, None) => Ok(()),
        }
        .map_err(Into::into)
    }
}

pub(crate) fn conflict() -> io::Error {
    io::Error::other("member_route_identity_or_ownership_conflict")
}
fn route_key(key: &ResourceKey) -> io::Result<(IpNet, u32)> {
    match key {
        ResourceKey::Route(destination, RouteScope::WindowsInterface(index))
            if *index != 0 && *destination == destination.trunc() =>
        {
            Ok((*destination, *index))
        }
        _ => Err(conflict()),
    }
}
fn route_value(
    value: Option<&NetworkValue>,
    destination: IpNet,
    index: u32,
) -> io::Result<Option<&RouteValue>> {
    match value {
        None => Ok(None),
        Some(NetworkValue::Route(r)) => {
            validate_route(r, destination, index)?;
            Ok(Some(r))
        }
        _ => Err(conflict()),
    }
}
pub(crate) fn validate_route(r: &RouteValue, destination: IpNet, index: u32) -> io::Result<()> {
    if index == 0
        || r.interface != index
        || r.scope != RouteScope::WindowsInterface(index)
        || r.destination != destination
        || destination != destination.trunc()
        || r.gateway.is_some_and(|g| {
            g.is_ipv4() != destination.addr().is_ipv4() || g.is_unspecified() || g.is_multicast()
        })
    {
        return Err(conflict());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::RefCell, rc::Rc};

    #[derive(Default)]
    struct State {
        rows: Vec<Row>,
        writes: Vec<&'static str>,
        events: Vec<&'static str>,
        lost_ack: Option<&'static str>,
        fail_read: bool,
        first_query_failed: bool,
        foreign_at_create: bool,
        disappear_at_create: bool,
        reinsert_at_delete: bool,
    }
    impl State {
        fn start_read(&mut self, event: &'static str) -> io::Result<()> {
            self.events.push(event);
            if std::mem::take(&mut self.first_query_failed) {
                return Err(io::Error::other(WindowsRouteNotRead(
                    io::Error::from_raw_os_error(8),
                )));
            }
            if self.fail_read {
                return Err(io::Error::other("query_failed"));
            }
            Ok(())
        }
    }
    #[derive(Clone, Default)]
    struct Fake(Rc<RefCell<State>>);
    impl Fake {
        fn finish(&self, name: &'static str) -> io::Result<()> {
            let mut s = self.0.borrow_mut();
            s.writes.push(name);
            s.events.push(name);
            if s.lost_ack == Some(name) {
                s.lost_ack = None;
                return Err(io::Error::other("lost_ack"));
            }
            Ok(())
        }
    }
    impl RowIo for Fake {
        fn read(&mut self, destination: IpNet, index: u32) -> io::Result<Vec<Row>> {
            let mut s = self.0.borrow_mut();
            s.start_read("read")?;
            Ok(s.rows
                .iter()
                .filter(|r| r.route.destination == destination && r.route.interface == index)
                .cloned()
                .collect())
        }
        fn read_many(&mut self, keys: &[(IpNet, u32)]) -> io::Result<Vec<Vec<Row>>> {
            let mut s = self.0.borrow_mut();
            s.start_read("batch")?;
            Ok(keys
                .iter()
                .map(|(d, i)| {
                    s.rows
                        .iter()
                        .filter(|r| r.route.destination == *d && r.route.interface == *i)
                        .cloned()
                        .collect()
                })
                .collect())
        }
        fn create(&mut self, row: &Row) -> io::Result<()> {
            let foreign = {
                let mut state = self.0.borrow_mut();
                if !std::mem::take(&mut state.disappear_at_create) {
                    state.rows.push(row.clone());
                }
                std::mem::take(&mut state.foreign_at_create)
            };
            if foreign {
                return Err(io::ErrorKind::AlreadyExists.into());
            }
            self.finish("create")
        }
        fn delete(&mut self, row: &Row) -> io::Result<()> {
            {
                let mut state = self.0.borrow_mut();
                // DeleteIpForwardEntry2 selects by interface, prefix and next hop.
                state.rows.retain(|r| {
                    (r.luid, r.route.destination, r.route.gateway)
                        != (row.luid, row.route.destination, row.route.gateway)
                });
                if std::mem::take(&mut state.reinsert_at_delete) {
                    state.rows.push(row.clone());
                }
            }
            self.finish("delete")
        }
        fn set(&mut self, row: &Row) -> io::Result<()> {
            self.0.borrow_mut().rows[0] = row.clone();
            self.finish("set")
        }
    }
    const PROOF: NativeProof = NativeProof {
        index: 7,
        luid: 700,
    };
    fn proof(_: u32) -> io::Result<NativeProof> {
        Ok(PROOF)
    }
    fn route(v6: bool) -> RouteValue {
        RouteValue {
            destination: if v6 { "2001:db8::/32" } else { "10.0.0.0/8" }
                .parse()
                .unwrap(),
            scope: RouteScope::WindowsInterface(7),
            interface: 7,
            gateway: None,
            metric: 20,
        }
    }
    fn value(r: &RouteValue) -> NetworkValue {
        NetworkValue::Route(r.clone())
    }
    type FakeRoutes = MemberRoutes<Fake, fn(u32) -> io::Result<NativeProof>>;
    fn setup(r: Option<RouteValue>) -> (FakeRoutes, Fake) {
        let f = Fake::default();
        if let Some(r) = r {
            f.0.borrow_mut().rows.push(Row::static_route(r, PROOF));
        }
        (
            MemberRoutes::new(f.clone(), proof as fn(u32) -> io::Result<NativeProof>),
            f,
        )
    }
    #[test]
    fn start_and_refresh_only_compensate_acknowledged_windows_creates() {
        use nelomai_client_tunnel::redundancy::{network::NetworkOwner, Slot};

        for refresh in [false, true] {
            let (system, fake) = setup(None);
            let primary = route(false);
            let added = route(true);
            let mut owner = NetworkOwner::fresh(system, Saved::default());
            let mut plan = Vec::new();
            if refresh {
                plan.push(value(&primary));
                owner.select(Slot::A, plan.clone()).unwrap();
            }
            plan.push(value(&added));
            fake.0.borrow_mut().foreign_at_create = true;
            assert!(owner.select(Slot::A, plan).is_err());
            let external = Row::static_route(added, PROOF);
            assert!(fake.0.borrow().rows.contains(&external));
            assert_eq!(owner.active(), refresh.then_some(Slot::A));
            let (system, store) = owner.into_parts();
            let durable = store.record.clone().unwrap();
            let mut owner = NetworkOwner::recover(system, store, durable).unwrap();
            owner.cleanup().unwrap();
            assert_eq!(fake.0.borrow().rows, [external]);
        }
    }

    #[test]
    fn gateway_refresh_does_not_roll_back_a_rejected_create_over_an_external_next_hop() {
        use nelomai_client_tunnel::redundancy::{network::NetworkOwner, Slot};

        let (system, fake) = setup(None);
        let before = route(false);
        let mut after = before.clone();
        after.gateway = Some("10.0.0.1".parse().unwrap());
        let mut owner = NetworkOwner::fresh(system, Saved::default());
        owner.select(Slot::A, vec![value(&before)]).unwrap();
        fake.0.borrow_mut().foreign_at_create = true;
        assert!(owner.select(Slot::A, vec![value(&after)]).is_err());
        let external = Row::static_route(after, PROOF);
        assert_eq!(fake.0.borrow().rows, [external.clone()]);
        let (system, store) = owner.into_parts();
        let durable = store.record.clone().unwrap();
        let mut owner = NetworkOwner::recover(system, store, durable).unwrap();
        let _ = owner.cleanup();
        assert_eq!(fake.0.borrow().rows, [external]);
    }

    #[test]
    fn candidate_create_conflict_preserves_an_identical_foreign_route_through_stop() {
        use nelomai_client_tunnel::redundancy::{network::NetworkOwner, Slot};

        let (system, fake) = setup(None);
        let a = route(false);
        let b = route(true);
        let mut owner = NetworkOwner::fresh(system, Journal);
        owner.select(Slot::A, vec![value(&a)]).unwrap();
        fake.0.borrow_mut().foreign_at_create = true;

        assert!(owner.stage_candidate_route(Slot::A, Some(&b)).is_err());
        assert_eq!(owner.active(), Some(Slot::A));
        assert_eq!(owner.excluded_routes(), [a]);
        owner.cleanup().unwrap();
        assert_eq!(fake.0.borrow().rows, [Row::static_route(b, PROOF)]);
    }

    #[test]
    fn missing_primary_route_fences_staging_and_relinquishes_deletion_authority() {
        use nelomai_client_tunnel::redundancy::{network::NetworkOwner, Slot};

        let (system, fake) = setup(None);
        let a = route(false);
        let b = route(true);
        let mut owner = NetworkOwner::fresh(system, Journal);
        owner.select(Slot::A, vec![value(&a)]).unwrap();
        fake.0.borrow_mut().rows.clear();

        assert!(owner.stage_candidate_route(Slot::A, Some(&b)).is_err());
        assert!(owner.rollback_candidate_route(Slot::A, Some(&b)).is_err());
        assert!(owner.excluded_routes().is_empty());
        assert_eq!(owner.active(), None);
        assert_eq!(fake.0.borrow().writes, ["create"]);
    }

    #[test]
    fn staging_observes_foreign_native_metadata_at_only_its_verified_key() {
        use nelomai_client_tunnel::redundancy::{network::NetworkOwner, Slot};

        let (system, fake) = setup(None);
        let a = route(false);
        let other = route(true);
        let mut owner = NetworkOwner::fresh(system, Saved::default());
        owner
            .select(Slot::A, vec![value(&a), value(&other)])
            .unwrap();
        fake.0.borrow_mut().rows[0].flags[2] = 1;
        assert!(owner.stage_candidate_route(Slot::A, None).is_err());
        assert_eq!(owner.active(), None);
        assert_eq!(owner.excluded_routes(), [other]);
        fake.0.borrow_mut().rows[0].flags[2] = 0;
        let (system, store) = owner.into_parts();
        let durable = store.record.clone().unwrap();
        let mut recovered = NetworkOwner::recover(system, store, durable).unwrap();
        recovered.cleanup().unwrap();
        assert_eq!(fake.0.borrow().rows, [Row::static_route(a, PROOF)]);
    }

    #[test]
    fn mixed_missing_and_ambiguous_rows_never_restore_deletion_authority() {
        use nelomai_client_tunnel::redundancy::{network::NetworkOwner, Slot};

        for restart in [false, true] {
            let (system, fake) = setup(None);
            let missing = route(false);
            let ambiguous = route(true);
            let external = Row::static_route(missing.clone(), PROOF);
            let mut alternate = ambiguous.clone();
            alternate.gateway = Some("2001:db8::1".parse().unwrap());
            let mut owner = NetworkOwner::fresh(system, Saved::default());
            owner
                .select(Slot::A, vec![value(&missing), value(&ambiguous)])
                .unwrap();
            {
                let mut state = fake.0.borrow_mut();
                state.rows.retain(|row| row != &external);
                state.rows.push(Row::static_route(alternate, PROOF));
            }
            assert!(owner.stage_candidate_route(Slot::A, None).is_err());
            fake.0.borrow_mut().rows.push(external.clone());
            if restart {
                let (system, store) = owner.into_parts();
                let durable = store.record.clone().unwrap();
                owner = NetworkOwner::recover(system, store, durable).unwrap();
            }
            assert!(owner.rollback_candidate_route(Slot::A, None).is_err());
            assert!(owner.cleanup().is_err());
            assert!(
                fake.0.borrow().rows.contains(&external),
                "Stop deleted the identical replacement"
            );
            fake.0.borrow_mut().rows.retain(|row| row == &external);
            assert!(owner.cleanup().is_err());
            assert_eq!(fake.0.borrow().rows, [external]);
            assert_eq!(fake.0.borrow().writes, ["create", "create"]);
            fake.0.borrow_mut().rows.clear();
            owner.cleanup().unwrap();
            assert!(!owner.has_resources());
        }
    }

    #[derive(Default)]
    struct Saved {
        record: Option<nelomai_client_tunnel::redundancy::network::NetworkJournal>,
        reject_candidate_result: Option<Fake>,
        // One-shot storage fault. A true value loses the ACK after publication.
        fail_save: Rc<std::cell::Cell<Option<bool>>>,
    }
    impl nelomai_client_tunnel::redundancy::network::NetworkJournalStore for Saved {
        fn save(
            &mut self,
            journal: &nelomai_client_tunnel::redundancy::network::NetworkJournal,
        ) -> io::Result<()> {
            if let Some(published) = self.fail_save.take() {
                if published {
                    self.record = Some(journal.clone());
                }
                return Err(io::Error::other("checkpoint acknowledgement missing"));
            }
            if self.reject_candidate_result.as_ref().is_some_and(|fake| {
                fake.0
                    .borrow()
                    .rows
                    .iter()
                    .any(|row| row.route == route(true))
            }) {
                self.reject_candidate_result = None;
                return Err(io::Error::other("checkpoint not published"));
            }
            self.record = Some(journal.clone());
            Ok(())
        }
    }

    #[test]
    fn candidate_outcome_is_durable_before_unfencing_the_primary() {
        use nelomai_client_tunnel::redundancy::{network::NetworkOwner, Slot};

        for reject in [false, true] {
            let (system, fake) = setup(None);
            let a = route(false);
            let b = route(true);
            let mut owner = NetworkOwner::fresh(
                system,
                Saved {
                    reject_candidate_result: reject.then(|| fake.clone()),
                    ..Saved::default()
                },
            );
            owner.select(Slot::A, vec![value(&a)]).unwrap();
            if reject {
                fake.0.borrow_mut().foreign_at_create = true;
            } else {
                fake.0.borrow_mut().disappear_at_create = true;
            }
            assert!(owner.stage_candidate_route(Slot::A, Some(&b)).is_err());
            assert_eq!(
                owner.rollback_candidate_route(Slot::A, Some(&b)).is_err(),
                reject,
            );
            if reject {
                owner.cleanup().unwrap();
                assert_eq!(fake.0.borrow().rows, [Row::static_route(b, PROOF)]);
            } else {
                let (_, store) = owner.into_parts();
                let saved = serde_json::to_value(store.record.unwrap()).unwrap();
                assert!(saved.get("route_intents").is_none());
            }
        }
    }

    #[test]
    fn candidate_intent_survives_restart_without_claiming_the_route() {
        use nelomai_client_tunnel::redundancy::{
            network::{NetworkJournal, NetworkOwner},
            Slot,
        };

        for deleting in [false, true] {
            let (system, fake) = setup(None);
            let a = route(false);
            let b = route(true);
            let mut owner = NetworkOwner::fresh(system, Saved::default());
            owner.select(Slot::A, vec![value(&a)]).unwrap();
            if deleting {
                owner.stage_candidate_route(Slot::A, Some(&b)).unwrap();
                fake.0.borrow_mut().reinsert_at_delete = true;
                fake.0.borrow_mut().lost_ack = Some("delete");
                assert!(owner.rollback_candidate_route(Slot::A, Some(&b)).is_err());
            } else {
                fake.0.borrow_mut().lost_ack = Some("create");
                assert!(owner.stage_candidate_route(Slot::A, Some(&b)).is_err());
            }
            let (system, store) = owner.into_parts();
            let saved: NetworkJournal = serde_json::from_slice(
                &serde_json::to_vec(store.record.as_ref().unwrap()).unwrap(),
            )
            .unwrap();
            let mut recovered = NetworkOwner::recover(system, store, saved).unwrap();
            let candidate = Row::static_route(b, PROOF);
            for _ in 0..2 {
                assert!(recovered.cleanup().is_err());
                assert_eq!(fake.0.borrow().rows, [candidate.clone()]);
            }
            // When the unresolved row goes away, the same Stop can finish.
            fake.0.borrow_mut().rows.clear();
            recovered.cleanup().unwrap();
            assert!(!recovered.has_resources());
        }
    }

    #[test]
    fn candidate_rollback_does_not_double_delete_a_reinserted_route() {
        use nelomai_client_tunnel::redundancy::{network::NetworkOwner, Slot};

        let (system, fake) = setup(None);
        let a = route(false);
        let b = route(true);
        let mut owner = NetworkOwner::fresh(system, Journal);
        owner.select(Slot::A, vec![value(&a), value(&b)]).unwrap();
        fake.0.borrow_mut().reinsert_at_delete = true;

        owner.rollback_candidate_route(Slot::A, Some(&b)).unwrap();
        owner.cleanup().unwrap();
        assert_eq!(fake.0.borrow().rows, [Row::static_route(b, PROOF)]);
    }

    #[test]
    fn ambiguous_candidate_delete_cannot_claim_an_identical_replacement_on_retry() {
        use nelomai_client_tunnel::redundancy::{network::NetworkOwner, Slot};

        for rollback in [false, true] {
            for restart in [false, true] {
                let (system, fake) = setup(None);
                let primary = route(false);
                let candidate = route(true);
                let external = Row::static_route(candidate.clone(), PROOF);
                let mut owner = NetworkOwner::fresh(system, Saved::default());
                owner.select(Slot::A, vec![value(&primary)]).unwrap();
                owner
                    .stage_candidate_route(Slot::A, Some(&candidate))
                    .unwrap();
                {
                    let mut state = fake.0.borrow_mut();
                    state.rows.retain(|r| r != &external);
                    for gateway in ["2001:db8::1", "2001:db8::2"] {
                        let mut other = external.clone();
                        other.route.gateway = Some(gateway.parse().unwrap());
                        state.rows.push(other);
                    }
                }
                let first = if rollback {
                    owner.rollback_candidate_route(Slot::A, Some(&candidate))
                } else {
                    owner.cleanup()
                };
                assert!(first.is_err());
                {
                    let mut state = fake.0.borrow_mut();
                    state
                        .rows
                        .retain(|r| r.route.destination != candidate.destination);
                    state.rows.push(external.clone());
                }
                if restart {
                    let (system, store) = owner.into_parts();
                    let durable = store.record.clone().unwrap();
                    owner = NetworkOwner::recover(system, store, durable).unwrap();
                }
                let _ = owner.cleanup();
                assert_eq!(fake.0.borrow().rows, [external.clone()]);
                fake.0.borrow_mut().rows.clear();
                owner.cleanup().unwrap();
            }
        }
    }

    #[test]
    fn owned_census_exit_before_first_fib_retains_routes_for_cold_stop() {
        use nelomai_client_tunnel::redundancy::{network::NetworkOwner, Slot};
        for stage in [true, false] {
            let (native, rows) = setup(None);
            let mut bypass = route(false);
            bypass.destination = "198.51.100.7/32".parse().unwrap();
            bypass.gateway = Some("192.0.2.1".parse().unwrap());
            let other = route(true);
            let plan = vec![value(&bypass), value(&other)];
            let mut live = NetworkOwner::fresh(native, Saved::default());
            live.select(Slot::A, plan.clone()).unwrap();
            let (_, saved) = live.into_parts();
            let record = saved.record.clone().unwrap();
            let exited = MemberRoutes::new(rows.clone(), |_| Err(io::Error::other(WorkerExited)));
            let mut live = NetworkOwner::recover(exited, saved, record).unwrap();
            rows.0.borrow_mut().events.clear();
            let result = if stage {
                live.stage_candidate_route(Slot::A, None)
            } else {
                live.select(Slot::A, plan)
            };
            assert!(result.is_err(), "stage={stage}");
            assert!(rows.0.borrow().events.is_empty());
            let (_, saved) = live.into_parts();
            let record = saved.record.clone().unwrap();
            let mut cold =
                NetworkOwner::recover(MemberRoutes::new(rows.clone(), proof), saved, record)
                    .unwrap();
            cold.cleanup().expect(
                "an aggregate whose first proof saw the child exit never sampled the owned routes",
            );
            assert!(rows.0.borrow().rows.is_empty());
            cold.cleanup().unwrap();
        }
    }

    #[test]
    fn second_unread_key_cannot_cancel_an_owned_census_after_a_replacement() {
        use nelomai_client_tunnel::redundancy::{network::NetworkOwner, Slot};
        struct Sequential(Fake, usize);
        impl Sequential {
            fn next(&mut self) -> io::Result<()> {
                self.1 += 1;
                if self.1 == 2 {
                    return Err(io::Error::other(WindowsRouteNotRead(
                        io::Error::from_raw_os_error(8),
                    )));
                }
                Ok(())
            }
        }
        impl RowIo for Sequential {
            fn read(&mut self, destination: IpNet, index: u32) -> io::Result<Vec<Row>> {
                self.next()?;
                self.0.read(destination, index)
            }
            fn create(&mut self, _: &Row) -> io::Result<()> {
                panic!("read-only census")
            }
            fn set(&mut self, _: &Row) -> io::Result<()> {
                panic!("read-only census")
            }
            fn delete(&mut self, _: &Row) -> io::Result<()> {
                panic!("read-only census")
            }
        }
        impl NetworkSystem for Sequential {
            fn read(&mut self, key: &ResourceKey) -> io::Result<Option<NetworkValue>> {
                self.next()?;
                MemberRoutes::new(self.0.clone(), proof).read(key)
            }
            fn compare_exchange(
                &mut self,
                _: &ResourceKey,
                _: Option<&NetworkValue>,
                _: Option<&NetworkValue>,
            ) -> io::Result<()> {
                panic!("read-only census")
            }
        }
        fn replay<B: NetworkSystem>(backend: impl FnOnce(Sequential) -> B) {
            let (native, rows) = setup(None);
            let mut bypass = route(false);
            bypass.destination = "198.51.100.7/32".parse().unwrap();
            bypass.gateway = Some("192.0.2.1".parse().unwrap());
            let original = Row::static_route(bypass.clone(), PROOF);
            let mut owner = NetworkOwner::fresh(native, Saved::default());
            owner
                .select(Slot::A, vec![value(&bypass), value(&route(true))])
                .unwrap();
            let (_, saved) = owner.into_parts();
            let record = saved.record.clone().unwrap();
            let mut live =
                NetworkOwner::recover(backend(Sequential(rows.clone(), 0)), saved, record).unwrap();
            rows.0.borrow_mut().rows[0].route.metric += 1;
            rows.0.borrow_mut().events.clear();
            assert!(live.stage_candidate_route(Slot::A, None).is_err());
            assert_eq!(rows.0.borrow().events, ["read"]);
            rows.0.borrow_mut().rows[0] = original.clone();
            let (_, saved) = live.into_parts();
            let record = saved.record.clone().unwrap();
            let mut cold =
                NetworkOwner::recover(MemberRoutes::new(rows.clone(), proof), saved, record)
                    .unwrap();
            for _ in 0..2 {
                let result = cold.cleanup();
                assert!(
                    rows.0.borrow().rows.contains(&original),
                    "deleted the reinserted /32"
                );
                assert!(result.is_err());
            }
            rows.0.borrow_mut().rows.clear();
            cold.cleanup().unwrap();
        }
        replay(|sequential| MemberRoutes::new(sequential, proof));
        replay(|sequential| sequential);
    }

    #[test]
    fn batch_worker_exit_is_unread_only_before_observing_addressed_rows() {
        for before_read in [true, false] {
            let mut rows = Fake::default();
            let mut check_count = 0;
            let keys = [value(&route(false)).key(), value(&route(true)).key()];
            let error = read_many_routes(&mut rows, &keys, |index| {
                check_count += 1;
                if before_read || check_count == 2 {
                    return Err(io::Error::other(WorkerExited));
                }
                proof(index).map(Some)
            })
            .unwrap_err();
            assert_eq!(
                error
                    .get_ref()
                    .is_some_and(|e| e.is::<WindowsRouteNotRead>()),
                before_read
            );
            assert_eq!(rows.0.borrow().events.is_empty(), before_read);
        }
    }

    #[test]
    fn physical_route_stop_after_worker_exit_recovers_only_known_ownership() {
        use nelomai_client_tunnel::redundancy::{network::NetworkOwner, Slot};
        #[derive(Clone, Copy, Debug, PartialEq)]
        enum Exit {
            AfterUnread,
            AfterReplacement,
            BeforeFinalRead,
            AfterDelete,
        }
        for exit in [
            Exit::AfterUnread,
            Exit::BeforeFinalRead,
            Exit::AfterReplacement,
            Exit::AfterDelete,
        ] {
            let (native, rows) = setup(None);
            let mut bypass = route(false);
            bypass.destination = "198.51.100.7/32".parse().unwrap();
            bypass.gateway = Some("192.0.2.1".parse().unwrap());
            let original = Row::static_route(bypass.clone(), PROOF);
            let mut owner = NetworkOwner::fresh(native, Saved::default());
            owner.select(Slot::A, vec![value(&bypass)]).unwrap();
            let (_, saved) = owner.into_parts();
            let record = saved.record.clone().unwrap();
            // The delete intent is durable before the first bracketed FIB read.
            // The write verifies immediately before its final read and after dispatch.
            let exit_check = match exit {
                Exit::AfterUnread | Exit::AfterReplacement => 2,
                Exit::BeforeFinalRead => 3,
                Exit::AfterDelete => 4,
            };
            let mut checks = 0;
            let stopping = MemberRoutes::new(rows.clone(), |i| {
                checks += 1;
                if checks == exit_check {
                    return Err(io::Error::other(WorkerExited));
                }
                proof(i)
            });
            let mut owner = NetworkOwner::recover(stopping, saved, record).unwrap();
            {
                let mut state = rows.0.borrow_mut();
                state.events.clear();
                match exit {
                    Exit::AfterUnread => state.first_query_failed = true,
                    Exit::AfterReplacement => state.rows[0].route.metric += 1,
                    Exit::AfterDelete => state.reinsert_at_delete = true,
                    Exit::BeforeFinalRead => (),
                }
            }
            assert!(owner.cleanup().is_err(), "{exit:?}");
            assert_eq!(
                rows.0.borrow().events.contains(&"delete"),
                exit == Exit::AfterDelete
            );
            let (_, saved) = owner.into_parts();
            assert_eq!(checks, exit_check);
            let record = saved.record.clone().unwrap();
            let mut cold =
                NetworkOwner::recover(MemberRoutes::new(rows.clone(), proof), saved, record)
                    .unwrap();
            if matches!(exit, Exit::AfterUnread | Exit::BeforeFinalRead) {
                cold.cleanup()
                    .expect("the untouched acknowledged /32 must retire on Stop");
                assert!(rows.0.borrow().rows.is_empty());
            } else {
                if exit == Exit::AfterReplacement {
                    rows.0.borrow_mut().rows[0] = original.clone();
                }
                for _ in 0..2 {
                    let result = cold.cleanup();
                    assert_eq!(rows.0.borrow().rows, [original.clone()], "{exit:?}");
                    assert!(result.is_err(), "{exit:?}");
                }
                rows.0.borrow_mut().rows.clear();
            }
            cold.cleanup().unwrap();
        }
    }

    #[test]
    fn stop_replays_a_physical_bypass_only_after_an_unread_adapter_query() {
        use nelomai_client_tunnel::redundancy::{network::NetworkOwner, Slot};
        use std::cell::Cell;

        #[derive(Clone, Copy, Debug, PartialEq)]
        enum Fault {
            FirstSample,
            SecondSample,
            ReusedAdapter,
            ChangedRowBeforePostcheck,
        }
        for fault in [
            Fault::FirstSample,
            Fault::SecondSample,
            Fault::ReusedAdapter,
            Fault::ChangedRowBeforePostcheck,
        ] {
            for restart in [false, true] {
                let (system, rows) = setup(None);
                let mut bypass = route(false);
                bypass.destination = "198.51.100.7/32".parse().unwrap();
                bypass.gateway = Some("192.0.2.1".parse().unwrap());
                let original = Row::static_route(bypass.clone(), PROOF);
                let path = physical_snapshot(std::slice::from_ref(&original))
                    .unwrap()
                    .resolve_bypass(bypass.destination)
                    .unwrap();
                let saved = WorkerRouteJournal::default();
                let mut live = NetworkOwner::fresh(system, saved.clone());
                live.select(Slot::A, vec![value(&bypass)]).unwrap();
                drop(live);
                let samples = Cell::new(0);
                let armed = Cell::new(true);
                let read = |index| {
                    crate::member_physical::verify_route_path(
                        &path,
                        true,
                        |_| {
                            let actual = path.proof.identity;
                            if !armed.get() {
                                return Ok(actual);
                            }
                            samples.set(samples.get() + 1);
                            match fault {
                                Fault::SecondSample if samples.get() == 1 => Ok(actual),
                                Fault::ChangedRowBeforePostcheck
                                    if rows.0.borrow().events.is_empty() =>
                                {
                                    Ok(actual)
                                }
                                Fault::ReusedAdapter if samples.get() == 1 => {
                                    let mut reused = actual;
                                    reused.guid[0] ^= 1;
                                    Ok(reused)
                                }
                                _ => Err(io::Error::from_raw_os_error(8)),
                            }
                        },
                        || panic!("Stop verifies only the retained adapter"),
                    )?;
                    proof(index)
                };
                let record = saved.0.borrow().clone();
                let mut stopping = NetworkOwner::recover(
                    MemberRoutes::new(rows.clone(), read),
                    saved.clone(),
                    record,
                )
                .unwrap();
                rows.0.borrow_mut().events.clear();
                if fault == Fault::ChangedRowBeforePostcheck {
                    rows.0.borrow_mut().rows[0].route.metric += 1;
                }
                assert!(stopping.cleanup().is_err(), "{fault:?}, restart={restart}");
                armed.set(false);
                let recoverable = matches!(fault, Fault::FirstSample | Fault::SecondSample);
                assert_eq!(
                    rows.0.borrow().events.is_empty(),
                    fault != Fault::ChangedRowBeforePostcheck,
                    "{fault:?}"
                );
                if !recoverable {
                    rows.0.borrow_mut().rows[0] = original.clone();
                }
                if restart {
                    drop(stopping);
                    let record = saved.0.borrow().clone();
                    stopping = NetworkOwner::recover(
                        MemberRoutes::new(rows.clone(), read),
                        saved.clone(),
                        record,
                    )
                    .unwrap();
                }
                if recoverable {
                    stopping
                        .cleanup()
                        .expect("unread adapter query lost acknowledged bypass");
                } else {
                    for _ in 0..2 {
                        assert!(stopping.cleanup().is_err(), "{fault:?}");
                        assert_eq!(rows.0.borrow().rows, [original.clone()], "{fault:?}");
                    }
                    rows.0.borrow_mut().rows.clear();
                }
                stopping.cleanup().unwrap();
                assert!(rows.0.borrow().rows.is_empty());
            }
        }
    }

    #[test]
    fn stop_retries_after_worker_identity_fails_before_the_first_route_read() {
        use nelomai_client_tunnel::redundancy::{network::NetworkOwner, Slot};
        use std::cell::Cell;

        for before_read in [true, false] {
            let rows = Fake::default();
            let failing = Rc::new(Cell::new(false));
            let fail = failing.clone();
            let observed = rows.clone();
            let system = MemberRoutes::new(rows.clone(), move |_index| {
                if fail.get() && (before_read || !observed.0.borrow().events.is_empty()) {
                    fail.set(false);
                    return Err(io::Error::other(WorkerExited));
                }
                Ok(PROOF)
            });
            let mut bypass = route(false);
            bypass.gateway = Some("192.0.2.1".parse().unwrap());
            let external = Row::static_route(bypass.clone(), PROOF);
            let mut owner = NetworkOwner::fresh(system, Saved::default());
            owner.select(Slot::A, vec![value(&bypass)]).unwrap();
            rows.0.borrow_mut().events.clear();
            if !before_read {
                rows.0.borrow_mut().rows.clear();
            }
            failing.set(true);
            assert!(owner.cleanup().is_err());
            if before_read {
                assert!(rows.0.borrow().events.is_empty(), "no FIB observation");
                owner
                    .cleanup()
                    .expect("repeat must retire untouched physical route");
            } else {
                assert_eq!(rows.0.borrow().events, ["read"]);
                rows.0.borrow_mut().rows.push(external.clone());
                assert!(
                    owner.cleanup().is_err(),
                    "incomplete absence must remain fenced"
                );
                assert_eq!(rows.0.borrow().rows, [external]);
                rows.0.borrow_mut().rows.clear();
                owner.cleanup().unwrap();
            }
            assert!(rows.0.borrow().rows.is_empty());
        }
    }

    #[test]
    fn worker_health_requires_confirmed_absence_after_missing_lookup() {
        use windows_sys::Win32::Foundation::{
            ERROR_FILE_NOT_FOUND, ERROR_NOT_FOUND, ERROR_PATH_NOT_FOUND,
        };
        for code in [ERROR_FILE_NOT_FOUND, ERROR_NOT_FOUND, ERROR_PATH_NOT_FOUND] {
            let classify = |absent| {
                let error =
                    worker_mapping_failure(io::Error::from_raw_os_error(code as i32), || absent);
                crate::PairFailure::io("worker_health", error).worker_link_lost()
            };
            assert!(classify(Ok(true)));
            assert!(!classify(Ok(false)));
            assert!(!classify(Err(io::Error::other("identity conflict"))));
        }
        let error =
            worker_mapping_failure(io::ErrorKind::PermissionDenied.into(), || unreachable!());
        assert!(!crate::PairFailure::io("worker_health", error).worker_link_lost());
    }

    #[test]
    fn stop_retries_only_an_unread_worker_mapping_lookup() {
        use nelomai_client_tunnel::redundancy::{network::NetworkOwner, Slot};
        use std::cell::Cell;
        use windows_sys::Win32::Foundation::{
            ERROR_FILE_NOT_FOUND, ERROR_INVALID_PARAMETER, ERROR_NOT_ENOUGH_MEMORY,
            ERROR_NOT_FOUND, ERROR_PATH_NOT_FOUND,
        };

        const WORKER: InterfaceProof = InterfaceProof {
            index: 11,
            luid: 1100,
            guid: [11; 16],
        };
        const MAPPING: InterfaceIdentity = InterfaceIdentity {
            index: 11,
            luid: 1100,
            guid: [11; 16],
        };
        let unavailable = Err(ERROR_NOT_ENOUGH_MEMORY);
        let wrong_index = Ok(InterfaceIdentity {
            index: 12,
            ..MAPPING
        });
        let wrong_guid = Ok(InterfaceIdentity {
            guid: [12; 16],
            ..MAPPING
        });
        let wrong_luid = Ok(InterfaceIdentity {
            luid: 1200,
            ..MAPPING
        });
        for (case, failed_sample, fault, after_fib, permits_retry) in [
            ("first index query", 1, unavailable, false, true),
            ("second index query", 2, unavailable, false, true),
            ("LUID query", 3, unavailable, false, true),
            ("postcheck after FIB read", 1, unavailable, true, false),
            ("missing index", 1, Err(ERROR_FILE_NOT_FOUND), false, false),
            ("missing LUID", 3, Err(ERROR_NOT_FOUND), false, false),
            (
                "missing mapping",
                1,
                Err(ERROR_PATH_NOT_FOUND),
                false,
                false,
            ),
            (
                "invalid query",
                1,
                Err(ERROR_INVALID_PARAMETER),
                false,
                false,
            ),
            ("changed index", 1, wrong_index, false, false),
            ("changed GUID", 1, wrong_guid, false, false),
            ("changed LUID", 3, wrong_luid, false, false),
        ] {
            for restart in [false, true] {
                let rows = Fake::default();
                let armed = Cell::new(false);
                let verify = |index| {
                    let samples = Cell::new(0);
                    let sample = || {
                        samples.set(samples.get() + 1);
                        let read_fib = !rows.0.borrow().events.is_empty();
                        if armed.get() && read_fib == after_fib {
                            assert!(
                                samples.get() <= failed_sample,
                                "continued lookup after {case}"
                            );
                            if samples.get() == failed_sample {
                                return fault
                                    .map_err(|code| io::Error::from_raw_os_error(code as i32));
                            }
                        }
                        Ok(MAPPING)
                    };
                    verify_worker_mapping(
                        WORKER,
                        |worker_index| {
                            assert_eq!(worker_index, 11);
                            sample()
                        },
                        |luid| {
                            assert_eq!(luid, 1100);
                            sample()
                        },
                    )?;
                    proof(index)
                };
                let mut bypass = route(false);
                bypass.gateway = Some("192.0.2.1".parse().unwrap());
                let exact = Row::static_route(bypass.clone(), PROOF);
                let mut owner =
                    NetworkOwner::fresh(MemberRoutes::new(rows.clone(), verify), Saved::default());
                owner.select(Slot::A, vec![value(&bypass)]).unwrap();
                rows.0.borrow_mut().events.clear();
                if after_fib {
                    rows.0.borrow_mut().rows[0].route.metric += 1;
                }
                armed.set(true);
                assert!(owner.cleanup().is_err(), "{case}");
                assert_eq!(
                    rows.0.borrow().events.as_slice(),
                    if after_fib { &["read"][..] } else { &[] },
                    "{case}"
                );
                assert_eq!(rows.0.borrow().rows.len(), 1);
                if after_fib {
                    // The outside writer restores the exact prior tuple.
                    rows.0.borrow_mut().rows[0] = exact.clone();
                }
                armed.set(false);
                if restart {
                    let (system, store) = owner.into_parts();
                    let durable = store.record.clone().unwrap();
                    owner = NetworkOwner::recover(system, store, durable).unwrap();
                }
                if permits_retry {
                    owner
                        .cleanup()
                        .unwrap_or_else(|error| panic!("{case}, restart={restart}: {error:?}"));
                } else {
                    assert!(owner.cleanup().is_err(), "{case}, restart={restart}");
                    assert_eq!(rows.0.borrow().rows, [exact], "{case}");
                    rows.0.borrow_mut().rows.clear();
                }
                owner.cleanup().unwrap();
                assert!(rows.0.borrow().rows.is_empty());
            }
        }
    }

    #[test]
    fn stop_preserves_reinserted_route_after_nested_identity_read_failure() {
        assert_stop_after_nested_identity_read_failure(false);
    }

    #[test]
    fn stop_retries_owned_route_when_addressed_and_nested_queries_both_failed() {
        assert_stop_after_nested_identity_read_failure(true);
    }

    fn assert_stop_after_nested_identity_read_failure(addressed_query_failed: bool) {
        use nelomai_client_tunnel::redundancy::{
            network::{NetworkOwner, WindowsRouteNotRead},
            Slot,
        };

        struct Backend {
            rows: Fake,
            batched: bool,
            fail_postcheck: bool,
        }

        impl NetworkSystem for Backend {
            fn read(&mut self, key: &ResourceKey) -> io::Result<Option<NetworkValue>> {
                let mut first_check = true;
                let mut identity = |index| {
                    if !std::mem::take(&mut first_check) && std::mem::take(&mut self.fail_postcheck)
                    {
                        // Cold identity validation reads a separate historical Wintun key.
                        return Err(io::Error::other(WindowsRouteNotRead(
                            io::Error::from_raw_os_error(8),
                        )));
                    }
                    proof(index)
                };
                if self.batched {
                    // WorkerIdentity::read uses a one-key batch even in a prepared delete.
                    let values =
                        read_many_routes(&mut self.rows, std::slice::from_ref(key), |i| {
                            identity(i).map(Some)
                        })?;
                    Ok(values.into_iter().next().unwrap())
                } else {
                    MemberRoutes::new(self.rows.clone(), identity).read(key)
                }
            }

            fn compare_exchange(
                &mut self,
                key: &ResourceKey,
                before: Option<&NetworkValue>,
                after: Option<&NetworkValue>,
            ) -> io::Result<()> {
                MemberRoutes::new(self.rows.clone(), proof).compare_exchange(key, before, after)
            }
        }

        for batched in [true, false] {
            let rows = Fake::default();
            let mut bypass = route(false);
            bypass.destination = "198.51.100.7/32".parse().unwrap();
            bypass.gateway = Some("192.0.2.1".parse().unwrap());
            let original = Row::static_route(bypass.clone(), PROOF);
            let system = Backend {
                rows: rows.clone(),
                batched,
                fail_postcheck: false,
            };
            let mut owner = NetworkOwner::fresh(system, Saved::default());
            owner.select(Slot::A, vec![value(&bypass)]).unwrap();
            let foreign = Row::static_route(route(true), PROOF);
            if addressed_query_failed {
                rows.0.borrow_mut().rows.push(foreign.clone());
                rows.0.borrow_mut().first_query_failed = true;
            } else {
                rows.0.borrow_mut().rows[0].route.metric += 1;
            }
            rows.0.borrow_mut().events.clear();
            owner.system_mut().fail_postcheck = true;
            assert!(owner.cleanup().is_err());
            assert!(!owner.system_mut().fail_postcheck);
            assert!(!rows.0.borrow().first_query_failed);
            assert_eq!(
                rows.0.borrow().events,
                [if batched { "batch" } else { "read" }]
            );

            if !addressed_query_failed {
                rows.0.borrow_mut().rows[0] = original.clone();
            }
            let (system, store) = owner.into_parts();
            let durable = store.record.clone().unwrap();
            let mut recovered = NetworkOwner::recover(system, store, durable).unwrap();
            for _ in 0..2 {
                let result = recovered.cleanup();
                if addressed_query_failed {
                    result.expect("both queries failed before any addressed row was observed");
                    assert_eq!(rows.0.borrow().rows, [foreign.clone()], "batched={batched}");
                } else {
                    assert_eq!(
                        rows.0.borrow().rows,
                        [original.clone()],
                        "batched={batched}"
                    );
                    assert!(result.is_err(), "unconfirmed row remains under observation");
                }
            }
            if !addressed_query_failed {
                rows.0.borrow_mut().rows.clear();
                recovered.cleanup().unwrap();
            }
        }
    }

    #[test]
    fn cold_identity_failure_is_unread_only_outside_the_requested_routes() {
        // Cold authority checks can sample historical Wintun rows before
        // reaching the requested physical NIC, even on an earlier precheck.
        let mut tunnel = route(true);
        tunnel.interface = 8;
        tunnel.scope = RouteScope::WindowsInterface(8);
        let physical = route(false);
        for (overlaps, fail_fib) in [(true, false), (false, false), (true, true), (false, true)] {
            let mut keys = vec![value(&physical).key()];
            if overlaps {
                keys.insert(0, value(&tunnel).key());
            }
            let mut rows = Fake::default();
            rows.0.borrow_mut().first_query_failed = fail_fib;
            let mut prior = true;
            let err = scoped_route_read(
                |route| keys.contains(&value(route).key()),
                |observed| {
                    read_many_routes(&mut rows, &keys, |index| {
                        if std::mem::take(&mut prior) {
                            observed(&tunnel);
                        }
                        if index == PROOF.index && !fail_fib {
                            return Err(io::Error::other(WindowsRouteNotRead(
                                io::Error::from_raw_os_error(8),
                            )));
                        }
                        Ok(Some(NativeProof { index, luid: 800 }))
                    })
                },
            )
            .unwrap_err();
            assert_eq!(
                err.get_ref().is_some_and(|e| e.is::<WindowsRouteNotRead>()),
                !overlaps,
                "overlaps={overlaps}, fail_fib={fail_fib}"
            );
            assert_eq!(rows.0.borrow().events.is_empty(), !fail_fib);
        }
    }

    #[test]
    fn cold_stop_replays_only_a_definitely_unread_inner_delete() {
        use nelomai_client_tunnel::redundancy::{network::NetworkOwner, Slot};

        #[derive(Clone, Copy, Debug, PartialEq)]
        enum Fault {
            BothQueriesUnread,
            ReplacementBeforePostcheck,
            UnreadAfterDelete,
            LostDeleteAck,
        }

        struct Cold {
            rows: Fake,
            fault: Option<Fault>,
        }
        impl IdentityCheck for Cold {
            fn verify(&mut self, index: u32) -> io::Result<NativeProof> {
                let mut rows = self.rows.0.borrow_mut();
                match (self.fault, rows.events.last().copied()) {
                    // The outer batch matched. Interrupt only the inner CAS.
                    (Some(Fault::BothQueriesUnread), Some("batch")) => {
                        rows.first_query_failed = true
                    }
                    (Some(Fault::ReplacementBeforePostcheck), Some("batch")) => {
                        rows.rows[0].route.metric += 1
                    }
                    (Some(Fault::UnreadAfterDelete | Fault::LostDeleteAck), Some("batch")) => {
                        rows.reinsert_at_delete = true;
                        if self.fault == Some(Fault::LostDeleteAck) {
                            rows.lost_ack = Some("delete");
                        }
                    }
                    (
                        Some(Fault::BothQueriesUnread | Fault::ReplacementBeforePostcheck),
                        Some("read"),
                    )
                    | (Some(Fault::UnreadAfterDelete), Some("delete")) => {
                        return Err(io::Error::other(WindowsRouteNotRead(
                            io::Error::from_raw_os_error(8),
                        )));
                    }
                    _ => (),
                }
                proof(index)
            }
        }
        impl NetworkSystem for Cold {
            fn read(&mut self, key: &ResourceKey) -> io::Result<Option<NetworkValue>> {
                let mut rows = read_many_routes(&mut self.rows, std::slice::from_ref(key), |i| {
                    proof(i).map(Some)
                })?;
                Ok(rows.pop().unwrap())
            }
            fn compare_exchange(
                &mut self,
                _: &ResourceKey,
                _: Option<&NetworkValue>,
                _: Option<&NetworkValue>,
            ) -> io::Result<()> {
                panic!("cold recovery can only issue prepared deletes")
            }
            fn compare_exchange_prepared(
                &mut self,
                key: &ResourceKey,
                before: Option<&NetworkValue>,
                after: Option<&NetworkValue>,
                prepare: Option<&mut dyn FnMut() -> io::Result<()>>,
            ) -> Result<(), RouteRefreshError> {
                assert!(after.is_none());
                let rows = self.rows.clone();
                delete_worker_route(self, rows, key, before.unwrap(), prepare)
            }
        }

        for fault in [
            Fault::BothQueriesUnread,
            Fault::ReplacementBeforePostcheck,
            Fault::UnreadAfterDelete,
            Fault::LostDeleteAck,
        ] {
            let (native, rows) = setup(None);
            let mut bypass = route(false);
            bypass.destination = "198.51.100.7/32".parse().unwrap();
            bypass.gateway = Some("192.0.2.1".parse().unwrap());
            let original = Row::static_route(bypass.clone(), PROOF);
            let mut live = NetworkOwner::fresh(native, Saved::default());
            live.select(Slot::A, vec![value(&bypass)]).unwrap();
            let (_, saved) = live.into_parts();
            let record = saved.record.clone().unwrap();
            let cold = Cold {
                rows: rows.clone(),
                fault: Some(fault),
            };
            let mut owner = NetworkOwner::recover(cold, saved, record).unwrap();
            rows.0.borrow_mut().events.clear();
            assert!(owner.cleanup().is_err(), "{fault:?}");
            let dispatched = matches!(fault, Fault::UnreadAfterDelete | Fault::LostDeleteAck);
            assert_eq!(
                rows.0.borrow().events.contains(&"delete"),
                dispatched,
                "{fault:?}"
            );
            if fault == Fault::ReplacementBeforePostcheck {
                rows.0.borrow_mut().rows[0] = original.clone();
            }
            let (mut cold, saved) = owner.into_parts();
            cold.fault = None;
            let record = saved.record.clone().unwrap();
            let mut owner = NetworkOwner::recover(cold, saved, record).unwrap();
            if fault == Fault::BothQueriesUnread {
                owner
                    .cleanup()
                    .expect("the acknowledged /32 still belongs to this owner");
                assert!(rows.0.borrow().rows.is_empty());
            } else {
                for _ in 0..2 {
                    assert!(owner.cleanup().is_err(), "{fault:?}");
                    assert_eq!(rows.0.borrow().rows, [original.clone()], "{fault:?}");
                }
                rows.0.borrow_mut().rows.clear();
            }
            owner.cleanup().unwrap();
        }
    }

    #[derive(Default, Clone)]
    struct WorkerRouteJournal(
        Rc<RefCell<nelomai_client_tunnel::redundancy::network::NetworkJournal>>,
    );

    impl nelomai_client_tunnel::redundancy::network::NetworkJournalStore for WorkerRouteJournal {
        fn save(
            &mut self,
            journal: &nelomai_client_tunnel::redundancy::network::NetworkJournal,
        ) -> io::Result<()> {
            *self.0.borrow_mut() = journal.clone();
            Ok(())
        }
    }

    #[test]
    fn worker_source_probes_repeated_retained_evidence_once_and_rechecks_a_newer_metric() {
        use nelomai_client_tunnel::redundancy::network::NetworkJournal;
        let mut route = route(false);
        route.destination = "0.0.0.0/0".parse().unwrap();
        let row = Row::static_route(route, PROOF);
        let path = physical_snapshot(std::slice::from_ref(&row))
            .unwrap()
            .resolve_bypass(row.route.destination)
            .unwrap();
        let mut newer = path.clone();
        newer.proof.metric += 1;
        let mut paths = vec![path.clone(); crate::member_plan::MAX_ROUTES - 1];
        paths.push(newer.clone());
        let record = NetworkJournal::default();
        let mut probes = 0;
        let found = crate::member_physical::verify_independent_path(
            &paths,
            PROOF.index,
            &record.read_view().unwrap(),
            |p| {
                probes += 1;
                if p == &newer {
                    Ok(())
                } else {
                    Err(io::Error::other("old metric"))
                }
            },
        )
        .unwrap();
        assert_eq!(found, &newer);
        assert_eq!(probes, 2, "one native verification per distinct full proof");
    }

    #[test]
    fn worker_source_refresh_uses_the_fresh_default_after_an_external_host_disappears() {
        check_worker_source_refresh(None);
    }

    #[test]
    fn worker_source_precheck_preserves_cold_deletion_of_its_acknowledged_peer() {
        check_worker_source_refresh(Some(false));
    }

    #[test]
    fn worker_source_postcheck_preserves_the_external_peer_through_cold_retries() {
        check_worker_source_refresh(Some(true));
    }

    fn check_worker_source_refresh(fail_after_addressed_read: Option<bool>) {
        use nelomai_client_tunnel::redundancy::{network::NetworkOwner, Slot};
        let rows = Fake::default();
        let mut endpoint = route(false);
        endpoint.destination = "198.51.100.7/32".parse().unwrap();
        endpoint.gateway = Some("192.0.2.1".parse().unwrap());
        let mut peer = endpoint.clone();
        peer.destination = "203.0.113.9/32".parse().unwrap();
        let mut gateway = endpoint.clone();
        gateway.destination = "0.0.0.0/0".parse().unwrap();
        let gateway = Row::static_route(gateway, PROOF);
        let external = Row::static_route(endpoint.clone(), PROOF);
        rows.0
            .borrow_mut()
            .rows
            .extend([gateway.clone(), external.clone()]);
        let snapshot = physical_snapshot(&rows.0.borrow().rows).unwrap();
        let gateway_path = snapshot.resolve_bypass(gateway.route.destination).unwrap();
        let old_path = snapshot.resolve_bypass(endpoint.destination).unwrap();
        let paths = RefCell::new(vec![old_path]);
        let armed = std::cell::Cell::new(false);
        let saved = WorkerRouteJournal::default();
        let identity = |index| {
            let durable = saved.0.borrow();
            let view = durable.read_view()?;
            let paths = paths.borrow();
            let path =
                crate::member_physical::verify_independent_path(&paths, index, &view, |path| {
                    // This accessor decodes only the specified native key.
                    assert!(!view.recorded_routes().any(|r| path.same_native_key(r)));
                    let data = rows.0.borrow();
                    if armed.get()
                        && fail_after_addressed_read == Some(data.events.contains(&"batch"))
                    {
                        return Err(io::Error::other("independent interface check failed"));
                    }
                    let row = data
                        .rows
                        .iter()
                        .find(|r| path.same_native_key(&r.route))
                        .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))?;
                    if row != &path.row {
                        return Err(conflict());
                    }
                    Ok(())
                })?;
            Ok(NativeProof {
                index,
                luid: path.proof.identity.luid,
            })
        };
        let system = MemberRoutes::new(rows.clone(), identity);
        let mut live = NetworkOwner::fresh(system, saved.clone());
        live.select(Slot::A, vec![value(&peer)]).unwrap();
        let original = Row::static_route(peer.clone(), PROOF);
        if fail_after_addressed_read.is_none() {
            rows.0.borrow_mut().rows.retain(|r| r != &external);
            paths.borrow_mut().push(gateway_path);
            live.select(Slot::A, vec![value(&peer), value(&endpoint)])
                .expect(
                    "newly resolved default must supply the identity for installing the host route",
                );
            assert_eq!(live.active(), Some(Slot::A));
            assert!(rows.0.borrow().rows.contains(&external));
        } else {
            if fail_after_addressed_read == Some(true) {
                rows.0
                    .borrow_mut()
                    .rows
                    .iter_mut()
                    .find(|r| **r == original)
                    .unwrap()
                    .route
                    .metric += 1;
            }
            rows.0.borrow_mut().events.clear();
            armed.set(true);
            assert!(live.select(Slot::A, vec![value(&peer)]).is_err());
            assert_eq!(
                rows.0.borrow().events.contains(&"batch"),
                fail_after_addressed_read.unwrap()
            );
            if fail_after_addressed_read == Some(true) {
                *rows
                    .0
                    .borrow_mut()
                    .rows
                    .iter_mut()
                    .find(|r| r.route.destination == peer.destination)
                    .unwrap() = original.clone();
            }
        }
        let (_, saved) = live.into_parts();
        for _ in 0..2 {
            let durable = saved.0.borrow().clone();
            let system = MemberRoutes::new(rows.clone(), proof);
            let mut cold = NetworkOwner::recover(system, saved.clone(), durable).unwrap();
            let result = cold.cleanup();
            if fail_after_addressed_read == Some(true) {
                result.expect_err("cold Stop cannot delete a restored identical peer");
                assert!(rows.0.borrow().rows.contains(&original));
            } else {
                result.expect("all acknowledged routes remain deletable");
                assert!(!rows.0.borrow().rows.contains(&original));
            }
        }
        if fail_after_addressed_read == Some(true) {
            rows.0.borrow_mut().rows.retain(|r| r != &original);
            let durable = saved.0.borrow().clone();
            NetworkOwner::recover(
                MemberRoutes::new(rows.clone(), proof),
                saved.clone(),
                durable,
            )
            .unwrap()
            .cleanup()
            .unwrap();
        }
        let expected = if fail_after_addressed_read.is_none() {
            vec![gateway]
        } else {
            vec![gateway, external]
        };
        assert_eq!(rows.0.borrow().rows, expected);
    }

    #[test]
    fn refresh_revalidates_an_earlier_external_path_after_it_becomes_an_owned_bypass() {
        use nelomai_client_tunnel::redundancy::{network::NetworkOwner, Slot};

        let (system, rows) = setup(None);
        let mut primary = route(false);
        primary.destination = "198.51.100.7/32".parse().unwrap();
        primary.gateway = Some("192.0.2.1".parse().unwrap());
        let mut peer = primary.clone();
        peer.destination = "203.0.113.8/32".parse().unwrap();
        let mut default = primary.clone();
        default.destination = "0.0.0.0/0".parse().unwrap();
        let default = Row::static_route(default, PROOF);
        let external = Row::static_route(peer.clone(), PROOF);
        rows.0
            .borrow_mut()
            .rows
            .extend([default.clone(), external.clone()]);
        let mut owner = NetworkOwner::fresh(system, Saved::default());
        owner.select(Slot::A, vec![value(&primary)]).unwrap();

        let discover = |owner: &mut NetworkOwner<_, _>| {
            crate::member_physical::capture_for_plan(
                owner,
                &[],
                || physical_snapshot(&rows.0.borrow().rows),
                proof,
            )
            .unwrap()
            .resolve_bypass(peer.destination)
            .unwrap()
        };
        let binding = discover(&mut owner);
        assert_eq!(binding.row, external);
        owner.stage_candidate_route(Slot::A, None).unwrap();
        rows.0.borrow_mut().rows.retain(|r| r != &external);
        let underlying = discover(&mut owner);
        assert_eq!(underlying.row, default);
        assert_eq!(peer.gateway, underlying.row.route.gateway);
        assert_eq!(peer.metric, underlying.row.route.metric);
        owner
            .select(Slot::A, vec![value(&primary), value(&peer)])
            .unwrap();
        let read = |path: &crate::member_physical::PhysicalRoute| {
            rows.0
                .borrow()
                .rows
                .iter()
                .find(|r| path.same_native_key(&r.route))
                .cloned()
                .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))
        };
        crate::member_physical::verify_bound_path(&mut owner, &binding, || read(&binding))
            .expect("an unchanged shared key keeps the active pair usable");
        assert_eq!(owner.active(), Some(Slot::A));
        let (system, saved) = owner.into_parts();
        let durable = saved.record.clone().unwrap();
        let view = durable.read_view().unwrap();
        let paths = [binding.clone(), underlying.clone()];
        assert_eq!(
            crate::member_physical::verify_independent_path(&paths, PROOF.index, &view, |_| Ok(()))
                .unwrap(),
            &underlying
        );
        assert!(crate::member_physical::verify_independent_path(
            &paths[..1],
            PROOF.index,
            &view,
            |_| panic!("owned key cannot supply identity")
        )
        .unwrap_err()
        .get_ref()
        .is_some_and(|e| e.is::<WindowsRouteNotRead>()));
        let mut alternate = binding.clone();
        alternate.row.route.gateway = Some("192.0.2.2".parse().unwrap());
        assert_eq!(
            crate::member_physical::verify_independent_path(
                std::slice::from_ref(&alternate),
                PROOF.index,
                &view,
                |_| Ok(())
            )
            .unwrap(),
            &alternate
        );
        let mut owner = NetworkOwner::recover(system, saved, durable).unwrap();
        rows.0.borrow_mut().rows.push(alternate.row.clone());
        crate::member_physical::verify_bound_path(&mut owner, &alternate, || read(&alternate))
            .unwrap();
        assert_eq!(owner.active(), Some(Slot::A));
        rows.0.borrow_mut().rows.retain(|r| r != &alternate.row);
        let (_, saved) = owner.into_parts();
        let durable = saved.record.unwrap();
        let installed = rows.0.borrow().rows.clone();
        for incomplete in [false, true] {
            rows.0.borrow_mut().rows = installed.clone();
            rows.0
                .borrow_mut()
                .rows
                .iter_mut()
                .find(|r| r.route == peer)
                .unwrap()
                .route
                .metric += 1;
            let system = MemberRoutes::new(rows.clone(), proof);
            let saved = Saved {
                record: Some(durable.clone()),
                ..Saved::default()
            };
            let mut owner = NetworkOwner::recover(system, saved, durable.clone()).unwrap();
            assert!(
                crate::member_physical::verify_bound_path(&mut owner, &binding, || {
                    let observed = read(&binding)?;
                    assert_ne!(observed, external);
                    if incomplete {
                        Err(io::Error::other(
                            "interface postcheck failed after reading changed /32",
                        ))
                    } else {
                        Ok(observed)
                    }
                })
                .is_err()
            );
            *rows
                .0
                .borrow_mut()
                .rows
                .iter_mut()
                .find(|r| r.route.destination == peer.destination)
                .unwrap() = external.clone();
            let (system, saved) = owner.into_parts();
            let checkpoint = saved.record.clone().unwrap();
            let mut cold = NetworkOwner::recover(system, saved, checkpoint).unwrap();
            for _ in 0..2 {
                assert_eq!(cold.cleanup().is_err(), incomplete);
                assert_eq!(
                    rows.0.borrow().rows,
                    [default.clone(), external.clone()],
                    "cold Stop deleted the peer /32 seen by the DNS path check"
                );
            }
            rows.0.borrow_mut().rows.retain(|r| r != &external);
            cold.cleanup().unwrap();
        }
    }

    #[test]
    fn bound_path_during_rollback_excludes_an_unacknowledged_creation_at_its_native_key() {
        use nelomai_client_tunnel::redundancy::{network::NetworkOwner, Slot};
        let (system, rows) = setup(None);
        let mut a = route(false);
        a.destination = "198.51.100.7/32".parse().unwrap();
        let mut peer = a.clone();
        peer.destination = "203.0.113.8/32".parse().unwrap();
        peer.gateway = Some("192.0.2.1".parse().unwrap());
        let mut owner = NetworkOwner::fresh(system, Saved::default());
        owner.select(Slot::A, vec![value(&a)]).unwrap();
        rows.0.borrow_mut().lost_ack = Some("create");
        assert!(owner.stage_candidate_route(Slot::A, Some(&peer)).is_err());
        let pending = physical_snapshot(&rows.0.borrow().rows)
            .unwrap()
            .resolve_bypass(peer.destination)
            .unwrap();
        assert!(owner.cleanup_pending());
        assert!(!owner
            .excluded_routes()
            .iter()
            .any(|v| pending.same_native_key(v)));
        assert!(
            crate::member_physical::verify_bound_path(&mut owner, &pending, || panic!(
                "an intent-only row cannot be read as an independent path"
            ))
            .is_err()
        );
        let mut independent = pending.clone();
        independent.row.route.gateway = Some("192.0.2.2".parse().unwrap());
        crate::member_physical::verify_bound_path(&mut owner, &independent, || {
            Ok(independent.row.clone())
        })
        .unwrap();
        assert!(owner.cleanup_pending());
    }

    fn physical_snapshot(rows: &[Row]) -> io::Result<crate::member_physical::PhysicalSnapshot> {
        use crate::member_physical::{
            Family, InterfaceIdentity, InterfaceRecord, PhysicalProof, PhysicalSnapshot,
        };

        PhysicalSnapshot::new(
            rows.to_vec(),
            vec![InterfaceRecord {
                proof: PhysicalProof {
                    identity: InterfaceIdentity {
                        index: PROOF.index,
                        luid: PROOF.luid,
                        guid: [7; 16],
                    },
                    family: Family::V4,
                    metric: 10,
                },
                alias: "Ethernet".into(),
                if_type: 6,
                tunnel_type: 0,
                oper_status: 1,
                status_flags: 1,
            }],
            &[],
        )
        .map_err(io::Error::other)
    }

    #[test]
    fn planning_snapshot_relinquishes_replaced_physical_bypass_before_stop() {
        use nelomai_client_tunnel::redundancy::{network::NetworkOwner, Slot};

        for (absent, restart) in [(false, false), (true, false), (false, true), (true, true)] {
            let (system, fake) = setup(None);
            let mut bypass = route(false);
            bypass.destination = "198.51.100.7/32".parse().unwrap();
            bypass.gateway = Some("192.0.2.1".parse().unwrap());
            let mut other = bypass.clone();
            other.destination = "198.51.100.8/32".parse().unwrap();
            let external = Row::static_route(bypass.clone(), PROOF);
            let mut owner = NetworkOwner::fresh(system, Saved::default());
            owner
                .select(Slot::A, vec![value(&bypass), value(&other)])
                .unwrap();
            let capture = || physical_snapshot(&fake.0.borrow().rows);
            let initial =
                crate::member_physical::capture_for_plan(&mut owner, &[], capture, proof).unwrap();
            assert!(initial.rows().is_empty());
            if absent {
                fake.0.borrow_mut().rows.remove(0);
            } else {
                fake.0.borrow_mut().rows[0].route.metric += 1;
            }
            assert!(
                crate::member_physical::capture_for_plan(&mut owner, &[], capture, proof).is_err()
            );
            assert_eq!(owner.active(), None);
            fake.0
                .borrow_mut()
                .rows
                .retain(|row| row.route.destination != bypass.destination);
            fake.0.borrow_mut().rows.push(external.clone());
            if restart {
                let (system, store) = owner.into_parts();
                let durable = store.record.clone().unwrap();
                owner = NetworkOwner::recover(system, store, durable).unwrap();
            }
            owner.cleanup().unwrap();
            owner.cleanup().unwrap();
            assert_eq!(
                fake.0.borrow().rows,
                [external],
                "absent={absent}, restart={restart}"
            );
        }
    }

    #[test]
    fn unread_planning_snapshot_preserves_bypass_for_retry_and_stop() {
        use nelomai_client_tunnel::redundancy::{
            network::NetworkOwner, network::WindowsRouteNotRead, Slot,
        };

        for restart in [true, false] {
            let (system, fake) = setup(None);
            let mut bypass = route(false);
            bypass.destination = "198.51.100.7/32".parse().unwrap();
            bypass.gateway = Some("192.0.2.1".parse().unwrap());
            let mut owner = NetworkOwner::fresh(system, Saved::default());
            owner.select(Slot::A, vec![value(&bypass)]).unwrap();
            let error = crate::member_physical::capture_for_plan(
                &mut owner,
                &[],
                || {
                    Err(io::Error::other(WindowsRouteNotRead(io::Error::other(
                        "first table unavailable",
                    ))))
                },
                |_| panic!("no FIB data"),
            )
            .unwrap_err();
            assert!(error
                .get_ref()
                .is_some_and(|cause| cause.is::<WindowsRouteNotRead>()));
            if restart {
                let (system, store) = owner.into_parts();
                let durable = store.record.clone().unwrap();
                owner = NetworkOwner::recover(system, store, durable).unwrap();
            } else {
                assert_eq!(
                    owner.active(),
                    Some(Slot::A),
                    "a retry should keep the running primary"
                );
                let capture = || physical_snapshot(&fake.0.borrow().rows);
                crate::member_physical::capture_for_plan(&mut owner, &[], capture, proof).unwrap();
            }
            owner.cleanup().expect("remove the original unchanged /32");
            owner.cleanup().unwrap();
            assert!(fake.0.borrow().rows.is_empty());
        }
    }

    #[test]
    fn unread_planning_snapshot_with_unacknowledged_checkpoint_keeps_recovery_scoped() {
        use nelomai_client_tunnel::redundancy::{
            network::NetworkOwner, network::WindowsRouteNotRead, Slot,
        };

        for (published, restart) in [(false, true), (true, true), (false, false), (true, false)] {
            let (system, fake) = setup(None);
            let mut bypass = route(false);
            bypass.destination = "198.51.100.7/32".parse().unwrap();
            bypass.gateway = Some("192.0.2.1".parse().unwrap());
            let store = Saved::default();
            let fail_save = store.fail_save.clone();
            let mut owner = NetworkOwner::fresh(system, store);
            owner.select(Slot::A, vec![value(&bypass)]).unwrap();
            assert!(crate::member_physical::capture_for_plan(
                &mut owner,
                &[],
                || {
                    fail_save.set(Some(published));
                    Err(io::Error::other(WindowsRouteNotRead(io::Error::other(
                        "first table unavailable",
                    ))))
                },
                |_| panic!("no FIB data"),
            )
            .is_err());
            assert!(
                fail_save.get().is_none(),
                "the cancellation checkpoint must be attempted"
            );
            assert_eq!(
                owner.active(),
                None,
                "a missing journal ACK fences live operations"
            );
            if restart {
                let (system, store) = owner.into_parts();
                let durable = store.record.clone().unwrap();
                owner = NetworkOwner::recover(system, store, durable).unwrap();
                if !published {
                    // The last durable record predates the read result. Its matching row
                    // could have been reinserted during an interrupted observation.
                    for _ in 0..2 {
                        assert!(owner.cleanup().is_err());
                        assert_eq!(
                            fake.0.borrow().rows,
                            [Row::static_route(bypass.clone(), PROOF)]
                        );
                    }
                    fake.0.borrow_mut().rows.clear();
                }
            }
            owner.cleanup().unwrap();
            owner.cleanup().unwrap();
            assert!(fake.0.borrow().rows.is_empty());
        }
    }

    #[test]
    fn incomplete_planning_snapshot_cannot_restore_bypass_deletion_authority_on_restart() {
        use nelomai_client_tunnel::redundancy::{network::NetworkOwner, Slot};

        for identity_failure in [false, true] {
            let (system, fake) = setup(None);
            let mut bypass = route(false);
            bypass.gateway = Some("192.0.2.1".parse().unwrap());
            let external = Row::static_route(bypass.clone(), PROOF);
            let mut owner = NetworkOwner::fresh(system, Saved::default());
            owner.select(Slot::A, vec![value(&bypass)]).unwrap();
            fake.0.borrow_mut().rows.clear();
            let capture = || {
                let v4 = physical_snapshot(&fake.0.borrow().rows)?;
                assert!(v4.rows().is_empty());
                if identity_failure {
                    Ok(v4)
                } else {
                    Err(io::Error::other("IPv6 census failed after IPv4"))
                }
            };
            let identity = |_| {
                assert!(identity_failure);
                Err(io::Error::other("identity unavailable after FIB census"))
            };
            assert!(
                crate::member_physical::capture_for_plan(&mut owner, &[], capture, identity)
                    .is_err()
            );
            fake.0.borrow_mut().rows.push(external.clone());
            let (system, store) = owner.into_parts();
            let durable = store.record.clone().unwrap();
            let mut owner = NetworkOwner::recover(system, store, durable).unwrap();
            for _ in 0..2 {
                assert!(owner.cleanup().is_err());
                assert_eq!(fake.0.borrow().rows, [external.clone()]);
            }
            fake.0.borrow_mut().rows.clear();
            owner.cleanup().unwrap();
        }
    }

    #[test]
    fn split_refresh_does_not_retain_authority_after_incomplete_route_snapshot() {
        use nelomai_client_tunnel::redundancy::{network::NetworkOwner, Slot};

        let (system, fake) = setup(None);
        let primary = route(false);
        let ambiguous = route(true);
        let external = Row::static_route(primary.clone(), PROOF);
        let mut owner = NetworkOwner::fresh(system, Saved::default());
        let plan = vec![value(&primary), value(&ambiguous)];
        owner.select(Slot::A, plan.clone()).unwrap();
        {
            let mut state = fake.0.borrow_mut();
            state.rows.retain(|r| r != &external);
            let mut alternate = ambiguous.clone();
            alternate.gateway = Some("2001:db8::1".parse().unwrap());
            state.rows.push(Row::static_route(alternate, PROOF));
        }
        assert!(owner.select(Slot::A, plan).is_err());
        {
            let mut state = fake.0.borrow_mut();
            state.rows.clear();
            state.rows.push(external.clone());
        }
        let (system, store) = owner.into_parts();
        let durable = store.record.clone().unwrap();
        let mut recovered = NetworkOwner::recover(system, store, durable).unwrap();
        let _ = recovered.cleanup();
        assert_eq!(fake.0.borrow().rows, [external]);
        fake.0.borrow_mut().rows.clear();
        recovered.cleanup().unwrap();
    }

    #[test]
    fn split_refresh_delete_ack_relinquishes_an_immediately_reinserted_row() {
        use nelomai_client_tunnel::redundancy::{network::NetworkOwner, Slot};

        let (system, fake) = setup(None);
        let retained = route(false);
        let removed = route(true);
        let external = Row::static_route(removed.clone(), PROOF);
        let mut owner = NetworkOwner::fresh(system, Saved::default());
        owner
            .select(Slot::A, vec![value(&retained), value(&removed)])
            .unwrap();
        fake.0.borrow_mut().reinsert_at_delete = true;
        let _ = owner.select(Slot::A, vec![value(&retained)]);
        assert!(fake.0.borrow().rows.contains(&external));
        let (system, store) = owner.into_parts();
        let durable = store.record.clone().unwrap();
        let mut recovered = NetworkOwner::recover(system, store, durable).unwrap();
        recovered.cleanup().unwrap();
        assert_eq!(fake.0.borrow().rows, [external]);
    }

    #[test]
    fn stop_relinquishes_windows_route_with_new_native_metadata() {
        use nelomai_client_tunnel::redundancy::{network::NetworkOwner, Slot};

        let (system, fake) = setup(None);
        let primary = route(false);
        let replaced = route(true);
        let mut owner = NetworkOwner::fresh(system, Saved::default());
        owner
            .select(Slot::A, vec![value(&primary), value(&replaced)])
            .unwrap();
        {
            let mut state = fake.0.borrow_mut();
            let foreign = state
                .rows
                .iter_mut()
                .find(|row| row.route == replaced)
                .unwrap();
            foreign.flags[2] = 1;
        }
        let first = owner.cleanup();
        let (system, store) = owner.into_parts();
        let persisted = store.record.clone().unwrap();
        fake.0
            .borrow_mut()
            .rows
            .iter_mut()
            .find(|row| row.route == replaced)
            .unwrap()
            .flags[2] = 0;
        let mut recovered = NetworkOwner::recover(system, store, persisted).unwrap();
        recovered.cleanup().unwrap();
        assert_eq!(fake.0.borrow().rows, [Row::static_route(replaced, PROOF)]);
        first.unwrap();
    }

    #[test]
    fn batch_cleanup_cost_scales_with_interfaces_and_cas_stays_fresh() {
        let f = Fake::default();
        let values: Vec<_> = (0..82)
            .map(|n| {
                let mut r = route(false);
                r.destination = format!("172.16.{n}.0/24").parse().unwrap();
                if n >= 80 {
                    r.interface = 8;
                    r.scope = RouteScope::WindowsInterface(8);
                }
                f.0.borrow_mut().rows.push(Row::static_route(
                    r.clone(),
                    NativeProof {
                        index: r.interface,
                        luid: u64::from(r.interface) * 100,
                    },
                ));
                NetworkValue::Route(r)
            })
            .collect();
        let calls = Rc::new(std::cell::Cell::new(0));
        let stale = Rc::new(std::cell::Cell::new(false));
        let count = calls.clone();
        let changed = stale.clone();
        let mut m = MemberRoutes::new(f.clone(), move |index| {
            count.set(count.get() + 1);
            if count.get() > 4 && !changed.get() {
                return Err(io::Error::other(
                    "per-route discovery exhausted cleanup budget",
                ));
            }
            if changed.get() {
                return Err(conflict());
            }
            Ok(NativeProof {
                index,
                luid: u64::from(index) * 100,
            })
        });
        let keys: Vec<_> = values.iter().map(NetworkValue::key).collect();
        assert_eq!(
            m.read_many(&keys).unwrap(),
            values.iter().cloned().map(Some).collect::<Vec<_>>()
        );
        assert_eq!(
            calls.get(),
            4,
            "two interfaces, attested before and after the batch"
        );
        assert_eq!(f.0.borrow().events, ["batch"]);
        stale.set(true);
        assert!(m
            .compare_exchange(&keys[0], Some(&values[0]), None)
            .is_err());
        assert!(
            f.0.borrow().writes.is_empty(),
            "batch evidence must not authorize later deletion"
        );
    }

    #[test]
    fn batch_uses_one_io_and_keeps_each_interface_check_and_fresh_cas() {
        let v4 = value(&route(false));
        let v6 = value(&route(true));
        let f = Fake::default();
        f.0.borrow_mut().rows = vec![
            Row::static_route(route(false), PROOF),
            Row::static_route(route(true), PROOF),
        ];
        let observed = f.clone();
        let mut m = MemberRoutes::new(f.clone(), move |_| {
            observed.0.borrow_mut().events.push("verify");
            Ok(PROOF)
        });
        assert_eq!(
            m.read_many(&[v6.key(), v4.key(), v4.key()]).unwrap(),
            vec![Some(v6), Some(v4.clone()), Some(v4.clone())]
        );
        assert_eq!(f.0.borrow().events, ["verify", "batch", "verify"]);
        f.0.borrow_mut().rows.clear();
        assert!(m.compare_exchange(&v4.key(), Some(&v4), None).is_err());
        assert!(f.0.borrow().writes.is_empty());
        assert!(f.0.borrow().events.ends_with(&["verify", "read", "verify"]));
    }

    #[test]
    fn batch_rejects_duplicate_foreign_rows_and_identity_changes() {
        for fault in 0..4 {
            let r = route(false);
            let f = Fake::default();
            let mut row = Row::static_route(r.clone(), PROOF);
            if fault == 1 {
                row.protocol = 2;
            }
            f.0.borrow_mut().rows.push(row.clone());
            if fault == 0 {
                f.0.borrow_mut().rows.push(row);
            }
            f.0.borrow_mut().fail_read = fault == 3;
            let observed = f.clone();
            let mut m = MemberRoutes::new(f.clone(), move |_| {
                let mut state = observed.0.borrow_mut();
                let changed = fault == 2 && state.events.contains(&"batch");
                state.events.push("verify");
                Ok(NativeProof {
                    luid: if changed { 701 } else { 700 },
                    ..PROOF
                })
            });
            assert!(m.read_many(&[value(&r).key()]).is_err(), "fault {fault}");
            assert_eq!(f.0.borrow().events, ["verify", "batch", "verify"]);
            assert!(f.0.borrow().writes.is_empty());
        }
    }

    #[test]
    fn batch_absence_requires_empty_rows_and_unchanged_live_or_absent_proof() {
        let key = value(&route(false)).key();
        for transition in 0..4 {
            let mut rows = Fake::default();
            let mut calls = 0;
            let result = read_many_routes(&mut rows, std::slice::from_ref(&key), |_| {
                calls += 1;
                Ok(match transition {
                    0 => None,
                    1 => Some(PROOF),
                    2 if calls == 1 => None,
                    3 if calls == 2 => None,
                    _ => Some(PROOF),
                })
            });
            if transition < 2 {
                assert_eq!(result.unwrap(), vec![None]);
            } else {
                assert!(result.is_err(), "transition {transition}");
            }
            assert_eq!(calls, 2);
            assert_eq!(rows.0.borrow().events, ["batch"]);
            assert!(rows.0.borrow().writes.is_empty());
        }
        let mut rows = Fake::default();
        rows.0
            .borrow_mut()
            .rows
            .push(Row::static_route(route(false), PROOF));
        assert!(read_many_routes(&mut rows, &[key], |_| Ok(None)).is_err());
        assert!(rows.0.borrow().writes.is_empty());
    }

    #[test]
    fn batch_rejects_incomplete_transport_results_after_rechecking_identity() {
        struct Incomplete(Fake);
        impl RowIo for Incomplete {
            fn read(&mut self, d: IpNet, i: u32) -> io::Result<Vec<Row>> {
                self.0.read(d, i)
            }
            fn read_many(&mut self, _: &[(IpNet, u32)]) -> io::Result<Vec<Vec<Row>>> {
                Ok(vec![])
            }
            fn create(&mut self, _: &Row) -> io::Result<()> {
                panic!("read only")
            }
            fn delete(&mut self, _: &Row) -> io::Result<()> {
                panic!("read only")
            }
            fn set(&mut self, _: &Row) -> io::Result<()> {
                panic!("read only")
            }
        }
        let mut checks = 0;
        let mut m = MemberRoutes::new(Incomplete(Fake::default()), |_| {
            checks += 1;
            Ok(PROOF)
        });
        assert!(m.read_many(&[value(&route(false)).key()]).is_err());
        assert_eq!(checks, 2);
    }

    #[test]
    fn absent_member_row_requires_positive_identity_empty_rows_and_second_absence() {
        let key = value(&route(false)).key();
        let mut rows = Fake::default();
        assert_eq!(
            read_absent_route(&mut rows, &key, || Ok(true)).unwrap(),
            None
        );
        assert!(read_absent_route(&mut rows, &key, || Ok(false)).is_err());
        assert!(read_absent_route(&mut rows, &key, || Err(
            io::ErrorKind::PermissionDenied.into()
        ))
        .is_err());
        let mut calls = 0;
        assert!(read_absent_route(&mut rows, &key, || {
            calls += 1;
            Ok(calls == 1)
        })
        .is_err());
        rows.0.borrow_mut().fail_read = true;
        assert!(read_absent_route(&mut rows, &key, || Ok(true)).is_err());
        rows.0.borrow_mut().fail_read = false;
        rows.0
            .borrow_mut()
            .rows
            .push(Row::static_route(route(false), PROOF));
        assert!(read_absent_route(&mut rows, &key, || Ok(true)).is_err());
        assert!(rows.0.borrow().writes.is_empty());
    }
    #[test]
    fn network_owner_promotes_after_owned_interface_rows_vanish_without_recreating_them() {
        use nelomai_client_tunnel::redundancy::{network::NetworkOwner, Slot};
        struct System {
            normal: MemberRoutes<Fake, Box<dyn FnMut(u32) -> io::Result<NativeProof>>>,
            rows: Fake,
            absent: Rc<RefCell<bool>>,
        }
        impl NetworkSystem for System {
            fn read(&mut self, key: &ResourceKey) -> io::Result<Option<NetworkValue>> {
                if route_key(key)?.1 == 7 && *self.absent.borrow() {
                    return read_absent_route(&mut self.rows, key, || Ok(*self.absent.borrow()));
                }
                self.normal.read(key)
            }
            fn compare_exchange(
                &mut self,
                key: &ResourceKey,
                before: Option<&NetworkValue>,
                after: Option<&NetworkValue>,
            ) -> io::Result<()> {
                if route_key(key)?.1 == 7 && *self.absent.borrow() {
                    return if before.is_none() && after.is_none() && self.read(key)?.is_none() {
                        Ok(())
                    } else {
                        Err(conflict())
                    };
                }
                self.normal.compare_exchange(key, before, after)
            }
        }
        for foreign in [false, true] {
            let rows = Fake::default();
            let absent = Rc::new(RefCell::new(false));
            let check = absent.clone();
            let normal = MemberRoutes::new(
                rows.clone(),
                Box::new(move |index| {
                    if index == 7 && *check.borrow() {
                        return Err(conflict());
                    }
                    Ok(NativeProof {
                        index,
                        luid: u64::from(index) * 100,
                    })
                }) as Box<dyn FnMut(u32) -> io::Result<NativeProof>>,
            );
            let mut owner = NetworkOwner::fresh(
                System {
                    normal,
                    rows: rows.clone(),
                    absent: absent.clone(),
                },
                Journal,
            );
            let a = route(false);
            let mut b = a.clone();
            b.interface = 8;
            b.scope = RouteScope::WindowsInterface(8);
            b.metric = 200;
            owner.select(Slot::A, vec![value(&a), value(&b)]).unwrap();
            *absent.borrow_mut() = true;
            rows.0.borrow_mut().rows.retain(|r| r.route.interface != 7);
            if foreign {
                rows.0.borrow_mut().rows.push(Row::static_route(
                    a.clone(),
                    NativeProof {
                        index: 7,
                        luid: 999,
                    },
                ));
            }
            rows.0.borrow_mut().writes.clear();
            b.metric = 20;
            let result = owner.select(Slot::B, vec![value(&b)]);
            if foreign {
                assert!(result.is_err());
                assert!(rows.0.borrow().writes.is_empty());
            } else {
                result.unwrap();
                assert_eq!(owner.active(), Some(Slot::B));
                assert_eq!(
                    rows.0.borrow().rows,
                    vec![Row::static_route(
                        b,
                        NativeProof {
                            index: 8,
                            luid: 800
                        }
                    )]
                );
                assert_eq!(rows.0.borrow().writes, ["set"]);
            }
        }
    }
    #[test]
    fn create_read_delete_both_families() {
        for v6 in [false, true] {
            let r = value(&route(v6));
            let key = r.key();
            let f = Fake::default();
            let observed = f.clone();
            let mut m = MemberRoutes::new(f.clone(), move |_| {
                observed.0.borrow_mut().events.push("verify");
                Ok(PROOF)
            });
            assert_eq!(m.read(&key).unwrap(), None);
            m.compare_exchange(&key, None, Some(&r)).unwrap();
            assert_eq!(m.read(&key).unwrap(), Some(r.clone()));
            assert_eq!(
                f.0.borrow().events,
                [
                    "verify", "read", "verify", // independent read
                    "verify", "read", "verify", "verify", "read", "create", "verify", // CAS
                    "verify", "read", "verify", // applied readback
                ],
                "identity brackets the CAS and the last FIB read precedes dispatch"
            );
            m.compare_exchange(&key, Some(&r), None).unwrap();
            assert_eq!(m.read(&key).unwrap(), None);
            assert_eq!(f.0.borrow().writes, ["create", "delete"]);
        }
    }
    #[test]
    fn metric_replacement_uses_set_gateway_replacement_delete_create() {
        for change_after_delete in [false, true] {
            let old = route(false);
            let f = Fake::default();
            f.0.borrow_mut()
                .rows
                .push(Row::static_route(old.clone(), PROOF));
            let observed = f.clone();
            let mut recycled = false;
            let mut m = MemberRoutes::new(f.clone(), move |_| {
                let mut state = observed.0.borrow_mut();
                if change_after_delete && state.events.ends_with(&["delete", "verify"]) {
                    recycled = true;
                }
                state.events.push("verify");
                Ok(NativeProof {
                    luid: if recycled { 701 } else { PROOF.luid },
                    ..PROOF
                })
            });
            let mut new = old.clone();
            new.metric = 50;
            m.compare_exchange(&value(&old).key(), Some(&value(&old)), Some(&value(&new)))
                .unwrap();
            assert_eq!(f.0.borrow().writes, ["set"]);
            f.0.borrow_mut().events.clear();
            let mut next = new.clone();
            next.gateway = Some("10.0.0.1".parse().unwrap());
            let result =
                m.compare_exchange(&value(&old).key(), Some(&value(&new)), Some(&value(&next)));
            if change_after_delete {
                assert!(result.is_err());
                assert_eq!(f.0.borrow().writes, ["set", "delete"]);
                assert!(f.0.borrow().rows.is_empty());
                assert_eq!(
                    f.0.borrow().events,
                    ["verify", "read", "verify", "verify", "read", "delete", "verify", "verify"],
                    "retained proof must reject reuse before the gateway read"
                );
            } else {
                result.unwrap();
                assert_eq!(f.0.borrow().writes, ["set", "delete", "create"]);
                assert_eq!(
                    f.0.borrow().events,
                    [
                        "verify", "read", "verify", // initial row
                        "verify", "read", "delete", "verify", // old gateway
                        "verify", "read", "verify", // absence under original proof
                        "verify", "read", "create", "verify", // new gateway
                    ]
                );
            }
        }
    }
    #[test]
    fn expected_absence_never_adopts_even_identical_static_row() {
        let r = value(&route(false));
        let (mut m, f) = setup(Some(route(false)));
        assert!(m.compare_exchange(&r.key(), None, Some(&r)).is_err());
        assert!(f.0.borrow().writes.is_empty());
    }

    #[test]
    fn prepared_mutations_bracket_the_journal_and_keep_the_final_fib_check() {
        let v = value(&route(false));
        let (mut owner, rows) = setup(None);
        let mut checkpoint = || {
            rows.0.borrow_mut().events.push("save");
            Ok(())
        };
        owner
            .compare_exchange_prepared(&v.key(), None, Some(&v), Some(&mut checkpoint))
            .unwrap();
        assert_eq!(
            rows.0.borrow().events,
            ["read", "save", "read", "read", "create"]
        );
        rows.0.borrow_mut().events.clear();
        owner
            .compare_exchange_prepared(&v.key(), Some(&v), None, None)
            .unwrap();
        assert_eq!(rows.0.borrow().events, ["read", "read", "delete"]);
        let mut competing_writer = || {
            rows.0
                .borrow_mut()
                .rows
                .push(Row::static_route(route(false), PROOF));
            Ok(())
        };
        rows.0.borrow_mut().events.clear();
        assert!(owner
            .compare_exchange_prepared(&v.key(), None, Some(&v), Some(&mut competing_writer))
            .is_err());
        assert_eq!(rows.0.borrow().events, ["read", "read"]);
        assert_eq!(rows.0.borrow().rows.len(), 1);
    }

    #[test]
    fn final_interface_check_does_not_hide_a_concurrent_route_replacement() {
        let original = route(false);
        let old = value(&original);
        let mut metric = original.clone();
        metric.metric += 1;
        let metric = value(&metric);
        let mut gateway = original.clone();
        gateway.gateway = Some("10.0.0.1".parse().unwrap());
        let gateway = value(&gateway);
        for (operation, before, after, prepared) in [
            ("prepared delete", Some(&old), None, true),
            ("competing create", None, Some(&old), true),
            ("delete", Some(&old), None, false),
            ("set", Some(&old), Some(&metric), false),
            ("gateway replacement", Some(&old), Some(&gateway), false),
        ] {
            let (_, rows) = setup(before.map(|_| original.clone()));
            let mut foreign = Row::static_route(original.clone(), PROOF);
            foreign.route.metric += 100;
            if before.is_none() {
                foreign.route.gateway = Some("10.0.0.2".parse().unwrap());
            }
            let expected = foreign.clone();
            let observed = rows.clone();
            let mut routes = MemberRoutes::new(rows.clone(), move |_| {
                let mut state = observed.0.borrow_mut();
                if state.events.iter().filter(|&&e| e == "read").count() == 1
                    && state.events.ends_with(&["read", "verify"])
                {
                    state.rows = vec![foreign.clone()];
                }
                state.events.push("verify");
                Ok(PROOF)
            });
            let result = if prepared {
                routes
                    .compare_exchange_prepared(&old.key(), before, after, None)
                    .map_err(io::Error::from)
            } else {
                routes.compare_exchange(&old.key(), before, after)
            };
            assert_eq!(rows.0.borrow().rows, [expected], "{operation}");
            assert!(result.is_err(), "{operation}");
            assert!(rows.0.borrow().writes.is_empty(), "{operation}");
        }
    }
    #[test]
    fn duplicate_rows_and_distinct_next_hops_are_ambiguous() {
        for different in [false, true] {
            let r = route(false);
            let (mut m, f) = setup(Some(r.clone()));
            let mut other = r.clone();
            if different {
                other.gateway = Some("10.0.0.1".parse().unwrap());
            }
            f.0.borrow_mut().rows.push(Row::static_route(other, PROOF));
            assert!(m.read(&value(&r).key()).is_err());
            assert!(m
                .compare_exchange(&value(&r).key(), Some(&value(&r)), None)
                .is_err());
            assert!(f.0.borrow().writes.is_empty());
        }
    }
    #[test]
    fn foreign_metadata_and_recycled_luid_are_never_owned() {
        for n in 0..10 {
            let r = route(false);
            let (mut m, f) = setup(Some(r.clone()));
            {
                let mut s = f.0.borrow_mut();
                let row = &mut s.rows[0];
                match n {
                    0 => row.protocol = 2,
                    1 => row.origin = 2,
                    2 => row.site_prefix_length = 1,
                    3 => row.valid_lifetime = 30,
                    4 => row.preferred_lifetime = 30,
                    5..=8 => row.flags[n - 5] = 1,
                    _ => row.luid += 1,
                }
            }
            assert!(m.read(&value(&r).key()).is_err(), "metadata {n}");
            assert!(m
                .compare_exchange(&value(&r).key(), Some(&value(&r)), None)
                .is_err());
            assert!(f.0.borrow().writes.is_empty());
        }
    }
    #[test]
    fn lost_ack_requires_readback_not_blind_retry() {
        let r = value(&route(false));
        let (mut m, f) = setup(None);
        f.0.borrow_mut().lost_ack = Some("create");
        assert!(m.compare_exchange(&r.key(), None, Some(&r)).is_err());
        assert_eq!(m.read(&r.key()).unwrap(), Some(r.clone()));
        assert!(m.compare_exchange(&r.key(), None, Some(&r)).is_err());
        assert_eq!(f.0.borrow().writes, ["create"]);
    }
    #[test]
    fn gateway_delete_lost_ack_does_not_continue_creating() {
        let old = route(false);
        let mut new = old.clone();
        new.gateway = Some("10.0.0.1".parse().unwrap());
        let (mut m, f) = setup(Some(old.clone()));
        f.0.borrow_mut().lost_ack = Some("delete");
        assert!(m
            .compare_exchange(&value(&old).key(), Some(&value(&old)), Some(&value(&new)))
            .is_err());
        assert_eq!(m.read(&value(&old).key()).unwrap(), None);
        assert_eq!(f.0.borrow().writes, ["delete"]);
    }
    #[test]
    fn missing_interface_and_query_failure_are_not_absence() {
        let f = Fake::default();
        let mut m = MemberRoutes::new(f.clone(), |_| Err(io::Error::other("missing_interface")));
        let r = value(&route(false));
        assert!(m.read(&r.key()).is_err());
        assert!(m.compare_exchange(&r.key(), None, Some(&r)).is_err());
        assert!(f.0.borrow().writes.is_empty());
        let f = Fake::default();
        let observed = f.clone();
        let mut m = MemberRoutes::new(f.clone(), move |_| {
            observed.0.borrow_mut().events.push("verify");
            Ok(PROOF)
        });
        f.0.borrow_mut().fail_read = true;
        assert!(m.read(&r.key()).is_err());
        assert_eq!(f.0.borrow().events, ["verify", "read", "verify"]);
    }
    #[test]
    fn wrong_family_noncanonical_and_wrong_scope_have_no_effects() {
        for n in 0..4 {
            let (mut m, f) = setup(None);
            let mut r = route(false);
            match n {
                0 => r.gateway = Some("::1".parse().unwrap()),
                1 => r.scope = RouteScope::Member(7),
                2 => r.destination = "10.1.1.1/8".parse().unwrap(),
                _ => r.interface = 8,
            }
            let r = value(&r);
            assert!(m.compare_exchange(&r.key(), None, Some(&r)).is_err());
            assert!(f.0.borrow().writes.is_empty());
        }
    }
    #[test]
    fn identity_change_after_read_is_not_published() {
        for compare_exchange in [false, true] {
            let f = Fake::default();
            let observed = f.clone();
            let mut m = MemberRoutes::new(f.clone(), move |_| {
                Ok(NativeProof {
                    luid: if observed.0.borrow().events.contains(&"read") {
                        701
                    } else {
                        PROOF.luid
                    },
                    ..PROOF
                })
            });
            let r = value(&route(false));
            if compare_exchange {
                assert!(m.compare_exchange(&r.key(), None, Some(&r)).is_err());
            } else {
                assert!(m.read(&r.key()).is_err());
            }
            assert_eq!(f.0.borrow().events, ["read"]);
            assert!(f.0.borrow().writes.is_empty());
        }
    }
    #[test]
    fn changed_identity_after_write_is_error_with_effect_retained_for_readback() {
        let f = Fake::default();
        let observed = f.clone();
        let mut m = MemberRoutes::new(f.clone(), move |_| {
            if observed.0.borrow().writes.is_empty() {
                Ok(PROOF)
            } else {
                Err(io::Error::other("interface_gone"))
            }
        });
        let r = value(&route(false));
        assert!(m.compare_exchange(&r.key(), None, Some(&r)).is_err());
        assert_eq!(f.0.borrow().writes, ["create"]);
        assert_eq!(f.0.borrow().rows.len(), 1);
        assert!(m.read(&r.key()).is_err()); // disappearance isn't proof of absence
    }
    #[test]
    fn wrong_expected_and_mismatched_resource_key_cannot_mutate() {
        let old = route(false);
        let (mut m, f) = setup(Some(old.clone()));
        let mut wrong = old.clone();
        wrong.metric += 1;
        assert!(m
            .compare_exchange(&value(&old).key(), Some(&value(&wrong)), None)
            .is_err());
        assert!(m
            .compare_exchange(&value(&route(true)).key(), Some(&value(&old)), None)
            .is_err());
        assert!(f.0.borrow().writes.is_empty());
        m.compare_exchange(&value(&old).key(), Some(&value(&old)), Some(&value(&old)))
            .unwrap();
        assert!(f.0.borrow().writes.is_empty());
    }
    #[test]
    fn unrelated_interface_and_destination_do_not_conflict() {
        let (mut m, f) = setup(None);
        let mut other_if = route(false);
        other_if.interface = 8;
        other_if.scope = RouteScope::WindowsInterface(8);
        let other_dest = route(true);
        f.0.borrow_mut().rows = vec![
            Row::static_route(other_if, PROOF),
            Row::static_route(other_dest, PROOF),
        ];
        let r = value(&route(false));
        m.compare_exchange(&r.key(), None, Some(&r)).unwrap();
        assert_eq!(m.read(&r.key()).unwrap(), Some(r));
        assert_eq!(f.0.borrow().rows.len(), 3);
    }
    #[test]
    fn set_and_delete_lost_ack_remain_observable() {
        let old = route(false);
        let (mut m, f) = setup(Some(old.clone()));
        let mut new = old.clone();
        new.metric += 1;
        let key = value(&old).key();
        f.0.borrow_mut().lost_ack = Some("set");
        assert!(m
            .compare_exchange(&key, Some(&value(&old)), Some(&value(&new)))
            .is_err());
        assert_eq!(m.read(&key).unwrap(), Some(value(&new)));
        f.0.borrow_mut().lost_ack = Some("delete");
        assert!(m.compare_exchange(&key, Some(&value(&new)), None).is_err());
        assert_eq!(m.read(&key).unwrap(), None);
    }
    #[derive(Default)]
    struct Journal;
    impl nelomai_client_tunnel::redundancy::network::NetworkJournalStore for Journal {
        fn save(
            &mut self,
            _: &nelomai_client_tunnel::redundancy::network::NetworkJournal,
        ) -> io::Result<()> {
            Ok(())
        }
    }
    #[test]
    fn network_owner_resolves_create_lost_ack_and_partial_gateway_cleanup() {
        use nelomai_client_tunnel::redundancy::network::NetworkOwner;
        let (m, f) = setup(None);
        let mut owner = NetworkOwner::fresh(m, Journal);
        let r = value(&route(false));
        f.0.borrow_mut().lost_ack = Some("create");
        assert!(owner.prepare(vec![r.clone()]).is_err());
        assert_eq!(
            owner.cleanup().unwrap_err().to_string(),
            "network_route_ownership_unconfirmed"
        );
        assert_eq!(f.0.borrow().writes, ["create"]);
        f.0.borrow_mut().rows.clear();
        owner.cleanup().unwrap();
        assert!(!owner.has_resources());

        let (m, f) = setup(None);
        let mut owner = NetworkOwner::fresh(m, Journal);
        owner.prepare(vec![r.clone()]).unwrap();
        let mut next = route(false);
        next.gateway = Some("10.0.0.1".parse().unwrap());
        f.0.borrow_mut().lost_ack = Some("delete");
        assert!(owner.prepare(vec![value(&next)]).is_err());
        owner.cleanup().unwrap();
        assert!(!owner.has_resources());
        assert!(f.0.borrow().rows.is_empty());
    }
}
