//! Original BFE engines for the one-TUN owner; same v2 codec/arbitration checks.
use super::member_carrier_guard::{
    validate_arbitration_with_keys, NativeApi, TerminalNativeApi, Wfp,
};
use crate::{
    member_carrier_guard::{Action, GuardError, Key, Result, SessionKind, Snapshot},
    member_worker_guard::{keys, Model, Plan},
};
use std::{collections::BTreeMap, io};

pub(crate) struct Guard {
    io: Wfp,
    pub current: Model,
    ids: BTreeMap<Key, u64>,
    failure: Option<GuardError>,
    begin_timed_out: bool,
    closed: bool,
    plan: Option<Plan>,
}
fn denied(_: impl std::fmt::Debug) -> GuardError {
    GuardError::Conflict
}
impl Guard {
    pub(crate) fn open(model: Model) -> Result<Self> {
        if model.interface.is_some() {
            return Err(GuardError::Invalid);
        }
        let io = Wfp::open_worker(model.scope.clone())?;
        let mut guard = Self {
            io,
            current: model,
            ids: BTreeMap::new(),
            failure: None,
            begin_timed_out: false,
            closed: false,
            plan: None,
        };
        let expected = guard.current.snapshot()?;
        guard.transaction(SessionKind::StaticBase, true, |g| {
            if g.read(SessionKind::StaticBase)? != expected {
                return Err(GuardError::Conflict);
            }
            Ok(())
        })?;
        Ok(guard)
    }
    fn transaction<T>(
        &mut self,
        kind: SessionKind,
        readonly: bool,
        action: impl FnOnce(&mut Self) -> Result<T>,
    ) -> Result<T> {
        if let Err(error) = self.io.begin(kind, readonly) {
            self.failure = Some(GuardError::Conflict);
            // Begin did not acquire a transaction. Closing a dynamic session
            // here can block indefinitely behind the same BFE writer. Fence
            // the guard and let the original worker retire it after Stop.
            self.begin_timed_out =
                error == GuardError::Native(crate::member_diagnostic::FWP_E_TIMEOUT);
            if !self.begin_timed_out {
                let _ = self
                    .io
                    .retire_worker_permits_until(std::time::Instant::now());
            }
            return Err(error);
        }
        let mut transaction = WorkerTransaction {
            guard: self,
            kind,
            finished: false,
        };
        let value = action(transaction.guard)?;
        transaction.guard.io.commit(kind)?;
        #[cfg(test)]
        if kind == SessionKind::DynamicPermits
            && super::member_worker_factory_native_tests::STOP_FAULT.with(|fault| {
                use super::member_worker_factory_native_tests::StopFault;
                match fault.get() {
                    Some(StopFault::GuardWithdrawal) => {
                        fault.set(None);
                        true
                    }
                    Some(StopFault::GuardWithdrawalBudgetExhausted) => {
                        fault.set(Some(StopFault::RouteBudgetExhausted));
                        true
                    }
                    _ => false,
                }
            })
        {
            return Err(GuardError::Conflict);
        }
        transaction.finished = true;
        Ok(value)
    }

    fn read(&mut self, kind: SessionKind) -> Result<Snapshot> {
        let mut actual = Model::empty(self.current.scope.clone()).snapshot()?;
        let k = keys(&self.current.scope)?;
        actual.sublayer = self.io.sublayer(kind, k.sublayer)?;
        for key in k.filters {
            if let Some(filter) = self.io.filter(kind, key, k.sublayer)? {
                if self.ids.get(&key) != Some(&filter.id) {
                    return Err(GuardError::Conflict);
                }
                actual.filters.push(filter.policy);
            }
        }
        actual.filters.sort_by_key(|f| f.key);
        Ok(actual)
    }
    fn priority(&mut self, kind: SessionKind, snapshot: &Snapshot) -> Result<()> {
        if snapshot.sublayer.is_some() {
            let filters = self.io.arbitration(kind)?;
            // No SCM-member exceptions: the worker's crypto sockets use the
            // physical interface, outside this exact TUN's filter conditions.
            validate_arbitration_with_keys(
                &self.current.scope,
                snapshot,
                &self.ids,
                &filters,
                &[],
                &keys(&self.current.scope)?,
            )?;
        }
        Ok(())
    }
    pub(crate) fn verify(&mut self, authorize: impl FnOnce() -> io::Result<()>) -> Result<()> {
        if self.closed {
            return Err(GuardError::Conflict);
        }
        if let Some(error) = self.failure {
            return Err(error);
        }
        authorize().map_err(denied)?;
        let expected = self.current.snapshot()?;
        self.transaction(SessionKind::StaticBase, true, |g| {
            let actual = g.read(SessionKind::StaticBase)?;
            if actual != expected {
                return Err(GuardError::Conflict);
            }
            g.priority(SessionKind::StaticBase, &actual)
        })
        .inspect_err(|error| {
            // Metrics and sampling can be the first reader. They cannot return
            // an integrity error to tick, so retain it on the failed guard.
            // A failed transition never passes through this read-only path.
            if self.failure.is_some() {
                self.failure = Some(*error);
            }
        })
    }

    pub(crate) fn retirement_needs_writer(&self) -> bool {
        !self.closed && self.begin_timed_out
    }

    pub(crate) fn transition(
        &mut self,
        mut desired: Model,
        mut save: impl FnMut(&Model, Option<&Plan>) -> io::Result<()>,
        mut authorize: impl FnMut() -> io::Result<()>,
    ) -> Result<()> {
        if self.closed || self.failure.is_some() || desired.scope != self.current.scope {
            return Err(GuardError::Conflict);
        }
        desired.snapshot()?;
        if desired.interface.is_some() {
            desired.weight = self.current.weight;
        }
        let mut plan = Plan::new(self.current.clone(), desired.clone())?;
        self.failure = Some(GuardError::Conflict);
        self.plan = Some(plan.clone());
        save(&self.current, Some(&plan)).map_err(denied)?;
        let mut withdrawn = self.current.clone();
        withdrawn.admitted = false;
        let mut base = desired.clone();
        base.admitted = false;
        for (kind, mut next) in [
            (SessionKind::DynamicPermits, withdrawn),
            (SessionKind::StaticBase, base),
            (SessionKind::DynamicPermits, desired),
        ] {
            authorize().map_err(denied)?;
            if next.interface.is_some() {
                next.weight = self.current.weight;
            }
            let expected = self.current.snapshot()?;
            self.transaction(kind, false, |g| {
                if g.read(kind)? != expected {
                    return Err(GuardError::Conflict);
                }
                g.priority(kind, &expected)?;
                let mut target = next.snapshot()?;
                let k = keys(&next.scope)?;
                if expected.sublayer.is_none() && target.sublayer.is_some() {
                    g.io.add_sublayer(target.sublayer.as_ref().ok_or(GuardError::Invalid)?)?;
                    let sub =
                        g.io.sublayer(kind, k.sublayer)?
                            .ok_or(GuardError::Conflict)?;
                    next.weight = Some(sub.weight);
                    target = next.snapshot()?;
                    // Capture assigned priority while the creating transaction
                    // is still locked, before its commit can lose ACK.
                    plan.bind_created_weight(sub.weight)?;
                    g.plan = Some(plan.clone());
                    save(&g.current, Some(&plan)).map_err(denied)?;
                }
                for old in &expected.filters {
                    if !target.filters.contains(old) {
                        if (old.action == Action::Permit) != (kind == SessionKind::DynamicPermits) {
                            return Err(GuardError::Invalid);
                        }
                        g.io.delete_filter(kind, old.key)?;
                        g.ids.remove(&old.key);
                    }
                }
                for new in &target.filters {
                    if !expected.filters.contains(new) {
                        let id = g.io.add_filter(kind, new)?;
                        if g.ids.insert(new.key, id).is_some() {
                            return Err(GuardError::Conflict);
                        }
                    }
                }
                if target.sublayer.is_none() && expected.sublayer.is_some() {
                    g.io.delete_sublayer(k.sublayer)?;
                }
                let actual = g.read(kind)?;
                if actual != target {
                    return Err(GuardError::Conflict);
                }
                g.priority(kind, &actual)?;
                authorize().map_err(denied)
            })?;
            let target = next.snapshot()?;
            self.transaction(SessionKind::StaticBase, true, |g| {
                let actual = g.read(SessionKind::StaticBase)?;
                if actual != target {
                    return Err(GuardError::Conflict);
                }
                g.priority(SessionKind::StaticBase, &actual)
            })?;
            self.current = next;
            save(&self.current, Some(&plan)).map_err(denied)?;
            authorize().map_err(denied)?;
        }
        save(&self.current, None).map_err(denied)?;
        self.plan = None;
        self.failure = None;
        Ok(())
    }
    pub(crate) fn needs_retirement(&self) -> bool {
        self.current.interface.is_some() || self.plan.is_some()
    }

    pub(crate) fn close_until(
        &mut self,
        lifetime_only: bool,
        deadline: std::time::Instant,
    ) -> Result<bool> {
        if self.closed || (!lifetime_only && self.current.interface.is_some()) {
            return Err(GuardError::Conflict);
        }
        self.failure.get_or_insert(GuardError::Conflict);
        if !self.io.retire_worker_permits_until(deadline)? {
            return Ok(false);
        }
        self.close(lifetime_only, None).map(|_| true)
    }

    pub(crate) fn close(
        &mut self,
        lifetime_only: bool,
        retired: Option<
            &super::member_carrier_guard::NativeColdStaticCleanup<
                std::cell::RefCell<super::member_worker::Journal>,
            >,
        >,
    ) -> Result<()> {
        if let Some(retired) = retired {
            if retired.scope != self.current.scope || retired.disposition() != (true, true, false) {
                return Err(GuardError::Conflict);
            }
            self.verify_terminal(true)?;
            if let Some(p) = self.current.interface {
                if !super::member_worker::absent(p.guid, Some(p)).map_err(denied)? {
                    return Err(GuardError::Conflict);
                }
            }
            self.current = Model::empty(self.current.scope.clone());
            self.plan = None;
            // failed remains sticky: this is terminal bookkeeping, never rearm.
            return self.verify_terminal(false);
        }
        if self.closed || (!lifetime_only && self.current.interface.is_some()) {
            return Err(GuardError::Conflict);
        }
        self.io.enter_terminal_lane();
        for kind in [SessionKind::DynamicPermits, SessionKind::StaticBase] {
            let ack = self.io.close_terminal_engine(kind)?;
            self.io.verify_engine_inert(kind, &ack)?;
        }
        self.closed = true;
        Ok(())
    }
    pub(crate) fn verify_terminal(&self, lifetime_only: bool) -> Result<()> {
        if !self.closed
            || (!lifetime_only && (self.current.interface.is_some() || self.plan.is_some()))
        {
            return Err(GuardError::Conflict);
        }
        for kind in [SessionKind::DynamicPermits, SessionKind::StaticBase] {
            let ack = self.io.engine_close_ack(kind)?;
            self.io.verify_engine_inert(kind, &ack)?;
        }
        Ok(())
    }
}

struct WorkerTransaction<'a> {
    guard: &'a mut Guard,
    kind: SessionKind,
    finished: bool,
}
impl Drop for WorkerTransaction<'_> {
    fn drop(&mut self) {
        if !self.finished {
            self.guard.failure = Some(GuardError::Conflict);
            if self.guard.io.abort(self.kind).is_err() && self.kind == SessionKind::StaticBase {
                let _ = self.guard.io.close(self.kind);
            }
            let _ = self
                .guard
                .io
                .retire_worker_permits_until(std::time::Instant::now());
        }
    }
}
