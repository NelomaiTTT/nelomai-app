use nelomai_client_tunnel::redundancy::Slot;
use nelomai_client_tunnel::redundancy::{driver::RouteRefreshError, network::*};
use std::{cell::Cell, collections::BTreeMap, io, rc::Rc};

#[derive(Default)]
struct System {
    values: BTreeMap<String, NetworkValue>,
    writes: usize,
    reads: Vec<ResourceKey>,
    fail_at: Vec<usize>,
    ignore_at: Vec<usize>,
    reject_interfaces: Vec<u32>,
    foreign_on_failure: Option<NetworkValue>,
    halt_after_write: Option<(usize, NetworkValue)>,
    halt_at_next_read: Option<ResourceKey>,
    covered_address: Option<std::net::IpAddr>,
    stage_global_routes: bool,
    journal_each_write: bool,
    replace_on_read: Option<(usize, NetworkValue)>,
    fail_delete_readback: bool,
    reject_next_read: bool,
    unreadable: Option<ResourceKey>,
    mark_read: Option<(ResourceKey, Rc<Cell<bool>>)>,
    missing_in_snapshot: Option<(NetworkValue, Rc<Cell<bool>>)>,
    first_add_delay: Option<std::time::Duration>,
    first_delete_finishes_at: Option<std::time::Instant>,
    first_snapshot_finishes_at: Option<std::time::Instant>,
}
impl NetworkSystem for System {
    fn journal_each_write(&self) -> bool {
        self.journal_each_write
    }

    fn observe_routes_on_close(&self) -> bool {
        self.stage_global_routes
    }

    fn read(&mut self, key: &ResourceKey) -> io::Result<Option<NetworkValue>> {
        if self.writes > 0 && self.halt_at_next_read.as_ref() == Some(key) {
            self.halt_at_next_read = None;
            panic!("injected interruption before the next route preflight");
        }
        self.reads.push(key.clone());
        if self
            .replace_on_read
            .as_ref()
            .is_some_and(|(n, _)| *n == self.reads.len())
        {
            let (_, replacement) = self.replace_on_read.take().unwrap();
            self.values
                .insert(format!("{:?}", replacement.key()), replacement);
        }
        if let Some((marked_key, signal)) = &self.mark_read {
            if marked_key == key {
                signal.set(true);
            }
        }
        if std::mem::take(&mut self.reject_next_read) || self.unreadable.as_ref() == Some(key) {
            return Err(io::Error::other(WindowsRouteNotRead(io::Error::other(
                "native readback failed",
            ))));
        }
        Ok(self.values.get(&format!("{key:?}")).cloned())
    }
    fn read_many(&mut self, keys: &[ResourceKey]) -> io::Result<Vec<Option<NetworkValue>>> {
        let mut observed = keys
            .iter()
            .map(|key| self.read(key))
            .collect::<io::Result<Vec<_>>>()?;
        if let Some((row, signal)) = &self.missing_in_snapshot {
            if let Some(index) = keys.iter().position(|key| *key == row.key()) {
                if observed[index].as_ref() == Some(row) {
                    // The snapshot missed the row. The live FIB now contains an identical replacement.
                    observed[index] = None;
                    signal.set(true);
                    self.missing_in_snapshot = None;
                }
            }
        }
        if let Some(deadline) = self.first_snapshot_finishes_at.take() {
            std::thread::sleep(deadline.saturating_duration_since(std::time::Instant::now()));
        }
        Ok(observed)
    }
    fn read_many_observed(
        &mut self,
        keys: &[ResourceKey],
        observe: &mut dyn FnMut(&ResourceKey, Option<NetworkValue>),
    ) -> io::Result<()> {
        for key in keys {
            observe(key, self.read(key)?);
        }
        Ok(())
    }
    fn compare_exchange(
        &mut self,
        key: &ResourceKey,
        before: Option<&NetworkValue>,
        after: Option<&NetworkValue>,
    ) -> io::Result<()> {
        self.writes += 1;
        if matches!(after,Some(NetworkValue::Route(r)) if self.reject_interfaces.contains(&r.interface))
        {
            return Err(io::Error::other("interface vanished"));
        }
        if self.fail_at.contains(&self.writes) {
            if let Some(foreign) = self.foreign_on_failure.take() {
                self.values.insert(format!("{:?}", foreign.key()), foreign);
            }
            return Err(io::Error::other("injected"));
        }
        if self.ignore_at.contains(&self.writes) {
            return Ok(());
        }
        let key = format!("{key:?}");
        if self.values.get(&key) != before {
            return Err(io::Error::other("foreign"));
        }
        if let Some(value) = after {
            self.values.insert(key, value.clone());
            if let Some(delay) = self.first_add_delay.take() {
                std::thread::sleep(delay);
            }
        } else {
            self.values.remove(&key);
            if let Some(deadline) = self.first_delete_finishes_at.take() {
                std::thread::sleep(deadline.saturating_duration_since(std::time::Instant::now()));
            }
            self.reject_next_read = std::mem::take(&mut self.fail_delete_readback);
        }
        if let Some(address) = self.covered_address {
            assert!(self.values.values().any(|value| {
                matches!(value, NetworkValue::Route(route) if route.destination.contains(&address))
            }), "native write lost VPN coverage for {address}");
        }
        if self
            .halt_after_write
            .as_ref()
            .is_some_and(|(write, _)| *write == self.writes)
        {
            let (_, foreign) = self.halt_after_write.take().unwrap();
            self.values.insert(format!("{:?}", foreign.key()), foreign);
            panic!("injected interruption immediately after native write");
        }
        Ok(())
    }
}
#[derive(Default)]
struct Journal {
    saved: Option<NetworkJournal>,
    max_bytes: Option<usize>,
    fail: bool,
    saves: usize,
    delay_save: Option<(usize, std::time::Instant)>,
    lose_ack_at: Option<usize>,
    lose_ack_when: Option<Rc<Cell<bool>>>,
    reject_at: Option<usize>,
    reject_when: Option<Rc<Cell<bool>>>,
}
impl Journal {
    fn check_size(&self, value: &NetworkJournal) -> io::Result<()> {
        if self
            .max_bytes
            .is_some_and(|limit| serde_json::to_vec(value).unwrap().len() > limit)
        {
            return Err(io::Error::other(NetworkJournalTooLarge));
        }
        Ok(())
    }
}

impl NetworkJournalStore for Journal {
    fn check_windows_cleanup_capacity(&self, checkpoint: NetworkJournal) -> io::Result<()> {
        if self.max_bytes.is_none() {
            return Ok(());
        }
        let peak = checkpoint
            .with_windows_cleanup_capacity(|route| Ok(serde_json::to_vec(route).unwrap().len()))?;
        self.check_size(&peak)
    }

    fn save(&mut self, value: &NetworkJournal) -> io::Result<()> {
        self.saves += 1;
        self.check_size(value)?;
        if self.fail
            || self.reject_at == Some(self.saves)
            || self.reject_when.as_ref().is_some_and(|signal| signal.get())
        {
            return Err(io::Error::other("disk"));
        }
        self.saved = Some(value.clone());
        if let Some((at, deadline)) = self.delay_save {
            if at == self.saves {
                std::thread::sleep(deadline.saturating_duration_since(std::time::Instant::now()));
            }
        }
        if self.lose_ack_at == Some(self.saves)
            || self
                .lose_ack_when
                .as_ref()
                .is_some_and(|signal| signal.get())
        {
            return Err(io::Error::other("lost disk ACK"));
        }
        Ok(())
    }
}
fn route(destination: &str, interface: u32) -> NetworkValue {
    NetworkValue::Route(RouteValue {
        destination: destination.parse().unwrap(),
        scope: RouteScope::Global,
        interface,
        gateway: None,
        metric: 1,
    })
}

fn windows_route(destination: &str) -> RouteValue {
    RouteValue {
        destination: destination.parse().unwrap(),
        scope: RouteScope::WindowsInterface(10),
        interface: 10,
        gateway: None,
        metric: 1,
    }
}

fn mac_network_owner() -> NetworkOwner<System, Journal> {
    NetworkOwner::fresh(
        System {
            stage_global_routes: true,
            ..Default::default()
        },
        Journal::default(),
    )
}

#[test]
fn mac_route_only_close_commits_empty_journal_once_and_cannot_delete_a_reused_route() {
    let value = route("203.0.113.0/24", 10);
    let mut owner = mac_network_owner();
    owner.select(Slot::A, vec![value.clone()]).unwrap();
    // The OS detached the old utun. An identical route now belongs to another link.
    let (system, store) = owner.into_parts();
    let saves = store.saves;
    let journal = store.saved.clone().unwrap();
    let mut owner = NetworkOwner::recover(system, store, journal).unwrap();
    owner.confirm_links_closed().unwrap();
    assert!(!owner.has_resources());
    assert!(!owner.cleanup_pending());
    owner.confirm_links_closed().unwrap();
    let (system, store) = owner.into_parts();
    assert_eq!(store.saves, saves + 1);
    let journal = store.saved.clone().unwrap();
    let mut reopened = NetworkOwner::recover(system, store, journal).unwrap();
    assert!(!reopened.has_resources());
    assert!(reopened.select(Slot::A, vec![value.clone()]).is_err());
    assert_eq!(
        reopened.system_mut().read(&value.key()).unwrap(),
        Some(value)
    );
}

#[test]
fn mac_route_only_close_requires_ack_before_retiring_the_in_memory_owner() {
    for lost_ack in [false, true] {
        let value = route("203.0.113.0/24", 10);
        let mut owner = mac_network_owner();
        owner.select(Slot::A, vec![value.clone()]).unwrap();
        let (system, mut store) = owner.into_parts();
        let journal = store.saved.clone().unwrap();
        store.lose_ack_at = lost_ack.then_some(store.saves + 1);
        store.reject_at = (!lost_ack).then_some(store.saves + 1);
        let mut owner = NetworkOwner::recover(system, store, journal).unwrap();
        assert!(owner.confirm_links_closed().is_err());
        assert!(owner.has_resources());
        assert_eq!(owner.active(), Some(Slot::A));
        owner.confirm_links_closed().unwrap();
        assert!(!owner.has_resources());
        assert_eq!(owner.system_mut().read(&value.key()).unwrap(), Some(value));
    }
}

#[test]
fn mac_dns_handoff_lost_ack_still_attempts_cleanup_and_reports_failure() {
    let dns = NetworkValue::Dns(DnsValue {
        service: "Ethernet".into(),
        servers: vec!["192.0.2.53".parse().unwrap()],
    });
    let mut owner = mac_network_owner();
    owner.select(Slot::A, vec![dns.clone()]).unwrap();
    let (system, mut store) = owner.into_parts();
    let journal = store.saved.clone().unwrap();
    store.lose_ack_at = Some(store.saves + 1);
    let mut owner = NetworkOwner::recover(system, store, journal).unwrap();
    let error = owner.cleanup_after_links_closed().unwrap_err();
    assert_eq!(error.to_string(), "lost disk ACK");
    assert_eq!(owner.system_mut().read(&dns.key()).unwrap(), None);
    assert!(!owner.has_resources());
    owner.cleanup_after_links_closed().unwrap();
}

#[test]
fn mac_close_keeps_pending_only_dns_after_interrupted_install_and_foreign_change() {
    let dns = |last| {
        NetworkValue::Dns(DnsValue {
            service: "Ethernet".into(),
            servers: vec![[192, 0, 2, last].into()],
        })
    };
    let key = dns(53).key();
    let mut owner = mac_network_owner();
    owner.system_mut().halt_after_write = Some((1, dns(54)));
    let interrupted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = owner.select(Slot::A, vec![dns(53)]);
    }));
    assert!(interrupted.is_err());
    let (system, store) = owner.into_parts();
    let journal = store.saved.clone().unwrap();
    let mut owner = NetworkOwner::recover(system, store, journal).unwrap();
    assert!(owner.cleanup_after_links_closed().is_err());
    assert_eq!(owner.system_mut().read(&key).unwrap(), Some(dns(54)));
    let (mut system, store) = owner.into_parts();
    let journal = store.saved.clone().unwrap();
    system.values.insert(format!("{key:?}"), dns(53));
    let mut owner = NetworkOwner::recover(system, store, journal).unwrap();
    owner.cleanup_after_links_closed().unwrap();
    assert_eq!(owner.system_mut().read(&key).unwrap(), None);
    assert!(!owner.has_resources());
}

#[cfg(target_os = "macos")]
mod mac_dns_stop {
    use super::*;
    use std::cell::RefCell;

    #[derive(Default, Clone)]
    struct Store(Rc<RefCell<Journal>>);
    impl NetworkJournalStore for Store {
        fn save(&mut self, value: &NetworkJournal) -> io::Result<()> {
            self.0.borrow_mut().save(value)
        }
    }

    fn dns(last: u8) -> NetworkValue {
        NetworkValue::Dns(DnsValue {
            service: "Ethernet".into(),
            servers: vec![[192, 0, 2, last].into()],
        })
    }

    fn running() -> (NetworkOwner<System, Store>, Store) {
        let store = Store::default();
        let mut system = System {
            stage_global_routes: true,
            journal_each_write: true,
            ..Default::default()
        };
        system.values.insert(format!("{:?}", dns(1).key()), dns(1));
        let mut owner = NetworkOwner::fresh(system, store.clone());
        owner
            .select(Slot::A, vec![dns(53), route("203.0.113.0/24", 10)])
            .unwrap();
        owner.system_mut().reads.clear();
        owner.system_mut().writes = 0;
        store.0.borrow_mut().saves = 0;
        (owner, store)
    }

    #[test]
    fn clean_close_only_saves_restore_intent_and_verified_completion() {
        let (mut owner, store) = running();
        owner.cleanup_after_links_closed().unwrap();
        assert_eq!(store.0.borrow().saves, 2);
        assert_eq!(owner.system_mut().reads, vec![dns(53).key(); 3]);
        assert_eq!(owner.system_mut().writes, 1);
        assert_eq!(
            owner.system_mut().read(&dns(53).key()).unwrap(),
            Some(dns(1))
        );
        assert!(store
            .0
            .borrow()
            .saved
            .as_ref()
            .unwrap()
            .read_view()
            .unwrap()
            .is_empty());
        assert!(!owner.has_resources());
    }

    #[test]
    fn failed_first_read_reopens_with_exact_restore_intent() {
        let (mut owner, store) = running();
        owner.system_mut().unreadable = Some(dns(53).key());
        assert!(owner.cleanup_after_links_closed().is_err());
        assert_eq!(owner.system_mut().writes, 0);
        owner.system_mut().unreadable = None;
        let journal = store.0.borrow().saved.clone().unwrap();
        let view = journal.read_view().unwrap();
        assert!(view.stopping());
        assert_eq!(view.current().cloned().collect::<Vec<_>>(), [dns(53)]);
        assert_eq!(view.pending().unwrap().count(), 0);
        let (system, store) = owner.into_parts();
        let mut owner = NetworkOwner::recover(system, store, journal).unwrap();
        owner.cleanup_after_links_closed().unwrap();
        assert_eq!(
            owner.system_mut().read(&dns(53).key()).unwrap(),
            Some(dns(1))
        );
        assert!(!owner.has_resources());
    }

    #[test]
    fn lost_ack_or_rejected_commit_cannot_acknowledge_stop_or_write_twice() {
        for at in [1, 2] {
            for lost in [false, true] {
                let (mut owner, store) = running();
                // The old route is gone, including if Stop must use fallback cleanup.
                owner
                    .system_mut()
                    .values
                    .remove(&format!("{:?}", route("203.0.113.0/24", 10).key()));
                store.0.borrow_mut().lose_ack_at = lost.then_some(at);
                store.0.borrow_mut().reject_at = (!lost).then_some(at);
                let error = owner.cleanup_after_links_closed().unwrap_err();
                assert_eq!(
                    error.to_string(),
                    if lost { "lost disk ACK" } else { "disk" }
                );
                assert_eq!(owner.system_mut().writes, 1);
                assert_eq!(owner.cleanup_pending(), at == 2);
                owner.cleanup_after_links_closed().unwrap();
                assert_eq!(owner.system_mut().writes, 1);
                assert!(!owner.has_resources());
            }
        }
    }

    #[test]
    fn no_dns_write_without_a_durable_intent_and_no_rewrite_of_restored_baseline() {
        let (mut owner, store) = running();
        store.0.borrow_mut().fail = true;
        assert!(owner.cleanup_after_links_closed().is_err());
        assert_eq!(owner.system_mut().writes, 0);
        assert!(owner.cleanup_pending());
        store.0.borrow_mut().fail = false;
        owner.cleanup_after_links_closed().unwrap();
        assert_eq!(owner.system_mut().writes, 1);

        let (mut owner, _) = running();
        owner
            .system_mut()
            .values
            .insert(format!("{:?}", dns(1).key()), dns(1));
        owner.cleanup_after_links_closed().unwrap();
        assert_eq!(owner.system_mut().writes, 0);
        assert!(!owner.has_resources());
    }

    #[test]
    fn interrupted_after_dns_write_reopens_without_a_second_native_write() {
        for lost in [false, true] {
            let (mut owner, store) = running();
            store.0.borrow_mut().reject_at = (!lost).then_some(2);
            store.0.borrow_mut().lose_ack_at = lost.then_some(2);
            assert!(owner.cleanup_after_links_closed().is_err());
            let journal = store.0.borrow().saved.clone().unwrap();
            assert_eq!(journal.read_view().unwrap().is_empty(), lost);
            let (system, _) = owner.into_parts();
            let mut owner = NetworkOwner::recover(system, store, journal).unwrap();
            owner.cleanup_after_links_closed().unwrap();
            assert_eq!(owner.system_mut().writes, 1);
            assert!(!owner.has_resources());
        }
    }

    #[test]
    fn foreign_before_preflight_or_cas_and_ignored_restore_cannot_commit() {
        for replacement in [Some(1), Some(2), None] {
            let (mut owner, store) = running();
            if let Some(at) = replacement {
                owner.system_mut().replace_on_read = Some((at, dns(54)));
            } else {
                owner.system_mut().ignore_at.push(1);
            }
            assert!(owner.cleanup_after_links_closed().is_err());
            assert!(owner.cleanup_pending());
            assert_eq!(
                owner.system_mut().writes,
                usize::from(replacement.is_none())
            );
            let (system, _) = owner.into_parts();
            let journal = store.0.borrow().saved.clone().unwrap();
            let mut owner = NetworkOwner::recover(system, store, journal).unwrap();
            assert_eq!(
                owner.cleanup_after_links_closed().is_err(),
                replacement.is_some()
            );
            let expected = if replacement.is_some() {
                dns(54)
            } else {
                dns(1)
            };
            assert_eq!(
                owner.system_mut().read(&expected.key()).unwrap(),
                Some(expected)
            );
        }
    }

    #[test]
    fn recovery_of_a_running_journal_still_uses_full_reconciliation() {
        let (owner, store) = running();
        let journal = store.0.borrow().saved.clone().unwrap();
        let (system, _) = owner.into_parts();
        let mut owner = NetworkOwner::recover(system, store.clone(), journal).unwrap();
        owner.cleanup_after_links_closed().unwrap();
        assert_eq!(store.0.borrow().saves, 4);
        assert_eq!(owner.system_mut().reads, vec![dns(53).key(); 5]);
    }

    #[test]
    fn multiple_dns_services_keep_all_key_preflight_before_any_restore() {
        let (mut owner, _) = running();
        let second = |last| {
            NetworkValue::Dns(DnsValue {
                service: "Wi-Fi".into(),
                servers: vec![[192, 0, 2, last].into()],
            })
        };
        let key = format!("{:?}", second(1).key());
        owner.system_mut().values.insert(key.clone(), second(1));
        owner
            .select(
                Slot::A,
                vec![dns(53), second(53), route("203.0.113.0/24", 10)],
            )
            .unwrap();
        owner.system_mut().writes = 0;
        owner.system_mut().values.insert(key, second(54));
        assert!(owner.cleanup_after_links_closed().is_err());
        assert_eq!(owner.system_mut().writes, 0);
        assert_eq!(
            owner.system_mut().read(&dns(53).key()).unwrap(),
            Some(dns(53))
        );
        assert_eq!(
            owner.system_mut().read(&second(53).key()).unwrap(),
            Some(second(54))
        );
    }
}

#[test]
fn mac_global_prefix_splits_and_merges_keep_coverage_through_every_write() {
    let parent = route("203.0.113.0/24", 10);
    let child = route("203.0.113.16/28", 10);
    let mut owner = NetworkOwner::fresh(
        System {
            stage_global_routes: true,
            ..Default::default()
        },
        Journal::default(),
    );
    owner.select(Slot::A, vec![parent.clone()]).unwrap();
    owner.system_mut().covered_address = Some("203.0.113.17".parse().unwrap());

    // Attach uses select; explicit refresh uses journaled native writes.
    owner.select(Slot::A, vec![child.clone()]).unwrap();
    owner
        .select_with_outcome(Slot::A, vec![parent.clone()])
        .unwrap();

    // Refuse a later DNS/route update after staging the broader replacement,
    // then check coverage after each compensating native mutation as well.
    let fail_at = owner.system_mut().writes + 3;
    owner.system_mut().fail_at.push(fail_at);
    let dns = NetworkValue::Dns(DnsValue {
        service: "Ethernet".into(),
        servers: vec!["192.0.2.53".parse().unwrap()],
    });
    assert!(owner
        .select_with_outcome(Slot::A, vec![child, dns])
        .is_err());
    assert_eq!(
        owner.system_mut().read(&parent.key()).unwrap(),
        Some(parent)
    );
    assert_eq!(owner.active(), Some(Slot::A));
}

#[test]
fn staged_coverage_survives_unconfirmed_retirement_or_failed_restore() {
    for fail_readback in [true, false] {
        let parent = route("203.0.113.0/24", 10);
        let child = route("203.0.113.16/28", 10);
        let mut owner = NetworkOwner::fresh(
            System {
                stage_global_routes: true,
                ..Default::default()
            },
            Journal::default(),
        );
        owner.select(Slot::A, vec![parent.clone()]).unwrap();
        let native = owner.system_mut();
        native.covered_address = Some("203.0.113.17".parse().unwrap());
        native.fail_delete_readback = fail_readback;
        if !fail_readback {
            // The forward DNS update and the attempted route restore fail.
            native.fail_at = vec![native.writes + 3, native.writes + 4];
        }
        let dns = NetworkValue::Dns(DnsValue {
            service: "Ethernet".into(),
            servers: vec!["192.0.2.53".parse().unwrap()],
        });
        assert!(owner
            .select_with_outcome(Slot::A, vec![child.clone(), dns])
            .is_err());
        assert!(owner.cleanup_pending());
        assert_eq!(
            owner.system_mut().read(&child.key()).unwrap(),
            Some(child.clone())
        );

        let (mut system, journal) = owner.into_parts();
        system.covered_address = None; // Stop is now intentional.
        let persisted = journal.saved.clone().unwrap();
        let mut recovered = NetworkOwner::recover(system, journal, persisted).unwrap();
        // macOS Stop first closes the owned interface and the kernel retires
        // its routes. The network owner must never delete by a retired index.
        recovered
            .system_mut()
            .values
            .remove(&format!("{:?}", child.key()));
        recovered.confirm_links_closed().unwrap();
        recovered.cleanup().unwrap();
        assert!(!recovered.cleanup_pending());
        assert_eq!(recovered.system_mut().read(&child.key()).unwrap(), None);
    }
}

#[test]
fn slow_initial_linux_route_install_rolls_back_before_the_next_batch_and_can_retry() {
    let routes: Vec<_> = (0..96)
        .map(|i| {
            let NetworkValue::Route(mut value) = route(&format!("203.0.113.{i}/32"), 10) else {
                unreachable!()
            };
            value.metric = 52;
            value.scope = RouteScope::LinuxMainPriority(52);
            NetworkValue::Route(value)
        })
        .collect();
    let mut owner = NetworkOwner::fresh(
        System {
            first_add_delay: Some(std::time::Duration::from_secs(10)),
            ..Default::default()
        },
        Journal::default(),
    );
    let error = owner
        .select_guarded(Slot::A, routes.clone(), false, &|| Ok(()))
        .unwrap_err();
    assert_eq!(io::Error::from(error).kind(), io::ErrorKind::TimedOut);
    assert_eq!(owner.system_mut().writes, 2);
    assert!(owner.system_mut().values.is_empty());
    assert!(!owner.cleanup_pending());
    owner
        .select_guarded(Slot::A, routes.clone(), false, &|| Ok(()))
        .unwrap();
    assert_eq!(owner.system_mut().values.len(), routes.len());
    owner.cleanup().unwrap();
    assert!(owner.system_mut().values.is_empty());
}

#[test]
fn linux_priority_transition_keeps_coverage_through_every_write() {
    let main_route = |destination, interface| {
        let NetworkValue::Route(mut value) = route(destination, interface) else {
            unreachable!()
        };
        value.metric = 42 + interface;
        value.scope = RouteScope::LinuxMainPriority(value.metric);
        NetworkValue::Route(value)
    };
    let mut owner = NetworkOwner::fresh(System::default(), Journal::default());
    owner
        .select(Slot::A, vec![main_route("203.0.113.0/24", 10)])
        .unwrap();
    owner.system_mut().covered_address = Some("203.0.113.17".parse().unwrap());
    owner
        .select_with_outcome(Slot::A, vec![main_route("203.0.113.16/28", 10)])
        .unwrap();
    owner
        .select_with_outcome(Slot::B, vec![main_route("203.0.113.16/28", 20)])
        .unwrap();
    owner
        .select_with_outcome(Slot::B, vec![main_route("203.0.113.0/24", 20)])
        .unwrap();
}

#[test]
fn recovery_removes_confirmed_gateway_route_when_final_save_is_rejected() {
    #[derive(Default)]
    struct RejectCommit(Journal);
    impl NetworkJournalStore for RejectCommit {
        fn save(&mut self, value: &NetworkJournal) -> io::Result<()> {
            let view = value.read_view()?;
            if view.pending().is_none() && view.recorded_active().is_some() {
                return Err(io::Error::other("rejected final save"));
            }
            self.0.save(value)
        }
    }

    let mut bypass = route("192.0.2.1/32", 5);
    if let NetworkValue::Route(route) = &mut bypass {
        route.gateway = Some("198.51.100.1".parse().unwrap());
    }
    let mut owner = NetworkOwner::fresh(System::default(), RejectCommit::default());
    assert!(owner
        .select_with_outcome(Slot::A, vec![bypass.clone()])
        .is_err());
    let (system, store) = owner.into_parts();
    let persisted = store.0.saved.clone().unwrap();
    let mut recovered = NetworkOwner::recover(system, store, persisted).unwrap();
    recovered.cleanup().unwrap();
    assert_eq!(recovered.system_mut().read(&bypass.key()).unwrap(), None);
}

#[test]
fn recover_rejects_an_intent_without_a_route() {
    let mut journal = serde_json::to_value(NetworkJournal::default()).unwrap();
    journal["route_intents"] = serde_json::json!([{"before": null, "after": null}]);
    let journal = serde_json::from_value(journal).unwrap();
    let result = NetworkOwner::recover(System::default(), Journal::default(), journal);
    assert!(matches!(result, Err(error) if error.kind() == io::ErrorKind::InvalidData));
}

#[test]
fn legacy_commit_save_failure_restores_original_routes() {
    for acknowledgement_is_lost in [false, true] {
        let old = route("192.0.2.1/32", 10);
        let new = route("192.0.2.1/32", 20);
        let mut owner = NetworkOwner::fresh(
            System::default(),
            Journal {
                reject_at: (!acknowledgement_is_lost).then_some(4),
                lose_ack_at: acknowledgement_is_lost.then_some(4),
                ..Default::default()
            },
        );
        owner.select(Slot::A, vec![old.clone()]).unwrap();
        assert!(owner.select(Slot::B, vec![new]).is_err());
        assert_eq!(owner.system_mut().read(&old.key()).unwrap(), Some(old));
        assert_eq!(owner.active(), Some(Slot::A));
        assert!(!owner.cleanup_pending());
        let (_, store) = owner.into_parts();
        assert_eq!(
            store.saved.unwrap().read_view().unwrap().recorded_active(),
            Some(Slot::A)
        );
    }
}

#[test]
fn factual_journal_read_view_keeps_pending_and_stopping_without_io_or_authority() {
    let a = route("9.9.9.9/32", 10);
    let b = route("9.9.9.9/32", 20);
    let journal: NetworkJournal = serde_json::from_value(serde_json::json!({
        "owned":[{"original":null,"current":a}],"active":"A","stopping":true,
        "pending":{"target":[{"original":null,"current":b}],"active":"B"}
    }))
    .unwrap();
    let view = journal.read_view().unwrap();
    assert_eq!(view.current().cloned().collect::<Vec<_>>(), vec![a]);
    assert_eq!(
        view.pending().unwrap().cloned().collect::<Vec<_>>(),
        vec![b]
    );
    assert_eq!(view.recorded_active(), Some(Slot::A));
    assert_eq!(view.pending_active(), Some(Slot::B));
    assert!(view.stopping());
    let empty = NetworkJournal::default();
    assert!(empty.read_view().unwrap().current().next().is_none());
    assert!(empty.read_view().unwrap().pending().is_none());
}

#[test]
fn factual_journal_view_validates_both_complete_lists_before_exporting() {
    for pending in [false, true] {
        for fault in 0..4 {
            let value = route("9.9.9.9/32", 10);
            let mut entries = serde_json::json!([{"original":null,"current":value}]);
            match fault {
                0 => {
                    let duplicate = entries[0].clone();
                    entries.as_array_mut().unwrap().push(duplicate);
                }
                1 => entries[0]["current"]["Route"]["interface"] = serde_json::json!(0),
                2 => entries[0]["original"] = serde_json::to_value(&value).unwrap(),
                _ => {
                    entries[0]["current"]["Route"]["destination"] = serde_json::json!("9.9.9.9/24")
                }
            }
            let valid = serde_json::json!([{"original":null,"current":value}]);
            let journal: NetworkJournal = serde_json::from_value(serde_json::json!({
                "owned":if pending {valid.clone()} else {entries.clone()},
                "active":"A","stopping":false,
                "pending":{"target":if pending {entries} else {valid},"active":"B"}
            }))
            .unwrap();
            assert!(
                journal.read_view().is_err(),
                "pending={pending}, fault={fault}"
            );
        }
    }
}

#[test]
fn excluded_routes_retains_exact_committed_and_pending_rows_without_io() {
    let mut a = route("203.0.113.7/32", 10);
    if let NetworkValue::Route(r) = &mut a {
        r.scope = RouteScope::WindowsInterface(10);
    }
    let mut b = a.clone();
    if let NetworkValue::Route(r) = &mut b {
        r.metric = 90;
        r.gateway = Some("192.0.2.1".parse().unwrap());
    }
    let mut other = route("203.0.113.7/32", 20);
    if let NetworkValue::Route(r) = &mut other {
        r.scope = RouteScope::WindowsInterface(20);
    }
    let journal: NetworkJournal = serde_json::from_value(serde_json::json!({
        "owned":[{"original":null,"current":a},{"original":null,"current":other}],
        "active":"A", "stopping":false,
        "pending":{"target":[{"original":null,"current":b},{"original":null,"current":other}],"active":"B"}
    })).unwrap();
    let mut owner = NetworkOwner::recover(System::default(), Journal::default(), journal).unwrap();
    let rows = owner.excluded_routes();
    assert_eq!(rows.len(), 3);
    for value in [a, b, other] {
        let NetworkValue::Route(row) = value else {
            unreachable!()
        };
        assert!(rows.contains(&row));
    }
    assert_eq!(owner.system_mut().writes, 0);
    assert!(owner.system_mut().values.is_empty());
}

#[test]
fn windows_interface_routes_remain_distinct_and_update_in_place_on_role_change() {
    let value = |interface, metric| {
        serde_json::from_value::<NetworkValue>(serde_json::json!({"Route":{
        "destination":"9.9.9.9/32", "scope":{"WindowsInterface":interface},"interface":interface,"gateway":null,"metric":metric
    }})).unwrap()
    };
    let mut owner = NetworkOwner::fresh(System::default(), Journal::default());
    owner
        .select(Slot::A, vec![value(10, 1), value(20, 100)])
        .unwrap();
    owner
        .select(Slot::B, vec![value(10, 100), value(20, 1)])
        .unwrap();
    assert_eq!(owner.system_mut().values.len(), 2);
    assert_eq!(owner.system_mut().writes, 4);
    let b = value(20, 1);
    assert_eq!(owner.system_mut().read(&b.key()).unwrap(), Some(b));
    owner.cleanup().unwrap();
    assert!(owner.system_mut().values.is_empty());
    let mut invalid = value(10, 1);
    if let NetworkValue::Route(route) = &mut invalid {
        route.interface = 20;
    }
    let mut owner = NetworkOwner::fresh(System::default(), Journal::default());
    assert!(owner.select(Slot::A, vec![invalid]).is_err());
    assert_eq!(owner.system_mut().writes, 0);
}

fn bound_rule() -> NetworkValue {
    NetworkValue::BoundRule(BoundRuleValue {
        ipv6: false,
        priority: 12001,
        table: 52001,
        interface: 20,
    })
}

fn link_dns(interface: u32) -> Vec<NetworkValue> {
    // Exercise the durable journal representation as well as ownership.
    vec![
        serde_json::from_value(serde_json::json!({"LinkDns": {
            "interface": interface, "servers": ["9.9.9.9", "2620:fe::fe"]
        }}))
        .unwrap(),
        serde_json::from_value(serde_json::json!({"LinkDnsRoute": interface})).unwrap(),
    ]
}

#[test]
fn link_dns_switch_failure_rolls_back_each_property_then_restart_can_clean() {
    let mut owner = NetworkOwner::fresh(System::default(), Journal::default());
    owner.select(Slot::A, link_dns(10)).unwrap();
    // Removing A's two properties, adding B's DNS, then failure adding B's domain.
    owner.system_mut().fail_at = vec![6];
    assert!(owner.select(Slot::B, link_dns(20)).is_err());
    assert_eq!(owner.active(), Some(Slot::A));
    assert!(!owner.cleanup_pending());
    for value in link_dns(10) {
        assert_eq!(owner.system_mut().read(&value.key()).unwrap(), Some(value));
    }
    for value in link_dns(20) {
        assert_eq!(owner.system_mut().read(&value.key()).unwrap(), None);
    }
    let (system, store) = owner.into_parts();
    let journal =
        serde_json::from_str(&serde_json::to_string(store.saved.as_ref().unwrap()).unwrap())
            .unwrap();
    let mut recovered = NetworkOwner::recover(system, store, journal).unwrap();
    recovered.cleanup().unwrap();
    assert!(recovered.system_mut().values.is_empty());
}

#[test]
fn link_dns_never_adopts_existing_properties_or_deletes_foreign_replacement() {
    for value in link_dns(10) {
        let mut system = System::default();
        system
            .values
            .insert(format!("{:?}", value.key()), value.clone());
        let mut owner = NetworkOwner::fresh(system, Journal::default());
        assert!(owner.select(Slot::A, link_dns(10)).is_err());
        assert_eq!(owner.system_mut().writes, 0);
        owner.cleanup().unwrap();
        assert_eq!(owner.system_mut().read(&value.key()).unwrap(), Some(value));
    }
    let mut owner = NetworkOwner::fresh(System::default(), Journal::default());
    owner.select(Slot::A, link_dns(10)).unwrap();
    let foreign: NetworkValue = serde_json::from_value(serde_json::json!({"LinkDns": {
        "interface": 10, "servers": ["77.88.8.8"]
    }}))
    .unwrap();
    owner
        .system_mut()
        .values
        .insert(format!("{:?}", foreign.key()), foreign.clone());
    assert!(owner.cleanup().is_err());
    assert_eq!(
        owner.system_mut().read(&foreign.key()).unwrap(),
        Some(foreign)
    );
}

#[test]
fn link_dns_disappeared_with_native_member_does_not_prevent_cleanup() {
    let mut owner = NetworkOwner::fresh(System::default(), Journal::default());
    owner.select(Slot::A, link_dns(10)).unwrap();
    owner.system_mut().values.clear();
    owner.cleanup().unwrap();
    assert!(!owner.cleanup_pending());
    assert_eq!(owner.system_mut().writes, 2);
}

#[test]
fn preexisting_bound_rule_is_not_adopted_even_when_identical() {
    let rule = bound_rule();
    let mut system = System::default();
    system
        .values
        .insert(format!("{:?}", rule.key()), rule.clone());
    let mut owner = NetworkOwner::fresh(system, Journal::default());
    assert!(owner.prepare(vec![rule.clone()]).is_err());
    assert_eq!(owner.system_mut().writes, 0);
    owner.cleanup().unwrap();
    assert_eq!(owner.system_mut().read(&rule.key()).unwrap(), Some(rule));
}

#[test]
fn bound_rule_survives_journal_restart_and_is_removed_only_by_its_owner() {
    let rule = bound_rule();
    let mut owner = NetworkOwner::fresh(System::default(), Journal::default());
    owner.prepare(vec![rule.clone()]).unwrap();
    let (system, store) = owner.into_parts();
    let persisted = store.saved.clone().unwrap();
    let mut recovered = NetworkOwner::recover(system, store, persisted).unwrap();
    recovered.cleanup().unwrap();
    assert_eq!(recovered.system_mut().read(&rule.key()).unwrap(), None);
}

#[test]
fn bound_rule_rejects_builtin_table_zero_interface_and_default_rule_priority() {
    for (table, interface, priority) in [
        (254, 20, 12001),
        (52001, 0, 12001),
        (52001, 20, 0),
        (52001, 20, 32766),
    ] {
        let mut owner = NetworkOwner::fresh(System::default(), Journal::default());
        let value = NetworkValue::BoundRule(BoundRuleValue {
            ipv6: false,
            priority,
            table,
            interface,
        });
        assert!(owner.prepare(vec![value]).is_err());
        assert_eq!(owner.system_mut().writes, 0);
    }
}
fn pair(interface: u32) -> Vec<NetworkValue> {
    vec![
        route("0.0.0.0/1", interface),
        route("128.0.0.0/1", interface),
        route("::/1", interface),
        route("8000::/1", interface),
    ]
}

#[test]
fn failed_ipv6_switch_restores_both_families_and_does_not_publish_reserve() {
    let mut owner = NetworkOwner::fresh(System::default(), Journal::default());
    owner.select(Slot::A, pair(10)).unwrap();
    owner.system_mut().fail_at = vec![7]; // B IPv4 changed; first IPv6 change fails.
    assert!(owner.select(Slot::B, pair(20)).is_err());
    assert_eq!(owner.active(), Some(Slot::A));
    assert!(!owner.cleanup_pending());
    for value in pair(10) {
        assert_eq!(owner.system_mut().read(&value.key()).unwrap(), Some(value));
    }
}

#[test]
fn failed_rollback_keeps_durable_pending_state_and_recovery_restores_original() {
    let mut owner = NetworkOwner::fresh(System::default(), Journal::default());
    owner.select(Slot::A, pair(10)).unwrap();
    owner.system_mut().fail_at = vec![7, 8];
    assert!(owner.select(Slot::B, pair(20)).is_err());
    assert!(owner.cleanup_pending());
    assert_eq!(owner.active(), None); // Never claim A or B after incomplete rollback.
    let (mut system, store) = owner.into_parts();
    system.fail_at.clear();
    let state = store.saved.clone().unwrap();
    let mut recovered = NetworkOwner::recover(system, store, state).unwrap();
    recovered.cleanup().unwrap();
    assert!(recovered.system_mut().values.is_empty());
}

#[test]
fn existing_foreign_route_is_never_adopted_or_removed() {
    for foreign_index in 0..4 {
        let mut system = System::default();
        let foreign = pair(77)[foreign_index].clone();
        system
            .values
            .insert(format!("{:?}", foreign.key()), foreign.clone());
        let mut owner = NetworkOwner::fresh(system, Journal::default());
        assert!(owner.select(Slot::A, pair(10)).is_err());
        assert_eq!(owner.system_mut().writes, 0);
        assert_eq!(owner.active(), None);
        assert!(!owner.has_resources());
        owner.cleanup().unwrap();
        assert_eq!(
            owner.system_mut().read(&foreign.key()).unwrap(),
            Some(foreign)
        );
    }
}

#[test]
fn failed_journal_write_prevents_route_mutation() {
    let mut owner = NetworkOwner::fresh(
        System::default(),
        Journal {
            fail: true,
            ..Default::default()
        },
    );
    assert!(owner.select(Slot::A, pair(10)).is_err());
    assert_eq!(owner.system_mut().writes, 0);
}

#[test]
fn standby_scoped_probe_does_not_replace_active_routes_or_dns() {
    let mut owner = NetworkOwner::fresh(System::default(), Journal::default());
    let mut values = pair(10);
    owner.select(Slot::A, values.clone()).unwrap();
    let probe = NetworkValue::Route(RouteValue {
        destination: "9.9.9.9/32".parse().unwrap(),
        scope: RouteScope::Member(20),
        interface: 20,
        gateway: None,
        metric: 1,
    });
    values.push(probe.clone());
    owner.select(Slot::A, values).unwrap();
    assert_eq!(owner.system_mut().writes, 5);
    assert_eq!(owner.active(), Some(Slot::A));
    for value in pair(10) {
        assert_eq!(owner.system_mut().read(&value.key()).unwrap(), Some(value));
    }
    assert_eq!(owner.system_mut().read(&probe.key()).unwrap(), Some(probe));
}

#[test]
fn cleanup_does_not_overwrite_dns_changed_by_another_owner() {
    let dns = NetworkValue::Dns(DnsValue {
        service: "ethernet".into(),
        servers: vec!["9.9.9.9".parse().unwrap()],
    });
    let original = NetworkValue::Dns(DnsValue {
        service: "ethernet".into(),
        servers: vec!["192.168.1.1".parse().unwrap()],
    });
    let foreign = NetworkValue::Dns(DnsValue {
        service: "ethernet".into(),
        servers: vec!["77.88.8.8".parse().unwrap()],
    });
    let mut system = System::default();
    system
        .values
        .insert(format!("{:?}", dns.key()), original.clone());
    let mut owner = NetworkOwner::fresh(system, Journal::default());
    owner.select(Slot::A, vec![dns.clone()]).unwrap();
    assert_eq!(owner.system_mut().reads, vec![dns.key(); 3]);
    owner
        .system_mut()
        .values
        .insert(format!("{:?}", dns.key()), foreign.clone());
    assert!(owner.cleanup().is_err());
    assert!(owner.cleanup_pending());
    assert_eq!(owner.system_mut().read(&dns.key()).unwrap(), Some(foreign));
    let (_, store) = owner.into_parts();
    let saved = serde_json::to_value(store.saved.unwrap()).unwrap();
    assert_eq!(
        saved["owned"][0]["original"],
        serde_json::to_value(original).unwrap()
    );
}

#[test]
fn unchanged_route_is_rechecked_before_publishing_or_adding_a_reserve() {
    let mut owner = NetworkOwner::fresh(System::default(), Journal::default());
    owner.select(Slot::A, pair(10)).unwrap();
    let foreign = route("0.0.0.0/1", 77);
    owner
        .system_mut()
        .values
        .insert(format!("{:?}", foreign.key()), foreign);
    assert!(owner.select(Slot::A, pair(10)).is_err());
    assert_eq!(owner.system_mut().writes, 4);
}

#[test]
fn successful_command_without_native_change_does_not_publish_active() {
    let mut owner = NetworkOwner::fresh(
        System {
            ignore_at: vec![1],
            ..Default::default()
        },
        Journal::default(),
    );
    assert!(owner.select(Slot::A, pair(10)).is_err());
    assert_eq!(owner.active(), None);
    assert!(owner.system_mut().values.is_empty());
}

#[test]
fn rollback_that_reports_success_without_reverting_stays_pending() {
    let mut owner = NetworkOwner::fresh(System::default(), Journal::default());
    owner.select(Slot::A, pair(10)).unwrap();
    owner.system_mut().fail_at = vec![7];
    owner.system_mut().ignore_at = vec![8];
    assert!(owner.select(Slot::B, pair(20)).is_err());
    assert!(owner.cleanup_pending());
    assert_eq!(owner.active(), None);
}

#[test]
fn successful_stop_clears_pending_but_cannot_resurrect_same_owner() {
    // Initial A consumes two saves. Lose the metadata pending or commit ACK,
    // retaining the SAME owner for Stop; neither permits another Switch.
    for lose_ack_at in [None, Some(3), Some(4)] {
        let mut owner = NetworkOwner::fresh(
            System::default(),
            Journal {
                lose_ack_at,
                ..Default::default()
            },
        );
        owner.select(Slot::A, pair(10)).unwrap();
        let writes = owner.system_mut().writes;
        let switched = std::cell::Cell::new(0);
        let result = owner.select_metadata(Slot::A, Slot::B, || {
            switched.set(switched.get() + 1);
            Ok(())
        });
        assert_eq!(result.is_err(), lose_ack_at.is_some());
        assert_eq!(switched.get(), usize::from(lose_ack_at != Some(3)));
        assert_eq!(owner.system_mut().writes, writes);
        assert_eq!(owner.cleanup_pending(), lose_ack_at.is_some());
        if lose_ack_at.is_some() {
            assert_eq!(owner.active(), None);
            assert!(owner
                .select_metadata(Slot::A, Slot::B, || panic!("ambiguous Switch retried"))
                .is_err());
        } else {
            assert_eq!(owner.active(), Some(Slot::B));
        }
        owner.cleanup().unwrap();
        assert!(!owner.cleanup_pending());
        assert_eq!(owner.active(), None);
        assert!(owner.select(Slot::B, pair(20)).is_err());
        assert!(owner.system_mut().values.is_empty());
        assert_eq!(owner.system_mut().writes, writes + 4); // Delete only.
    }
    for lose_ack_at in [None, Some(3), Some(4), Some(5), Some(6)] {
        let mut owner = NetworkOwner::fresh(
            System::default(),
            Journal {
                lose_ack_at,
                ..Default::default()
            },
        );
        owner.select(Slot::A, pair(10)).unwrap();
        let NetworkValue::Route(retired) = &pair(10)[0] else {
            panic!("route fixture")
        };
        let result = owner.retire_owned_route(Slot::A, Some(retired));
        assert_eq!(result.is_err(), lose_ack_at.is_some());
        assert_eq!(owner.cleanup_pending(), lose_ack_at.is_some());
        // A lost delete/commit ACK never rolls back by recreating the endpoint.
        let delete_dispatched = !matches!(lose_ack_at, Some(3 | 4));
        assert_eq!(
            owner.system_mut().writes,
            4 + usize::from(delete_dispatched)
        );
        assert_eq!(
            owner
                .system_mut()
                .read(&pair(10)[0].key())
                .unwrap()
                .is_some(),
            !delete_dispatched
        );
        owner.cleanup().unwrap();
        assert!(owner.system_mut().values.is_empty());
        assert_eq!(owner.system_mut().writes, 8); // Each original route deleted once.
    }
}

#[test]
fn physical_bypasses_can_be_prepared_without_publishing_unstarted_primary() {
    let mut owner = NetworkOwner::fresh(System::default(), Journal::default());
    owner.prepare(vec![route("192.0.2.1/32", 5)]).unwrap();
    assert_eq!(owner.active(), None);
    let bypass = route("192.0.2.1/32", 5);
    assert_eq!(owner.system_mut().reads, vec![bypass.key(); 2]);
    owner.system_mut().reads.clear();
    let mut routes = vec![route("192.0.2.1/32", 5)];
    routes.extend(pair(10));
    owner.select(Slot::A, routes).unwrap();
    assert_eq!(owner.active(), Some(Slot::A));
    // Existing bypass is reconciled; new routes need only preflight + postflight.
    assert_eq!(
        owner
            .system_mut()
            .reads
            .iter()
            .filter(|key| **key == bypass.key())
            .count(),
        1
    );
    for value in pair(10) {
        assert_eq!(
            owner
                .system_mut()
                .reads
                .iter()
                .filter(|key| **key == value.key())
                .count(),
            2
        );
    }
    assert!(owner.prepare(vec![]).is_err());
    assert_eq!(owner.active(), Some(Slot::A));
}

#[test]
fn routes_removed_with_dead_interface_do_not_block_promotion_or_cleanup() {
    let mut owner = NetworkOwner::fresh(System::default(), Journal::default());
    owner.select(Slot::A, pair(10)).unwrap();
    owner.system_mut().values.clear(); // Kernel removed routes with lost A.
    owner.select(Slot::B, pair(20)).unwrap();
    assert_eq!(owner.active(), Some(Slot::B));
    owner.system_mut().values.clear();
    owner.cleanup().unwrap();
    assert!(!owner.cleanup_pending());
}

#[test]
fn failed_promotion_after_primary_disappeared_does_not_restore_dead_primary_routes() {
    let mut owner = NetworkOwner::fresh(System::default(), Journal::default());
    owner.select(Slot::A, pair(10)).unwrap();
    owner.system_mut().values.clear();
    owner.system_mut().fail_at = vec![7];
    assert!(owner.select(Slot::B, pair(20)).is_err());
    assert_eq!(owner.active(), None);
    assert!(owner.system_mut().values.is_empty());
}

#[test]
fn restart_then_stop_cleans_partial_switch_without_recreating_a_dead_interface() {
    let mut owner = NetworkOwner::fresh(System::default(), Journal::default());
    owner.select(Slot::A, pair(10)).unwrap();
    owner.system_mut().fail_at = vec![7, 8];
    assert!(owner.select(Slot::B, pair(20)).is_err());
    let (mut system, store) = owner.into_parts();
    system
        .values
        .retain(|_, value| matches!(value,NetworkValue::Route(r) if r.interface==20));
    system.fail_at.clear();
    system.reject_interfaces = vec![10];
    let writes = system.writes;
    let saved = store.saved.clone().unwrap();
    let mut owner = NetworkOwner::recover(system, store, saved).unwrap();
    assert_eq!(owner.system_mut().writes, writes); // Recovery is not permission to resume or switch.
    owner.cleanup().unwrap();
    assert!(owner.system_mut().values.is_empty());
    assert!(!owner.cleanup_pending());
}

#[derive(Default)]
struct GroupedSystem {
    inner: System,
    batches: Vec<Vec<ResourceKey>>,
    truncate: bool,
    replace_after_batch: Option<NetworkValue>,
    remove_after_batch: Option<(usize, ResourceKey)>,
}
impl NetworkSystem for GroupedSystem {
    fn read(&mut self, key: &ResourceKey) -> io::Result<Option<NetworkValue>> {
        self.inner.read(key)
    }
    fn read_many(&mut self, keys: &[ResourceKey]) -> io::Result<Vec<Option<NetworkValue>>> {
        self.batches.push(keys.to_vec());
        let mut values: Vec<_> = keys
            .iter()
            .map(|key| self.inner.values.get(&format!("{key:?}")).cloned())
            .collect();
        if self.truncate {
            values.pop();
        }
        if self
            .replace_after_batch
            .as_ref()
            .is_some_and(|v| keys.contains(&v.key()))
        {
            let value = self.replace_after_batch.take().unwrap();
            self.inner
                .values
                .insert(format!("{:?}", value.key()), value);
        }
        if self
            .remove_after_batch
            .as_ref()
            .is_some_and(|(batch, _)| *batch == self.batches.len())
        {
            let (_, key) = self.remove_after_batch.take().unwrap();
            self.inner.values.remove(&format!("{key:?}"));
        }
        Ok(values)
    }
    fn compare_exchange(
        &mut self,
        key: &ResourceKey,
        before: Option<&NetworkValue>,
        after: Option<&NetworkValue>,
    ) -> io::Result<()> {
        self.inner.compare_exchange(key, before, after)
    }
}

#[test]
fn grouped_owner_reads_only_preflight_and_reconciliation_together() {
    let a = route("9.9.9.9/32", 10);
    let b = route("8.8.8.8/32", 10);
    let keys = vec![a.key(), b.key()];
    let mut owner = NetworkOwner::fresh(GroupedSystem::default(), Journal::default());
    owner.prepare(vec![a.clone(), b.clone()]).unwrap();
    assert_eq!(owner.system_mut().batches, vec![keys.clone()]);
    // Each write still has its own immediate readback.
    assert_eq!(owner.system_mut().inner.reads, keys);
    owner.prepare(vec![a, b]).unwrap();
    assert_eq!(owner.system_mut().batches.len(), 2);
    assert_eq!(owner.system_mut().batches[1].len(), 2);
    assert_eq!(owner.system_mut().inner.reads.len(), 2);
    assert_eq!(owner.system_mut().inner.writes, 2);
}

#[test]
fn unix_recovery_checks_missing_tunnel_routes_in_one_snapshot_and_preserves_a_matching_row() {
    let mut owner = NetworkOwner::fresh(GroupedSystem::default(), Journal::default());
    let a = route("192.0.2.1/32", 10);
    let b = route("192.0.2.2/32", 10);
    owner.prepare(vec![a.clone(), b.clone()]).unwrap();
    let (mut sys, store) = owner.into_parts();
    let journal = store.saved.clone().unwrap().unix_recovery().unwrap();
    sys.batches.clear();
    sys.inner.reads.clear();
    sys.inner.values.remove(&format!("{:?}", b.key()));
    let mut recovered = NetworkOwner::recover(sys, store, journal).unwrap();
    assert_eq!(
        recovered.cleanup().unwrap_err().to_string(),
        "network_route_ownership_unconfirmed"
    );
    let sys = recovered.system_mut();
    assert!(sys.batches.iter().any(|keys| keys == &[a.key(), b.key()]));
    assert!(sys.inner.reads.is_empty());
    assert_eq!(sys.inner.writes, 2);
    sys.inner.values.clear();
    recovered.cleanup().unwrap();
    assert!(!recovered.has_resources());
}

fn assert_unix_snapshot_retires_missing_route(later_read_fails: bool) {
    let a = route("192.0.2.1/32", 10);
    let b = route("192.0.2.2/32", 10);
    let mut owner = NetworkOwner::fresh(System::default(), Journal::default());
    owner.select(Slot::A, vec![a.clone(), b.clone()]).unwrap();
    let native = owner.system_mut();
    native.values.remove(&format!("{:?}", a.key()));
    if later_read_fails {
        native.unreadable = Some(b.key());
    } else {
        native
            .values
            .insert(format!("{:?}", b.key()), route("192.0.2.2/32", 20));
    }
    assert!(owner
        .select_with_outcome(Slot::A, vec![a.clone(), b.clone()])
        .is_err());

    let (mut native, store) = owner.into_parts();
    // Both rows now look like the original tuples. Their earlier observations
    // are the only evidence that either old ownership may have ended.
    native.unreadable = None;
    native.values.insert(format!("{:?}", a.key()), a.clone());
    native.values.insert(format!("{:?}", b.key()), b.clone());
    let persisted = store.saved.clone().unwrap();
    assert!(!persisted
        .read_view()
        .unwrap()
        .current()
        .any(|value| value == &a));
    let mut recovered = NetworkOwner::recover(native, store, persisted).unwrap();
    recovered.cleanup().unwrap();
    assert_eq!(recovered.system_mut().read(&a.key()).unwrap(), Some(a));
    assert_eq!(
        recovered.system_mut().read(&b.key()).unwrap(),
        (!later_read_fails).then_some(b)
    );
}

#[test]
fn unix_observed_missing_route_stays_foreign_after_a_later_mismatch() {
    assert_unix_snapshot_retires_missing_route(false);
}

#[test]
fn unix_observed_missing_route_stays_foreign_after_a_later_read_error() {
    assert_unix_snapshot_retires_missing_route(true);
}

#[test]
fn unix_observed_missing_route_during_prepared_delete_stays_foreign() {
    let value = NetworkValue::Route(RouteValue {
        destination: "192.0.2.1/32".parse().unwrap(),
        scope: RouteScope::LinuxMainPriority(52),
        interface: 10,
        gateway: None,
        metric: 52,
    });
    let mut owner = NetworkOwner::fresh(GroupedSystem::default(), Journal::default());
    owner.select(Slot::A, vec![value.clone()]).unwrap();
    let native = owner.system_mut();
    native.remove_after_batch = Some((native.batches.len() + 2, value.key()));
    assert!(matches!(
        owner.select_with_outcome(Slot::A, vec![]),
        Err(RouteRefreshError::Uncertain(_))
    ));
    assert_eq!(owner.system_mut().inner.writes, 1);

    let (mut native, store) = owner.into_parts();
    native
        .inner
        .values
        .insert(format!("{:?}", value.key()), value.clone());
    let saved = store.saved.clone().unwrap();
    assert!(!saved
        .read_view()
        .unwrap()
        .current()
        .any(|entry| entry == &value));
    let mut recovered = NetworkOwner::recover(native, store, saved).unwrap();
    recovered.cleanup().unwrap();
    assert_eq!(
        recovered.system_mut().read(&value.key()).unwrap(),
        Some(value)
    );
}

#[test]
fn grouped_owner_refuses_incomplete_results_before_journaling_or_writing() {
    let system = GroupedSystem {
        truncate: true,
        ..Default::default()
    };
    let mut owner = NetworkOwner::fresh(system, Journal::default());
    assert!(owner.prepare(vec![route("9.9.9.9/32", 10)]).is_err());
    assert_eq!(owner.system_mut().inner.writes, 0);
    assert!(!owner.has_resources());
    assert!(!owner.cleanup_pending());
}

#[test]
fn grouped_preflight_cannot_authorize_a_later_foreign_replacement() {
    let foreign = route("9.9.9.9/32", 99);
    let system = GroupedSystem {
        replace_after_batch: Some(foreign.clone()),
        ..Default::default()
    };
    let mut owner = NetworkOwner::fresh(system, Journal::default());
    assert!(owner.prepare(vec![route("9.9.9.9/32", 10)]).is_err());
    assert_eq!(
        owner.system_mut().read(&foreign.key()).unwrap(),
        Some(foreign)
    );
    assert_eq!(owner.system_mut().inner.writes, 1);
    assert!(owner.cleanup_pending());
}

#[test]
fn grouped_read_default_preserves_order_and_missing_values() {
    let a = route("9.9.9.9/32", 10);
    let b = route("8.8.8.8/32", 20);
    let missing = route("1.1.1.1/32", 10).key();
    let mut system = System::default();
    system.values.insert(format!("{:?}", a.key()), a.clone());
    system.values.insert(format!("{:?}", b.key()), b.clone());
    let keys = vec![b.key(), missing, a.key()];
    assert_eq!(
        system.read_many(&keys).unwrap(),
        vec![Some(b), None, Some(a)]
    );
    assert_eq!(system.reads, keys);
}

#[test]
fn partial_live_refresh_does_not_roll_back_an_unattempted_foreign_route() {
    let old = route("192.0.2.1/32", 10);
    let next = route("198.51.100.1/32", 5);
    let foreign = route("203.0.113.1/32", 5);
    let mut owner = NetworkOwner::fresh(System::default(), Journal::default());
    owner.select(Slot::A, vec![old.clone()]).unwrap();
    owner.system_mut().fail_at.push(2);
    owner.system_mut().foreign_on_failure = Some(foreign.clone());
    assert!(owner
        .select_with_outcome(Slot::A, vec![old.clone(), next.clone(), foreign.clone()])
        .is_err());
    assert_eq!(owner.system_mut().read(&old.key()).unwrap(), Some(old));
    assert_eq!(owner.system_mut().read(&next.key()).unwrap(), None);
    assert_eq!(
        owner.system_mut().read(&foreign.key()).unwrap(),
        Some(foreign.clone()),
        "rollback removed a native route whose write was never attempted"
    );
    owner.cleanup().unwrap();
    assert_eq!(
        owner.system_mut().read(&foreign.key()).unwrap(),
        Some(foreign)
    );
}

#[test]
fn interrupted_rollback_only_leaves_attempted_routes_for_recovery() {
    let old = route("192.0.2.1/32", 10);
    let applied = route("198.51.100.1/32", 5);
    let failed = route("198.51.100.2/32", 5);
    let foreign = route("203.0.113.1/32", 5);
    let mut owner = NetworkOwner::fresh(System::default(), Journal::default());
    owner.select(Slot::A, vec![old.clone()]).unwrap();
    owner.system_mut().fail_at = vec![3, 4];
    owner.system_mut().foreign_on_failure = Some(foreign.clone());
    assert!(owner
        .select_with_outcome(
            Slot::A,
            vec![old.clone(), applied.clone(), failed, foreign.clone()]
        )
        .is_err());
    assert!(owner.cleanup_pending());
    let (system, store) = owner.into_parts();
    let persisted = store.saved.clone().unwrap();
    let mut recovered = NetworkOwner::recover(system, store, persisted).unwrap();
    assert_eq!(
        recovered.cleanup().unwrap_err().to_string(),
        "network_route_ownership_unconfirmed"
    );
    assert_eq!(recovered.system_mut().read(&old.key()).unwrap(), None);
    assert_eq!(
        recovered.system_mut().read(&applied.key()).unwrap(),
        Some(applied.clone())
    );
    recovered
        .system_mut()
        .values
        .remove(&format!("{:?}", applied.key()));
    recovered.cleanup().unwrap();
    assert_eq!(
        recovered.system_mut().read(&foreign.key()).unwrap(),
        Some(foreign)
    );
}

#[test]
fn live_rollback_reclaims_a_route_only_after_the_restore_returns() {
    for interrupted in [false, true] {
        let previous = route("192.0.2.1/32", 10);
        let replacement = route("192.0.2.1/32", 20);
        let failed = route("203.0.113.1/32", 5);
        let mut owner = NetworkOwner::fresh(System::default(), Journal::default());
        owner.select(Slot::A, vec![previous.clone()]).unwrap();
        owner.system_mut().fail_at.push(3);
        if interrupted {
            owner.system_mut().halt_after_write = Some((4, previous.clone()));
        }
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            owner.select_with_outcome(Slot::A, vec![replacement, failed])
        }));
        if interrupted {
            assert!(outcome.is_err());
        } else {
            assert!(outcome.unwrap().is_err());
            assert_eq!(owner.active(), Some(Slot::A));
        }
        let (system, journal) = owner.into_parts();
        let persisted = journal.saved.clone().unwrap();
        let mut recovered = NetworkOwner::recover(system, journal, persisted).unwrap();
        if interrupted {
            assert_eq!(
                recovered.cleanup().unwrap_err().to_string(),
                "network_route_ownership_unconfirmed"
            );
            assert_eq!(
                recovered.system_mut().read(&previous.key()).unwrap(),
                Some(previous)
            );
        } else {
            recovered.cleanup().unwrap();
            assert_eq!(recovered.system_mut().read(&previous.key()).unwrap(), None);
        }
    }
}

#[test]
fn recovery_cleans_acknowledged_routes_and_fences_an_interrupted_add() {
    let previous = route("192.0.2.1/32", 10);
    let confirmed = route("198.51.100.1/32", 5);
    let unconfirmed = route("198.51.100.2/32", 5);
    let foreign = route("203.0.113.1/32", 5);
    let mut owner = NetworkOwner::fresh(System::default(), Journal::default());
    owner.select(Slot::A, vec![previous.clone()]).unwrap();
    owner.system_mut().halt_after_write = Some((3, foreign.clone()));
    assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        owner.select_with_outcome(
            Slot::A,
            vec![
                previous.clone(),
                confirmed.clone(),
                unconfirmed.clone(),
                foreign.clone(),
            ],
        )
    }))
    .is_err());
    let (system, journal) = owner.into_parts();
    let persisted: NetworkJournal =
        serde_json::from_slice(&serde_json::to_vec(journal.saved.as_ref().unwrap()).unwrap())
            .unwrap();
    let mut recovered = NetworkOwner::recover(system, journal, persisted).unwrap();
    for _ in 0..2 {
        assert_eq!(
            recovered.cleanup().unwrap_err().to_string(),
            "network_route_ownership_unconfirmed"
        );
        assert!(recovered.cleanup_pending());
        assert_eq!(recovered.system_mut().read(&previous.key()).unwrap(), None);
        assert_eq!(recovered.system_mut().read(&confirmed.key()).unwrap(), None);
        assert_eq!(
            recovered.system_mut().read(&unconfirmed.key()).unwrap(),
            Some(unconfirmed.clone())
        );
        assert_eq!(
            recovered.system_mut().read(&foreign.key()).unwrap(),
            Some(foreign.clone())
        );
    }
    let (mut system, journal) = recovered.into_parts();
    system.values.remove(&format!("{:?}", unconfirmed.key()));
    let persisted = journal.saved.clone().unwrap();
    let mut recovered = NetworkOwner::recover(system, journal, persisted).unwrap();
    recovered.cleanup().unwrap();
    assert!(!recovered.cleanup_pending());
    assert_eq!(
        recovered.system_mut().read(&foreign.key()).unwrap(),
        Some(foreign)
    );
}

#[test]
fn cas_preflight_collision_keeps_foreign_route_equal_to_target() {
    let old = route("192.0.2.1/32", 10);
    let foreign = route("203.0.113.1/32", 5);
    let mut owner = NetworkOwner::fresh(GroupedSystem::default(), Journal::default());
    owner.select(Slot::A, vec![old.clone()]).unwrap();

    // Install after the new value is read in grouped preflight. The
    // preflight re-read that compares before the CAS must reject this
    // exact value without mutating native state.
    owner.system_mut().replace_after_batch = Some(foreign.clone());
    assert!(matches!(
        owner.select_with_outcome(Slot::A, vec![old.clone(), foreign.clone()]),
        Err(RouteRefreshError::Unchanged(_))
    ));
    assert_eq!(owner.active(), Some(Slot::A));
    assert_eq!(
        owner.system_mut().read(&foreign.key()).unwrap(),
        Some(foreign),
        "rollback deleted the native entry that made compare_exchange reject the write"
    );
}

#[test]
fn candidate_rollback_retires_ownership_when_route_changes_during_intent_save() {
    use std::{
        cell::{Cell, RefCell},
        rc::Rc,
    };

    struct SharedSystem(Rc<RefCell<System>>);
    impl NetworkSystem for SharedSystem {
        fn read(&mut self, key: &ResourceKey) -> io::Result<Option<NetworkValue>> {
            self.0.borrow_mut().read(key)
        }
        fn compare_exchange(
            &mut self,
            key: &ResourceKey,
            before: Option<&NetworkValue>,
            after: Option<&NetworkValue>,
        ) -> io::Result<()> {
            self.0.borrow_mut().compare_exchange(key, before, after)
        }
    }

    struct ChangeOnSave {
        system: Rc<RefCell<System>>,
        journal: Journal,
        armed: Rc<Cell<bool>>,
        key: ResourceKey,
        replacement: Option<NetworkValue>,
    }
    impl NetworkJournalStore for ChangeOnSave {
        fn save(&mut self, journal: &NetworkJournal) -> io::Result<()> {
            self.journal.save(journal)?;
            if self.armed.replace(false) {
                let mut system = self.system.borrow_mut();
                let key = format!("{:?}", self.key);
                if let Some(replacement) = &self.replacement {
                    system.values.insert(key, replacement.clone());
                } else {
                    system.values.remove(&key);
                }
            }
            Ok(())
        }
    }

    let primary = route("192.0.2.2/32", 10);
    let candidate = RouteValue {
        destination: "192.0.2.3/32".parse().unwrap(),
        scope: RouteScope::WindowsInterface(7),
        interface: 7,
        gateway: Some("192.0.2.1".parse().unwrap()),
        metric: 1,
    };
    let candidate_value = NetworkValue::Route(candidate.clone());
    let key = candidate_value.key();
    let replacement = NetworkValue::Route(RouteValue {
        metric: 2,
        ..candidate.clone()
    });
    for replacement in [None, Some(replacement)] {
        let system = Rc::new(RefCell::new(System::default()));
        let armed = Rc::new(Cell::new(false));
        let store = ChangeOnSave {
            system: system.clone(),
            journal: Journal::default(),
            armed: armed.clone(),
            key: key.clone(),
            replacement: replacement.clone(),
        };
        let mut owner = NetworkOwner::fresh(SharedSystem(system.clone()), store);
        owner.select(Slot::A, vec![primary.clone()]).unwrap();
        owner
            .stage_candidate_route(Slot::A, Some(&candidate))
            .unwrap();

        armed.set(true);
        owner
            .rollback_candidate_route(Slot::A, Some(&candidate))
            .unwrap();
        assert_eq!(owner.active(), Some(Slot::A));
        assert_eq!(owner.system_mut().read(&key).unwrap(), replacement);
        assert_eq!(
            owner.system_mut().read(&primary.key()).unwrap(),
            Some(primary.clone())
        );
        assert_eq!(system.borrow().writes, 2);

        // The changed row can later be replaced by one equal to the old
        // candidate. Neither retry nor Stop after restart owns that row.
        system
            .borrow_mut()
            .values
            .insert(format!("{key:?}"), candidate_value.clone());
        owner
            .rollback_candidate_route(Slot::A, Some(&candidate))
            .unwrap();
        assert_eq!(system.borrow().writes, 2);
        let (system, store) = owner.into_parts();
        let saved = serde_json::from_slice(
            &serde_json::to_vec(store.journal.saved.as_ref().unwrap()).unwrap(),
        )
        .unwrap();
        let mut recovered = NetworkOwner::recover(system, store, saved).unwrap();
        recovered.cleanup().unwrap();
        assert_eq!(
            recovered.system_mut().read(&key).unwrap(),
            Some(candidate_value.clone())
        );
        assert_eq!(recovered.system_mut().read(&primary.key()).unwrap(), None);
    }
}

#[test]
fn live_refresh_preserves_foreign_route_inserted_during_journal_save() {
    assert_foreign_route_survives_live_journal_save(false);
}

#[test]
fn recovery_preserves_foreign_route_inserted_before_native_write() {
    assert_foreign_route_survives_live_journal_save(true);
}

fn assert_foreign_route_survives_live_journal_save(interrupt: bool) {
    use std::{cell::RefCell, rc::Rc};

    struct SharedSystem(Rc<RefCell<System>>);
    impl NetworkSystem for SharedSystem {
        fn read(&mut self, key: &ResourceKey) -> io::Result<Option<NetworkValue>> {
            self.0.borrow_mut().read(key)
        }
        fn compare_exchange(
            &mut self,
            key: &ResourceKey,
            before: Option<&NetworkValue>,
            after: Option<&NetworkValue>,
        ) -> io::Result<()> {
            self.0.borrow_mut().compare_exchange(key, before, after)
        }
    }
    struct InsertOnSave {
        system: Rc<RefCell<System>>,
        journal: Journal,
        foreign: Option<NetworkValue>,
        interrupt: bool,
    }
    impl NetworkJournalStore for InsertOnSave {
        fn save(&mut self, journal: &NetworkJournal) -> io::Result<()> {
            self.journal.save(journal)?;
            if self.journal.saves == 4 {
                let value = self.foreign.take().expect("foreign route fixture");
                self.system
                    .borrow_mut()
                    .values
                    .insert(format!("{:?}", value.key()), value);
                if self.interrupt {
                    panic!("interruption during the live route intent save");
                }
            }
            Ok(())
        }
    }

    let system = Rc::new(RefCell::new(System::default()));
    let original = route("192.0.2.1/32", 10);
    let foreign = route("203.0.113.1/32", 5);
    let store = InsertOnSave {
        system: system.clone(),
        journal: Journal::default(),
        foreign: Some(foreign.clone()),
        interrupt,
    };
    let mut owner = NetworkOwner::fresh(SharedSystem(system), store);
    owner.select(Slot::A, vec![original.clone()]).unwrap();
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        owner.select_with_outcome(Slot::A, vec![original, foreign.clone()])
    }));
    assert_eq!(
        owner.system_mut().0.borrow().writes,
        1,
        "only setup may write"
    );
    if interrupt {
        assert!(outcome.is_err());
        let (system, store) = owner.into_parts();
        let persisted = store.journal.saved.clone().unwrap();
        owner = NetworkOwner::recover(system, store, persisted).unwrap();
        assert_eq!(
            owner.cleanup().unwrap_err().to_string(),
            "network_route_ownership_unconfirmed"
        );
        assert!(owner.cleanup_pending());
    } else {
        assert!(outcome.unwrap().is_err());
        owner.cleanup().unwrap();
    }
    assert_eq!(
        owner.system_mut().read(&foreign.key()).unwrap(),
        Some(foreign),
        "cleanup must preserve the route installed by another process"
    );
}

#[test]
fn live_refresh_can_clean_up_after_final_journal_ack_loss() {
    let old = route("192.0.2.1/32", 10);
    let new = route("192.0.2.1/32", 20);
    let mut owner = NetworkOwner::fresh(
        System::default(),
        Journal {
            lose_ack_at: Some(5),
            ..Default::default()
        },
    );
    owner.select(Slot::A, vec![old.clone()]).unwrap();
    owner.system_mut().halt_after_write = Some((3, old.clone()));
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        owner.select_with_outcome(Slot::A, vec![new])
    }));
    assert!(outcome
        .expect("ambiguous save must not start a rollback")
        .is_err());
    assert!(owner.cleanup_pending());
    let (mut system, journal) = owner.into_parts();
    system.halt_after_write = None;
    let persisted = journal.saved.clone().unwrap();
    let mut recovered = NetworkOwner::recover(system, journal, persisted).unwrap();
    recovered
        .cleanup()
        .expect("recovery should recognize the owned route");
    assert_eq!(recovered.system_mut().read(&old.key()).unwrap(), None);
}

struct ReinsertAfterNativeDelete {
    inner: System,
    foreign: Option<NetworkValue>,
    journaled: bool,
    interrupt: bool,
    interrupt_at_readback: bool,
}
impl NetworkSystem for ReinsertAfterNativeDelete {
    fn journal_each_write(&self) -> bool {
        self.journaled
    }

    fn read(&mut self, key: &ResourceKey) -> io::Result<Option<NetworkValue>> {
        if std::mem::take(&mut self.interrupt_at_readback) {
            panic!("helper interrupted after successful delete, before persisting its result");
        }
        self.inner.read(key)
    }

    fn compare_exchange(
        &mut self,
        key: &ResourceKey,
        before: Option<&NetworkValue>,
        after: Option<&NetworkValue>,
    ) -> io::Result<()> {
        self.inner.compare_exchange(key, before, after)?;
        if after.is_none()
            && self
                .foreign
                .as_ref()
                .is_some_and(|route| Some(route) == before)
        {
            let foreign = self.foreign.take().unwrap();
            self.inner.values.insert(format!("{key:?}"), foreign);
            self.interrupt_at_readback = self.interrupt;
        }
        Ok(())
    }
}

#[test]
fn forward_delete_ack_survives_interruption_before_readback() {
    let old = route("192.0.2.1/32", 10);
    let mut owner = NetworkOwner::fresh(
        ReinsertAfterNativeDelete {
            inner: System::default(),
            foreign: Some(old.clone()),
            journaled: true,
            interrupt: true,
            interrupt_at_readback: false,
        },
        Journal::default(),
    );
    owner.select(Slot::A, vec![old.clone()]).unwrap();
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        owner.select_with_outcome(Slot::A, Vec::new())
    }));
    assert!(result.is_err());
    assert_eq!(owner.system_mut().inner.writes, 2);
    assert!(owner.system_mut().foreign.is_none());

    let (system, store) = owner.into_parts();
    let persisted =
        serde_json::from_slice(&serde_json::to_vec(store.saved.as_ref().unwrap()).unwrap())
            .unwrap();
    let mut recovered = NetworkOwner::recover(system, store, persisted).unwrap();
    assert!(recovered.cleanup_pending());
    assert_eq!(
        recovered.cleanup().unwrap_err().to_string(),
        "network_route_ownership_unconfirmed"
    );
    assert_eq!(
        recovered.system_mut().read(&old.key()).unwrap(),
        Some(old),
        "recovery deleted the foreign route using pre-delete durable ownership"
    );
}

#[test]
fn stop_preserves_reinserted_route_after_compensating_delete() {
    let old = route("192.0.2.1/32", 10);
    let replacement = route("198.51.100.1/32", 5);
    let failed = route("203.0.113.1/32", 5);
    let mut owner = NetworkOwner::fresh(
        ReinsertAfterNativeDelete {
            inner: System {
                fail_at: vec![3],
                ..Default::default()
            },
            foreign: Some(replacement.clone()),
            journaled: true,
            interrupt: false,
            interrupt_at_readback: false,
        },
        Journal::default(),
    );
    owner.select(Slot::A, vec![old.clone()]).unwrap();
    assert!(owner
        .select_with_outcome(Slot::A, vec![old, replacement.clone(), failed])
        .is_err());
    assert_eq!(owner.system_mut().inner.writes, 4);
    assert!(owner.system_mut().foreign.is_none());
    assert_eq!(
        owner.cleanup().unwrap_err().to_string(),
        "network_route_ownership_unconfirmed"
    );
    assert_eq!(
        owner.system_mut().read(&replacement.key()).unwrap(),
        Some(replacement),
        "Stop deleted the foreign replacement after the acknowledged compensating delete"
    );
}

#[test]
fn repeated_guarded_stop_preserves_a_reinserted_route_and_cleans_the_rest() {
    let first = route("192.0.2.1/32", 10);
    let foreign = route("192.0.2.2/32", 10);
    let last = route("192.0.2.3/32", 10);
    let mut owner = NetworkOwner::fresh(
        ReinsertAfterNativeDelete {
            inner: System::default(),
            foreign: Some(foreign.clone()),
            journaled: true,
            interrupt: false,
            interrupt_at_readback: false,
        },
        Journal::default(),
    );
    owner
        .select(Slot::A, vec![first.clone(), foreign.clone(), last.clone()])
        .unwrap();
    assert_eq!(
        owner.cleanup().unwrap_err().to_string(),
        "network_change_not_applied"
    );
    let (system, store) = owner.into_parts();
    let persisted = store.saved.clone().unwrap();
    let mut recovered = NetworkOwner::recover(system, store, persisted).unwrap();
    assert_eq!(
        recovered.cleanup().unwrap_err().to_string(),
        "network_route_ownership_unconfirmed"
    );
    assert_eq!(recovered.system_mut().read(&first.key()).unwrap(), None);
    assert_eq!(recovered.system_mut().read(&last.key()).unwrap(), None);
    assert_eq!(
        recovered.system_mut().read(&foreign.key()).unwrap(),
        Some(foreign.clone())
    );
    assert_eq!(
        recovered.system_mut().inner.writes,
        6,
        "Stop must not reinstall previously deleted routes"
    );
    recovered
        .system_mut()
        .inner
        .values
        .remove(&format!("{:?}", foreign.key()));
    recovered.cleanup().unwrap();
    assert!(!recovered.has_resources());
}

#[test]
fn windows_stop_does_not_delete_a_row_reinserted_after_standby_retirement() {
    assert_reinserted_windows_route_survives_stop(true);
}

#[test]
fn windows_stop_does_not_delete_a_row_reinserted_after_stop_deletion() {
    assert_reinserted_windows_route_survives_stop(false);
}

fn assert_reinserted_windows_route_survives_stop(retire_standby: bool) {
    let primary = NetworkValue::Route(windows_route("192.0.2.1/32"));
    let standby = windows_route("192.0.2.2/32");
    let foreign = NetworkValue::Route(standby.clone());
    let mut owner = NetworkOwner::fresh(
        ReinsertAfterNativeDelete {
            inner: System::default(),
            foreign: Some(foreign.clone()),
            journaled: false,
            interrupt: false,
            interrupt_at_readback: false,
        },
        Journal::default(),
    );
    owner
        .select(Slot::A, vec![foreign.clone(), primary.clone()])
        .unwrap();
    let first = if retire_standby {
        owner.retire_owned_route(Slot::A, Some(&standby))
    } else {
        owner.cleanup()
    };
    let (system, store) = owner.into_parts();
    let durable = store.saved.clone().unwrap();
    let mut recovered = NetworkOwner::recover(system, store, durable).unwrap();
    recovered.cleanup().unwrap();
    assert_eq!(
        recovered.system_mut().read(&foreign.key()).unwrap(),
        Some(foreign)
    );
    assert_eq!(recovered.system_mut().read(&primary.key()).unwrap(), None);
    assert_eq!(recovered.system_mut().inner.writes, 4);
    first.unwrap();
}

#[test]
fn cancelled_windows_start_restores_only_acknowledged_routes() {
    for (count, stop_after) in [(1, 0), (12, 0), (12, 1), (12, 6), (12, 11)] {
        let routes: Vec<_> = (1..=count)
            .map(|i| NetworkValue::Route(windows_route(&format!("192.0.2.{i}/32"))))
            .collect();
        for restart in [false, true] {
            let mut active = NetworkOwner::fresh(System::default(), Journal::default());
            let checks = Cell::new(0);
            let error = active
                .select_start(Slot::A, routes.clone(), &|| {
                    let index = checks.get();
                    checks.set(index + 1);
                    if index == stop_after {
                        return Err(io::ErrorKind::Interrupted.into());
                    }
                    Ok(())
                })
                .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::Interrupted);
            assert_eq!(checks.get(), stop_after + 1);
            let mut owner = if restart {
                let (system, disk) = active.into_parts();
                let saved = disk.saved.clone().unwrap();
                NetworkOwner::recover(system, disk, saved).unwrap()
            } else {
                active
            };
            owner.cleanup().unwrap();
            owner.cleanup().unwrap();
            assert_eq!(owner.system_mut().writes, stop_after * 2);
            assert!(owner.system_mut().values.is_empty());
            let (system, disk) = owner.into_parts();
            let mut next = NetworkOwner::fresh(system, disk);
            next.select_start(Slot::A, routes.clone(), &|| Ok(()))
                .unwrap();
            next.cleanup().unwrap();
            assert!(next.system_mut().values.is_empty());
        }
    }
}

#[test]
fn oversized_initial_windows_plan_is_rejected_before_route_mutation() {
    // Six routes fit the forward checkpoints but leave no room for a delete intent.
    for (count, fits) in [(3, true), (6, false), (12, false)] {
        let routes = (1..=count)
            .map(|n| NetworkValue::Route(windows_route(&format!("198.51.100.{n}/32"))))
            .collect();
        let mut owner = NetworkOwner::fresh(
            System::default(),
            Journal {
                max_bytes: Some(1024),
                ..Default::default()
            },
        );
        assert_eq!(owner.select(Slot::A, routes).is_ok(), fits);
        assert_eq!(owner.system_mut().writes, if fits { count } else { 0 });
        assert_eq!(owner.has_resources(), fits);
    }
}

fn large_windows_plan() -> Vec<NetworkValue> {
    (0..300)
        .map(|i| {
            let destination = format!("198.18.{}.{}", i / 128, 2 * (i % 128));
            NetworkValue::Route(windows_route(&format!("{destination}/32")))
        })
        .chain([NetworkValue::Route(windows_route("192.0.2.1/32"))])
        .collect()
}

#[test]
fn large_windows_candidate_can_roll_back_retry_switch_and_stop() {
    let routes = large_windows_plan();
    let original = windows_route("192.0.2.1/32");
    let candidate = windows_route("192.0.2.2/32");
    let foreign = NetworkValue::Route(windows_route("192.0.2.3/32"));
    let mut owner = NetworkOwner::fresh(
        System::default(),
        Journal {
            // Reserve space outside the network checkpoint for the Worker record.
            max_bytes: Some(62 * 1024),
            ..Default::default()
        },
    );
    owner
        .system_mut()
        .values
        .insert(format!("{:?}", foreign.key()), foreign.clone());
    owner.select(Slot::A, routes.clone()).unwrap();

    owner
        .stage_candidate_route(Slot::A, Some(&candidate))
        .unwrap();
    owner
        .rollback_candidate_route(Slot::A, Some(&candidate))
        .unwrap();
    assert_eq!(owner.active(), Some(Slot::A));
    assert_eq!(owner.system_mut().values.len(), routes.len() + 1);
    assert_eq!(owner.system_mut().writes, routes.len() + 2);
    owner
        .stage_candidate_route(Slot::A, Some(&candidate))
        .unwrap();
    owner.select_metadata(Slot::A, Slot::B, || Ok(())).unwrap();
    owner.retire_owned_route(Slot::B, Some(&original)).unwrap();
    assert_eq!(owner.active(), Some(Slot::B));

    owner.system_mut().unreadable = Some(NetworkValue::Route(candidate).key());
    assert!(owner.cleanup().is_err());
    owner.system_mut().unreadable = None;
    owner.cleanup().unwrap();
    owner.cleanup().unwrap();
    assert!(!owner.has_resources());
    assert_eq!(owner.system_mut().values.len(), 1);
    assert_eq!(
        owner.system_mut().read(&foreign.key()).unwrap(),
        Some(foreign)
    );
}

#[test]
fn large_windows_census_lost_ack_keeps_the_live_stop_checkpoint_bounded() {
    let routes = large_windows_plan();
    let mut owner = NetworkOwner::fresh(
        System::default(),
        Journal {
            max_bytes: Some(62 * 1024),
            ..Default::default()
        },
    );
    owner.select(Slot::A, routes.clone()).unwrap();
    let (system, mut store) = owner.into_parts();
    let reads = system.reads.len();
    let saved = store.saved.clone().unwrap();
    store.lose_ack_at = Some(store.saves + 1);
    let mut owner = NetworkOwner::recover(system, store, saved).unwrap();

    let error = owner.stage_candidate_route(Slot::A, None).unwrap_err();
    assert_eq!(error.to_string(), "lost disk ACK");
    assert_eq!(owner.system_mut().reads.len(), reads);
    assert_eq!(owner.system_mut().writes, routes.len());
    owner.cleanup().unwrap();
    owner.cleanup().unwrap();
    assert!(owner.system_mut().values.is_empty());
}

#[test]
fn windows_route_growth_by_candidate_leaves_capacity_for_a_later_stop() {
    assert_windows_route_growth_leaves_stop_capacity(true);
}

#[test]
fn windows_route_growth_by_refresh_leaves_capacity_for_a_later_stop() {
    assert_windows_route_growth_leaves_stop_capacity(false);
}

fn assert_windows_route_growth_leaves_stop_capacity(stage: bool) {
    let primary = NetworkValue::Route(windows_route("192.0.2.1/32"));
    let candidate = windows_route("192.0.2.2/32");
    let mut owner = NetworkOwner::fresh(System::default(), Journal::default());
    owner.select(Slot::A, vec![primary.clone()]).unwrap();
    let (system, mut store) = owner.into_parts();
    let durable = store.saved.clone().unwrap();
    let mut peak = serde_json::to_value(&durable).unwrap();
    peak["pending"] = serde_json::json!({
        "target": [],
        "active": null,
        "windows_deletes_journaled": true,
    });
    let peak: NetworkJournal = serde_json::from_value(peak).unwrap();
    let peak = peak
        .with_windows_cleanup_capacity(|route| Ok(serde_json::to_vec(route).unwrap().len()))
        .unwrap();
    store.max_bytes = Some(serde_json::to_vec(&peak).unwrap().len());
    let mut owner = NetworkOwner::recover(system, store, durable).unwrap();
    let reads = owner.system_mut().reads.len();
    if stage {
        assert_eq!(
            owner
                .stage_candidate_route(Slot::A, Some(&candidate))
                .unwrap_err()
                .to_string(),
            "network_route_journal_capacity"
        );
        assert_eq!(owner.system_mut().reads.len(), reads);
    } else {
        assert!(matches!(
            owner.select_with_outcome(Slot::A, vec![primary.clone(), NetworkValue::Route(candidate.clone())]),
            Err(RouteRefreshError::Unchanged(error)) if error.to_string() == "network_route_journal_capacity"
        ));
    }
    assert_eq!(owner.active(), Some(Slot::A));
    assert_eq!(owner.system_mut().writes, 1);
    owner.cleanup().unwrap();
    owner.cleanup().unwrap();
    assert!(owner.system_mut().values.is_empty());
}

#[test]
fn windows_refresh_can_reduce_a_plan_at_the_journal_limit() {
    let routes = large_windows_plan();
    let mut owner = NetworkOwner::fresh(System::default(), Journal::default());
    owner.select(Slot::A, routes.clone()).unwrap();
    let (system, mut store) = owner.into_parts();
    let durable = store.saved.clone().unwrap();
    let peak = durable
        .clone()
        .with_windows_cleanup_capacity(|route| Ok(serde_json::to_vec(route).unwrap().len()))
        .unwrap();
    store.max_bytes = Some(serde_json::to_vec(&peak).unwrap().len());
    let mut owner = NetworkOwner::recover(system, store, durable).unwrap();
    let retained = &routes[..routes.len() - 40];
    owner
        .select_with_outcome(Slot::A, retained.to_vec())
        .unwrap();
    assert_eq!(owner.active(), Some(Slot::A));
    assert_eq!(owner.system_mut().writes, routes.len() + 40);
    assert_eq!(owner.system_mut().values.len(), retained.len());
    owner.cleanup().unwrap();
    assert!(owner.system_mut().values.is_empty());
}

#[test]
fn bounded_windows_start_can_compensate_independent_routes_after_two_delete_errors() {
    let routes: Vec<_> = (1..=6)
        .map(|n| NetworkValue::Route(windows_route(&format!("198.51.100.{n}/32"))))
        .collect();
    let mut owner = NetworkOwner::fresh(
        System {
            fail_at: vec![6, 7, 8],
            ..Default::default()
        },
        Journal {
            max_bytes: Some(1140),
            ..Default::default()
        },
    );
    assert!(owner.select(Slot::A, routes.clone()).is_err());
    let (system, store) = owner.into_parts();
    assert_eq!(system.writes, 11);
    let durable = serde_json::to_vec(store.saved.as_ref().unwrap()).unwrap();
    let mut recovered =
        NetworkOwner::recover(system, store, serde_json::from_slice(&durable).unwrap()).unwrap();
    assert_eq!(
        recovered.cleanup().unwrap_err().to_string(),
        "network_route_ownership_unconfirmed"
    );
    for route in &routes[..3] {
        assert_eq!(recovered.system_mut().read(&route.key()).unwrap(), None);
    }
    for route in &routes[3..5] {
        assert_eq!(
            recovered.system_mut().read(&route.key()).unwrap(),
            Some(route.clone())
        );
    }
}

#[test]
fn interrupted_initial_windows_start_cleans_only_acknowledged_routes() {
    for gateway in [None, Some("192.0.2.1".parse().unwrap())] {
        let confirmed = NetworkValue::Route(RouteValue {
            gateway,
            ..windows_route("198.51.100.7/32")
        });
        let in_flight = NetworkValue::Route(windows_route("198.51.100.8/32"));
        let foreign = NetworkValue::Route(windows_route("198.51.100.9/32"));
        let mut plan = vec![confirmed.clone(), in_flight.clone(), foreign.clone()];
        plan.extend(
            (10..=18).map(|n| NetworkValue::Route(windows_route(&format!("198.51.100.{n}/32")))),
        );
        let mut owner = NetworkOwner::fresh(
            System {
                halt_after_write: Some((2, foreign.clone())),
                ..Default::default()
            },
            Journal::default(),
        );
        assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            owner.select(Slot::A, plan)
        }))
        .is_err());

        let (mut system, mut store) = owner.into_parts();
        assert_eq!(system.writes, 2);
        assert_eq!(system.values.len(), 3);
        for _ in 0..2 {
            let persisted = serde_json::to_vec(store.saved.as_ref().unwrap()).unwrap();
            let mut recovered =
                NetworkOwner::recover(system, store, serde_json::from_slice(&persisted).unwrap())
                    .unwrap();
            assert_eq!(
                recovered.cleanup().unwrap_err().to_string(),
                "network_route_ownership_unconfirmed"
            );
            (system, store) = recovered.into_parts();
            assert_eq!(system.read(&confirmed.key()).unwrap(), None);
            assert_eq!(
                system.read(&in_flight.key()).unwrap(),
                Some(in_flight.clone())
            );
            assert_eq!(system.read(&foreign.key()).unwrap(), Some(foreign.clone()));
            assert_eq!(system.writes, 3);
        }
        system.values.remove(&format!("{:?}", in_flight.key()));
        let persisted = serde_json::to_vec(store.saved.as_ref().unwrap()).unwrap();
        let mut recovered =
            NetworkOwner::recover(system, store, serde_json::from_slice(&persisted).unwrap())
                .unwrap();
        recovered.cleanup().unwrap();
        assert!(!recovered.has_resources());
        assert_eq!(
            recovered.system_mut().read(&foreign.key()).unwrap(),
            Some(foreign)
        );
    }
}

#[test]
fn initial_windows_create_receipt_controls_cleanup_after_publication_interruption() {
    struct InterruptReceipt {
        disk: Journal,
        route: NetworkValue,
        published: bool,
    }
    impl NetworkJournalStore for InterruptReceipt {
        fn save(&mut self, journal: &NetworkJournal) -> io::Result<()> {
            if journal.read_view()?.current().any(|row| row == &self.route) {
                if self.published {
                    self.disk.save(journal)?;
                }
                panic!("injected interruption at native create receipt publication");
            }
            self.disk.save(journal)
        }
    }

    for published in [false, true] {
        let first = NetworkValue::Route(windows_route("198.51.100.7/32"));
        let next = NetworkValue::Route(windows_route("198.51.100.8/32"));
        let foreign = NetworkValue::Route(windows_route("198.51.100.9/32"));
        let mut owner = NetworkOwner::fresh(
            System {
                halt_at_next_read: Some(next.key()),
                ..Default::default()
            },
            InterruptReceipt {
                disk: Journal::default(),
                route: first.clone(),
                published,
            },
        );
        owner
            .system_mut()
            .values
            .insert(format!("{:?}", foreign.key()), foreign.clone());
        assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            owner.select(Slot::A, vec![first.clone(), next.clone()])
        }))
        .is_err());
        let (mut system, store) = owner.into_parts();
        assert_eq!(system.writes, 1);
        system.halt_at_next_read = None;
        assert_eq!(system.read(&first.key()).unwrap(), Some(first.clone()));
        assert_eq!(system.read(&next.key()).unwrap(), None);
        if !published {
            // A different writer can leave the same tuple before recovery.
            let key = format!("{:?}", first.key());
            system.values.remove(&key);
            system.values.insert(key, first.clone());
        }
        let durable = serde_json::to_vec(store.disk.saved.as_ref().unwrap()).unwrap();
        let mut recovered = NetworkOwner::recover(
            system,
            store.disk,
            serde_json::from_slice(&durable).unwrap(),
        )
        .unwrap();
        let result = recovered.cleanup();
        if published {
            result.unwrap();
            assert_eq!(recovered.system_mut().read(&first.key()).unwrap(), None);
        } else {
            assert_eq!(
                result.unwrap_err().to_string(),
                "network_route_ownership_unconfirmed"
            );
            assert_eq!(
                recovered.system_mut().read(&first.key()).unwrap(),
                Some(first)
            );
        }
        assert_eq!(
            recovered.system_mut().read(&foreign.key()).unwrap(),
            Some(foreign)
        );
    }
}

#[test]
fn interrupted_initial_windows_rollback_keeps_unattempted_deletes_owned() {
    let routes: Vec<_> = (1..=12)
        .map(|n| NetworkValue::Route(windows_route(&format!("198.51.100.{n}/32"))))
        .collect();
    let foreign = routes[10].clone();
    let mut owner = NetworkOwner::fresh(
        System {
            fail_at: vec![12],
            halt_after_write: Some((13, foreign.clone())),
            ..Default::default()
        },
        Journal::default(),
    );
    assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        owner.select(Slot::A, routes.clone())
    }))
    .is_err());

    let (system, store) = owner.into_parts();
    let durable = serde_json::to_vec(store.saved.as_ref().unwrap()).unwrap();
    let mut recovered =
        NetworkOwner::recover(system, store, serde_json::from_slice(&durable).unwrap()).unwrap();
    assert_eq!(
        recovered.cleanup().unwrap_err().to_string(),
        "network_route_ownership_unconfirmed"
    );
    for route in &routes[..10] {
        assert_eq!(recovered.system_mut().read(&route.key()).unwrap(), None);
    }
    assert_eq!(
        recovered.system_mut().read(&foreign.key()).unwrap(),
        Some(foreign)
    );
}

#[test]
fn windows_stop_checkpoints_each_delete_with_the_next_intent() {
    for count in [1, 2, 78] {
        let routes: Vec<_> = (1..=count)
            .map(|n| NetworkValue::Route(windows_route(&format!("192.0.2.{n}/32"))))
            .collect();
        let mut owner = NetworkOwner::fresh(System::default(), Journal::default());
        owner.select(Slot::A, routes.clone()).unwrap();
        let (system, store) = owner.into_parts();
        let start = store.saves;
        let saved = store.saved.clone().unwrap();
        let mut owner = NetworkOwner::recover(system, store, saved).unwrap();
        owner.cleanup().unwrap();
        let (system, store) = owner.into_parts();
        assert_eq!(system.writes, count * 2);
        // Stop, pending plan, one intent per row, last receipt and commit.
        assert_eq!(store.saves - start, count + 4);
        let saved = store.saved.clone().unwrap();
        let mut recovered = NetworkOwner::recover(system, store, saved).unwrap();
        recovered.cleanup().unwrap();
        assert_eq!(recovered.system_mut().writes, count * 2);
        assert!(!recovered.has_resources());
    }
}

#[test]
fn windows_stop_requires_a_checkpoint_before_every_next_delete() {
    let routes: Vec<_> = (1..=5)
        .map(|n| NetworkValue::Route(windows_route(&format!("192.0.2.{n}/32"))))
        .collect();
    for issued in 0..=routes.len() {
        for lost_ack in [false, true] {
            let mut owner = NetworkOwner::fresh(System::default(), Journal::default());
            owner.select(Slot::A, routes.clone()).unwrap();
            let (system, mut store) = owner.into_parts();
            let at = store.saves + 3 + issued;
            store.reject_at = (!lost_ack).then_some(at);
            store.lose_ack_at = lost_ack.then_some(at);
            let saved = store.saved.clone().unwrap();
            let mut owner = NetworkOwner::recover(system, store, saved).unwrap();
            assert!(owner.cleanup().is_err());
            let (mut system, store) = owner.into_parts();
            assert_eq!(system.writes, routes.len() + issued);
            // Equal rows reinserted after an ACK are no longer ours.
            let foreign: Vec<_> = routes
                .iter()
                .filter(|value| !system.values.contains_key(&format!("{:?}", value.key())))
                .cloned()
                .collect();
            for value in &foreign {
                system
                    .values
                    .insert(format!("{:?}", value.key()), value.clone());
            }
            let saved = store.saved.clone().unwrap();
            let mut recovered = NetworkOwner::recover(system, store, saved).unwrap();
            recovered.cleanup().unwrap();
            assert_eq!(recovered.system_mut().writes, routes.len() * 2);
            assert_eq!(recovered.system_mut().values.len(), issued);
            for route in foreign {
                assert_eq!(
                    recovered.system_mut().read(&route.key()).unwrap(),
                    Some(route)
                );
            }
        }
    }
}

#[test]
fn windows_stop_restart_preserves_both_prior_ack_and_interrupted_delete() {
    let routes: Vec<_> = (1..=4)
        .map(|n| NetworkValue::Route(windows_route(&format!("192.0.2.{n}/32"))))
        .collect();
    let mut owner = NetworkOwner::fresh(System::default(), Journal::default());
    owner.select(Slot::A, routes.clone()).unwrap();
    owner.system_mut().halt_after_write = Some((routes.len() + 2, routes[1].clone()));
    assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| owner.cleanup())).is_err());
    let (mut system, store) = owner.into_parts();
    // Another writer has replaced both rows. Only the second is uncertain.
    system
        .values
        .insert(format!("{:?}", routes[0].key()), routes[0].clone());
    let saved = store.saved.clone().unwrap();
    let mut recovered = NetworkOwner::recover(system, store, saved).unwrap();
    assert_eq!(
        recovered.cleanup().unwrap_err().to_string(),
        "network_route_ownership_unconfirmed"
    );
    let system = recovered.system_mut();
    assert_eq!(system.values.len(), 2);
    assert_eq!(system.writes, routes.len() * 2);
    for route in &routes[..2] {
        assert_eq!(system.read(&route.key()).unwrap().as_ref(), Some(route));
    }
}

#[test]
fn interrupted_windows_stop_fences_only_the_dispatched_delete() {
    let routes: Vec<_> = (1..=10)
        .map(|index| NetworkValue::Route(windows_route(&format!("192.0.2.{index}/32"))))
        .collect();
    let foreign = routes[0].clone();
    let mut owner = NetworkOwner::fresh(System::default(), Journal::default());
    owner.select(Slot::A, routes.clone()).unwrap();
    owner.system_mut().halt_after_write = Some((routes.len() + 1, foreign.clone()));
    assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| owner.cleanup())).is_err());

    let (system, store) = owner.into_parts();
    let persisted = store.saved.clone().unwrap();
    let mut recovered = NetworkOwner::recover(system, store, persisted).unwrap();
    assert_eq!(
        recovered.cleanup().unwrap_err().to_string(),
        "network_route_ownership_unconfirmed"
    );
    for route in &routes[1..] {
        assert_eq!(recovered.system_mut().read(&route.key()).unwrap(), None);
    }
    assert_eq!(
        recovered.system_mut().read(&foreign.key()).unwrap(),
        Some(foreign)
    );
}

#[test]
fn windows_pending_cleanup_keeps_replacement_evidence_after_other_read_fails() {
    let original = windows_route("192.0.2.1/32");
    let other = NetworkValue::Route(windows_route("192.0.2.2/32"));
    let original_value = NetworkValue::Route(original.clone());
    let original_key = original_value.key();
    let lose_ack = Rc::new(Cell::new(false));
    let mut owner = NetworkOwner::fresh(
        System::default(),
        Journal {
            lose_ack_when: Some(lose_ack.clone()),
            ..Default::default()
        },
    );
    owner
        .select(Slot::A, vec![original_value.clone(), other.clone()])
        .unwrap();
    lose_ack.set(true);
    assert!(owner.retire_owned_route(Slot::A, None).is_err());
    lose_ack.set(false);

    let replacement = NetworkValue::Route(RouteValue {
        metric: 2,
        ..original
    });
    let system = owner.system_mut();
    system
        .values
        .insert(format!("{original_key:?}"), replacement);
    system.unreadable = Some(other.key());
    assert!(owner.cleanup().is_err());
    let (mut system, store) = owner.into_parts();
    system
        .values
        .insert(format!("{original_key:?}"), original_value.clone());
    system.unreadable = None;
    let persisted = store.saved.clone().unwrap();
    let mut recovered = NetworkOwner::recover(system, store, persisted).unwrap();
    recovered.cleanup().unwrap();
    assert_eq!(recovered.system_mut().read(&other.key()).unwrap(), None);
    assert_eq!(
        recovered.system_mut().read(&original_key).unwrap(),
        Some(original_value)
    );
}

#[test]
fn windows_replacement_cannot_regain_ownership_after_the_observation_checkpoint_fails() {
    for rollback_candidate in [false, true] {
        let original = windows_route("192.0.2.1/32");
        let primary = NetworkValue::Route(windows_route("192.0.2.2/32"));
        let original_value = NetworkValue::Route(original.clone());
        let key = original_value.key();
        let observed = Rc::new(Cell::new(false));
        let mut owner = NetworkOwner::fresh(
            System::default(),
            Journal {
                reject_when: Some(observed.clone()),
                ..Default::default()
            },
        );
        owner
            .select(Slot::A, vec![original_value.clone(), primary.clone()])
            .unwrap();
        let replacement = NetworkValue::Route(RouteValue {
            metric: 2,
            ..original.clone()
        });
        let system = owner.system_mut();
        system.values.insert(format!("{key:?}"), replacement);
        system.mark_read = Some((key.clone(), observed.clone()));
        let result = if rollback_candidate {
            owner.rollback_candidate_route(Slot::A, Some(&original))
        } else {
            owner.cleanup()
        };
        assert!(result.is_err());
        assert!(observed.get());

        let (mut system, store) = owner.into_parts();
        observed.set(false);
        system.mark_read = None;
        system
            .values
            .insert(format!("{key:?}"), original_value.clone());
        let persisted = store.saved.clone().unwrap();
        let mut recovered = NetworkOwner::recover(system, store, persisted).unwrap();
        let result = recovered.cleanup();
        assert_eq!(
            recovered.system_mut().read(&key).unwrap(),
            Some(original_value)
        );
        assert_eq!(recovered.system_mut().read(&primary.key()).unwrap(), None);
        assert_eq!(
            result.unwrap_err().to_string(),
            "network_route_ownership_unconfirmed"
        );
    }
}

#[test]
fn interrupted_replacement_protects_either_exact_row_and_cleans_independent_routes() {
    let before = route("192.0.2.1/32", 10);
    let after = route("192.0.2.1/32", 20);
    let independent = route("198.51.100.1/32", 5);
    for possible in [before.clone(), after.clone()] {
        let mut owner = NetworkOwner::fresh(System::default(), Journal::default());
        owner
            .select(Slot::A, vec![before.clone(), independent.clone()])
            .unwrap();
        owner.system_mut().halt_after_write = Some((3, possible.clone()));
        assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            owner.select_with_outcome(Slot::A, vec![after.clone(), independent.clone()])
        }))
        .is_err());
        let (system, store) = owner.into_parts();
        let persisted =
            serde_json::from_slice(&serde_json::to_vec(store.saved.as_ref().unwrap()).unwrap())
                .unwrap();
        let mut recovered = NetworkOwner::recover(system, store, persisted).unwrap();
        assert_eq!(
            recovered.cleanup().unwrap_err().to_string(),
            "network_route_ownership_unconfirmed"
        );
        assert_eq!(
            recovered.system_mut().read(&independent.key()).unwrap(),
            None
        );
        assert_eq!(
            recovered.system_mut().read(&possible.key()).unwrap(),
            Some(possible)
        );
    }
}

fn gateway_routes(count: usize) -> Vec<NetworkValue> {
    (0..count)
        .map(|i| {
            NetworkValue::Route(RouteValue {
                destination: format!("10.56.{}.{}/32", i / 256, i % 256).parse().unwrap(),
                scope: RouteScope::Global,
                gateway: Some("192.0.2.254".parse().unwrap()),
                interface: 5,
                metric: 1,
            })
        })
        .collect()
}

#[test]
fn large_route_apply_and_stop_use_bounded_journal_batches() {
    let routes = gateway_routes(512);
    let mut owner = NetworkOwner::fresh(
        ReinsertAfterNativeDelete {
            inner: System::default(),
            foreign: None,
            journaled: true,
            interrupt: false,
            interrupt_at_readback: false,
        },
        Journal::default(),
    );
    owner.select(Slot::A, routes.clone()).unwrap();
    assert_eq!(owner.system_mut().inner.writes, 512);
    assert_eq!(owner.system_mut().inner.values.len(), 512);
    owner.cleanup().unwrap();
    assert_eq!(owner.system_mut().inner.writes, 1024);
    assert!(owner.system_mut().inner.values.is_empty());
    let (_, journal) = owner.into_parts();
    assert!(
        journal.saves < 100,
        "{} saves for a 512-route add and remove",
        journal.saves
    );
}

#[test]
fn large_failed_refresh_leaves_an_unattempted_foreign_gateway_route_untouched() {
    let routes = gateway_routes(512);
    let foreign = routes[272].clone();
    let system = System {
        fail_at: vec![260],
        foreign_on_failure: Some(foreign.clone()),
        ..Default::default()
    };
    let mut owner = NetworkOwner::fresh(system, Journal::default());
    assert!(owner.select_with_outcome(Slot::A, routes).is_err());
    owner.cleanup().unwrap();
    assert_eq!(owner.system_mut().values.len(), 1);
    assert_eq!(
        owner.system_mut().read(&foreign.key()).unwrap(),
        Some(foreign)
    );
    let (_, journal) = owner.into_parts();
    assert!(
        journal.saves < 100,
        "{} writes for an interrupted 512-route transaction",
        journal.saves
    );
}

#[test]
fn interrupted_route_batch_never_claims_an_unattempted_foreign_gateway_route() {
    let routes = gateway_routes(512);
    let foreign = routes[265].clone();
    let system = System {
        halt_after_write: Some((260, foreign.clone())),
        ..Default::default()
    };
    let mut owner = NetworkOwner::fresh(system, Journal::default());
    assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        owner.select_with_outcome(Slot::A, routes.clone())
    }))
    .is_err());
    let (system, store) = owner.into_parts();
    let saved = store.saved.clone().unwrap();
    let mut owner = NetworkOwner::recover(system, store, saved).unwrap();
    assert_eq!(
        owner.cleanup().unwrap_err().to_string(),
        "network_route_ownership_unconfirmed"
    );
    assert_eq!(owner.system_mut().read(&routes[0].key()).unwrap(), None);
    assert_eq!(
        owner.system_mut().read(&foreign.key()).unwrap(),
        Some(foreign.clone())
    );
    assert_eq!(
        owner.cleanup().unwrap_err().to_string(),
        "network_route_ownership_unconfirmed"
    );
    assert_eq!(
        owner.system_mut().read(&foreign.key()).unwrap(),
        Some(foreign)
    );
}

#[test]
fn windows_candidate_stage_retires_observed_loss_through_retry_and_restart() {
    for missing_candidate in [false, true] {
        for (reject_outcome, lose_ack) in [(false, false), (true, false), (false, true)] {
            let primary = NetworkValue::Route(windows_route("203.0.113.0/24"));
            let candidate = windows_route("198.51.100.2/32");
            let value = NetworkValue::Route(candidate.clone());
            let replacement = if missing_candidate {
                value.clone()
            } else {
                primary.clone()
            };
            let observed = Rc::new(Cell::new(false));
            let mut owner = NetworkOwner::fresh(
                System::default(),
                Journal {
                    reject_when: reject_outcome.then(|| observed.clone()),
                    lose_ack_when: lose_ack.then(|| observed.clone()),
                    ..Default::default()
                },
            );
            owner.select(Slot::A, vec![primary.clone()]).unwrap();
            owner.system_mut().missing_in_snapshot = Some((replacement.clone(), observed.clone()));
            assert!(owner
                .stage_candidate_route(Slot::A, Some(&candidate))
                .is_err());
            assert!(observed.get());
            assert_eq!(
                owner.system_mut().read(&primary.key()).unwrap(),
                Some(primary.clone())
            );

            if !reject_outcome && !lose_ack {
                for _ in 0..2 {
                    let rollback = owner.rollback_candidate_route(Slot::A, Some(&candidate));
                    assert_eq!(rollback.is_ok(), missing_candidate);
                    assert_eq!(owner.active(), missing_candidate.then_some(Slot::A));
                    assert_eq!(
                        owner.system_mut().read(&replacement.key()).unwrap(),
                        Some(replacement.clone())
                    );
                }
            }
            observed.set(false);
            let (system, store) = owner.into_parts();
            let durable = store.saved.clone().unwrap();
            let mut owner = NetworkOwner::recover(system, store, durable).unwrap();
            let result = owner.cleanup();
            assert_eq!(
                owner.system_mut().read(&replacement.key()).unwrap(),
                Some(replacement.clone())
            );
            if missing_candidate {
                assert_eq!(owner.system_mut().read(&primary.key()).unwrap(), None);
            }
            if reject_outcome {
                assert_eq!(
                    result.unwrap_err().to_string(),
                    "network_route_ownership_unconfirmed"
                );
                owner
                    .system_mut()
                    .values
                    .remove(&format!("{:?}", replacement.key()));
                owner.cleanup().unwrap();
            } else {
                result.unwrap();
            }
        }
    }
}

#[test]
fn legacy_windows_pending_create_or_delete_does_not_grant_ownership_on_restart() {
    let retained = NetworkValue::Route(windows_route("203.0.113.0/24"));
    let added = NetworkValue::Route(windows_route("198.51.100.2/32"));
    for deleting in [false, true] {
        let retained_entry = serde_json::json!({"original":null,"current":retained});
        let contested = serde_json::json!({"original":null,"current":added});
        let mut owned = vec![retained_entry.clone()];
        let mut target = vec![retained_entry];
        if deleting {
            owned.push(contested);
        } else {
            target.push(contested);
        }
        let journal = serde_json::from_value(serde_json::json!({
            "owned": owned, "active": "A",
            "pending": {"target":target,"active":"A"},
            "stopping": false
        }))
        .unwrap();
        let mut system = System::default();
        for value in [&retained, &added] {
            system
                .values
                .insert(format!("{:?}", value.key()), value.clone());
        }
        let mut owner = NetworkOwner::recover(system, Journal::default(), journal).unwrap();
        for _ in 0..2 {
            assert_eq!(
                owner.cleanup().unwrap_err().to_string(),
                "network_route_ownership_unconfirmed"
            );
            assert_eq!(
                owner.system_mut().read(&added.key()).unwrap(),
                Some(added.clone())
            );
            assert_eq!(owner.system_mut().read(&retained.key()).unwrap(), None);
        }
        owner.system_mut().values.clear();
        owner.cleanup().unwrap();
    }
}

#[test]
fn windows_stop_observes_shared_deadline_between_rows_and_resumes_after_restart() {
    use std::time::{Duration, Instant};

    let routes: Vec<_> = (1..=5)
        .map(|n| NetworkValue::Route(windows_route(&format!("192.0.2.{n}/32"))))
        .collect();
    for (expired, delayed_save) in [(true, false), (false, false), (false, true)] {
        let mut owner = NetworkOwner::fresh(System::default(), Journal::default());
        owner.select(Slot::A, routes.clone()).unwrap();
        let deadline = if expired {
            Instant::now()
        } else {
            Instant::now() + Duration::from_millis(80)
        };
        if delayed_save {
            // The combined receipt for row one and intent for row two
            // consumes the remaining budget before the second native call.
            let (system, mut store) = owner.into_parts();
            store.delay_save = Some((store.saves + 4, deadline));
            let saved = store.saved.clone().unwrap();
            owner = NetworkOwner::recover(system, store, saved).unwrap();
        } else {
            owner.system_mut().first_delete_finishes_at = Some(deadline);
        }
        assert_eq!(
            owner.cleanup_until(deadline).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        assert_eq!(owner.active(), None);
        assert_eq!(
            owner.system_mut().values.len(),
            routes.len() - usize::from(!expired)
        );
        if !expired {
            // The first ACK must still be checkpointed when the delete
            // or its checkpoint consumes the deadline. Recovery cannot infer it from absence.
            owner
                .system_mut()
                .values
                .insert(format!("{:?}", routes[0].key()), routes[0].clone());
        }
        let (system, store) = owner.into_parts();
        let durable = store.saved.clone().unwrap();
        let mut recovered = NetworkOwner::recover(system, store, durable).unwrap();
        recovered
            .cleanup_until(Instant::now() + Duration::from_secs(1))
            .unwrap();
        assert_eq!(recovered.system_mut().values.len(), usize::from(!expired));
        if !expired {
            assert_eq!(
                recovered
                    .system_mut()
                    .read(&routes[0].key())
                    .unwrap()
                    .as_ref(),
                Some(&routes[0])
            );
        }
        assert!(!recovered.has_resources());
    }
}

#[test]
fn timed_stop_advances_through_legacy_intents_past_an_unresolved_batch() {
    use std::time::{Duration, Instant};

    let rows: Vec<_> = (1..=70)
        .map(|n| NetworkValue::Route(windows_route(&format!("192.0.2.{n}/32"))))
        .collect();
    let target: Vec<_> = rows
        .iter()
        .map(|r| serde_json::json!({"original":null,"current":r}))
        .collect();
    let journal = serde_json::from_value(serde_json::json!({
        "owned": [], "active":null, "pending":{"active":"A","target":target}, "stopping":false
    }))
    .unwrap();
    let mut system = System::default();
    for row in &rows[..32] {
        system
            .values
            .insert(format!("{:?}", row.key()), row.clone());
    }
    let mut owner = NetworkOwner::recover(system, Journal::default(), journal).unwrap();
    for _ in 0..2 {
        let deadline = Instant::now() + Duration::from_millis(80);
        owner.system_mut().first_snapshot_finishes_at = Some(deadline);
        assert_eq!(
            owner.cleanup_until(deadline).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        let (system, store) = owner.into_parts();
        let durable = store.saved.clone().unwrap();
        owner = NetworkOwner::recover(system, store, durable).unwrap();
    }
    assert!(owner.system_mut().reads.contains(&rows[63].key()));
    assert_eq!(owner.system_mut().values.len(), 32);
    owner.system_mut().values.clear();
    owner.cleanup().unwrap();
    assert!(!owner.has_resources());
}

#[test]
fn windows_initial_exclusions_checkpoint_each_ack_with_next_intent() {
    let routes: Vec<_> = (1..=73)
        .map(|i| NetworkValue::Route(windows_route(&format!("192.0.2.{i}/32"))))
        .collect();
    let mut owner = NetworkOwner::fresh(System::default(), Journal::default());
    owner.select(Slot::A, routes.clone()).unwrap();
    let (system, store) = owner.into_parts();
    assert_eq!(system.values.len(), routes.len());
    assert!(store.saves <= routes.len() + 3, "{} saves", store.saves);
    let durable = store.saved.clone().unwrap();
    let mut recovered = NetworkOwner::recover(system, store, durable).unwrap();
    recovered.cleanup().unwrap();
    assert!(recovered.system_mut().values.is_empty());
}

#[test]
fn windows_initial_route_chain_stops_before_failed_checkpoint_and_retries() {
    let routes: Vec<_> = (1..=5)
        .map(|i| NetworkValue::Route(windows_route(&format!("192.0.2.{i}/32"))))
        .collect();
    for at in 2..=7 {
        for lost_ack in [false, true] {
            let disk = Journal {
                reject_at: (!lost_ack).then_some(at),
                lose_ack_at: lost_ack.then_some(at),
                ..Default::default()
            };
            let mut owner = NetworkOwner::fresh(System::default(), disk);
            assert!(owner.select(Slot::A, routes.clone()).is_err());
            let (system, disk) = owner.into_parts();
            let saved = disk.saved.clone().unwrap();
            let mut recovered = NetworkOwner::recover(system, disk, saved).unwrap();
            recovered.cleanup().unwrap();
            assert!(recovered.system_mut().values.is_empty());
            let (sys, store) = recovered.into_parts();
            let mut next = NetworkOwner::fresh(sys, store);
            next.select(Slot::A, routes.clone()).unwrap();
            next.cleanup().unwrap();
            assert!(next.system_mut().values.is_empty());
        }
    }
}

#[test]
fn windows_interrupted_chain_only_reclaims_confirmed_rows() {
    let routes: Vec<_> = (1..=4)
        .map(|i| NetworkValue::Route(windows_route(&format!("192.0.2.{i}/32"))))
        .collect();
    let mut owner = NetworkOwner::fresh(
        System {
            // A foreign writer installs a future row as the owner loses its
            // acknowledgement for the third native mutation.
            halt_after_write: Some((3, routes[3].clone())),
            ..Default::default()
        },
        Journal::default(),
    );
    assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        owner.select(Slot::A, routes.clone()).unwrap();
    }))
    .is_err());
    let (system, disk) = owner.into_parts();
    assert_eq!(system.writes, 3);
    let mut recovered =
        NetworkOwner::recover(system, Journal::default(), disk.saved.unwrap()).unwrap();
    assert!(recovered.cleanup().is_err());
    for (i, r) in routes.iter().enumerate() {
        assert_eq!(
            recovered.system_mut().read(&r.key()).unwrap().as_ref(),
            (i >= 2).then_some(r)
        );
    }
}
