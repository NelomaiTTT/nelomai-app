//! Selected one-TUN worker ownership. IPC DATA never replaces original handles.
use super::{
    killswitch::{self, Images, Link},
    member_carrier_payload::native::WorkerSource,
    member_files::{MemberFiles, PrivateFile, SessionFileIo},
    member_session::{NativeSessionFiles, SessionFiles, WindowsSessionStore},
    member_worker_guard::Guard,
};
use crate::{
    kill_switch_diagnostics::{self as diagnostics, Cause, Operation, Outcome, Stage},
    member_dns,
    member_owner::{InterfaceProof, ProcessProof},
    member_pair::{DnsRecord, MemberParameters},
    member_worker_guard::Model,
    member_worker_stop::pending_stop,
};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use nelomai_client_tunnel::{
    redundancy::{
        control::PairControl,
        driver::{NativePair, RouteRefreshError, SessionStore},
        evidence::NativeHealthSample,
        network::{
            NetworkJournal, NetworkJournalStore, NetworkJournalTooLarge, NetworkOwner,
            NetworkSystem, NetworkValue, ResourceKey, RouteScope, RouteValue, WindowsRouteNotRead,
        },
        protocol::Member,
        session::{SessionPhase, SessionSnapshot},
        windows_start::StartCancellation,
        ProbeDatagram, SessionScope, Slot,
    },
    DesktopTunnelOptions, TunnelMetrics,
};
use nelomai_contracts::{
    dispatcher::{EngineIdentity, MutationGuard},
    RedundantHealthProbe,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    cell::{Cell, RefCell},
    io::{self, BufRead, BufReader, Write},
    net::{IpAddr, SocketAddr},
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    os::windows::process::CommandExt,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    rc::Rc,
    sync::{mpsc, Arc},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use windows_sys::Win32::{
    Foundation::{
        GetHandleInformation, ERROR_FILE_NOT_FOUND, ERROR_NOT_FOUND, FILETIME, HANDLE_FLAG_INHERIT,
        WAIT_OBJECT_0, WAIT_TIMEOUT,
    },
    NetworkManagement::IpHelper::*,
    Networking::WinSock::*,
    System::{JobObjects::*, Threading::*},
};
use zeroize::{Zeroize, Zeroizing};

const FRAME: usize = 65536;
const STOP: Duration = Duration::from_secs(7);
// A delayed service log must not delay route publication or the Stop receipt.
// Keep timings separate from the Kill Switch queue so they cannot evict facts.
fn record_worker_timing(stage: &'static str, message: String) {
    use std::sync::OnceLock;
    type Timing = (&'static str, String, u64);
    static WRITER: OnceLock<Option<mpsc::SyncSender<Timing>>> = OnceLock::new();
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    if let Some(writer) = WRITER.get_or_init(|| {
        let (sender, receiver) = mpsc::sync_channel::<Timing>(8);
        std::thread::Builder::new()
            .name("nelomai-worker-timings".into())
            .spawn(move || {
                for (stage, message, timestamp) in receiver {
                    super::install::record_service_message_at(stage, &message, timestamp);
                }
            })
            .ok()?;
        Some(sender)
    }) {
        let _ = writer.try_send((stage, message, timestamp));
    }
}

fn failed() -> io::Error {
    io::Error::other("worker_ownership_conflict")
}
fn checked<T>(value: Result<T, impl std::fmt::Debug>) -> io::Result<T> {
    value.map_err(|_| failed())
}
fn slot_index(slot: Slot) -> usize {
    match slot {
        Slot::A => 0,
        Slot::B => 1,
    }
}
fn guid_text(bytes: [u8; 16]) -> String {
    let s = bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    format!(
        "{{{}-{}-{}-{}-{}}}",
        &s[..8],
        &s[8..12],
        &s[12..16],
        &s[16..20],
        &s[20..]
    )
}
fn identity_value(p: InterfaceProof) -> Value {
    json!({"guid":guid_text(p.guid),"luid":p.luid,"index":p.index})
}
fn worker_interface_name(scope: &SessionScope) -> io::Result<String> {
    Ok(format!(
        "NeloWorker-{}",
        scope.session_id.get(..8).ok_or_else(failed)?
    ))
}

fn verify_device_absent(scope: &SessionScope, requested: [u8; 16]) -> io::Result<()> {
    super::member_carrier_provider::native::inspect_worker_absent(
        requested,
        &worker_interface_name(scope)?,
    )
    .map_err(|error| io::Error::other(format!("worker_PnP_absence:{error:?}")))
}

fn interface_dns_status(p: InterfaceProof) -> u32 {
    #[cfg(test)]
    if let Some(code) = cold_dns_tests::next_status() {
        return code;
    }
    let mut settings = DNS_INTERFACE_SETTINGS {
        Version: DNS_INTERFACE_SETTINGS_VERSION1,
        ..Default::default()
    };
    let code = unsafe {
        GetInterfaceDnsSettings(
            windows_sys::core::GUID::from_u128(u128::from_be_bytes(p.guid)),
            &mut settings,
        )
    };
    if code == 0 {
        unsafe { FreeInterfaceDnsSettings(&mut settings) };
    }
    code
}

// An absent DNS settings file alone says nothing about the owning interface.
fn confirm_missing_dns_file(
    mut verify_absent: impl FnMut() -> io::Result<()>,
    read_status: impl FnOnce() -> u32,
) -> io::Result<()> {
    verify_absent()?;
    if read_status() != ERROR_FILE_NOT_FOUND {
        return Err(failed());
    }
    verify_absent()
}

#[test]
fn missing_dns_file_requires_stable_status_and_two_adapter_absence_observations() {
    for status in [ERROR_FILE_NOT_FOUND, ERROR_NOT_FOUND, 0, 5] {
        for unavailable in [None, Some(1), Some(2)] {
            let mut count = 0;
            let proof = confirm_missing_dns_file(
                || {
                    count += 1;
                    if unavailable == Some(count) {
                        Err(failed())
                    } else {
                        Ok(())
                    }
                },
                || status,
            );
            assert_eq!(
                proof.is_ok(),
                status == ERROR_FILE_NOT_FOUND && unavailable.is_none()
            );
        }
    }
}

#[cfg(test)]
mod cold_dns_tests {
    use super::*;
    use std::collections::VecDeque;

    thread_local! {
        static DNS_STATUS: RefCell<VecDeque<u32>> = const { RefCell::new(VecDeque::new()) };
    }

    pub(super) fn next_status() -> Option<u32> {
        DNS_STATUS.with(|statuses| statuses.borrow_mut().pop_front())
    }

    #[test]
    #[ignore = "requires elevated Windows and a private signed worker runtime fixture"]
    fn cold_dns_absence_must_still_hold_during_journal_save() {
        use super::super::member_carrier_factory_test_os::Fixture;
        let fixture = Fixture::new_worker_modules().unwrap();
        let root = fixture.original_root();
        let owner = Arc::new(MutationGuard::at(&root.join("engine-owner.lock")).unwrap());
        let source = WorkerSource::new(root, owner.clone(), None).unwrap();
        let scope = SessionScope {
            runtime: source.identity().slot,
            runtime_generation: 2,
            session_id: "7ed05cab-0000-4000-8000-000000001d30".into(),
            connection_generation: 1,
        };
        let files = NativeSessionFiles::new(
            MemberFiles::new().unwrap(),
            source.identity().clone(),
            super::super::member_boot::boot_id().unwrap(),
        )
        .unwrap();
        let (control, _store) = prepare(root, owner, files, scope.clone()).unwrap();
        let journal = &control.journal;
        let p = InterfaceProof {
            guid: journal.borrow().current.requested_guid,
            luid: (53 << 48) | (0xff_fffe << 24),
            index: u32::MAX - 1,
        };
        let exited = || {
            let mut child = Command::new("cmd.exe")
                .args(["/D", "/C", "exit 0"])
                .spawn()
                .unwrap();
            assert!(child.wait().unwrap().success());
            process_proof(&child).unwrap()
        };
        let creator = exited();
        let worker = exited();
        let baseline = member_dns::Snapshot {
            interface: member_dns::OwnedInterface {
                scope,
                guid: p.guid,
                luid: p.luid,
                index: p.index,
            },
            settings: member_dns::Settings {
                version: 1,
                flags: 0,
                domain: None,
                name_server: None,
                search_list: None,
                registration_enabled: 0,
                register_adapter_name: 0,
                enable_llmnr: 0,
                query_adapter_name: 0,
                profile_name_server: None,
            },
        };
        let dns = DnsRecord {
            current: baseline
                .with_servers(&["192.0.2.53".parse().unwrap()])
                .unwrap(),
            baseline,
            pending: None,
        };
        let mut private = MemberFiles::new().unwrap();
        let mut read = || {
            private
                .transaction(|f| f.read(PrivateFile::Worker))
                .unwrap()
                .unwrap()
        };
        for (missing, reads_before_save) in [(ERROR_FILE_NOT_FOUND, 4), (ERROR_NOT_FOUND, 2)] {
            journal
                .borrow_mut()
                .save(|r| {
                    r.closing = true;
                    r.creator = Some(creator);
                    r.process = Some(worker);
                    r.interface = Some(p);
                    r.dns = Some(dns.clone());
                })
                .unwrap();
            journal.borrow_mut().cold = true;
            let retained = read();
            // Initial cold verification and restore both observe absence. DNS
            // reappears at the mandatory cold preflight inside the actual save.
            DNS_STATUS.with(|codes| {
                *codes.borrow_mut() = std::iter::repeat_n(missing, reads_before_save)
                    .chain([0])
                    .collect();
            });
            let result = Control::restore_dns(journal.clone(), None);
            assert!(DNS_STATUS.with(|codes| codes.borrow().is_empty()));
            assert!(
                result.is_err(),
                "cold save discarded DNS after observing success (initial status {missing})"
            );
            assert_eq!(
                read(),
                retained,
                "CAS changed protected Worker after DNS reappeared"
            );
            assert!(journal.borrow().current.dns.is_some());
            DNS_STATUS
                .with(|codes| *codes.borrow_mut() = std::iter::repeat_n(missing, 8).collect());
            Control::restore_dns(journal.clone(), None).expect("stable absence permits retry");
            assert!(journal.borrow().current.dns.is_none());
            let persisted: Record = serde_json::from_slice(&read()).unwrap();
            assert!(persisted.dns.is_none());
            Control::restore_dns(journal.clone(), None).expect("idempotent DNS retirement");
            DNS_STATUS.with(|codes| codes.borrow_mut().clear());
        }
    }
}

pub(crate) fn absent(requested: [u8; 16], original: Option<InterfaceProof>) -> io::Result<bool> {
    let rows = super::member_carrier_provider::native::table().map_err(|_| failed())?;
    let mut present = false;
    for row in rows {
        if row.identity.guid == requested {
            if original.is_some_and(|p| {
                (row.identity.guid, row.identity.luid, row.identity.index)
                    != (p.guid, p.luid, p.index)
            }) {
                return Err(failed());
            }
            present = true;
        } else if original
            .is_some_and(|p| row.identity.index == p.index || row.identity.luid == p.luid)
        {
            return Err(failed());
        }
    }
    Ok(!present)
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AddressIntent {
    pub(crate) source: [u8; 4],
    attempted: bool,
    acknowledged: bool,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Record {
    pub(crate) version: u32,
    pub(crate) runtime: EngineIdentity,
    pub(crate) boot: [u8; 16],
    pub(crate) scope: SessionScope,
    pub(crate) requested_guid: [u8; 16],
    pub(crate) process: Option<ProcessProof>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    start_rejected_before_adapter: Option<ProcessProof>,
    pub(crate) interface: Option<InterfaceProof>,
    pub(crate) closing: bool,
    pub(crate) stopped: bool,
    pub(crate) guard: Model,
    pub(crate) guard_pending: Option<crate::member_worker_guard::Plan>,
    pub(crate) network: NetworkJournal,
    pub(crate) dns: Option<DnsRecord>,
    pub(crate) address: Option<AddressIntent>,
    #[serde(default)]
    pub(crate) creator: Option<ProcessProof>,
    #[serde(default)]
    pub(crate) physical: Vec<super::member_session::PhysicalLease>,
}
impl Record {
    fn confirm_missing_dns_file(&self, p: InterfaceProof) -> io::Result<()> {
        if self.interface != Some(p) || p.guid != self.requested_guid {
            return Err(failed());
        }
        confirm_missing_dns_file(
            || {
                if !absent(p.guid, Some(p))? {
                    return Err(failed());
                }
                verify_device_absent(&self.scope, p.guid)
            },
            || interface_dns_status(p),
        )
    }
    /// Earlier cold recovery ran route cleanup even after a pre-adapter
    /// rejection. Only its empty intermediate checkpoint is recoverable here.
    pub(crate) fn clear_empty_rejection_checkpoint(&mut self) -> bool {
        self.closing
            && !self.stopped
            && self.start_rejected_before_adapter.is_some()
            && self.network.clear_empty_stop_checkpoint()
    }
    /// The original worker explicitly rejected its first Start before calling
    /// the adapter SDK. This receipt grants only retirement of an empty scope.
    pub(crate) fn rejected_before_adapter(&self) -> io::Result<bool> {
        let Some(process) = self.start_rejected_before_adapter else {
            return Ok(false);
        };
        if self.version != 2
            || !self.closing
            || self
                .creator
                .is_none_or(|creator| creator.pid == 0 || creator.creation_time == 0)
            || process.pid == 0
            || process.creation_time == 0
            || self.process != Some(process)
            || self.interface.is_some()
            || self.guard != Model::empty(self.scope.clone())
            || self.guard_pending.is_some()
            || !self.physical.is_empty()
            || !self.network.read_view()?.is_empty()
            || self.dns.is_some()
            || self.address.is_some()
        {
            return Err(failed());
        }
        Ok(true)
    }
    pub(crate) fn verify_device_absent(&self) -> io::Result<()> {
        if self.rejected_before_adapter()? {
            return Ok(());
        }
        verify_device_absent(&self.scope, self.requested_guid)
    }
}
pub(crate) struct Journal {
    pub(crate) private: MemberFiles,
    pub(crate) owner: Arc<MutationGuard>,
    pub(crate) root: PathBuf,
    pub(crate) current: Record,
    pub(crate) expected: Option<Vec<u8>>,
    // First, cold publication only. These bytes are a cleanup CAS predecessor,
    // never confirmed state or permission to spawn/Start.
    pub(crate) initial_attempt: Option<Vec<u8>>,
    // Unconfirmed cold Closing bytes have only retry/cleanup authority.
    pub(crate) closing_attempt: Option<Vec<u8>>,
    pub(crate) retain_write_attempt: bool,
    pub(crate) write_attempt: Option<(Record, Vec<u8>)>,
    pub(crate) source: Rc<WorkerSource>,
    pub(crate) cold: bool,
    pub(crate) retirement: Option<(
        super::member_session::OriginalSessionFilesIdentity,
        super::member_session::ProtectedRecoveryRecords,
    )>,
    pub(crate) cleanup_busy: bool,
    pub(crate) retirement_attempted: bool,
    pub(crate) retirement_failed: bool,
    pub(crate) retirement_verified: bool,
    pub(crate) retirement_ack: Option<Rc<super::member_session::ColdRetirementAck>>,
    pub(crate) retained: Option<(Rc<Original>, Rc<RefCell<Guard>>)>,
}
impl Journal {
    pub(crate) fn save(&mut self, change: impl FnOnce(&mut Record)) -> io::Result<()> {
        self.save_with_receipt(self.retain_write_attempt, change)
    }
    fn save_with_receipt(
        &mut self,
        retain_attempt: bool,
        change: impl FnOnce(&mut Record),
    ) -> io::Result<()> {
        if self.cold {
            self.verify()?;
        }
        self.publish_with_receipt(retain_attempt, change)
    }
    fn clear_absent_dns(&mut self) -> io::Result<()> {
        // Consume the DNS and interface observations from the cold preflight that
        // authorizes this CAS. An available DNS configuration still needs restoration.
        if self.cold {
            self.verify_observing_routes(true, &mut |_| {})?;
        }
        self.publish_with_receipt(self.retain_write_attempt, |record| record.dns = None)
    }
    fn publish_with_receipt(
        &mut self,
        retain_attempt: bool,
        change: impl FnOnce(&mut Record),
    ) -> io::Result<()> {
        if self.initial_attempt.is_some()
            || self.closing_attempt.is_some()
            || self.write_attempt.is_some()
        {
            return Err(failed());
        }
        self.owner.verify_at(&self.root.join("engine-owner.lock"))?;
        let mut next = self.current.clone();
        change(&mut next);
        let bytes = serde_json::to_vec(&next).map_err(|_| failed())?;
        if bytes.len() > PrivateFile::Worker.limit() {
            return Err(io::Error::other(NetworkJournalTooLarge));
        }
        if retain_attempt {
            self.write_attempt = Some((next.clone(), bytes.clone()));
        }
        #[cfg(test)]
        if self.current.interface.is_none()
            && next.interface.is_some()
            && super::member_worker_factory_native_tests::take_stop_fault(
                super::member_worker_factory_native_tests::StopFault::StartInterfaceBeforePublish,
            )
        {
            return Err(failed());
        }
        self.private.transaction(|files| {
            files.compare_exchange(PrivateFile::Worker, self.expected.as_deref(), &bytes)?;
            if files.read(PrivateFile::Worker)?.as_deref() != Some(bytes.as_slice()) {
                return Err(failed());
            }
            Ok(())
        })?;
        #[cfg(test)]
        if super::member_worker_factory_native_tests::STOP_FAULT.with(|fault| {
            use super::member_worker_factory_native_tests::StopFault;
            let lost = match fault.get() {
                Some(StopFault::CandidateJournalAck) => self.retain_write_attempt && !next.closing,
                Some(StopFault::ClosingWorkerJournalAck) => next.closing && !self.current.closing,
                Some(StopFault::TerminalWorkerJournalAck) => next.stopped && !self.current.stopped,
                Some(StopFault::StartInterfacePublishAck) => {
                    self.current.interface.is_none() && next.interface.is_some()
                }
                _ => false,
            };
            if lost {
                fault.set(None);
            }
            lost
        }) {
            return Err(failed());
        }
        self.write_attempt = None;
        self.current = next;
        self.expected = Some(bytes);
        if self.cold {
            self.verify()?;
        }
        Ok(())
    }
    fn reconcile_write_for_stop(&mut self) -> io::Result<()> {
        let Some((_, attempted)) = self.write_attempt.as_ref() else {
            return Ok(());
        };
        self.owner.verify_at(&self.root.join("engine-owner.lock"))?;
        let observed = self
            .private
            .transaction(|files| files.read(PrivateFile::Worker))?;
        if observed.as_deref() == Some(attempted.as_slice()) {
            let (record, bytes) = self.write_attempt.take().ok_or_else(failed)?;
            // The attempted checkpoint can serve as the next cleanup CAS
            // predecessor. Native receipts stay with their original owners.
            self.current = record;
            self.expected = Some(bytes);
        } else if observed != self.expected {
            return Err(failed());
        }
        self.write_attempt = None;
        Ok(())
    }

    /// Current cleanup target, never an adopted live interface. A historical
    /// numeric index can be reused by Windows; stable GUID/LUID/name and the
    /// exact terminal Wintun provider must independently agree on a new index.
    pub(crate) fn cold_interface(&self) -> io::Result<Option<InterfaceProof>> {
        let Some(old) = self.current.interface else {
            return Ok(None);
        };
        if !self.cold || self.retained.is_some() {
            return Ok(Some(old));
        }
        use super::member_carrier_provider as provider;
        let name = format!(
            "NeloWorker-{}",
            self.current.scope.session_id.get(..8).ok_or_else(failed)?
        );
        let recorded = provider::Expected {
            guid: old.guid,
            luid: old.luid,
            index: old.index,
            name: name.clone(),
            description: "WireGuard Tunnel".into(),
            if_type: 53,
            tunnel_type: 0,
        };
        checked(provider::validate_expected(&recorded))?;
        let rows = checked(provider::native::table())?;
        let matching: Vec<_> = rows
            .iter()
            .filter(|r| {
                r.identity.guid == old.guid
                    || r.identity.luid == old.luid
                    || r.identity.name.eq_ignore_ascii_case(&name)
            })
            .collect();
        let Some(row) = matching.first() else {
            return Ok(None);
        };
        if matching.len() != 1 {
            return Err(failed());
        }
        let current = &row.identity;
        if (
            current.guid,
            current.luid,
            current.name.as_str(),
            current.if_type,
            current.tunnel_type,
        ) != (old.guid, old.luid, name.as_str(), 53, 0)
            || !crate::member_interface_description::matches_requested(
                "WireGuard Tunnel",
                &current.description,
            )
        {
            return Err(failed());
        }
        let p = InterfaceProof {
            guid: current.guid,
            luid: current.luid,
            index: current.index,
        };
        if p == old {
            return Ok(Some(p));
        }
        let mut seen = checked(provider::native::interfaces(current))?;
        checked(provider::validate_interfaces(current, &seen))?;
        seen.devices = checked(provider::native::worker_devices(&provider::AbsenceTarget {
            guid: old.guid,
            name,
        }))?;
        if seen.devices.is_empty() {
            // A previous process may have completed DIF_REMOVE but lost the
            // MIB-rundown ACK. No device/DNS write is authorized in this state;
            // only the already recorded empty intents and bounded rundown.
            if self.current.dns.is_some() || self.current.address.is_some() {
                return Err(failed());
            }
            checked(provider::validate_retired_reindex(&recorded, &seen))?;
        } else {
            checked(provider::validate_phantom_reindex(&recorded, &seen))?;
        }
        let after = checked(provider::native::interfaces(current))?;
        checked(provider::validate_interfaces(current, &after))?;
        Ok(Some(p))
    }
    fn cold_routes_absence_only(&self) -> io::Result<bool> {
        Ok(self.current.version == 1
            || self.current.creator.is_none()
            || self.current.process.is_none()
            || self.current.boot != super::member_boot::boot_id()?
            || self.current.runtime != *self.source.identity()
            || self.cold_interface()? != self.current.interface)
    }
    pub(crate) fn verify(&mut self) -> io::Result<()> {
        self.verify_observing_routes(false, &mut |_| {}).map(|_| ())
    }
    fn verify_observing_routes(
        &mut self,
        clearing_absent_dns: bool,
        observed: &mut dyn FnMut(&RouteValue),
    ) -> io::Result<bool> {
        if self.initial_attempt.is_some()
            || self.closing_attempt.is_some()
            || self.write_attempt.is_some()
        {
            return Err(failed());
        }
        let mut routes_absence_only = false;
        if self.cold {
            checked(self.source.verify())?;
            let mut hash = Sha256::new();
            hash.update(b"nelomai-worker-tun/v1\0");
            hash.update(serde_json::to_vec(&self.current.scope).map_err(|_| failed())?);
            let mut requested: [u8; 16] = hash.finalize()[..16].try_into().map_err(|_| failed())?;
            requested[6] = (requested[6] & 15) | 64;
            requested[8] = (requested[8] & 63) | 128;
            if requested != self.current.requested_guid {
                return Err(failed());
            }
            let changed_boot = self.current.boot != super::member_boot::boot_id()?;
            let absence_only = changed_boot
                || self.current.version == 1
                || self.current.creator.is_none()
                || self.current.process.is_none()
                || self.current.runtime != *self.source.identity();
            if !self.current.scope.validate()
                || self.current.scope.runtime != self.current.runtime.slot
                || !matches!(self.current.version, 1 | 2)
            {
                return Err(failed());
            }
            if self.current.scope.runtime != self.source.identity().slot {
                return Err(failed());
            }
            if let Some((original, guard)) = &self.retained {
                if !Rc::ptr_eq(&original.source, &self.source)
                    || original.requested != self.current.requested_guid
                    || original.interface.get() != self.current.interface
                    || guard.borrow().current.scope != self.current.scope
                {
                    return Err(failed());
                }
                original.verify_process_exit()?;
                checked(guard.borrow().verify_terminal(true))?;
            } else if !changed_boot {
                for process in self
                    .current
                    .creator
                    .iter()
                    .chain(self.current.process.iter())
                {
                    if process.pid == 0 || process.creation_time == 0 {
                        return Err(failed());
                    }
                    super::member_carrier_recovery::native::absent_process(*process)?;
                }
            }
            let cleanup_interface = if self.retained.is_none() {
                self.cold_interface()?
            } else {
                self.current.interface
            };
            let gone = self.current.rejected_before_adapter()?
                || absent(self.current.requested_guid, cleanup_interface)?;
            // Reindexed/retired mappings never authorize deleting historical
            // route indices, including old physical routes after a restart.
            routes_absence_only = absence_only || cleanup_interface != self.current.interface;
            if (self.retirement_verified || absence_only) && !gone {
                return Err(failed());
            }
            if let Some(interface) = self.current.interface {
                if interface.guid != self.current.requested_guid
                    || interface.index == 0
                    || interface.luid == 0
                {
                    return Err(failed());
                }
            }
            for model in std::iter::once(&self.current.guard).chain(
                self.current
                    .guard_pending
                    .iter()
                    .flat_map(|plan| [&plan.expected, &plan.withdrawn, &plan.base, &plan.desired]),
            ) {
                if model.scope != self.current.scope
                    || model
                        .interface
                        .is_some_and(|p| Some(p) != self.current.interface)
                {
                    return Err(failed());
                }
                checked(model.snapshot())?;
            }
            if self.current.physical.len() > crate::member_plan::MAX_ROUTES {
                return Err(failed());
            }
            let network = self.current.network.read_view()?;
            for value in network
                .current()
                .chain(network.pending().into_iter().flatten())
            {
                if let NetworkValue::Route(route) = value {
                    if self
                        .current
                        .interface
                        .is_some_and(|p| p.index == route.interface)
                        || routes_absence_only
                    {
                        use crate::member_routes::RowIo;
                        let rows = super::member_routes::NativeRowIo
                            .read(route.destination, route.interface);
                        if !rows.as_ref().is_err_and(|error| {
                            error
                                .get_ref()
                                .is_some_and(|e| e.is::<WindowsRouteNotRead>())
                        }) {
                            observed(route);
                        }
                        if !rows?.is_empty() {
                            return Err(failed());
                        }
                    }
                }
            }
            if let Some(p) = self.current.interface {
                if let Some(address) = &self.current.address {
                    let code =
                        unsafe { GetUnicastIpAddressEntry(&mut address_row(p, address.source)) };
                    #[cfg(test)]
                    eprintln!("worker cold address absence status={code}");
                    if code != windows_sys::Win32::Foundation::ERROR_NOT_FOUND {
                        return Err(failed());
                    }
                }
                if let Some(saved) = &self.current.dns {
                    if clearing_absent_dns && (!gone || cleanup_interface.is_some()) {
                        return Err(failed());
                    }
                    for snapshot in [&saved.baseline, &saved.current]
                        .into_iter()
                        .chain(saved.pending.iter())
                    {
                        if snapshot.interface.scope != self.current.scope
                            || (
                                snapshot.interface.guid,
                                snapshot.interface.luid,
                                snapshot.interface.index,
                            ) != (p.guid, p.luid, p.index)
                        {
                            return Err(failed());
                        }
                    }
                    let code = interface_dns_status(p);
                    #[cfg(test)]
                    eprintln!("worker cold DNS absence status={code}");
                    // A proven same-boot owner may restore its exact retained
                    // DNS intent before WFP cleanup. Success means DNS exists,
                    // never absence; unknown owners remain absence-only.
                    match code {
                        ERROR_NOT_FOUND => (),
                        0 if !clearing_absent_dns && !absence_only && !self.retirement_verified => {
                        }
                        ERROR_FILE_NOT_FOUND => self.current.confirm_missing_dns_file(p)?,
                        _ => return Err(failed()),
                    }
                }
            } else if self.current.address.is_some() || self.current.dns.is_some() {
                return Err(failed());
            }
        }
        self.owner.verify_at(&self.root.join("engine-owner.lock"))?;
        self.private.transaction(|files| {
            if files.read(PrivateFile::Worker)?.as_deref() != self.expected.as_deref() {
                return Err(failed());
            }
            Ok(())
        })?;
        Ok(routes_absence_only)
    }
}
// These issuers are NEW cleanup authority rooted in the current signed entry,
// same exclusive lease and exact protected bytes. No old native ACK is imported.
unsafe impl super::member_carrier_guard::ColdStaticAuthorization for RefCell<Journal> {
    fn with_cleanup_authority<T>(
        &self,
        scope: &SessionScope,
        read: impl FnOnce(
            &super::member_carrier_guard::ColdGuardPolicies,
        ) -> crate::member_carrier_guard::Result<T>,
    ) -> crate::member_carrier_guard::Result<T> {
        let policies = {
            let mut journal = self
                .try_borrow_mut()
                .map_err(|_| crate::member_carrier_guard::GuardError::Conflict)?;
            if journal.cleanup_busy || journal.retirement_failed {
                journal.retirement_failed = true;
                return Err(crate::member_carrier_guard::GuardError::Conflict);
            }
            // The latch is cleared only after positive postflight. Error and
            // unwind revoke this issuer; a nested callback can mark failure
            // because no Journal borrow is held across the callback.
            journal.cleanup_busy = true;
            journal
                .verify()
                .map_err(|_| crate::member_carrier_guard::GuardError::Conflict)?;
            let network = journal
                .current
                .network
                .read_view()
                .map_err(|_| crate::member_carrier_guard::GuardError::Conflict)?;
            if !journal.cold
                || journal.current.dns.is_some()
                || journal.current.address.is_some()
                || &journal.current.scope != scope
                || !network.is_empty()
            {
                return Err(crate::member_carrier_guard::GuardError::Conflict);
            }
            super::member_carrier_guard::ColdGuardPolicies {
                current: None,
                pending: None,
                worker: Some((
                    journal.current.guard.clone(),
                    journal.current.guard_pending.clone(),
                )),
                protected_record: journal
                    .expected
                    .clone()
                    .ok_or(crate::member_carrier_guard::GuardError::Conflict)?,
            }
        };
        let output = read(&policies)?;
        let mut journal = self
            .try_borrow_mut()
            .map_err(|_| crate::member_carrier_guard::GuardError::Conflict)?;
        if !journal.cleanup_busy
            || journal.retirement_failed
            || journal.expected.as_ref() != Some(&policies.protected_record)
            || policies.worker.as_ref()
                != Some(&(
                    journal.current.guard.clone(),
                    journal.current.guard_pending.clone(),
                ))
        {
            return Err(crate::member_carrier_guard::GuardError::Conflict);
        }
        journal
            .verify()
            .map_err(|_| crate::member_carrier_guard::GuardError::Conflict)?;
        journal.cleanup_busy = false;
        Ok(output)
    }
}
unsafe impl super::member_session::OriginalColdNativeEmptyProof for RefCell<Journal> {
    fn begin_retirement(
        &self,
        origin: &super::member_session::OriginalSessionFilesIdentity,
        expected: &super::member_session::ProtectedRecoveryRecords,
    ) -> io::Result<()> {
        let mut journal = self.try_borrow_mut().map_err(|_| failed())?;
        if journal.retirement_attempted
            || journal.retirement_failed
            || !journal.retirement_verified
            || journal
                .retirement
                .as_ref()
                .is_none_or(|(registered, facts)| {
                    !registered.same_original(origin) || facts != expected
                })
            || expected.worker != journal.expected
        {
            return Err(failed());
        }
        journal.retirement_attempted = true;
        Ok(())
    }
    fn verify_retirement(
        &self,
        origin: &super::member_session::OriginalSessionFilesIdentity,
        expected: &super::member_session::ProtectedRecoveryRecords,
    ) -> io::Result<()> {
        let journal = self.try_borrow().map_err(|_| failed())?;
        if !journal.retirement_attempted
            || journal.retirement_failed
            || !journal.retirement_verified
            || journal
                .retirement
                .as_ref()
                .is_none_or(|(registered, facts)| {
                    !registered.same_original(origin) || facts != expected
                })
            || expected.worker != journal.expected
        {
            return Err(failed());
        }
        Ok(())
    }
    fn fail_retirement(&self) {
        if let Ok(mut journal) = self.try_borrow_mut() {
            journal.retirement_failed = true;
        }
    }
}
pub(crate) type SharedJournal = Rc<RefCell<Journal>>;

struct Rpc {
    send: mpsc::SyncSender<Zeroizing<Vec<u8>>>,
    receive: mpsc::Receiver<io::Result<Value>>,
    next: u64,
    session: u64,
    failed: bool,
}
impl Rpc {
    fn start(child: &mut Child, session: u64) -> io::Result<Self> {
        let mut input = child.stdin.take().ok_or_else(failed)?;
        let output = child.stdout.take().ok_or_else(failed)?;
        let (send, requests) = mpsc::sync_channel::<Zeroizing<Vec<u8>>>(1);
        let (responses, receive) = mpsc::sync_channel(1);
        std::thread::Builder::new()
            .name("nelomai-worker-pipe".into())
            .spawn(move || {
                let mut reader = BufReader::new(output);
                while let Ok(bytes) = requests.recv() {
                    let result = (|| {
                        input.write_all(&bytes)?;
                        input.flush()?;
                        let mut reply = Vec::new();
                        // fill_buf bounds allocation BEFORE copying an oversized
                        // child frame; no unbounded read_until on privileged input.
                        loop {
                            let part = reader.fill_buf()?;
                            if part.is_empty() {
                                return Err(failed());
                            }
                            let end = part
                                .iter()
                                .position(|b| *b == b'\n')
                                .map_or(part.len(), |n| n + 1);
                            if reply.len() + end > FRAME {
                                return Err(failed());
                            }
                            reply.extend_from_slice(&part[..end]);
                            reader.consume(end);
                            if reply.last() == Some(&b'\n') {
                                break;
                            }
                        }
                        serde_json::from_slice(&reply).map_err(|_| failed())
                    })();
                    let terminal = result.is_err();
                    if responses.send(result).is_err() || terminal {
                        break;
                    }
                }
            })?;
        Ok(Self {
            send,
            receive,
            next: 0,
            session,
            failed: false,
        })
    }
    fn call(&mut self, request: Value, budget: Duration) -> io::Result<Value> {
        self.call_with_dispatch(request, budget, || {})
    }

    fn call_with_dispatch(
        &mut self,
        mut request: Value,
        budget: Duration,
        on_dispatch: impl FnOnce(),
    ) -> io::Result<Value> {
        let first_start = self.next == 0 && request["op"].as_str() == Some("start");
        #[cfg(test)]
        let stop = request["op"].as_str() == Some("stop");
        if self.failed || budget.is_zero() {
            return Err(failed());
        }
        self.next = self.next.checked_add(1).ok_or_else(failed)?;
        request["id"] = self.next.into();
        request["session"] = self.session.into();
        request["deadline_ms"] = (budget.as_millis().min(u32::MAX as u128) as u32).into();
        let bytes = Zeroizing::new(serde_json::to_vec(&request).map_err(|_| failed())?);
        if let Some(Value::String(secret)) = request.get_mut("configuration") {
            secret.zeroize();
        }
        if bytes.len() + 1 > FRAME {
            return Err(failed());
        }
        let mut bytes = bytes;
        bytes.push(b'\n');
        self.failed = true;
        self.send.try_send(bytes).map_err(|_| failed())?;
        on_dispatch();
        let reply = self.receive.recv_timeout(budget).map_err(|_| failed())??;
        if reply["id"].as_u64() != Some(self.next)
            || reply["session"].as_u64() != Some(self.session)
            || reply["ok"].as_bool().is_none()
        {
            return Err(failed());
        }
        #[cfg(test)]
        if stop
            && super::member_worker_factory_native_tests::STOP_FAULT.with(|fault| {
                if fault.get()
                    == Some(super::member_worker_factory_native_tests::StopFault::StopReply)
                {
                    fault.set(None);
                    true
                } else {
                    false
                }
            })
        {
            return Err(failed());
        }
        // A valid command rejection leaves transport available for scoped Stop.
        self.failed = false;
        if reply["ok"].as_bool() != Some(true) {
            if rejected_before_adapter_reply(first_start, &reply) {
                return Err(io::Error::other(StartRejectedBeforeAdapter));
            }
            return Err(failed());
        }
        Ok(reply)
    }
}
#[derive(Debug, thiserror::Error)]
#[error("worker_start_rejected_before_adapter")]
struct StartRejectedBeforeAdapter;

fn rejected_before_adapter_reply(first_start: bool, reply: &Value) -> bool {
    // nativeOwner.start retains pending.GUID before its first SDK call.
    // A timeout also has a zero identity, but carries a different error.
    first_start
        && reply["ok"].as_bool() == Some(false)
        && reply["error"].as_str() == Some("start_failed")
        && reply["closed"].as_bool() == Some(false)
        && reply["identity"] == json!({"guid":"","luid":0,"index":0})
}

#[test]
fn only_an_explicit_first_start_rejection_before_the_sdk_has_no_adapter() {
    let reply = json!({"ok":false,"error":"start_failed","closed":false,
                       "identity":{"guid":"","luid":0,"index":0}});
    assert!(rejected_before_adapter_reply(true, &reply));
    assert!(!rejected_before_adapter_reply(false, &reply));
    for (pointer, replacement) in [
        ("/error", json!("start_timeout")),
        ("/error", json!("attach_failed")),
        ("/ok", json!(true)),
        ("/closed", json!(true)),
        (
            "/identity/guid",
            json!("{00112233-4455-6677-8899-aabbccddeeff}"),
        ),
        ("/identity/luid", json!(1)),
        ("/identity/index", json!(1)),
        ("/identity", json!({"guid":""})),
        ("/identity", Value::Null),
    ] {
        let mut changed = reply.clone();
        *changed.pointer_mut(pointer).unwrap() = replacement;
        assert!(!rejected_before_adapter_reply(true, &changed), "{pointer}");
    }
}

pub(crate) struct Original {
    source: Rc<WorkerSource>,
    child: RefCell<Option<Child>>,
    job: RefCell<Option<OwnedHandle>>,
    process: Cell<Option<ProcessProof>>,
    interface: Cell<Option<InterfaceProof>>,
    requested: [u8; 16],
    exit_ack: Cell<bool>,
    // Only the original successful native Stop reply supplies this receipt.
    // OS exit and exact absence remain separate cleanup completion evidence.
    close_ack: Cell<bool>,
    start_attempted: Cell<bool>,
    start_rejected_before_adapter: Cell<bool>,
    address_ack: Cell<bool>,
    // Hint only. Close must confirm absence again before changing cleanup order.
    recheck_interface_on_stop: Cell<bool>,
}
impl Original {
    fn verify_live(&self) -> io::Result<()> {
        self.verify_worker(false)
    }
    fn verify_worker(&self, require_link_up: bool) -> io::Result<()> {
        checked(self.source.verify())?;
        let child = self.child.try_borrow().map_err(|_| failed())?;
        let child = child.as_ref().ok_or_else(failed)?;
        match unsafe { WaitForSingleObject(child.as_raw_handle(), 0) } {
            WAIT_TIMEOUT => (),
            WAIT_OBJECT_0 => return Err(io::Error::other(crate::member_routes::WorkerExited)),
            _ => return Err(failed()),
        }
        if process_proof(child)? != self.process.get().ok_or_else(failed)? {
            return Err(failed());
        }
        let mut in_job = 0;
        let job = self.job.try_borrow().map_err(|_| failed())?;
        if unsafe {
            IsProcessInJob(
                child.as_raw_handle(),
                job.as_ref().ok_or_else(failed)?.as_raw_handle(),
                &mut in_job,
            )
        } == 0
            || in_job == 0
        {
            return Err(failed());
        }
        if let Some(p) = self.interface.get() {
            let mapping = crate::member_routes::verify_worker_mapping(
                p,
                super::member_physical::read_identity_sample,
                |luid| super::member_physical::read_identity_by_luid(luid, require_link_up),
            );
            if require_link_up {
                // A down row can disappear while Closing is published. An
                // identity-only cleanup read cannot clear this health hint.
                self.recheck_interface_on_stop.set(mapping.is_err());
                mapping.map_err(|error| {
                    crate::member_routes::worker_mapping_failure(error, || {
                        absent(self.requested, Some(p))
                    })
                })?;
            } else {
                mapping?;
            }
        } else if require_link_up {
            return Err(failed());
        }
        Ok(())
    }
    fn verify_process_exit(&self) -> io::Result<()> {
        self.verify_process_exit_mapping().map(|_| ())
    }

    /// Some records the exact MIB absence result after checking the original
    /// Child and its retained interface. None supplies no interface evidence.
    fn verify_process_exit_mapping(&self) -> io::Result<Option<bool>> {
        checked(self.source.verify())?;
        if let Some(child) = self.child.try_borrow().map_err(|_| failed())?.as_ref() {
            if !self.exit_ack.get()
                || unsafe { WaitForSingleObject(child.as_raw_handle(), 0) } != WAIT_OBJECT_0
            {
                return Err(failed());
            }
            if let Some(process) = self.process.get() {
                if process_proof(child)? != process {
                    return Err(failed());
                }
                let mut in_job = 0;
                let job = self.job.try_borrow().map_err(|_| failed())?;
                if unsafe {
                    IsProcessInJob(
                        child.as_raw_handle(),
                        job.as_ref().ok_or_else(failed)?.as_raw_handle(),
                        &mut in_job,
                    )
                } == 0
                    || in_job == 0
                {
                    return Err(failed());
                }
            } else if self.start_attempted.get() {
                return Err(failed());
            }
            if let Some(p) = self.interface.get() {
                // Our static filters can pin MIB rundown. This table check
                // rejects identifier reuse before exact filter retirement;
                // final completion still requires positive interface absence.
                return absent(self.requested, Some(p)).map(Some);
            }
        }
        Ok(None)
    }
    fn verify_exit(&self) -> io::Result<()> {
        self.verify_process_exit()?;
        if self.start_rejected_before_adapter.get() {
            if !self.exit_ack.get()
                || !self.start_attempted.get()
                || self.child.borrow().is_none()
                || self.process.get().is_none()
                || self.interface.get().is_some()
            {
                return Err(failed());
            }
            return Ok(());
        }
        if !absent(self.requested, self.interface.get())? {
            return Err(failed());
        }
        Ok(())
    }
    fn exited_interface(&self, journal: &mut Journal) -> io::Result<Option<InterfaceProof>> {
        let interface = self.interface.get().ok_or_else(failed)?;
        let process = self.process.get().ok_or_else(failed)?;
        journal.verify()?;
        let record = &journal.current;
        if journal.cold
            || !record.closing
            || record.stopped
            || !Rc::ptr_eq(&self.source, &journal.source)
            || record.process != Some(process)
            || record.interface != Some(interface)
            || record.requested_guid != self.requested
            || interface.guid != self.requested
        {
            return Err(failed());
        }
        let gone = self.verify_process_exit_mapping()?.ok_or_else(failed)?;
        Ok((!gone).then_some(interface))
    }
    fn spawn(&self, session: u64) -> io::Result<Rpc> {
        if self.child.borrow().is_some() {
            return Err(failed());
        }
        checked(self.source.verify())?;
        let job = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        if job.is_null() {
            return Err(io::Error::last_os_error());
        }
        let job = unsafe { OwnedHandle::from_raw_handle(job) };
        let mut flags = 0;
        if unsafe { GetHandleInformation(job.as_raw_handle(), &mut flags) } == 0
            || flags & HANDLE_FLAG_INHERIT != 0
        {
            return Err(failed());
        }
        let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if unsafe {
            SetInformationJobObject(
                job.as_raw_handle(),
                JobObjectExtendedLimitInformation,
                &limits as *const _ as _,
                std::mem::size_of_val(&limits) as u32,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        *self.job.borrow_mut() = Some(job);
        let child = Command::new(checked(self.source.path())?)
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        *self.child.borrow_mut() = Some(child); // retain BEFORE any fallible postflight
        let mut children = self.child.borrow_mut();
        let child = children.as_mut().ok_or_else(failed)?;
        let job = self.job.borrow();
        if unsafe {
            AssignProcessToJobObject(
                job.as_ref().ok_or_else(failed)?.as_raw_handle(),
                child.as_raw_handle(),
            )
        } == 0
        {
            let assignment_error = io::Error::last_os_error();
            // This original child is OUTSIDE the Job; Job close cannot stop it.
            // Retain the same handle even if kill/wait fails, for scoped cleanup.
            if child.try_wait()?.is_none() {
                child.kill()?;
            }
            if unsafe { WaitForSingleObject(child.as_raw_handle(), STOP.as_millis() as u32) }
                != WAIT_OBJECT_0
                || child.try_wait()?.is_none()
            {
                return Err(failed());
            }
            self.exit_ack.set(true);
            return Err(assignment_error);
        }
        self.process.set(Some(process_proof(child)?));
        let mut image = vec![0u16; 32768];
        let mut length = image.len() as u32;
        if unsafe {
            QueryFullProcessImageNameW(child.as_raw_handle(), 0, image.as_mut_ptr(), &mut length)
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let image = String::from_utf16(&image[..length as usize]).map_err(|_| failed())?;
        if std::fs::canonicalize(image)? != std::fs::canonicalize(checked(self.source.path())?)? {
            return Err(failed());
        }
        // No Start bytes may be sent before the original Job assignment ACK.
        Rpc::start(child, session)
    }
    fn wait_exit(&self, deadline: Instant) -> io::Result<()> {
        let mut children = self.child.borrow_mut();
        let Some(child) = children.as_mut() else {
            drop(children);
            return self.verify_process_exit();
        };
        let remaining = deadline
            .saturating_duration_since(Instant::now())
            .as_millis()
            .min(u32::MAX as u128) as u32;
        if unsafe { WaitForSingleObject(child.as_raw_handle(), remaining) } != WAIT_OBJECT_0
            || child.try_wait()?.is_none()
        {
            return Err(failed());
        }
        self.exit_ack.set(true);
        drop(children);
        self.verify_process_exit()
    }
    fn terminate(&self) -> io::Result<()> {
        let mut children = self.child.borrow_mut();
        if let Some(child) = children.as_mut() {
            if child.try_wait()?.is_none() {
                child.kill()?;
            }
        }
        Ok(())
    }
}
fn process_proof(child: &Child) -> io::Result<ProcessProof> {
    let (mut created, mut exit, mut kernel, mut user) = (
        FILETIME::default(),
        FILETIME::default(),
        FILETIME::default(),
        FILETIME::default(),
    );
    if unsafe {
        GetProcessTimes(
            child.as_raw_handle(),
            &mut created,
            &mut exit,
            &mut kernel,
            &mut user,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let creation_time =
        (u64::from(created.dwHighDateTime) << 32) | u64::from(created.dwLowDateTime);
    if creation_time == 0 || child.id() == 0 {
        return Err(failed());
    }
    Ok(ProcessProof {
        pid: child.id(),
        creation_time,
    })
}

pub(crate) struct Completion {
    original: Rc<Original>,
    guard: Option<Rc<RefCell<Guard>>>,
    journal: SharedJournal,
}
impl Completion {
    pub(crate) fn verify(&self, scope: &SessionScope) -> io::Result<()> {
        self.verify_storage(scope)?;
        self.journal.borrow_mut().verify()
    }
    pub(crate) fn verify_storage(&self, scope: &SessionScope) -> io::Result<()> {
        self.original.verify_exit()?;
        if let Some(guard) = &self.guard {
            checked(guard.borrow().verify_terminal(false))?;
        }
        let journal = self.journal.borrow();
        let record = &journal.current;
        let network = record.network.read_view()?;
        if &record.scope != scope
            || record.requested_guid != self.original.requested
            || record.start_rejected_before_adapter
                != self
                    .original
                    .process
                    .get()
                    .filter(|_| self.original.start_rejected_before_adapter.get())
            || !record.stopped
            || record.guard.interface.is_some()
            || record.guard_pending.is_some()
            || !network.is_empty()
            || record.dns.is_some()
            || record.address.is_some()
        {
            return Err(failed());
        }
        record.verify_device_absent()
    }
    pub(crate) fn bytes(&self) -> io::Result<Vec<u8>> {
        self.journal.borrow().expected.clone().ok_or_else(failed)
    }
}
pub(crate) fn terminal_identity(
    bytes: &[u8],
    cold: bool,
) -> io::Result<(SessionScope, EngineIdentity, [u8; 16])> {
    let record: Record = serde_json::from_slice(bytes).map_err(|_| failed())?;
    record.rejected_before_adapter()?;
    let mut hash = Sha256::new();
    hash.update(b"nelomai-worker-tun/v1\0");
    hash.update(serde_json::to_vec(&record.scope).map_err(|_| failed())?);
    let mut requested: [u8; 16] = hash.finalize()[..16].try_into().map_err(|_| failed())?;
    requested[6] = (requested[6] & 15) | 64;
    requested[8] = (requested[8] & 63) | 128;
    if requested != record.requested_guid {
        return Err(failed());
    }
    let network = record.network.read_view()?;
    if !matches!(record.version, 1 | 2)
        || !record.scope.validate()
        || record.runtime.slot != record.scope.runtime
        || (!cold
            && (!record.stopped
                || !record.closing
                || record.guard.interface.is_some()
                || record.guard_pending.is_some()
                || record
                    .guard
                    .snapshot()
                    .map_err(|_| failed())?
                    .sublayer
                    .is_some()))
        || !network.is_empty()
        || record.dns.is_some()
        || record.address.is_some()
    {
        return Err(failed());
    }
    Ok((record.scope, record.runtime, record.boot))
}
pub(crate) fn verify_terminal_record(bytes: &[u8]) -> io::Result<()> {
    terminal_identity(bytes, true)?;
    let record: Record = serde_json::from_slice(bytes).map_err(|_| failed())?;
    if !record.rejected_before_adapter()? && !absent(record.requested_guid, None)? {
        return Err(failed());
    }
    record.verify_device_absent()
}
pub(crate) struct Store {
    session: Rc<RefCell<Option<WindowsSessionStore<NativeSessionFiles>>>>,
    files: Rc<RefCell<NativeSessionFiles>>,
    completed: Rc<RefCell<Option<Rc<Completion>>>>,
    // Only the SAME store's positive terminal Session CAS ACK sets this.
    // Disk DATA can never create it, including after a lost publication ACK.
    terminal_session: Option<SessionSnapshot>,
}
impl SessionStore for Store {
    fn save(&mut self, snapshot: &SessionSnapshot) -> io::Result<()> {
        if snapshot.phase == SessionPhase::Stopped {
            let completion = self.completed.borrow().clone().ok_or_else(failed)?;
            completion.verify(&snapshot.scope)?;
            self.ensure_session(&snapshot.scope)?;
            if let Some(acknowledged) = &self.terminal_session {
                if acknowledged != snapshot {
                    return Err(failed());
                }
            } else {
                self.session
                    .borrow_mut()
                    .as_mut()
                    .ok_or_else(failed)?
                    .save(snapshot)?;
                self.terminal_session = Some(snapshot.clone());
            }
            self.files
                .borrow_mut()
                .complete_worker(&snapshot.scope, &completion, snapshot)
        } else {
            // Failed cold preparation may never have opened the Session store.
            // Cleanup still requires the exact active protected scope; this
            // exception cannot open a store for Starting/Running publication.
            if snapshot.phase == SessionPhase::Stopping {
                self.ensure_session(&snapshot.scope)?;
            }
            self.session
                .borrow_mut()
                .as_mut()
                .ok_or_else(failed)?
                .save(snapshot)
        }
    }
}
impl Store {
    fn ensure_session(&mut self, scope: &SessionScope) -> io::Result<()> {
        if self.session.borrow().is_none() {
            let (store, _) = WindowsSessionStore::open(
                self.files.borrow().clone(),
                scope.clone(),
                super::member_session::RecordKind::Session,
            )?;
            *self.session.borrow_mut() = Some(store);
        }
        Ok(())
    }
}
pub(crate) struct Control {
    scope: SessionScope,
    original: Rc<Original>,
    journal: SharedJournal,
    rpc: Rc<RefCell<Option<Rpc>>>,
    guard: Option<Rc<RefCell<Guard>>>,
    cold_guard: Option<Rc<super::member_carrier_guard::NativeColdStaticCleanup<RefCell<Journal>>>>,
    routes: Option<NetworkOwner<WorkerIdentity, RouteJournal>>,
    completed: Rc<RefCell<Option<Rc<Completion>>>>,
    members: [Option<(IpAddr, IpAddr)>; 2],
    ready: bool,
    fenced: bool,
    stopped: bool,
    files: Rc<RefCell<NativeSessionFiles>>,
    session: Rc<RefCell<Option<WindowsSessionStore<NativeSessionFiles>>>>,
    parameters: [Option<MemberParameters>; 2],
    probes: [Option<RedundantHealthProbe>; 2],
    generations: [Option<u64>; 2],
    bindings: [Option<crate::member_physical::PhysicalRoute>; 2],
    common_routes: Vec<RouteValue>,
    common_physical: Vec<crate::member_physical::PhysicalRoute>,
    physical: Rc<RefCell<Vec<crate::member_physical::PhysicalRoute>>>,
    options: Option<DesktopTunnelOptions>,
    dns_policy: Option<super::member_dns::DnsPolicyOwner>,
    killswitch: Option<Images>,
}
pub(crate) struct WorkerIdentity {
    pub(crate) original: Option<Rc<Original>>,
    pub(crate) journal: SharedJournal,
    pub(crate) physical: Rc<RefCell<Vec<crate::member_physical::PhysicalRoute>>>,
}

struct WorkerRoutePlan {
    values: Vec<NetworkValue>,
    physical: Vec<crate::member_physical::PhysicalRoute>,
    common_routes: Vec<RouteValue>,
    common_physical: Vec<crate::member_physical::PhysicalRoute>,
}

fn publish_worker_killswitch(
    include_link: bool,
    authorize: impl Fn() -> io::Result<()>,
    publish: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    if !include_link {
        return publish();
    }
    authorize()?;
    publish()?;
    // WFP can accept the stored LUID after the authenticated adapter is gone.
    authorize()
}

fn verify_worker_peer_reply(
    reply: &Value,
    identity: InterfaceProof,
    slot: usize,
    generation: u64,
    expected: SocketAddr,
) -> Result<(), Cause> {
    let adapter = &reply["identity"];
    let stats = &reply["slot_stats"][slot];
    let peer = &reply["peer_endpoint"];
    if reply["closed"].as_bool() != Some(false)
        || adapter["index"].as_u64() != Some(u64::from(identity.index))
        || adapter["luid"].as_u64() != Some(identity.luid)
        || !adapter["guid"]
            .as_str()
            .is_some_and(|guid| guid.eq_ignore_ascii_case(&guid_text(identity.guid)))
        || stats["closed"].as_bool() != Some(false)
        || stats["generation"].as_u64() != Some(generation)
        || peer["slot"].as_u64() != Some(slot as u64)
        || peer["generation"].as_u64() != Some(generation)
    {
        return Err(Cause::PeerSessionIdentityChanged);
    }
    if peer["socket"]
        .as_str()
        .and_then(|socket| socket.parse().ok())
        != Some(expected)
    {
        return Err(Cause::PeerEndpointMismatch);
    }
    Ok(())
}

fn verify_worker_peer_endpoints(
    original: &Original,
    journal: &SharedJournal,
    rpc: &RefCell<Option<Rpc>>,
    parameters: &[Option<MemberParameters>; 2],
    generations: [Option<u64>; 2],
    operation: Operation,
    stage: Stage,
) -> io::Result<()> {
    let peer_failure = |cause| {
        diagnostics::failure(operation, stage, cause);
        failed()
    };
    let authorize = || {
        diagnostics::io(operation, Stage::WorkerIdentity, original.verify_live())?;
        diagnostics::io(
            operation,
            Stage::WorkerIdentity,
            journal.borrow_mut().verify(),
        )
    };
    authorize()?;
    let identity = original
        .interface
        .get()
        .ok_or_else(|| peer_failure(Cause::PeerSessionIdentityChanged))?;
    if parameters.iter().all(Option::is_none) {
        return Err(peer_failure(Cause::PeerPolicyMissing));
    }
    for (slot, (parameters, generation)) in parameters.iter().zip(generations).enumerate() {
        let (parameters, generation) = match (parameters, generation) {
            (None, None) => continue,
            (Some(parameters), Some(generation)) if generation != 0 => (parameters, generation),
            _ => return Err(peer_failure(Cause::PeerSessionIdentityChanged)),
        };
        let reply = diagnostics::io(
            operation,
            stage,
            rpc.borrow_mut()
                .as_mut()
                .ok_or_else(|| peer_failure(Cause::PeerObservationUnavailable))?
                .call(
                    json!({
                        "op": "peer_endpoint",
                        "slot": slot,
                        "generation": generation,
                        "peer_key": STANDARD.encode(parameters.peer),
                    }),
                    Duration::from_secs(2),
                ),
        )?;
        verify_worker_peer_reply(
            &reply,
            identity,
            slot,
            generation,
            SocketAddr::new(parameters.endpoint, parameters.endpoint_port),
        )
        .map_err(peer_failure)?;
    }
    authorize()
}

fn verify_bound_path(
    routes: &mut Option<NetworkOwner<WorkerIdentity, RouteJournal>>,
    path: &crate::member_physical::PhysicalRoute,
    owned: &[crate::member_physical::InterfaceIdentity],
) -> io::Result<()> {
    crate::member_physical::verify_bound_path(routes.as_mut().ok_or_else(failed)?, path, || {
        super::member_physical::read_worker_path(path, owned)
    })
}
impl crate::member_routes::IdentityCheck for WorkerIdentity {
    fn verify(&mut self, index: u32) -> io::Result<crate::member_routes::NativeProof> {
        // Only a present, verified mapping is eligible for a native mutation.
        crate::member_routes::scoped_route_read(
            |route| route.interface == index,
            |observed| self.batch_read_identity(index, observed),
        )?
        .ok_or_else(failed)
    }
}
impl WorkerIdentity {
    fn read_routes(
        &mut self,
        keys: &[ResourceKey],
        owned_only: bool,
    ) -> io::Result<Vec<Option<NetworkValue>>> {
        let addressed = self
            .original
            .is_none()
            .then(|| keys.iter().collect::<std::collections::HashSet<_>>());
        crate::member_routes::scoped_route_read(
            |route| {
                addressed.as_ref().is_some_and(|keys| {
                    keys.contains(&ResourceKey::Route(route.destination, route.scope))
                })
            },
            |observed| {
                crate::member_routes::read_proven_routes(
                    &mut super::member_routes::NativeRowIo,
                    keys,
                    |index| self.batch_read_identity(index, observed),
                    owned_only,
                )
            },
        )
    }
    fn batch_read_identity(
        &mut self,
        index: u32,
        observed: &mut dyn FnMut(&RouteValue),
    ) -> io::Result<Option<crate::member_routes::NativeProof>> {
        if let Some(original) = &self.original {
            let tunnel = if original.exit_ack.get() {
                let mut journal = self.journal.borrow_mut();
                if !journal.current.network.read_view()?.stopping() {
                    return Err(failed());
                }
                original.exited_interface(&mut journal)?
            } else {
                let verify = || original.verify_live();
                #[cfg(test)]
                let verify = || {
                    super::member_worker_factory_native_tests::during_stop_route_identity(verify)
                };
                verify()?;
                original.interface.get()
            };
            if original.interface.get().is_some_and(|p| p.index == index) {
                return Ok(tunnel.map(|p| crate::member_routes::NativeProof {
                    index,
                    luid: p.luid,
                }));
            }
        } else {
            let mut journal = self.journal.borrow_mut();
            // A reindex may change between the two checks. A pass that
            // inspected physical rows for absence grants no mutation proof.
            if journal.verify_observing_routes(false, observed)?
                || journal.cold_routes_absence_only()?
                || journal.current.interface.is_some_and(|p| p.index == index)
            {
                return Ok(None);
            }
        }
        let journal = self.journal.borrow();
        let network = journal.current.network.read_view()?;
        let paths = self.physical.borrow();
        let identity_only = self.original.is_none() || network.stopping();
        let interface =
            journal
                .current
                .interface
                .map(|p| crate::member_physical::InterfaceIdentity {
                    index: p.index,
                    luid: p.luid,
                    guid: p.guid,
                });
        let verify = |path: &crate::member_physical::PhysicalRoute| {
            crate::member_physical::verify_route_path(
                path,
                identity_only,
                super::member_physical::read_identity_sample,
                || {
                    let row = super::member_physical::read_worker_path(path, interface.as_slice())?;
                    #[cfg(test)]
                    if super::member_worker_factory_native_tests::take_stop_fault(
                        super::member_worker_factory_native_tests::StopFault::IndependentPathPostRead,
                    ) {
                        return Err(failed());
                    }

                    if row != path.row {
                        return Err(failed());
                    }
                    Ok(())
                },
            )
        };
        let path = if identity_only {
            // Cold and stopping owners retain the NIC identity across changes
            // to the gateway/metric. They do not obtain forwarding authority.
            let path = paths
                .iter()
                .find(|p| p.proof.identity.index == index)
                .ok_or_else(failed)?;
            verify(path)?;
            path
        } else {
            crate::member_physical::verify_independent_path(&paths, index, &network, verify)?
        };
        Ok(Some(crate::member_routes::NativeProof {
            index,
            luid: path.proof.identity.luid,
        }))
    }
}
impl NetworkSystem for WorkerIdentity {
    fn read(&mut self, key: &ResourceKey) -> io::Result<Option<NetworkValue>> {
        // An absent interface yields None only with an empty addressed FIB
        // between two matching identity observations.
        self.read_many(std::slice::from_ref(key))?
            .pop()
            .ok_or_else(failed)
    }
    fn read_many(&mut self, keys: &[ResourceKey]) -> io::Result<Vec<Option<NetworkValue>>> {
        self.read_routes(keys, false)
    }
    fn read_owned_routes(&mut self, keys: &[ResourceKey]) -> io::Result<Vec<Option<NetworkValue>>> {
        self.read_routes(keys, true)
    }
    fn compare_exchange_prepared(
        &mut self,
        key: &ResourceKey,
        before: Option<&NetworkValue>,
        after: Option<&NetworkValue>,
        prepare: Option<&mut dyn FnMut() -> io::Result<()>>,
    ) -> Result<(), RouteRefreshError> {
        let creating = before.is_none() && after.is_some();
        let deleting = before.is_some() && after.is_none();
        if let (Some(owned), None) = (before, after) {
            // The cold owner and the exited worker can attest an absent tunnel.
            // Their physical routes still need a typed, present-interface CAS.
            let optional_identity = self.original.as_ref().is_none_or(|original| {
                original.exit_ack.get()
                    && matches!(key, ResourceKey::Route(_, RouteScope::WindowsInterface(index))
                        if original.interface.get().is_some_and(|p| p.index == *index))
            });
            if optional_identity {
                return crate::member_routes::delete_worker_route(
                    self,
                    super::member_routes::NativeRowIo,
                    key,
                    owned,
                    prepare,
                );
            }
        }
        if self.original.is_some() && (creating || deleting) {
            if creating
                && self
                    .journal
                    .borrow()
                    .current
                    .network
                    .read_view()?
                    .stopping()
            {
                return Err(RouteRefreshError::Unchanged(failed()));
            }
            return crate::member_routes::MemberRoutes::new(
                super::member_routes::NativeRowIo,
                |index| crate::member_routes::IdentityCheck::verify(self, index),
            )
            .compare_exchange_prepared(key, before, after, prepare);
        }
        self.prepare_exchange(key, before, prepare)?;
        self.compare_exchange(key, before, after)
            .map_err(Into::into)
    }

    fn compare_exchange(
        &mut self,
        key: &ResourceKey,
        before: Option<&NetworkValue>,
        after: Option<&NetworkValue>,
    ) -> io::Result<()> {
        if after.is_some()
            && self
                .journal
                .borrow()
                .current
                .network
                .read_view()?
                .stopping()
        {
            return Err(failed()); // Stopping grants deletion, never new route authority.
        }
        if self.original.is_none() {
            if after.is_some() {
                return Err(failed());
            } // Never recreate via pending rollback.
            let interface = self.journal.borrow().current.interface;
            let absence_only = {
                let journal = self.journal.borrow();
                journal.cold_routes_absence_only()?
            };
            if absence_only
                || matches!(key, ResourceKey::Route(_, RouteScope::WindowsInterface(index)) if interface.is_some_and(|p| p.index == *index))
            {
                return if before.is_none() && self.read(key)?.is_none() {
                    Ok(())
                } else {
                    Err(failed())
                };
            }
        }
        crate::member_routes::MemberRoutes::new(super::member_routes::NativeRowIo, |index| {
            crate::member_routes::IdentityCheck::verify(self, index)
        })
        .compare_exchange(key, before, after)
    }
}
pub(crate) struct RouteJournal(
    pub(crate) SharedJournal,
    pub(crate) Rc<RefCell<Vec<crate::member_physical::PhysicalRoute>>>,
);
impl RouteJournal {
    fn physical_leases(&self) -> Vec<super::member_session::PhysicalLease> {
        self.1
            .borrow()
            .iter()
            .map(super::member_session::PhysicalLease::capture)
            .collect()
    }
}
impl NetworkJournalStore for RouteJournal {
    fn check_windows_cleanup_capacity(&self, checkpoint: NetworkJournal) -> io::Result<()> {
        let mut record = self.0.borrow().current.clone();
        record.network = checkpoint.with_windows_cleanup_capacity(|route| {
            serde_json::to_vec(route)
                .map(|bytes| bytes.len())
                .map_err(|_| failed())
        })?;
        record.physical = self.physical_leases();
        if serde_json::to_vec(&record).map_err(|_| failed())?.len() > PrivateFile::Worker.limit() {
            return Err(io::Error::other(NetworkJournalTooLarge));
        }
        Ok(())
    }

    fn save(&mut self, network: &NetworkJournal) -> io::Result<()> {
        let physical = self.physical_leases();
        let mut journal = self.0.borrow_mut();
        // Stop can reconcile a lost live route publication against exactly
        // this predecessor or attempt, including during physical discovery.
        let retain_attempt = journal.retain_write_attempt || !journal.cold;
        journal.save_with_receipt(retain_attempt, |record| {
            record.network = network.clone();
            record.physical = physical;
        })
    }
}

pub(crate) fn prepare(
    root: &Path,
    owner: Arc<MutationGuard>,
    files: NativeSessionFiles,
    scope: SessionScope,
) -> io::Result<(Control, Store)> {
    let pin_started = Instant::now();
    let source = Rc::new(checked(WorkerSource::new(root, owner.clone(), None))?);
    record_worker_timing(
        "worker source",
        format!("pin_ms={}", pin_started.elapsed().as_millis()),
    );
    if source.identity().slot != scope.runtime {
        return Err(failed());
    }
    let mut hash = Sha256::new();
    hash.update(b"nelomai-worker-tun/v1\0");
    hash.update(serde_json::to_vec(&scope).map_err(|_| failed())?);
    let mut requested: [u8; 16] = hash.finalize()[..16].try_into().map_err(|_| failed())?;
    requested[6] = (requested[6] & 15) | 64;
    requested[8] = (requested[8] & 63) | 128;
    // Reject a pre-existing MIB or PnP alias before claiming the session.
    // Its owner could otherwise outlive every Stop of the rejected Start.
    verify_device_absent(&scope, requested)?;
    let mut times = [FILETIME::default(); 4];
    if unsafe {
        GetProcessTimes(
            GetCurrentProcess(),
            &mut times[0],
            &mut times[1],
            &mut times[2],
            &mut times[3],
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let creator = ProcessProof {
        pid: unsafe { GetCurrentProcessId() },
        creation_time: (u64::from(times[0].dwHighDateTime) << 32)
            | u64::from(times[0].dwLowDateTime),
    };
    if creator.pid == 0 || creator.creation_time == 0 {
        return Err(failed());
    }
    let record = Record {
        version: 2,
        runtime: source.identity().clone(),
        boot: super::member_boot::boot_id()?,
        scope: scope.clone(),
        requested_guid: requested,
        process: None,
        start_rejected_before_adapter: None,
        interface: None,
        closing: false,
        stopped: false,
        guard: Model::empty(scope.clone()),
        guard_pending: None,
        network: NetworkJournal::default(),
        dns: None,
        address: None,
        creator: Some(creator),
        physical: Vec::new(),
    };
    let mut private = checked(MemberFiles::new())?;
    let expected = private.transaction(|records| records.read(PrivateFile::Worker))?;
    if let Some(old) = &expected {
        let old: Record = serde_json::from_slice(old).map_err(|_| failed())?;
        if old.scope == scope {
            return Err(failed());
        }
        files.clone().verify_completed_worker()?;
    }
    let journal = Rc::new(RefCell::new(Journal {
        private,
        owner,
        root: root.into(),
        current: record,
        expected,
        initial_attempt: None,
        closing_attempt: None,
        retain_write_attempt: false,
        write_attempt: None,
        source: source.clone(),
        cold: false,
        retirement: None,
        cleanup_busy: false,
        retirement_attempted: false,
        retirement_failed: false,
        retirement_verified: false,
        retirement_ack: None,
        retained: None,
    }));
    let original = Rc::new(Original {
        source,
        child: RefCell::new(None),
        job: RefCell::new(None),
        process: Cell::new(None),
        interface: Cell::new(None),
        requested,
        exit_ack: Cell::new(false),
        close_ack: Cell::new(false),
        start_attempted: Cell::new(false),
        start_rejected_before_adapter: Cell::new(false),
        address_ack: Cell::new(false),
        recheck_interface_on_stop: Cell::new(false),
    });
    let completed = Rc::new(RefCell::new(None));
    let files = Rc::new(RefCell::new(files));
    let session = Rc::new(RefCell::new(None));
    Ok((
        Control {
            scope,
            original,
            journal,
            rpc: Rc::new(RefCell::new(None)),
            guard: None,
            cold_guard: None,
            routes: None,
            completed: completed.clone(),
            members: [None, None],
            ready: false,
            fenced: true,
            stopped: false,
            files: files.clone(),
            session: session.clone(),
            parameters: [None, None],
            probes: [None, None],
            generations: [None, None],
            bindings: [None, None],
            common_routes: Vec::new(),
            common_physical: Vec::new(),
            physical: Rc::new(RefCell::new(Vec::new())),
            options: None,
            dns_policy: None,
            killswitch: None,
        },
        Store {
            session,
            files,
            completed,
            terminal_session: None,
        },
    ))
}

impl Control {
    pub(crate) fn set_killswitch_images(&mut self, images: Option<Images>) {
        self.killswitch = images;
    }

    fn update_killswitch(
        &self,
        include_link: bool,
        bypasses: impl FnOnce() -> io::Result<crate::split_bypasses::Bypasses>,
        additional: Option<&MemberParameters>,
        arm: bool,
    ) -> io::Result<()> {
        let operation = if arm {
            Operation::Arm
        } else {
            Operation::Publish
        };
        let Some(images) = &self.killswitch else {
            return if arm {
                diagnostics::record(operation, Stage::Policy, Outcome::Failed);
                Err(io::ErrorKind::Unsupported.into())
            } else {
                Ok(())
            };
        };
        if !arm && !diagnostics::io(operation, Stage::WfpReadback, killswitch::present())? {
            return Ok(());
        }
        let mut peers = self
            .parameters
            .iter()
            .flatten()
            .chain(additional)
            .map(|params| SocketAddr::new(params.endpoint, params.endpoint_port))
            .collect::<Vec<_>>();
        peers.sort_unstable();
        peers.dedup();
        let bypasses = diagnostics::io(operation, Stage::LanRoutes, bypasses())?;
        let peer_stage = Cell::new(Stage::PeerBefore);
        publish_worker_killswitch(
            include_link,
            || {
                self.verify_killswitch_peer_endpoints(
                    operation,
                    peer_stage.replace(Stage::PeerAfter),
                )
            },
            || {
                let link = if include_link {
                    let proof = diagnostics::io(
                        operation,
                        Stage::WorkerIdentity,
                        self.original.interface.get().ok_or_else(failed),
                    )?;
                    Some(Link {
                        luid: proof.luid,
                        index: proof.index,
                    })
                } else {
                    None
                };
                killswitch::replace_scoped(
                    images,
                    link,
                    &bypasses,
                    &peers,
                    Some(diagnostics::io(
                        operation,
                        Stage::WorkerIdentity,
                        checked(self.original.source.path()),
                    )?),
                    arm,
                    None,
                )
            },
        )
    }

    fn verify_killswitch_peer_endpoints(
        &self,
        operation: Operation,
        stage: Stage,
    ) -> io::Result<()> {
        verify_worker_peer_endpoints(
            &self.original,
            &self.journal,
            &self.rpc,
            &self.parameters,
            self.generations,
            operation,
            stage,
        )
    }

    fn current_bypasses(&self) -> io::Result<crate::split_bypasses::Bypasses> {
        let options = self.options.as_ref().ok_or_else(failed)?;
        crate::split_bypasses::resolve_windows(options).map_err(io::Error::other)
    }

    fn call(&self, value: Value, budget: Duration) -> io::Result<Value> {
        self.rpc
            .borrow_mut()
            .as_mut()
            .ok_or_else(failed)?
            .call(value, budget)
    }
    fn stop_child(
        &self,
        deadline: Instant,
        budget: Option<Duration>,
        error: &mut Option<io::Error>,
    ) -> io::Result<()> {
        if let Some(budget) = budget {
            match self.call(json!({"op":"stop","await_absence":false}), budget) {
                Ok(reply)
                    if reply["closed"].as_bool() == Some(true)
                        && reply["absent"].as_bool() == Some(false) =>
                {
                    self.original.close_ack.set(true);
                }
                _ => {
                    error.get_or_insert_with(failed);
                }
            }
        }
        self.rpc.borrow_mut().take();
        if !self.original.close_ack.get() {
            let _ = self.original.terminate();
        }
        self.original.wait_exit(deadline)
    }

    fn authorize(&self) -> io::Result<()> {
        // A probe can bypass the shared TUN. Check its existing LUID sample
        // when serving the ready pair, including metrics and health checks.
        // Stop clears ready first and still needs the exact identity if down.
        self.original.verify_worker(self.ready)?;
        self.journal.borrow_mut().verify()
    }
    fn guard_transition(&mut self, desired: Model, retired: bool) -> io::Result<()> {
        let original = self.original.clone();
        let journal = self.journal.clone();
        checked(
            self.guard
                .as_ref()
                .ok_or_else(failed)?
                .borrow_mut()
                .transition(
                    desired,
                    |current, pending| {
                        journal.borrow_mut().save(|record| {
                            record.guard = current.clone();
                            record.guard_pending = pending.cloned();
                        })
                    },
                    || {
                        if retired {
                            original.verify_process_exit()?;
                        } else {
                            original.verify_live()?;
                        }
                        journal.borrow_mut().verify()
                    },
                ),
        )
    }
    fn attach_device(
        &mut self,
        member: &Member,
        params: MemberParameters,
        path: &crate::member_physical::PhysicalRoute,
        on_dispatch: impl FnOnce(),
    ) -> io::Result<()> {
        let uapi = uapi(member.configuration.expose(), params.mtu)?;
        let p = self.original.interface.get().ok_or_else(failed)?;
        #[cfg(test)]
        if super::member_worker_factory_native_tests::take_stop_fault(
            super::member_worker_factory_native_tests::StopFault::CandidateBeforeAttach,
        ) {
            return Err(io::Error::other("injected candidate path check failure"));
        }
        verify_bound_path(
            &mut self.routes,
            path,
            &[crate::member_physical::InterfaceIdentity {
                index: p.index,
                luid: p.luid,
                guid: p.guid,
            }],
        )?;
        self.authorize()?;
        let reply = self
            .rpc
            .borrow_mut()
            .as_mut()
            .ok_or_else(failed)?
            .call_with_dispatch(
                json!({
                    "op": "attach",
                    "slot": slot_index(member.slot),
                    "configuration": uapi.as_str(),
                    "physical": identity_value(InterfaceProof {
                        index: path.proof.identity.index,
                        luid: path.proof.identity.luid,
                        guid: path.proof.identity.guid,
                    }),
                }),
                Duration::from_secs(10),
                on_dispatch,
            )?;
        #[cfg(test)]
        if super::member_worker_factory_native_tests::take_stop_fault(
            super::member_worker_factory_native_tests::StopFault::CandidateAfterAttach,
        ) {
            return Err(io::Error::other("injected candidate attach reply failure"));
        }
        let generation = reply["slot_stats"][slot_index(member.slot)]["generation"]
            .as_u64()
            .filter(|value| *value > 0)
            .ok_or_else(failed)?;
        self.authorize()?;
        verify_bound_path(
            &mut self.routes,
            path,
            &[crate::member_physical::InterfaceIdentity {
                index: p.index,
                luid: p.luid,
                guid: p.guid,
            }],
        )?;
        self.members[slot_index(member.slot)] = Some((
            IpAddr::V4(params.source),
            IpAddr::V4(member.probe.target_ipv4),
        ));
        self.parameters[slot_index(member.slot)] = Some(params);
        self.probes[slot_index(member.slot)] = Some(member.probe.clone());
        self.generations[slot_index(member.slot)] = Some(generation);
        self.bindings[slot_index(member.slot)] = Some(path.clone());
        Ok(())
    }
    fn create_address(
        &mut self,
        source: [u8; 4],
        mtu: u32,
        cancel: &StartCancellation,
    ) -> io::Result<()> {
        self.authorize()?;
        let p = self.original.interface.get().ok_or_else(failed)?;
        let mut interface = MIB_IPINTERFACE_ROW::default();
        unsafe { InitializeIpInterfaceEntry(&mut interface) };
        interface.Family = AF_INET;
        interface.InterfaceIndex = p.index;
        interface.InterfaceLuid.Value = p.luid;
        if unsafe { GetIpInterfaceEntry(&mut interface) } != 0
            || interface.InterfaceIndex != p.index
            || unsafe { interface.InterfaceLuid.Value } != p.luid
        {
            return Err(failed());
        }
        self.authorize()?;
        interface.NlMtu = mtu;
        interface.DadTransmits = 0;
        interface.SitePrefixLength = 0; // Required for IPv4 SetIpInterfaceEntry.
        if unsafe { SetIpInterfaceEntry(&mut interface) } != 0 {
            return Err(failed());
        }
        self.authorize()?;
        if unsafe { GetIpInterfaceEntry(&mut interface) } != 0
            || interface.InterfaceIndex != p.index
            || unsafe { interface.InterfaceLuid.Value } != p.luid
            || interface.NlMtu != mtu
            || interface.DadTransmits != 0
        {
            return Err(failed());
        }
        self.authorize()?;
        let mut row = address_row(p, source);
        let before = unsafe { GetUnicastIpAddressEntry(&mut row) };
        if before != windows_sys::Win32::Foundation::ERROR_NOT_FOUND {
            return Err(failed());
        }
        cancel.check()?;
        self.journal.borrow_mut().save(|r| {
            r.address = Some(AddressIntent {
                source,
                attempted: true,
                acknowledged: false,
            })
        })?;
        let row = address_row(p, source);
        if unsafe { CreateUnicastIpAddressEntry(&row) } != 0 {
            return Err(failed());
        }
        self.original.address_ack.set(true); // SAME original actual Create ACK
        self.journal
            .borrow_mut()
            .save(|r| r.address.as_mut().expect("retained address").acknowledged = true)?;
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            cancel.check()?;
            self.authorize()?;
            let mut actual = address_row(p, source);
            if unsafe { GetUnicastIpAddressEntry(&mut actual) } != 0
                || !address_matches(&actual, p, source)
            {
                return Err(failed());
            }
            if actual.DadState == IpDadStatePreferred {
                break;
            }
            if actual.DadState == IpDadStateDuplicate || Instant::now() >= deadline {
                return Err(failed());
            }
            // PnP can restart Wintun between opening its session and assigning
            // IPv4. A deprecated address alone does not prove a lost link.
            if actual.DadState == IpDadStateDeprecated {
                self.original.verify_worker(true)?;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        Ok(())
    }
    fn delete_address(&mut self) -> io::Result<()> {
        let source = self
            .journal
            .borrow()
            .current
            .address
            .as_ref()
            .map(|a| a.source);
        if let Some(source) = source {
            if self.original.exit_ack.get() {
                let mut journal = self.journal.borrow_mut();
                let before = self.original.exited_interface(&mut journal)?;
                let p = self.original.interface.get().ok_or_else(failed)?;
                // Wintun may already have removed this address. Without its
                // live owner, only two-sided evidence of absence clears it.
                let code = unsafe { GetUnicastIpAddressEntry(&mut address_row(p, source)) };
                if code != windows_sys::Win32::Foundation::ERROR_NOT_FOUND
                    || self.original.exited_interface(&mut journal)? != before
                {
                    return Err(failed());
                }
                return journal.save(|r| r.address = None);
            }
            if !self.original.address_ack.get()
                || !self
                    .journal
                    .borrow()
                    .current
                    .address
                    .as_ref()
                    .is_some_and(|a| a.acknowledged)
            {
                return Err(failed());
            }
            self.authorize()?;
            let p = self.original.interface.get().ok_or_else(failed)?;
            let mut row = address_row(p, source);
            let code = unsafe { GetUnicastIpAddressEntry(&mut row) };
            if code == 0 {
                if !address_matches(&row, p, source) {
                    return Err(failed());
                }
                if unsafe { DeleteUnicastIpAddressEntry(&row) } != 0 {
                    return Err(failed());
                }
            } else if code != windows_sys::Win32::Foundation::ERROR_NOT_FOUND {
                return Err(failed());
            }
            self.authorize()?;
            if unsafe { GetUnicastIpAddressEntry(&mut address_row(p, source)) }
                != windows_sys::Win32::Foundation::ERROR_NOT_FOUND
            {
                return Err(failed());
            }
            self.journal.borrow_mut().save(|r| r.address = None)?;
        }
        Ok(())
    }
    fn dns(
        journal: SharedJournal,
        original: Option<Rc<Original>>,
    ) -> io::Result<member_dns::OwnedDns<WorkerDns, super::member_dns::NativeDnsIo>> {
        let (scope, p) = {
            let journal = journal.borrow();
            (
                journal.current.scope.clone(),
                (if original.is_none() {
                    journal.cold_interface()?
                } else {
                    journal.current.interface
                })
                .ok_or_else(failed)?,
            )
        };
        checked(super::member_dns::owned(
            member_dns::OwnedInterface {
                scope: scope.clone(),
                guid: p.guid,
                luid: p.luid,
                index: p.index,
            },
            WorkerDns {
                original,
                scope,
                journal,
            },
        ))
    }
    fn set_dns(&mut self, servers: &[IpAddr]) -> io::Result<()> {
        if self.journal.borrow().current.dns.is_some() {
            return Err(failed());
        }
        let mut owner = Self::dns(self.journal.clone(), Some(self.original.clone()))?;
        let baseline = checked(owner.snapshot())?;
        let desired = checked(baseline.with_servers(servers))?;
        self.journal.borrow_mut().save(|r| {
            r.dns = Some(DnsRecord {
                baseline: baseline.clone(),
                current: baseline.clone(),
                pending: Some(desired.clone()),
            })
        })?;
        let actual = checked(owner.compare_exchange(&baseline, &desired))?;
        self.journal.borrow_mut().save(|r| {
            let d = r.dns.as_mut().expect("retained DNS");
            d.current = actual;
            d.pending = None;
        })
    }
    pub(crate) fn restore_dns(
        journal: SharedJournal,
        original: Option<Rc<Original>>,
    ) -> io::Result<()> {
        let saved = journal.borrow().current.dns.clone();
        if let Some(saved) = saved {
            let exited = original.as_ref().filter(|original| original.exit_ack.get());
            if original.is_none() || exited.is_some() {
                let mut state = journal.borrow_mut();
                let mapping = if let Some(original) = exited {
                    original.exited_interface(&mut state)?
                } else {
                    state.verify()?;
                    state.cold_interface()?
                };
                let p = state.current.interface.ok_or_else(failed)?;
                let code = interface_dns_status(p);
                if code == ERROR_FILE_NOT_FOUND {
                    state.current.confirm_missing_dns_file(p)?;
                    if let Some(original) = exited {
                        // Recheck the same Child/Job and protected Closing bytes before the CAS.
                        if original.exited_interface(&mut state)?.is_some() {
                            return Err(failed());
                        }
                    }
                    state.clear_absent_dns()?;
                    return Ok(());
                } else if code == ERROR_NOT_FOUND {
                    let gone = if let Some(original) = exited {
                        original.exited_interface(&mut state)? == mapping
                    } else {
                        mapping.is_none() && state.cold_interface()?.is_none()
                    };
                    if gone {
                        state.clear_absent_dns()?;
                        return Ok(());
                    }
                    return Err(failed());
                } else if code != 0 {
                    return Err(io::Error::from_raw_os_error(code as i32));
                }
            }
            let after_exit = exited.is_some();
            let mut owner = Self::dns(journal.clone(), original)?;
            let actual = owner.snapshot().map_err(|e| {
                crate::member_diagnostic::PairFailure::dns("worker_dns_restore_read", e)
            })?;
            let baseline = checked(saved.baseline.at_mapping(&actual.interface))?;
            if after_exit && actual == baseline {
                return journal.borrow_mut().save(|r| r.dns = None);
            }
            let expected = checked(actual.at_mapping(&saved.current.interface))?;
            if expected != saved.current && saved.pending.as_ref() != Some(&expected) {
                return Err(failed());
            }
            journal.borrow_mut().save(|r| {
                let dns = r.dns.as_mut().expect("retained DNS");
                // Preserve the independently read predecessor even when an
                // earlier Set ACK was lost and it was recorded only as pending.
                dns.current = expected.clone();
                dns.pending = Some(saved.baseline.clone());
            })?;
            owner.compare_exchange(&actual, &baseline).map_err(|e| {
                crate::member_diagnostic::PairFailure::dns("worker_dns_restore_cas", e)
            })?;
            journal.borrow_mut().save(|r| r.dns = None)?;
        }
        Ok(())
    }
    fn replace_dns_policy(
        &mut self,
        options: &DesktopTunnelOptions,
        additional: Option<(&MemberParameters, &crate::member_physical::PhysicalRoute)>,
    ) -> io::Result<()> {
        self.authorize()?;
        let p = self.original.interface.get().ok_or_else(failed)?;
        let owned = [crate::member_physical::InterfaceIdentity {
            index: p.index,
            luid: p.luid,
            guid: p.guid,
        }];
        let mut endpoints = Vec::new();
        for (params, path) in self
            .parameters
            .iter()
            .zip(self.bindings.iter())
            .filter_map(|(params, path)| Some((params.as_ref()?, path.as_ref()?)))
            .chain(additional)
        {
            verify_bound_path(&mut self.routes, path, &owned)?;
            if params.endpoint_port == 53 {
                endpoints.push((params.endpoint, path.proof.identity.luid));
            }
        }
        endpoints.sort();
        endpoints.dedup();
        let bypasses = options
            .excluded_ipv4_cidrs
            .iter()
            .map(|s| s.parse::<ipnet::Ipv4Net>().map_err(|_| failed()))
            .collect::<io::Result<Vec<_>>>()?;
        if self.dns_policy.is_none() {
            // Retain the actual engine BEFORE the first filter effect/ACK.
            self.dns_policy = Some(super::member_dns::DnsPolicyOwner::open(
                self.scope.clone(),
                checked(self.original.source.path())?,
            )?);
        }
        self.authorize()?;
        self.dns_policy
            .as_mut()
            .ok_or_else(failed)?
            .replace(p.luid, &bypasses, &endpoints)?;
        self.authorize()
    }
    fn rollback_candidate_network(
        &mut self,
        active: Slot,
        added_route: Option<&RouteValue>,
        physical_before: usize,
        dns_attempted: bool,
        options: &DesktopTunnelOptions,
    ) -> io::Result<()> {
        self.authorize()?;
        if self.killswitch.is_some() && killswitch::present_for(Operation::Publish)? {
            self.verify_killswitch_peer_endpoints(Operation::Publish, Stage::PeerBefore)?;
        }
        if dns_attempted {
            self.dns_policy
                .as_mut()
                .ok_or_else(failed)?
                .verify_for_rollback()?;
        }
        self.check_integrity()?;
        if dns_attempted {
            self.replace_dns_policy(options, None)?;
        }
        if self.killswitch.is_some() && killswitch::present_for(Operation::Publish)? {
            self.verify_killswitch_peer_endpoints(Operation::Publish, Stage::PeerAfter)?;
        }
        self.routes
            .as_mut()
            .ok_or_else(failed)?
            .rollback_candidate_route(active, added_route)?;
        let mut physical = self.physical.borrow_mut();
        if physical.len() != physical_before {
            self.journal.borrow_mut().save(|record| {
                record.physical = physical[..physical_before]
                    .iter()
                    .map(super::member_session::PhysicalLease::capture)
                    .collect();
            })?;
            physical.truncate(physical_before);
        }
        drop(physical);
        self.check_integrity()
    }

    fn physical_snapshot(
        &mut self,
        owned: &[crate::member_physical::InterfaceIdentity],
    ) -> io::Result<crate::member_physical::PhysicalSnapshot> {
        let routes = self.routes.as_mut().ok_or_else(failed)?;
        crate::member_physical::capture_for_plan(
            routes,
            owned,
            || super::member_physical::capture_for_plan(owned),
            |index| {
                let physical = self.physical.borrow();
                let retained = physical
                    .iter()
                    .find(|p| p.proof.identity.index == index)
                    .ok_or_else(failed)?;
                let identity = super::member_physical::read_identity(index)?;
                if identity != retained.proof.identity {
                    return Err(failed());
                }
                Ok(crate::member_routes::NativeProof {
                    index,
                    luid: identity.luid,
                })
            },
        )
    }
    fn route_values(
        &mut self,
        params: &MemberParameters,
        options: &DesktopTunnelOptions,
    ) -> io::Result<WorkerRoutePlan> {
        let p = self.original.interface.get().ok_or_else(failed)?;
        let owned = [crate::member_physical::InterfaceIdentity {
            index: p.index,
            luid: p.luid,
            guid: p.guid,
        }];
        let physical = if self.routes.is_some() {
            self.physical_snapshot(&owned)?
        } else {
            super::member_physical::capture(&owned)?
        };
        let mut exclusions = options
            .excluded_ipv4_cidrs
            .iter()
            .map(|s| s.parse::<ipnet::IpNet>().map_err(|_| failed()))
            .collect::<io::Result<Vec<_>>>()?;
        if options.exclude_local_networks {
            exclusions.extend(super::member_physical::connected_lan_prefixes(&physical)?);
        }
        let common = exclusions.clone();
        exclusions.push(ipnet::IpNet::from(params.endpoint));
        exclusions.extend(
            self.parameters
                .iter()
                .flatten()
                .map(|p| ipnet::IpNet::from(p.endpoint)),
        );
        exclusions.sort();
        exclusions.dedup();
        let mut paths = Vec::new();
        let mut values = Vec::new();
        let mut common_routes = Vec::new();
        let mut common_physical = Vec::new();
        for destination in &exclusions {
            let path = physical
                .resolve_bypass(*destination)
                .map_err(|_| failed())?;
            let desired = RouteValue {
                destination: *destination,
                scope: RouteScope::WindowsInterface(path.proof.identity.index),
                interface: path.proof.identity.index,
                gateway: path.row.route.gateway,
                metric: path.row.route.metric,
            };
            if common.contains(destination) {
                common_physical.push(path.clone());
                common_routes.push(desired.clone());
            }
            // A compatible existing physical row is retained as evidence,
            // never adopted into NetworkOwner or deleted on Stop.
            if path.row.route != desired {
                values.push(NetworkValue::Route(desired));
            }
            paths.push(path);
        }
        for network in ipnet::IpNet::aggregate(&params.allowed) {
            let data = if network.prefix_len() == 0 {
                if network.addr().is_ipv4() {
                    vec!["0.0.0.0/1".parse().unwrap(), "128.0.0.0/1".parse().unwrap()]
                } else {
                    vec!["::/1".parse().unwrap(), "8000::/1".parse().unwrap()]
                }
            } else {
                vec![network]
            };
            for destination in data {
                if !exclusions.iter().any(|e| e.contains(&destination)) {
                    values.push(NetworkValue::Route(RouteValue {
                        destination,
                        scope: RouteScope::WindowsInterface(p.index),
                        interface: p.index,
                        gateway: None,
                        metric: 1,
                    }));
                }
            }
        }
        // The FIB entries remain distinct. Consecutive exclusions commonly
        // resolve through the identical default route. Persist its full proof
        // only once per run of equal rows, just as on member attachment.
        paths.dedup();
        common_physical.dedup();
        Ok(WorkerRoutePlan {
            values,
            physical: paths,
            common_routes,
            common_physical,
        })
    }
}
fn address_row(p: InterfaceProof, source: [u8; 4]) -> MIB_UNICASTIPADDRESS_ROW {
    let mut row = MIB_UNICASTIPADDRESS_ROW::default();
    unsafe { InitializeUnicastIpAddressEntry(&mut row) };
    row.InterfaceIndex = p.index;
    row.InterfaceLuid.Value = p.luid;
    row.Address.Ipv4 = SOCKADDR_IN {
        sin_family: AF_INET,
        sin_port: 0,
        sin_addr: IN_ADDR {
            S_un: IN_ADDR_0 {
                S_addr: u32::from_ne_bytes(source),
            },
        },
        sin_zero: [0; 8],
    };
    row.PrefixOrigin = IpPrefixOriginManual;
    row.SuffixOrigin = IpSuffixOriginManual;
    row.ValidLifetime = u32::MAX;
    row.PreferredLifetime = u32::MAX;
    row.OnLinkPrefixLength = 32;
    row.SkipAsSource = false;
    row.DadState = IpDadStateInvalid;
    row
}
fn address_matches(row: &MIB_UNICASTIPADDRESS_ROW, p: InterfaceProof, source: [u8; 4]) -> bool {
    row.InterfaceIndex == p.index
        && unsafe { row.InterfaceLuid.Value } == p.luid
        && unsafe { row.Address.Ipv4.sin_addr.S_un.S_addr } == u32::from_ne_bytes(source)
        && row.OnLinkPrefixLength == 32
        && row.PrefixOrigin == IpPrefixOriginManual
        && row.SuffixOrigin == IpSuffixOriginManual
        && row.ValidLifetime == u32::MAX
        && row.PreferredLifetime == u32::MAX
        && !row.SkipAsSource
}
struct WorkerDns {
    original: Option<Rc<Original>>,
    scope: SessionScope,
    journal: SharedJournal,
}
impl member_dns::Identity for WorkerDns {
    fn verify_owned(
        &mut self,
        interface: &member_dns::OwnedInterface,
    ) -> member_dns::Result<member_dns::Ownership> {
        let p = if let Some(original) = &self.original {
            if original.exit_ack.get() {
                let mut journal = self
                    .journal
                    .try_borrow_mut()
                    .map_err(|_| member_dns::DnsError::Ownership)?;
                if journal.current.scope != self.scope || journal.current.dns.is_none() {
                    return Err(member_dns::DnsError::Ownership);
                }
                let p = original
                    .exited_interface(&mut journal)
                    .map_err(|_| member_dns::DnsError::Ownership)?
                    .ok_or(member_dns::DnsError::Ownership)?;
                // A residual MIB tuple alone cannot authorize DNS writes.
                // Require the original Wintun's exact terminal PnP identity.
                use super::member_carrier_provider as provider;
                let name = worker_interface_name(&self.scope)
                    .map_err(|_| member_dns::DnsError::Ownership)?;
                let want = provider::Expected {
                    guid: p.guid,
                    luid: p.luid,
                    index: p.index,
                    name: name.clone(),
                    description: "WireGuard Tunnel".into(),
                    if_type: 53,
                    tunnel_type: 0,
                };
                let mut seen = provider::native::interfaces(&want)
                    .map_err(|_| member_dns::DnsError::Ownership)?;
                seen.devices = provider::native::worker_devices(&provider::AbsenceTarget {
                    guid: p.guid,
                    name,
                })
                .map_err(|_| member_dns::DnsError::Ownership)?;
                let actual = provider::validate_phantom_reindex(&want, &seen)
                    .map_err(|_| member_dns::DnsError::Ownership)?;
                if actual.index != p.index {
                    return Err(member_dns::DnsError::Ownership);
                }
                p
            } else {
                original
                    .verify_live()
                    .map_err(|_| member_dns::DnsError::Ownership)?;
                original
                    .interface
                    .get()
                    .ok_or(member_dns::DnsError::Ownership)?
            }
        } else {
            let mut journal = self
                .journal
                .try_borrow_mut()
                .map_err(|_| member_dns::DnsError::Ownership)?;
            journal
                .verify()
                .map_err(|_| member_dns::DnsError::Ownership)?;
            if !journal.cold
                || journal.retained.is_some()
                || journal.current.version != 2
                || journal.current.creator.is_none()
                || journal.current.process.is_none()
                || journal.current.boot
                    != super::member_boot::boot_id().map_err(|_| member_dns::DnsError::Ownership)?
                || journal.current.runtime != *journal.source.identity()
                || journal.current.scope != self.scope
                || journal.current.dns.is_none()
            {
                return Err(member_dns::DnsError::Ownership);
            }
            journal
                .cold_interface()
                .map_err(|_| member_dns::DnsError::Ownership)?
                .ok_or(member_dns::DnsError::Ownership)?
        };
        if interface.scope != self.scope
            || (interface.guid, interface.luid, interface.index) != (p.guid, p.luid, p.index)
        {
            return Err(member_dns::DnsError::Ownership);
        }
        Ok(member_dns::Ownership::NewlyCreated)
    }
}
fn uapi(configuration: &str, mtu: u32) -> io::Result<Zeroizing<String>> {
    let canonical = crate::redundancy::slot_configuration(configuration).map_err(|_| failed())?;
    let mut text = Zeroizing::new(String::from("listen_port=0\nreplace_peers=true\n"));
    let mut peer = false;
    let mut paddings = [0; 4];
    let mut content_padding = 0;
    let mut header_protection = false;
    for line in canonical.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            peer = line.eq_ignore_ascii_case("[Peer]");
            continue;
        }
        let (key, value) = line.split_once('=').ok_or_else(failed)?;
        let key = key.trim().to_ascii_lowercase();
        let value = value.trim();
        let field = match (peer, key.as_str()) {
            (false, "address" | "dns" | "table" | "mtu") => continue,
            (false, "privatekey") => "private_key",
            (true, "publickey") => "public_key",
            (true, "presharedkey") => "preshared_key",
            (true, "endpoint") => "endpoint",
            (true, "allowedips") => "allowed_ip",
            (true, "persistentkeepalive") => "persistent_keepalive_interval",
            (false, "headerprotectionkey") => "header_protection_key",
            (false, "contentpaddingaddition") => {
                content_padding = checked(crate::member_owner::profile_range(value, 2016))?.1;
                "content_padding_addition"
            }
            (false, "s1" | "s2" | "s3" | "s4") => {
                paddings[(key.as_bytes()[1] - b'1') as usize] =
                    checked(crate::member_owner::profile_number(value, 65535))?;
                key.as_str()
            }
            (
                false,
                "jc" | "jmin" | "jmax" | "h1" | "h2" | "h3" | "h4" | "i1" | "i2" | "i3" | "i4"
                | "i5",
            ) => key.as_str(),
            _ => return Err(io::ErrorKind::Unsupported.into()),
        };
        if matches!(
            field,
            "private_key" | "public_key" | "preshared_key" | "header_protection_key"
        ) {
            let mut bytes = if field == "header_protection_key" {
                checked(crate::member_owner::profile_key(value, true))?
            } else {
                Zeroizing::new(crate::member_pair::decode_peer(value)?)
            };
            if field == "header_protection_key" {
                header_protection = bytes.iter().any(|byte| *byte != 0);
            }
            text.push_str(field);
            text.push('=');
            for byte in bytes.iter() {
                text.push_str(&format!("{byte:02x}"));
            }
            text.push('\n');
            bytes.zeroize();
        } else {
            for value in value.split(',') {
                text.push_str(field);
                text.push('=');
                text.push_str(value.trim());
                text.push('\n');
            }
        }
    }
    // The pinned Windows worker uses a 2016-byte AWG-Go buffer for both
    // transports. Preserve the existing profile's worst-case padding bound.
    if [148, 92, 64]
        .iter()
        .zip(paddings)
        .any(|(message, padding)| message + padding > 2016)
        || mtu + paddings[3] + content_padding + 47 > 2016
        || (header_protection && paddings.iter().any(|padding| *padding < 12))
        || text.len() > FRAME / 2
    {
        return Err(failed());
    }
    Ok(text)
}

impl PairControl for Control {
    fn arm_killswitch(&mut self, scope: &SessionScope) -> io::Result<()> {
        let operation = Operation::Arm;
        if scope != &self.scope || !self.ready || self.fenced || self.stopped {
            diagnostics::record(operation, Stage::PairReadiness, Outcome::Failed);
            return Err(failed());
        }
        diagnostics::io(operation, Stage::WorkerIdentity, self.check_integrity())?;
        self.update_killswitch(true, || self.current_bypasses(), None, true)
    }

    fn metrics(&self, slot: Slot) -> io::Result<TunnelMetrics> {
        let index = slot_index(slot);
        if !self.ready
            || self.fenced
            || self.stopped
            || self.members[index].is_none()
            || self.routes.as_ref().and_then(NetworkOwner::active) != Some(slot)
        {
            return Err(failed());
        }
        let generation = self.generations[index]
            .filter(|value| *value > 0)
            .ok_or_else(failed)?;
        let interface = self.original.interface.get().ok_or_else(failed)?;
        self.authorize()?;
        checked(
            self.guard
                .as_ref()
                .ok_or_else(failed)?
                .borrow_mut()
                .verify(|| self.original.verify_live()),
        )?;
        let reply = self.call(json!({"op":"sample","slot":index}), Duration::from_secs(1))?;
        self.authorize()?;
        let identity = &reply["identity"];
        let stats = &reply["slot_stats"][index];
        if self.original.interface.get() != Some(interface)
            || identity["guid"].as_str().map(str::to_ascii_lowercase)
                != Some(guid_text(interface.guid))
            || identity["luid"].as_u64() != Some(interface.luid)
            || identity["index"].as_u64() != Some(u64::from(interface.index))
            || reply["closed"].as_bool() != Some(false)
            || stats["closed"].as_bool() != Some(false)
            || stats["generation"].as_u64() != Some(generation)
        {
            return Err(failed());
        }
        let handshake = reply["handshakes"][index].as_u64().ok_or_else(failed)?;
        Ok(TunnelMetrics {
            // The sole TUN's user IP byte totals survive active-slot changes.
            received_bytes: reply["counters"]["InboundBytes"]
                .as_u64()
                .ok_or_else(failed)?,
            sent_bytes: reply["counters"]["OutboundBytes"]
                .as_u64()
                .ok_or_else(failed)?,
            latest_handshake_epoch_millis: (handshake > 0).then_some(handshake),
            probe_target: None,
        })
    }
    fn prepare_session(&mut self, scope: &SessionScope) -> io::Result<()> {
        if scope != &self.scope || self.session.borrow().is_some() {
            return Err(failed());
        }
        // SessionControl already retains THIS cold control/store before claim.
        self.files.borrow_mut().claim(scope)?;
        {
            let mut journal = self.journal.borrow_mut();
            if journal.initial_attempt.is_some() || journal.closing_attempt.is_some() {
                return Err(failed());
            }
            journal
                .owner
                .verify_at(&journal.root.join("engine-owner.lock"))?;
            let bytes = serde_json::to_vec(&journal.current).map_err(|_| failed())?;
            if bytes.len() > PrivateFile::Worker.limit() {
                return Err(failed());
            }
            let expected = journal.expected.clone();
            journal.initial_attempt = Some(bytes.clone()); // retain BEFORE IO/Err/unwind
            journal.private.transaction(|files| {
                files.compare_exchange(PrivateFile::Worker, expected.as_deref(), &bytes)?;
                if files.read(PrivateFile::Worker)?.as_deref() != Some(bytes.as_slice()) {
                    return Err(failed());
                }
                Ok(())
            })?;
            journal.expected = Some(bytes);
            journal.initial_attempt = None;
        }
        let (session, previous) = WindowsSessionStore::open(
            self.files.borrow().clone(),
            scope.clone(),
            super::member_session::RecordKind::Session,
        )?;
        if previous.is_some() {
            return Err(failed());
        }
        *self.session.borrow_mut() = Some(session);
        Ok(())
    }
    fn start_primary(
        &mut self,
        scope: &SessionScope,
        member: &Member,
        options: &DesktopTunnelOptions,
    ) -> io::Result<()> {
        let started = Instant::now();
        if scope != &self.scope
            || self.original.child.borrow().is_some()
            || self.stopped
            || self.journal.borrow().initial_attempt.is_some()
            || self.journal.borrow().closing_attempt.is_some()
            || self.journal.borrow().current.closing
        {
            return Err(failed());
        }
        options.validate().map_err(|_| failed())?;
        let cancel = StartCancellation::open(scope);
        cancel.check()?;
        let params = MemberParameters::parse(member.configuration.expose())?;
        let _validated = uapi(member.configuration.expose(), params.mtu)?;
        // An existing policy remains installed across recovery. Keep its split
        // exclusions while the replacement adapter and route plan are staged.
        if options.protect_start
            || (self.killswitch.is_some() && killswitch::present_for(Operation::Publish)?)
        {
            self.update_killswitch(
                false,
                || crate::split_bypasses::resolve_windows(options).map_err(io::Error::other),
                Some(&params),
                options.protect_start,
            )?;
        }
        let session = u64::from_be_bytes(
            self.original.requested[..8]
                .try_into()
                .map_err(|_| failed())?,
        )
        .max(1);
        let prepared = Instant::now();
        cancel.check()?;
        *self.rpc.borrow_mut() = Some(self.original.spawn(session)?);
        self.journal
            .borrow_mut()
            .save(|r| r.process = self.original.process.get())?;
        // Stop may arrive while spawning or checkpointing the child. Keep
        // its receipt for shutdown, but do not ask it to open Wintun.
        cancel.check()?;
        self.original.start_attempted.set(true);
        let request = json!({"op":"start","name":worker_interface_name(scope)?,"guid":guid_text(self.original.requested),"dll_sha256":self.original.source.dll_sha256(),"mtu":params.mtu});
        let reply = match self.call(request, Duration::from_secs(30)) {
            Err(error)
                if error
                    .get_ref()
                    .is_some_and(|e| e.is::<StartRejectedBeforeAdapter>()) =>
            {
                #[cfg(test)]
                {
                    use super::member_worker_factory_native_tests::{take_stop_fault, StopFault};
                    if take_stop_fault(StopFault::ExitAfterStartRejection) {
                        self.original
                            .terminate()
                            .expect("terminate rejecting child");
                        self.original
                            .wait_exit(Instant::now() + STOP)
                            .expect("observe exit of the original rejecting child");
                    }
                }
                // The reply came over the original child's pipe. Keep it even
                // if that child exits before Stop can authenticate the receipt.
                self.original.start_rejected_before_adapter.set(true);
                return Err(error);
            }
            other => other?,
        };
        if reply["mtu"].as_u64() != Some(u64::from(params.mtu)) {
            return Err(failed());
        }
        #[cfg(test)]
        super::member_carrier_factory_test_os::trace_step(&format!(
            "worker actual TUN MTU={}",
            params.mtu
        ));
        let identity = &reply["identity"];
        let p = InterfaceProof {
            guid: self.original.requested,
            luid: identity["luid"]
                .as_u64()
                .filter(|v| *v != 0)
                .ok_or_else(failed)?,
            index: identity["index"]
                .as_u64()
                .and_then(|n| u32::try_from(n).ok())
                .filter(|v| *v != 0)
                .ok_or_else(failed)?,
        };
        if identity["guid"].as_str().map(|s| s.to_ascii_lowercase()) != Some(guid_text(p.guid)) {
            return Err(failed());
        }
        self.original.interface.set(Some(p));
        #[cfg(test)]
        super::member_worker_factory_native_tests::interrupt_start_interface_read(p.index);
        self.original.verify_live()?;
        self.journal
            .borrow_mut()
            .save_with_receipt(true, |r| r.interface = Some(p))?;
        let adapter_ready = Instant::now();
        cancel.check()?;
        self.guard = Some(Rc::new(RefCell::new(checked(Guard::open(Model::empty(
            self.scope.clone(),
        )))?)));
        let deny = Model {
            version: 1,
            scope: self.scope.clone(),
            interface: Some(p),
            source: Some(IpAddr::V4(params.source)),
            admitted: false,
            weight: None,
        };
        self.guard_transition(deny.clone(), false)?;
        cancel.check()?;
        self.create_address(params.source.octets(), params.mtu, &cancel)?;
        if !params.dns.is_empty() {
            cancel.check()?;
            self.set_dns(&params.dns)?;
        }
        cancel.check()?;
        let address_ready = Instant::now();
        let WorkerRoutePlan {
            values,
            physical,
            common_routes,
            common_physical,
        } = self.route_values(&params, options)?;
        let binding =
            super::member_physical::capture(&[crate::member_physical::InterfaceIdentity {
                index: p.index,
                luid: p.luid,
                guid: p.guid,
            }])?
            .resolve_host(params.endpoint)
            .map_err(|_| failed())?
            .path;
        if physical.len() > crate::member_plan::MAX_ROUTES || !physical.contains(&binding) {
            return Err(failed());
        }
        self.journal.borrow_mut().save(|r| {
            r.physical = physical
                .iter()
                .map(super::member_session::PhysicalLease::capture)
                .collect()
        })?;
        *self.physical.borrow_mut() = physical;
        self.routes = Some(NetworkOwner::fresh(
            WorkerIdentity {
                original: Some(self.original.clone()),
                journal: self.journal.clone(),
                physical: self.physical.clone(),
            },
            RouteJournal(self.journal.clone(), self.physical.clone()),
        ));
        // Start the bound transport while the WFP data guard is still closed.
        // Its first handshake can overlap the durable FIB updates. Neither
        // payload admission nor Switch can happen until the path is rechecked.
        let attach_started = Instant::now();
        cancel.check()?;
        self.attach_device(member, params, &binding, || {})?;
        let attach_duration = attach_started.elapsed();
        cancel.check()?;
        self.routes
            .as_mut()
            .ok_or_else(failed)?
            .select_start(member.slot, values, &|| cancel.check())?;
        let routes_ready = Instant::now();
        // attach_device already recorded the primary binding. This verifies
        // it against the published routes and installs the DNS policy.
        cancel.check()?;
        self.replace_dns_policy(options, None)?;
        cancel.check()?;
        let mut admitted = deny;
        admitted.admitted = true;
        self.guard_transition(admitted, false)?;
        cancel.check()?;
        let reply = self.call(
            json!({"op":"switch","slot":slot_index(member.slot)}),
            Duration::from_secs(1),
        )?;
        self.common_routes = common_routes;
        self.common_physical = common_physical;
        self.options = Some(options.clone());
        // Reuse the switch reply. Missing telemetry must never fail Start.
        let handshake = match reply["handshakes"][slot_index(member.slot)].as_u64() {
            Some(0) => " handshake_at_switch=0",
            Some(_) => " handshake_at_switch=1",
            None => "",
        };
        record_worker_timing(
            "worker primary",
            format!(
                "prepare_ms={} adapter_ms={} guard_address_dns_ms={} routes_ms={} attach_switch_ms={}{handshake}",
                (prepared - started).as_millis(),
                (adapter_ready - prepared).as_millis(),
                (address_ready - adapter_ready).as_millis(),
                (routes_ready - address_ready - attach_duration).as_millis(),
                (attach_duration + routes_ready.elapsed()).as_millis(),
            ),
        );
        Ok(())
    }
    fn complete_start(&mut self, scope: &SessionScope) -> io::Result<()> {
        if scope != &self.scope {
            return Err(failed());
        }
        self.check_integrity()?;
        self.update_killswitch(true, || self.current_bypasses(), None, false)?;
        self.ready = true;
        self.fenced = false;
        Ok(())
    }
    fn attach(&mut self, scope: &SessionScope, member: &Member) -> io::Result<()> {
        if scope != &self.scope
            || !self.ready
            || self.fenced
            || self.stopped
            || self.members[slot_index(member.slot)].is_some()
        {
            return Err(failed());
        }
        member.validate()?;
        let params = MemberParameters::parse(member.configuration.expose())?;
        let primary = self.parameters[slot_index(member.slot.other())]
            .as_ref()
            .ok_or_else(failed)?;
        // One immutable OS dataplane: B changes only its crypto peer/endpoint.
        if params.source != primary.source
            || params.dns != primary.dns
            || params.mtu != primary.mtu
            || ipnet::IpNet::aggregate(&params.allowed) != ipnet::IpNet::aggregate(&primary.allowed)
        {
            return Err(failed());
        }
        let _validated = uapi(member.configuration.expose(), params.mtu)?;
        self.check_integrity()?;
        let p = self.original.interface.get().ok_or_else(failed)?;
        let owned = [crate::member_physical::InterfaceIdentity {
            index: p.index,
            luid: p.luid,
            guid: p.guid,
        }];
        let path = self
            .physical_snapshot(&owned)?
            .resolve_host(params.endpoint)
            .map_err(|_| failed())?
            .path;
        verify_bound_path(&mut self.routes, &path, &owned)?;
        let (values, active) = {
            let journal = self.journal.borrow();
            let network = journal.current.network.read_view()?;
            if network.pending().is_some() || network.stopping() {
                return Err(failed());
            }
            (
                network.current().cloned().collect::<Vec<_>>(),
                network.recorded_active().ok_or_else(failed)?,
            )
        };
        let options = self.options.clone().ok_or_else(failed)?;
        let route = RouteValue {
            destination: ipnet::IpNet::from(params.endpoint),
            scope: RouteScope::WindowsInterface(path.proof.identity.index),
            interface: path.proof.identity.index,
            gateway: path.row.route.gateway,
            metric: path.row.route.metric,
        };
        let desired = NetworkValue::Route(route.clone());
        // An existing exact physical row is evidence only. It never becomes
        // a route that candidate rollback can delete.
        let added_route = if route != path.row.route && !values.contains(&desired) {
            if values.iter().any(|old| old.key() == desired.key()) {
                return Err(failed());
            }
            Some(route)
        } else {
            None
        };
        let physical_before = {
            let mut physical = self.physical.borrow_mut();
            let before = physical.len();
            if physical.iter().any(|old| {
                old.proof.identity.index == path.proof.identity.index
                    && old.proof.identity != path.proof.identity
            }) {
                return Err(failed());
            }
            if !physical.contains(&path) {
                if physical.len() >= crate::member_plan::MAX_ROUTES {
                    return Err(failed());
                }
                physical.push(path.clone());
            }
            before
        };
        // The staged physical lease is included in the capacity proof and
        // can still be discarded without touching any protected record.
        if let Err(error) = self
            .routes
            .as_ref()
            .ok_or_else(failed)
            .and_then(|routes| routes.check_candidate_route_capacity(added_route.as_ref()))
        {
            self.physical.borrow_mut().truncate(physical_before);
            return Err(error);
        }
        self.fenced = true;
        self.journal.borrow_mut().retain_write_attempt = true;
        let mut dns_attempted = false;
        let mut attach_dispatched = false;
        let prepared = (|| {
            verify_bound_path(&mut self.routes, &path, &owned)?;
            self.update_killswitch(true, || self.current_bypasses(), Some(&params), false)?;
            self.routes
                .as_mut()
                .ok_or_else(failed)?
                .stage_candidate_route(active, added_route.as_ref())?;
            dns_attempted = true;
            self.replace_dns_policy(&options, Some((&params, &path)))?;
            self.attach_device(member, params, &path, || attach_dispatched = true)?;
            if self.killswitch.is_some() && killswitch::present_for(Operation::Publish)? {
                self.verify_killswitch_peer_endpoints(Operation::Publish, Stage::PeerAfter)?;
            }
            Ok::<_, io::Error>(())
        })();
        if prepared.is_err()
            && !attach_dispatched
            && self.rpc.borrow().as_ref().is_some_and(|rpc| !rpc.failed)
        {
            // Before dispatch, the peer is untouched. A queued request may
            // already have reached the worker even if its reply was lost.
            if self
                .rollback_candidate_network(
                    active,
                    added_route.as_ref(),
                    physical_before,
                    dns_attempted,
                    &options,
                )
                .and_then(|_| self.update_killswitch(true, || self.current_bypasses(), None, false))
                .is_ok()
            {
                self.fenced = false;
            }
        }
        self.journal.borrow_mut().retain_write_attempt = false;
        prepared?;
        self.check_integrity()?;
        self.fenced = false;
        Ok(())
    }
    fn refresh_split_tunnel(
        &mut self,
        scope: &SessionScope,
        options: &DesktopTunnelOptions,
    ) -> Result<(), RouteRefreshError> {
        if scope != &self.scope || !self.ready || self.fenced || self.stopped {
            return Err(failed().into());
        }
        options.validate().map_err(|_| failed())?;
        self.check_integrity()?;
        let active = {
            let journal = self.journal.borrow();
            let network = journal.current.network.read_view()?;
            if network.pending().is_some() || network.stopping() {
                return Err(failed().into());
            }
            network.recorded_active().ok_or_else(failed)?
        };
        let params = self.parameters[slot_index(active)]
            .clone()
            .ok_or_else(failed)?;
        // Build from fresh physical rows with our deletable bypass rows removed.
        // Both installed crypto endpoints and the ordinary TUN data routes stay.
        self.fenced = true;
        let WorkerRoutePlan {
            values,
            physical: paths,
            common_routes,
            common_physical,
        } = self.route_values(&params, options).map_err(|error| {
            // Discovery returns this marker only after cancelling its journal
            // intent. No FIB rows were observed and the old plan is still live.
            if error
                .get_ref()
                .is_some_and(|source| source.is::<WindowsRouteNotRead>())
            {
                self.fenced = false;
                RouteRefreshError::Unchanged(error)
            } else {
                error.into()
            }
        })?;
        let mut retained = self.physical.borrow().clone();
        for path in paths {
            if retained.iter().any(|old| {
                old.proof.identity.index == path.proof.identity.index
                    && old.proof.identity != path.proof.identity
            }) {
                return Err(failed().into());
            }
            if !retained.contains(&path) {
                retained.push(path);
            }
        }
        if retained.len() > crate::member_plan::MAX_ROUTES {
            return Err(failed().into());
        }
        let previous = std::mem::replace(&mut *self.physical.borrow_mut(), retained);
        let routes = self.routes.as_mut().ok_or_else(failed)?;
        if let Err(error) = routes.check_windows_route_plan_capacity(&values) {
            *self.physical.borrow_mut() = previous;
            self.fenced = false;
            return Err(RouteRefreshError::Unchanged(error));
        }
        // A removed exclusion must be protected before the route changes.
        // Newly excluded traffic is authorized after the new route succeeds.
        self.update_killswitch(
            true,
            || {
                let old = self.current_bypasses()?;
                let requested =
                    crate::split_bypasses::resolve_windows(options).map_err(io::Error::other)?;
                Ok(old.restricted_to(&requested))
            },
            None,
            false,
        )?;
        let routes = self.routes.as_mut().ok_or_else(failed)?;
        if self.killswitch.is_some() && killswitch::present_for(Operation::Publish)? {
            routes
                .select_guarded(active, values, false, &|| {
                    verify_worker_peer_endpoints(
                        &self.original,
                        &self.journal,
                        &self.rpc,
                        &self.parameters,
                        self.generations,
                        Operation::Publish,
                        Stage::PeerBefore,
                    )
                })
                .map_err(io::Error::from)?;
        } else {
            routes.select(active, values)?;
        }
        self.check_integrity()?;
        self.replace_dns_policy(options, None)?;
        self.update_killswitch(
            true,
            || crate::split_bypasses::resolve_windows(options).map_err(io::Error::other),
            None,
            false,
        )?;
        self.common_routes = common_routes;
        self.common_physical = common_physical;
        self.options = Some(options.clone());
        self.fenced = false;
        Ok(())
    }
    fn remove_standby(&mut self, scope: &SessionScope, slot: Slot) -> io::Result<()> {
        if scope != &self.scope || !self.ready || self.fenced || self.stopped {
            return Err(failed());
        }
        self.check_integrity()?;
        let active = self
            .routes
            .as_ref()
            .and_then(NetworkOwner::active)
            .ok_or_else(failed)?;
        if active == slot {
            return Err(failed());
        }
        let index = slot_index(slot);
        let Some(params) = &self.parameters[index] else {
            return if self.members[index].is_none()
                && self.generations[index].is_none()
                && self.probes[index].is_none()
                && self.bindings[index].is_none()
            {
                Ok(())
            } else {
                Err(failed())
            };
        };
        let generation = self.generations[index].ok_or_else(failed)?;
        let path = self.bindings[index].as_ref().ok_or_else(failed)?.clone();
        let retired = RouteValue {
            destination: ipnet::IpNet::from(params.endpoint),
            scope: RouteScope::WindowsInterface(path.proof.identity.index),
            interface: path.proof.identity.index,
            gateway: path.row.route.gateway,
            metric: path.row.route.metric,
        };
        let active_params = self.parameters[slot_index(active)]
            .as_ref()
            .ok_or_else(failed)?;
        let active_path = self.bindings[slot_index(active)]
            .as_ref()
            .ok_or_else(failed)?;
        let active_route = RouteValue {
            destination: ipnet::IpNet::from(active_params.endpoint),
            scope: RouteScope::WindowsInterface(active_path.proof.identity.index),
            interface: active_path.proof.identity.index,
            gateway: active_path.row.route.gateway,
            metric: active_path.row.route.metric,
        };
        let shared = retired == active_route || self.common_routes.contains(&retired);
        {
            let journal = self.journal.borrow();
            let network = journal.current.network.read_view()?;
            if network.pending().is_some()
                || network.stopping()
                || network.recorded_active() != Some(active)
            {
                return Err(failed());
            }
        }
        self.fenced = true;
        let reply = self.call(
            json!({"op":"detach","slot":index,"generation":generation}),
            Duration::from_secs(5),
        )?;
        let retired_stats = &reply["slot_stats"][index];
        let active_stats = &reply["slot_stats"][slot_index(active)];
        if retired_stats["closed"].as_bool() != Some(true)
            || retired_stats["generation"]
                .as_u64()
                .is_none_or(|value| value <= generation)
            || active_stats["closed"].as_bool() != Some(false)
            || active_stats["generation"].as_u64() != self.generations[slot_index(active)]
        {
            return Err(failed());
        }
        self.check_integrity()?;
        let routes = self.routes.as_mut().ok_or_else(failed)?;
        self.journal.borrow_mut().retain_write_attempt = true;
        let retirement = routes.retire_owned_route(active, (!shared).then_some(&retired));
        self.journal.borrow_mut().retain_write_attempt = false;
        retirement?;
        self.check_integrity()?;
        self.members[index] = None;
        self.parameters[index] = None;
        self.probes[index] = None;
        self.generations[index] = None;
        self.bindings[index] = None;
        self.replace_dns_policy(&self.options.clone().ok_or_else(failed)?, None)?;
        self.update_killswitch(true, || self.current_bypasses(), None, false)?;
        if !self
            .bindings
            .iter()
            .flatten()
            .any(|current| current == &path)
            && !self.common_physical.contains(&path)
        {
            self.physical
                .borrow_mut()
                .retain(|current| current != &path);
        }
        self.fenced = false;
        Ok(())
    }
    fn rebind_pair(&mut self, _: &SessionScope) -> io::Result<bool> {
        Err(io::ErrorKind::Unsupported.into())
    }
    fn complete_rebind(&mut self, _: &SessionScope) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }
    fn cleanup_pending(&self) -> bool {
        self.fenced && !self.stopped
    }
}
impl NativePair for Control {
    type Socket = WorkerProbe;
    fn retry_close_on_tick(&self, error: &io::Error) -> bool {
        crate::member_worker_stop::retry_worker_stop(error)
    }
    fn check_integrity(&mut self) -> io::Result<()> {
        self.authorize()
            .map_err(|error| crate::member_diagnostic::context("worker_health", error))?;
        if let Some(dns) = &mut self.dns_policy {
            dns.verify().map_err(|error| {
                let error = crate::member_diagnostic::context("worker_dns_read", error);
                diagnostics::record_io(Operation::Status, Stage::PairDnsRead, &error);
                crate::member_diagnostic::context("worker_health", error)
            })?;
        }
        // The worker can exit between the first authorization and the guard
        // read. Preserve only the callback's own error across GuardError.
        let mut authorization_error = None;
        let guard = self
            .guard
            .as_ref()
            .ok_or_else(failed)?
            .borrow_mut()
            .verify(|| {
                self.original.verify_worker(self.ready).map_err(|error| {
                    authorization_error =
                        Some(crate::member_diagnostic::context("worker_health", error));
                    failed()
                })
            });
        if let Some(error) = authorization_error {
            return Err(error);
        }
        guard.map_err(|error| {
            let error = crate::PairFailure::guard("worker_guard_read", error);
            diagnostics::record_io(Operation::Status, Stage::PairGuardRead, &error);
            crate::member_diagnostic::context("worker_health", error)
        })
    }
    fn sample(&mut self, slot: Slot) -> Option<NativeHealthSample> {
        let index = slot_index(slot);
        let mut stage = "eligibility";
        let sample = (|| {
            if !self.ready || self.fenced || self.members[index].is_none() {
                return None;
            }
            stage = "integrity";
            self.check_integrity().ok()?;
            stage = "sample_rpc";
            let reply = self
                .call(json!({"op":"sample","slot":index}), Duration::from_secs(1))
                .ok()?;
            stage = "post_sample_authorize";
            self.authorize().ok()?;
            let stats = &reply["slot_stats"][index];
            stage = "closed_field";
            let closed = stats["closed"].as_bool()?;
            stage = "generation";
            if !closed && stats["generation"].as_u64() != self.generations[index] {
                return None;
            }
            stage = "clock";
            let now = u64::try_from(
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .ok()?
                    .as_millis(),
            )
            .ok()?;
            let handshake_fresh = reply["handshakes"][index]
                .as_u64()
                .filter(|value| *value > 0)
                .and_then(|value| now.checked_sub(value))
                .is_some_and(|age| age <= 180_000);
            Some(NativeHealthSample {
                admitted: {
                    stage = "guard";
                    self.guard.as_ref()?.borrow().current.admitted
                },
                closed,
                handshake_fresh,
                tx_packets: {
                    stage = "tx_packets_field";
                    stats["tx_packets"].as_u64()?
                },
                rx_data_packets: {
                    stage = "rx_data_packets_field";
                    stats["rx_data_packets"].as_u64()?
                },
            })
        })();
        if sample.is_none() {
            super::install::record_service_message(
                "redundant_health",
                &format!("sample_missing slot={index} stage={stage}"),
            );
        }
        sample
    }
    fn open_probe(&mut self, slot: Slot) -> io::Result<(Self::Socket, String)> {
        if !self.ready || self.fenced || self.stopped {
            return Err(failed());
        }
        self.check_integrity()?;
        let index = slot_index(slot);
        let params = self.parameters[index].as_ref().ok_or_else(failed)?;
        let probe = self.probes[index].as_ref().ok_or_else(failed)?;
        Ok((
            WorkerProbe {
                original: self.original.clone(),
                journal: self.journal.clone(),
                guard: self.guard.as_ref().ok_or_else(failed)?.clone(),
                rpc: self.rpc.clone(),
                slot,
                source: params.source.to_string(),
                target: probe.target_ipv4.to_string(),
                probe: None,
            },
            probe.query_name.clone(),
        ))
    }
    fn select_active(&mut self, scope: &SessionScope, slot: Slot) -> io::Result<()> {
        if scope != &self.scope
            || !self.ready
            || self.fenced
            || self.members[slot_index(slot)].is_none()
        {
            return Err(failed());
        }
        self.check_integrity()?;
        let active = self
            .routes
            .as_ref()
            .and_then(NetworkOwner::active)
            .ok_or_else(failed)?;
        let original = self.original.clone();
        let journal = self.journal.clone();
        let guard = self.guard.as_ref().ok_or_else(failed)?.clone();
        let rpc = self.rpc.clone();
        self.fenced = true;
        self.routes
            .as_mut()
            .ok_or_else(failed)?
            .select_metadata(active, slot, || {
                original.verify_live()?;
                journal.borrow_mut().verify()?;
                checked(guard.borrow_mut().verify(|| original.verify_live()))?;
                rpc.borrow_mut().as_mut().ok_or_else(failed)?.call(
                    json!({"op":"switch","slot":slot_index(slot)}),
                    Duration::from_secs(1),
                )?;
                original.verify_live()?;
                journal.borrow_mut().verify()?;
                checked(guard.borrow_mut().verify(|| original.verify_live()))
            })?;
        self.check_integrity()?;
        self.fenced = false;
        Ok(())
    }
    fn close(&mut self, scope: &SessionScope) -> io::Result<()> {
        if scope != &self.scope {
            return Err(failed());
        }
        if self.stopped {
            return self
                .completed
                .borrow()
                .as_ref()
                .ok_or_else(failed)?
                .verify(scope);
        }
        let stop_started = Instant::now();
        let deadline = stop_started + STOP;
        let wake_interface_cleanup = |original: &Original| -> io::Result<()> {
            original.verify_process_exit()?;
            if absent(original.requested, original.interface.get())? {
                return Ok(());
            }
            checked(super::service::wake_network_setup())
        };
        self.ready = false;
        self.fenced = true;
        // Taking the pipe during this call is not a prior shutdown attempt.
        let retrying_worker_shutdown =
            self.rpc.borrow().is_none() && self.original.start_attempted.get();
        // A timed-out Begin leaves no transaction to abort. It is not a
        // withdrawal receipt: both original engine handles and the journal
        // remain authoritative through the cold retirement path.
        let mut guard_timeout = self
            .guard
            .as_ref()
            .is_some_and(|guard| guard.borrow().retirement_needs_writer());
        // A worker can exit between commands or after a fail-closed Stop.
        // Read its original handle before trying any operation that requires it live.
        let mut worker_exited =
            self.original.start_attempted.get() && self.original.wait_exit(Instant::now()).is_ok();
        if worker_exited {
            self.rpc.borrow_mut().take();
        }
        // A protected-record conflict forbids route writes. Still reach the
        // fail-closed worker shutdown if DATA withdrawal cannot be proved.
        let mut error = {
            let mut journal = self.journal.borrow_mut();
            journal.retain_write_attempt = true;
            journal.reconcile_write_for_stop().err()
        };
        let closing_published = self.journal.borrow().initial_attempt.is_some();
        if closing_published {
            // This exception is only the retained first publication, before
            // ANY original Job/Child/Start/interface or network effect existed.
            if self.original.child.borrow().is_some()
                || self.original.job.borrow().is_some()
                || self.original.process.get().is_some()
                || self.original.interface.get().is_some()
                || self.original.start_attempted.get()
                || self.original.address_ack.get()
                || self.rpc.borrow().is_some()
                || self.guard.is_some()
                || self.routes.is_some()
            {
                return Err(failed());
            }
            self.original.verify_process_exit()?;
            let mut journal = self.journal.borrow_mut();
            let record = &journal.current;
            let network = record.network.read_view()?;
            if record.scope != self.scope
                || record.process.is_some()
                || record.interface.is_some()
                || record.closing
                || record.stopped
                || record.guard != Model::empty(self.scope.clone())
                || record.guard_pending.is_some()
                || !network.is_empty()
                || record.address.is_some()
                || record.dns.is_some()
            {
                return Err(failed());
            }
            journal
                .owner
                .verify_at(&journal.root.join("engine-owner.lock"))?;
            let attempted = journal.initial_attempt.as_ref().ok_or_else(failed)?.clone();
            if attempted != serde_json::to_vec(record).map_err(|_| failed())? {
                return Err(failed());
            }
            let expected = journal.expected.clone();
            let mut closing = record.clone();
            closing.closing = true;
            let bytes = serde_json::to_vec(&closing).map_err(|_| failed())?;
            if journal
                .closing_attempt
                .as_ref()
                .is_some_and(|attempt| attempt != &bytes)
            {
                return Err(failed());
            }
            let previous_closing = journal.closing_attempt.clone();
            let Journal {
                private,
                closing_attempt,
                ..
            } = &mut *journal;
            private.transaction(|files| {
                let predecessor = files.read(PrivateFile::Worker)?;
                if predecessor != expected
                    && predecessor.as_deref() != Some(attempted.as_slice())
                    && previous_closing
                        .as_ref()
                        .is_none_or(|attempt| predecessor.as_deref() != Some(attempt.as_slice()))
                {
                    return Err(failed());
                }
                // Matching attempted bytes grant only this cleanup CAS. Only
                // its original positive write/readback ACK confirms Closing.
                // Retain exact desired bytes BEFORE the actual CAS Err/unwind.
                *closing_attempt = Some(bytes.clone());
                files.compare_exchange(PrivateFile::Worker, predecessor.as_deref(), &bytes)?;
                if files.read(PrivateFile::Worker)?.as_deref() != Some(bytes.as_slice()) {
                    return Err(failed());
                }
                Ok(())
            })?;
            journal.current = closing;
            journal.expected = Some(bytes);
            journal.initial_attempt = None;
            journal.closing_attempt = None;
        }
        let mut withdrawn = false;
        if !closing_published {
            let rejected = self.original.start_rejected_before_adapter.get();
            let process = self.original.process.get();
            if rejected {
                // wait_exit already checked the exited child's proof and Job.
                // A live child must still attest the same handles before CAS.
                if !worker_exited {
                    self.original.verify_live()?;
                }
                if process.is_none() || self.journal.borrow().current.process != process {
                    return Err(failed());
                }
            }
            let mark_closing = |record: &mut Record| {
                record.closing = true;
                if rejected {
                    record.start_rejected_before_adapter = process;
                }
            };
            let mut journal = self.journal.borrow_mut();
            if let Err(write_error) = journal.save(mark_closing) {
                error = Some(write_error);
                // Confirm Closing before the remaining cleanup. Otherwise the
                // unknown predecessor blocks withdrawal and causes forced exit
                // before the original can restore its routes, DNS and address.
                if let Err(e) = journal
                    .reconcile_write_for_stop()
                    .and_then(|_| journal.save(mark_closing))
                {
                    error = Some(e);
                }
            }
        }
        // If the original MIB row disappeared before the worker exited,
        // live cleanup cannot authorize an address or route operation. Close
        // only the retained child and use the existing exited-owner proofs.
        if !worker_exited
            && self.original.recheck_interface_on_stop.get()
            && self.original.start_attempted.get()
        {
            let missing = self
                .original
                .interface
                .get()
                .is_some_and(|p| matches!(absent(self.original.requested, Some(p)), Ok(true)));
            if self.original.wait_exit(Instant::now()).is_ok() {
                self.rpc.borrow_mut().take();
                worker_exited = true;
            } else if missing {
                let budget = crate::member_worker_stop::graceful_stop_timeout(
                    deadline,
                    Instant::now(),
                    false,
                )?;
                let send = self.rpc.borrow().is_some().then_some(budget);
                self.stop_child(deadline, send, &mut error)?;
                worker_exited = true;
            }
        }
        let dns_timeout = self
            .dns_policy
            .as_ref()
            .is_some_and(|dns| dns.retirement_needs_writer());
        if let Some(guard) = self
            .guard
            .clone()
            .filter(|_| !worker_exited && !dns_timeout)
        {
            let mut deny = guard.borrow().current.clone();
            deny.admitted = false;
            if deny.interface.is_some() {
                match self.guard_transition(deny, false) {
                    Ok(()) => withdrawn = true,
                    Err(e) => {
                        // An explicit Stop can encounter contention before
                        // the first integrity sample does.
                        if guard.borrow().retirement_needs_writer() && !guard_timeout {
                            guard_timeout = true;
                            diagnostics::record_io(
                                Operation::Stop,
                                Stage::WfpBegin,
                                &io::Error::from_raw_os_error(
                                    crate::member_diagnostic::FWP_E_TIMEOUT as i32,
                                ),
                            );
                        }
                        if !retrying_worker_shutdown && !guard_timeout {
                            error = Some(e);
                        }
                        // An unconfirmed guard write cannot prove withdrawal.
                        // Allow the independent cleanup to use an exact CAS.
                        if let Err(e) = self.journal.borrow_mut().reconcile_write_for_stop() {
                            error.get_or_insert(e);
                        }
                    }
                }
            }
        }
        let guard_finished = Instant::now();
        // A timed-out transaction is not permission to keep forwarding. Stop
        // the original child before deferring either dynamic WFP owner. The
        // same Closing journal and handles are required on the next attempt.
        if guard_timeout || dns_timeout {
            if !worker_exited {
                let budget = crate::member_worker_stop::graceful_stop_timeout(
                    deadline,
                    Instant::now(),
                    false,
                )?;
                let send = self.rpc.borrow().is_some().then_some(budget);
                self.stop_child(deadline, send, &mut error)?;
            }
            self.original.verify_process_exit()?;
            worker_exited = true;
            if !killswitch::retirement_ready()? {
                return Err(pending_stop(error));
            }
        }
        // DNS NextHop filters can pin MIB rundown too. A successful probe
        // does not reserve the writer. Await the actual original close ACK
        // across attempts without blocking this control channel.
        let mut dns_closed = true;
        if let Some(dns) = &mut self.dns_policy {
            match dns.close_until(deadline) {
                Ok(true) => {}
                Ok(false) => {
                    if !withdrawn && !worker_exited {
                        let budget = crate::member_worker_stop::graceful_stop_timeout(
                            deadline,
                            Instant::now(),
                            false,
                        )?;
                        let send = self.rpc.borrow().is_some().then_some(budget);
                        self.stop_child(deadline, send, &mut error)?;
                    }
                    if !withdrawn {
                        self.original.verify_process_exit()?;
                    }
                    return Err(pending_stop(error));
                }
                Err(e) => {
                    dns_closed = false;
                    error = Some(e);
                }
            }
        }
        let dns_policy_finished = Instant::now();
        // Expire the same route budget used in production.
        #[cfg(test)]
        let deadline = super::member_worker_factory_native_tests::STOP_FAULT.with(|fault| {
            if fault.get()
                == Some(super::member_worker_factory_native_tests::StopFault::RouteBudgetExhausted)
            {
                fault.set(None);
                Instant::now()
            } else {
                deadline
            }
        });
        // The retained cold issuer is bound to the exact, already empty
        // network journal. Do not republish route checkpoints on its retry.
        if let Some(routes) = self.routes.as_mut().filter(|_| self.cold_guard.is_none()) {
            // Keep the original route owner's in-memory native results. Its
            // cleanup publishes them against the reconciled Worker bytes.
            #[cfg(test)]
            let interrupted = super::member_worker_factory_native_tests::STOP_FAULT.with(|fault| {
                if fault.get()
                    == Some(super::member_worker_factory_native_tests::StopFault::RoutesCleanup)
                {
                    fault.set(None);
                    true
                } else {
                    false
                }
            });
            #[cfg(not(test))]
            let interrupted = false;
            if let Err(e) = if interrupted {
                Err(failed())
            } else {
                routes.cleanup_until(deadline)
            } {
                if e.kind() == io::ErrorKind::TimedOut
                    && Instant::now() >= deadline
                    && (withdrawn || (worker_exited && self.original.verify_process_exit().is_ok()))
                {
                    // A proven process exit also fences DATA. Preserve the
                    // same route owner and its durable row progress.
                    return Err(pending_stop(error));
                }
                error = Some(e);
            }
        }
        let routes_finished = Instant::now();
        if let Err(e) = Self::restore_dns(self.journal.clone(), Some(self.original.clone())) {
            error = Some(e);
        }
        let dns_restore_finished = Instant::now();
        if let Err(e) = self.delete_address() {
            error = Some(e);
        }
        // Cleanup needs this original live worker/interface. After DATA
        // withdrawal, preserve that prerequisite for the same scoped retry.
        if withdrawn
            && error.is_some()
            && self.original.child.borrow().as_ref().is_some_and(|child| {
                (unsafe { WaitForSingleObject(child.as_raw_handle(), 0) }) == WAIT_TIMEOUT
            })
        {
            return Err(error.take().ok_or_else(failed)?);
        }
        if self.original.child.borrow().is_some() && !self.original.exit_ack.get() {
            let send = if self.rpc.borrow().is_some() {
                // Local cleanup may exhaust this attempt. Return BEFORE consuming
                // the RPC or terminating: the same retained owner retries Stop.
                let now = Instant::now();
                let budget =
                    crate::member_worker_stop::graceful_stop_timeout(deadline, now, withdrawn)
                        .inspect_err(|_| {
                            record_worker_timing(
                                "worker stop deferred",
                                format!(
                                    "prepare_and_guard_ms={} dns_policy_ms={} routes_ms={} dns_restore_ms={} address_ms={}",
                                    (guard_finished - stop_started).as_millis(),
                                    (dns_policy_finished - guard_finished).as_millis(),
                                    (routes_finished - dns_policy_finished).as_millis(),
                                    (dns_restore_finished - routes_finished).as_millis(),
                                    (now - dns_restore_finished).as_millis(),
                                ),
                            );
                        })
                        .map_err(|deferred| error.take().unwrap_or(deferred))?;
                Some(budget)
            } else {
                None
            };
            if let Err(e) = self.stop_child(deadline, send, &mut error) {
                error = Some(e);
            }
        }
        let worker_exited_at = Instant::now();
        if !dns_closed {
            return Err(error.take().unwrap_or_else(failed));
        }
        // Static index filters may themselves pin MIB rundown. Original Child
        // exit (not interface absence) authorizes exact owned filter retirement.
        let network_retired = {
            let journal = self.journal.borrow();
            journal.current.network.read_view()?.is_empty()
                && journal.current.dns.is_none()
                && journal.current.address.is_none()
        };
        if !network_retired {
            // Owned filters can pin this interface until network cleanup succeeds.
            // Waiting for its disappearance here would consume the whole retry.
            return Err(error.unwrap_or_else(failed));
        }
        let mut cold_retirement = None;
        if let Some(guard) = self
            .guard
            .clone()
            .filter(|_| self.original.verify_process_exit().is_ok())
        {
            let mut issued = false;
            if self.cold_guard.is_none() && guard.borrow().needs_retirement() {
                if let Err(e) = self.guard_transition(Model::empty(self.scope.clone()), true) {
                    // An already exited worker can hit its FIRST Begin timeout
                    // here, after the initial withdrawal/probe path was skipped.
                    if guard.borrow().retirement_needs_writer() && !guard_timeout {
                        if !killswitch::retirement_ready()? {
                            return Err(pending_stop(error));
                        }
                    } else if !retrying_worker_shutdown && !guard_timeout {
                        error.get_or_insert(e);
                    }
                    if guard.borrow().verify_terminal(true).is_err()
                        && !checked(guard.borrow_mut().close_until(true, deadline))?
                    {
                        return Err(pending_stop(error));
                    }
                    {
                        let mut journal = self.journal.borrow_mut();
                        journal.cold = true;
                        journal.retained = Some((self.original.clone(), guard.clone()));
                    }
                    self.journal.borrow_mut().verify()?;
                    let capture = super::member_carrier_guard::issue_cold_static_cleanup(
                        self.scope.clone(),
                        self.journal.clone(),
                        |cold| {
                            self.cold_guard = Some(cold);
                            Ok(())
                        },
                    );
                    if capture.is_err()
                        && self
                            .cold_guard
                            .as_ref()
                            .is_some_and(|cold| cold.waiting_for_begin())
                    {
                        return Err(pending_stop(error));
                    }
                    checked(capture)?;
                    issued = true;
                }
            }
            if let Some(cold) = &self.cold_guard {
                if issued || cold.waiting_for_begin() {
                    let result = cold.cleanup(true);
                    if cold.waiting_for_begin() {
                        return Err(pending_stop(error));
                    }
                    checked(result)?;
                }
                if cold.disposition() != (true, true, false) {
                    return Err(failed());
                }
                if guard.borrow().verify_terminal(false).is_err() {
                    cold_retirement = Some((guard.clone(), cold.clone()));
                }
            }
            let needs_close = cold_retirement.is_none()
                && error.is_none()
                && guard.borrow().verify_terminal(false).is_err();
            if needs_close && !checked(guard.borrow_mut().close_until(false, deadline))? {
                return Err(pending_stop(error));
            }
        }

        let verify_retired_guard = || {
            if let Some((guard, cold)) = &cold_retirement {
                if cold.scope != *scope || cold.disposition() != (true, true, false) {
                    return Err(failed());
                }
                checked(guard.borrow().verify_terminal(true))
            } else if let Some(guard) = &self.guard {
                checked(guard.borrow().verify_terminal(false))
            } else {
                Ok(())
            }
        };
        // A failed initial identity check or publication can leave only the
        // original pipe receipt. It permits checking the original Child's exit
        // and exact adapter absence below. PnP removal needs the protected tuple.
        let unpublished_interface = self.original.interface.get().is_some()
            && self.journal.borrow().current.interface.is_none();
        if !unpublished_interface
            && (cold_retirement.is_some() || error.is_none())
            && verify_retired_guard().is_ok()
        {
            // The worker acknowledges closing its handle with await_absence=false.
            // Windows may still retain its exact phantom, even after the MIB row disappears.
            if let Some(proof) = self.original.interface.get() {
                let name = worker_interface_name(scope)?;
                let expected = self.journal.borrow().expected.clone();
                let mut authorize = || {
                    self.original.verify_process_exit()?;
                    verify_retired_guard()?;
                    let mut journal = self.journal.borrow_mut();
                    journal.verify()?;
                    if journal.expected != expected
                        || !journal.current.closing
                        || journal.current.scope != *scope
                        || journal.current.interface != Some(proof)
                        || journal.current.dns.is_some()
                        || journal.current.address.is_some()
                        || !journal.current.network.read_view()?.is_empty()
                    {
                        return Err(failed());
                    }
                    if Instant::now() >= deadline {
                        return Err(pending_stop(error.take()));
                    }
                    Ok(())
                };
                authorize()?;
                super::member_worker_factory::remove_terminal_wintun(
                    proof, &name, true, authorize,
                )?;
            }
            // Waking NetSetupSvc can advance deferred inventory retirement.
            // Exact absence is still required for completion.
            if !self.original.start_rejected_before_adapter.get() {
                wake_interface_cleanup(&self.original)?;
            }
        }
        loop {
            match self.original.verify_exit() {
                Ok(()) => break,
                Err(e) => {
                    if Instant::now() >= deadline {
                        if self.original.verify_process_exit_mapping()? == Some(false) {
                            return Err(pending_stop(error));
                        }
                        return Err(e);
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        self.journal.borrow().current.verify_device_absent()?;
        if Instant::now() >= deadline {
            return Err(pending_stop(error.take()));
        }
        if let Some((guard, cold)) = cold_retirement {
            self.journal.borrow_mut().retirement_verified = true;
            self.journal.borrow_mut().verify()?;
            checked(guard.borrow_mut().close(false, Some(cold.as_ref())))?;
            self.journal.borrow_mut().save(|r| {
                r.guard = Model::empty(r.scope.clone());
                r.guard_pending = None;
            })?;
        }
        if let Some(e) = error {
            return Err(e);
        }
        if let Some(guard) = &self.guard {
            checked(guard.borrow().verify_terminal(false))?;
        }
        self.journal.borrow_mut().save(|r| {
            r.stopped = true;
            r.guard = Model::empty(r.scope.clone());
            r.guard_pending = None;
        })?;
        let completed = Rc::new(Completion {
            original: self.original.clone(),
            guard: self.guard.clone(),
            journal: self.journal.clone(),
        });
        completed.verify(scope)?;
        *self.completed.borrow_mut() = Some(completed);
        self.stopped = true;
        self.cold_guard = None;
        record_worker_timing(
            "worker closed",
            format!(
                "prepare_and_guard_ms={} dns_policy_ms={} routes_ms={} dns_restore_ms={} address_and_exit_ms={} retirement_ms={}",
                (guard_finished - stop_started).as_millis(),
                (dns_policy_finished - guard_finished).as_millis(),
                (routes_finished - dns_policy_finished).as_millis(),
                (dns_restore_finished - routes_finished).as_millis(),
                (worker_exited_at - dns_restore_finished).as_millis(),
                worker_exited_at.elapsed().as_millis(),
            ),
        );
        Ok(())
    }
}

// One real query handle over the original inherited worker pipe. The selected
// member supplies its source, target and name; no caller-defined probe endpoint.
pub(crate) struct WorkerProbe {
    original: Rc<Original>,
    journal: SharedJournal,
    guard: Rc<RefCell<Guard>>,
    rpc: Rc<RefCell<Option<Rpc>>>,
    slot: Slot,
    source: String,
    target: String,
    probe: Option<u64>,
}
impl WorkerProbe {
    fn call(&mut self, request: Value) -> io::Result<Value> {
        self.original.verify_live()?;
        self.journal.borrow_mut().verify()?;
        let reply = self
            .rpc
            .borrow_mut()
            .as_mut()
            .ok_or_else(failed)?
            .call(request, Duration::from_secs(1))?;
        self.original.verify_live()?;
        self.journal.borrow_mut().verify()?;
        Ok(reply)
    }
}
impl ProbeDatagram for WorkerProbe {
    fn send(&mut self, packet: &[u8]) -> io::Result<usize> {
        if self.probe.is_some()
            || packet.len() < 12
            || packet.len() > 4096
            || !self.guard.borrow().current.admitted
        {
            return Err(failed());
        }
        checked(
            self.guard
                .borrow_mut()
                .verify(|| self.original.verify_live()),
        )?;
        let reply=self.call(json!({"op":"probe_send","slot":slot_index(self.slot),"source":self.source,"target":self.target,"dns":STANDARD.encode(packet)}))?;
        self.probe = Some(
            reply["probe"]
                .as_u64()
                .filter(|id| *id > 0)
                .ok_or_else(failed)?,
        );
        Ok(packet.len())
    }
    fn receive(&mut self, packet: &mut [u8]) -> io::Result<usize> {
        let probe = self.probe.ok_or_else(failed)?;
        if !self.guard.borrow().current.admitted {
            return Err(failed());
        }
        let reply = self.call(json!({"op":"probe_poll","probe":probe}))?;
        if reply["probe"].as_u64() != Some(probe) {
            return Err(failed());
        }
        let encoded = match reply.get("dns") {
            None => return Err(io::ErrorKind::WouldBlock.into()),
            Some(Value::String(value)) if value.len() <= 5464 => value,
            _ => return Err(failed()),
        };
        let bytes = STANDARD.decode(encoded).map_err(|_| failed())?;
        if bytes.is_empty() {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        if bytes.len() > 4096 || bytes.len() > packet.len() {
            return Err(failed());
        }
        packet[..bytes.len()].copy_from_slice(&bytes);
        Ok(bytes.len())
    }
}
impl Drop for WorkerProbe {
    fn drop(&mut self) {
        if let Some(probe) = self.probe.take() {
            // Cancel a still-owned token on its SAME worker, including failure;
            // no reconnect, replacement process, synthetic ACK or retry socket.
            let _ = self.call(json!({"op":"probe_cancel","probe":probe}));
        }
    }
}

#[cfg(test)]
mod killswitch_publication_tests {
    use super::*;

    #[test]
    fn peer_receipt_requires_the_original_adapter_generation_and_socket() {
        let identity = InterfaceProof {
            guid: [7; 16],
            luid: 41,
            index: 42,
        };
        let socket = "192.0.2.10:51820".parse().unwrap();
        let reply = json!({
            "closed": false,
            "identity": identity_value(identity),
            "slot_stats": [{}, {"closed": false, "generation": 3}],
            "peer_endpoint": {"slot": 1, "generation": 3, "socket": socket},
        });
        verify_worker_peer_reply(&reply, identity, 1, 3, socket).unwrap();
        for (path, changed) in [
            ("/peer_endpoint/socket", json!("192.0.2.10:51821")),
            ("/peer_endpoint/socket", json!("192.0.2.11:51820")),
            ("/peer_endpoint/socket", json!("not-a-socket")),
            ("/peer_endpoint/slot", json!(0)),
            ("/peer_endpoint/generation", json!(2)),
            ("/slot_stats/1/generation", json!(4)),
            ("/slot_stats/1/closed", json!(true)),
            ("/identity/luid", json!(44)),
            ("/closed", json!(true)),
        ] {
            let mut disputed = reply.clone();
            *disputed.pointer_mut(path).unwrap() = changed;
            let expected = if path == "/peer_endpoint/socket" {
                Cause::PeerEndpointMismatch
            } else {
                Cause::PeerSessionIdentityChanged
            };
            assert_eq!(
                verify_worker_peer_reply(&disputed, identity, 1, 3, socket),
                Err(expected)
            );
        }
    }

    #[test]
    fn link_publication_requires_live_worker_on_both_sides() {
        let live = Cell::new(true);
        let writes = Cell::new(0);
        let authorize = || {
            if live.get() {
                Ok(())
            } else {
                Err(io::Error::other("worker exited"))
            }
        };
        let publish = || {
            writes.set(writes.get() + 1);
            live.set(false);
            Ok(())
        };

        let error = publish_worker_killswitch(true, authorize, publish).unwrap_err();
        assert_eq!(error.to_string(), "worker exited");
        assert_eq!(writes.get(), 1);
        assert!(publish_worker_killswitch(true, authorize, publish).is_err());
        assert_eq!(writes.get(), 1);
        assert!(publish_worker_killswitch(false, authorize, publish).is_ok());
        assert_eq!(writes.get(), 2);
    }
}
