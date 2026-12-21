//! Device-owned WFP protection. Static objects survive closing this session or
//! restarting a Nelomai service. BFE stop and OS shutdown remove them.
//! https://learn.microsoft.com/en-us/windows/win32/fwp/object-management
use crate::{
    kill_switch_diagnostics::{self as diagnostics, Operation, Outcome, Stage},
    split_bypasses::{Bypasses, LanScope},
    ServiceError,
};
use ipnet::IpNet;
use nelomai_client_tunnel::{intersect_route_prefixes, KillSwitchState};
use nelomai_contracts::{dispatcher as d, RuntimeSlot, PANEL_BACKUP_ADDRESS};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::c_void,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    os::windows::ffi::OsStrExt,
    path::{Path, PathBuf},
    ptr,
    rc::Rc,
};
use windows_sys::{
    core::GUID,
    Win32::{
        Foundation::*,
        NetworkManagement::WindowsFilteringPlatform::*,
        Security::Cryptography::{BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG},
        System::Rpc::RPC_C_AUTHN_WINNT,
    },
};

const PROVIDER: GUID = GUID::from_u128(0xa6c0b9f1_e9f1_403b_9bac_5fa80ac3c2f2);
const SUBLAYER: GUID = GUID::from_u128(0x24ca0bbb_cba3_4357_824b_95ddcc3a4b41);
const FILTER_NAMESPACE: u128 = 0xee3c4363_a0b4_4db6_983a_b02b00000000;
const NAME: &str = "Nelomai Kill Switch v1";
const MAX_RULES: u32 = 125_000;
const CONTENT_LABEL: u64 = 0x4e656c6f4b530001;
const HARD_BLOCK: u32 = FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT;
const PERMIT_WEIGHT: u64 = u64::MAX - 1;

#[derive(Clone)]
pub(crate) struct Images {
    control: [PathBuf; 2],
    engine: PathBuf,
    wireguard_driver: Option<Rc<super::member_files::PinnedPayload>>,
}

impl Images {
    pub(crate) fn from_layout(layout: &d::VerifiedLayout) -> io::Result<Self> {
        use nelomai_contracts::{ContainerManifestV1, RuntimeFileRole};
        use sha2::{Digest, Sha256};
        use std::{fs::File, io::Read};

        let filename = "nelomai-runtime.exe";
        let broker = &layout.broker.executable;
        let runtime_dir = broker
            .parent()
            .ok_or_else(unconfirmed)?
            .join("runtime")
            .join("engines")
            .join(match layout.identity.slot {
                RuntimeSlot::Latest => "latest",
                RuntimeSlot::Stable => "stable",
            })
            .join(&layout.identity.runtime_version);
        let runtime = runtime_dir.join(filename);
        for path in runtime.ancestors().take(6) {
            d::trusted(path, 0)?;
        }
        let manifest_path = layout.directory.join(d::MANIFEST_NAME);
        d::trusted(&manifest_path, 0)?;
        let mut bytes = Vec::new();
        File::open(manifest_path)?
            .take(1024 * 1024 + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() > 1024 * 1024
            || format!("{:x}", Sha256::digest(&bytes)) != layout.identity.manifest_sha256
        {
            return Err(unconfirmed());
        }
        let manifest: ContainerManifestV1 = serde_json::from_slice(&bytes)?;
        let slot = manifest
            .slots
            .iter()
            .find(|slot| slot.slot == layout.identity.slot)
            .ok_or_else(unconfirmed)?;
        let payload = slot
            .manifest
            .files
            .iter()
            .find(|file| file.path == filename && file.role == RuntimeFileRole::Executable)
            .ok_or_else(unconfirmed)?;
        if std::fs::metadata(&runtime)?.len() != payload.size_bytes
            || d::file_digest(&runtime)? != payload.sha256
        {
            return Err(unconfirmed());
        }
        let engine = layout.engine_path();
        let wireguard_driver = slot
            .manifest
            .files
            .iter()
            .find(|file| {
                file.path == "wireguard.dll" && file.role == RuntimeFileRole::SharedLibrary
            })
            .and_then(|file| {
                super::member_files::pin_runtime_payload(
                    &engine.with_file_name(&file.path),
                    file.size_bytes,
                    &file.sha256,
                )
                .ok()
                .map(Rc::new)
            });
        Ok(Self {
            control: [broker.clone(), runtime],
            engine,
            wireguard_driver,
        })
    }

    pub(crate) fn engine(&self) -> &Path {
        &self.engine
    }

    pub(super) fn wireguard_driver(&self) -> Option<&super::member_files::PinnedPayload> {
        self.wireguard_driver.as_deref()
    }

    #[cfg(test)]
    pub(super) fn test_images() -> Self {
        let image = std::env::current_exe().unwrap();
        Self {
            control: [image.clone(), image.clone()],
            engine: image,
            wireguard_driver: None,
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Link {
    pub luid: u64,
    pub index: u32,
}

pub(crate) fn unavailable() -> ServiceError {
    ServiceError::Backend("desktop_killswitch_unavailable".into())
}

pub(crate) fn service_error(error: io::Error) -> ServiceError {
    // Codes and stages only. WFP endpoint and executable identity stay local.
    if let Some(code) = error.raw_os_error() {
        super::install::record_service_message(
            "killswitch WFP",
            &format!("native_status={code:#x}"),
        );
    }
    ServiceError::Backend("desktop_killswitch_unconfirmed".into())
}

fn unconfirmed() -> io::Error {
    io::Error::other("windows_killswitch_unconfirmed")
}

#[derive(Clone, Copy)]
struct Generation {
    count: u32,
    weight: u16,
    endpoint_policy: Option<u64>,
    automatic_lan: Option<bool>,
}

#[derive(Default)]
struct ProtectionReadback {
    installed: bool,
    legacy_destination_permit: bool,
}

impl ProtectionReadback {
    fn status(self) -> io::Result<KillSwitchState> {
        if self.legacy_destination_permit {
            return Err(unconfirmed());
        }
        Ok(if self.installed {
            KillSwitchState::Enforced
        } else {
            KillSwitchState::Off
        })
    }
}

fn inspect_protection(operation: Option<Operation>) -> io::Result<ProtectionReadback> {
    let engine = observe(operation, Stage::WfpOpen, Engine::open())?;
    engine.transaction_with_diagnostics(operation, FWPM_TXN_READ_ONLY, |engine| {
        let Some(generation) = observe(operation, Stage::WfpInventory, engine.read_sublayer())?
        else {
            return Ok(ProtectionReadback::default());
        };
        // Losing a permit leaves a block. Losing or disabling any base block
        // means enforcement is unknown, even if the sublayer is still present.
        observe(
            operation,
            Stage::WfpReadback,
            (|| {
                for (index, layer) in LAYERS.into_iter().enumerate() {
                    let rule = engine.get_filter(index as u32)?;
                    validates(rule.get()?, index as u32, generation.count, layer, true)?;
                }
                Ok(())
            })(),
        )?;
        let mut legacy_destination_permit = false;
        observe(
            operation,
            Stage::WfpPriority,
            engine.inspect_priorities(generation, |rule, _| {
                // Legacy filters used the same destination-only shape for manual
                // bypasses and automatic LAN, even after the LAN route changed.
                if generation.automatic_lan.is_none() && is_destination_only_permit(rule) {
                    legacy_destination_permit = true;
                }
            }),
        )?;
        Ok(ProtectionReadback {
            installed: true,
            legacy_destination_permit,
        })
    })
}

pub(crate) fn present() -> io::Result<bool> {
    inspect_protection(None).map(|readback| readback.installed)
}

pub(crate) fn present_for(operation: Operation) -> io::Result<bool> {
    inspect_protection(Some(operation)).map(|readback| readback.installed)
}

pub(crate) fn status() -> io::Result<KillSwitchState> {
    let operation = Operation::Status;
    let state = diagnostics::io(
        operation,
        Stage::LegacyPermits,
        inspect_protection(Some(operation))?.status(),
    )?;
    let outcome = match state {
        KillSwitchState::Off => Outcome::Off,
        KillSwitchState::Enforced => Outcome::Enforced,
    };
    diagnostics::record(operation, Stage::Complete, outcome);
    Ok(state)
}

pub(crate) fn release() -> io::Result<KillSwitchState> {
    let operation = Operation::Release;
    diagnostics::io(operation, Stage::WfpOpen, Engine::open())?.transaction_with_diagnostics(
        Some(operation),
        0,
        |engine| diagnostics::io(operation, Stage::WfpRemove, engine.release_policy()),
    )?;
    if inspect_protection(Some(operation))?.installed {
        diagnostics::record(operation, Stage::WfpReadback, Outcome::Failed);
        return Err(unconfirmed());
    }
    diagnostics::record(operation, Stage::Complete, Outcome::Off);
    Ok(KillSwitchState::Off)
}

fn observe<T>(operation: Option<Operation>, stage: Stage, result: io::Result<T>) -> io::Result<T> {
    if let Some(operation) = operation {
        diagnostics::io(operation, stage, result)
    } else {
        result
    }
}

fn is_destination_only_permit(rule: &FWPM_FILTER0) -> bool {
    rule.action.r#type == FWP_ACTION_PERMIT
        && rule.numFilterConditions == 1
        && unsafe { rule.filterCondition.as_ref() }.is_some_and(|condition| {
            same(condition.fieldKey, FWPM_CONDITION_IP_REMOTE_ADDRESS)
                || same(condition.fieldKey, FWPM_CONDITION_IP_DESTINATION_ADDRESS)
        })
}

pub(super) fn retained_peer_policy(
    peer: SocketAddr,
    transport: Option<&Path>,
) -> io::Result<Option<u64>> {
    let operation = Operation::Publish;
    diagnostics::io(operation, Stage::WfpOpen, Engine::open())?.transaction_with_diagnostics(
        Some(operation),
        FWPM_TXN_READ_ONLY,
        |engine| {
            let Some(generation) =
                diagnostics::io(operation, Stage::WfpInventory, engine.read_sublayer())?
            else {
                return Ok(None);
            };
            diagnostics::io(
                operation,
                Stage::WfpReadback,
                inspect_peer_policy(engine, generation, peer, transport),
            )
        },
    )
}

fn inspect_peer_policy(
    engine: &Engine,
    generation: Generation,
    peer: SocketAddr,
    transport: Option<&Path>,
) -> io::Result<Option<u64>> {
    let images = transport
        .map(app_id)
        .transpose()?
        .into_iter()
        .collect::<Vec<_>>();
    let conditions = [
        Condition::Remote(peer.ip().into()),
        Condition::Protocol(17),
        Condition::Port(FWPM_CONDITION_IP_REMOTE_PORT, peer.port()),
        Condition::Image(0),
    ];
    let (ale, _ale_backing) = encode_conditions(&conditions[..3 + images.len()], &images)?;
    let (packet, _packet_backing) = encode_conditions(&conditions[..3], &[])?;
    let v6 = peer.is_ipv6();
    let layers = [Layer::Connect(v6), Layer::Receive(v6), Layer::Packet(v6)];
    let mut matched = [false; 3];
    let mut base_filter = 0;
    let mut observed = 0;
    engine.inspect_priorities(generation, |rule, index| {
        observed += 1;
        if index == 0 {
            base_filter = rule.filterId;
        }
        if index < LAYERS.len() as u32 {
            return;
        }
        if let Some(position) = layers
            .iter()
            .position(|layer| same(layer.native(), rule.layerKey))
        {
            let expected = if layers[position].ale() {
                &ale
            } else {
                &packet
            };
            if matches_peer_conditions(rule, expected) {
                matched[position] = true;
            }
        }
    })?;
    Ok((observed == generation.count
        && base_filter != 0
        && matched.into_iter().all(|matched| matched))
    .then_some(generation.endpoint_policy.unwrap_or(base_filter)))
}

fn matches_peer_conditions(rule: &FWPM_FILTER0, expected: &[FWPM_FILTER_CONDITION0]) -> bool {
    if rule.numFilterConditions as usize != expected.len() || rule.filterCondition.is_null() {
        return false;
    }
    let actual = unsafe { std::slice::from_raw_parts(rule.filterCondition, expected.len()) };
    expected.iter().all(|expected| {
        actual.iter().any(|actual| {
            let value = &actual.conditionValue;
            let want = &expected.conditionValue;
            if !same(actual.fieldKey, expected.fieldKey)
                || actual.matchType != expected.matchType
                || value.r#type != want.r#type
            {
                return false;
            }
            unsafe {
                match value.r#type {
                    FWP_UINT8 => value.Anonymous.uint8 == want.Anonymous.uint8,
                    FWP_UINT16 => value.Anonymous.uint16 == want.Anonymous.uint16,
                    FWP_V4_ADDR_MASK => value
                        .Anonymous
                        .v4AddrMask
                        .as_ref()
                        .zip(want.Anonymous.v4AddrMask.as_ref())
                        .is_some_and(|(value, want)| {
                            value.addr == want.addr && value.mask == want.mask
                        }),
                    FWP_V6_ADDR_MASK => value
                        .Anonymous
                        .v6AddrMask
                        .as_ref()
                        .zip(want.Anonymous.v6AddrMask.as_ref())
                        .is_some_and(|(value, want)| {
                            value.addr == want.addr && value.prefixLength == want.prefixLength
                        }),
                    FWP_BYTE_BLOB_TYPE => value
                        .Anonymous
                        .byteBlob
                        .as_ref()
                        .zip(want.Anonymous.byteBlob.as_ref())
                        .is_some_and(|(value, want)| {
                            blob(value, want.size as usize)
                                .ok()
                                .zip(blob(want, want.size as usize).ok())
                                .is_some_and(|(value, want)| value == want)
                        }),
                    _ => false,
                }
            }
        })
    })
}

#[cfg(test)]
pub(crate) fn replace(
    images: &Images,
    link: Option<Link>,
    bypasses: &[IpNet],
    peers: &[SocketAddr],
    transport: Option<&Path>,
    arm: bool,
    retain_endpoint_policy: Option<u64>,
) -> io::Result<()> {
    replace_scoped(
        images,
        link,
        &Bypasses::explicit(bypasses),
        peers,
        transport,
        arm,
        retain_endpoint_policy,
    )
}

pub(crate) fn replace_scoped(
    images: &Images,
    link: Option<Link>,
    bypasses: &Bypasses,
    peers: &[SocketAddr],
    transport: Option<&Path>,
    arm: bool,
    retain_endpoint_policy: Option<u64>,
) -> io::Result<()> {
    let operation = if arm {
        Operation::Arm
    } else {
        Operation::Publish
    };
    let rules = diagnostics::io(
        operation,
        Stage::Policy,
        Policy::new(images, link, bypasses, peers, transport),
    )?;
    let engine = diagnostics::io(operation, Stage::WfpOpen, Engine::open())?;
    engine.transaction_with_diagnostics(Some(operation), 0, |engine| {
        let previous = diagnostics::io(operation, Stage::WfpInventory, engine.read_sublayer())?;
        if !arm && previous.is_none() && retain_endpoint_policy.is_none() {
            return Ok(());
        }
        let endpoint_policy = diagnostics::io(
            operation,
            Stage::Policy,
            (|| {
                if let Some(retained) = retain_endpoint_policy {
                    let [peer] = peers else {
                        return Err(unconfirmed());
                    };
                    let previous = previous.ok_or_else(unconfirmed)?;
                    if arm
                        || inspect_peer_policy(engine, previous, *peer, transport)?
                            != Some(retained)
                    {
                        return Err(unconfirmed());
                    }
                    Ok(retained)
                } else {
                    new_endpoint_policy()
                }
            })(),
        )?;
        diagnostics::io(operation, Stage::WfpRemove, engine.remove_policy())?;
        diagnostics::io(
            operation,
            Stage::WfpInstall,
            engine.install(&rules, endpoint_policy, bypasses.automatic_lan),
        )?;
        let generation = diagnostics::io(
            operation,
            Stage::WfpReadback,
            engine
                .read_sublayer()
                .and_then(|value| value.ok_or_else(unconfirmed)),
        )?;
        if generation.count as usize != rules.rows.len()
            || generation.endpoint_policy != Some(endpoint_policy)
            || generation.automatic_lan != Some(bypasses.automatic_lan)
        {
            diagnostics::record(operation, Stage::WfpReadback, Outcome::Failed);
            return Err(unconfirmed());
        }
        diagnostics::io(
            operation,
            Stage::WfpPriority,
            engine.verify_priorities(generation),
        )?;
        diagnostics::io(operation, Stage::LanRoutes, verify_scoped_lan(bypasses))
    })
}

fn new_endpoint_policy() -> io::Result<u64> {
    let mut bytes = [0; 8];
    let status = unsafe {
        BCryptGenRandom(
            ptr::null_mut(),
            bytes.as_mut_ptr(),
            bytes.len() as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if status != STATUS_SUCCESS {
        return Err(unconfirmed());
    }
    // Keep random IDs distinct from the ordinary legacy WFP filter IDs.
    Ok(u64::from_ne_bytes(bytes) | (1 << 63))
}

pub(crate) fn update_blocked_split(
    options: &nelomai_client_tunnel::DesktopTunnelOptions,
) -> Result<KillSwitchState, ServiceError> {
    if !present_for(Operation::Publish).map_err(service_error)? {
        return Ok(KillSwitchState::Off);
    }
    update_scoped_bypasses(&crate::split_bypasses::resolve_windows(options)?).map_err(service_error)
}

#[cfg(test)]
fn update_bypasses(bypasses: &[IpNet]) -> io::Result<KillSwitchState> {
    update_scoped_bypasses(&Bypasses::explicit(bypasses))
}

fn update_scoped_bypasses(bypasses: &Bypasses) -> io::Result<KillSwitchState> {
    let revision = revise_bypasses(
        LinkRevision::Retire,
        |_, _, _| Ok(bypasses.clone()),
        &mut false,
    )?;
    Ok(match revision {
        Some(_) => KillSwitchState::Enforced,
        None => KillSwitchState::Off,
    })
}

pub(super) struct LiveBypassReceipt {
    endpoint_policy: u64,
    pub(super) previous: Bypasses,
    pub(super) write_attempted: bool,
}

#[cfg(test)]
fn stage_live_bypasses(
    link: Link,
    requested: &[IpNet],
    receipt: &mut Option<LiveBypassReceipt>,
) -> io::Result<()> {
    stage_live_scoped_bypasses(link, &Bypasses::explicit(requested), receipt)
}

pub(super) fn stage_live_scoped_bypasses(
    link: Link,
    requested: &Bypasses,
    receipt: &mut Option<LiveBypassReceipt>,
) -> io::Result<()> {
    let mut write_attempted = false;
    let result = revise_bypasses(
        LinkRevision::Verify(link),
        |endpoint_policy, previous, _| {
            if let Some(receipt) = receipt {
                if receipt.endpoint_policy != endpoint_policy {
                    return Err(unconfirmed());
                }
            } else {
                // Retain the verified guard identity for the final update.
                *receipt = Some(LiveBypassReceipt {
                    endpoint_policy,
                    previous: previous.clone(),
                    write_attempted: false,
                });
            }
            Ok(previous.restricted_to(requested))
        },
        &mut write_attempted,
    );
    if let Some(receipt) = receipt {
        receipt.write_attempted |= write_attempted;
    }
    result?.ok_or_else(unconfirmed)
}

#[cfg(test)]
fn set_live_bypasses(
    link: Link,
    requested: &[IpNet],
    receipt: &mut LiveBypassReceipt,
) -> io::Result<()> {
    set_live_scoped_bypasses(link, &Bypasses::explicit(requested), receipt)
}

pub(super) fn set_live_scoped_bypasses(
    link: Link,
    requested: &Bypasses,
    receipt: &mut LiveBypassReceipt,
) -> io::Result<()> {
    let expected_policy = receipt.endpoint_policy;
    revise_bypasses(
        LinkRevision::Verify(link),
        |endpoint_policy, _, _| {
            if expected_policy != endpoint_policy {
                return Err(unconfirmed());
            }
            Ok(requested.clone())
        },
        &mut receipt.write_attempted,
    )?
    .ok_or_else(unconfirmed)
}

pub(super) fn revalidate_automatic_lan(
    resolve: impl FnOnce() -> io::Result<Vec<LanScope>>,
) -> io::Result<()> {
    let mut discovery_error = None;
    revise_bypasses(
        LinkRevision::Preserve,
        |_, previous, legacy| {
            let mut next = previous.clone();
            if !previous.automatic_lan && previous.lan.is_empty() && legacy.is_empty() {
                return Ok(next);
            }
            let current = match resolve() {
                Ok(lan) => lan,
                Err(error) => {
                    discovery_error = Some(error);
                    Vec::new()
                }
            };
            next.lan = if previous.automatic_lan {
                current
            } else if legacy.is_empty() {
                previous
                    .restricted_to(&Bypasses {
                        lan: current,
                        ..Bypasses::default()
                    })
                    .lan
            } else {
                restricted_legacy_lan(legacy, &current)
            };
            if let Err(error) = validate_bypasses(&next) {
                next.lan.clear();
                discovery_error = Some(error);
            }
            Ok(next)
        },
        &mut false,
    )?;
    // Report failed discovery after committing the empty LAN projection so
    // the caller can retry without keeping the old automatic permits open.
    diagnostics::io(
        Operation::Publish,
        Stage::LanRoutes,
        discovery_error.map_or(Ok(()), Err),
    )
}

fn restricted_legacy_lan(legacy: &[IpNet], current: &[LanScope]) -> Vec<LanScope> {
    let mut groups: BTreeMap<_, Vec<_>> = BTreeMap::new();
    for scope in current {
        groups
            .entry((scope.luid, scope.index, scope.compartment))
            .or_default()
            .push(scope.prefix);
    }
    groups
        .into_iter()
        .flat_map(|((luid, index, compartment), routes)| {
            intersect_route_prefixes(legacy.iter().copied(), routes)
                .into_iter()
                .map(move |prefix| LanScope {
                    prefix,
                    luid,
                    index,
                    compartment,
                })
        })
        .collect()
}

#[derive(Clone, Copy)]
enum LinkRevision {
    Retire,
    Verify(Link),
    Preserve,
}

fn revise_bypasses(
    link_revision: LinkRevision,
    desired: impl FnOnce(u64, &Bypasses, &[IpNet]) -> io::Result<Bypasses>,
    write_attempted: &mut bool,
) -> io::Result<Option<()>> {
    let operation = Operation::Publish;
    let engine = diagnostics::io(operation, Stage::WfpOpen, Engine::open())?;
    let readback_mismatch = || {
        diagnostics::record(operation, Stage::WfpReadback, Outcome::Failed);
        unconfirmed()
    };
    let revision = engine.transaction_with_diagnostics(Some(operation), 0, |engine| {
        let Some(old) = diagnostics::io(operation, Stage::WfpInventory, engine.read_sublayer())?
        else {
            return Ok(None);
        };
        let old_count = old.count;
        diagnostics::io(operation, Stage::WfpPriority, engine.verify_priorities(old))?;
        let mut retained = Vec::new();
        let mut old_links = BTreeSet::new();
        let mut layer_links = [0; LAYERS.len()];
        let mut layer_bypasses: [BTreeSet<IpNet>; LAYERS.len()] = Default::default();
        let mut layer_lan: [BTreeMap<LanScope, u8>; LAYERS.len()] = Default::default();
        for index in 0..old_count {
            let rule = diagnostics::io(operation, Stage::WfpReadback, engine.get_filter(index))?;
            let raw = diagnostics::io(operation, Stage::WfpReadback, rule.get())?;
            let layer =
                diagnostics::io(operation, Stage::WfpReadback, layer_for_filter(raw, index))?;
            let block = index < LAYERS.len() as u32;
            diagnostics::io(
                operation,
                Stage::WfpReadback,
                validates(raw, index, old_count, layer, block),
            )?;
            let layer_index = LAYERS
                .iter()
                .position(|known| same(known.native(), raw.layerKey))
                .ok_or_else(readback_mismatch)?;
            match diagnostics::io(
                operation,
                Stage::WfpReadback,
                filter_role(raw, layer, block),
            )? {
                FilterRole::Split(network) => {
                    if !layer_bypasses[layer_index].insert(network) {
                        return Err(readback_mismatch());
                    }
                }
                FilterRole::Lan(scope, arrival) => {
                    let directions = layer_lan[layer_index].entry(scope).or_default();
                    let bit = if arrival { 2 } else { 1 };
                    if old.automatic_lan.is_none() || *directions & bit != 0 {
                        return Err(readback_mismatch());
                    }
                    *directions |= bit;
                }
                FilterRole::Link(luid, index) => match link_revision {
                    LinkRevision::Verify(link) => {
                        if luid != link.luid || index.is_some_and(|index| index != link.index) {
                            return Err(readback_mismatch());
                        }
                        layer_links[layer_index] += 1;
                        retained.push(rule);
                    }
                    LinkRevision::Retire => {
                        old_links.insert(luid);
                    }
                    LinkRevision::Preserve => retained.push(rule),
                },
                FilterRole::Retain => retained.push(rule),
            }
        }
        if matches!(link_revision, LinkRevision::Verify(_))
            && layer_links != [2, 2, 1, 1, 2, 2, 1, 1]
        {
            return Err(readback_mismatch());
        }
        // The manager/engine also checks route ownership. Here independently
        // reject live instances of the exact old WFP interface permits.
        for &luid in &old_links {
            diagnostics::io(operation, Stage::WorkerIdentity, require_absent_link(luid))?;
        }
        if !layer_bypasses[..4]
            .iter()
            .all(|layer| layer == &layer_bypasses[0])
            || !layer_bypasses[4..]
                .iter()
                .all(|layer| layer == &layer_bypasses[4])
        {
            return Err(readback_mismatch());
        }
        for (index, directions) in layer_lan.iter().enumerate() {
            let first = index - index % 4;
            let expected = if LAYERS[index].ale() { 3 } else { 1 };
            if directions.values().any(|&observed| observed != expected)
                || !directions.keys().eq(layer_lan[first].keys())
            {
                return Err(readback_mismatch());
            }
        }
        let destination_only: Vec<_> = layer_bypasses[0]
            .iter()
            .chain(&layer_bypasses[4])
            .copied()
            .collect();
        let (previous, legacy) = if let Some(automatic_lan) = old.automatic_lan {
            (
                Bypasses {
                    explicit: destination_only,
                    lan: layer_lan[0]
                        .keys()
                        .chain(layer_lan[4].keys())
                        .copied()
                        .collect(),
                    automatic_lan,
                },
                Vec::new(),
            )
        } else {
            // Legacy filters merged the explicit masks with automatic LAN.
            // Their masks can only survive as currently verified LAN scopes.
            (Bypasses::default(), destination_only)
        };
        let base_filter = retained
            .first()
            .and_then(|filter| filter.get().ok())
            .map(|filter| filter.filterId)
            .filter(|&id| id != 0)
            .ok_or_else(readback_mismatch)?;
        let endpoint_policy = old.endpoint_policy.unwrap_or(base_filter);
        let mut bypasses = diagnostics::io(
            operation,
            Stage::Policy,
            desired(endpoint_policy, &previous, &legacy),
        )?;
        bypasses.explicit.sort_unstable();
        bypasses.explicit.dedup();
        bypasses.lan.sort_unstable();
        bypasses.lan.dedup();
        if old.automatic_lan.is_some() && old_links.is_empty() && bypasses == previous {
            diagnostics::io(operation, Stage::LanRoutes, verify_scoped_lan(&bypasses))?;
            return Ok(Some(()));
        }
        let split = diagnostics::io(operation, Stage::Policy, bypass_rules(&bypasses))?;
        let count = u32::try_from(retained.len() + split.len()).map_err(|_| unconfirmed())?;
        if count > MAX_RULES {
            diagnostics::record(operation, Stage::Policy, Outcome::Failed);
            return Err(unconfirmed());
        }
        // A failed native write or lost commit result still requires recovery.
        *write_attempted = true;
        diagnostics::io(
            operation,
            Stage::WfpRemove,
            engine.delete_generation(old_count),
        )?;
        diagnostics::io(
            operation,
            Stage::WfpInstall,
            engine.create_generation(count, endpoint_policy, bypasses.automatic_lan),
        )?;
        for (index, filter) in retained.iter().enumerate() {
            diagnostics::io(
                operation,
                Stage::WfpInstall,
                engine.add_filter(index as u32, count, *filter.get()?),
            )?;
        }
        for (index, rule) in split.iter().enumerate() {
            diagnostics::io(
                operation,
                Stage::WfpInstall,
                engine.add_rule((retained.len() + index) as u32, count, rule, &[]),
            )?;
        }
        let generation = diagnostics::io(
            operation,
            Stage::WfpReadback,
            engine
                .read_sublayer()
                .and_then(|value| value.ok_or_else(unconfirmed)),
        )?;
        if generation.count != count
            || generation.endpoint_policy != Some(endpoint_policy)
            || generation.automatic_lan != Some(bypasses.automatic_lan)
        {
            return Err(readback_mismatch());
        }
        diagnostics::io(
            operation,
            Stage::WfpReadback,
            engine.verify_generation(count),
        )?;
        diagnostics::io(
            operation,
            Stage::WfpPriority,
            engine.verify_priorities(generation),
        )?;
        diagnostics::io(operation, Stage::LanRoutes, verify_scoped_lan(&bypasses))?;
        Ok(Some(()))
    })?;
    Ok(revision)
}

fn verify_scoped_lan(bypasses: &Bypasses) -> io::Result<()> {
    if bypasses.lan.is_empty() {
        return Ok(());
    }
    crate::split_bypasses::verify_live_lan(&bypasses.lan)
}

fn require_absent_link(luid: u64) -> io::Result<()> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{GetIfEntry2, MIB_IF_ROW2};
    let mut row = MIB_IF_ROW2::default();
    row.InterfaceLuid.Value = luid;
    match unsafe { GetIfEntry2(&mut row) } {
        ERROR_FILE_NOT_FOUND | ERROR_NOT_FOUND => Ok(()),
        NO_ERROR => Err(unconfirmed()),
        code => check(code),
    }
}

fn layer_for_filter(raw: &FWPM_FILTER0, index: u32) -> io::Result<Layer> {
    let layer = LAYERS
        .into_iter()
        .find(|layer| same(layer.native(), raw.layerKey))
        .ok_or_else(unconfirmed)?;
    if LAYERS
        .get(index as usize)
        .is_some_and(|base| !same(base.native(), layer.native()))
    {
        return Err(unconfirmed());
    }
    Ok(layer)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum FilterRole {
    Retain,
    Split(IpNet),
    Lan(LanScope, bool),
    Link(u64, Option<u32>),
}

fn filter_role(raw: &FWPM_FILTER0, layer: Layer, block: bool) -> io::Result<FilterRole> {
    if block {
        return Ok(FilterRole::Retain);
    }
    if raw.numFilterConditions == 0 || raw.numFilterConditions > 4 || raw.filterCondition.is_null()
    {
        return Err(unconfirmed());
    }
    let conditions = unsafe {
        std::slice::from_raw_parts(raw.filterCondition, raw.numFilterConditions as usize)
    };
    let match_field = |field| {
        conditions
            .iter()
            .find(|condition| same(condition.fieldKey, field))
    };
    let remote = if matches!(layer, Layer::Forward(_)) {
        FWPM_CONDITION_IP_DESTINATION_ADDRESS
    } else {
        FWPM_CONDITION_IP_REMOTE_ADDRESS
    };
    if conditions.len() == 1 {
        if let Some(condition) = match_field(remote) {
            return Ok(FilterRole::Split(decode_network(condition, layer.ipv6())?));
        }
    }
    let link_fields = [
        FWPM_CONDITION_IP_LOCAL_INTERFACE,
        FWPM_CONDITION_IP_ARRIVAL_INTERFACE,
        FWPM_CONDITION_IP_NEXTHOP_INTERFACE,
        FWPM_CONDITION_IP_FORWARD_INTERFACE,
    ];
    let mut link = link_fields.into_iter().filter_map(match_field);
    let compartment = match_field(FWPM_CONDITION_COMPARTMENT_ID);
    if let Some(condition) = link.next() {
        if link.next().is_some()
            || condition.matchType != FWP_MATCH_EQUAL
            || condition.conditionValue.r#type != FWP_UINT64
        {
            return Err(unconfirmed());
        }
        let luid = unsafe { condition.conditionValue.Anonymous.uint64.as_ref() }
            .copied()
            .filter(|luid| *luid != 0)
            .ok_or_else(unconfirmed)?;
        if let Some(address) = match_field(remote) {
            let arrival = same(condition.fieldKey, FWPM_CONDITION_IP_ARRIVAL_INTERFACE);
            let (luid_key, index_key) = lan_interface_fields(layer, arrival);
            if conditions.len() != 4 || !same(condition.fieldKey, luid_key) {
                return Err(unconfirmed());
            }
            let index = decode_nonzero_u32(match_field(index_key).ok_or_else(unconfirmed)?)?;
            let compartment = decode_nonzero_u32(compartment.ok_or_else(unconfirmed)?)?;
            let prefix = decode_network(address, layer.ipv6())?;
            if prefix.prefix_len() == 0 {
                return Err(unconfirmed());
            }
            return Ok(FilterRole::Lan(
                LanScope {
                    prefix,
                    luid,
                    index,
                    compartment,
                },
                arrival,
            ));
        }
        let index = if matches!(layer, Layer::Packet(_)) {
            let index = match_field(FWPM_CONDITION_INTERFACE_INDEX).ok_or_else(unconfirmed)?;
            if conditions.len() != 2 {
                return Err(unconfirmed());
            }
            Some(decode_nonzero_u32(index)?)
        } else if conditions.len() != 1 {
            return Err(unconfirmed());
        } else {
            None
        };
        return Ok(FilterRole::Link(luid, index));
    }
    if compartment.is_some()
        || (conditions.len() == 1
            && !match_field(FWPM_CONDITION_FLAGS).is_some_and(|condition| {
                condition.matchType == FWP_MATCH_FLAGS_ALL_SET
                    && condition.conditionValue.r#type == FWP_UINT32
                    && unsafe { condition.conditionValue.Anonymous.uint32 }
                        == FWP_CONDITION_FLAG_IS_LOOPBACK
            }))
    {
        return Err(unconfirmed());
    }
    Ok(FilterRole::Retain)
}

fn decode_nonzero_u32(condition: &FWPM_FILTER_CONDITION0) -> io::Result<u32> {
    if condition.conditionValue.r#type == FWP_UINT32 && condition.matchType == FWP_MATCH_EQUAL {
        let value = unsafe { condition.conditionValue.Anonymous.uint32 };
        if value != 0 {
            return Ok(value);
        }
    }
    Err(unconfirmed())
}

fn decode_network(condition: &FWPM_FILTER_CONDITION0, ipv6: bool) -> io::Result<IpNet> {
    let kind = if ipv6 {
        FWP_V6_ADDR_MASK
    } else {
        FWP_V4_ADDR_MASK
    };
    if condition.matchType != FWP_MATCH_EQUAL || condition.conditionValue.r#type != kind {
        return Err(unconfirmed());
    }
    let network = if ipv6 {
        let mask = unsafe { condition.conditionValue.Anonymous.v6AddrMask.as_ref() }
            .ok_or_else(unconfirmed)?;
        IpNet::V6(
            ipnet::Ipv6Net::new(Ipv6Addr::from(mask.addr), mask.prefixLength)
                .map_err(|_| unconfirmed())?,
        )
    } else {
        let mask = unsafe { condition.conditionValue.Anonymous.v4AddrMask.as_ref() }
            .ok_or_else(unconfirmed)?;
        let network = ipnet::Ipv4Net::new(Ipv4Addr::from(mask.addr), mask.mask.count_ones() as u8)
            .map_err(|_| unconfirmed())?;
        if u32::from(network.netmask()) != mask.mask {
            return Err(unconfirmed());
        }
        IpNet::V4(network)
    };
    if network != network.trunc() {
        return Err(unconfirmed());
    }
    Ok(network)
}

fn split_condition(layer: Layer, net: IpNet) -> Condition {
    if matches!(layer, Layer::Forward(_)) {
        Condition::ForwardDestination(net)
    } else {
        Condition::Remote(net)
    }
}

fn lan_interface_fields(layer: Layer, arrival: bool) -> (GUID, GUID) {
    match layer {
        Layer::Connect(_) | Layer::Receive(_) if arrival => (
            FWPM_CONDITION_IP_ARRIVAL_INTERFACE,
            FWPM_CONDITION_ARRIVAL_INTERFACE_INDEX,
        ),
        Layer::Connect(_) | Layer::Receive(_) => (
            FWPM_CONDITION_IP_NEXTHOP_INTERFACE,
            FWPM_CONDITION_NEXTHOP_INTERFACE_INDEX,
        ),
        Layer::Packet(_) => (
            FWPM_CONDITION_IP_LOCAL_INTERFACE,
            FWPM_CONDITION_INTERFACE_INDEX,
        ),
        Layer::Forward(_) => (
            FWPM_CONDITION_IP_FORWARD_INTERFACE,
            FWPM_CONDITION_DESTINATION_INTERFACE_INDEX,
        ),
    }
}

fn validate_bypasses(bypasses: &Bypasses) -> io::Result<()> {
    if bypasses.explicit.len().saturating_add(bypasses.lan.len()) > 16_384
        || bypasses.explicit.iter().any(|net| *net != net.trunc())
        || bypasses.lan.iter().any(|scope| {
            scope.luid == 0
                || scope.index == 0
                || scope.compartment == 0
                || scope.prefix.prefix_len() == 0
                || scope.prefix != scope.prefix.trunc()
        })
    {
        return Err(unconfirmed());
    }
    Ok(())
}

fn bypass_rules(bypasses: &Bypasses) -> io::Result<Vec<Rule>> {
    validate_bypasses(bypasses)?;
    let explicit: BTreeSet<_> = bypasses.explicit.iter().copied().collect();
    let lan: BTreeSet<_> = bypasses.lan.iter().copied().collect();
    let mut rules = Vec::new();
    for layer in LAYERS {
        for &prefix in explicit
            .iter()
            .filter(|net| net.addr().is_ipv6() == layer.ipv6())
        {
            rules.push(Rule {
                layer,
                conditions: vec![split_condition(layer, prefix)],
            });
        }
        for scope in lan
            .iter()
            .filter(|scope| scope.prefix.addr().is_ipv6() == layer.ipv6())
        {
            let directions: &[bool] = if layer.ale() {
                &[false, true]
            } else {
                &[false]
            };
            for &arrival in directions {
                let (luid_key, index_key) = lan_interface_fields(layer, arrival);
                rules.push(Rule {
                    layer,
                    conditions: vec![
                        split_condition(layer, scope.prefix),
                        Condition::Interface(luid_key, scope.luid),
                        Condition::Index(index_key, scope.index),
                        Condition::Compartment(scope.compartment),
                    ],
                });
            }
        }
    }
    Ok(rules)
}

#[derive(Clone, Copy)]
enum Layer {
    Connect(bool),
    Receive(bool),
    Packet(bool),
    Forward(bool),
}

const LAYERS: [Layer; 8] = [
    Layer::Connect(false),
    Layer::Receive(false),
    Layer::Packet(false),
    Layer::Forward(false),
    Layer::Connect(true),
    Layer::Receive(true),
    Layer::Packet(true),
    Layer::Forward(true),
];

impl Layer {
    fn native(self) -> GUID {
        match self {
            Self::Connect(false) => FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            Self::Receive(false) => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
            Self::Packet(false) => FWPM_LAYER_OUTBOUND_TRANSPORT_V4,
            Self::Connect(true) => FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            Self::Receive(true) => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
            Self::Packet(true) => FWPM_LAYER_OUTBOUND_TRANSPORT_V6,
            Self::Forward(false) => FWPM_LAYER_IPFORWARD_V4,
            Self::Forward(true) => FWPM_LAYER_IPFORWARD_V6,
        }
    }

    fn ipv6(self) -> bool {
        match self {
            Self::Connect(v6) | Self::Receive(v6) | Self::Packet(v6) | Self::Forward(v6) => v6,
        }
    }

    fn ale(self) -> bool {
        matches!(self, Self::Connect(_) | Self::Receive(_))
    }
}

#[derive(Clone, Copy)]
enum Condition {
    Flag(u32),
    Interface(GUID, u64),
    Index(GUID, u32),
    Compartment(u32),
    Remote(IpNet),
    ForwardDestination(IpNet),
    Protocol(u8),
    Port(GUID, u16),
    Image(usize),
}

struct Rule {
    layer: Layer,
    conditions: Vec<Condition>,
}

struct Policy {
    images: Vec<Memory<FWP_BYTE_BLOB>>,
    rows: Vec<Rule>,
}

impl Policy {
    fn new(
        images: &Images,
        link: Option<Link>,
        bypasses: &Bypasses,
        peers: &[SocketAddr],
        transport: Option<&Path>,
    ) -> io::Result<Self> {
        if link.is_some_and(|link| link.luid == 0 || link.index == 0)
            || peers.len() > 2
            || peers
                .iter()
                .any(|peer| peer.ip().is_unspecified() || peer.port() == 0)
        {
            return Err(unconfirmed());
        }
        let mut app_ids = images
            .control
            .iter()
            .map(|path| app_id(path))
            .collect::<io::Result<Vec<_>>>()?;
        if let Some(path) = transport {
            app_ids.push(app_id(path)?);
        }
        let mut policy = Self {
            images: app_ids,
            rows: LAYERS
                .into_iter()
                .map(|layer| Rule {
                    layer,
                    conditions: if matches!(layer, Layer::Forward(_)) {
                        vec![Condition::Flag(FWP_CONDITION_FLAG_IS_OUTBOUND_PASS_THRU)]
                    } else {
                        Vec::new()
                    },
                })
                .collect(),
        };
        for layer in LAYERS {
            if matches!(layer, Layer::Forward(_)) {
                // Outbound transport has the local/source interface. The IP
                // forwarding layer exposes the actual egress if Windows
                // forwards a local-origin packet via another (weak-host) path.
                if let Some(link) = link {
                    policy.permit(
                        layer,
                        [Condition::Interface(
                            FWPM_CONDITION_IP_FORWARD_INTERFACE,
                            link.luid,
                        )],
                    );
                }
                continue;
            }
            policy.permit(layer, [Condition::Flag(FWP_CONDITION_FLAG_IS_LOOPBACK)]);
            if let Some(link) = link {
                match layer {
                    Layer::Connect(_) => {
                        policy.permit(
                            layer,
                            [Condition::Interface(
                                FWPM_CONDITION_IP_NEXTHOP_INTERFACE,
                                link.luid,
                            )],
                        );
                        // An inbound packet of an outbound flow can be reauthorized here.
                        policy.permit(
                            layer,
                            [Condition::Interface(
                                FWPM_CONDITION_IP_ARRIVAL_INTERFACE,
                                link.luid,
                            )],
                        );
                    }
                    Layer::Receive(_) => {
                        policy.permit(
                            layer,
                            [Condition::Interface(
                                FWPM_CONDITION_IP_ARRIVAL_INTERFACE,
                                link.luid,
                            )],
                        );
                        policy.permit(
                            layer,
                            [Condition::Interface(
                                FWPM_CONDITION_IP_NEXTHOP_INTERFACE,
                                link.luid,
                            )],
                        );
                    }
                    Layer::Forward(_) => unreachable!("forward layer handled above"),
                    Layer::Packet(_) => {
                        policy.permit(
                            layer,
                            [
                                Condition::Index(FWPM_CONDITION_INTERFACE_INDEX, link.index),
                                Condition::Interface(FWPM_CONDITION_IP_LOCAL_INTERFACE, link.luid),
                            ],
                        );
                    }
                }
            }
            policy.network_configuration(layer);
            for peer in peers.iter().filter(|peer| peer.is_ipv6() == layer.ipv6()) {
                let image = (transport.is_some() && layer.ale()).then_some(2);
                policy.socket(layer, *peer, 17, image);
            }
            if !layer.ipv6() {
                let panel = SocketAddr::new(IpAddr::V4(PANEL_BACKUP_ADDRESS), 443);
                if layer.ale() {
                    policy.socket(layer, panel, 6, Some(0));
                    policy.socket(layer, panel, 6, Some(1));
                } else {
                    policy.socket(layer, panel, 6, None);
                }
            }
        }
        policy.rows.extend(bypass_rules(bypasses)?);
        if policy.rows.len() > MAX_RULES as usize {
            return Err(unconfirmed());
        }
        Ok(policy)
    }

    fn permit<const N: usize>(&mut self, layer: Layer, conditions: [Condition; N]) {
        self.rows.push(Rule {
            layer,
            conditions: conditions.into(),
        });
    }

    fn socket(&mut self, layer: Layer, peer: SocketAddr, protocol: u8, image: Option<usize>) {
        let mut conditions = vec![
            Condition::Remote(peer.ip().into()),
            Condition::Protocol(protocol),
            Condition::Port(FWPM_CONDITION_IP_REMOTE_PORT, peer.port()),
        ];
        conditions.extend(image.map(Condition::Image));
        self.rows.push(Rule { layer, conditions });
    }

    fn network_configuration(&mut self, layer: Layer) {
        let (local, remote) = if layer.ipv6() { (546, 547) } else { (68, 67) };
        let mut dhcp = vec![
            Condition::Protocol(17),
            Condition::Port(FWPM_CONDITION_IP_LOCAL_PORT, local),
            Condition::Port(FWPM_CONDITION_IP_REMOTE_PORT, remote),
        ];
        if !matches!(layer, Layer::Receive(_)) {
            let destination = if layer.ipv6() {
                "ff02::1:2/128"
            } else {
                "255.255.255.255/32"
            };
            dhcp.push(Condition::Remote(
                destination.parse().expect("fixed DHCP destination"),
            ));
        }
        self.rows.push(Rule {
            layer,
            conditions: dhcp,
        });
        if layer.ipv6() {
            for network in ["fe80::/10", "ff02::/16"] {
                for kind in if matches!(layer, Layer::Receive(_)) {
                    [134, 135, 136]
                } else {
                    [133, 135, 136]
                } {
                    self.permit(
                        layer,
                        [
                            Condition::Remote(network.parse().expect("fixed ND scope")),
                            Condition::Protocol(58),
                            // WFP aliases ICMP type to the local-port field.
                            Condition::Port(FWPM_CONDITION_IP_LOCAL_PORT, kind),
                        ],
                    );
                }
            }
        }
    }
}

/// A dynamic session close removes its filters via an implicit write. Its
/// wait is not bounded by txnWaitTimeoutInMSec. Test write admission on a
/// separate ordinary session before retiring a timed-out owner. No filters
/// are changed and this probe grants no ownership or cleanup authority.
pub(super) fn retirement_ready() -> io::Result<bool> {
    let probe = Engine::open_with_wait(250)?;
    let result = unsafe { FwpmTransactionBegin0(probe.0, 0) };
    if result == crate::member_diagnostic::FWP_E_TIMEOUT {
        return Ok(false);
    }
    check(result)?;
    check(unsafe { FwpmTransactionAbort0(probe.0) })?;
    Ok(true)
}

struct Engine(HANDLE);

impl Engine {
    fn open() -> io::Result<Self> {
        Self::open_with_wait(2500)
    }

    fn open_with_wait(wait_ms: u32) -> io::Result<Self> {
        let mut handle = ptr::null_mut();
        let session = FWPM_SESSION0 {
            txnWaitTimeoutInMSec: wait_ms,
            ..Default::default()
        };
        check(unsafe {
            FwpmEngineOpen0(
                ptr::null(),
                RPC_C_AUTHN_WINNT,
                ptr::null(),
                &session,
                &mut handle,
            )
        })?;
        if handle.is_null() {
            return Err(unconfirmed());
        }
        Ok(Self(handle))
    }

    #[cfg(test)]
    fn transaction<T>(&self, flags: u32, f: impl FnOnce(&Self) -> io::Result<T>) -> io::Result<T> {
        self.transaction_with_diagnostics(None, flags, f)
    }

    fn transaction_with_diagnostics<T>(
        &self,
        operation: Option<Operation>,
        flags: u32,
        f: impl FnOnce(&Self) -> io::Result<T>,
    ) -> io::Result<T> {
        observe(
            operation,
            Stage::WfpBegin,
            check(unsafe { FwpmTransactionBegin0(self.0, flags) }),
        )?;
        let result = f(self).and_then(|value| {
            observe(
                operation,
                Stage::WfpCommit,
                check(unsafe { FwpmTransactionCommit0(self.0) }),
            )?;
            Ok(value)
        });
        if result.is_err() {
            unsafe { FwpmTransactionAbort0(self.0) };
        }
        result
    }

    fn verify_priorities(&self, generation: Generation) -> io::Result<()> {
        self.inspect_priorities(generation, |_, _| {})
    }

    fn inspect_priorities(
        &self,
        generation: Generation,
        mut owned: impl FnMut(&FWPM_FILTER0, u32),
    ) -> io::Result<()> {
        // Match the existing worker/carrier arbitration policy. An opaque
        // callout or hard permit at our priority can make the enforcement
        // result ambiguous even if every owned filter was added successfully.
        use super::member_carrier_guard::key;
        let mut weights = std::collections::BTreeMap::new();
        for layer in LAYERS {
            self.visit_layer(layer, |filter| {
                if same(filter.subLayerKey, SUBLAYER) {
                    let index = u32::from_be_bytes(filter.filterKey.data4[4..].try_into().unwrap());
                    if index >= generation.count {
                        return Err(unconfirmed());
                    }
                    validates(
                        filter,
                        index,
                        generation.count,
                        layer_for_filter(filter, index)?,
                        index < LAYERS.len() as u32,
                    )?;
                    if generation.automatic_lan.is_some() {
                        filter_role(filter, layer, index < LAYERS.len() as u32)?;
                    }
                    owned(filter, index);
                    return Ok(());
                }
                if !could_precede_block(filter.action.r#type, filter.flags) {
                    return Ok(());
                }
                let identity = key(filter.subLayerKey);
                let weight = match weights.get(&identity) {
                    Some(&weight) => weight,
                    None => {
                        let mut native = Memory::default();
                        check(unsafe {
                            FwpmSubLayerGetByKey0(self.0, &filter.subLayerKey, &mut native.0)
                        })?;
                        let native = native.get()?;
                        if !same(native.subLayerKey, filter.subLayerKey) {
                            return Err(unconfirmed());
                        }
                        weights.insert(identity, native.weight);
                        native.weight
                    }
                };
                if weight >= generation.weight {
                    return Err(unconfirmed());
                }
                Ok(())
            })?;
        }
        Ok(())
    }

    fn visit_layer(
        &self,
        layer: Layer,
        mut inspect: impl FnMut(&FWPM_FILTER0) -> io::Result<()>,
    ) -> io::Result<()> {
        let template = FWPM_FILTER_ENUM_TEMPLATE0 {
            layerKey: layer.native(),
            enumType: FWP_FILTER_ENUM_FULLY_CONTAINED,
            flags: FWP_FILTER_ENUM_FLAG_INCLUDE_BOOTTIME | FWP_FILTER_ENUM_FLAG_INCLUDE_DISABLED,
            actionMask: u32::MAX,
            ..Default::default()
        };
        let mut handle = ptr::null_mut();
        check(unsafe { FwpmFilterCreateEnumHandle0(self.0, &template, &mut handle) })?;
        let result = (|| {
            let mut visited = 0;
            loop {
                let mut entries = Memory::default();
                let mut count = 0;
                check(unsafe { FwpmFilterEnum0(self.0, handle, 256, &mut entries.0, &mut count) })?;
                if count == 0 {
                    return Ok(());
                }
                visited += count;
                if count > 256 || visited > MAX_RULES + 32_768 || entries.0.is_null() {
                    return Err(unconfirmed());
                }
                let entries = unsafe { std::slice::from_raw_parts(entries.0, count as usize) };
                for &entry in entries {
                    let filter = unsafe { entry.as_ref() }.ok_or_else(unconfirmed)?;
                    if !same(filter.layerKey, layer.native()) {
                        return Err(unconfirmed());
                    }
                    inspect(filter)?;
                }
            }
        })();
        let closed = check(unsafe { FwpmFilterDestroyEnumHandle0(self.0, handle) });
        result.and(closed)
    }

    fn read_sublayer(&self) -> io::Result<Option<Generation>> {
        let mut sub = Memory::default();
        let mut provider = Memory::default();
        let sub_status = unsafe { FwpmSubLayerGetByKey0(self.0, &SUBLAYER, &mut sub.0) };
        let provider_status = unsafe { FwpmProviderGetByKey0(self.0, &PROVIDER, &mut provider.0) };
        if sub_status == FWP_E_SUBLAYER_NOT_FOUND as u32
            && provider_status == FWP_E_PROVIDER_NOT_FOUND as u32
        {
            return Ok(None);
        }
        check(sub_status)?;
        check(provider_status)?;
        let sub = sub.get()?;
        let provider = provider.get()?;
        if !same(sub.subLayerKey, SUBLAYER)
            || !same(provider.providerKey, PROVIDER)
            || sub.flags != 0
            || !provider_key(sub.providerKey)
            || provider.flags != 0
            || !provider.serviceName.is_null()
            || !name_matches(sub.displayData.name)
            || !name_matches(provider.displayData.name)
        {
            return Err(unconfirmed());
        }
        let count = u32::from_be_bytes(
            blob(&sub.providerData, 4)?
                .try_into()
                .map_err(|_| unconfirmed())?,
        );
        let automatic_lan = read_lan_description(sub.displayData.description)?;
        if count < LAYERS.len() as u32 || count > MAX_RULES {
            return Err(unconfirmed());
        }
        let endpoint_policy = if provider.providerData.size == 0 {
            None
        } else {
            let bytes = blob(&provider.providerData, 16)?;
            if bytes[..8] != CONTENT_LABEL.to_be_bytes() {
                return Err(unconfirmed());
            }
            let policy = u64::from_be_bytes(bytes[8..].try_into().map_err(|_| unconfirmed())?);
            if policy == 0 {
                return Err(unconfirmed());
            }
            Some(policy)
        };
        if automatic_lan.is_some() && endpoint_policy.is_none() {
            return Err(unconfirmed());
        }
        // BFE may assign a different priority than the requested maximum
        // when other high-priority sublayers are present. Verify arbitration
        // against the observed priority in the same transaction.
        Ok(Some(Generation {
            count,
            weight: sub.weight,
            endpoint_policy,
            automatic_lan,
        }))
    }

    fn get_filter(&self, index: u32) -> io::Result<Memory<FWPM_FILTER0>> {
        let mut filter = Memory::default();
        check(unsafe { FwpmFilterGetByKey0(self.0, &filter_key(index), &mut filter.0) })?;
        Ok(filter)
    }

    fn remove_policy(&self) -> io::Result<()> {
        let Some(generation) = self.read_sublayer()? else {
            return Ok(());
        };
        self.verify_generation(generation.count)?;
        self.delete_generation(generation.count)
    }

    fn release_policy(&self) -> io::Result<()> {
        let Some(generation) = self.read_sublayer()? else {
            return Ok(());
        };
        // A missing rule provides no deletion authority. Check each surviving
        // key in the same transaction before removing it. An unowned filter
        // still prevents deleting the sublayer and rolls back the transaction.
        for index in 0..generation.count {
            let rule = match self.get_filter(index) {
                Ok(rule) => rule,
                Err(error) if error.raw_os_error() == Some(FWP_E_FILTER_NOT_FOUND) => continue,
                Err(error) => return Err(error),
            };
            validates_generation_rule(rule.get()?, index, generation.count)?;
            check(unsafe { FwpmFilterDeleteByKey0(self.0, &filter_key(index)) })?;
        }
        self.delete_policy_objects()
    }

    fn verify_generation(&self, count: u32) -> io::Result<()> {
        for index in 0..count {
            let rule = self.get_filter(index)?;
            validates_generation_rule(rule.get()?, index, count)?;
        }
        Ok(())
    }

    fn delete_generation(&self, count: u32) -> io::Result<()> {
        for index in 0..count {
            check(unsafe { FwpmFilterDeleteByKey0(self.0, &filter_key(index)) })?;
        }
        self.delete_policy_objects()
    }

    fn delete_policy_objects(&self) -> io::Result<()> {
        check(unsafe { FwpmSubLayerDeleteByKey0(self.0, &SUBLAYER) })?;
        check(unsafe { FwpmProviderDeleteByKey0(self.0, &PROVIDER) })
    }

    fn create_generation(
        &self,
        count: u32,
        endpoint_policy: u64,
        automatic_lan: bool,
    ) -> io::Result<()> {
        let mut name = super::wide(NAME);
        let display = FWPM_DISPLAY_DATA0 {
            name: name.as_mut_ptr(),
            description: ptr::null_mut(),
        };
        // The authenticated endpoint record refers to this ID. Split changes
        // and authorized reconnects carry it atomically with the native rules.
        let mut policy_data = [0; 16];
        policy_data[..8].copy_from_slice(&CONTENT_LABEL.to_be_bytes());
        policy_data[8..].copy_from_slice(&endpoint_policy.to_be_bytes());
        let provider = FWPM_PROVIDER0 {
            providerKey: PROVIDER,
            displayData: display,
            providerData: FWP_BYTE_BLOB {
                size: policy_data.len() as u32,
                data: policy_data.as_mut_ptr(),
            },
            ..Default::default()
        };
        check(unsafe { FwpmProviderAdd0(self.0, &provider, ptr::null_mut()) })?;
        let mut provider_key = PROVIDER;
        // Earlier helpers use the same four-byte filter count when releasing
        // a stopped policy. The description records the new scope semantics.
        let mut sublayer_data = count.to_be_bytes();
        let mut description = super::wide(lan_description(automatic_lan));
        let sublayer = FWPM_SUBLAYER0 {
            subLayerKey: SUBLAYER,
            displayData: FWPM_DISPLAY_DATA0 {
                description: description.as_mut_ptr(),
                ..display
            },
            providerKey: &mut provider_key,
            weight: u16::MAX,
            providerData: FWP_BYTE_BLOB {
                size: sublayer_data.len() as u32,
                data: sublayer_data.as_mut_ptr(),
            },
            ..Default::default()
        };
        check(unsafe { FwpmSubLayerAdd0(self.0, &sublayer, ptr::null_mut()) })
    }

    fn add_filter(&self, index: u32, count: u32, mut raw: FWPM_FILTER0) -> io::Result<()> {
        let mut name = super::wide(NAME);
        let mut provider = PROVIDER;
        let mut ownership = filter_ownership(count);
        raw.filterKey = filter_key(index);
        raw.displayData = FWPM_DISPLAY_DATA0 {
            name: name.as_mut_ptr(),
            description: ptr::null_mut(),
        };
        // BFE may index a compatible condition array while reading back the
        // installed filter. Indexing has no bearing on the policy.
        raw.flags &= !FWPM_FILTER_FLAG_INDEXED;
        raw.providerKey = &mut provider;
        raw.providerData = FWP_BYTE_BLOB {
            size: ownership.len() as u32,
            data: ownership.as_mut_ptr(),
        };
        raw.subLayerKey = SUBLAYER;
        // Ownership is provider metadata. BFE requires a zero raw context
        // at layers that do not support a filtering context.
        raw.Anonymous = FWPM_FILTER0_0 { rawContext: 0 };
        raw.filterId = 0;
        raw.reserved = ptr::null_mut();
        raw.effectiveWeight = FWP_VALUE0::default();
        check(unsafe { FwpmFilterAdd0(self.0, &raw, ptr::null_mut(), ptr::null_mut()) })
    }

    fn add_rule(
        &self,
        index: u32,
        count: u32,
        rule: &Rule,
        images: &[Memory<FWP_BYTE_BLOB>],
    ) -> io::Result<()> {
        let (mut conditions, _backing) = encode_conditions(&rule.conditions, images)?;
        let block = index < LAYERS.len() as u32;
        let mut weight = if block { 0 } else { PERMIT_WEIGHT };
        let raw = FWPM_FILTER0 {
            flags: if block { HARD_BLOCK } else { 0 },
            layerKey: rule.layer.native(),
            action: FWPM_ACTION0 {
                r#type: if block {
                    FWP_ACTION_BLOCK
                } else {
                    FWP_ACTION_PERMIT
                },
                ..Default::default()
            },
            weight: FWP_VALUE0 {
                r#type: FWP_UINT64,
                Anonymous: FWP_VALUE0_0 {
                    uint64: &mut weight,
                },
            },
            numFilterConditions: conditions.len() as u32,
            filterCondition: if conditions.is_empty() {
                ptr::null_mut()
            } else {
                conditions.as_mut_ptr()
            },
            ..Default::default()
        };
        self.add_filter(index, count, raw)
    }

    fn install(
        &self,
        policy: &Policy,
        endpoint_policy: u64,
        automatic_lan: bool,
    ) -> io::Result<()> {
        let count = u32::try_from(policy.rows.len()).map_err(|_| unconfirmed())?;
        self.create_generation(count, endpoint_policy, automatic_lan)?;
        for (index, rule) in policy.rows.iter().enumerate() {
            self.add_rule(index as u32, count, rule, &policy.images)?;
        }
        Ok(())
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        unsafe { FwpmEngineClose0(self.0) };
    }
}

#[derive(Default)]
struct Backing {
    interface: u64,
    v4: FWP_V4_ADDR_AND_MASK,
    v6: FWP_V6_ADDR_AND_MASK,
}

fn encode_conditions(
    specs: &[Condition],
    images: &[Memory<FWP_BYTE_BLOB>],
) -> io::Result<(Vec<FWPM_FILTER_CONDITION0>, Box<Backing>)> {
    let mut backing = Box::<Backing>::default();
    let mut conditions = Vec::with_capacity(specs.len());
    for spec in specs {
        let (key, operation, kind, value) = match *spec {
            Condition::Flag(flag) => (
                FWPM_CONDITION_FLAGS,
                FWP_MATCH_FLAGS_ALL_SET,
                FWP_UINT32,
                FWP_CONDITION_VALUE0_0 { uint32: flag },
            ),
            Condition::Interface(key, luid) => {
                backing.interface = luid;
                (
                    key,
                    FWP_MATCH_EQUAL,
                    FWP_UINT64,
                    FWP_CONDITION_VALUE0_0 {
                        uint64: &mut backing.interface,
                    },
                )
            }
            Condition::Index(key, index) => (
                key,
                FWP_MATCH_EQUAL,
                FWP_UINT32,
                FWP_CONDITION_VALUE0_0 { uint32: index },
            ),
            Condition::Compartment(compartment) => (
                FWPM_CONDITION_COMPARTMENT_ID,
                FWP_MATCH_EQUAL,
                FWP_UINT32,
                FWP_CONDITION_VALUE0_0 {
                    uint32: compartment,
                },
            ),
            Condition::Remote(IpNet::V4(network))
            | Condition::ForwardDestination(IpNet::V4(network)) => {
                backing.v4 = FWP_V4_ADDR_AND_MASK {
                    addr: u32::from_be_bytes(network.network().octets()),
                    mask: u32::from_be_bytes(network.netmask().octets()),
                };
                (
                    if matches!(spec, Condition::ForwardDestination(_)) {
                        FWPM_CONDITION_IP_DESTINATION_ADDRESS
                    } else {
                        FWPM_CONDITION_IP_REMOTE_ADDRESS
                    },
                    FWP_MATCH_EQUAL,
                    FWP_V4_ADDR_MASK,
                    FWP_CONDITION_VALUE0_0 {
                        v4AddrMask: &mut backing.v4,
                    },
                )
            }
            Condition::Remote(IpNet::V6(network))
            | Condition::ForwardDestination(IpNet::V6(network)) => {
                backing.v6 = FWP_V6_ADDR_AND_MASK {
                    addr: network.network().octets(),
                    prefixLength: network.prefix_len(),
                };
                (
                    if matches!(spec, Condition::ForwardDestination(_)) {
                        FWPM_CONDITION_IP_DESTINATION_ADDRESS
                    } else {
                        FWPM_CONDITION_IP_REMOTE_ADDRESS
                    },
                    FWP_MATCH_EQUAL,
                    FWP_V6_ADDR_MASK,
                    FWP_CONDITION_VALUE0_0 {
                        v6AddrMask: &mut backing.v6,
                    },
                )
            }
            Condition::Protocol(protocol) => (
                FWPM_CONDITION_IP_PROTOCOL,
                FWP_MATCH_EQUAL,
                FWP_UINT8,
                FWP_CONDITION_VALUE0_0 { uint8: protocol },
            ),
            Condition::Port(key, port) => (
                key,
                FWP_MATCH_EQUAL,
                FWP_UINT16,
                FWP_CONDITION_VALUE0_0 { uint16: port },
            ),
            Condition::Image(index) => (
                FWPM_CONDITION_ALE_APP_ID,
                FWP_MATCH_EQUAL,
                FWP_BYTE_BLOB_TYPE,
                FWP_CONDITION_VALUE0_0 {
                    byteBlob: images.get(index).ok_or_else(unconfirmed)?.0,
                },
            ),
        };
        conditions.push(FWPM_FILTER_CONDITION0 {
            fieldKey: key,
            matchType: operation,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: kind,
                Anonymous: value,
            },
        });
    }
    Ok((conditions, backing))
}

fn validates_generation_rule(rule: &FWPM_FILTER0, index: u32, count: u32) -> io::Result<()> {
    let layer = layer_for_filter(rule, index)?;
    validates(rule, index, count, layer, index < LAYERS.len() as u32)
}

fn validates(
    rule: &FWPM_FILTER0,
    index: u32,
    count: u32,
    layer: Layer,
    block: bool,
) -> io::Result<()> {
    let weight = if rule.weight.r#type == FWP_UINT64 {
        unsafe { rule.weight.Anonymous.uint64.as_ref() }.copied()
    } else {
        None
    };
    if !same(rule.filterKey, filter_key(index))
        || !same(rule.subLayerKey, SUBLAYER)
        || !same(rule.layerKey, layer.native())
        || !provider_key(rule.providerKey)
        || !name_matches(rule.displayData.name)
        || rule.flags & !FWPM_FILTER_FLAG_INDEXED != if block { HARD_BLOCK } else { 0 }
        || rule.action.r#type
            != if block {
                FWP_ACTION_BLOCK
            } else {
                FWP_ACTION_PERMIT
            }
        || weight != Some(if block { 0 } else { PERMIT_WEIGHT })
        || (block && !validates_block(rule, layer))
        || (!block && (rule.numFilterConditions == 0 || rule.filterCondition.is_null()))
        || unsafe { rule.Anonymous.rawContext } != 0
        || blob(&rule.providerData, 12)? != filter_ownership(count)
    {
        return Err(unconfirmed());
    }
    Ok(())
}

fn could_precede_block(action: u32, flags: u32) -> bool {
    flags & FWPM_FILTER_FLAG_DISABLED == 0
        && action != FWP_ACTION_BLOCK
        && action != FWP_ACTION_CONTINUE
        && !(action == FWP_ACTION_PERMIT && flags & FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT == 0)
}

fn validates_block(rule: &FWPM_FILTER0, layer: Layer) -> bool {
    if !matches!(layer, Layer::Forward(_)) {
        return rule.numFilterConditions == 0;
    }
    rule.numFilterConditions == 1
        && unsafe { rule.filterCondition.as_ref() }.is_some_and(|condition| {
            same(condition.fieldKey, FWPM_CONDITION_FLAGS)
                && condition.matchType == FWP_MATCH_FLAGS_ALL_SET
                && condition.conditionValue.r#type == FWP_UINT32
                && unsafe { condition.conditionValue.Anonymous.uint32 }
                    == FWP_CONDITION_FLAG_IS_OUTBOUND_PASS_THRU
        })
}

fn filter_ownership(count: u32) -> [u8; 12] {
    let mut ownership = [0; 12];
    ownership[..8].copy_from_slice(&CONTENT_LABEL.to_be_bytes());
    ownership[8..].copy_from_slice(&count.to_be_bytes());
    ownership
}

fn lan_description(automatic_lan: bool) -> &'static str {
    if automatic_lan {
        "Nelomai scoped LAN v1 automatic"
    } else {
        "Nelomai scoped LAN v1 restricted"
    }
}

fn read_lan_description(description: *const u16) -> io::Result<Option<bool>> {
    if description.is_null() || wide_matches(description, "") {
        return Ok(None);
    }
    [false, true]
        .into_iter()
        .find(|&automatic| wide_matches(description, lan_description(automatic)))
        .map(Some)
        .ok_or_else(unconfirmed)
}

fn filter_key(index: u32) -> GUID {
    GUID::from_u128(FILTER_NAMESPACE | u128::from(index))
}

fn same(a: GUID, b: GUID) -> bool {
    a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
}

fn provider_key(pointer: *const GUID) -> bool {
    unsafe { pointer.as_ref() }.is_some_and(|key| same(*key, PROVIDER))
}

fn name_matches(pointer: *const u16) -> bool {
    wide_matches(pointer, NAME)
}

fn wide_matches(pointer: *const u16, text: &str) -> bool {
    if pointer.is_null() {
        return false;
    }
    // Stop reading at a mismatch or the expected terminator.
    text.encode_utf16()
        .chain(Some(0))
        .enumerate()
        .all(|(index, expected)| (unsafe { pointer.add(index).read() }) == expected)
}

fn blob(value: &FWP_BYTE_BLOB, size: usize) -> io::Result<&[u8]> {
    if value.size as usize != size || value.data.is_null() {
        return Err(unconfirmed());
    }
    Ok(unsafe { std::slice::from_raw_parts(value.data, size) })
}

fn app_id(path: &Path) -> io::Result<Memory<FWP_BYTE_BLOB>> {
    let path: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
    let mut id = Memory::default();
    check(unsafe { FwpmGetAppIdFromFileName0(path.as_ptr(), &mut id.0) })?;
    let native: &FWP_BYTE_BLOB = id.get()?;
    if native.size == 0 || native.size > 65536 || native.data.is_null() {
        return Err(unconfirmed());
    }
    Ok(id)
}

struct Memory<T>(*mut T);

impl<T> Default for Memory<T> {
    fn default() -> Self {
        Self(ptr::null_mut())
    }
}

impl<T> Memory<T> {
    fn get(&self) -> io::Result<&T> {
        unsafe { self.0.as_ref() }.ok_or_else(unconfirmed)
    }
}

impl<T> Drop for Memory<T> {
    fn drop(&mut self) {
        if !self.0.is_null() {
            let mut memory = self.0.cast::<c_void>();
            unsafe { FwpmFreeMemory0(&mut memory) };
        }
    }
}

fn check(code: u32) -> io::Result<()> {
    if code == NO_ERROR {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code as i32))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_refuses_owned_legacy_destination_only_permits() {
        let legacy = ProtectionReadback {
            installed: true,
            legacy_destination_permit: true,
        };
        assert!(legacy.installed);
        assert!(legacy.status().is_err());
        assert_eq!(
            ProtectionReadback {
                installed: true,
                legacy_destination_permit: false,
            }
            .status()
            .unwrap(),
            KillSwitchState::Enforced
        );
        assert_eq!(
            ProtectionReadback::default().status().unwrap(),
            KillSwitchState::Off
        );
    }

    #[test]
    fn legacy_destination_filter_detection_excludes_transport_and_scoped_lan_rules() {
        let network = "192.0.2.0/24".parse().unwrap();
        for layer in [Layer::Connect(false), Layer::Forward(false)] {
            let destination = split_condition(layer, network);
            let (mut conditions, _backing) = encode_conditions(&[destination], &[]).unwrap();
            let mut permit = FWPM_FILTER0 {
                numFilterConditions: 1,
                filterCondition: conditions.as_mut_ptr(),
                action: FWPM_ACTION0 {
                    r#type: FWP_ACTION_PERMIT,
                    ..Default::default()
                },
                ..Default::default()
            };
            assert!(is_destination_only_permit(&permit));
            permit.numFilterConditions = 2;
            assert!(!is_destination_only_permit(&permit));
            permit.numFilterConditions = 1;
            permit.action.r#type = FWP_ACTION_BLOCK;
            assert!(!is_destination_only_permit(&permit));
        }
    }

    #[test]
    fn automatic_lan_rules_require_exact_interface_and_compartment_fields() {
        for prefix in ["192.0.2.0/24", "fd00::/64"] {
            let scope = LanScope {
                prefix: prefix.parse().unwrap(),
                luid: 17,
                index: 42,
                compartment: 1,
            };
            let bypasses = Bypasses {
                explicit: vec![],
                lan: vec![scope],
                automatic_lan: true,
            };
            let rules = bypass_rules(&bypasses).unwrap();
            assert_eq!(rules.len(), 6);
            for rule in rules {
                let (mut actual, _backing) = encode_conditions(&rule.conditions, &[]).unwrap();
                let native = FWPM_FILTER0 {
                    numFilterConditions: actual.len() as u32,
                    filterCondition: actual.as_mut_ptr(),
                    ..Default::default()
                };
                assert!(
                    matches!(filter_role(&native, rule.layer, false), Ok(FilterRole::Lan(value, _)) if value == scope)
                );
                let index = actual[2];
                actual[2].fieldKey = FWPM_CONDITION_IP_REMOTE_PORT;
                assert!(filter_role(&native, rule.layer, false).is_err());
                actual[2] = index;
                actual[3].fieldKey = FWPM_CONDITION_IP_REMOTE_PORT;
                assert!(filter_role(&native, rule.layer, false).is_err());
            }
        }
    }

    #[test]
    fn automatic_lan_intent_is_distinct_from_legacy_merged_bypasses() {
        assert_eq!(read_lan_description(ptr::null()).unwrap(), None);
        assert_eq!(read_lan_description([0u16].as_ptr()).unwrap(), None);
        for automatic in [false, true] {
            let description = lan_description(automatic);
            let typed = super::super::wide(description);
            assert_eq!(
                read_lan_description(typed.as_ptr()).unwrap(),
                Some(automatic)
            );
            let foreign = super::super::wide(format!("{description} extra"));
            assert!(read_lan_description(foreign.as_ptr()).is_err());
        }
    }

    #[test]
    fn legacy_lan_migration_only_keeps_the_verified_overlap() {
        let legacy = ["192.0.2.128/25", "203.0.113.0/24"].map(|net| net.parse().unwrap());
        let scopes = ["192.0.2.0/24", "198.51.100.0/24"].map(|prefix| LanScope {
            prefix: prefix.parse().unwrap(),
            luid: 17,
            index: 42,
            compartment: 1,
        });
        assert_eq!(
            restricted_legacy_lan(&legacy, &scopes),
            vec![LanScope {
                prefix: legacy[0],
                ..scopes[0]
            }],
        );
    }

    #[test]
    fn recovery_requires_the_exact_udp_endpoint_rule() {
        for address in ["192.0.2.42", "2001:db8::42"] {
            let peer = SocketAddr::new(address.parse().unwrap(), 51820);
            let specs = [
                Condition::Remote(peer.ip().into()),
                Condition::Protocol(17),
                Condition::Port(FWPM_CONDITION_IP_REMOTE_PORT, peer.port()),
            ];
            let (expected, _expected_backing) = encode_conditions(&specs, &[]).unwrap();
            let (mut actual, _actual_backing) = encode_conditions(&specs, &[]).unwrap();
            actual.reverse();
            let rule = FWPM_FILTER0 {
                numFilterConditions: actual.len() as u32,
                filterCondition: actual.as_mut_ptr(),
                ..Default::default()
            };
            assert!(matches_peer_conditions(&rule, &expected));
            actual[0].conditionValue.Anonymous.uint16 = 51821;
            assert!(!matches_peer_conditions(&rule, &expected));
            actual[0] = actual[1];
            assert!(!matches_peer_conditions(&rule, &expected));
        }
    }

    #[test]
    fn foreign_hard_permits_and_callouts_at_equal_priority_are_conflicts() {
        assert!(could_precede_block(FWP_ACTION_PERMIT, HARD_BLOCK));
        assert!(could_precede_block(FWP_ACTION_CALLOUT_TERMINATING, 0));
        assert!(!could_precede_block(
            FWP_ACTION_CALLOUT_TERMINATING,
            FWPM_FILTER_FLAG_DISABLED,
        ));
        assert!(!could_precede_block(FWP_ACTION_PERMIT, 0));
        assert!(!could_precede_block(FWP_ACTION_BLOCK, HARD_BLOCK));
    }

    #[test]
    fn rejects_a_filter_with_the_owned_key_in_a_foreign_sublayer() {
        let layer = Layer::Connect(false);
        let mut name = super::super::wide(NAME);
        let mut provider = PROVIDER;
        let mut ownership = filter_ownership(8);
        let mut weight = 0;
        let mut filter = FWPM_FILTER0 {
            filterKey: filter_key(0),
            providerKey: &mut provider,
            layerKey: layer.native(),
            subLayerKey: SUBLAYER,
            displayData: FWPM_DISPLAY_DATA0 {
                name: name.as_mut_ptr(),
                description: ptr::null_mut(),
            },
            flags: HARD_BLOCK,
            providerData: FWP_BYTE_BLOB {
                size: ownership.len() as u32,
                data: ownership.as_mut_ptr(),
            },
            weight: FWP_VALUE0 {
                r#type: FWP_UINT64,
                Anonymous: FWP_VALUE0_0 {
                    uint64: &mut weight,
                },
            },
            action: FWPM_ACTION0 {
                r#type: FWP_ACTION_BLOCK,
                ..Default::default()
            },
            Anonymous: FWPM_FILTER0_0 { rawContext: 0 },
            ..Default::default()
        };
        assert!(validates(&filter, 0, 8, layer, true).is_ok());
        filter.flags |= FWPM_FILTER_FLAG_INDEXED;
        assert!(validates(&filter, 0, 8, layer, true).is_ok());
        filter.flags |= FWPM_FILTER_FLAG_DISABLED;
        assert!(validates(&filter, 0, 8, layer, true).is_err());
        filter.flags = HARD_BLOCK;
        filter.subLayerKey = GUID::from_u128(123);
        assert!(validates(&filter, 0, 8, layer, true).is_err());
    }
}

#[cfg(test)]
#[path = "killswitch_native_tests.rs"]
mod native_tests;
