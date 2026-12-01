//! Device-owned WFP protection. Static objects survive closing this session or
//! restarting a Nelomai service. BFE stop and OS shutdown remove them.
//! https://learn.microsoft.com/en-us/windows/win32/fwp/object-management
use crate::ServiceError;
use ipnet::IpNet;
use nelomai_client_tunnel::KillSwitchState;
use nelomai_contracts::{dispatcher as d, RuntimeSlot, PANEL_BACKUP_ADDRESS};
use std::{
    ffi::c_void,
    io,
    net::{IpAddr, SocketAddr},
    os::windows::ffi::OsStrExt,
    path::{Path, PathBuf},
    ptr,
};
use windows_sys::{
    core::GUID,
    Win32::{
        Foundation::*, NetworkManagement::WindowsFilteringPlatform::*,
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
        let payload = manifest
            .slots
            .iter()
            .find(|slot| slot.slot == layout.identity.slot)
            .and_then(|slot| {
                slot.manifest
                    .files
                    .iter()
                    .find(|file| file.path == filename && file.role == RuntimeFileRole::Executable)
            })
            .ok_or_else(unconfirmed)?;
        if std::fs::metadata(&runtime)?.len() != payload.size_bytes
            || d::file_digest(&runtime)? != payload.sha256
        {
            return Err(unconfirmed());
        }
        Ok(Self {
            control: [broker.clone(), runtime],
            engine: layout.engine_path(),
        })
    }

    pub(crate) fn engine(&self) -> &Path {
        &self.engine
    }

    #[cfg(test)]
    pub(super) fn test_images() -> Self {
        let image = std::env::current_exe().unwrap();
        Self {
            control: [image.clone(), image.clone()],
            engine: image,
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
}

pub(crate) fn present() -> io::Result<bool> {
    Engine::open()?.transaction(FWPM_TXN_READ_ONLY, |engine| {
        let Some(generation) = engine.read_sublayer()? else {
            return Ok(false);
        };
        // Losing a permit leaves a block. Losing or disabling any base block
        // means enforcement is unknown, even if the sublayer is still present.
        for (index, layer) in LAYERS.into_iter().enumerate() {
            let rule = engine.get_filter(index as u32)?;
            validates(rule.get()?, index as u32, generation.count, layer, true)?;
        }
        engine.verify_priorities(generation)?;
        Ok(true)
    })
}

pub(crate) fn status() -> io::Result<KillSwitchState> {
    Ok(if present()? {
        KillSwitchState::Enforced
    } else {
        KillSwitchState::Off
    })
}

pub(crate) fn release() -> io::Result<KillSwitchState> {
    Engine::open()?.transaction(0, |engine| engine.remove_policy())?;
    if present()? {
        return Err(unconfirmed());
    }
    Ok(KillSwitchState::Off)
}

pub(crate) fn replace(
    images: &Images,
    link: Option<Link>,
    bypasses: &[IpNet],
    peers: &[SocketAddr],
    transport: Option<&Path>,
    arm: bool,
) -> io::Result<()> {
    let rules = Policy::new(images, link, bypasses, peers, transport)?;
    Engine::open()?.transaction(0, |engine| {
        if !arm && engine.read_sublayer()?.is_none() {
            return Ok(());
        }
        engine.remove_policy()?;
        engine.install(&rules)?;
        let generation = engine.read_sublayer()?.ok_or_else(unconfirmed)?;
        if generation.count as usize != rules.rows.len() {
            return Err(unconfirmed());
        }
        engine.verify_priorities(generation)
    })
}

pub(crate) fn update_blocked_split(
    options: &nelomai_client_tunnel::DesktopTunnelOptions,
) -> Result<KillSwitchState, ServiceError> {
    let mut bypasses = nelomai_client_tunnel::Ipv4RoutePlan::from_options(options)
        .map_err(|_| ServiceError::InvalidRequest)?
        .excluded_networks
        .into_iter()
        .map(IpNet::V4)
        .collect::<Vec<_>>();
    if !present().map_err(service_error)? {
        return Ok(KillSwitchState::Off);
    }
    if options.exclude_local_networks {
        bypasses.extend(
            super::member_physical::capture(&[])
                .map_err(service_error)?
                .lan_prefixes(),
        );
    }
    update_bypasses(&IpNet::aggregate(&bypasses)).map_err(service_error)
}

fn update_bypasses(bypasses: &[IpNet]) -> io::Result<KillSwitchState> {
    if bypasses.len() > 16_384 {
        return Err(unconfirmed());
    }
    Engine::open()?.transaction(0, |engine| {
        let Some(old) = engine.read_sublayer()? else {
            return Ok(KillSwitchState::Off);
        };
        let old_count = old.count;
        engine.verify_priorities(old)?;
        let mut retained = Vec::new();
        let mut old_links = std::collections::BTreeSet::new();
        for index in 0..old_count {
            let rule = engine.get_filter(index)?;
            let raw = rule.get()?;
            let layer = layer_for_filter(raw, index)?;
            let block = index < LAYERS.len() as u32;
            validates(raw, index, old_count, layer, block)?;
            match cold_filter(raw, layer, block)? {
                ColdFilter::Split => {}
                ColdFilter::Link(luid) => {
                    old_links.insert(luid);
                }
                ColdFilter::Retain => retained.push(rule),
            }
        }
        // The manager/engine also checks route ownership. Here independently
        // reject live instances of the exact old WFP interface permits.
        for luid in old_links {
            require_absent_link(luid)?;
        }
        let split = LAYERS
            .into_iter()
            .flat_map(|layer| {
                bypasses
                    .iter()
                    .filter(move |net| net.addr().is_ipv6() == layer.ipv6())
                    .map(move |&net| Rule {
                        layer,
                        conditions: vec![split_condition(layer, net)],
                    })
            })
            .collect::<Vec<_>>();
        let count = u32::try_from(retained.len() + split.len()).map_err(|_| unconfirmed())?;
        if count > MAX_RULES {
            return Err(unconfirmed());
        }
        engine.delete_generation(old_count)?;
        engine.create_generation(count)?;
        for (index, filter) in retained.iter().enumerate() {
            engine.add_filter(index as u32, count, *filter.get()?)?;
        }
        for (index, rule) in split.iter().enumerate() {
            engine.add_rule((retained.len() + index) as u32, count, rule, &[])?;
        }
        let generation = engine.read_sublayer()?.ok_or_else(unconfirmed)?;
        if generation.count != count {
            return Err(unconfirmed());
        }
        engine.verify_generation(count)?;
        engine.verify_priorities(generation)?;
        Ok(KillSwitchState::Enforced)
    })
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
enum ColdFilter {
    Retain,
    Split,
    Link(u64),
}

fn cold_filter(raw: &FWPM_FILTER0, layer: Layer, block: bool) -> io::Result<ColdFilter> {
    if block {
        return Ok(ColdFilter::Retain);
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
    if conditions.len() == 1 && match_field(remote).is_some() {
        let condition = &conditions[0];
        let kind = if layer.ipv6() {
            FWP_V6_ADDR_MASK
        } else {
            FWP_V4_ADDR_MASK
        };
        if condition.matchType != FWP_MATCH_EQUAL || condition.conditionValue.r#type != kind {
            return Err(unconfirmed());
        }
        return Ok(ColdFilter::Split);
    }
    let link_fields = [
        FWPM_CONDITION_IP_LOCAL_INTERFACE,
        FWPM_CONDITION_IP_ARRIVAL_INTERFACE,
        FWPM_CONDITION_IP_NEXTHOP_INTERFACE,
        FWPM_CONDITION_IP_FORWARD_INTERFACE,
    ];
    let mut link = link_fields.into_iter().filter_map(match_field);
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
        if matches!(layer, Layer::Packet(_)) {
            let index = match_field(FWPM_CONDITION_INTERFACE_INDEX).ok_or_else(unconfirmed)?;
            if conditions.len() != 2
                || index.conditionValue.r#type != FWP_UINT32
                || index.matchType != FWP_MATCH_EQUAL
                || unsafe { index.conditionValue.Anonymous.uint32 } == 0
            {
                return Err(unconfirmed());
            }
        } else if conditions.len() != 1 {
            return Err(unconfirmed());
        }
        return Ok(ColdFilter::Link(luid));
    }
    if conditions.len() == 1
        && !match_field(FWPM_CONDITION_FLAGS).is_some_and(|condition| {
            condition.matchType == FWP_MATCH_FLAGS_ALL_SET
                && condition.conditionValue.r#type == FWP_UINT32
                && unsafe { condition.conditionValue.Anonymous.uint32 }
                    == FWP_CONDITION_FLAG_IS_LOOPBACK
        })
    {
        return Err(unconfirmed());
    }
    Ok(ColdFilter::Retain)
}

fn split_condition(layer: Layer, net: IpNet) -> Condition {
    if matches!(layer, Layer::Forward(_)) {
        Condition::ForwardDestination(net)
    } else {
        Condition::Remote(net)
    }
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
    Index(u32),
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
        bypasses: &[IpNet],
        peers: &[SocketAddr],
        transport: Option<&Path>,
    ) -> io::Result<Self> {
        if link.is_some_and(|link| link.luid == 0 || link.index == 0)
            || peers.len() > 2
            || peers
                .iter()
                .any(|peer| peer.ip().is_unspecified() || peer.port() == 0)
            || bypasses.len() > 16_384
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
                for network in bypasses
                    .iter()
                    .filter(|network| network.addr().is_ipv6() == layer.ipv6())
                {
                    policy.permit(layer, [Condition::ForwardDestination(*network)]);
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
                                Condition::Index(link.index),
                                Condition::Interface(FWPM_CONDITION_IP_LOCAL_INTERFACE, link.luid),
                            ],
                        );
                    }
                }
            }
            policy.network_configuration(layer);
            for network in bypasses
                .iter()
                .filter(|network| network.addr().is_ipv6() == layer.ipv6())
            {
                policy.permit(layer, [Condition::Remote(*network)]);
            }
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

struct Engine(HANDLE);

impl Engine {
    fn open() -> io::Result<Self> {
        let mut handle = ptr::null_mut();
        let session = FWPM_SESSION0 {
            txnWaitTimeoutInMSec: 2500,
            ..Default::default()
        };
        check(unsafe {
            FwpmEngineOpen0(
                ptr::null(),
                RPC_C_AUTHN_WINNT as u32,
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

    fn transaction<T>(&self, flags: u32, f: impl FnOnce(&Self) -> io::Result<T>) -> io::Result<T> {
        check(unsafe { FwpmTransactionBegin0(self.0, flags) })?;
        let result = f(self).and_then(|value| {
            check(unsafe { FwpmTransactionCommit0(self.0) })?;
            Ok(value)
        });
        if result.is_err() {
            unsafe { FwpmTransactionAbort0(self.0) };
        }
        result
    }

    fn verify_priorities(&self, generation: Generation) -> io::Result<()> {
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
                    return validates(
                        filter,
                        index,
                        generation.count,
                        layer_for_filter(filter, index)?,
                        index < LAYERS.len() as u32,
                    );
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
        let bytes = blob(&sub.providerData, 4)?;
        let count = u32::from_be_bytes(bytes.try_into().map_err(|_| unconfirmed())?);
        if count < LAYERS.len() as u32 || count > MAX_RULES {
            return Err(unconfirmed());
        }
        // BFE may assign a different priority than the requested maximum
        // when other high-priority sublayers are present. Verify arbitration
        // against the observed priority in the same transaction.
        Ok(Some(Generation {
            count,
            weight: sub.weight,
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

    fn verify_generation(&self, count: u32) -> io::Result<()> {
        for index in 0..count {
            let rule = self.get_filter(index)?;
            let raw = rule.get()?;
            let layer = layer_for_filter(raw, index)?;
            validates(raw, index, count, layer, index < LAYERS.len() as u32)?;
        }
        Ok(())
    }

    fn delete_generation(&self, count: u32) -> io::Result<()> {
        for index in 0..count {
            check(unsafe { FwpmFilterDeleteByKey0(self.0, &filter_key(index)) })?;
        }
        check(unsafe { FwpmSubLayerDeleteByKey0(self.0, &SUBLAYER) })?;
        check(unsafe { FwpmProviderDeleteByKey0(self.0, &PROVIDER) })
    }

    fn create_generation(&self, count: u32) -> io::Result<()> {
        let mut name = super::wide(NAME);
        let display = FWPM_DISPLAY_DATA0 {
            name: name.as_mut_ptr(),
            description: ptr::null_mut(),
        };
        let provider = FWPM_PROVIDER0 {
            providerKey: PROVIDER,
            displayData: display,
            ..Default::default()
        };
        check(unsafe { FwpmProviderAdd0(self.0, &provider, ptr::null_mut()) })?;
        let mut provider_key = PROVIDER;
        let mut count = count.to_be_bytes();
        let sublayer = FWPM_SUBLAYER0 {
            subLayerKey: SUBLAYER,
            displayData: display,
            providerKey: &mut provider_key,
            weight: u16::MAX,
            providerData: FWP_BYTE_BLOB {
                size: 4,
                data: count.as_mut_ptr(),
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

    fn install(&self, policy: &Policy) -> io::Result<()> {
        let count = u32::try_from(policy.rows.len()).map_err(|_| unconfirmed())?;
        self.create_generation(count)?;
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
            Condition::Index(index) => (
                FWPM_CONDITION_INTERFACE_INDEX,
                FWP_MATCH_EQUAL,
                FWP_UINT32,
                FWP_CONDITION_VALUE0_0 { uint32: index },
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
    if pointer.is_null() {
        return false;
    }
    // Stop reading at a mismatch or the expected terminator.
    NAME.encode_utf16()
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
