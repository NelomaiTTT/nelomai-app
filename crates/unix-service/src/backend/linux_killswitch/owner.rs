use super::{
    lan_families, policy_header, render_batch, RecoveryTraffic, LAN_CHAINS, MAX_LAN_CHECK_RULES,
    RULE_HEAD, RULE_TABLE_HEAD, TABLE,
};
use crate::{
    forward_nat::valid_token,
    member_network::{
        diagnostic::{context, Stage},
        journal::ScopedJournal,
    },
};
use ipnet::IpNet;
use nelomai_client_tunnel::redundancy::SessionScope;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    fmt::Write,
    fs::File,
    io::{self, Read},
    path::Path,
};

pub(super) trait Nft {
    fn begin_operation(&mut self) {}
    fn inspect(&mut self) -> io::Result<Option<Value>>;
    fn apply(&mut self, input: &str) -> io::Result<()>;
    fn interface_index(&self, _: &str) -> Option<u32> {
        None
    }
    fn numeric_oif_name(&self, _: u64) -> Option<u32> {
        None
    }
}

#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Claim {
    token: String,
    batch_hash: [u8; 32],
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    rule_hashes: Vec<String>,
    #[serde(default)]
    lan_families: [bool; 2],
    rule_count: usize,
    handle: Option<u64>,
}

#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Record {
    boot: String,
    claim: Option<Claim>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    replacement: Option<Claim>,
}

#[cfg(target_os = "linux")]
enum AppliedPolicy {
    Current,
    Legacy(super::LegacyPolicy),
}

/// Mutations require the service's exclusive, shared engine gate. Reopen
/// after losing the engine; dropping this object leaves kernel rules intact.
pub(super) struct Owner<N> {
    nft: N,
    journal: ScopedJournal<Record>,
    boot: String,
}

impl<N: Nft> Owner<N> {
    pub(super) fn open(
        root: &Path,
        scope: SessionScope,
        uid: u32,
        boot: &str,
        nft: N,
    ) -> io::Result<Self> {
        if !valid_boot(boot) {
            return Err(invalid());
        }
        let journal = ScopedJournal::open_named(root, scope, uid, "linux-killswitch.json")?;
        let owner = Self {
            nft,
            journal,
            boot: boot.into(),
        };
        owner.record()?;
        Ok(owner)
    }

    /// Install or reconcile the same initial batch. A changed policy needs a
    /// separate atomic update; a retry must not replace an existing guard.
    #[cfg(test)]
    fn arm(
        &mut self,
        protected: &[IpNet],
        bypass: &[IpNet],
        links: &[(&str, u32)],
    ) -> io::Result<()> {
        self.arm_policy(protected, bypass, links, RecoveryTraffic::default())
    }

    pub(super) fn arm_policy(
        &mut self,
        protected: &[IpNet],
        bypass: &[IpNet],
        links: &[(&str, u32)],
        traffic: RecoveryTraffic<'_>,
    ) -> io::Result<()> {
        let record = self.record()?;
        if record.replacement.is_some() {
            return Err(conflict());
        }
        let saved = record.claim;
        let (mut claim, batch) = render_claim(protected, bypass, links, traffic, saved.as_ref())?;

        self.nft.begin_operation();
        let table = match self.inspect_table()? {
            Some(table) if saved.is_some() => table,
            Some(_) => return Err(conflict()),
            None if claim.handle.is_some() => return Err(conflict()),
            None => {
                // Commit intent before the kernel transaction. A lost
                // acknowledgement must not strand unowned rules.
                if saved.is_none() {
                    self.persist(Some(claim.clone()))?;
                }
                let applied = self.apply_batch(&batch);
                match self.inspect_table()? {
                    Some(table) => table,
                    None => {
                        applied?;
                        return Err(conflict());
                    }
                }
            }
        };
        let (handle, count) = owned_table(&self.nft, &table, &claim)
            .map_err(|error| context(Stage::FirewallOwnership, error))?;
        if count != claim.rule_count {
            return Err(conflict());
        }
        if claim.handle.is_none() {
            claim.handle = Some(handle);
            self.persist(Some(claim))?;
        }
        Ok(())
    }

    /// Change the policy in a single nft transaction. The prior table lives
    /// until the new table has been accepted by the kernel.
    #[cfg(test)]
    fn replace(
        &mut self,
        protected: &[IpNet],
        bypass: &[IpNet],
        links: &[(&str, u32)],
    ) -> io::Result<()> {
        self.replace_policy(protected, bypass, links, RecoveryTraffic::default())
    }

    pub(super) fn replace_policy(
        &mut self,
        protected: &[IpNet],
        bypass: &[IpNet],
        links: &[(&str, u32)],
        traffic: RecoveryTraffic<'_>,
    ) -> io::Result<()> {
        let mut record = self.record()?;
        let current = record
            .claim
            .as_ref()
            .filter(|claim| claim.handle.is_some())
            .ok_or_else(conflict)?;
        self.nft.begin_operation();
        let table = self.inspect_table()?.ok_or_else(conflict)?;
        if let Some(pending) = record.replacement.as_ref() {
            if let Ok((handle, count)) = owned_table(&self.nft, &table, pending) {
                if count != pending.rule_count {
                    return Err(conflict());
                }
                let (mut applied, _) =
                    render_claim(protected, bypass, links, traffic, Some(pending))?;
                applied.handle = Some(handle);
                return self.persist(Some(applied));
            }
        }
        let (handle, count, legacy_index) = recover_owned_table(&self.nft, &table, current)
            .map_err(|error| context(Stage::FirewallOwnership, error))?;
        if count != current.rule_count {
            return Err(conflict());
        }
        if !legacy_index
            && !current.rule_hashes.is_empty()
            && record.replacement.is_none()
            && render_claim(protected, bypass, links, traffic, Some(current)).is_ok()
        {
            return Ok(());
        }
        let (mut desired, batch) = render_claim(
            protected,
            bypass,
            links,
            traffic,
            record.replacement.as_ref(),
        )?;
        if record.replacement.is_none() {
            record.replacement = Some(desired.clone());
            self.journal
                .save_state(&record)
                .map_err(|error| context(Stage::NetworkJournal, error))?;
        }

        let submitted = self.apply_batch(&format!("delete table inet handle {handle}\n{batch}"));
        let table = self.inspect_table()?.ok_or_else(conflict)?;
        match owned_table(&self.nft, &table, &desired) {
            Ok((handle, count)) if count == desired.rule_count => {
                desired.handle = Some(handle);
                self.persist(Some(desired))
            }
            _ => {
                submitted?;
                Err(conflict())
            }
        }
    }

    #[cfg(target_os = "linux")]
    pub(super) fn has_claim(&self) -> io::Result<bool> {
        Ok(self.record()?.claim.is_some())
    }

    #[cfg(target_os = "linux")]
    pub(super) fn status(&mut self) -> io::Result<bool> {
        match self.applied_claim()? {
            Some(AppliedPolicy::Legacy(policy)) => Err(io::Error::other(policy)),
            Some(AppliedPolicy::Current) => Ok(true),
            None => Ok(false),
        }
    }

    #[cfg(target_os = "linux")]
    pub(super) fn applied(&mut self) -> io::Result<bool> {
        Ok(self.applied_claim()?.is_some())
    }

    #[cfg(target_os = "linux")]
    fn applied_claim(&mut self) -> io::Result<Option<AppliedPolicy>> {
        let record = self.record()?;
        if record.claim.is_none() {
            return Ok(None);
        }
        self.nft.begin_operation();
        let table = self.inspect_table()?.ok_or_else(conflict)?;
        let replacing = record.replacement.is_some();
        let (mut claim, handle, legacy_index) = record
            .replacement
            .into_iter()
            .chain(record.claim)
            .find_map(|claim| {
                recover_owned_table(&self.nft, &table, &claim)
                    .ok()
                    .filter(|(_, count, _)| *count == claim.rule_count)
                    .map(|(handle, _, legacy_index)| (claim, handle, legacy_index))
            })
            .ok_or_else(|| context(Stage::FirewallOwnership, conflict()))?;
        if claim.handle.is_none() || replacing {
            claim.handle = Some(handle);
            self.persist(Some(claim.clone()))?;
        }
        let policy = if legacy_index {
            AppliedPolicy::Legacy(super::LegacyPolicy::InterfaceIndex)
        } else if claim.lan_families[0]
            || (claim.rule_hashes.is_empty()
                && entries(&table)?
                    .iter()
                    .any(readback::flat_destination_accept))
        {
            // Whole-batch journals cannot distinguish explicit exceptions
            // from automatic LAN permission. Keep the already verified claim
            // for replacement or release, and require a current policy for Status.
            AppliedPolicy::Legacy(super::LegacyPolicy::Lan)
        } else {
            AppliedPolicy::Current
        };
        Ok(Some(policy))
    }

    #[cfg(target_os = "linux")]
    pub(super) fn stopped_recovery_peers(
        &mut self,
    ) -> io::Result<Option<Vec<std::net::SocketAddr>>> {
        if !self.applied()? {
            return Ok(None);
        }
        let claim = self.record()?.claim.ok_or_else(conflict)?;
        self.nft.begin_operation();
        let table = self.inspect_table()?.ok_or_else(conflict)?;
        if recover_owned_table(&self.nft, &table, &claim)?.1 != claim.rule_count {
            return Err(conflict());
        }
        // A running claim predating split updates has only a batch hash
        // in the journal. Recover exact transport tuples from its own rules.
        let mut peers = Vec::new();
        for rule in entries(&table)?.iter().filter_map(|row| row.get("rule")) {
            if let Some(name) = tunnel_permit(rule) {
                let name = std::ffi::CString::new(name).map_err(|_| invalid())?;
                if unsafe { libc::if_nametoindex(name.as_ptr()) } != 0 {
                    // A vanished engine can leave its kernel tunnel live.
                    return Err(io::ErrorKind::WouldBlock.into());
                }
                let error = io::Error::last_os_error();
                if !matches!(
                    error.raw_os_error(),
                    Some(libc::ENODEV | libc::ENXIO | libc::ENOENT)
                ) {
                    return Err(error);
                }
            }
            if let Some(peer) = recovery_peer(rule) {
                peers.push(peer);
            }
        }
        Ok(Some(peers))
    }

    /// Only call from an explicit, authorized local teardown. Native errors
    /// leave the claim intact until the owner can verify table absence.
    pub(super) fn disarm(&mut self) -> io::Result<()> {
        let record = self.record()?;
        self.nft.begin_operation();
        let current = self.inspect_table()?;
        if let Some(table) = current {
            let (mut claim, handle) = record
                .replacement
                .into_iter()
                .chain(record.claim)
                .find_map(|claim| {
                    recover_owned_table(&self.nft, &table, &claim)
                        .ok()
                        .map(|(handle, _, _)| (claim, handle))
                })
                .ok_or_else(|| context(Stage::FirewallOwnership, conflict()))?;
            if claim.handle.is_none() {
                claim.handle = Some(handle);
                self.persist(Some(claim))?;
            }
            // Use the verified kernel handle. If the table was replaced
            // after inspection, the command cannot target the replacement
            // by name.
            let removed = self.apply_batch(&format!("delete table inet handle {handle}\n"));
            if self.inspect_table()?.is_some() {
                removed?;
                return Err(conflict());
            }
        }
        self.persist(None)
    }

    fn record(&self) -> io::Result<Record> {
        if let Some(record) = self
            .journal
            .load()
            .map_err(|error| context(Stage::NetworkJournal, error))?
        {
            if !valid_boot(&record.boot)
                || record
                    .claim
                    .iter()
                    .chain(record.replacement.iter())
                    .any(|claim| {
                        !valid_token(&claim.token)
                            || !(6..=2 * super::MAX_PREFIXES
                                + super::MAX_PEERS
                                + 7
                                + MAX_LAN_CHECK_RULES)
                                .contains(&claim.rule_count)
                            || claim.handle == Some(0)
                            || (!claim.rule_hashes.is_empty()
                                && (claim.rule_hashes.len() != claim.rule_count
                                    || claim.rule_hashes.iter().any(|hash| {
                                        hash.len() != 64
                                            || !hash.bytes().all(|b| b.is_ascii_hexdigit())
                                    })))
                            || (claim.rule_hashes.is_empty()
                                && claim.lan_families.iter().any(|enabled| *enabled))
                    })
                || record.replacement.as_ref().is_some_and(|pending| {
                    pending.handle.is_some()
                        || record.claim.as_ref().is_none_or(|claim| {
                            claim.handle.is_none() || claim.token == pending.token
                        })
                })
            {
                return Err(invalid());
            }
            if self.boot.eq_ignore_ascii_case(&record.boot) {
                return Ok(record);
            }
        }
        Ok(self.new_record(None))
    }

    fn new_record(&self, claim: Option<Claim>) -> Record {
        Record {
            boot: self.boot.clone(),
            claim,
            replacement: None,
        }
    }

    fn persist(&mut self, claim: Option<Claim>) -> io::Result<()> {
        self.journal
            .save_state(&self.new_record(claim))
            .map_err(|error| context(Stage::NetworkJournal, error))
    }

    fn inspect_table(&mut self) -> io::Result<Option<Value>> {
        self.nft
            .inspect()
            .map_err(|error| context(Stage::FirewallState, error))
    }

    fn apply_batch(&mut self, batch: &str) -> io::Result<()> {
        self.nft
            .apply(batch)
            .map_err(|error| context(Stage::FirewallRules, error))
    }
}

fn render_claim(
    protected: &[IpNet],
    bypass: &[IpNet],
    links: &[(&str, u32)],
    traffic: RecoveryTraffic<'_>,
    existing: Option<&Claim>,
) -> io::Result<(Claim, String)> {
    let token = match existing {
        Some(claim) => claim.token.clone(),
        None => {
            let mut nonce = [0; 16];
            File::open("/dev/urandom")?.read_exact(&mut nonce)?;
            nonce.iter().map(|byte| format!("{byte:02x}")).collect()
        }
    };
    let batch = render_batch(&token, protected, bypass, links, traffic)?;
    let rules = batch
        .lines()
        .filter_map(|line| line.strip_prefix(RULE_TABLE_HEAD));
    let rule_count = rules.clone().count();
    let lan_families = lan_families(traffic.lan);
    let batch_hash = Sha256::digest(unambiguous_index_literals(&batch).as_bytes()).into();
    let mut claim = existing.cloned().unwrap_or(Claim {
        token,
        batch_hash,
        rule_hashes: Vec::new(),
        lan_families,
        rule_count,
        handle: None,
    });
    if (claim.batch_hash != batch_hash
        && claim.batch_hash != <[u8; 32]>::from(Sha256::digest(batch.as_bytes())))
        || claim.rule_count != rule_count
        || claim.lan_families != lan_families
    {
        return Err(conflict());
    }
    if claim.rule_hashes.is_empty() {
        claim.rule_hashes = rules
            .map(|line| {
                let (chain, body) = line.split_once(' ').expect("rendered chain");
                let (expression, _) = body.rsplit_once(" comment ").expect("rendered rule format");
                rule_hash(chain, expression)
            })
            .collect();
    }
    Ok((claim, batch))
}

fn rule_hash(chain: &str, expression: &str) -> String {
    let mut digest = Sha256::new();
    if chain != "output" {
        digest.update(chain.as_bytes());
        digest.update(b" ");
    }
    digest.update(expression.as_bytes());
    format!("{:x}", digest.finalize())
}

fn unambiguous_index_literals(input: &str) -> String {
    let mut batch = String::with_capacity(input.len());
    for line in input.split_inclusive('\n') {
        if let Some((index, rest)) = line
            .strip_prefix(RULE_HEAD)
            .and_then(|rule| rule.strip_prefix("oif "))
            .and_then(|rule| rule.split_once(' '))
        {
            if let Ok(index) = index.parse::<u32>() {
                // nft resolves a string as an interface name before parsing
                // it as an index. A 16-byte name cannot exist on Linux.
                write!(batch, "{RULE_HEAD}oif \"{index:016}\" {rest}").unwrap();
                continue;
            }
        }
        batch.push_str(line);
    }
    batch
}

#[cfg(target_os = "linux")]
fn recovery_peer(rule: &Value) -> Option<std::net::SocketAddr> {
    let [address, port, verdict] = rule.get("expr")?.as_array()?.as_slice() else {
        return None;
    };
    if verdict.as_object()?.len() != 1 || !verdict.get("accept")?.is_null() {
        return None;
    }
    let address: std::net::IpAddr = address.pointer("/match/right")?.as_str()?.parse().ok()?;
    let port_number: u16 = port.pointer("/match/right")?.as_u64()?.try_into().ok()?;
    let address_protocol = if address.is_ipv4() { "ip" } else { "ip6" };
    let expressions = rule.get("expr")?;
    if expressions.pointer("/0/match/op")?.as_str()? != "=="
        || expressions
            .pointer("/0/match/left/payload/protocol")?
            .as_str()?
            != address_protocol
        || expressions
            .pointer("/0/match/left/payload/field")?
            .as_str()?
            != "daddr"
        || port.pointer("/match/op")?.as_str()? != "=="
        || port.pointer("/match/left/payload/protocol")?.as_str()? != "udp"
        || port.pointer("/match/left/payload/field")?.as_str()? != "dport"
    {
        return None;
    }
    let peer = std::net::SocketAddr::new(address, port_number);
    super::valid_peer(peer).then_some(peer)
}

#[cfg(target_os = "linux")]
fn tunnel_permit(rule: &Value) -> Option<&str> {
    let [interface, name, verdict] = rule.get("expr")?.as_array()?.as_slice() else {
        return None;
    };
    if interface.pointer("/match/left/meta/key")?.as_str()? != "oif"
        || name.pointer("/match/left/meta/key")?.as_str()? != "oifname"
        || !verdict.get("accept")?.is_null()
    {
        return None;
    }
    let name = name.pointer("/match/right")?.as_str()?;
    super::owned_name(name).then_some(name)
}

fn valid_boot(boot: &str) -> bool {
    boot.len() == 36
        && boot.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
}

/// Check the dedicated table and every child before granting deletion.
/// A missing owned rule may be cleaned up, but a foreign child may not.
fn owned_table(nft: &impl Nft, table: &Value, claim: &Claim) -> io::Result<(u64, usize)> {
    verify_table(nft, table, claim, false)
}

fn recover_owned_table(
    nft: &impl Nft,
    table: &Value,
    claim: &Claim,
) -> io::Result<(u64, usize, bool)> {
    match owned_table(nft, table, claim) {
        Ok((handle, count)) => Ok((handle, count, false)),
        Err(_) if claim.handle.is_some() => {
            let (handle, count) = verify_table(nft, table, claim, true)?;
            Ok((handle, count, true))
        }
        Err(error) => Err(error),
    }
}

fn verify_table(
    nft: &impl Nft,
    table: &Value,
    claim: &Claim,
    legacy_indexes: bool,
) -> io::Result<(u64, usize)> {
    let mut table_handle = None;
    let mut chains = HashSet::new();
    let mut rule_count = 0;
    let mut previous_rule = None;
    let mut seen_handles = HashSet::new();
    let mut legacy_index_found = false;
    let mut legacy_batch = (legacy_indexes || claim.rule_hashes.is_empty())
        .then(|| policy_header(&claim.token, claim.lan_families));
    for row in entries(table)? {
        let (kind, item) = nft_row(row)?;
        if kind == "metainfo" {
            if !item.is_object() {
                return Err(invalid());
            }
            continue;
        }
        if item.get("family").and_then(Value::as_str) != Some("inet") {
            return Err(conflict());
        }
        let handle = item
            .get("handle")
            .and_then(Value::as_u64)
            .filter(|handle| *handle != 0)
            .ok_or_else(invalid)?;
        if kind != "table" && !seen_handles.insert(handle) {
            return Err(conflict());
        }
        match kind {
            "table"
                if table_handle.is_none()
                    && item.get("name").and_then(Value::as_str) == Some(TABLE)
                    && item.get("comment").and_then(Value::as_str) == Some(&claim.token)
                    && item
                        .get("flags")
                        .is_none_or(|flags| flags.as_array().is_some_and(Vec::is_empty))
                    && claim.handle.is_none_or(|saved| saved == handle) =>
            {
                table_handle = Some(handle);
            }
            "chain" if item["table"] == TABLE && item["comment"] == claim.token => {
                let name = item["name"].as_str().ok_or_else(conflict)?;
                let expected = if name == "output" {
                    item["type"] == "filter"
                        && item["hook"] == "output"
                        && item["prio"].as_i64() == Some(0)
                        && item["policy"] == "accept"
                } else {
                    LAN_CHAINS
                        .iter()
                        .zip(claim.lan_families)
                        .any(|(&chain, enabled)| enabled && chain == name)
                        && item.as_object().is_some_and(|fields| {
                            fields.keys().all(|key| {
                                matches!(
                                    key.as_str(),
                                    "family" | "table" | "name" | "handle" | "comment"
                                )
                            })
                        })
                };
                if !expected || !chains.insert(name) {
                    return Err(conflict());
                }
            }
            "rule" if item["table"] == TABLE => {
                let chain = item["chain"].as_str().ok_or_else(conflict)?;
                if !chains.contains(chain) {
                    return Err(conflict());
                }
                let position = item
                    .get("comment")
                    .and_then(Value::as_str)
                    .and_then(|comment| comment.split_once(':'))
                    .filter(|(token, _)| *token == claim.token)
                    .and_then(|(_, text)| {
                        text.parse::<usize>().ok().filter(|n| n.to_string() == text)
                    })
                    .filter(|position| *position < claim.rule_count)
                    .ok_or_else(conflict)?;
                let mut rule = if chain == "output" {
                    readback::expression(nft, &item["expr"])
                } else {
                    readback::lan_check(chain, &item["expr"])
                }
                .ok_or_else(conflict)?;
                if previous_rule.is_some_and(|previous| previous >= position) {
                    return Err(conflict());
                }
                if legacy_indexes
                    && chain == "output"
                    && (claim.rule_hashes.is_empty()
                        || claim.rule_hashes[position] != rule_hash(chain, &rule))
                {
                    let alternate = nft.numeric_oif_name(handle).and_then(|alias| {
                        let (_, rest) = rule.strip_prefix("oif ")?.split_once(' ')?;
                        rest.starts_with("oifname \"")
                            .then(|| format!("oif {alias} {rest}"))
                    });
                    if let Some(alternate) = alternate {
                        rule = alternate;
                        legacy_index_found = true;
                    }
                }
                if !claim.rule_hashes.is_empty()
                    && claim.rule_hashes[position] != rule_hash(chain, &rule)
                {
                    return Err(conflict());
                }
                if let Some(batch) = &mut legacy_batch {
                    writeln!(
                        batch,
                        "{RULE_TABLE_HEAD}{chain} {rule} comment \"{}:{position}\"",
                        claim.token
                    )
                    .expect("write string");
                }
                previous_rule = Some(position);
                rule_count += 1;
            }
            _ => return Err(conflict()),
        }
    }
    // A numeric shadow is only credible for a complete acknowledged legacy
    // batch. The old digest covers the pre-normalization spelling and every
    // other expression. Newly rendered claims hash the normalized spelling.
    if legacy_indexes && (!legacy_index_found || rule_count != claim.rule_count) {
        return Err(conflict());
    }
    if let Some(batch) = legacy_batch {
        let actual: [u8; 32] = Sha256::digest(batch.as_bytes()).into();
        if claim.batch_hash != actual
            && (legacy_indexes
                || claim.batch_hash
                    != <[u8; 32]>::from(Sha256::digest(
                        unambiguous_index_literals(&batch).as_bytes(),
                    )))
        {
            return Err(conflict());
        }
    }
    Ok((table_handle.ok_or_else(conflict)?, rule_count))
}

fn entries(document: &Value) -> io::Result<&[Value]> {
    if document.as_object().is_none_or(|object| object.len() != 1) {
        return Err(invalid());
    }
    document
        .get("nftables")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .ok_or_else(invalid)
}

fn nft_row(row: &Value) -> io::Result<(&str, &Value)> {
    let row = row
        .as_object()
        .filter(|row| row.len() == 1)
        .ok_or_else(invalid)?;
    row.iter()
        .next()
        .map(|(key, value)| (key.as_str(), value))
        .ok_or_else(invalid)
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid_linux_killswitch_state")
}

fn conflict() -> io::Error {
    io::Error::other("linux_killswitch_owner_conflict")
}

#[cfg(test)]
mod tests;

#[cfg(target_os = "linux")]
mod native;
mod readback;
#[cfg(target_os = "linux")]
pub(super) use native::NativeNft;
