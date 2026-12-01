use super::{render_batch, RecoveryTraffic, TABLE};
use crate::{forward_nat::valid_token, member_network::journal::ScopedJournal};
use ipnet::IpNet;
use nelomai_client_tunnel::redundancy::SessionScope;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    fs::File,
    io::{self, Read},
    path::Path,
};

pub(super) trait Nft {
    fn begin_operation(&mut self) {}
    fn inspect(&mut self) -> io::Result<Option<Value>>;
    fn apply(&mut self, input: &str) -> io::Result<()>;
}

#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Claim {
    token: String,
    batch_hash: [u8; 32],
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
        let table = match self.nft.inspect()? {
            Some(table) if saved.is_some() => table,
            Some(_) => return Err(conflict()),
            None if claim.handle.is_some() => return Err(conflict()),
            None => {
                // Commit intent before the kernel transaction. A lost
                // acknowledgement must not strand unowned rules.
                if saved.is_none() {
                    self.persist(Some(claim.clone()))?;
                }
                let applied = self.nft.apply(&batch);
                match self.nft.inspect()? {
                    Some(table) => table,
                    None => {
                        applied?;
                        return Err(conflict());
                    }
                }
            }
        };
        let (handle, count) = owned_table(&table, &claim)?;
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
        let table = self.nft.inspect()?.ok_or_else(conflict)?;
        if let Some(pending) = record.replacement.as_ref() {
            if let Ok((handle, count)) = owned_table(&table, pending) {
                if count != pending.rule_count {
                    return Err(conflict());
                }
                let (mut applied, _) =
                    render_claim(protected, bypass, links, traffic, Some(pending))?;
                applied.handle = Some(handle);
                return self.persist(Some(applied));
            }
        }
        let (handle, count) = owned_table(&table, current)?;
        if count != current.rule_count {
            return Err(conflict());
        }
        if record.replacement.is_none()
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
            self.journal.save_state(&record)?;
        }

        let submitted = self
            .nft
            .apply(&format!("delete table inet handle {handle}\n{batch}"));
        let table = self.nft.inspect()?.ok_or_else(conflict)?;
        match owned_table(&table, &desired) {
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
    pub(super) fn applied(&mut self) -> io::Result<bool> {
        let record = self.record()?;
        if record.claim.is_none() {
            return Ok(false);
        }
        self.nft.begin_operation();
        let table = self.nft.inspect()?.ok_or_else(conflict)?;
        let replacing = record.replacement.is_some();
        let actual = record
            .replacement
            .into_iter()
            .chain(record.claim)
            .find_map(|claim| {
                owned_table(&table, &claim)
                    .ok()
                    .filter(|(_, count)| *count == claim.rule_count)
                    .map(|(handle, _)| (claim, handle))
            })
            .ok_or_else(conflict)?;
        if actual.0.handle.is_none() || replacing {
            let (mut claim, handle) = actual;
            claim.handle = Some(handle);
            self.persist(Some(claim))?;
        }
        Ok(true)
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
        let table = self.nft.inspect()?.ok_or_else(conflict)?;
        if owned_table(&table, &claim)?.1 != claim.rule_count {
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
        let current = self.nft.inspect()?;
        if let Some(table) = current {
            let (mut claim, handle) = record
                .replacement
                .into_iter()
                .chain(record.claim)
                .find_map(|claim| {
                    owned_table(&table, &claim)
                        .ok()
                        .map(|(handle, _)| (claim, handle))
                })
                .ok_or_else(conflict)?;
            if claim.handle.is_none() {
                claim.handle = Some(handle);
                self.persist(Some(claim))?;
            }
            // Use the verified kernel handle. If the table was replaced
            // after inspection, the command cannot target the replacement
            // by name.
            let removed = self
                .nft
                .apply(&format!("delete table inet handle {handle}\n"));
            if self.nft.inspect()?.is_some() {
                removed?;
                return Err(conflict());
            }
        }
        self.persist(None)
    }

    fn record(&self) -> io::Result<Record> {
        if let Some(record) = self.journal.load()? {
            if !valid_boot(&record.boot)
                || record
                    .claim
                    .iter()
                    .chain(record.replacement.iter())
                    .any(|claim| {
                        !valid_token(&claim.token)
                            || !(6..=2 * super::MAX_PREFIXES + super::MAX_PEERS + 7)
                                .contains(&claim.rule_count)
                            || claim.handle == Some(0)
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
        self.journal.save_state(&self.new_record(claim))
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
    let rule_count = batch.lines().count() - 2;
    let batch_hash = Sha256::digest(batch.as_bytes()).into();
    let claim = existing.cloned().unwrap_or(Claim {
        token,
        batch_hash,
        rule_count,
        handle: None,
    });
    if claim.batch_hash != batch_hash || claim.rule_count != rule_count {
        return Err(conflict());
    }
    Ok((claim, batch))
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
fn owned_table(table: &Value, claim: &Claim) -> io::Result<(u64, usize)> {
    let mut table_handle = None;
    let mut chain = false;
    let mut rule_count = 0;
    let mut previous_rule = None;
    let mut seen_handles = HashSet::new();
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
                    && claim.handle.is_none_or(|saved| saved == handle) =>
            {
                table_handle = Some(handle);
            }
            "chain"
                if !chain
                    && item.get("table").and_then(Value::as_str) == Some(TABLE)
                    && item.get("name").and_then(Value::as_str) == Some("output")
                    && item.get("comment").and_then(Value::as_str) == Some(&claim.token)
                    && item.get("type").and_then(Value::as_str) == Some("filter")
                    && item.get("hook").and_then(Value::as_str) == Some("output")
                    && item.get("prio").and_then(Value::as_i64) == Some(0)
                    && item.get("policy").and_then(Value::as_str) == Some("accept") =>
            {
                chain = true;
            }
            "rule"
                if chain
                    && item.get("table").and_then(Value::as_str) == Some(TABLE)
                    && item.get("chain").and_then(Value::as_str) == Some("output") =>
            {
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
                if previous_rule.is_some_and(|previous| previous >= position)
                    || item
                        .get("expr")
                        .and_then(Value::as_array)
                        .is_none_or(Vec::is_empty)
                {
                    return Err(conflict());
                }
                previous_rule = Some(position);
                rule_count += 1;
            }
            _ => return Err(conflict()),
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
#[cfg(target_os = "linux")]
pub(super) use native::NativeNft;
