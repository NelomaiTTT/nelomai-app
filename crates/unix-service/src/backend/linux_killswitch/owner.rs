use super::{create_batch, TABLE};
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

trait Nft {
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
}

/// Mutations require the service's exclusive, shared engine gate. Reopen
/// after losing the engine; dropping this object leaves kernel rules intact.
struct Owner<N> {
    nft: N,
    journal: ScopedJournal<Record>,
    boot: String,
}

impl<N: Nft> Owner<N> {
    fn open(root: &Path, scope: SessionScope, uid: u32, boot: &str, nft: N) -> io::Result<Self> {
        if !valid_boot(boot) {
            return Err(invalid());
        }
        let journal = ScopedJournal::open_named(root, scope, uid, "linux-killswitch.json")?;
        let owner = Self {
            nft,
            journal,
            boot: boot.into(),
        };
        owner.read_claim()?;
        Ok(owner)
    }

    /// Install or reconcile the same initial batch. A changed policy needs a
    /// separate atomic update; a retry must not replace an existing guard.
    fn arm(
        &mut self,
        protected: &[IpNet],
        bypass: &[IpNet],
        links: &[(&str, u32)],
    ) -> io::Result<()> {
        let saved = self.read_claim()?;
        let token = match saved.as_ref() {
            Some(claim) => claim.token.clone(),
            None => {
                let mut nonce = [0; 16];
                File::open("/dev/urandom")?.read_exact(&mut nonce)?;
                nonce.iter().map(|byte| format!("{byte:02x}")).collect()
            }
        };
        let batch = create_batch(&token, protected, bypass, links)?;
        let rule_count = batch.lines().count() - 2;
        let batch_hash = Sha256::digest(batch.as_bytes()).into();
        let mut claim = saved.clone().unwrap_or(Claim {
            token,
            batch_hash,
            rule_count,
            handle: None,
        });
        if claim.batch_hash != batch_hash || claim.rule_count != rule_count {
            return Err(conflict());
        }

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

    /// Only call from an explicit, authorized local teardown. Native errors
    /// leave the claim intact until the owner can verify table absence.
    fn disarm(&mut self) -> io::Result<()> {
        let claim = self.read_claim()?;
        self.nft.begin_operation();
        let current = self.nft.inspect()?;
        let Some(mut claim) = claim else {
            return if current.is_none() {
                Ok(())
            } else {
                Err(conflict())
            };
        };
        if let Some(table) = current {
            let (handle, _) = owned_table(&table, &claim)?;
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

    fn read_claim(&self) -> io::Result<Option<Claim>> {
        let Some(record) = self.journal.load()? else {
            return Ok(None);
        };
        if !valid_boot(&record.boot)
            || record.claim.as_ref().is_some_and(|claim| {
                !valid_token(&claim.token)
                    || !(6..=2 * super::MAX_PREFIXES + 6).contains(&claim.rule_count)
                    || claim.handle == Some(0)
            })
        {
            return Err(invalid());
        }
        Ok(record
            .claim
            .filter(|_| record.boot.eq_ignore_ascii_case(&self.boot)))
    }

    fn persist(&mut self, claim: Option<Claim>) -> io::Result<()> {
        self.journal.save_state(&Record {
            boot: self.boot.clone(),
            claim,
        })
    }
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
