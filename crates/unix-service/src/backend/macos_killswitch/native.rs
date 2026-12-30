use super::{
    conflict, invalid, numbered, safe_foreign_filter, valid_proc_name, Link, RefClaim,
    RefOwnership, UnconfirmedPfStates, ANCHOR,
};
use crate::member_network::diagnostic::{context, FirewallCommandFailure, Stage};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    ffi::{CStr, CString},
    fs::{File, OpenOptions},
    io::{self, Write},
    mem::size_of,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    os::fd::{AsRawFd, FromRawFd},
    os::unix::fs::OpenOptionsExt,
    process::{Command, Stdio},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const PF: &str = "/sbin/pfctl";
const APPLE: &str = "com.apple";
const MAX_OUTPUT: usize = 4 * 1024 * 1024;
const MAX_ANCHORS: usize = 64;
const MAX_VM_LEAVES: usize = 4096;
const SHARING: &str = "com.apple.internet-sharing";
pub(super) const MAX_REFERENCES: usize = 128;
const MAX_LINK_ADDRESSES: usize = 8;
const OPERATION_TIMEOUT: Duration = Duration::from_secs(3);

// Darwin pfvar.h. The public pfctl frontend cannot persist a write-ahead
// identity for the process that acquired a reference. These ioctls take the
// reference in the journaled engine PID and return the exact native token.
const DIOCGETSTARTERS: libc::c_ulong = 0xc0104405;
const DIOCSTARTREF: libc::c_ulong = 0x40084408;
const DIOCSTOPREF: libc::c_ulong = 0xc0104409;
const REFERENCE_WINDOW_SECS: u64 = 10;

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct KernelToken {
    token: u64,
    timestamp: u64,
    pid: i32,
    name: [libc::c_char; 64],
}

#[repr(C)]
struct KernelTokens {
    size: libc::c_int,
    buffer: *mut KernelToken,
}

#[repr(C)]
struct KernelRemoveToken {
    token: u64,
    remaining: u64,
}

const _: () = {
    assert!(size_of::<KernelToken>() == 84);
    assert!(size_of::<KernelTokens>() == 16);
    assert!(size_of::<KernelRemoveToken>() == 16);
};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Reference {
    token: u64,
    timestamp: u64,
    pid: i32,
    name: String,
}

impl Reference {
    pub(super) fn valid(&self) -> bool {
        self.token != 0 && self.timestamp != 0 && self.pid > 0 && valid_proc_name(&self.name)
    }
}

pub(super) struct Native {
    deadline: Instant,
}

impl Native {
    pub(super) fn new() -> Self {
        Self {
            deadline: Instant::now() + OPERATION_TIMEOUT,
        }
    }

    pub(super) fn inspect_anchor(&self) -> io::Result<Vec<String>> {
        let root = self.anchor_children("")?;
        if !root.iter().any(|name| name == APPLE)
            || !self
                .anchor_children(APPLE)?
                .iter()
                .any(|path| path == ANCHOR)
        {
            return Ok(Vec::new());
        }
        for args in [
            &["-sn"][..],
            &["-s", "Tables"][..],
            &["-s", "Anchors"][..],
            &["-s", "dummynet"][..],
        ] {
            if !self.show(ANCHOR, args)?.trim().is_empty() {
                return Err(conflict());
            }
        }
        Ok(lines(&self.show(ANCHOR, &["-sr"])?)
            .map(str::to_owned)
            .collect())
    }

    pub(super) fn dry_run(&self, body: &str) -> io::Result<Vec<String>> {
        Ok(lines(
            &self
                .run(
                    &[
                        "-n",
                        "-v",
                        "-p",
                        "/dev/null",
                        "-a",
                        ANCHOR,
                        "-R",
                        "-o",
                        "none",
                        "-f",
                        "-",
                    ],
                    Some(body),
                )
                .map_err(|error| context(Stage::FirewallRules, error))?,
        )
        .map(str::to_owned)
        .collect())
    }

    pub(super) fn load_rules(&self, body: &str) -> io::Result<()> {
        self.run(&["-a", ANCHOR, "-R", "-o", "none", "-f", "-"], Some(body))
            .map_err(|error| context(Stage::FirewallRules, error))?;
        Ok(())
    }

    pub(super) fn verify_enforcement(
        &self,
        reference: &RefOwnership,
        rules: &[String],
    ) -> io::Result<()> {
        verify_enforcement_with(
            rules,
            || self.verify_environment(),
            || self.inspect_anchor(),
            || self.verify_enabled_reference(reference),
        )
    }

    pub(super) fn verify_enabled_reference(&self, owner: &RefOwnership) -> io::Result<()> {
        let status = self
            .run(&["-si"], None)
            .map_err(|error| context(Stage::FirewallOwnership, error))?;
        let mut status = lines(&status).filter(|line| line.starts_with("Status:"));
        if !status
            .next()
            .is_some_and(|line| line.split_whitespace().take(2).eq(["Status:", "Enabled"]))
            || status.next().is_some()
        {
            return Err(context(Stage::FirewallOwnership, conflict()));
        }
        self.resolve_reference(owner)
            .map_err(|error| context(Stage::FirewallOwnership, error))?
            .ok_or_else(|| context(Stage::FirewallOwnership, conflict()))
            .map(drop)
    }

    pub(super) fn verify_environment(&self) -> io::Result<bool> {
        let sharing = self.verify_compatible_environment()?;
        self.verify_states()?;
        Ok(sharing)
    }

    pub(super) fn verify_compatible_environment(&self) -> io::Result<bool> {
        let sharing = self
            .verify_rule_environment()
            .map_err(|error| context(Stage::FirewallRules, error))?;
        // Validate that native reference ownership can be observed before any
        // anchor or state mutation. Unknown ABI/kernel readback fails admission.
        self.references()
            .map_err(|error| context(Stage::FirewallOwnership, error))?;
        Ok(sharing)
    }

    fn verify_rule_environment(&self) -> io::Result<bool> {
        let sharing = sharing_hooks(&self.run(&["-sr"], None)?, &self.run(&["-sn"], None)?)?;
        if !lines(&self.run(&["-s", "dummynet"], None)?)
            .all(|rule| rule == "dummynet-anchor \"com.apple/*\" all")
        {
            return Err(unsupported());
        }
        let interfaces = self.run(&["-v", "-s", "Interfaces"], None)?;
        if interfaces.trim().is_empty()
            || lines(&interfaces).any(|line| line.contains("skip") && line != "lo0 (skip)")
        {
            return Err(unsupported());
        }
        self.verify_children(sharing)?;
        if sharing {
            verify_sharing(|path, args| self.show(path, args))?;
        }
        Ok(sharing)
    }

    fn verify_states(&self) -> io::Result<()> {
        // PF checks existing state before walking the rules. Even an
        // interface-bound state can survive reuse of a utun name in Darwin.
        if non_loopback_state_interfaces(&self.read_states()?)?.is_empty() {
            Ok(())
        } else {
            Err(unconfirmed_states())
        }
    }

    pub(super) fn retire_non_loopback_states(&self) -> io::Result<()> {
        let output = self.read_states()?;
        let interfaces = non_loopback_state_interfaces(&output)?;
        if interfaces.is_empty() {
            return Ok(());
        }
        // Darwin uses the exact state interface name, including uppercase
        // ALL for floating states. Never omit the interface selector.
        for interface in interfaces {
            self.run(&["-i", interface, "-F", "states"], None)
                .map_err(|error| context(Stage::FirewallState, error))?;
        }
        self.verify_states()
    }

    fn read_states(&self) -> io::Result<String> {
        self.run(&["-ss"], None)
            .map_err(|error| context(Stage::FirewallState, error))
    }

    fn verify_children(&self, sharing: bool) -> io::Result<()> {
        let mut paths = vec![APPLE.to_owned()];
        let mut visited = 0;
        let mut vm_leaves = 0;
        let mut device = None;
        while let Some(path) = paths.pop() {
            if path
                .strip_prefix("com.apple/nlm_vm_")
                .is_some_and(crate::forward_nat::valid_token)
            {
                vm_leaves += 1;
                if vm_leaves > MAX_VM_LEAVES || Instant::now() >= self.deadline {
                    return Err(unsupported());
                }
                if device.is_none() {
                    device = Some(pf_device(false)?);
                }
                verify_empty_vm(device.as_ref().ok_or_else(unsupported)?, &path)?;
                continue;
            }
            visited += 1;
            if visited > MAX_ANCHORS {
                return Err(unsupported());
            }
            if path == ANCHOR {
                // The caller verifies our exact owned child separately.
                continue;
            }
            paths.extend(self.anchor_children(&path)?);
            let dummynet = self.show(&path, &["-s", "dummynet"])?;
            if !dummynet.trim().is_empty() {
                return Err(unsupported());
            }
            let before_guard = path == APPLE || path.as_str() < ANCHOR;
            let filter = self.show(&path, &["-sr"])?;
            let nat = self.show(&path, &["-sn"])?;
            if !lines(&filter).all(|rule| {
                safe_anchor_call(&path, rule)
                    || (!sharing && safe_foreign_filter(rule, before_guard))
            }) || !nat.trim().is_empty()
            {
                return Err(unsupported());
            }
        }
        Ok(())
    }

    fn anchor_children(&self, anchor: &str) -> io::Result<Vec<String>> {
        let args = ["-s", "Anchors"];
        let listed = if anchor.is_empty() {
            self.run(&args, None)?
        } else {
            self.show(anchor, &args)?
        };
        let prefix = format!("{anchor}/");
        lines(&listed)
            .map(|child| {
                let child = child.strip_prefix(&prefix).unwrap_or(child);
                if !valid_anchor_name(child) {
                    return Err(unsupported());
                }
                if anchor.is_empty() {
                    Ok(child.to_owned())
                } else {
                    Ok(format!("{anchor}/{child}"))
                }
            })
            .collect()
    }

    fn show(&self, anchor: &str, args: &[&str]) -> io::Result<String> {
        let mut command = vec!["-a", anchor];
        command.extend_from_slice(args);
        self.run(&command, None)
    }

    fn run(&self, args: &[&str], body: Option<&str>) -> io::Result<String> {
        self.run_at(PF, args, body)
    }

    fn run_at(&self, program: &str, args: &[&str], body: Option<&str>) -> io::Result<String> {
        let timeout = self.deadline.saturating_duration_since(Instant::now());
        if timeout.is_zero() {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "macos_pf_timeout"));
        }
        let mut command = Command::new(program);
        command.args(args).env("LC_ALL", "C");
        let output = if let Some(body) = body {
            if body.len() > MAX_OUTPUT {
                return Err(invalid());
            }
            let (read, mut write) = pipe()?;
            command.stdin(Stdio::from(read));
            std::thread::scope(|scope| {
                let write = scope.spawn(move || write.write_all(body.as_bytes()));
                let output =
                    crate::process::output_with_limit(&mut command, timeout, Some(MAX_OUTPUT));
                drop(command);
                let written = write.join().map_err(|_| invalid())?;
                let output = output?;
                if let Err(error) = written {
                    // Early pfctl rejection can close the pipe before the
                    // complete ruleset is written. Keep the write error kind.
                    return Err(if output.status.success() {
                        error
                    } else {
                        io::Error::new(error.kind(), FirewallCommandFailure::PfExit(output.status))
                    });
                }
                Ok(output)
            })?
        } else {
            crate::process::output_with_limit(
                command.stdin(Stdio::null()),
                timeout,
                Some(MAX_OUTPUT),
            )?
        };
        if !output.status.success() {
            return Err(io::Error::other(FirewallCommandFailure::PfExit(
                output.status,
            )));
        }
        let text = String::from_utf8(output.stdout).map_err(|_| invalid())?;
        if text.contains('\0') {
            return Err(invalid());
        }
        Ok(text)
    }

    pub(super) fn links(&self, links: &[(&str, u32)]) -> io::Result<Vec<Link>> {
        if links.len() > 2 {
            return Err(invalid());
        }
        let mut resolved = Vec::new();
        for (name, index) in links {
            if !numbered(name, "utun")
                || *index == 0
                || resolved
                    .iter()
                    .any(|link: &Link| link.name == *name || link.index == *index)
            {
                return Err(invalid());
            }
            resolved.push(Link {
                name: (*name).into(),
                index: *index,
                sources: link_addresses(name, *index)?,
            });
        }
        resolved.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(resolved)
    }

    pub(super) fn check_link_incarnations(&self, links: &[Link]) -> io::Result<bool> {
        let mut present = false;
        for link in links {
            let current = interface_index(&link.name)?;
            if current > 0 && current != link.index {
                return Err(conflict());
            }
            present |= current > 0;
        }
        Ok(present)
    }

    pub(super) fn check_links(&self, links: &[Link]) -> io::Result<()> {
        for link in links {
            if link_addresses(&link.name, link.index)? != link.sources {
                return Err(conflict());
            }
        }
        Ok(())
    }

    pub(super) fn prepare_reference(&self) -> io::Result<RefClaim> {
        let pid = i32::try_from(std::process::id()).map_err(|_| invalid())?;
        // PF stores the kernel command name (p_comm). The short process
        // record exposes those bytes, reserving its final byte for NUL.
        let mut info: libc::proc_bsdshortinfo = unsafe { std::mem::zeroed() };
        let size = size_of::<libc::proc_bsdshortinfo>() as libc::c_int;
        let got = unsafe {
            libc::proc_pidinfo(
                pid,
                libc::PROC_PIDT_SHORTBSDINFO,
                0,
                (&mut info as *mut libc::proc_bsdshortinfo).cast(),
                size,
            )
        };
        if got != size || info.pbsi_pid != pid as u32 {
            return Err(conflict());
        }
        let name = token_name(&info.pbsi_comm)?;
        let previous = self
            .references()?
            .into_iter()
            .filter(|reference| reference.pid == pid && same_kernel_name(&reference.name, &name))
            .map(|reference| reference.token)
            .collect();
        let since = epoch_seconds()?;
        Ok(RefClaim {
            pid,
            name,
            since,
            previous,
        })
    }

    pub(super) fn acquire_reference(&self, pending: &RefClaim) -> io::Result<Reference> {
        let now = epoch_seconds()?;
        if self.deadline <= Instant::now()
            || now < pending.since
            || now >= pending.since.saturating_add(REFERENCE_WINDOW_SECS)
        {
            return Err(conflict());
        }
        let device = pf_device(true)?;
        let mut token: u64 = 0;
        ioctl(&device, DIOCSTARTREF, &mut token)?;
        self.resolve_reference(&RefOwnership::Acquiring(pending.clone()))?
            .filter(|reference| reference.token == token)
            .ok_or_else(conflict)
    }

    pub(super) fn resolve_reference(
        &self,
        ownership: &RefOwnership,
    ) -> io::Result<Option<Reference>> {
        let mut list = match ownership {
            RefOwnership::None => return Ok(None),
            _ => self.references()?,
        };
        match ownership {
            RefOwnership::None => unreachable!(),
            RefOwnership::Owned(reference) => {
                if list
                    .iter()
                    .any(|other| other.token == reference.token && *other != *reference)
                {
                    return Err(conflict());
                }
                Ok(list.into_iter().find(|other| other == reference))
            }
            RefOwnership::Acquiring(claim) => {
                list.retain(|reference| {
                    reference.pid == claim.pid
                        && same_kernel_name(&reference.name, &claim.name)
                        && reference.timestamp >= claim.since
                        && reference.timestamp <= claim.since.saturating_add(REFERENCE_WINDOW_SECS)
                        && !claim.previous.contains(&reference.token)
                });
                match list.as_slice() {
                    [] => Ok(None),
                    [reference] => Ok(Some(reference.clone())),
                    _ => Err(conflict()),
                }
            }
        }
    }

    pub(super) fn release_reference(&self, reference: &Reference) -> io::Result<()> {
        let owner = RefOwnership::Owned(reference.clone());
        if self.resolve_reference(&owner)?.is_none() {
            return Ok(());
        }
        let device = pf_device(true)?;
        let mut native = KernelRemoveToken {
            token: reference.token,
            remaining: 0,
        };
        let result = ioctl(&device, DIOCSTOPREF, &mut native);
        if self.resolve_reference(&owner)?.is_some() {
            result?;
            return Err(conflict());
        }
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn set_test_state_rule(&self, body: &str) -> io::Result<()> {
        self.run(
            &["-a", "com.apple/000.nelomai-test-state", "-R", "-f", "-"],
            Some(body),
        )?;
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn test_state_rule_present(&self) -> io::Result<bool> {
        const FIXTURE: &str = "com.apple/000.nelomai-test-state";
        if self
            .anchor_children(APPLE)?
            .iter()
            .any(|name| name == FIXTURE)
        {
            return Ok(!self.show(FIXTURE, &["-sr"])?.trim().is_empty());
        }
        Ok(false)
    }

    #[cfg(test)]
    pub(super) fn test_state_visible(
        &self,
        interface: &str,
        endpoint: std::net::SocketAddr,
    ) -> io::Result<bool> {
        let output = self.run(&["-ss"], None)?;
        let endpoint = endpoint.to_string();
        let visible = lines(&output).any(|line| {
            line.split_whitespace().next() == Some(interface) && line.contains(&endpoint)
        });
        Ok(visible)
    }

    #[cfg(test)]
    pub(super) fn reference_count_for_test(&self) -> io::Result<usize> {
        self.references().map(|references| references.len())
    }

    fn references(&self) -> io::Result<Vec<Reference>> {
        let device = pf_device(false)?;
        let empty = KernelToken {
            token: 0,
            timestamp: 0,
            pid: 0,
            name: [0; 64],
        };
        let mut output = [empty; MAX_REFERENCES + 1];
        let mut buffer = KernelTokens {
            size: size_of::<[KernelToken; MAX_REFERENCES + 1]>() as i32,
            buffer: output.as_mut_ptr(),
        };
        match ioctl(&device, DIOCGETSTARTERS, &mut buffer) {
            Err(error) if error.raw_os_error() == Some(libc::ENOENT) => return Ok(Vec::new()),
            result => result?,
        }
        let bytes = usize::try_from(buffer.size).map_err(|_| invalid())?;
        let count = bytes / size_of::<KernelToken>();
        if bytes % size_of::<KernelToken>() != 0 || count > MAX_REFERENCES {
            return Err(invalid());
        }
        output[..count]
            .iter()
            .map(|row| {
                let reference = Reference {
                    token: row.token,
                    timestamp: row.timestamp,
                    pid: row.pid,
                    name: token_name(&row.name)?,
                };
                if !reference.valid() {
                    return Err(invalid());
                }
                Ok(reference)
            })
            .collect()
    }
}

pub(super) fn verify_enforcement_with(
    rules: &[String],
    verify_environment: impl FnOnce() -> io::Result<bool>,
    inspect_anchor: impl FnOnce() -> io::Result<Vec<String>>,
    verify_enabled_reference: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    if verify_environment()? && !super::covers_sharing(rules) {
        return Err(unsupported());
    }
    if inspect_anchor()? != rules {
        return Err(conflict());
    }
    // Reconcile the exact owned reference after the multi-command readback.
    // Releasing it can disable PF while leaving the anchor rules installed.
    verify_enabled_reference()
}

// Only Apple's additional hooks after the normal wildcard are supported.
fn sharing_hooks(root: &str, nat: &str) -> io::Result<bool> {
    let baseline = [
        "scrub-anchor \"com.apple/*\" all fragment reassemble",
        "anchor \"com.apple/*\" all",
    ];
    let shared = [
        baseline[0],
        "scrub-anchor \"com.apple.internet-sharing\" all fragment reassemble",
        baseline[1],
        "anchor \"com.apple.internet-sharing\" all",
    ];
    let nat_hooks = [
        "nat-anchor \"com.apple/*\" all",
        "rdr-anchor \"com.apple/*\" all",
    ];
    if lines(root).eq(shared) {
        if lines(nat).eq([
            nat_hooks[0],
            "nat-anchor \"com.apple.internet-sharing\" all",
            nat_hooks[1],
            "rdr-anchor \"com.apple.internet-sharing\" all",
        ]) {
            return Ok(true);
        }
        return Err(unsupported());
    }
    let mut hooks = 0;
    for rule in lines(root) {
        if rule == baseline[1] {
            hooks += 1;
        } else if rule != baseline[0] && rule != "dummynet-anchor \"com.apple/*\" all" {
            return Err(unsupported());
        }
    }
    if hooks != 1 || !lines(nat).all(|rule| nat_hooks.contains(&rule)) {
        return Err(unsupported());
    }
    Ok(false)
}

fn verify_sharing(mut show: impl FnMut(&str, &[&str]) -> io::Result<String>) -> io::Result<()> {
    let filter = show(SHARING, &["-sr"])?;
    let nat = show(SHARING, &["-sn"])?;
    if !lines(&filter).eq([
        "scrub-anchor \"shared_v4\" all fragment reassemble",
        "anchor \"shared_v4\" all",
    ]) || !lines(&nat).eq([
        "nat-anchor \"shared_v4\" all",
        "rdr-anchor \"shared_v4\" all",
    ]) || !show(SHARING, &["-s", "dummynet"])?.trim().is_empty()
    {
        return Err(unsupported());
    }
    let path = "com.apple.internet-sharing/shared_v4";
    let rules = show(path, &["-sr"])?;
    if !lines(&rules).eq([
        "scrub on en0 all no-df fragment reassemble",
        "pass on en0 inet all flags any keep state",
        "pass on en0 inet proto esp all no state",
        "pass inet proto igmp all keep state allow-opts",
    ]) || !show(path, &["-sn"])?.trim().is_empty()
        || !show(path, &["-s", "dummynet"])?.trim().is_empty()
        || !show(path, &["-s", "Anchors"])?.trim().is_empty()
    {
        return Err(unsupported());
    }
    Ok(())
}

// Darwin pfvar.h, LP64. Read counters only. A matching name alone
// never grants a VM anchor an exemption from inspection.
fn verify_empty_vm(device: &File, path: &str) -> io::Result<()> {
    #[repr(C, align(8))]
    struct RuleQuery {
        header: [u32; 3],
        count: u32,
        anchor: [u8; 1024],
        call: [u8; 1024],
        rule_prefix: [u8; 1004],
        action: u8,
        tail: [u8; 35],
    }
    #[repr(C)]
    struct Children {
        count: u32,
        path: [u8; 1024],
        name: [u8; 64],
    }
    #[repr(C, align(8))]
    struct Tables {
        anchor: [u8; 1024],
        rest: [u8; 40],
        buffer: u64,
        element_size: u32,
        count: u32,
        tail: [u32; 6],
    }
    const _: () = {
        assert!(size_of::<RuleQuery>() == 3104);
        assert!(size_of::<Children>() == 1092);
        assert!(size_of::<Tables>() == 1104);
    };
    let mut anchor = [0; 1024];
    anchor
        .get_mut(..path.len())
        .ok_or_else(unsupported)?
        .copy_from_slice(path.as_bytes());
    // DIOCGETRULES for filter, scrub, NAT, BINAT, RDR and dummynet.
    for action in [0, 2, 4, 6, 8, 11] {
        let mut query = RuleQuery {
            header: [0; 3],
            count: u32::MAX,
            anchor,
            call: [0; 1024],
            rule_prefix: [0; 1004],
            action,
            tail: [0; 35],
        };
        ioctl(device, 0xcc204406, &mut query)?;
        if query.count != 0 {
            return Err(unsupported());
        }
    }
    let mut children = Children {
        count: u32::MAX,
        path: anchor,
        name: [0; 64],
    };
    ioctl(device, 0xc444443a, &mut children)?; // DIOCGETRULESETS
    let mut tables = Tables {
        anchor,
        rest: [0; 40],
        buffer: 0,
        element_size: 1064,
        count: 0,
        tail: [0; 6],
    };
    ioctl(device, 0xc450443f, &mut tables)?; // DIOCRGETTABLES
    if children.count != 0 || tables.count != 0 {
        return Err(unsupported());
    }
    Ok(())
}

fn lines(text: &str) -> impl Iterator<Item = &str> {
    text.lines().map(str::trim).filter(|line| !line.is_empty())
}

pub(super) fn non_loopback_state_interfaces(output: &str) -> io::Result<BTreeSet<&str>> {
    let mut interfaces = BTreeSet::new();
    for line in lines(output) {
        let mut fields = line.split_whitespace();
        let interface = fields.next().ok_or_else(unconfirmed_states)?;
        if !crate::forward_nat::valid_name(interface)
            || !interface.as_bytes()[0].is_ascii_alphabetic()
            || fields.next().is_none()
            || !fields.any(|field| matches!(field, "->" | "<-"))
        {
            return Err(unconfirmed_states());
        }
        if interface != "lo0" {
            interfaces.insert(interface);
        }
    }
    Ok(interfaces)
}

fn unconfirmed_states() -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, UnconfirmedPfStates)
}

fn valid_anchor_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 63
        && name.as_bytes()[0] != b'_'
        && !matches!(name, "." | "..")
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
}

fn safe_anchor_call(parent: &str, rule: &str) -> bool {
    let Some(path) = rule
        .strip_prefix("anchor \"")
        .and_then(|text| text.strip_suffix("\" all"))
    else {
        return false;
    };
    let path = path.strip_prefix(&format!("{parent}/")).unwrap_or(path);
    let path = path.strip_suffix("/*").unwrap_or(path);
    valid_anchor_name(path)
}

pub(super) fn interface_index(name: &str) -> io::Result<u32> {
    let name = CString::new(name).map_err(|_| invalid())?;
    let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
    if index != 0 {
        return Ok(index);
    }
    let error = io::Error::last_os_error();
    if matches!(
        error.raw_os_error(),
        Some(libc::ENODEV | libc::ENXIO | libc::ENOENT)
    ) {
        return Ok(0);
    }
    Err(error)
}

fn link_addresses(name: &str, index: u32) -> io::Result<Vec<IpAddr>> {
    let name = CString::new(name).map_err(|_| invalid())?;
    if unsafe { libc::if_nametoindex(name.as_ptr()) } != index {
        return Err(conflict());
    }
    let mut list = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut list) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut cursor = list;
    let mut sources = Vec::new();
    while let Some(entry) = unsafe { cursor.as_ref() } {
        cursor = entry.ifa_next;
        if entry.ifa_name.is_null()
            || entry.ifa_addr.is_null()
            || unsafe { CStr::from_ptr(entry.ifa_name) } != name.as_c_str()
        {
            continue;
        }
        let interface = unsafe { &*entry.ifa_addr };
        let ip = match interface.sa_family as libc::c_int {
            libc::AF_INET if usize::from(interface.sa_len) >= size_of::<libc::sockaddr_in>() => {
                let addr = unsafe { &*entry.ifa_addr.cast::<libc::sockaddr_in>() };
                IpAddr::V4(Ipv4Addr::from(addr.sin_addr.s_addr.to_ne_bytes()))
            }
            libc::AF_INET6 if usize::from(interface.sa_len) >= size_of::<libc::sockaddr_in6>() => {
                let addr = unsafe { &*entry.ifa_addr.cast::<libc::sockaddr_in6>() };
                let ip = Ipv6Addr::from(addr.sin6_addr.s6_addr);
                if ip.is_unicast_link_local() || ip.to_ipv4_mapped().is_some() {
                    continue;
                }
                IpAddr::V6(ip)
            }
            _ => continue,
        };
        if !ip.is_unspecified() && !ip.is_loopback() && !ip.is_multicast() {
            sources.push(ip);
        }
    }
    unsafe { libc::freeifaddrs(list) };
    sources.sort_unstable();
    sources.dedup();
    if unsafe { libc::if_nametoindex(name.as_ptr()) } != index
        || sources.is_empty()
        || sources.len() > MAX_LINK_ADDRESSES
    {
        return Err(conflict());
    }
    Ok(sources)
}

fn pf_device(write: bool) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(write)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open("/dev/pf")
}

fn ioctl<T>(file: &File, request: libc::c_ulong, argument: &mut T) -> io::Result<()> {
    if unsafe { libc::ioctl(file.as_raw_fd(), request, argument as *mut T) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn epoch_seconds() -> io::Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|time| time.as_secs())
        .map_err(|_| invalid())
}

fn same_kernel_name(native: &str, process_info: &str) -> bool {
    native == process_info
        || (native.len() == libc::MAXCOMLEN
            && process_info.len() == libc::MAXCOMLEN - 1
            && native.starts_with(process_info))
}

fn token_name(buffer: &[libc::c_char]) -> io::Result<String> {
    let bytes = buffer
        .iter()
        .take_while(|byte| **byte != 0)
        .map(|byte| *byte as u8)
        .collect();
    let name = String::from_utf8(bytes).map_err(|_| invalid())?;
    if !valid_proc_name(&name) {
        return Err(invalid());
    }
    Ok(name)
}

fn pipe() -> io::Result<(File, File)> {
    let mut descriptors = [-1; 2];
    if unsafe { libc::pipe(descriptors.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let read = unsafe { File::from_raw_fd(descriptors[0]) };
    let write = unsafe { File::from_raw_fd(descriptors[1]) };
    for fd in descriptors {
        if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok((read, write))
}

fn unsupported() -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, "macos_pf_incompatible")
}

#[cfg(test)]
mod command_diagnostics_tests {
    use super::*;
    use crate::member_network::diagnostic::PairFailure;

    #[test]
    fn pf_command_records_signal_termination() {
        let error = Native::new()
            .run_at("/bin/sh", &["-c", "kill -TERM $$"], None)
            .unwrap_err();
        assert_eq!(
            PairFailure::from_io(Stage::FirewallRules, &error).to_string(),
            "stage=firewall_rules; origin=firewall_rules; cause=macos_pf_command_signaled; native_status=Some(15)"
        );
    }

    #[test]
    fn early_pf_failure_retains_exit_code_when_stdin_closes() {
        let input = "private-input".repeat(100_000);
        let error = Native::new()
            .run_at("/bin/sh", &["-c", "exit 23"], Some(&input))
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::BrokenPipe);
        assert_eq!(
            PairFailure::from_io(Stage::FirewallRules, &error).to_string(),
            "stage=firewall_rules; origin=firewall_rules; cause=macos_pf_command_failed; native_status=Some(23)"
        );
    }

    #[test]
    fn pf_command_failure_retains_the_exit_code_without_process_text() {
        let error = Native::new()
            .run_at("/bin/sh", &["-c", "echo private-output >&2; exit 23"], None)
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Other);
        assert_eq!(
            PairFailure::from_io(Stage::FirewallRules, &error).to_string(),
            "stage=firewall_rules; origin=firewall_rules; cause=macos_pf_command_failed; native_status=Some(23)"
        );
    }
}

#[cfg(test)]
mod sharing_tests {
    use super::*;
    const ROOT:&str="scrub-anchor \"com.apple/*\" all fragment reassemble\nscrub-anchor \"com.apple.internet-sharing\" all fragment reassemble\nanchor \"com.apple/*\" all\nanchor \"com.apple.internet-sharing\" all";
    const NAT:&str="nat-anchor \"com.apple/*\" all\nnat-anchor \"com.apple.internet-sharing\" all\nrdr-anchor \"com.apple/*\" all\nrdr-anchor \"com.apple.internet-sharing\" all";
    const V4:&str="scrub on en0 all no-df fragment reassemble\npass on en0 inet all flags any keep state\npass on en0 inet proto esp all no state\npass inet proto igmp all keep state allow-opts";
    #[test]
    fn sharing_requires_ordered_system_hooks() {
        assert!(sharing_hooks(ROOT, NAT).unwrap());
        assert!(!sharing_hooks("anchor \"com.apple/*\" all", "").unwrap());
        assert!(sharing_hooks(ROOT, "").is_err());
        assert!(sharing_hooks(&format!("{ROOT}\npass all"), NAT).is_err());
        assert!(sharing_hooks(&ROOT.replace("internet-sharing", "foreign"), NAT).is_err());
        assert!(sharing_hooks(&ROOT.lines().rev().collect::<Vec<_>>().join("\n"), NAT).is_err());
    }
    #[test]
    fn sharing_validates_effective_rules_even_for_known_names() {
        let read = |path: &str, args: &[&str]| match (path, args) {
            (SHARING, ["-sr"]) => {
                "scrub-anchor \"shared_v4\" all fragment reassemble\nanchor \"shared_v4\" all"
            }
            (SHARING, ["-sn"]) => "nat-anchor \"shared_v4\" all\nrdr-anchor \"shared_v4\" all",
            (_, ["-sr"]) => V4,
            _ => "",
        };
        verify_sharing(|p, a| Ok(read(p, a).into())).unwrap();
        for bad in ["-sn", "-sr", "Anchors", "dummynet"] {
            assert!(verify_sharing(|p, a| {
                let mut body = read(p, a).to_owned();
                if p != SHARING && a.contains(&bad) {
                    body.push_str("\nforeign");
                }
                Ok(body)
            })
            .is_err());
        }
        assert!(verify_sharing(|_, _| Err(unsupported())).is_err());
    }
}
