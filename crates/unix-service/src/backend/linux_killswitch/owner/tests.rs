use super::*;
use nelomai_contracts::RuntimeSlot;
use serde_json::json;
use std::{cell::RefCell, fs, os::unix::fs::PermissionsExt, rc::Rc};

const BOOT: &str = "00000000-0000-4000-8000-000000000001";
const NEXT_BOOT: &str = "00000000-0000-4000-8000-000000000002";

#[derive(Default)]
struct Kernel {
    table: Option<Value>,
    mutations: Vec<String>,
    lose_create_ack: bool,
    lose_delete_ack: bool,
    refuse_delete: bool,
    refuse_replace: bool,
    fail_read_after_apply: bool,
    unreadable: bool,
}

#[derive(Clone, Default)]
struct FakeNft(Rc<RefCell<Kernel>>);

impl Nft for FakeNft {
    fn inspect(&mut self) -> io::Result<Option<Value>> {
        let kernel = self.0.borrow();
        if kernel.unreadable {
            return Err(io::Error::other("test_read_failed"));
        }
        Ok(kernel.table.clone())
    }

    fn apply(&mut self, input: &str) -> io::Result<()> {
        let mut kernel = self.0.borrow_mut();
        kernel.mutations.push(input.to_owned());
        if let Some(create) = input.lines().find(|line| line.starts_with("create table ")) {
            let replacing = input.starts_with("delete table inet handle 12\n");
            if replacing && kernel.refuse_replace {
                return Err(io::Error::other("test_replace_failed"));
            }
            let handle = if replacing { 90 } else { 12 };
            let token = create.split('"').nth(1).unwrap();
            let mut rows = vec![
                json!({"table": {"family":"inet","name":"nelomai_killswitch","handle":handle,"comment":token}}),
                json!({"chain": {"family":"inet","table":"nelomai_killswitch","name":"output","handle":13,"type":"filter","hook":"output","prio":0,"policy":"accept","comment":token}}),
            ];
            for (position, rule) in input
                .lines()
                .filter(|line| line.starts_with("add rule "))
                .enumerate()
            {
                let comment = rule.rsplit('"').nth(1).unwrap_or_default();
                rows.push(json!({"rule": {"family":"inet","table":"nelomai_killswitch","chain":"output","handle":14+position,"comment":comment,"expr":[{"accept":null}]}}));
            }
            kernel.table = Some(json!({"nftables": rows}));
            if kernel.fail_read_after_apply {
                kernel.unreadable = true;
            }
            if kernel.lose_create_ack {
                return Err(io::Error::other("test_create_lost_ack"));
            }
        } else {
            let handle = kernel.table.as_ref().unwrap()["nftables"][0]["table"]["handle"]
                .as_u64()
                .unwrap();
            assert_eq!(input, format!("delete table inet handle {handle}\n"));
            if kernel.refuse_delete {
                return Err(io::Error::other("test_delete_failed"));
            }
            kernel.table = None;
            if kernel.lose_delete_ack {
                return Err(io::Error::other("test_delete_lost_ack"));
            }
        }
        Ok(())
    }
}

fn fixture() -> (tempfile::TempDir, FakeNft) {
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    (dir, FakeNft::default())
}

fn open(path: &Path, boot: &str, native: &FakeNft) -> Owner<FakeNft> {
    Owner::open(
        path,
        SessionScope {
            runtime: RuntimeSlot::Latest,
            runtime_generation: 1,
            session_id: "00000000-0000-4000-8000-000000000010".into(),
            connection_generation: 1,
        },
        unsafe { libc::geteuid() },
        boot,
        native.clone(),
    )
    .unwrap()
}

fn arm(owner: &mut Owner<FakeNft>) -> io::Result<()> {
    owner.arm(
        &["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()],
        &[],
        &[("nlm-awga", 41), ("nlm-awgb", 42)],
    )
}

#[test]
fn same_boot_reopen_keeps_rules_and_explicit_stop_removes_them_once() {
    let (dir, native) = fixture();
    let mut first = open(dir.path(), BOOT, &native);
    arm(&mut first).unwrap();
    drop(first);
    let mut reopened = open(dir.path(), BOOT, &native);
    arm(&mut reopened).unwrap();
    assert_eq!(native.0.borrow().mutations.len(), 1);
    reopened.disarm().unwrap();
    reopened.disarm().unwrap();
    assert_eq!(native.0.borrow().mutations.len(), 2);
    assert!(native.0.borrow().table.is_none());
}

#[test]
fn interrupted_install_and_lost_delete_ack_recover_from_readback() {
    let (dir, native) = fixture();
    native.0.borrow_mut().fail_read_after_apply = true;
    native.0.borrow_mut().lose_create_ack = true;
    assert!(arm(&mut open(dir.path(), BOOT, &native)).is_err());
    native.0.borrow_mut().unreadable = false;
    native.0.borrow_mut().lose_delete_ack = true;
    let mut reopened = open(dir.path(), BOOT, &native);
    arm(&mut reopened).unwrap();
    reopened.disarm().unwrap();
    assert_eq!(native.0.borrow().mutations.len(), 2);
}

#[test]
fn failed_stop_keeps_cleanup_authority_until_retry() {
    let (dir, native) = fixture();
    let mut first = open(dir.path(), BOOT, &native);
    arm(&mut first).unwrap();
    native.0.borrow_mut().refuse_delete = true;
    assert!(first.disarm().is_err());
    assert!(native.0.borrow().table.is_some());
    native.0.borrow_mut().refuse_delete = false;
    open(dir.path(), BOOT, &native).disarm().unwrap();
    assert_eq!(native.0.borrow().mutations.len(), 3);
    assert!(native.0.borrow().table.is_none());
}

#[test]
fn foreign_child_or_recreated_table_never_gets_a_delete() {
    for mutate in [
        |table: &mut Value| table["nftables"][0]["table"]["handle"] = json!(999),
        |table: &mut Value| {
            table["nftables"].as_array_mut().unwrap().push(json!({
                "rule":{"family":"inet","table":"nelomai_killswitch","chain":"output","handle":999,"expr":[{"accept":null}]}
            }));
        },
    ] {
        let (dir, native) = fixture();
        let mut owner = open(dir.path(), BOOT, &native);
        arm(&mut owner).unwrap();
        mutate(native.0.borrow_mut().table.as_mut().unwrap());
        assert!(owner.disarm().is_err());
        assert_eq!(native.0.borrow().mutations.len(), 1);
    }
}

#[test]
fn other_boot_cannot_adopt_or_delete_a_previous_claim() {
    let (dir, native) = fixture();
    arm(&mut open(dir.path(), BOOT, &native)).unwrap();
    let mut after_reboot = open(dir.path(), NEXT_BOOT, &native);
    assert!(after_reboot.disarm().is_err());
    assert!(arm(&mut after_reboot).is_err());
    assert_eq!(native.0.borrow().mutations.len(), 1);
}

#[test]
fn damaged_owned_rules_cannot_be_confirmed_but_their_remainder_can_be_removed() {
    let (dir, native) = fixture();
    let mut owner = open(dir.path(), BOOT, &native);
    arm(&mut owner).unwrap();
    native.0.borrow_mut().table.as_mut().unwrap()["nftables"]
        .as_array_mut()
        .unwrap()
        .pop()
        .unwrap();
    assert!(arm(&mut owner).is_err());
    assert_eq!(native.0.borrow().mutations.len(), 1);
    owner.disarm().unwrap();
    assert_eq!(native.0.borrow().mutations.len(), 2);
}

#[test]
fn read_failure_cannot_clear_the_journal_or_delete_a_table() {
    let (dir, native) = fixture();
    let mut owner = open(dir.path(), BOOT, &native);
    arm(&mut owner).unwrap();
    native.0.borrow_mut().unreadable = true;
    assert!(owner.disarm().is_err());
    assert_eq!(native.0.borrow().mutations.len(), 1);
    native.0.borrow_mut().unreadable = false;
    open(dir.path(), BOOT, &native).disarm().unwrap();
    assert_eq!(native.0.borrow().mutations.len(), 2);
}

#[test]
fn replacing_the_output_chain_in_place_does_not_grant_deletion_authority() {
    let (dir, native) = fixture();
    let mut owner = open(dir.path(), BOOT, &native);
    arm(&mut owner).unwrap();
    let mut kernel = native.0.borrow_mut();
    let rows = kernel.table.as_mut().unwrap()["nftables"]
        .as_array_mut()
        .unwrap();
    rows.truncate(2);
    rows[1]["chain"]["handle"] = json!(777);
    rows[1]["chain"].as_object_mut().unwrap().remove("comment");
    drop(kernel);
    assert!(owner.disarm().is_err());
    assert_eq!(native.0.borrow().mutations.len(), 1);
}

fn replace_links(owner: &mut Owner<FakeNft>) -> io::Result<()> {
    owner.replace(
        &["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()],
        &["192.0.2.0/24".parse().unwrap()],
        &[("nlm-awgb", 42)],
    )
}

#[test]
fn replacing_active_policy_is_one_batch_and_verifies_new_handle() {
    let (dir, native) = fixture();
    let mut owner = open(dir.path(), BOOT, &native);
    arm(&mut owner).unwrap();
    replace_links(&mut owner).unwrap();
    replace_links(&mut owner).unwrap();
    let kernel = native.0.borrow();
    assert_eq!(kernel.mutations.len(), 2);
    assert!(kernel.mutations[1].starts_with("delete table inet handle 12\ncreate table inet "));
    assert_eq!(
        kernel.table.as_ref().unwrap()["nftables"][0]["table"]["handle"],
        90
    );
    drop(kernel);
    owner.disarm().unwrap();
    assert_eq!(
        native.0.borrow().mutations[2],
        "delete table inet handle 90\n"
    );
}

#[test]
fn lost_replacement_ack_keeps_the_only_kernel_policy_and_stop_can_reconcile_it() {
    let (dir, native) = fixture();
    let mut owner = open(dir.path(), BOOT, &native);
    arm(&mut owner).unwrap();
    native.0.borrow_mut().fail_read_after_apply = true;
    native.0.borrow_mut().lose_create_ack = true;
    assert!(replace_links(&mut owner).is_err());
    assert_eq!(native.0.borrow().mutations.len(), 2);
    native.0.borrow_mut().unreadable = false;
    let mut reopened = open(dir.path(), BOOT, &native);
    reopened.disarm().unwrap();
    assert_eq!(
        native.0.borrow().mutations[2],
        "delete table inet handle 90\n"
    );
}

#[test]
fn rejected_replacement_keeps_the_previous_table_and_can_retry() {
    let (dir, native) = fixture();
    let mut owner = open(dir.path(), BOOT, &native);
    arm(&mut owner).unwrap();
    let previous = native.0.borrow().table.clone();
    native.0.borrow_mut().refuse_replace = true;
    assert!(replace_links(&mut owner).is_err());
    assert_eq!(native.0.borrow().table, previous);
    native.0.borrow_mut().refuse_replace = false;
    let mut reopened = open(dir.path(), BOOT, &native);
    replace_links(&mut reopened).unwrap();
    assert_eq!(native.0.borrow().mutations.len(), 3);
}
