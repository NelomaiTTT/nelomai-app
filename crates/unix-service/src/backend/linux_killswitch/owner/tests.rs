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
                let expression = rule
                    .strip_prefix(RULE_HEAD)
                    .unwrap()
                    .rsplit_once(" comment ")
                    .unwrap()
                    .0;
                rows.push(json!({"rule": {"family":"inet","table":"nelomai_killswitch","chain":"output","handle":14+position,"comment":comment,"expr":native_expression(expression)}}));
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

    fn interface_index(&self, name: &str) -> Option<u32> {
        match name {
            "nlm-awga" => Some(41),
            "nlm-awgb" => Some(42),
            _ => None,
        }
    }
}

fn native_expression(rule: &str) -> Vec<Value> {
    fn payload(protocol: &str, field: &str) -> Value {
        json!({"payload":{"protocol":protocol,"field":field}})
    }

    let tokens: Vec<_> = rule.split_whitespace().collect();
    let (verdict, matches) = tokens.split_last().unwrap();
    let meta = |key| json!({"meta":{"key":key}});
    let equal = |left, right| json!({"match":{"op":"==","left":left,"right":right}});
    let daddr = |family: &str, address: &str| {
        let value = match address.parse::<IpNet>() {
            Ok(net) if net.prefix_len() == net.max_prefix_len() => json!(net.addr().to_string()),
            Ok(net) => json!({"prefix":{"addr":net.addr().to_string(),"len":net.prefix_len()}}),
            Err(_) => json!(address),
        };
        equal(payload(family, "daddr"), value)
    };
    let mut result = match matches {
        ["oifname", name] => vec![equal(meta("oifname"), json!(name.trim_matches('"')))],
        ["oif", _, "oifname", name] => vec![
            // nft prints names for indexes whose links are still live.
            equal(meta("oif"), json!(name.trim_matches('"'))),
            equal(meta("oifname"), json!(name.trim_matches('"'))),
        ],
        [family @ ("ip" | "ip6"), "daddr", net] => vec![daddr(family, net)],
        [family @ ("ip" | "ip6"), "daddr", address, "udp", "sport", source, "udp", "dport", dest] =>
        {
            vec![
                daddr(family, address),
                equal(
                    payload("udp", "sport"),
                    json!(source.parse::<u16>().unwrap()),
                ),
                equal(payload("udp", "dport"), json!(dest.parse::<u16>().unwrap())),
            ]
        }
        ["ip6", "daddr", "{", "fe80::/10,", "ff02::/16", "}", "ip6", "hoplimit", "255", "meta", "l4proto", "ipv6-icmp", "icmpv6", "type", "{", "133,", "135,", "136", "}"] =>
        {
            vec![
                equal(
                    payload("ip6", "daddr"),
                    json!({"set":[
                        {"prefix":{"addr":"ff02::","len":16}},
                        {"prefix":{"addr":"fe80::","len":10}},
                    ]}),
                ),
                equal(payload("ip6", "hoplimit"), json!(255)),
                equal(
                    payload("icmpv6", "type"),
                    json!({"set":["nd-neighbor-advert",135,133]}),
                ),
            ]
        }
        _ => panic!("unexpected fixture rule {rule}"),
    };
    result.push(json!({(*verdict):null}));
    result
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
fn arm_reports_the_ownership_conflict_for_a_foreign_table() {
    use crate::member_network::diagnostic::PairFailure;

    let (dir, native) = fixture();
    let foreign =
        json!({"nftables": [{"table": {"family":"inet","name":"nelomai_killswitch","handle":12}}]});
    native.0.borrow_mut().table = Some(foreign.clone());
    let error = arm(&mut open(dir.path(), BOOT, &native)).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Other);
    assert_eq!(error.to_string(), "linux_killswitch_owner_conflict");
    assert_eq!(
        PairFailure::from_io(Stage::Firewall, &error).to_string(),
        "stage=firewall; origin=firewall_ownership; cause=linux_nft_owner_conflict; native_status=None"
    );
    let kernel = native.0.borrow();
    assert_eq!(kernel.table.as_ref(), Some(&foreign));
    assert!(kernel.mutations.is_empty());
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
fn rule_expressions_are_verified_even_when_handles_and_comments_look_owned() {
    for (position, expression) in [
        (
            0,
            json!([{"match":{"op":"==","left":{"meta":{"key":"oifname"}},"right":"eth0"}},{"accept":null}]),
        ),
        (7, json!([{"accept":null}])),
    ] {
        let (dir, native) = fixture();
        let mut owner = open(dir.path(), BOOT, &native);
        arm(&mut owner).unwrap();
        let saved = native.0.borrow().table.clone();
        native.0.borrow_mut().table.as_mut().unwrap()["nftables"][position + 2]["rule"]["expr"] =
            expression;
        #[cfg(target_os = "linux")]
        assert!(owner.applied().is_err());
        assert!(arm(&mut owner).is_err());
        assert!(replace_links(&mut owner).is_err());
        assert!(owner.disarm().is_err());
        assert_eq!(native.0.borrow().mutations.len(), 1);
        native.0.borrow_mut().table = saved;
        owner.disarm().unwrap();
    }
}

#[test]
fn legacy_complete_claim_is_verified_against_its_saved_batch() {
    let (dir, native) = fixture();
    let mut owner = open(dir.path(), BOOT, &native);
    arm(&mut owner).unwrap();
    let mut record = owner.record().unwrap();
    record.claim.as_mut().unwrap().rule_hashes.clear();
    owner.journal.save_state(&record).unwrap();
    owner.disarm().unwrap();
    assert!(native.0.borrow().table.is_none());
}

#[cfg(target_os = "linux")]
#[test]
fn legacy_flat_bypass_requires_replacement_even_if_rules_are_unchanged() {
    let (dir, native) = fixture();
    let protected = ["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()];
    let bypass = ["192.0.2.0/24".parse().unwrap()];
    let mut previous = open(dir.path(), BOOT, &native);
    previous.arm(&protected, &bypass, &[]).unwrap();
    let mut record = previous.record().unwrap();
    let claim = record.claim.as_mut().unwrap();
    claim.rule_hashes.clear();
    claim.batch_hash = Sha256::digest(native.0.borrow().mutations[0].as_bytes()).into();
    previous.journal.save_state(&record).unwrap();
    drop(previous);

    let mut reopened = open(dir.path(), BOOT, &native);
    let original = native.0.borrow().table.clone();
    native.0.borrow_mut().table.as_mut().unwrap()["nftables"][0]["table"]["comment"] =
        json!("foreign");
    assert_eq!(
        super::super::status_error(reopened.status().unwrap_err()).code(),
        "desktop_killswitch_unconfirmed"
    );
    assert!(reopened.replace(&protected, &bypass, &[]).is_err());
    assert!(reopened.disarm().is_err());
    assert_eq!(native.0.borrow().mutations.len(), 1);
    native.0.borrow_mut().table = original;

    assert_eq!(
        super::super::status_error(reopened.status().unwrap_err()).code(),
        "legacy_linux_lan_policy_unconfirmed"
    );
    reopened.replace(&protected, &bypass, &[]).unwrap();
    assert!(!reopened
        .record()
        .unwrap()
        .claim
        .unwrap()
        .rule_hashes
        .is_empty());
    assert!(reopened.status().unwrap());
    reopened.disarm().unwrap();
    assert!(!open(dir.path(), BOOT, &native).status().unwrap());
}

#[cfg(target_os = "linux")]
#[test]
fn old_ipv4_lan_policy_is_owned_but_cannot_be_reported_as_enforced() {
    let (dir, native) = fixture();
    let mut owner = open(dir.path(), BOOT, &native);
    arm(&mut owner).unwrap();
    let mut record = owner.record().unwrap();
    let claim = record.claim.as_mut().unwrap();
    let position = claim.rule_count - 2;
    let token = &claim.token;
    let jump = "oif 3 oifname \"eth0\" ip daddr 192.0.2.0/24 rt ip nexthop != 0.0.0.0 jump lan4";
    let comment = |position| format!("{token}:{position}");
    {
        let mut kernel = native.0.borrow_mut();
        let rows = kernel.table.as_mut().unwrap()["nftables"]
            .as_array_mut()
            .unwrap();
        for (index, row) in rows.iter_mut().skip(position + 2).enumerate() {
            row["rule"]["comment"] = json!(comment(position + index + 1));
        }
        rows.insert(
            position + 2,
            json!({"rule": {"family":"inet","table":TABLE,"chain":"output","handle":1000,
                "comment":comment(position),"expr":[
                    {"match":{"op":"==","left":{"meta":{"key":"oif"}},"right":3}},
                    {"match":{"op":"==","left":{"meta":{"key":"oifname"}},"right":"eth0"}},
                    {"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"daddr"}},"right":{"prefix":{"addr":"192.0.2.0","len":24}}}},
                    {"match":{"op":"!=","left":{"rt":{"key":"nexthop","family":"ip"}},"right":"0.0.0.0"}},
                    {"jump":{"target":"lan4"}}
                ]}}),
        );
        rows.push(json!({"chain":{"family":"inet","table":TABLE,"name":"lan4","handle":1001,"comment":token}}));
        rows.push(
            json!({"rule":{"family":"inet","table":TABLE,"chain":"lan4","handle":1002,
            "comment":comment(claim.rule_count + 1),"expr":[{"accept":null}]}}),
        );
    }
    claim
        .rule_hashes
        .insert(position, rule_hash("output", jump));
    claim.rule_hashes.push(rule_hash("lan4", "accept"));
    claim.rule_count += 2;
    claim.lan_families[0] = true;
    owner.journal.save_state(&record).unwrap();
    drop(owner);

    let mut reopened = open(dir.path(), BOOT, &native);
    assert!(reopened.applied().unwrap());
    assert_eq!(
        super::super::status_error(reopened.status().unwrap_err()).code(),
        "legacy_linux_lan_policy_unconfirmed"
    );
    assert_eq!(native.0.borrow().mutations.len(), 1);
    replace_links(&mut reopened).unwrap();
    assert!(reopened.status().unwrap());
    reopened.disarm().unwrap();
    assert!(native.0.borrow().table.is_none());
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
