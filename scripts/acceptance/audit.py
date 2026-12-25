"""Wrap a guest acceptance driver and audit the OS and panel before declaring success."""

import argparse
import hashlib
import itertools
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

import action_timings
import android_exits
import collect
import events
import linux_shutdown
import macos_guardian

HERE = Path(__file__).resolve().parent
PACKAGES = {
    "android": "android-aarch64.apk",
    "linux": "linux-x86_64.AppImage",
    "macos": "macos-aarch64.dmg",
    "windows": "windows-x86_64.exe",
}
ERRORS = (ValueError, TypeError, KeyError, OSError, subprocess.SubprocessError, IndexError)


def sha(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def read(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def save(path, data):
    temp = path.with_suffix(".tmp")
    temp.write_text(json.dumps(data, sort_keys=True, indent=2) + "\n")
    temp.replace(path)


def identity(plan, root, case):
    inventory = root / plan["inventory"]
    data = read(inventory)
    if (data["mode"], data["trust"], data["release_scope"], data["purpose"]) != (
        "sign_candidate",
        "release",
        "all",
        "shipping",
    ):
        raise ValueError("not a signed four-platform candidate")
    name = f"nelomai-{plan['version']}-{PACKAGES[case['platform']]}"
    package = inventory.parent / name
    if package.is_symlink() or sha(package) != data["assets"][name]:
        raise ValueError("package differs from inventory")
    return {
        "inventory_sha256": sha(inventory),
        "artifact_sha256": data["assets"][name],
        "run_id": data["run_id"],
        "source_sha": data["source_sha"],
        "version": plan["version"],
    }


def installed_hash(raw, platform, version):
    raw = raw.strip()
    if raw.startswith("{"):
        data = json.loads(raw)
        if data.get("versionName", version) != version or data.get("to", version) != version:
            raise ValueError("unexpected installed version")
        if data.get("upgrade_exit", 0) != 0:
            raise ValueError("installer failed")
        digest = data.get("package_sha256") or data.get("sha256", "")
    elif re.fullmatch("[a-fA-F0-9]{64}", raw):
        digest = raw
    elif platform == "macos":
        (digest,) = re.findall(
            r"^Installed " + re.escape(version) + r", sha256 ([a-fA-F0-9]{64})$", raw, re.MULTILINE
        )
    else:
        filename = f"nelomai-{version}-{PACKAGES[platform]}"
        (digest,) = [
            line.split()[0]
            for line in raw.splitlines()
            if len(line.split()) == 2 and Path(line.split()[1].lstrip("*")).name == filename
        ]
    if not re.fullmatch("[0-9a-fA-F]{64}", digest):
        raise ValueError("invalid guest installer digest")
    return digest.lower()


def snapshot_receipt(root, proof, row):
    """Consume the existing QA state.py snapshots, including registered upgrades."""

    def selected(key):
        data = [
            json.loads(line)
            for line in (root / proof[key]).read_text().splitlines()
            if line.strip()
        ]
        (owner,) = [item for item in data if item["owner"] == proof["owner"]]
        return {
            device["id"]
            for device in owner["devices"]
            if device["os"] == row["platform"] and device["v"] == row["version"]
        }

    (device,) = selected("after") - selected("before")
    raw = (root / proof["installed"]).read_text(encoding="utf-8-sig").strip()
    digest = installed_hash(raw, row["platform"], row["version"])
    return {"artifact_sha256": digest, "device_id": device, "owner": proof["owner"]}


def fetch(plan, row, receipt, timeout):
    args = {
        "admin": plan["admin"],
        "version": row["version"],
        "installation": row.get("installation"),
        "platform": row["platform"],
        "begin": row["begin"],
        "end": row["end"],
        "offset": row["offset"],
        "queued_stops": row.get("queued_stops", []),
        "receipt": {
            k: receipt[k]
            for k in ("device_id", "report_id", "report_sha256", "owner")
            if receipt.get(k)
        },
    }
    command = plan["panel"]
    if not isinstance(command, list) or not command:
        raise ValueError("panel SSH transport required")
    # Pass JSON as quoted data, never interpolate device IDs into shell or SQL.
    code = "\n".join((HERE / file).read_text() for file in ("events.py", "panel.py"))
    code += (
        "\nprint(json.dumps(select_reports(json.loads(" + repr(json.dumps(args)) + "),report,has_stop_logcat)))\n"
    )
    reply = collect.execute(
        [*command, "cd /opt/nelomai/current && .venv/bin/python -B -"],
        stdin=code.encode(),
        timeout=timeout,
    )
    return json.loads(reply)


def same_event(a, b, *, duplicate=False):
    isolated = (
        not duplicate and a["kind"] == "expected_exit" and a.get("isolated") and b.get("isolated")
    )
    if not isolated and a["process"] != b["process"]:
        return False
    if a["process"] == events.WINDOWS_SERVICE and (a.get("pid") or b.get("pid")):
        # Several tunnel services can fail together. Publication time alone
        # cannot link a PID-less OS entry to a particular process on the panel.
        if not a.get("pid") or not b.get("pid"):
            return False
        # A proven WMI/Application Error pair was already joined by lifetime.
        # Never merge separate exits on PID and temporal proximity alone.
        if duplicate:
            return a == b
        if "created" in a and b["at"] < a["created"] - .001:
            return False
        if "exit_code" in a and "exit_code" in b:
            if "reused_pid_start" in a:
                # The panel truncates to milliseconds. At a PID handoff
                # even a 1 ms tolerance can borrow the previous exit.
                start = a["reused_pid_start"]
                if start is None or not start < b["at"] <= a["at"]:
                    return False
                # A later WMI start can already have occurred up to one
                # batch earlier. Do not assign an exit inside that overlap.
                if "next_pid_start" in a and b["at"] >= a["next_pid_start"] - 1.051:
                    return False
            return (a["pid"] == b["pid"] and a["exit_code"] == b["exit_code"]
                    and a["kind"] in ("crash", "unexplained_exit")
                    and b["kind"] in ("crash", "unexplained_exit")
                    and abs(a["at"] - b["at"]) <= 2)
    if a["kind"] in ("expected_exit", "unexplained_exit"):
        # A legacy, second-resolution report cannot borrow another PID's evidence.
        if a["at"] != b["at"] or a.get("pid") != b.get("pid"):
            return False
        if a.get("signal") != b.get("signal"):
            return False
        if duplicate:
            return (
                a["kind"] == b["kind"]
                and a.get("precise") == b.get("precise")
                and a.get("isolated") == b.get("isolated")
                and a.get("legacy_snapshot") == b.get("legacy_snapshot")
                and a.get("importance") == b.get("importance")
            )
        return b["kind"] == "unexplained_exit" and bool(a.get("pid")) and b.get("precise")
    if a["kind"] != b["kind"] or ("pid" in a and "pid" in b and a["pid"] != b["pid"]):
        return False
    delta = abs(a["at"] - b["at"])
    return delta < 1 if duplicate else delta <= 2


def distinct(items):
    result = []
    # A pid-less report must not swallow two separate process lifetimes.
    for e in sorted(items, key=lambda z: (z.get("pid") is None, z["at"])):
        if not any(same_event(old, e, duplicate=True) for old in result):
            result.append(e)
    return sorted(result, key=lambda z: z["at"])


def missing_stops(row, reports):
    stops = {
        r["sha256"] for r in reports if r.get("trigger") == "tunnel_stopped" and r.get("sha256")
    }
    delivered = {r.get("id_hash") for r in reports
                 if r.get("trigger") == "tunnel_stopped" and not r.get("invalid")}
    queued = set(row.get("queued_stops", ()))
    prior = {r.get("id_hash") for r in reports if r.get("prior_stop") and not r.get("invalid")}
    minimum = max(row.get("expected_stops", 0), row.get("measured_stops", 0))
    return (len(stops) < minimum or not queued.issubset(delivered | prior)
            or ("queued_stops" in row and (not delivered.issubset(queued) or len(queued & delivered) < minimum)))


def process_at(history, pid, when):
    # A same-tick exit does not retire the process before its last action.
    # Starts and exits are validated independently by desktop_exit_gaps.
    last = max(
        ((event["at"], field == "observed_starts", event) for field, event in history.get(str(pid), ())
         if event["at"] <= when and (field == "observed_starts" or event["at"] < when)),
        key=lambda entry: (entry[0], entry[1]), default=None,
    )
    return last[2] if last and last[1] else None


def service_worker(start, end, history):
    """Walk unique fork lifetimes up to the independently audited MainPID."""
    proof = end["termination"]
    main = proof["main_pid"]
    seen = set()
    child_fork = None
    while end["pid"] != main:
        pid = end["pid"]
        if pid in seen or len(history.get(str(pid), ())) != 2 or not start:
            return False
        seen.add(pid)
        current = end.get("termination")
        if not isinstance(current, dict) or current.get("sender_pid") != 1:
            return False
        parent = current.get("fork_parent")
        fork = current.get("fork_at")
        if not (
            all(current.get(k) == proof[k] for k in ("source", "invocation", "main_pid", "stopping_at", "stopped_at"))
            and type(parent) is int and parent > 1 and start.get("parent_pid") == parent
            and end.get("parent_pid") in (parent, 1)
            and type(fork) in (int, float) and fork <= start["at"] <= current["at"] <= end["at"]
            and (child_fork is None or fork <= child_fork <= current["at"])
        ):
            return False
        records = history.get(str(parent), ())
        if [k for k, _ in records] != ["observed_starts", "observed_exits"]:
            return False
        start, end = (item for _, item in records)
        child_fork = fork
    root = end.get("termination")
    return (isinstance(root, dict) and root.get("sender_pid") == 1
            and all(root.get(k) == proof[k] for k in ("source", "invocation", "main_pid", "stopping_at", "stopped_at"))
            and start["at"] <= child_fork <= root["at"])


def linux_shutdown_confirmed(start, end, history, interval_end, consumed):
    """Match the kernel signal to a service stop or an explicit application quit."""
    proof = end["termination"]
    at = proof.get("at")
    sender = proof.get("sender_pid")
    pid = end["pid"]
    worker = proof["source"] == "systemd" and proof.get("main_pid") != pid
    lifetime = process_at(history, pid, end["at"])
    if (
        lifetime is None or lifetime["process"] != end["process"]
        or (start is not None and lifetime is not start)
        or type(sender) is not int or sender <= 0 or sender == pid
        or type(proof.get("target_pid")) is not int or proof["target_pid"] != pid
        or type(end.get("parent_pid")) is not int or (not worker and end["parent_pid"] != sender)
        or type(proof.get("signal")) is not int or type(end.get("wait_status")) is not int
        or type(at) not in (int, float) or not lifetime["at"] <= at <= end["at"]
    ):
        return False
    if not worker and start is not None and (
        type(start.get("parent_pid")) is not int or start["parent_pid"] != sender
    ):
        return False
    if proof["source"] == "systemd":
        stopping = proof.get("stopping_at")
        stopped = proof.get("stopped_at")
        invocation = proof.get("invocation")
        sampled = proof.get("sampled_at")
        if not (
            sender == 1 and proof.get("unit") == linux_shutdown.UNIT
            and type(proof.get("main_pid")) is int and proof["main_pid"] > 1
            and linux_shutdown.valid_invocation(invocation)
            and lifetime.get("role") != "guardian"
            and type(sampled) in (int, float) and (worker or lifetime["at"] <= sampled) and sampled <= at
            and end["process"] in ("nelomai-unix-service", "nelomai-unix-se")
            and proof["signal"] == end["wait_status"] == 15 and end["exit_code"] == -15
            and type(stopping) in (int, float) and type(stopped) in (int, float)
            # Journal receipt of Stopping can lag even sched_process_exit.
            and sampled <= stopping <= stopped <= interval_end
            and stopping - 0.001 <= at <= end["at"] <= stopped
        ):
            return False
        if worker:
            return service_worker(start, end, history)
        # A systemd job has one MainPID, including when PID 1 adopted
        # several identically named workers before the initial snapshot.
        if invocation in consumed or (stopping, stopped) in consumed:
            return False
        consumed.update((invocation, (stopping, stopped)))
        return True

    requested = proof.get("quit_requested_at")
    if not (
        start and end["process"] == "nelomai-runtime"
        and proof["signal"] == end["wait_status"] == 9 and end["exit_code"] == -9
        and type(requested) in (int, float) and start["at"] <= requested <= at
    ):
        return False
    owner = process_at(history, sender, start["at"])
    if not owner or owner["process"] != "nelomai-app":
        return False
    # The parent must reap the child and complete this same quit. A kill
    # during normal operation or a subsequent PID reuse is not sufficient.
    return any(
        field == "observed_exits" and item["process"] == "nelomai-app"
        and item.get("exit_code") == 0 and type(item.get("wait_status")) is int and item["wait_status"] == 0
        and end["at"] <= item["at"] <= requested + 2
        and process_at(history, sender, item["at"]) is owner
        for field, item in history[str(sender)]
    )


def confirmed_termination(platform, start, end, history, interval_end, consumed):
    """Tie the observed sender to this exact child's lifetime."""
    proof = end.get("termination")
    if not isinstance(proof, dict):
        return False
    if platform == "linux" and proof.get("source") in ("systemd", "container_quit"):
        return linux_shutdown_confirmed(start, end, history, interval_end, consumed)
    if not start:
        return False
    sender = proof.get("sender_pid")
    at = proof.get("at")
    if (
        type(sender) is not int or sender <= 0
        or type(at) not in (int, float) or not start["at"] <= at <= end["at"]
    ):
        return False
    if platform == "macos" and proof.get("source") == "es_guardian":
        return macos_guardian.confirmed(start, end, history, process_at)
    if platform == "macos" and proof.get("source") in ("webkit_xpc", "webkit_quit", "webkit_switch"):
        client = process_at(history, sender, at)
        return bool(
            client and client["process"] == "Nelomai" and end["exit_code"] == 1
            and start["process"] in ("com.apple.WebKit.GPU", "com.apple.WebKit.WebContent") and start.get("parent_pid") == 1
            and client.get("parent_pid") == start.get("responsible_pid") == proof["owner_pid"]
            and proof["target_pid"] == end["pid"] and end["at"] - at < 1
        )
    if platform == "macos" and proof.get("source") == "es_shutdown":
        owner = proof["owner_pid"]
        parent = process_at(history, owner, at)
        return bool(
            parent and parent is process_at(history, owner, start["at"])
            and proof["target_pid"] == end["pid"] and proof["signal"] == -end["exit_code"]
            and parent["process"] == ("nelomai-unix-service" if proof["action"] == "replace_service" else "nelomai-app")
        )
    owner_pid = sender if platform == "windows" else proof.get("owner_pid")
    if type(owner_pid) is not int or owner_pid <= 0 or owner_pid == end["pid"]:
        return False
    fork_at = start["at"] if platform == "windows" else proof.get("leader_at")
    if type(fork_at) not in (int, float) or not fork_at <= start["at"]:
        return False
    # After the owner exits, its pipe can wake the guardian in a later tick.
    # Only an owner-originated signal requires the owner to survive until at.
    parent = process_at(history, owner_pid, fork_at)
    if parent is None or (sender == owner_pid and process_at(history, owner_pid, at) is not parent):
        return False
    owner = parent["process"]
    if platform == "windows":
        return (
            owner in ("nelomai-app", "nelomai-app.exe")
            and start.get("parent_pid") == sender
            and start.get("role") == "donor"
            and start["process"] in ("nelomai-runtime", "nelomai-runtime.exe")
            and end["exit_code"] == 1
        )
    # own_process_group forks before exec. The leader may exec a system
    # utility outside our inventory and may already be gone at cleanup.
    leader = proof.get("leader_pid")
    if not (
        (owner in ("nelomai-unix-service", "nelomai-unix-se")
         or (platform == "macos" and owner == "Nelomai"))
        and start.get("role") == "guardian"
        and start["process"] == owner
        and type(leader) is int and leader > 1 and leader not in (owner_pid, end["pid"])
        and start.get("parent_pid") == leader
        and proof.get("group", leader) == leader
        and proof.get("signal") == 9
        and end["exit_code"] == -9 and end.get("wait_status", 9) == 9
    ):
        return False
    # A receipt cannot override an independently recorded PID lifetime.
    # A later reuse after the fork does not invalidate the original parent.
    observed = process_at(history, leader, start["at"])
    if observed is not None:
        if observed["at"] != fork_at or observed.get("parent_pid") != owner_pid:
            return False
    elif any(fork_at <= event["at"] < start["at"] for _, event in history.get(str(leader), ())):
        return False
    if sender == owner_pid:
        return True
    # EOF on the dispatcher's pipe leads to kill(0, SIGKILL) in the
    # guardian. A signal to an individual PID is not proof of this path.
    return sender == end["pid"] and proof.get("signal_group") == leader and proof.get("group") == leader


def windows_termination(row, start, end, owner, installer, action=None, *, child_start=None):
    """Match the controller request to a unique WMI lifetime and final exit code."""
    matching = []
    for event in row.get("windows_exits", []):
        if not isinstance(event, dict):
            return False
        fields = event.get("values")
        kind = event.get("kind")
        if not isinstance(fields, list) or not all(isinstance(v, str) for v in fields):
            return False
        if kind == 3000 and len(fields) == 4:
            target = fields[3]
        elif kind == 3001 and len(fields) == 6:
            target = fields[4]
        else:
            return False
        if target == str(end["pid"]):
            # A later process can reuse the PID. A late record for the
            # original creation time still counts against this lifetime.
            ticks = fields[-2 if kind == 3000 else -3]
            if (type(event.get("at")) in (int, float) and event["at"] >= installer
                    and re.fullmatch(r"[0-9a-fA-F]{16}", ticks)
                    and installer <= (int(ticks, 16) - 116444736000000000) / 1e7 <= event["at"]):
                continue
            matching.append(event)
    external = [e for e in matching if e["kind"] == 3001]
    if len(external) != 1 or len(matching) > 2:
        return False
    event = external[0]
    image, caller, code, ticks, target, sender = event["values"]
    if not re.fullmatch(r"[0-9a-fA-F]{16}", ticks):
        return False
    created = (int(ticks, 16) - 116444736000000000) / 1e7
    when = event.get("at")
    if type(when) not in (int, float):
        return False
    batched_quit = False
    if len(matching) == 2:
        # A concurrent ExitProcess(0) can be logged after TerminateProcess(1).
        # Only accept this for a confirmed Quit, never for a suspended donor.
        own = next(e for e in matching if e["kind"] == 3000)
        first, second = event.get("record"), own.get("record")
        at = own.get("at")
        if not (action is not None and end["exit_code"] == 1
                and own["values"] == [image, "0", ticks, target]
                and type(first) is int and type(second) is int and 0 < first < second
                and type(at) in (int, float) and when <= at <= end["at"]
                and at <= action["completed_at"] and at < installer):
            return False
        # A delayed WMI batch is independently corroborated only when
        # consecutive ExitMonitor records identify the same incarnation
        # and both the runtime and its owner retired in one provider tick.
        batched_quit = (second == first + 1 and at - when <= .01
                        and 1 < end["at"] - when <= 1.25
                        and 0 <= owner[1]["at"] - end["at"] <= .001)
    # Win32_ProcessStartTrace and StopTrace can be delivered in a single
    # one-second batch. The provider timestamps creation independently.
    # WMI can batch the controller and donor starts after the independent
    # termination record, then publish the donor exit in the next batch.
    batched_donor = (
        action is None
        # A sub-microsecond skew is only evidence of batching if both
        # runtime starts were observed together (Windows run 369).
        and (owner[0]["at"] == start["at"] or (
            child_start == start["at"] and 0 < start["at"] - owner[0]["at"] <= 1e-6
        ))
        and 0 <= start["at"] - when <= .1
        and 0 <= end["at"] - start["at"] <= 1.05
    )
    # Allow the same WMI scheduling margin only for a single batch
    # containing both starts and the donor exit after the recorded kill.
    paired_starts = (
        action is None and child_start == start["at"]
        and owner[0]["at"] <= created <= when < start["at"]
        and 0 <= end["at"] - start["at"] <= .001
        and start["at"] - created <= 1.05
    )
    return (image == "nelomai-runtime.exe" and caller == "nelomai-app.exe"
            and sender == str(owner[0]["pid"]) and code == "1"
            and row["begin"] <= created <= when < installer
            and (action is None or action["requested_at"] <= when <= action["completed_at"])
            and owner[0]["at"] - 1 <= created <= start["at"] + .001
            and (start["at"] - created <= 1 or paired_starts)
            and (abs(when - end["at"]) <= 1 or batched_donor or batched_quit) and when <= owner[1]["at"] + 1)


def windows_installer(row, history):
    installers = [event["at"] for records in history.values() for field, event in records
                  if field == "observed_starts" and event.get("pid")
                  and event["process"].removesuffix(".exe") == f"nelomai-{row.get('version')}-windows-x86_64"]
    return min(installers, default=None)


def windows_baseline_review(row, history):
    """Use WMI for lifetimes and ProcessExitMonitor for the actual caller."""
    if row["platform"] != "windows" or row.get("installation") != "upgrade":
        return []
    boundary = windows_installer(row, history)

    def lifetime(pid):
        # A PID reused *after* installation cannot belong to this old tree.
        records = [(k, e) for k, e in history.get(str(pid), ())
                   if boundary is None or e["at"] < boundary]
        if len(records) != 2 or [k for k, _ in records] != ["observed_starts", "observed_exits"]:
            return None
        start, end = [e for _, e in records]
        if (start.get("pid") == end["pid"] and start["at"] <= end["at"]
                and start["process"] == end["process"]):
            return start, end
        return None

    review = []
    runtime_names = ("nelomai-runtime", "nelomai-runtime.exe")
    for pid in history:
        runtime = lifetime(pid)
        if not runtime or runtime[0]["process"] not in runtime_names:
            continue
        start = runtime[0]
        donor = lifetime(start.get("parent_pid"))
        if not donor or donor[0]["process"] not in runtime_names:
            continue
        owner = lifetime(donor[0].get("parent_pid"))
        if not owner or owner[0]["process"] not in ("nelomai-app", "nelomai-app.exe"):
            continue
        if not (donor[1].get("exit_code") == 1 and runtime[1].get("exit_code") in (0, 1)
                and owner[1].get("exit_code") == 0
                and owner[0]["at"] <= donor[0]["at"] <= start["at"] <= donor[1]["at"]
                < runtime[1]["at"] <= owner[1]["at"]
                and donor[1]["at"] - donor[0]["at"] < 2):
            continue
        tree = dict(controller=owner[1]["pid"], short_lived_parent=donor[1]["pid"],
                    runtime=runtime[1]["pid"], evidence="observed_tree_only", confirmed=[])
        review.append(tree)
        if boundary and windows_termination(row, *donor, owner, boundary, child_start=start["at"]):
            tree["evidence"] = "process_exit_monitor"
            tree["confirmed"].append(dict(pid=donor[1]["pid"], at=donor[1]["at"], reason="donor_retired"))
            quits = [a for a in row.get("windows_actions", [])
                     if a.get("owner_pid") == tree["controller"] and a.get("kind") == "quit"]
            if len(quits) != 1 or runtime[1]["exit_code"] != 1:
                continue
            action = quits[0]
            before, after = action.get("requested_at"), action.get("completed_at")
            if (type(before) in (int, float) and type(after) in (int, float)
                    and donor[1]["at"] < before <= runtime[1]["at"] <= owner[1]["at"] <= after < boundary
                    and owner[1]["at"] - runtime[1]["at"] < 2
                    and 0 < after - before <= 60
                    and windows_termination(row, *runtime, owner, boundary, action)):
                tree["confirmed"].append(dict(pid=start["pid"], at=runtime[1]["at"], reason="runtime_quit"))
    return review


def add_windows_service_exit(row, history, start, end, local_events):
    """Join one WMI exit to independently recorded service lifetime evidence."""
    pid = end["pid"]
    event = events.windows_service_exit(end["at"], pid, end["exit_code"] & 0xffffffff, "wmi")
    baseline = None
    if (not start and history[0][0] == "observed_starts" and "pid" not in history[0][1]
            and events.windows_process_name(history[0][1]["process"]) == events.WINDOWS_SERVICE
            and not any(field == "observed_exits" and e is not end and e["at"] <= end["at"]
                        for field, e in history)):
        start = history[0][1]
        baseline = row.get("service_created", {}).get(str(pid))
    if len(history) > 2:
        event["reused_pid_start"] = start["at"] if start and (
            events.windows_process_name(start["process"]) == events.WINDOWS_SERVICE) else None
        following = [e["at"] for field, e in history
                     if field == "observed_starts" and e is not start and e["at"] >= end["at"]]
        if following:
            event["next_pid_start"] = min(following)

    # Event 1000 can be published before or after WMI records the exit.
    # An exact baseline FILETIME stays valid even if the PID is later reused.
    if start and (baseline or (len(history) == 2 and "pid" in start and start["process"] == end["process"])):
        matches = [e for e in local_events if e["source"] == "windows"
                   and e["process"] == events.WINDOWS_SERVICE and e["kind"] == "crash"
                   and e.get("pid") == pid and "created" in e and e.get("exit_code") == event["exit_code"]
                   and e["created"] <= min(end["at"], e["at"])
                   and (baseline == e.get("creation_filetime") if baseline else
                        row["begin"] <= e["created"] and -.001 <= start["at"] - e["created"] <= 1.05)]
        if len(matches) == 1:
            event.update(kind="crash", created=matches[0]["created"], application_error_at=matches[0]["at"])
            local_events.remove(matches[0])
    local_events.append(event)


def desktop_exit_gaps(row, local_events):
    """Match guest lifecycle events, including processes absent from both snapshots."""
    live = {str(k): v for k, v in row.get("processes_before", {}).items()}
    after = {str(k): v for k, v in row.get("processes_after", {}).items()}
    records = []
    gaps = []

    def renderer(name):
        if not name:
            return False
        return (
            name == "msedgewebview2.exe"
            if row["platform"] == "windows"
            else bool(events.WEBKIT.fullmatch(name))
        )

    if row["platform"] == "macos":
        for pid, name in row.get("es_webkit_before", {}).items():
            if live.setdefault(pid, name) != name:
                gaps.append("ambiguous_webview_pid")
    renderer_pids = {pid for pid, proc in live.items() if renderer(proc)}
    seen = set(live)
    history = {
        pid: [("observed_starts", {"at": row["begin"], "process": name})]
        for pid, name in live.items() if "begin" in row
    }
    reused = set()
    for field in ("observed_starts", "observed_exits"):
        for item in row.get(field, []):
            if not (
                isinstance(item, dict)
                and type(item.get("pid")) is int
                and item["pid"] > 0
                and isinstance(item.get("process"), str)
                and (
                    events.PROC.fullmatch(item["process"])
                    or events.TUNNEL_CHILD.fullmatch(item["process"])
                    or renderer(item["process"])
                )
                and type(item.get("at")) in (float, int)
                and row["begin"] <= item["at"] <= row["end"]
            ):
                gaps.append("invalid_desktop_event")
                continue
            history.setdefault(str(item["pid"]), []).append((field, item))
            records.append((item["at"], field, item))
    for event in row["events"]:
        if event["source"] == "webview":
            records.append((event["at"], "fault", event))

    def owner(item):
        parent = item.get("parent_pid")
        if row["platform"] == "macos" and parent == 1:
            parent = item.get("responsible_pid")
        return str(parent) if type(parent) is int and parent > 0 else None

    # WMI can deliver an entire renderer tree in reverse order in one tick.
    # Only defer within the same timestamp; cycles remain unattributed.
    priority = {"observed_starts": 0, "fault": 1, "observed_exits": 2}

    def ordered():
        def key(record):
            return record[0], priority[record[1]]

        for (_, phase), group in itertools.groupby(sorted(records, key=key), key=key):
            pending = list(group)
            while phase == 0 and len(pending) > 1:
                deferred = []
                for record in pending:
                    item = record[2]
                    if renderer(item["process"]) and owner(item) not in live:
                        deferred.append(record)
                    else:
                        yield record
                if len(deferred) == len(pending):
                    break
                pending = deferred
            yield from pending

    row["unconfirmed_exits"] = []
    confirmed = set()
    upgrade_boundary = None
    if row["platform"] == "windows":
        if row.get("installation") == "upgrade":
            upgrade_boundary = windows_installer(row, history) or row["end"]
        row["windows_runtime_trees"] = windows_baseline_review(row, history)
        confirmed = {(entry["pid"], entry["at"]) for tree in row["windows_runtime_trees"]
                     for entry in tree["confirmed"]}
    started = {}
    consumed = set()
    for _, field, item in ordered():
        pid, name = str(item["pid"]), item["process"]
        if field == "fault":
            # WER may be delivered after the corresponding OS exit. Its
            # delivery time cannot disambiguate a reused PID.
            delayed = item.get("delivery_time_only")
            if delayed and item["at"] > row["end"]:
                if pid in renderer_pids or (not item["pid"] and renderer_pids):
                    gaps.append("late_os_event_requires_review")
            elif pid in renderer_pids and delayed and pid in reused:
                gaps.append("ambiguous_webview_pid")
            elif renderer(live.get(pid)) or (delayed and pid in renderer_pids):
                local_events.append(item)
            elif (not item["pid"] and renderer_pids) or pid in renderer_pids:
                gaps.append("unattributed_webview_event")
            continue
        if field == "observed_starts":
            if pid in seen:
                reused.add(pid)
            seen.add(pid)
            if renderer(name) and owner(item) not in live:
                gaps.append("unattributed_webview_process")
                live.pop(pid, None)
                continue
            if pid in live:
                gaps.append("ambiguous_desktop_start")
                live.pop(pid)
                continue
            live[pid] = name
            started[pid] = item
            if renderer(name):
                renderer_pids.add(pid)
        else:
            start = started.pop(pid, None)
            proof = item.get("termination")
            if (not start and row["platform"] == "macos" and pid not in reused
                    and isinstance(proof, dict) and proof.get("source") == "es_shutdown"):
                start = process_at(history, item["pid"], row["begin"])
            if live.pop(pid, None) != name:
                gaps.append("desktop_process_history_incomplete")
            if (row["platform"] == "windows" and events.windows_process_name(name) == events.WINDOWS_SERVICE
                    and type(item.get("exit_code")) is int and -2**31 <= item["exit_code"] < 2**32
                    and item["exit_code"] != 0):
                add_windows_service_exit(row, history[pid], start, item, local_events)
            if type(item.get("exit_code")) is not int or (
                item["exit_code"] != 0
                and (item["pid"], item["at"]) not in confirmed
                and ((upgrade_boundary is not None and (not start or start["at"] <= upgrade_boundary))
                     or not confirmed_termination(row["platform"], start, item, history, row["end"], consumed))
            ):
                gaps.append("desktop_exit_unexplained")
                detail = {k: item.get(k) for k in ("pid", "process", "at", "exit_code")}
                if row["platform"] == "macos" and renderer(name) and start and item.get("exit_code") == 1:
                    detail.update(responsible_pid=start.get("responsible_pid"),
                                  evidence="renderer_shutdown_unconfirmed")
                for tree in row.get("windows_runtime_trees", ()):
                    if item["pid"] in (tree["short_lived_parent"], tree["runtime"]):
                        detail["evidence"] = ("runtime_quit_unconfirmed" if tree["confirmed"]
                                              else "observed_tree_only")
                row["unconfirmed_exits"].append(detail)
    if row["platform"] == "macos":
        # ps shows launchd, not the responsible app. Only the exact renderer
        # already attributed by the driver's events can confirm survival.
        for pid, name in row.get("launchd_webkit", {}).items():
            if renderer(name) and live.get(str(pid)) == name:
                after.setdefault(str(pid), name)
    if live != after:
        gaps.append("desktop_process_history_incomplete")
    return gaps


def compare(row, reply):
    gaps = list(row["errors"])
    if reply is None:
        gaps.append("panel_unavailable")
        reply = {"receipt": False, "reports": []}
    reports = reply["reports"]
    if any(
        not re.fullmatch(r"[a-f0-9]{64}", r.get("sha256", ""))
        or not re.fullmatch(r"[a-f0-9]{8}", r.get("id", ""))
        or r.get("invalid")
        for r in reports
    ):
        gaps.append("invalid_panel_record")
    if not reply["receipt"] or not reports:
        gaps.append("missing_panel_receipt")
    if row.get("platform") == "windows" and "installation" in row:
        if "stop_profile" not in row or "queued_stops" not in row:
            gaps.append("stop_queue_unavailable")
        elif row.get("expected_stops") and not row["queued_stops"]:
            gaps.append("stop_queue_empty")
    if missing_stops(row, reports):
        gaps.append("missing_stop_report")
    if any(r.get("missing_stop_logcat") for r in reports):
        gaps.append("missing_stop_logcat")
    local_events = [e for e in row["events"] if e["source"] != "webview"]
    if row.get("platform") in ("linux", "windows", "macos"):
        gaps.extend(desktop_exit_gaps(row, local_events))
    # Report creation time alone cannot assign an incident to this run.
    # WebView events already have independent in-interval PID evidence.
    for index, event in enumerate(local_events):
        if (event.get("delivery_time_only") and event["source"] != "webview"
                or event["source"] == "windows" and event["process"] == events.WINDOWS_SERVICE
                and event["at"] > row["end"]):
            local_events[index] = {**event, "reported_kind": event["kind"], "kind": "unattributed"}
    if any(r["trigger"] == "tunnel_interrupted" for r in reports):
        gaps.append("interruption_requires_review")
    local = distinct(local_events)
    cohorts = android_exits.legacy_cohorts(row, reports) if row.get("platform") == "android" else []
    corroborated = {id(pair["panel"]) for pair in cohorts}
    remote = [e for r in reports for e in r["events"] if id(e) not in corroborated]
    if row.get("platform") == "android" and any(events.WEBVIEW.fullmatch(e["process"]) for e in remote):
        # An attached Logcat can contain other applications' sandboxes.
        # Attribute its faults against the independently collected OS stream.
        if row.get("lifecycle") is None:
            gaps.append("unattributed_webview_event")
            remote = [e for e in remote if not events.WEBVIEW.fullmatch(e["process"])]
        else:
            processes = android_exits.lifetimes(
                "\n".join(row["lifecycle"]), row["begin"], row["end"], row["offset"],
                row.get("processes_before", {}), gaps,
            )
            remote = android_exits.owned_faults(remote, processes)
    remote = distinct(remote)
    matched = []
    # An unjoined Application Error cannot override a rejected WMI match
    # for the same PID. Its timestamp describes publication, not exit.
    traced = {e["pid"] for e in local if e["source"] == "wmi" and e["process"] == events.WINDOWS_SERVICE}
    for a in list(local):
        if (traced and a["process"] == events.WINDOWS_SERVICE and a["source"] == "windows"
                and (not a.get("pid") or a["pid"] in traced)):
            continue
        match = next((b for b in remote if same_event(a, b)), None)
        if match:
            local.remove(a)
            remote.remove(match)
            matched.append({"local": a, "panel": match})
    # The OS verdict applies only to its exact report match. An unexplained
    # local exit remains unexplained even when the panel saw it too.
    grouped = {}
    for pair in cohorts:
        e = pair["local"]
        key = (e["pid"], e["at"], e["process"])
        item = grouped.setdefault(key, dict(local=e, panel=pair["panel"], report_ids=[]))
        if pair["report_id"] not in item["report_ids"]:
            item["report_ids"].append(pair["report_id"])
        if e in local:
            local.remove(e)
    for match in matched:
        e = match["local"]
        if e["kind"] == "expected_exit":
            copy = grouped.pop((e["pid"], e["at"], e["process"]), None)
            if copy:
                match["legacy_report_ids"] = copy["report_ids"]
    observed = local_events + remote
    if any(item["kind"] == "unattributed" for item in observed):
        gaps.append("event_time_unknown")
    if any(item["kind"] == "unexplained_exit" for item in observed):
        gaps.append("unexplained_exit")
    if row["driver_exit"] is None and "driver_launch_failed" not in gaps:
        gaps.append("driver_result_missing")
    failed = (
        "driver_launch_failed" in gaps
        or row["driver_exit"] not in (None, 0)
        or any(item["kind"] in ("crash", "anr") for item in observed)
    )
    return {
        "status": "FAIL" if failed else "INCOMPLETE" if gaps else "PASS",
        "gaps": sorted(set(gaps)),
        "local_only": local,
        "panel_only": remote,
        "matched": matched,
        "legacy_cohorts": list(grouped.values()),
        "reports": reports,
    }


def reconcile(plan, row, folder, wait):
    receipt_file = folder / "receipt.json"
    receipt_digest = None
    try:
        raw = receipt_file.read_bytes()
        receipt_digest = hashlib.sha256(raw).hexdigest()
        receipt = json.loads(raw.decode("utf-8-sig"))
        if not isinstance(receipt, dict):
            receipt = {}
    except (ValueError, OSError):
        receipt = {}
    if receipt.get("artifact_sha256") != row["artifact_sha256"]:
        row["errors"].append("installed_package_not_verified")
    if row.get("platform") in ("linux", "windows", "macos"):
        for field in ("observed_starts", "observed_exits"):
            if not isinstance(receipt.get(field), list):
                row["errors"].append("desktop_process_history_missing")
            else:
                row[field] = receipt[field]
        if row.get("installation") in ("clean", "upgrade") and not row.get("observed_starts"):
            row["errors"].append("desktop_launch_missing")
    if row.get("platform") == "windows":
        actions = receipt.get("windows_actions", [])
        if not isinstance(actions, list) or not all(isinstance(a, dict) for a in actions):
            row["errors"].append("invalid_windows_actions")
            actions = []
        row["windows_actions"] = actions
    if row.get("platform") == "linux":
        linux_shutdown.attach(row)
    verdict = folder / "result.json"
    previous = read(verdict) if verdict.exists() else {}
    # A short recovered connection can end before a periodic observer sees it.
    # Do not let a missing queue entry lower the count required by actual taps.
    measured = 0
    for attempt in (folder / "actions").glob("*.json"):
        try:
            if "stop" in read(attempt):
                measured += 1
        except (OSError, ValueError, TypeError):
            row["errors"].append("invalid_action_record")
    row["measured_stops"] = max(measured, previous.get("measured_stops", 0))
    if row.get("platform") == "macos":
        # Reconstruct proofs from the OS evidence, never from a driver's verdict.
        for item in row.get("observed_exits", []):
            proof = item.get("termination") if isinstance(item, dict) else None
            if isinstance(proof, dict) and proof.get("source") in ("es_guardian", "ktrace_group", "es_shutdown", "webkit_xpc", "webkit_quit", "webkit_switch"):
                item.pop("termination")
        mode = row.get("installation")
        trace = folder / "macos-es.jsonl"
        full = mode in ("clean", "upgrade")
        if full and not trace.exists():
            # Legacy drivers used one file per installation mode. It is
            # unambiguous only if no second scenario can write that file.
            matches = sum(case.get("platform") == "macos" and case.get("installation") == mode
                          for case in plan.get("cases", {}).values())
            if matches <= 1:
                trace = folder.parent.parent / "macos" / (mode + "-es.jsonl")
        try:
            digest = sha(trace) if trace.is_file() else None
            expected = previous.get("macos_signal_sha256", digest)
            row["macos_signal_sha256"] = expected
            if digest != expected:
                row["errors"].append("macos_signal_trace_changed")
            elif digest:
                calls = folder / "macos-kill.jsonl"
                kernel = calls.read_bytes() if calls.is_file() else None
                actual = hashlib.sha256(kernel).hexdigest() if kernel is not None else None
                pinned = previous.get("macos_kill_sha256") if previous else actual
                row["macos_kill_sha256"] = pinned
                if actual != pinned:
                    row["errors"].append("macos_kill_trace_changed")
                    kernel = None
                with trace.open() as stream:
                    row["errors"].extend(macos_guardian.attach(
                        row, (json.loads(line) for line in stream),
                        (json.loads(line) for line in (kernel or b"").splitlines()),
                        receipt.get("macos_actions", []),
                    ))
                if sha(trace) != digest:
                    row["errors"].append("macos_signal_trace_changed")
            elif full:
                row["errors"].append("macos_signal_trace_missing")
        except ERRORS + (AttributeError, OverflowError):
            row["errors"].append("invalid_macos_signal_trace")
    # Recheck even after an earlier PASS. Never lose a previous crash when a
    # guest or a report is later removed, or the panel goes offline.
    expected_receipt = previous.get("receipt_sha256") or receipt_digest
    observed = set(previous.get("observed_sha256", []))
    last_reports = previous.get("reports", [])
    can_fetch = bool(receipt and row.get("end"))
    deadline = time.monotonic() + wait
    while True:
        reply = None
        requested = time.monotonic()
        if can_fetch:
            try:
                reply = fetch(
                    plan,
                    row,
                    receipt,
                    timeout=min(45, max(0, deadline - requested)) if wait else 45,
                )
            except ERRORS:
                pass
        # Checkpoint every poll before waiting for Stop. A later reply (or a
        # restarted verify) must account for every digest already observed.
        if reply is not None:
            last_reports = reply["reports"]
        reports = last_reports
        current = {r["sha256"] for r in reports if "sha256" in r}
        errors = list(row["errors"])
        if expected_receipt and (
            receipt_digest != expected_receipt
            or not receipt_file.is_file()
            or sha(receipt_file) != expected_receipt
        ):
            errors.append("receipt_changed")
        if reply is None:
            errors.append("panel_unavailable")
        elif observed - current:
            errors.append("panel_evidence_lost")
        observed.update(current)
        current_row = {**row, "errors": errors}
        result = compare(current_row, reply or {"receipt": False, "reports": reports})
        for key in ("windows_runtime_trees", "unconfirmed_exits"):
            if key in current_row:
                result[key] = current_row[key]
        result["observed_sha256"] = sorted(observed)
        if previous.get("status") == "FAIL":
            result["status"] = "FAIL"
            if not (folder / "first-failure.json").exists():
                save(folder / "first-failure.json", previous)
        if expected_receipt:
            result["receipt_sha256"] = expected_receipt
        result.update({k: v for k, v in row.items() if k not in ("errors", "events", "lifecycle")})
        save(verdict, result)
        panel_events = itertools.chain(result["panel_only"], (m["panel"] for m in result["matched"]))
        if not can_fetch or (reply and any(e["kind"] in ("crash", "anr") for e in panel_events)):
            break
        if reply and reply["receipt"] and reports and not missing_stops(row, reports):
            break
        now = time.monotonic()
        left = deadline - now
        # Leave time for the next SSH read even when the entire wait is
        # shorter than our usual polling interval. Bound the last retries.
        reserve = max(min(1, wait / 4), now - requested)
        if left <= reserve:
            break
        time.sleep(min(left / 2, left - reserve, 5))
        if time.monotonic() >= deadline:
            break
    print(
        row["case"],
        result["status"],
        "gaps",
        result["gaps"],
        "OS only",
        len(result["local_only"]),
        "panel only",
        len(result["panel_only"]),
        "both",
        len(result["matched"]),
        "reports",
        len(result["reports"]),
    )
    return result["status"]


def in_interval(event, row, gaps):
    if row["begin"] <= event["at"] <= row["end"]:
        return True
    # Late service errors may still prove an in-interval WMI crash. If the
    # process itself started later, it cannot belong to this scenario.
    if (event["at"] > row["end"] and event["source"] == "windows"
            and event.get("process") == events.WINDOWS_SERVICE and event.get("kind") == "crash"):
        return event.get("created", row["begin"]) <= row["end"]
    # Delayed coredumps with a known incident time belong to one case only.
    # A report with just its delivery time cannot establish that boundary.
    if event["at"] > row["end"] and event.get("delivery_time_only"):
        # Defer shared WebView2 attribution until the driver history is available.
        if event["source"] == "webview":
            return True
        gaps.add("late_os_event_requires_review")
    return False


def finish_trace(command, folder, env, end):
    if not isinstance(command, list) or not command or not all(isinstance(arg, str) for arg in command):
        raise ValueError("invalid trace finalizer")
    subprocess.run(command, cwd=folder.parent.parent, check=True, timeout=60,
                   env=dict(env, NELOMAI_INTERVAL_END=str(end)))


def run(plan, case, folder, row):
    linux_install = row.get("platform") == "linux" and row.get("installation") in ("clean", "upgrade")
    if linux_install:
        initial_writers = linux_shutdown.require_monitors(folder.parent.parent)
    folder.mkdir(mode=0o700, parents=True, exist_ok=False)
    save(folder / "started.json", row)
    # The guest can emit its marker before the baseline read returns.
    started = time.monotonic()
    before = collect.capture(case)
    save(folder / "baseline.json", before)
    row.update(
        begin=before["at"],
        offset=before.get("offset", 0),
        driver_exit=None,
        errors=[],
        events=[],
        processes_before=before.get("processes", {}),
    )
    if row.get("platform") == "windows":
        row["service_created"] = before.get("service_created", {})
    save(folder / "started.json", row)
    env = dict(os.environ, NELOMAI_RECEIPT=str(folder / "receipt.json"))
    observed_through_settle = False
    try:
        with collect.watch_exits(case, before):
            try:
                row["driver_exit"] = subprocess.run(
                    case["driver"], env=env, cwd=folder.parent.parent, check=False
                ).returncode
            except (OSError, subprocess.SubprocessError):
                row["errors"].append("driver_launch_failed")
            time.sleep(plan.get("settle", 5))
        observed_through_settle = True
    finally:
        if not observed_through_settle:
            row["errors"].append("observation_interrupted")
        observed_until = time.monotonic()
        interrupted = None
        try:
            after = collect.capture(case, before)
            if after["at"] < row["begin"]:
                raise ValueError("clock rolled back")
            row.update(end=after["at"], processes_after=after.get("processes", {}))
            if row["platform"] == "linux":
                row["linux_shutdown"] = {
                    "mains": before.get("linux_mains", []),
                    "journal": after.get("linux_journal", []),
                    "signals": [],
                }
            if "launchd_webkit" in after:
                row["launchd_webkit"] = after["launchd_webkit"]
                row["webkit_xpc"] = after.get("webkit_xpc", [])
            gaps = set(after.get("errors", []))
            row["events"] = [e for e in after["events"] if in_interval(e, row, gaps)]
            row["errors"].extend(sorted(gaps))
            if row["platform"] == "windows":
                try:
                    row["windows_exits"] = after.get("windows_exits", [])
                    row["stop_profile"], row["queued_stops"] = collect.windows_stops(
                        case["guest"], row["begin"], row["end"], row["version"]
                    )
                except ERRORS:
                    row["errors"].append("stop_queue_unavailable")
            if "exit_history" in after:
                row["exit_history"] = after["exit_history"]
        except ERRORS + (KeyboardInterrupt,) as error:
            # Finish saving already collected evidence before propagating Ctrl-C.
            if isinstance(error, KeyboardInterrupt):
                interrupted = error
            # A guest may disappear because of the fault. The panel is an
            # independent witness. An estimated window can never certify a run.
            row["end"] = before.get("stream_end", row["begin"] + int(observed_until - started) + 1)
            row["errors"].append("incomplete_guest_capture")
            if "end_processes" in before:
                row["processes_after"] = before["end_processes"]
            if "history" in before:
                row["exit_history"] = [
                    e for e in before["history"].values() if row["begin"] <= e["at"] <= row["end"]
                ]
                row["events"].extend(events.exit_findings(row["exit_history"]))
        if linux_install:
            try:
                # The guest end timestamp is rounded up. Allow the next
                # one-second tick and a short SSH flush before sealing.
                time.sleep(2.5)
                if "linux_trace_finish" in case:
                    finish_trace(case["linux_trace_finish"], folder, env, row["end"])
                if linux_shutdown.require_monitors(
                    folder.parent.parent, initial_writers, row, folder / "receipt.json"
                ) != initial_writers:
                    row["errors"].append("linux_trace_interrupted")
                else:
                    proof = row["linux_trace"]
                    row["linux_shutdown"]["signals"] = linux_shutdown.signals(
                        folder.parent.parent, row["installation"], row["begin"], row["end"], proof
                    )
                    if linux_shutdown.trace_digest(folder.parent.parent, row["installation"],
                                                    proof["offsets"], proof["ends"]) != proof:
                        row["errors"].append("linux_trace_changed")
            except ERRORS + (KeyboardInterrupt,) as error:
                if isinstance(error, KeyboardInterrupt):
                    interrupted = error
                row["errors"].append("linux_trace_interrupted")
        if "lifecycle" in before:
            row["lifecycle"] = before["lifecycle"]
        if "logcat_stream" in before:
            row["logcat_stream"] = before["logcat_stream"]
        for event in before.get("stream_events", []):
            if row["begin"] <= event["at"] <= row["end"] and event not in row["events"]:
                row["events"].append(event)
        if row.get("platform") == "macos" and "macos_es_finish" in case:
            # Let the driver close its ES stream and finalize the lifecycle
            # receipt only after the guest's observation interval has ended.
            try:
                finish_trace(case["macos_es_finish"], folder, env, row["end"])
            except ERRORS + (KeyboardInterrupt,) as error:
                if isinstance(error, KeyboardInterrupt):
                    interrupted = error
                row["errors"].append("macos_signal_finalize_failed")
        if "proof" in case:
            try:
                receipt = snapshot_receipt(folder.parent.parent, case["proof"], row)
                path = folder / "receipt.json"
                if path.exists() and row["platform"] != "android":
                    history = read(path)
                    for key in ("observed_starts", "observed_exits"):
                        receipt[key] = history.get(key) if isinstance(history, dict) else None
                    if row["platform"] == "macos" and isinstance(history, dict) and "macos_actions" in history:
                        receipt["macos_actions"] = history["macos_actions"]
                save(path, receipt)
            except ERRORS + (KeyboardInterrupt,) as error:
                if isinstance(error, KeyboardInterrupt):
                    interrupted = error
                row["errors"].append("ambiguous_or_missing_installation")
        save(folder / "local.json", row)
        if interrupted is not None:
            raise interrupted
    return reconcile(plan, row, folder, plan.get("wait", 60))


def refresh_guest(case, folder, row):
    """Re-read the original OS interval without discarding earlier evidence."""
    if case["platform"] == "linux" and row.get("installation") in ("clean", "upgrade"):
        try:
            proof = row["linux_trace"]
            if linux_shutdown.trace_digest(folder.parent.parent, row["installation"],
                                            proof["offsets"], proof["ends"]) != proof:
                row["errors"].append("linux_trace_changed")
        except ERRORS + (OverflowError,):
            row["errors"].append("linux_trace_changed")
    try:
        evidence = folder / "late-os.json"
        late = read(evidence) if evidence.exists() else {"events": [], "errors": []}
        for event in late["events"]:
            if event not in row["events"]:
                row["events"].append(event)
        if case["platform"] == "macos":
            evidence_xpc = row.setdefault("webkit_xpc", [])
            for message in late.get("webkit_xpc", []):
                if row["begin"] <= message["at"] <= row["end"] and message not in evidence_xpc:
                    evidence_xpc.append(message)
        row["errors"].extend(late["errors"])
        before = read(folder / "baseline.json")
        if before["at"] != row["begin"]:
            raise ValueError("wrong baseline")
        if case["platform"] == "android":
            before["processes"] = {int(k): v for k, v in row["processes_before"].items()}
            history = {}
            collect.merge_exits(history, row.get("exit_history", []), late["errors"])
            collect.merge_exits(history, late.get("exit_history", []), late["errors"])
            before["history"] = history
            row["exit_history"] = list(history.values())
            before["lifecycle"] = row.get("lifecycle")
            before["logcat_stream"] = row.get("logcat_stream")
            before["verify_end"] = row["end"]
            if "processes_after" in row:
                before["verify_processes"] = {int(k): v for k, v in row["processes_after"].items()}
            elif "incomplete_guest_capture" not in row["errors"]:
                row["errors"].append("incomplete_guest_capture")
        if case["platform"] == "windows":
            for event in late.get("windows_exits", []):
                if event not in row.setdefault("windows_exits", []):
                    row["windows_exits"].append(event)
        if case["platform"] == "windows" and "stop_profile" in row:
            known = set(row["queued_stops"]) | set(late.get("queued_stops", ()))
            row["queued_stops"] = sorted(known)
            # A missing original profile cannot be substituted with the current
            # console user. An unavailable queue must never suppress WER evidence.
            try:
                _, latest = collect.windows_stops(
                    case["guest"], row["begin"], row["end"], row["version"], row["stop_profile"]
                )
                row["queued_stops"] = late["queued_stops"] = sorted(known | set(latest))
            except ERRORS:
                row["errors"].append("late_stop_queue_unavailable")
                if "late_stop_queue_unavailable" not in late["errors"]:
                    late["errors"].append("late_stop_queue_unavailable")
            try:
                save(evidence, late)
            except ERRORS:
                row["errors"].append("late_stop_evidence_write_failed")
        after = collect.capture(case, before)
        if case["platform"] == "windows":
            for event in after.get("windows_exits", []):
                if row["begin"] <= event["at"] <= row["end"] and event not in row.setdefault("windows_exits", []):
                    row["windows_exits"].append(event)
                    late.setdefault("windows_exits", []).append(event)
        if after["at"] < row["end"]:
            raise ValueError("guest clock rolled back")
        if case["platform"] == "android":
            collect.merge_exits(history, after.get("exit_history", []), late["errors"])
            row["exit_history"] = late["exit_history"] = list(history.values())
        if case["platform"] == "macos":
            for message in after.get("webkit_xpc", []):
                if row["begin"] <= message["at"] <= row["end"] and message not in evidence_xpc:
                    evidence_xpc.append(message)
                    late.setdefault("webkit_xpc", []).append(message)
        gaps = set(late["errors"]) | set(after.get("errors", []))
        for event in after["events"]:
            if in_interval(event, row, gaps) and event not in row["events"]:
                row["events"].append(event)
                late["events"].append(event)
        row["errors"].extend(gaps)
        late["errors"] = sorted(gaps)
        save(evidence, late)
    except ERRORS:
        row["errors"].append("late_guest_capture_unavailable")


def main(argv=None):
    previous_mask = os.umask(0o077)
    try:
        return _main(argv)
    finally:
        os.umask(previous_mask)


def _main(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("run", "verify"))
    parser.add_argument("plan", type=Path)
    parser.add_argument("case", nargs="?")
    args = parser.parse_args(argv)
    if args.action == "verify" and args.case:
        parser.error("verify checks the whole plan")
    root = args.plan.resolve().parent
    plan = read(args.plan)
    output = root / "process-audit"
    output.mkdir(mode=0o700, exist_ok=True)
    # A complete run owns the matrix through its final recheck. Only separate
    # scenario runs may share the lock, each creating its own fresh directory.
    with (output / ".audit.lock").open("a+b") as lock:
        try:
            if os.name == "nt":
                import msvcrt

                lock.seek(0)
                msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                mode = fcntl.LOCK_SH if args.case else fcntl.LOCK_EX
                fcntl.flock(lock, mode | fcntl.LOCK_NB)
        except OSError as error:
            print("Audit lock unavailable", type(error).__name__, file=sys.stderr)
            return 2
        if args.action == "run" and not args.case:
            if any((output / name).exists() for name in plan["cases"]):
                parser.error("run already started; use verify or a fresh run directory")
            check_cases(args, plan, output)
            args.action = "verify"
        return check_cases(args, plan, output)


def check_cases(args, plan, output):
    root = output.parent
    cases = plan["cases"]
    statuses = {}
    verification_errors = {}
    summary = output / "summary.json"
    if args.action == "verify" and summary.exists():
        # A recheck can discover a late crash and then be interrupted before
        # visiting the next guest. Retire the old PASS before reading any guest.
        try:
            previous_summary = read(summary)
        except (ValueError, OSError):
            previous_summary = None
        if isinstance(previous_summary, dict) and previous_summary.get("status") == "PASS":
            save(summary, {**previous_summary, "status": "INCOMPLETE", "cases": {}, "in_progress": True})
    for name in [args.case] if args.case else cases:
        if not re.fullmatch(r"[a-zA-Z0-9_-]+", name):
            raise ValueError("invalid case name")
        try:
            case = cases[name]
            folder = output / name
            installation = case.get("installation", "interval")
            stops = case.get("expected_stops", 0)
            if (
                installation not in ("clean", "upgrade", "interval")
                or type(stops) is not int
                or stops < 0
            ):
                raise ValueError("invalid scenario")
            if installation != "interval" and not stops:
                raise ValueError("installation suite requires a normal Stop")
            expected = dict(
                identity(plan, root, case),
                installation=installation,
                expected_stops=stops,
                case=name,
                platform=case["platform"],
                plan_sha256=sha(args.plan),
            )
            if args.action == "run":
                statuses[name] = run(plan, case, folder, expected)
            else:
                row = read(folder / "local.json")
                if any(row[k] != v for k, v in expected.items()):
                    raise ValueError("different plan or build")
                refresh_guest(case, folder, row)
                statuses[name] = reconcile(plan, row, folder, 0)
        except ERRORS as error:
            statuses[name] = "INCOMPLETE"
            if args.action == "verify":
                verification_errors[name] = type(error).__name__
                try:
                    previous = read(output / name / "result.json")
                    if isinstance(previous, dict) and previous.get("status") == "FAIL":
                        statuses[name] = "FAIL"
                except ERRORS:
                    pass
            print(name, statuses[name], type(error).__name__, file=sys.stderr)
    missing = (
        sorted(
            f"{platform}-{mode}"
            for platform in PACKAGES
            for mode in ("clean", "upgrade")
            if not any(
                case.get("platform") == platform and case.get("installation") == mode
                for case in cases.values()
            )
        )
        if not args.case
        else []
    )
    status = (
        "FAIL"
        if "FAIL" in statuses.values()
        else ("PASS" if not missing and set(statuses.values()) == {"PASS"} else "INCOMPLETE")
    )
    if args.action == "verify":
        timings = None
        if not missing:
            timings = action_timings.summarize(output, cases, sha(args.plan))
            save(output / "action-timings.json", timings)
            print("Action timings", timings["status"], "missing series", len(timings["missing"]),
                  "invalid attempts", len(timings["invalid"]))
            if status == "PASS" and timings["status"] != "PASS":
                status = "INCOMPLETE"
        save(
            summary,
            {
                "status": status,
                "cases": statuses,
                "action_timings": timings["status"] if timings else None,
                "missing": missing,
                "verification_errors": verification_errors,
                "plan_sha256": sha(args.plan),
            },
        )
        print("Acceptance audit", status, "missing scenarios", missing)
    return {"PASS": 0, "FAIL": 1, "INCOMPLETE": 2}[status]


if __name__ == "__main__":
    sys.exit(main())
