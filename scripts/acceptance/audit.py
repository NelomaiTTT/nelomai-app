"""Wrap a guest acceptance driver and audit the OS and panel before declaring success."""

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

import collect
import events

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
        "\nprint(json.dumps(select_reports(json.loads(" + repr(json.dumps(args)) + "),report)))\n"
    )
    reply = collect.execute(
        [*command, "cd /opt/nelomai/current && .venv/bin/python -B -"],
        stdin=code.encode(),
        timeout=timeout,
    )
    return json.loads(reply)


def same_event(a, b, *, duplicate=False):
    if a["process"] != b["process"]:
        return False
    if a["kind"] in ("expected_exit", "unexplained_exit"):
        # A legacy, second-resolution report cannot borrow another PID's evidence.
        if a["at"] != b["at"] or a.get("pid") != b.get("pid"):
            return False
        if a.get("signal") != b.get("signal"):
            return False
        if duplicate:
            return a["kind"] == b["kind"] and a.get("precise") == b.get("precise")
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
    return len(stops) < row.get("expected_stops", 0)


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

    renderer_pids = {pid for pid, proc in live.items() if renderer(proc)}
    seen = set(live)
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
            records.append((item["at"], field, item))
    for event in row["events"]:
        if event["source"] == "webview":
            records.append((event["at"], "fault", event))
    # Order equal timestamps as start, fault, exit.
    priority = {"observed_starts": 0, "fault": 1, "observed_exits": 2}
    for _, field, item in sorted(records, key=lambda record: (record[0], priority[record[1]])):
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
            if renderer(name) and str(item.get("parent_pid")) not in live:
                gaps.append("unattributed_webview_process")
                live.pop(pid, None)
                continue
            if pid in live:
                gaps.append("ambiguous_desktop_start")
                live.pop(pid)
                continue
            live[pid] = name
            if renderer(name):
                renderer_pids.add(pid)
        else:
            if live.pop(pid, None) != name:
                gaps.append("desktop_process_history_incomplete")
            if type(item.get("exit_code")) is not int or item["exit_code"] != 0:
                gaps.append("desktop_exit_unexplained")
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
    if missing_stops(row, reports):
        gaps.append("missing_stop_report")
    local_events = [e for e in row["events"] if e["source"] != "webview"]
    if row.get("platform") in ("linux", "windows", "macos"):
        gaps.extend(desktop_exit_gaps(row, local_events))
    # Report creation time alone cannot assign an incident to this run.
    # WebView events already have independent in-interval PID evidence.
    for index, event in enumerate(local_events):
        if event.get("delivery_time_only") and event["source"] != "webview":
            local_events[index] = {**event, "reported_kind": event["kind"], "kind": "unattributed"}
    if any(r["trigger"] == "tunnel_interrupted" for r in reports):
        gaps.append("interruption_requires_review")
    local = distinct(local_events)
    remote = distinct(e for r in reports for e in r["events"])
    matched = []
    for a in list(local):
        match = next((b for b in remote if same_event(a, b)), None)
        if match:
            local.remove(a)
            remote.remove(match)
            matched.append({"local": a, "panel": match})
    # The OS verdict applies only to its exact report match. An unexplained
    # local exit remains unexplained even when the panel saw it too.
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
    # Recheck even after an earlier PASS. Never lose a previous crash when a
    # guest or a report is later removed, or the panel goes offline.
    verdict = folder / "result.json"
    previous = read(verdict) if verdict.exists() else {}
    expected_receipt = previous.get("receipt_sha256") or receipt_digest
    observed = set(previous.get("observed_sha256", []))
    can_fetch = bool(receipt and row.get("end"))
    deadline = time.monotonic() + wait
    while True:
        reply = None
        if can_fetch:
            try:
                reply = fetch(
                    plan,
                    row,
                    receipt,
                    timeout=min(45, max(0, deadline - time.monotonic())) if wait else 45,
                )
            except ERRORS:
                pass
        # Checkpoint every poll before waiting for Stop. A later reply (or a
        # restarted verify) must account for every digest already observed.
        reports = reply["reports"] if reply else []
        current = {r["sha256"] for r in reports if "sha256" in r}
        errors = list(row["errors"])
        if expected_receipt and (
            receipt_digest != expected_receipt
            or not receipt_file.is_file()
            or sha(receipt_file) != expected_receipt
        ):
            errors.append("receipt_changed")
        if observed - current:
            errors.append("panel_evidence_lost")
        observed.update(current)
        result = compare({**row, "errors": errors}, reply)
        result["observed_sha256"] = sorted(observed)
        if previous.get("status") == "FAIL":
            result["status"] = "FAIL"
            if not (folder / "first-failure.json").exists():
                save(folder / "first-failure.json", previous)
        if expected_receipt:
            result["receipt_sha256"] = expected_receipt
        result.update({k: v for k, v in row.items() if k not in ("errors", "events", "lifecycle")})
        save(verdict, result)
        if not can_fetch or any(
            e["kind"] in ("crash", "anr") for r in reports for e in r["events"]
        ):
            break
        if reply and reply["receipt"] and reports and not missing_stops(row, reports):
            break
        left = deadline - time.monotonic()
        # Leave time for the next SSH read even when the entire wait is
        # shorter than our usual polling interval. Bound the last retries.
        if left <= min(1, wait / 4):
            break
        time.sleep(min(left / 2, 5))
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
    # Delayed coredumps with a known incident time belong to one case only.
    # A report with just its delivery time cannot establish that boundary.
    if event["at"] > row["end"] and event.get("delivery_time_only"):
        # Defer shared WebView2 attribution until the driver history is available.
        if event["source"] == "webview":
            return True
        gaps.add("late_os_event_requires_review")
    return False


def run(plan, case, folder, row):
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
            gaps = set(after.get("errors", []))
            row["events"] = [e for e in after["events"] if in_interval(e, row, gaps)]
            row["errors"].extend(sorted(gaps))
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
        if "lifecycle" in before:
            row["lifecycle"] = before["lifecycle"]
        for event in before.get("stream_events", []):
            if row["begin"] <= event["at"] <= row["end"] and event not in row["events"]:
                row["events"].append(event)
        if "proof" in case:
            try:
                receipt = snapshot_receipt(folder.parent.parent, case["proof"], row)
                path = folder / "receipt.json"
                if path.exists() and row["platform"] != "android":
                    history = read(path)
                    for key in ("observed_starts", "observed_exits"):
                        receipt[key] = history.get(key) if isinstance(history, dict) else None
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
    try:
        evidence = folder / "late-os.json"
        late = read(evidence) if evidence.exists() else {"events": [], "errors": []}
        for event in late["events"]:
            if event not in row["events"]:
                row["events"].append(event)
        row["errors"].extend(late["errors"])
        before = read(folder / "baseline.json")
        if before["at"] != row["begin"]:
            raise ValueError("wrong baseline")
        if case["platform"] == "android":
            before["processes"] = {int(k): v for k, v in row["processes_before"].items()}
            before["history"] = {
                (e["pid"], e["process"], e["at"], e["reason"], e["status"]): e
                for e in row.get("exit_history", [])
            }
            before["lifecycle"] = row.get("lifecycle")
            before["verify_end"] = row["end"]
            if "processes_after" in row:
                before["verify_processes"] = {int(k): v for k, v in row["processes_after"].items()}
            elif "incomplete_guest_capture" not in row["errors"]:
                row["errors"].append("incomplete_guest_capture")
        after = collect.capture(case, before)
        if after["at"] < row["end"]:
            raise ValueError("guest clock rolled back")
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
        save(
            summary,
            {
                "status": status,
                "cases": statuses,
                "missing": missing,
                "verification_errors": verification_errors,
                "plan_sha256": sha(args.plan),
            },
        )
        print("Process and panel audit", status, "missing scenarios", missing)
    return {"PASS": 0, "FAIL": 1, "INCOMPLETE": 2}[status]


if __name__ == "__main__":
    sys.exit(main())
