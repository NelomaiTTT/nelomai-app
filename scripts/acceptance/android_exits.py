"""Correlate Android exit-info with the process lifetime and signal in Logcat."""

import re
from dataclasses import dataclass, field

import events

VPN = events.PACKAGE + ":vpn"
RUNTIME = events.PACKAGE + ":runtime"
SIGNAL_WINDOW = 2


@dataclass
class Process:
    pid: int
    name: str
    start: float
    uid: str | None = None
    foreign: bool = False
    reused: float = float("inf")
    died: float | None = None
    recycled: float | None = None
    exit_tid: str | None = None
    manager: int | None = None
    webview_kills: list[float | None] = field(default_factory=list)
    freezes: list = field(default_factory=list)
    signals: list = field(default_factory=list)
    exits: list = field(default_factory=list)

    def evidence(self):
        if len(self.signals) != 1 or len(self.exits) != 1 or self.died is None:
            return None
        at, sender, recycled = self.signals[0]
        if not sender or self.name not in (RUNTIME, VPN):
            return None
        if sender.uid and self.uid and sender.uid != self.uid:
            return None
        if not (sender.start <= at < sender.reused and self.start <= at < self.reused):
            return None
        if sender.died is not None and sender.died < at:
            return None
        if any(e["at"] < at for e in sender.exits):
            return None
        if not all(0 <= stamp - at < SIGNAL_WINDOW for stamp in (self.died, self.exits[0]["at"])):
            return None
        proof = {
            "sender": sender.name,
            "sender_pid": sender.pid,
            "signal_at": at,
            "died_at": self.died,
        }
        if sender.name == events.PACKAGE:
            return proof
        if sender is self and recycled is not None and recycled <= at:
            if at - recycled < 1:
                return dict(proof, recycled_at=recycled)
            # ActivityManager can suspend a cached process between the marker
            # and killProcess. Only subtract a complete, same-lifetime pair.
            pauses = [entry for entry in self.freezes if recycled <= entry[1] <= at]
            if len(pauses) == 2:
                (first, paused, manager), (last, resumed, other) = pauses
                if (first == "am_freeze" and last == "am_unfreeze"
                        and manager == other == self.manager and manager != self.pid
                        and recycled <= paused < resumed <= at
                        and paused - recycled + (at - resumed) < 1):
                    return dict(proof, recycled_at=recycled, frozen_at=paused, resumed_at=resumed)
        return None


def webview_owner(parts):
    match = events.WEBVIEW.fullmatch(parts[3].strip())
    if not match or len(parts) != 6:
        return None
    component = re.fullmatch(r"\{([\w.]+)/([^{}]+)\}", parts[5].strip())
    if not component or component[2] != match[1]:
        return None
    return events.PACKAGE if component[1] == events.PACKAGE else "other"


def lifecycle_line(line):
    """Retain only identity and termination fields, never activity or intent data."""
    match = events.LOG_LINE.match(line)
    if not match:
        return None
    stamp, pid, tid, tag, body = match.groups()
    tag, body = tag.strip(), body.strip()
    if tag in ("am_proc_start", "am_proc_died"):
        parts = body.strip("[]").split(",")
        index = 3 if tag == "am_proc_start" else 2
        if len(parts) <= index or not parts[1].isdigit():
            body = "[]"
        else:
            name = parts[index].strip()
            owner = webview_owner(parts) if index == 3 else None
            if not (events.APP.fullmatch(name) or events.WEBVIEW.fullmatch(name)):
                name = "other"
            uid = parts[2] if parts[2].isdigit() else "0"
            body = f"[0,{parts[1]},{uid},{name}]" if index == 3 else f"[0,{parts[1]},{name}]"
            if owner:
                service = events.WEBVIEW.fullmatch(name)[1]
                body = f"[0,{parts[1]},{uid},{name},,{{{owner}/{service}}}]"
    elif tag == "am_kill":
        parts = body.strip("[]").split(",")
        if len(parts) < 3 or not parts[1].isdigit() or not events.WEBVIEW.fullmatch(parts[2]):
            return None
        # Preserve competing attributions without retaining free-form reasons.
        reason = "isolated not needed" if len(parts) == 6 and parts[4] == "isolated not needed" else "other"
        body = f"[0,{parts[1]},{parts[2]},0,{reason},0]"
    elif tag in ("am_freeze", "am_unfreeze"):
        parts = body.strip("[]").split(",")
        if len(parts) < 2 or not parts[0].isdigit() or parts[1] not in (VPN, RUNTIME):
            return None
        body = f"[{parts[0]},{parts[1]}]"
    elif not (
        (tag == "Process" and re.fullmatch(r"Sending signal\. PID: \d+ SIG: 9", body))
        or (tag == "NelomaiTunnel" and body == "service.process_recycled")
        or (
            tag == "NelomaiExit"
            and body in ("vpn.retired", "vpn.tile_retired", "runtime.finished", "runtime.relaunch")
        )
    ):
        return None
    return f"{stamp} {pid} {tid} I {tag}: {body}"


def baseline_launches(raw, begin, initial):
    """Keep only the last still-live launch for a PID present at the marker."""
    live = {}
    for raw_line in raw.splitlines():
        line = lifecycle_line(raw_line)
        if not line:
            continue
        stamp, _, _, tag, body = events.LOG_LINE.match(line).groups()
        if tag not in ("am_proc_start", "am_proc_died") or not re.fullmatch(r"\d{10}\.\d+", stamp) or float(stamp) >= begin:
            continue
        parts = body.strip("[]").split(",")
        if len(parts) < 3:
            continue
        pid = int(parts[1])
        live.pop(pid, None)
        if (tag == "am_proc_start" and initial.get(pid) == parts[3]
                and (parts[3] in (VPN, RUNTIME) or webview_owner(parts))):
            live[pid] = line
    return list(live.values())


def merge_lifecycle(stream, dump):
    # Both paths read epoch timestamps. Keep duplicates within one source
    # (two identical signals in a millisecond are ambiguous), not across both.
    from collections import Counter

    remaining = Counter(stream)
    merged = list(stream)
    for line in dump.splitlines():
        item = lifecycle_line(line)
        if item is not None:
            if remaining[item]:
                remaining[item] -= 1
            else:
                merged.append(item)
    return "\n".join(sorted(merged, key=lambda item: item.split(" ", 1)[0]))


def lifetimes(log, begin, end, offset, initial, gaps):
    # Keep one lifetime per start, even if Android recycles the same PID and
    # process name. A foreign start also terminates the prior PID assignment.
    active = {int(pid): Process(int(pid), name, begin) for pid, name in initial.items()}
    processes = list(active.values())
    if any(p.name in (VPN, RUNTIME) or events.WEBVIEW.fullmatch(p.name) for p in processes):
        # A rotated dump may still contain pre-marker PID reuse or death.
        for line in baseline_launches(log, begin, {p.pid: p.name for p in processes}):
            parts = events.LOG_LINE.match(line)[5].strip("[]").split(",")
            old = active[int(parts[1])]
            old.uid = parts[2]
            old.manager = int(events.LOG_LINE.match(line)[2])
            old.foreign = len(parts) == 6 and webview_owner(parts) == "other"
    for line in log.splitlines():
        match = events.LOG_LINE.match(line)
        if not match:
            continue
        stamp, pid, tid, tag, body = match.groups()
        when = events.log_time(stamp, begin, offset)
        if when is None or when > end:
            continue
        tag = tag.strip()
        if when < begin:
            continue
        sender = active.get(int(pid))
        if tag in ("am_proc_start", "am_proc_died"):
            fields = body.strip("[]").split(",")
            start = tag == "am_proc_start"
            if len(fields) < (4 if start else 3) or not fields[1].isdigit():
                gaps.append("process_history_incomplete")
                continue
            target = int(fields[1])
            name = fields[3 if start else 2].strip()
            old = active.get(target)
            if start:
                if old:
                    old.reused = when
                    del active[target]
                owner = webview_owner(fields)
                if events.APP.fullmatch(name) or events.WEBVIEW.fullmatch(name):
                    # An unrecognized service may still be our renderer. Keep
                    # the lifetime until there is independent ownership proof.
                    uid = fields[2] if owner or events.APP.fullmatch(name) else None
                    active[target] = Process(target, name, when, uid, foreign=owner == "other", manager=int(pid))
                    processes.append(active[target])
            elif old and old.name == name and old.died is None:
                old.died = when
            elif old or events.APP.fullmatch(name) or events.WEBVIEW.fullmatch(name):
                gaps.append("process_history_incomplete")
        elif tag == "am_kill" and lifecycle_line(line):
            fields = body.strip().strip("[]").split(",")
            target = active.get(int(fields[1]))
            if target and target.name == fields[2]:
                confirmed = (target.manager == int(pid) and target.died is None
                             and len(fields) == 6 and fields[4] == "isolated not needed")
                target.webview_kills.append(when if confirmed else None)
        elif tag == "NelomaiTunnel" and body.strip() == "service.process_recycled":
            if sender and sender.name == VPN and sender.died is None:
                sender.recycled = when
                sender.exit_tid = tid
        elif tag == "NelomaiExit" and sender and sender.died is None:
            if (sender.name == VPN and body.strip() in ("vpn.retired", "vpn.tile_retired")) or (
                sender.name == RUNTIME and body.strip() in ("runtime.finished", "runtime.relaunch")
            ):
                sender.recycled = when
                sender.exit_tid = tid
        elif tag in ("am_freeze", "am_unfreeze"):
            parts = body.strip("[]").split(",")
            if len(parts) >= 2 and parts[0].isdigit():
                target = active.get(int(parts[0]))
                if target and target.died is None and target.name == parts[1]:
                    target.freezes.append((tag, when, int(pid)))
        elif tag == "Process":
            signal = re.fullmatch(r"Sending signal\. PID: (\d+) SIG: 9", body.strip())
            if signal:
                target = active.get(int(signal[1]))
                if target and target.died is None:
                    if sender and sender.died is not None:
                        sender = None
                    marker = target.recycled if target.exit_tid == tid else None
                    target.signals.append((when, sender, marker))
                elif sender and not sender.foreign:
                    gaps.append("signal_target_unknown")
    return processes


def owned_faults(findings, processes):
    for item in findings:
        if not events.WEBVIEW.fullmatch(item["process"]):
            yield item
            continue
        # WebView is shared. Only a matching foreign service lifetime can
        # exclude a fault. A missing start or ambiguous PID is not evidence.
        matches = [
            p for p in processes
            if p.name == item["process"] and p.pid == item.get("pid")
            and p.start <= item["at"] < p.reused
        ]
        if len(matches) == 1:
            process = matches[0]
            if process.uid is not None and (process.died is None or item["at"] <= process.died):
                if not process.foreign:
                    yield item
                elif item["kind"] == "crash" and item["source"] == "logcat" and any(
                    not p.foreign and p.pid == process.pid and p.name == process.name
                    and p.reused <= item["at"] for p in processes
                ):
                    # A native tombstone may arrive after a foreign PID reuse.
                    yield dict(item, reported_kind=item["kind"], kind="unattributed")
                continue
        yield dict(item, reported_kind=item["kind"], kind="unattributed")


def legacy_cohorts(row, reports):
    """Corroborate a whole legacy switch, never infer a PID from a rounded timestamp."""
    groups_found = []
    snapshots = {}
    for report in reports:
        groups = []
        for event in report["events"]:
            if "legacy_snapshot" not in event:
                continue
            # record() reads the wall clock for every line. Only join consecutive
            # seconds when elapsedRealtime confirms the same short write burst.
            if groups:
                first, previous = groups[-1][0], groups[-1][-1]
                delta = event["legacy_snapshot"] - first["legacy_snapshot"]
                untimed = "legacy_elapsed_ms" not in first and "legacy_elapsed_ms" not in event
                if (delta == 0 and untimed) or (
                    delta in (0, 1) and "legacy_elapsed_ms" in first and "legacy_elapsed_ms" in previous
                    and first["legacy_elapsed_ms"] <= previous["legacy_elapsed_ms"]
                    <= event.get("legacy_elapsed_ms", -1) <= first["legacy_elapsed_ms"] + 100
                ):
                    groups[-1].append(event)
                    continue
            groups.append([event])
        for group in groups:
            # StartupDiagnostics retains the newest three records, in ascending
            # order. A fourth, older VPN exit can share the same Unix second.
            # Only use this bound with a complete snapshot AND independently
            # confirmed exits. Never resolve a tie at the truncation boundary.
            truncated = False
            history = row.get("exit_history", ())
            if len(group) == 3 and all("legacy_elapsed_ms" in e for e in group):
                last = max(e["at"] for e in group)
                recent = sorted((r for r in history if int(r["at"]) <= last),
                                key=lambda r: r["at"], reverse=True)
                if (len(recent) > 3 and recent[3]["at"] < recent[2]["at"]
                        and group[0]["process"] == VPN
                        and group[0]["at"] < group[0]["legacy_snapshot"]
                        and [int(r["at"]) for r in reversed(recent[:3])] == [e["at"] for e in group]
                        and all(r["process"] == VPN and r["reason"] == 2 and r["status"] == 9
                                and any(e["source"] == "exit-info" and e["at"] == r["at"]
                                        and e.get("pid") == r["pid"] and e["process"] == VPN
                                        and e["kind"] == "expected_exit" and e.get("sender") == events.PACKAGE
                                        and e.get("signal") == 9 for e in row["events"])
                                for r in recent[3:] if int(r["at"]) >= group[0]["at"])):
                    history = recent[:3]
                    truncated = True
            pairs = []
            for remote in group:
                vpn = remote["process"] == VPN
                signal = remote.get("signal")
                # Include *all* matching OS records before requiring an expected
                # exit. A second possible lifetime must keep the group unresolved.
                possible = [
                    r for r in history
                    if int(r["at"]) == remote["at"] and (r["process"] == VPN) == vpn
                    and (r["reason"], r["status"]) == ((2, 9) if signal == 9 else (13, 0))
                ]
                if len(possible) != 1 or possible[0].get("importance") != remote["importance"]:
                    break
                record = possible[0]
                local = [e for e in row["events"] if e["source"] == "exit-info"
                         and e["at"] == record["at"] and e.get("pid") == record["pid"]
                         and e["process"] == record["process"]]
                if len(local) != 1 or local[0]["kind"] != "expected_exit":
                    break
                item = local[0]
                if signal == 9:
                    if (item.get("signal") != 9 or item.get("sender") != events.PACKAGE
                            or item["process"] not in (VPN, RUNTIME) or not item.get("sender_pid")):
                        break
                elif vpn or not item.get("isolated") or record.get("subreason") != 17:
                    break
                pairs.append(dict(local=item, panel=remote, report_id=report["id"]))
            else:
                if truncated and any(a["local"]["at"] > b["local"]["at"] for a, b in zip(pairs, pairs[1:])):
                    continue
                signals = [p["local"] for p in pairs if p["local"].get("signal") == 9]
                # A switch can stop the existing VPN, a short-lived second VPN
                # and finally the runtime. Only a complete, timed, ordered
                # snapshot can span the adjacent seconds in that case.
                ordered_switch = (
                    len(group) == 3 and all("legacy_elapsed_ms" in e for e in group)
                    and len({e["legacy_snapshot"] for e in group}) == 1
                    and [e["process"] for e in signals] == [VPN, VPN, RUNTIME]
                    and signals[0]["at"] < signals[1]["at"] < signals[2]["at"]
                    and int(signals[0]["at"]) + 1 == int(signals[1]["at"]) == int(signals[2]["at"])
                )
                if (sum(e["process"] == RUNTIME for e in signals) == 1
                        and any(e["process"] == VPN for e in signals)
                        and len({e["sender_pid"] for e in signals}) == 1
                        and len({p["local"]["pid"] for p in pairs}) == len(group)
                        and max(p["local"]["at"] for p in pairs)
                        - min(p["local"]["at"] for p in pairs) < (2 if ordered_switch else 1)):
                    groups_found.append(pairs)
                    for pair in pairs:
                        e = pair["local"]
                        source = pair["panel"]
                        snapshots.setdefault((e["pid"], e["at"]), set()).add(
                            (source["legacy_snapshot"], source.get("legacy_elapsed_ms"))
                        )
    # The same immutable snapshot can occur in many uploads. Two different
    # startups claiming a lifetime are not independent confirmations.
    matches = [
        pair for group in groups_found
        if all(len(snapshots[p["local"]["pid"], p["local"]["at"]]) == 1 for p in group)
        for pair in group
    ]
    # A shorter log tail can repeat just one line from an independently
    # proven snapshot. Do not equate conflicting rows or duplicates in a log.
    complete = {id(pair["panel"]) for pair in matches}
    original = list(matches)
    for report in reports:
        for event in report["events"]:
            if ("legacy_snapshot" not in event or id(event) in complete
                    or report["events"].count(event) != 1):
                continue
            copy = next((p for p in original if p["panel"] == event), None)
            if copy:
                matches.append(dict(copy, panel=event, report_id=report["id"]))
    return matches


def correlate(log, begin, end, offset, initial, final, history, gaps, faults=()):
    processes = lifetimes(log, begin, end, offset, initial, gaps)
    owners = {}
    reused = {}
    for record in history:
        candidates = [
            p
            for p in processes
            if not p.foreign and p.pid == record["pid"]
            and p.name == record["process"]
            and p.start <= record["at"] < p.reused
        ]
        # Android can retain the previous VPN name and UID in exit-info
        # after PID reuse. Require independent ActivityManager attribution.
        if (not candidates and record["process"] == VPN
                and (record["reason"], record.get("subreason"), record["status"]) == (13, 17, 0)):
            chain = [(old, new) for old in processes if old.pid == record["pid"]
                     and old.name == VPN and old.uid and old.uid != "0" and old.uid == record.get("uid")
                     and old.died is not None and old.died < old.reused
                     for new in processes if new.pid == old.pid and new.start == old.reused
                     and new.manager and new.manager == old.manager and not new.foreign
                     and events.WEBVIEW.fullmatch(new.name) and new.uid and new.uid not in ("0", old.uid)
                     and new.start < record["at"] < new.reused and new.webview_kills == [record["at"]]]
            if len(chain) == 1:
                old, new = chain[0]
                reused[new.pid, record["at"]] = old
                candidates = [new]
        if len(candidates) != 1:
            gaps.append("process_history_incomplete")
            continue
        process = candidates[0]
        process.exits.append(record)
        owners[record["pid"], record["at"]] = process

    survivors = {}
    for process in processes:
        if process.foreign:
            continue
        if process.uid is None and events.WEBVIEW.fullmatch(process.name):
            # Baseline ps also contains unrelated apps' renderers. Only the
            # package-scoped exit history can attribute their exits.
            if (
                process.exits or process.died is not None or process.signals or process.reused <= end
                or (final is not None and final.get(process.pid) != process.name)
            ):
                gaps.append("unattributed_webview_event")
            continue
        if (
            not process.exits
            and process.died is None
            and process.reused > end
            and not process.signals
        ):
            survivors[process.pid] = process.name
        elif len(process.exits) != 1:
            gaps.append("exit_history_incomplete")
        elif process.signals and (process.exits[0]["reason"], process.exits[0]["status"]) != (2, 9):
            gaps.append("signal_exit_mismatch")
    if final is not None:
        # ps also lists other apps' sandbox processes. Include only observed
        # Nelomai services, even when they are alive at the final marker.
        owned = {
            p.pid for p in processes
            if not p.foreign and p.uid is not None and events.WEBVIEW.fullmatch(p.name) and p.reused > end
        }
        if survivors != {k: v for k, v in final.items() if k in owned or events.APP.fullmatch(v)}:
            gaps.append("exit_history_incomplete")

    findings = [*owned_faults(faults, processes), *events.exit_findings(history)]
    for item in findings:
        old = reused.get((item.get("pid"), item.get("at"))) if item.get("source") == "exit-info" else None
        if item["kind"] == "unexplained_exit" and (old or events.WEBVIEW.fullmatch(item["process"])):
            process = owners.get((item["pid"], item["at"]))
            if not process or len(process.exits) != 1 or process.died is None:
                continue
            record = process.exits[0]
            if (
                process.uid and process.uid != "0"
                and (old.evidence() if old else record.get("uid") == process.uid)
                and (record["reason"], record.get("subreason"), record["status"]) == (13, 17, 0)
                and 0 <= process.died - item["at"] < SIGNAL_WINDOW
                and not process.signals
            ):
                item.update(kind="expected_exit", isolated=True, died_at=process.died)
                if old:
                    item.update(resolved_process=process.name, isolated_kill_at=process.webview_kills[0])
        if item["kind"] == "unexplained_exit" and item.get("signal") == 9:
            process = owners.get((item["pid"], item["at"]))
            proof = process.evidence() if process else None
            if proof:
                item.update(kind="expected_exit", **proof)
    return findings
