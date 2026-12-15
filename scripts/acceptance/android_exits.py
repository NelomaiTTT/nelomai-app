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
        if sender is self and recycled is not None and 0 <= at - recycled < 1:
            return dict(proof, recycled_at=recycled)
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
    for line in log.splitlines():
        match = events.LOG_LINE.match(line)
        if not match:
            continue
        stamp, pid, tid, tag, body = match.groups()
        when = events.log_time(stamp, begin, offset)
        if when is None or not begin <= when <= end:
            continue
        tag = tag.strip()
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
                    active[target] = Process(target, name, when, uid, foreign=owner == "other")
                    processes.append(active[target])
            elif old and old.name == name and old.died is None:
                old.died = when
            elif old or events.APP.fullmatch(name) or events.WEBVIEW.fullmatch(name):
                gaps.append("process_history_incomplete")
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


def correlate(log, begin, end, offset, initial, final, history, gaps, faults=()):
    processes = lifetimes(log, begin, end, offset, initial, gaps)
    owners = {}
    for record in history:
        candidates = [
            p
            for p in processes
            if not p.foreign and p.pid == record["pid"]
            and p.name == record["process"]
            and p.start <= record["at"] < p.reused
        ]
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
        if item["kind"] == "unexplained_exit" and events.WEBVIEW.fullmatch(item["process"]):
            process = owners.get((item["pid"], item["at"]))
            if not process or len(process.exits) != 1 or process.died is None:
                continue
            record = process.exits[0]
            if (
                process.uid and process.uid != "0" and record.get("uid") == process.uid
                and (record["reason"], record.get("subreason"), record["status"]) == (13, 17, 0)
                and 0 <= process.died - item["at"] < SIGNAL_WINDOW
                and not process.signals
            ):
                item.update(kind="expected_exit", isolated=True, died_at=process.died)
        if item["kind"] == "unexplained_exit" and item.get("signal") == 9:
            process = owners.get((item["pid"], item["at"]))
            proof = process.evidence() if process else None
            if proof:
                item.update(kind="expected_exit", **proof)
    return findings
