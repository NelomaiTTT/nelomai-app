"""Correlate a direct Endpoint Security signal with a pre-exec guardian."""

import math
import os
from collections import defaultdict

import events


def attach(row, records):
    starts = defaultdict(list)
    exits = defaultdict(list)
    trace = defaultdict(list)
    gaps = []
    for item in row.get("observed_starts", []):
        starts[item["pid"]].append(item)
    for item in row.get("observed_exits", []):
        exits[item["pid"]].append(item)
    begin, end_at = row["begin"], row["end"]
    first_checkpoint = last_checkpoint = last = None
    last_seq = -1
    launches, forked = set(), {}
    # launchd may already have adopted an owned renderer before the first
    # ps snapshot. Replay its earlier launch and retire ownership on PID reuse.
    live = set()
    baseline = {int(pid) for pid in row.get("processes_before", {})}
    renderers = {}
    row.pop("es_webkit_before", None)
    owned_exits = set()
    for item in records:
        stamp = events.instant(item["time"])
        if type(stamp) not in (int, float) or not math.isfinite(stamp):
            raise ValueError("invalid ES timestamp")
        if stamp >= begin and baseline is not None:
            # Preserve WebKit ownership across launchd adoption even when the
            # renderer neither starts nor exits during this interval.
            # A parent in the baseline can predate the trace. Do not
            # inherit its PID across a recorded exec, exit or reuse.
            older = {pid for pid in baseline if not any(
                event["kind"] in ("fork", "exec", "exit") for event in trace.get(pid, ())
            )}
            for pid, image in renderers.items():
                if image.get("parent_pid") in older or image.get("responsible_pid") in older:
                    live.add(pid)
            row["es_webkit_before"] = {
                str(pid): image["process"] for pid, image in renderers.items() if pid in live
            }
            live.update(baseline)
            baseline = None
        if "checkpoint" in item:
            if type(item.get("gap")) is not bool or type(item["checkpoint"]) is not int:
                raise ValueError("invalid ES checkpoint")
            if item["gap"]:
                # A gap is reported on the next retained event. Missing
                # records could belong anywhere since the previous one.
                previous = last if last is not None else -math.inf
                gaps.append((min(previous, stamp), max(previous, stamp)))
            seq = item["checkpoint"]
            if first_checkpoint is None:
                first_checkpoint = stamp
            last_checkpoint = stamp
        else:
            seq = item["seq"]
            if (type(item["pid"]) is not int or item["pid"] <= 0 or not item["process"]
                    or not isinstance(item["process"], str) or item["kind"] not in ("fork", "exec", "signal", "exit")):
                raise ValueError("invalid ES record")
            trace[item["pid"]].append(item)
            if stamp <= end_at:
                pid, name = item["pid"], item["process"]
                key = (pid, name, stamp)
                # target_app selects image names, including other apps' WebKit.
                # Pin ownership at launch so it survives the parent's exit.
                product = events.PROC.fullmatch(name) or events.TUNNEL_CHILD.fullmatch(name)
                renderer = events.WEBKIT.fullmatch(name)
                attributed = renderer and (item.get("parent_pid") in live or item.get("responsible_pid") in live)
                if item["kind"] in ("fork", "exec"):
                    # An exec replaces the fork image, including a helper
                    # executing a utility outside the application inventory.
                    if item["kind"] == "exec" and pid in forked:
                        launches.discard(forked.pop(pid))
                    if renderer and item.get("target_app", True):
                        renderers[pid] = item
                    else:
                        renderers.pop(pid, None)
                    if item.get("target_app", True) and (product or attributed):
                        live.add(pid)
                        if stamp >= begin:
                            launches.add(key)
                            if item["kind"] == "fork":
                                forked[pid] = key
                    else:
                        live.discard(pid)
                elif item["kind"] == "exit":
                    forked.pop(pid, None)
                    status = item["stat"]
                    if type(status) is not int or status < 0:
                        raise ValueError("invalid wait status")
                    exit_key = (*key, os.waitstatus_to_exitcode(status))
                    if stamp >= begin and item.get("target_app", True):
                        if product or (renderer and (pid in live or (pid not in renderers and attributed))):
                            owned_exits.add(exit_key)
                    live.discard(pid)
                    renderers.pop(pid, None)
        # The filtered stream omits unrelated processes. A checkpoint and
        # its corresponding process event may share a sequence number.
        if type(seq) is not int or seq < 0 or seq < last_seq:
            raise ValueError("invalid ES sequence")
        last_seq = seq
        last = stamp
    errors = []
    if first_checkpoint is None or first_checkpoint > begin or last_checkpoint < end_at:
        errors.append("macos_signal_trace_truncated")
    if any(lo <= end_at and hi >= begin for lo, hi in gaps):
        errors.append("macos_signal_trace_gap")
    # Match both directions. An owned WebKit renderer can still be live
    # under launchd and absent from the ordinary process inventory at end.
    expected_starts = {(s["pid"], s["process"], s["at"]) for s in row.get("observed_starts", [])}
    expected_exits = {(e["pid"], e["process"], e["at"], e["exit_code"]) for e in row.get("observed_exits", [])}
    if expected_starts != launches or expected_exits != owned_exits:
        errors.append("macos_signal_history_mismatch")
    for pid, ends in exits.items():
        if len(ends) != 1 or len(starts[pid]) != 1:
            continue
        end, start = ends[0], starts[pid][0]
        if (end.get("termination") is not None or end.get("exit_code") != -9
                or not events.TUNNEL_CHILD.fullmatch(end["process"])):
            continue
        # Require the full sequence. Reject PID reuse and competing signals.
        leader = trace[pid]
        if [r["kind"] for r in leader] != ["fork", "exec", "signal", "exit"]:
            continue
        fork, image, signal, death = leader
        sender = signal["sender_pid"]
        if len(starts[sender]) != 1 or len(exits.get(sender, ())) != 1:
            continue
        child = trace[sender]
        if [r["kind"] for r in child] != ["fork", "exit"]:
            continue
        guardian, gone = child
        sequence = (fork, guardian, image, signal, death, gone)
        stamps = [events.instant(r["time"]) for r in sequence]
        if any(type(r.get(key)) is not int for r in sequence
               for key in ("seq", "pid", "parent_pid", "sender_pid", "group")):
            continue
        # A group signal precedes both exits, without ordering them.
        edges = ((0, 1), (1, 2), (2, 3), (3, 4), (3, 5))
        if death["seq"] == gone["seq"] or not all(
            sequence[i]["seq"] < sequence[j]["seq"] and stamps[i] <= stamps[j]
            for i, j in edges
        ):
            continue
        last_exit = max(stamps[4], stamps[5])
        if any(lo <= last_exit and hi >= stamps[0] for lo, hi in gaps):
            continue
        owner = start["parent_pid"]
        if not (
            row["begin"] <= stamps[0] and last_exit <= row["end"]
            and fork["parent_pid"] == fork["sender_pid"] == image["parent_pid"] == owner
            and signal["parent_pid"] == death["parent_pid"] == owner
            and signal.get("signal_group") in (None, pid)
            and all(r.get("target_app", True) is True for r in sequence)
            and guardian["parent_pid"] == guardian["sender_pid"] == image["sender_pid"] == pid
            and fork["process"] == guardian["process"] == gone["process"] == "nelomai-unix-service"
            and image["process"] == signal["process"] == death["process"] == start["process"] == end["process"]
            and all(r["group"] == pid for r in sequence[1:])
            and death["stat"] == gone["stat"] == signal["signal"] == 9
            and exits[sender][0].get("exit_code") == -9
            and starts[sender][0].get("process") == exits[sender][0].get("process") == guardian["process"]
            and stamps[1] == starts[sender][0]["at"] and stamps[2] == start["at"]
            and stamps[4] == end["at"] and stamps[5] == exits[sender][0]["at"]
        ):
            continue
        end["termination"] = dict(source="es_guardian", sender_pid=sender, target_pid=pid,
                                  at=stamps[3], leader_at=stamps[0], group=pid, signal=9)
    return errors


def confirmed(start, end, history, process_at):
    proof = end["termination"]
    sender = proof["sender_pid"]
    at = proof["at"]
    fork = proof.get("leader_at")
    owner = start.get("parent_pid")
    pid = end["pid"]
    if not (
        type(owner) is int and owner > 1 and len({owner, sender, pid}) == 3
        and type(fork) in (float, int) and events.TUNNEL_CHILD.fullmatch(start["process"])
        and proof.get("target_pid") == proof.get("group") == pid
        and proof.get("signal") == 9 and end["exit_code"] == -9 and end.get("wait_status", 9) == 9
        and process_at(history, pid, at) is start
    ):
        return False
    parent = process_at(history, owner, fork)
    guardian = process_at(history, sender, at)
    return bool(
        parent and guardian and parent["process"] == guardian["process"] == "nelomai-unix-service"
        and guardian.get("role") == "guardian" and guardian.get("parent_pid") == pid
        and fork <= guardian["at"] <= start["at"]
        and process_at(history, owner, start["at"]) is parent
    )
