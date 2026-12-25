"""Correlate a direct Endpoint Security signal with a pre-exec guardian."""

import bisect
import math
import os
from collections import defaultdict

import events


def attach(row, records, kills=(), actions=()):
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
    if not errors:
        # eslogger can publish an exec immediately after an already delivered
        # signal. Only normalize that adjacent inversion for a proven runtime
        # engine when independent event timestamps establish strict ordering.
        for lifetime in trace.values():
            if [r["kind"] for r in lifetime] != ["fork", "signal", "exec", "exit"]:
                continue
            fork, signal, image, death = lifetime
            if (events.TUNNEL_CHILD.fullmatch(image["process"])
                    and signal["seq"] + 1 == image["seq"]
                    and signal["process"] == image["process"] == death["process"]
                    and events.instant(fork["time"]) < events.instant(image["time"])
                    < events.instant(signal["time"]) <= events.instant(death["time"])):
                lifetime[1:3] = [image, signal]
        attach_groups(trace, starts, exits, kills, actions)
        # A service or WebKit process may have started before the first
        # snapshot. Only import a covered ES exec with no intervening reuse.
        origins = dict(starts)
        initial = {**row.get("processes_before", {}), **row.get("es_webkit_before", {})}
        for key, name in initial.items():
            pid = int(key)
            pre = [e for e in trace[pid] if e["kind"] in ("fork", "exec", "exit")]
            if starts.get(pid) or not pre or [e["kind"] for e in pre] not in (
                ["exec", "exit"], ["fork", "exec", "exit"]
            ):
                continue
            image = pre[-2]
            at = events.instant(image["time"])
            if (first_checkpoint <= at < begin <= events.instant(pre[-1]["time"])
                    and image.get("target_app") is True and image["process"] == name
                    and not any(lo <= begin and hi >= at for lo, hi in gaps)):
                origins[pid] = [dict(image, at=at)]
        attach_shutdowns(row, trace, origins, exits, actions)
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
            (sequence[i]["seq"] < sequence[j]["seq"]
             or (i == 2 and j == 3 and image["seq"] == signal["seq"] + 1
                 and stamps[2] < stamps[3] and not errors))
            and stamps[i] <= stamps[j]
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


def group_calls(records):
    """Match successful Darwin kill(0, SIGKILL) calls, not individual PID kills."""
    calls = defaultdict(list)
    for record in records:
        pid = record["pid"]
        if type(pid) is not int or pid <= 1 or not record["walltime"].endswith("UTC"):
            raise ValueError("invalid kernel trace")
        calls[pid].append(record)
    for pid, pair in calls.items():
        if len(pair) != 2:
            continue
        enter, leave = pair
        if not (enter["debugid"] == 0x040C0095 and leave["debugid"] == 0x040C0096
                and enter["threadid"] == leave["threadid"] and int(enter["threadid"]) > 0
                and enter["args"] == ["0", "9"] and leave["args"] == ["0", "0"]):
            continue
        start, end = (events.instant(e["walltime"][:-3] + "Z") for e in pair)
        if start is not None and end is not None and start <= end:
            yield pid, start, end


def clock_anchors(trace, records):
    """Bound ktrace minus ES clock offset using independently paired group signals."""
    signals = defaultdict(list)
    for lifetime in trace.values():
        for event in lifetime:
            if (event["kind"] == "signal" and event.get("signal") == 9
                    and event.get("process") == "nelomai-unix-service" and event.get("target_app")
                    and event.get("group", 0) > 1):
                signals[event["sender_pid"], event["group"]].append(events.instant(event["time"]))
    calls = defaultdict(list)
    anchors = []
    for r in records:
        if r["debugid"] not in (0x040C0095, 0x040C0096):
            continue
        key = r["pid"], r["threadid"]
        if r["debugid"] == 0x040C0095:
            calls[key].append(r)
            continue
        if not calls[key]:
            continue
        first = calls[key].pop()
        if (r["args"] != ["0", "0"] or len(first["args"]) != 2 or first["args"][1] != "9"
                or not first["args"][0].isdigit()):
            continue
        group = (1 << 32) - int(first["args"][0])
        times = signals.get((r["pid"], group), ())
        if len(times) != 1:
            continue
        stamp = times[0]
        a, b = [events.instant(x["walltime"][:-3]+"Z") for x in (first, r)]
        if a <= b <= a+.005 and abs(a-stamp) < .5:
            anchors.append((stamp, a-stamp, b-stamp))
    return sorted(anchors)


MAX_DRIFT = .0001  # 100 ppm
ES_DELIVERY_LAG = .00025


def drift_bounds(anchors, i, death, side=4):
    """Bound a local linear drift using independent syscall intervals."""
    if i < side or i + side > len(anchors):
        return None
    samples = anchors[i-side:i+side]
    # For an idle guest require double precision from the fit across
    # all eight independent calls. Never extrapolate from just one burst.
    near = min(death-anchors[i-1][0], anchors[i][0]-death)
    extended = side == 4 and (near > 2 or any(high-low > .00015 for _, low, high in samples))
    if (not anchors[i-1][0] < death < anchors[i][0]
            or near > (5 if extended else 2)
            or samples[-1][0]-samples[0][0] > 60
            or any(not 0 <= high-low <= (.0002 if extended else .00015) for _, low, high in samples)
            or sum(high-low > .0001 for _, low, high in samples) > (1 if side == 4 else 0)):
        return None
    raw = project_offsets(samples, death)
    if raw is None or raw[1]-raw[0] > (.00005 if extended else .0001):
        return None
    return raw


def project_offsets(samples, death):
    # Every pair must admit the same rate within +/-100 ppm.
    slow, fast = -MAX_DRIFT, MAX_DRIFT
    for n, (t, low, high) in enumerate(samples):
        for other, left, right in samples[n+1:]:
            if other <= t:
                return None
            slow = max(slow, (left-high)/(other-t))
            fast = min(fast, (right-low)/(other-t))
    if slow > fast:
        return None
    lo = max(low + min((death-t)*slow, (death-t)*fast) for t, low, _ in samples)
    hi = min(high + max((death-t)*slow, (death-t)*fast) for t, _, high in samples)
    return (lo, hi) if lo <= hi else None


def local_bounds(anchors, death, i):
    # Wall clocks can drift during a VM run. Require independent samples on
    # BOTH sides, and retain the original wall time for the audit trail.
    if not i or i == len(anchors):
        return None
    side = 1
    left, right = anchors[i-1:i+1]
    lo, hi = min(left[1], right[1]), max(left[2], right[2])
    if death-left[0] > 30 or right[0]-death > 30 or hi-lo > .002:
        # A descheduled syscall gives a wide interval, not a clock jump.
        # Use corroborating calls on BOTH sides only for a tight local burst.
        # Require a nearby pair, a bounded opposite pair and consistent drift.
        if i < 2 or i+2 > len(anchors):
            return None
        # A long idle interval can separate two bursts. Require both
        # bursts to support a common drift, including the gap to death.
        side = 2
        near = min(death-left[0], right[0]-death)
        local = 0 if death-left[0] < right[0]-death else 1
        bounds = []
        spans = []
        for first, last in (anchors[i-2:i], anchors[i:i+2]):
            low, high = max(first[1], last[1]), min(first[2], last[2])
            if first[0] >= last[0] or low > high:
                return None
            spans.append(last[0] - first[0])
            bounds.append((low, high))
        lo, hi = min(v[0] for v in bounds), max(v[1] for v in bounds)
        if near > .25 or max(spans) > .25 or right[0]-left[0] > 31 or hi-lo > .002:
            if not (near <= .125 and spans[local] <= 2 and spans[1-local] <= .25
                    and death-anchors[i-2][0] <= 32 and anchors[i+1][0]-death <= 32
                    and hi-lo <= .0005
                    and all(0 <= high-low <= .0001 for _, low, high in anchors[i-2:i+2])):
                return None
            projected = drift_bounds(anchors, i, death, side=2)
            if projected is None:
                return None
            # Keep the entire local uncertainty even if interpolation alone
            # would suggest a tighter interval.
            lo = min(bounds[local][0], projected[0])
            hi = max(bounds[local][1], projected[1])
    return (lo, hi), side


def group_time(anchors, death, call, returned, signal):
    i = bisect.bisect_left(anchors, (death,))
    # Around a long handoff the far clock can differ enough to invert
    # submillisecond ordering. Prefer a verified fit to all eight calls.
    dense = drift_bounds(anchors, i, death) if (
        0 < i < len(anchors) and anchors[i][0] - anchors[i-1][0] > 2
    ) else None
    local = local_bounds(anchors, death, i)
    if dense is None and local is None and signal is not None and 2 <= i <= len(anchors)-2:
        # A long idle period can separate two short bursts. Only an independently
        # observed delivery from this guardian to its leader permits this fit.
        # Keep all four syscall intervals, including a descheduled nearest call.
        samples = anchors[i-2:i+2]
        left, right = samples[1:3]
        if (left[0] < death < right[0] and min(death-left[0], right[0]-death) <= .125
                and samples[-1][0]-samples[0][0] <= 60
                and max(left[0]-samples[0][0], samples[-1][0]-right[0]) <= 2
                and all(0 <= high-low <= .0002 for _, low, high in samples)
                and sum(high-low > .0001 for _, low, high in samples) <= 1
                and max(s[2] for s in samples)-min(s[1] for s in samples) <= .0005):
            fit = project_offsets(samples, death)
            if fit is not None and fit[1]-fit[0] <= .0001:
                local = fit, 2
    if dense is not None:
        bounds, side = dense, 4
    elif local is not None:
        bounds, side = local
    else:
        bounds = drift_bounds(anchors, i, death)
        if bounds is None:
            return call, returned
        side = 4
    # Keep the precision gates on raw syscall intervals. An anchor's ES
    # timestamp can itself lag the return. Allow independent delays before
    # fitting the clock rate, including possible drift during each delay.
    samples = [(t, low, high + ES_DELIVERY_LAG*(1+MAX_DRIFT))
               for t, low, high in anchors[i-side:i+side]]
    projected = project_offsets(samples, death)
    if projected is None:
        return None
    # For a linear clock the offset also lies between the two enclosing
    # samples. Keep any wider uncertainty carried by the original gate.
    left, right = samples[side-1:side+1]
    lo = min(bounds[0], max(projected[0], min(left[1], right[1])))
    hi = max(bounds[1], min(projected[1], max(left[2], right[2])))
    if signal is not None:
        # ES can timestamp the delivery just after the ktrace return.
        # Project the two ends of the delivery window to the anchor epoch.
        lo = max(lo, call-signal-abs(death-signal)*MAX_DRIFT)
        first = signal-ES_DELIVERY_LAG
        hi = min(hi, returned-first+abs(death-first)*MAX_DRIFT)
        # The outer uncertainty is for ordering only. Require a common
        # drift that fits the delivery and every calibration syscall.
        if lo > hi:
            return None
        if samples[side][0] == death:
            t, low, high = samples[side]
            samples[side] = (t, max(low, lo), min(high, hi))
        else:
            samples.insert(side, (death, lo, hi))
        if project_offsets(samples, death) is None:
            return None
    if lo > hi or returned-death > lo:
        return None
    # Invert ktrace(t) = death + offset_at_death + (t-death)*(1+rate).
    # Both endpoints precede death. A slower clock gives the earliest call,
    # a faster one the latest return, including drift during the syscall.
    earliest = death + (call-death-hi)/(1-MAX_DRIFT)
    latest = death + (returned-death-lo)/(1+MAX_DRIFT)
    if death-earliest >= 1:
        return None
    return earliest, latest


def injected_term(actions, leader, guardian, image, signal, death, call):
    """Match the guest's fault injector independently of the group kill."""
    matches = [a for a in actions if a.get("kind") == "engine_term"
               and a.get("owner_pid") == leader]
    if len(matches) != 1:
        return False
    action = matches[0]
    sender = action.get("sender_pid")
    begin, end = action.get("requested_at"), action.get("completed_at")
    sent = events.instant(signal["time"])
    return (
        type(sender) is int and sender > 1 and sender not in (leader, guardian, image["parent_pid"])
        and type(action["owner_pid"]) is int and signal["sender_pid"] == sender
        and signal["signal"] == 15 and signal["process"] == image["process"]
        and events.TUNNEL_CHILD.fullmatch(image["process"]) is not None
        and image["seq"] < signal["seq"] < death["seq"] and death["stat"] == 0
        and type(begin) in (float, int) and type(end) in (float, int)
        and events.instant(image["time"]) <= begin <= sent <= end <= begin + .25
        and sent <= events.instant(death["time"]) <= min(sent + .25, call)
    )


def attach_groups(trace, starts, exits, records, actions=()):
    records = list(records)
    anchors = clock_anchors(trace, records)
    for pid, call, returned in group_calls(records):
        if len(starts[pid]) != 1 or len(exits[pid]) != 1:
            continue
        start, end = starts[pid][0], exits[pid][0]
        if (start.get("role") != "guardian" or end.get("termination") is not None
                or [e["kind"] for e in trace[pid]] != ["fork", "exit"]):
            continue
        child, gone = trace[pid]
        leader = child["parent_pid"]
        # kill(pid, 0) probes existence and delivers no signal.
        tree = [e for e in trace[leader] if e["kind"] != "signal" or e.get("signal") != 0]
        if [e["kind"] for e in tree] not in (
            ["fork", "exec", "exit"], ["fork", "exec", "signal", "exit"]
        ):
            continue
        fork, image, death = tree[0], tree[1], tree[-1]
        raw_call = call
        delivery = (events.instant(tree[2]["time"])
                    if len(tree) == 4 and tree[2]["sender_pid"] == pid else None)
        corrected = group_time(anchors, end["at"], call, returned, delivery)
        if corrected is None:
            continue
        call, returned = corrected
        owner = fork["parent_pid"]
        service = "nelomai-unix-service"
        if not (fork["sender_pid"] == owner and len({owner, leader, pid}) == 3
                and start["parent_pid"] == child["sender_pid"] == image["sender_pid"] == leader
                and image["parent_pid"] == owner
                and all(e.get("target_app") is True for e in (*tree, child, gone))
                and all(e["group"] == leader for e in (*tree[1:], child, gone))
                and fork["process"] == child["process"] == gone["process"] == service
                and (image["process"] == service or events.TUNNEL_CHILD.fullmatch(image["process"]))
                and death["process"] == image["process"] and gone["stat"] == 9
                and fork["seq"] < child["seq"] < image["seq"] < min(death["seq"], gone["seq"])
                and events.instant(fork["time"]) <= events.instant(child["time"]) == start["at"]
                and start["at"] <= events.instant(image["time"]) <= call <= returned
                and returned <= events.instant(gone["time"]) == end["at"] and end["at"] - call < 1):
            continue
        # A leader already exiting normally may still receive the group
        # signal before ES publishes its exit. Require the exact sender.
        # EOF can wake the guardian before ES timestamps a normal exit.
        # Require the leader to retire before the guardian, with no competing
        # signal and a successful, independently recorded group kill.
        if (len(tree) == 3 and death["stat"] == 0 and death["seq"] < gone["seq"]
                and events.instant(death["time"]) <= min(call + .005, end["at"])):
            pass
        elif len(tree) == 4 and tree[2]["signal"] == 15:
            if not (death["seq"] < gone["seq"] and
                    injected_term(actions, leader, pid, image, tree[2], death, call)):
                continue
        elif len(tree) == 4:
            signal = tree[2]
            if not (death["stat"] in (0, 9) and signal["sender_pid"] == pid
                    and signal["signal"] == 9 and signal["group"] == leader
                    # ES can timestamp delivery just after the ktrace return.
                    # Never cross either exit or accept a different group/sender.
                    and call <= events.instant(signal["time"]) <= min(
                        returned + ES_DELIVERY_LAG, events.instant(death["time"]), end["at"]
                    )):
                continue
        else:
            continue
        end["termination"] = dict(source="ktrace_group", sender_pid=pid, at=call, raw_at=raw_call,
                                  owner_pid=owner, leader_pid=leader, leader_at=events.instant(fork["time"]),
                                  signal=9, group=leader, signal_group=leader)


def attach_shutdowns(row, trace, starts, exits, actions):
    """Use only the driver action as intent. Resolve identities and signals from ES."""
    def unique(table, pid):
        rows = table.get(pid, ())
        return rows[0] if len(rows) == 1 else {}

    def verified_exec(pid, start):
        images = [e for e in trace[pid] if e["kind"] == "exec"]
        return (len(images) == 1 and images[0].get("target_app") is True
                and images[0]["process"] == start["process"]
                and images[0]["parent_pid"] == start["parent_pid"]
                and (not events.WEBKIT.fullmatch(start["process"])
                     or images[0].get("responsible_pid") == start.get("responsible_pid"))
                and events.instant(images[0]["time"]) == start["at"])

    def intermediate_network_owner(first, end, retired, successor):
        # One complete controller can run between the original and final
        # controllers. Require a clean runtime exit and its own XPC teardown.
        if (first["process"] != "com.apple.WebKit.Networking"
                or first.get("parent_pid") != 1 or end.get("exit_code") != -9):
            return None
        middle = first.get("responsible_pid")
        if type(middle) is not int or middle <= 1:
            return None
        opened, closed = unique(starts, middle), unique(exits, middle)
        if not (opened.get("process") == closed.get("process") == "nelomai-app"
                and opened.get("parent_pid") == 1 and verified_exec(middle, opened)
                and closed.get("exit_code") == 0
                and retired["at"] < opened["at"] < first["at"] < end["at"]
                <= closed["at"] < successor["at"] and closed["at"] - end["at"] < 1):
            return None
        controllers = [s for rows in starts.values() for s in rows
                       if s["process"] == "nelomai-app" and retired["at"] < s["at"] < successor["at"]]
        if controllers != [opened]:
            return None
        clients = [pid for pid, rows in starts.items() for s in rows
                   if s.get("parent_pid") == middle and s["process"] == "Nelomai"]
        if len(clients) != 1:
            return None
        client, = clients
        child, done = unique(starts, client), unique(exits, client)
        if not (child and verified_exec(client, child) and done.get("process") == "Nelomai"
                and done.get("exit_code") == 0 and opened["at"] <= child["at"] <= first["at"]
                and first["at"] <= done["at"] <= end["at"] < done["at"] + 1):
            return None
        links = [m for m in row.get("webkit_xpc", []) if m.get("pid") == end["pid"]
                 and m.get("client") == client and m.get("process") == first["process"]]
        if len(links) != 1 or not done["at"] <= links[0]["at"] <= end["at"]:
            return None
        return middle, done["at"]

    notices = row.get("webkit_xpc", [])

    def marker(pid, kind, low, high, client=None):
        hits = [e for e in notices if e["pid"] == pid and e.get("marker") == kind
                and e["client"] == client and low <= e["at"] <= high]
        return hits[0]["at"] if len(hits) == 1 else None

    def guest_quit_start(owner, retired, before):
        # Older drivers dated the confirmation screenshot on the host.
        # Only recover a misordered receipt from the guest AppKit action
        # and clean exit of its own controller, never from the signal itself.
        if (row.get("installation") != "upgrade" or not retired
                or not retired["at"] < before <= retired["at"] + 1):
            return None
        runtimes = [s for rows in starts.values() for s in rows
                    if s.get("parent_pid") == owner and s["process"] == "Nelomai"]
        if len(runtimes) != 1:
            return None
        child = runtimes[0]
        if not verified_exec(child["pid"], child):
            return None
        menu = marker(child["pid"], "menu", max(row["begin"], child["at"], before-5), retired["at"])
        handler = marker(owner, "exit_handler", retired["at"]-1, retired["at"])
        gone = unique(exits, child["pid"])
        if (menu is None or handler is None or not gone
                or not menu <= gone["at"] <= handler <= retired["at"]):
            return None
        return menu

    def switched_webcontent(pid, first, end, owner, before, retired, after):
        # launchd can publish the client's ES exit *after* its renderer.
        # Require two sources for the exact XPC pair, a clean client,
        # and independent teardown of the client's Networking connection.
        if (first["process"] != "com.apple.WebKit.WebContent" or first.get("responsible_pid") != owner
                or first.get("parent_pid") != 1 or end["exit_code"] != 1 or not verified_exec(pid, first)):
            return
        lifetime = [e for e in trace[pid] if e["kind"] != "signal" or e["signal"]]
        renderer = [e for e in notices if e["pid"] == pid and e["process"] == first["process"]]
        links = [e for e in renderer if "launchd" in e]
        if (len(links) != 1 or links[0].get("launchd") != [0, 0, 256]
                or [e["kind"] for e in lifetime] != ["exec", "exit"]
                or not all(e.get("target_app") is True for e in lifetime)
                or lifetime[0].get("responsible_pid") != owner or lifetime[1]["stat"] != 256
                or events.instant(lifetime[1]["time"]) != end["at"]):
            return
        client = links[0]["client"]
        if any(e["client"] not in (client, None) for e in renderer):
            return
        runtime, done = unique(starts, client), unique(exits, client)
        if not (runtime.get("parent_pid") == owner and runtime.get("process") == done.get("process") == "Nelomai"
                and verified_exec(client, runtime) and done.get("exit_code") == 0
                and runtime["at"] <= first["at"] <= before
                and end["at"] <= done["at"] <= min(end["at"] + .05, retired["at"])
                and end["at"] <= links[0]["at"] <= min(after, end["at"] + 1)):
            return
        exited = marker(client, "exit_handler", max(before, end["at"]-1), end["at"])
        inactive = marker(client, "inactive", max(before, end["at"]-1), end["at"])
        reports = [e for e in notices if e["pid"] == pid and e.get("marker") == "web_exit"]
        if exited is None or inactive is None or not exited <= inactive or len(reports) != 1:
            return
        reported, ran_ms = reports[0]["at"], reports[0].get("ran_ms")
        # launchd starts its service timer separately from ES exec.
        # A conflicting lifetime invalidates the apparent PID pair.
        if not (reports[0]["client"] == client and end["at"] <= reported <= links[0]["at"]
                and type(ran_ms) is int and ran_ms > 0
                and runtime["at"] <= reported - ran_ms / 1000
                and abs(reported - ran_ms / 1000 - first["at"]) <= 1):
            return
        network = [e for e in notices if e["client"] == client and e["process"] == "com.apple.WebKit.Networking"
                   and inactive <= e["at"] <= end["at"]]
        if len(network) != 1:
            return
        sibling = network[0]["pid"]
        opened, closed = unique(starts, sibling), unique(exits, sibling)
        if not opened or not closed or any(
            e["client"] not in (client, None) for e in notices
            if e["pid"] == sibling and e["process"] == network[0]["process"]
            and opened["at"] <= e["at"] <= closed["at"]
        ):
            return
        if (opened.get("responsible_pid") == owner and opened.get("parent_pid") == 1
                and opened.get("process") == closed.get("process") == network[0]["process"]
                and verified_exec(sibling, opened) and closed.get("exit_code") == 0
                and runtime["at"] <= opened["at"] <= before and end["at"] <= closed["at"] <= retired["at"]):
            end["termination"] = dict(source="webkit_switch", sender_pid=client, target_pid=pid,
                                      owner_pid=owner, at=inactive, reported_at=reported)

    web_exits = []
    replacements = []
    for action in actions:
        if action.get("kind") == "engine_term":
            continue
        kind, owner = action["kind"], action["owner_pid"]
        before, after = action["requested_at"], action["completed_at"]
        if not (type(owner) is int and owner > 1 and type(before) in (float, int)
                and type(after) in (float, int) and row["begin"] <= before < after <= row["end"]
                and after - before <= (90 if kind == "replace_service" else 60)):
            continue
        service = kind == "replace_service"
        app = "nelomai-unix-service" if service else "nelomai-app"
        origin, retired = unique(starts, owner), unique(exits, owner)
        if kind == "quit" and retired and before > retired["at"]:
            guest = guest_quit_start(owner, retired, before)
            if guest is None or after - guest > 60:
                continue
            before = guest
        if not (origin.get("process") == app == retired.get("process") and verified_exec(owner, origin)
                and origin["at"] <= before <= retired["at"] <= after
                and retired.get("exit_code") == (-15 if service else 0)):
            continue
        if kind in ("switch", "replace_service"):
            new = action["successor_pid"]
            successor = unique(starts, new)
            if not (type(new) is int and new > 1 and new != owner and successor.get("process") == app
                    and successor.get("parent_pid") == 1 and verified_exec(new, successor)
                    and retired["at"] <= successor["at"] <= after):
                continue
            if service:
                if row.get("installation") != "upgrade" or origin.get("parent_pid") != 1:
                    continue
                # A slow installer may include a subsequent UI readiness
                # wait. Only a unique immediate launchd replacement qualifies.
                if after - before > 60 and (
                    successor["at"] - retired["at"] > .25
                    or [s for rows in starts.values() for s in rows if s["process"] == app
                        and s.get("parent_pid") == 1 and before <= s["at"] <= after] != [successor]
                ):
                    continue
            elif (action.get("phase") != "complete"
                  or (action.get("from"), action.get("to")) not in (("latest", "stable"), ("stable", "latest"))):
                continue
        elif kind != "quit":
            continue
        # A quit can terminate the runtime and then its launchd-owned
        # networking process. Resolve the direct child first regardless of
        # receipt order. Never infer a renderer exit from proximity alone.
        def networking(pid):
            return unique(starts, pid).get("process") == "com.apple.WebKit.Networking"

        runtime_exit = None
        runtime_signal = None
        for pid in sorted(exits, key=lambda p: unique(starts, p).get("process") != "Nelomai"):
            items = exits[pid]
            first = unique(starts, pid)
            if len(items) != 1 or not first or items[0].get("termination") is not None:
                continue
            end = items[0]
            controller, earliest = owner, before
            if not (first["at"] <= before <= end["at"] <= retired["at"]
                    and retired["at"] - end["at"] < 1):
                hop = intermediate_network_owner(first, end, retired, successor) if kind == "switch" else None
                if hop is None:
                    continue
                controller, earliest = hop
            if kind == "switch" and controller == owner and end["exit_code"] == 1:
                switched_webcontent(pid, first, end, owner, before, retired, after)
                continue
            if (runtime_signal and first["process"] in ("com.apple.WebKit.GPU", "com.apple.WebKit.WebContent")
                    and first.get("responsible_pid") == owner and first.get("parent_pid") == 1
                    and end["exit_code"] == 1 and verified_exec(pid, first)):
                # Exit 1 is not a SIGKILL. Require the renderer's own XPC
                # shutdown message naming the runtime killed by this quit.
                client, sent = runtime_signal
                messages = sorted((m for m in row.get("webkit_xpc", [])
                                   if "launchd" not in m and m["pid"] == pid and m["process"] == first["process"]
                                   and sent <= m["at"] <= end["at"]), key=lambda m: m["at"])
                lifetime = [e for e in trace[pid] if e["kind"] != "signal" or e["signal"]]
                # GPU and WebContent may return 1 before the killed client's ES exit
                # is delivered. Require the exact client-service link from
                # RunningBoard and a normal wait status from both sources.
                links = [m for m in row.get("webkit_xpc", [])
                         if "launchd" in m and m["pid"] == pid and m["process"] == first["process"]]
                if (kind == "quit" and row.get("installation") == "upgrade"
                        and len(links) == 1 and links[0]["client"] == client
                        and links[0]["launchd"] == [0, 0, 256]
                        and sent <= end["at"] < sent + 1
                        and end["at"] - .001 <= links[0]["at"] <= min(after, end["at"] + 1)
                        and unique(starts, client)["at"] <= first["at"]
                        and [m["client"] for m in messages] == [client, None]
                        and [e["kind"] for e in lifetime] == ["exec", "exit"]
                        and all(e.get("target_app") is True for e in lifetime)
                        and lifetime[0].get("responsible_pid") == owner
                        and lifetime[1]["stat"] == 256 and events.instant(lifetime[1]["time"]) == end["at"]):
                    web_exits.append((end, owner, client, sent, after, links[0]["at"]))
                if ([m["client"] for m in messages] == [client, None]
                        and messages[0]["at"] <= messages[1]["at"] <= runtime_exit <= end["at"]
                        and [e["kind"] for e in lifetime] == ["exec", "signal", "exit"]
                        and lifetime[0].get("responsible_pid") == owner
                        and lifetime[1]["sender_pid"] == 1 and lifetime[1]["signal"] == 9
                        and runtime_exit <= events.instant(lifetime[1]["time"]) <= end["at"]
                        and lifetime[2]["stat"] == 256 and end["at"] - sent < 1):
                    end["termination"] = dict(source="webkit_xpc", sender_pid=client, owner_pid=owner,
                                              target_pid=pid, at=messages[1]["at"])
                continue
            if end["exit_code"] != (-15 if service else -9):
                continue
            quit_network = kind == "quit" and networking(pid)
            if kind == "switch" or quit_network:
                if not (events.WEBKIT.fullmatch(first["process"]) and first.get("responsible_pid") == controller
                        and first.get("parent_pid") == 1):
                    continue
            elif service:
                if pid != owner:
                    continue
            elif first["process"] != "Nelomai" or first.get("parent_pid") != owner:
                continue
            lifetime = [e for e in trace[pid] if e["kind"] != "signal" or e["signal"] != 0]
            if not lifetime or [e["kind"] for e in lifetime] not in (
                ["exec", "signal", "exit"], ["fork", "exec", "signal", "exit"]
            ):
                continue
            image, signal, death = lifetime[-3:]
            at = events.instant(signal["time"])
            if not (
                image["process"] == signal["process"] == death["process"] == first["process"] == end["process"]
                and image["parent_pid"] == first["parent_pid"]
                and (not (kind == "switch" or quit_network) or image.get("responsible_pid") == controller)
                and (not quit_network or (runtime_exit is not None and runtime_exit <= at))
                and all(e.get("target_app") is True for e in lifetime)
                and image["seq"] < signal["seq"] < death["seq"]
                and events.instant(image["time"]) == first["at"]
                and earliest <= at <= events.instant(death["time"]) == end["at"]
                and end["at"] - at < 1 and death["stat"] == signal["signal"] == -end["exit_code"]
                and signal["sender_pid"] == (owner if kind == "quit" and not quit_network else 1)
            ):
                continue
            if service:
                replacements.append(before)
            if kind == "quit" and not quit_network:
                runtime_exit = end["at"]
                runtime_signal = pid, at
            end["termination"] = dict(source="es_shutdown", action=kind, at=at, target_pid=pid,
                                      owner_pid=controller, sender_pid=signal["sender_pid"], signal=signal["signal"])

    for end, owner, client, sent, completed, reported in web_exits:
        if len(replacements) == 1 and completed < replacements[0]:
            end["termination"] = dict(source="webkit_quit", sender_pid=client, owner_pid=owner,
                                      target_pid=end["pid"], at=sent, reported_at=reported)
