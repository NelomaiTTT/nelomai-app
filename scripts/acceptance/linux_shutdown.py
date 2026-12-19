"""Correlate Linux service ownership, deliberate UI quits and kernel signals."""

import math
import re
import subprocess
import threading
from contextlib import contextmanager

UNIT = "nelomai-tunnel.service"


def valid_invocation(value):
    return isinstance(value, str) and bool(re.fullmatch("[0-9a-f]{32}", value)) and value != "0" * 32


def sample_main(run, guest):
    """Bracket the property read on the guest clock, not the SSH client clock."""
    command = (
        "date +%s.%N && systemctl show -p MainPID -p InvocationID -p ActiveState "
        + UNIT + " && date +%s.%N"
    )
    try:
        lines = run([*guest, command], timeout=5).splitlines()
        first, last = float(lines[0]), float(lines[-1])
        fields = dict(line.split("=", 1) for line in lines[1:-1])
        pid = int(fields["MainPID"])
        instance = fields["InvocationID"]
        if 0 < first <= last < math.inf and fields["ActiveState"] == "active" and pid > 1 and valid_invocation(instance):
            return dict(pid=pid, invocation=instance, begin=first, end=last)
    except (OSError, ValueError, KeyError, IndexError, subprocess.SubprocessError):
        # A missing unit before installation is normal. No sample means no exemption.
        pass
    return None


@contextmanager
def observe(run, guest, before):
    samples = before["linux_mains"] = []
    stop = threading.Event()

    def sample():
        item = sample_main(run, guest)
        if item:
            # One snapshot per observed ownership change. Never replace
            # an earlier owner with a later PID from the same invocation.
            if not samples or (item["invocation"], item["pid"]) != (
                samples[-1]["invocation"], samples[-1]["pid"]
            ):
                samples.append(item)

    def poll():
        while not stop.wait(1):
            sample()

    sample()
    worker = threading.Thread(target=poll)
    worker.start()
    try:
        yield
    finally:
        stop.set()
        worker.join()


# SD_MESSAGE_UNIT_STOPPING and SD_MESSAGE_UNIT_STOPPED. Do not depend on
# localized message text or use PID 1's own _SYSTEMD_INVOCATION_ID.
STOPPING = "de5b426a63be47a7b6ac3eaac82e2f6f"
STOPPED = "9d1aaa27d60140bd96365438aad20286"


def journal_entry(row, at, output):
    if row.get("_PID") == "1" and row.get("UNIT") == UNIT:
        instance = row.get("INVOCATION_ID")
        message = row.get("MESSAGE_ID")
        if valid_invocation(instance) and message in (STOPPING, STOPPED):
            if message == STOPPING or row.get("JOB_RESULT") == "done":
                entry = dict(invocation=instance, at=at, stopping=message == STOPPING)
                mono = row.get("__MONOTONIC_TIMESTAMP")
                if isinstance(mono, str) and re.fullmatch(r"[0-9]{1,19}", mono):
                    entry["mono_us"] = int(mono)
                output.append(entry)
    if (row.get("SYSLOG_IDENTIFIER") == "nelomai-qa-quit" and row.get("_TRANSPORT") == "journal"
            and row.get("MESSAGE_ID") == "417f52e3e3da45a498735122b8b01749"):
        match = re.fullmatch(r"confirmed (\d+) (\d+) (\d+\.\d+)", str(row.get("MESSAGE")))
        if match:
            output.append(dict(owner=int(match[1]), target=int(match[2]), requested=float(match[3]), at=at))


def trace_digest(root, mode, offsets, ends=None):
    """Pin only this interval. A later suite may append to the same logs."""
    import hashlib

    folder = root / "linux"
    digest = hashlib.sha256((folder / (mode + "-offset")).read_bytes())
    sizes = []
    for index, name in enumerate(("lifecycle", "extra")):
        path = folder / (name + ".log")
        begin = offsets[index]
        end = ends[index] if ends is not None else path.stat().st_size
        if not 0 <= begin < end:
            raise ValueError("invalid Linux trace bounds")
        with path.open("rb") as stream:
            if ends is None:
                # The SSH pipe can split a line even with line-buffered
                # tracing. Finish that record without chasing a moving EOF.
                import time
                stream.seek(end - 1)
                if stream.read(1) != b"\n":
                    for _ in range(20):
                        time.sleep(.025)
                        tail = stream.readline(65536)
                        if tail.endswith(b"\n"):
                            end = stream.tell()
                            break
                    else:
                        raise ValueError("partial Linux trace record")
            sizes.append(end)
            stream.seek(begin)
            remaining = end - begin
            digest.update(f"{name}:{begin}:{end}:".encode())
            while remaining:
                chunk = stream.read(min(remaining, 1024 * 1024))
                if not chunk:
                    raise ValueError("truncated Linux trace")
                digest.update(chunk)
                remaining -= len(chunk)
    if any((folder / (name+".err")).stat().st_size for name in ("lifecycle", "extra")):
        raise ValueError("Linux collector reported an error")
    return dict(offsets=offsets, ends=sizes, sha256=digest.hexdigest())


def segment(stream, begin, end):
    """Use complete records wholly contained in this run's saved byte range."""
    if begin:
        stream.seek(begin-1)
        if stream.read(1) != b"\n":
            stream.readline(end-begin)
    while stream.tell() < end:
        line = stream.readline(min(end-stream.tell(), 65536))
        if not line.endswith(b"\n"):
            raise ValueError("partial Linux trace record")
        yield line


def covered_lines(stream, offset, end, epoch, row):
    last = None
    for line in segment(stream, offset, end):
        fields = line.split()
        if fields and fields[0] == b"H":
            if len(fields) != 2 or not fields[1].isdigit():
                raise ValueError("invalid Linux trace heartbeat")
            stamp = int(fields[1]) / 1e9 + epoch
            if (last is None and stamp > row["begin"] + 1
                    or last is not None and not 0 < stamp-last <= 2.5):
                raise ValueError("Linux trace heartbeat gap")
            last = stamp
        elif fields:
            yield fields
    if last is None or last < row["end"]:
        raise ValueError("Linux trace stopped before interval end")


def trace_progress(root, row, receipt, offsets, ends=None):
    """Check process lifetimes against both kernel traces."""
    import json
    import os

    directory = root / "linux"
    epoch = float((directory / (row["installation"]+"-offset")).read_text())
    observed = json.loads(receipt.read_text(encoding="utf-8-sig"))
    starts, exits = {}, {}
    for entry in observed["observed_starts"]:
        starts.setdefault((entry["pid"], entry["process"]), []).append(entry)
    for entry in observed["observed_exits"]:
        exits.setdefault((entry["pid"], entry["process"]), []).append(entry)

    def consume(table, pid, image, stamp):
        key = pid, image
        matches = [e for e in table.get(key, ()) if abs(e["at"]-stamp) < 1e-5]
        if len(matches) != 1:
            raise ValueError("unmatched Linux lifecycle event")
        entry = matches[0]
        table[key].remove(entry)
        if not table[key]:
            del table[key]
        return entry

    launched, retired, wrappers = {}, {}, set()
    with (directory / "lifecycle.log").open("rb") as stream:
        end = ends[0] if ends else (directory/"lifecycle.log").stat().st_size
        for fields in covered_lines(stream, offsets["lifecycle"], end, epoch, row):
            if fields[0] not in (b"S", b"E"):
                continue
            if len(fields) < 6:
                raise ValueError("partial Linux lifecycle event")
            stamp = int(fields[1]) / 1e9 + epoch
            if not row["begin"] <= stamp <= row["end"]:
                continue
            pid, parent, image = int(fields[2]), int(fields[3]), fields[4].decode()
            if fields[0] == b"S":
                # comm truncates the bootstrap AppImage's name. Track its
                # complete launch and normal exit independently of the payload.
                if (re.fullmatch(r"nelomai-\d+\.\d+\.\d+-l", image)
                        and fields[5].split(b"/")[-1] == (image+"inux-x86_64.AppImage").encode()
                        and (pid, image) not in wrappers):
                    wrappers.add((pid, image))
                    continue
                entry = consume(starts, pid, image, stamp)
                if type(entry.get("parent_pid")) is not int or entry["parent_pid"] != parent:
                    raise ValueError("inconsistent Linux parent")
                if image == "nelomai-app":
                    launched.setdefault(pid, []).append(stamp)
            else:
                status = int(fields[5])
                if (pid, image) in wrappers and status == 0:
                    wrappers.remove((pid, image))
                    continue
                entry = consume(exits, pid, image, stamp)
                if (type(entry.get("parent_pid")) is not int or entry["parent_pid"] != parent
                        or type(entry.get("wait_status")) is not int or entry["wait_status"] != status
                        or status < 0 or entry["exit_code"] != os.waitstatus_to_exitcode(status)):
                    raise ValueError("inconsistent Linux termination")
                retired.setdefault(pid, []).append(stamp)
    if wrappers or exits or not launched or any(image == "nelomai-app" for _, image in starts):
        raise ValueError("incomplete Linux lifecycle trace")
    fork_seen = False
    with (directory / "extra.log").open("rb") as stream:
        end = ends[1] if ends else (directory/"extra.log").stat().st_size
        for fields in covered_lines(stream, offsets["extra"], end, epoch, row):
            if fields[0] != b"F":
                continue
            if len(fields) != 5:
                raise ValueError("partial Linux fork record")
            stamp = int(fields[1]) / 1e9 + epoch
            pid, child = int(fields[3]), int(fields[2])
            if not (row["begin"] <= stamp <= row["end"] and child > 1 and child != pid):
                continue
            image = fields[4].decode()
            # sched_process_fork also includes threads and utilities outside
            # this inventory. A fork alone does not establish an app launch.
            # A pre-exec guardian has a fork but no independent exec.
            if any(abs(e["at"]-stamp) < 1e-5 for e in starts.get((child, image), ())):
                entry = consume(starts, child, image, stamp)
                if type(entry.get("parent_pid")) is not int or entry["parent_pid"] != pid:
                    raise ValueError("inconsistent Linux fork parent")
            if image == "nelomai-app" and any(
                start <= stamp and not any(start <= end < stamp for end in retired.get(pid, ()))
                for start in launched.get(pid, ())
            ):
                fork_seen = True
    if starts:
        raise ValueError("Linux receipt contains unobserved launches")
    if not fork_seen:
        raise ValueError("missing correlated Linux launch and fork")


def require_monitors(root, previous=None, row=None, receipt=None):
    """The driver must not install or launch before both trace writers are ready."""
    import os
    from pathlib import Path

    writers = []
    for name in ("lifecycle", "extra"):
        base = root / "linux" / name
        pid = int(base.with_suffix(".pid").read_text())
        if pid <= 1 or base.with_suffix(".err").stat().st_size:
            raise ValueError(f"{name} monitor failed")
        path = base.with_suffix(".log")
        with path.open("rb") as stream:
            if b"ready" not in stream.read(1024).splitlines():
                raise ValueError(f"{name} not ready")
        # A stale PID file plus yesterday's "ready" is not sufficient.
        if Path("/proc/self/fd").is_dir():
            info = Path(f"/proc/{pid}/fdinfo/1").read_text()
            flags = re.search(r"^flags:\s+([0-7]+)$", info, re.M)
            active = (flags and int(flags[1], 8) & os.O_ACCMODE in (os.O_WRONLY, os.O_RDWR)
                      and os.path.samefile(f"/proc/{pid}/fd/1", path))
        else:
            result = subprocess.run(
                ["lsof", "-a", "-p", str(pid), "-d", "1", "-Fa", str(path.resolve())],
                stdout=subprocess.PIPE, timeout=5, check=False,
            )
            active = result.returncode == 0 and bool({b"aw", b"au"}.intersection(result.stdout.splitlines()))
        if not active:
            raise ValueError(f"{name} writer unavailable")
        info = path.stat()
        key = (pid, info.st_dev, info.st_ino)
        if previous is not None:
            original, offset = previous[len(writers)]
            if key != original or info.st_size <= offset:
                raise ValueError(f"{name} monitor changed or stalled")
            writers.append((key, offset))
        else:
            writers.append((key, info.st_size))
    first, second = (writer[0] for writer in writers)
    if first[0] == second[0] or first[1:] == second[1:]:
        raise ValueError("two independent Linux trace writers required")
    if previous is None:
        # Wait for both producers, not just the SSH processes. Keep these
        # ticks inside the hashed range so they cover the baseline as well.
        import time

        deadline = time.monotonic() + 2.5
        for name, (key, offset) in zip(("lifecycle", "extra"), writers):
            with (root / "linux" / (name+".log")).open("rb") as stream:
                info = os.fstat(stream.fileno())
                if (info.st_dev, info.st_ino) != key[1:]:
                    raise ValueError(f"{name} file replaced")
                stream.seek(offset)
                while time.monotonic() < deadline:
                    line = stream.readline(65536)
                    if re.fullmatch(rb"H [0-9]+\n", line):
                        break
                    if not line:
                        time.sleep(.05)
                else:
                    raise ValueError(f"{name} heartbeat missing")
    else:
        offsets = [entry[1] for entry in writers]
        evidence = trace_digest(root, row["installation"], offsets)
        trace_progress(root, row, receipt, dict(lifecycle=offsets[0], extra=offsets[1]), evidence["ends"])
        row["linux_trace"] = evidence
    return writers


def signals(root, mode, begin, end, evidence):
    """Read only the relevant signal_generate rows from the driver's fork/kill trace."""
    if mode not in ("clean", "upgrade"):
        return []
    folder = root / "linux"
    result = []
    try:
        offset = float((folder / (mode + "-offset")).read_text())
        if (folder / "extra.err").stat().st_size:
            return []
        with (folder / "extra.log").open("rb") as stream:
            for line in segment(stream, evidence["offsets"][1], evidence["ends"][1]):
                if not line.startswith(b"K "):
                    continue
                fields = line.decode().split()
                if len(fields) < 7:
                    return []
                # Do not duplicate the large fork/guardian trace in the audit.
                if (fields[4], fields[5]) not in (
                    ("nelomai-unix-se", "15"), ("nelomai-unix-service", "15"), ("nelomai-runtime", "9")
                ):
                    continue
                at = offset + int(fields[1]) / 1e9
                if begin <= at <= end:
                    result.append(dict(at=at, mono_ns=int(fields[1]), trace_offset=offset,
                                       target_pid=int(fields[2]), sender_pid=int(fields[3]),
                                       process=fields[4], signal=int(fields[5])))
            # Keep only forks of service processes actually signalled by PID 1.
            targets = {s["target_pid"]: [] for s in result if s["signal"] == 15 and s["sender_pid"] == 1}
            if targets:
                stream.seek(0)
                for line in segment(stream, evidence["offsets"][1], evidence["ends"][1]):
                    if not line.startswith(b"F "):
                        continue
                    fields = line.split()
                    if len(fields) < 5:
                        return []
                    pid = int(fields[2])
                    if pid in targets:
                        targets[pid].append((offset + int(fields[1])/1e9, int(fields[3])))
                for signal in result:
                    forks = targets.get(signal["target_pid"], [])
                    if len(forks) == 1:
                        signal["fork_at"], signal["fork_parent"] = forks[0]
    except (OSError, ValueError, OverflowError):
        return []
    return result


def service_proof(signal, evidence):
    candidates = []
    for stop in evidence["journal"]:
        if not stop.get("stopping"):
            continue
        instance = stop["invocation"]
        related = [e for e in evidence["journal"] if e.get("invocation") == instance]
        if len(related) != 2 or related[0] is not stop or related[1]["stopping"]:
            continue
        first, last = stop["at"], related[1]["at"]
        if first > last:
            continue
        # The driver timestamps exits using a fixed boot offset. Compare
        # systemd and BPF in that same domain even after a guest clock step.
        if "mono_ns" in signal and all("mono_us" in e for e in related):
            offset = signal.get("trace_offset", signal["at"] - signal["mono_ns"] / 1e9)
            first, last = (offset + e["mono_us"] / 1e6 for e in related)
        if not first <= last or not first - 0.001 <= signal["at"] <= last:
            continue
        samples = [s for s in evidence["mains"] if s["invocation"] == instance]
        if len({s["pid"] for s in samples}) != 1:
            continue
        if samples[0]["pid"] != signal["target_pid"] and "fork_parent" not in signal:
            continue
        eligible = [s for s in samples if s["end"] <= min(signal["at"], stop["at"], first)]
        if eligible:
            candidates.append(dict(source="systemd", unit=UNIT, invocation=instance,
                                   main_pid=eligible[-1]["pid"], sampled_at=eligible[-1]["begin"],
                                   stopping_at=first, stopped_at=last))
    return candidates


def attach(row):
    """Derive proofs afresh from the frozen capture, also on verify. Never rewrite the driver's receipt."""
    evidence = row.get("linux_shutdown")
    for end in row.get("observed_exits", []):
        if not isinstance(end, dict):
            continue
        proof = end.get("termination")
        if isinstance(proof, dict) and proof.get("source") in ("systemd", "container_quit"):
            del end["termination"]
        if not evidence or "termination" in end or end.get("exit_code") not in (-15, -9):
            continue
        if type(end.get("at")) not in (int, float):
            continue
        matches = [s for s in evidence["signals"] if s["target_pid"] == end.get("pid")
                   and s["process"] == end.get("process") and s["signal"] == -end["exit_code"]
                   and 0 <= end["at"] - s["at"] <= 2]
        if not matches:
            continue
        signal = matches[0]
        if signal["signal"] == 15:
            candidates = service_proof(signal, evidence)
            if len(matches) > 1:
                # systemd may signal a worker again after reparenting.
                # Require distinct kernel records in the very same stop.
                stamps = [s.get("mono_ns") for s in matches]
                if (any(type(t) is not int for t in stamps)
                        or stamps != sorted(set(stamps))
                        or any(s["sender_pid"] != 1 or service_proof(s, evidence) != candidates
                               for s in matches)):
                    continue
        elif len(matches) != 1:
            continue
        else:
            candidates = [dict(source="container_quit", quit_requested_at=q["requested"])
                          for q in evidence["journal"] if q.get("owner") == signal["sender_pid"]
                          and q["target"] == signal["target_pid"]
                          and q["requested"] <= signal["at"] and q["requested"] <= q["at"] <= row["end"]
                          and q["at"] - q["requested"] <= 2]
        if len(candidates) == 1:
            end["termination"] = {**signal, **candidates[0]}
