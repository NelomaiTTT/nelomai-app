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
                output.append(dict(invocation=instance, at=at, stopping=message == STOPPING))
    if (row.get("SYSLOG_IDENTIFIER") == "nelomai-qa-quit" and row.get("_TRANSPORT") == "journal"
            and row.get("MESSAGE_ID") == "417f52e3e3da45a498735122b8b01749"):
        match = re.fullmatch(r"confirmed (\d+) (\d+) (\d+\.\d+)", str(row.get("MESSAGE")))
        if match:
            output.append(dict(owner=int(match[1]), target=int(match[2]), requested=float(match[3]), at=at))


def signals(root, mode, begin, end):
    """Read only the relevant signal_generate rows from the driver's fork/kill trace."""
    if mode not in ("clean", "upgrade"):
        return []
    folder = root / "linux"
    result = []
    try:
        offset = float((folder / (mode + "-offset")).read_text())
        if (folder / "extra.err").stat().st_size:
            return []
        with (folder / "extra.log").open() as stream:
            for line in stream:
                if not line.startswith("K "):
                    continue
                fields = line.split()
                if len(fields) < 7:
                    return []
                # Do not duplicate the large fork/guardian trace in the audit.
                if (fields[4], fields[5]) not in (
                    ("nelomai-unix-se", "15"), ("nelomai-unix-service", "15"), ("nelomai-runtime", "9")
                ):
                    continue
                at = offset + int(fields[1]) / 1e9
                if begin <= at <= end:
                    result.append(dict(at=at, target_pid=int(fields[2]), sender_pid=int(fields[3]),
                                       process=fields[4], signal=int(fields[5])))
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
        if not stop["at"] - 0.001 <= signal["at"] <= related[1]["at"]:
            continue
        samples = [s for s in evidence["mains"] if s["invocation"] == instance]
        if {s["pid"] for s in samples} != {signal["target_pid"]}:
            continue
        eligible = [s for s in samples if s["end"] <= min(signal["at"], stop["at"])]
        if eligible:
            candidates.append(dict(source="systemd", unit=UNIT, invocation=instance,
                                   main_pid=eligible[-1]["pid"], sampled_at=eligible[-1]["begin"],
                                   stopping_at=stop["at"], stopped_at=related[1]["at"]))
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
        if len(matches) != 1:
            continue
        signal = matches[0]
        if signal["signal"] == 15:
            candidates = service_proof(signal, evidence)
        else:
            candidates = [dict(source="container_quit", quit_requested_at=q["requested"])
                          for q in evidence["journal"] if q.get("owner") == signal["sender_pid"]
                          and q["target"] == signal["target_pid"]
                          and q["requested"] <= signal["at"] and q["requested"] <= q["at"] <= row["end"]
                          and q["at"] - q["requested"] <= 2]
        if len(candidates) == 1:
            end["termination"] = {**signal, **candidates[0]}
