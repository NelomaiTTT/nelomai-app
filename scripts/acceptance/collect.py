"""Read the guest OS, including processes that did not survive the test."""

import json
import re
import secrets
import shlex
import subprocess
import tempfile
import threading
from contextlib import contextmanager
from pathlib import Path

import android_exits
import events
import linux_shutdown

EXIT_POLL_SECONDS = 10


def execute(command, *, stdin=None, timeout=60):
    # Never include arguments, raw VM output, or host/user details in the report.
    result = subprocess.run(command, input=stdin, capture_output=True, timeout=timeout, check=False)
    if result.returncode:
        raise ValueError(f"collector returned {result.returncode}")
    return result.stdout.decode("utf-8-sig", errors="replace").replace("\r\n", "\n")


def merge_exits(history, records, gaps):
    """Late dumps can fill optional fields without introducing a second lifetime."""
    for item in records:
        key = (item["pid"], item["process"], item["at"], item["reason"], item["status"])
        old = history.get(key, {})
        changes = {k: v for k, v in item.items() if v is not None}
        if any(old.get(k) is not None and old[k] != value for k, value in changes.items()):
            gaps.append("exit_info_conflict")
            continue
        history[key] = {**item, **old, **changes}


def add_exits(history, exits, begin, end, offset, gaps):
    try:
        merge_exits(history, events.exit_records(exits, begin, end, offset), gaps)
    except (ValueError, TypeError):
        gaps.append("exit_info_unavailable")


LOGCAT_ARGS = [
    "-v",
    "epoch",
    "-b",
    "main",
    "-b",
    "events",
    "-b",
    "crash",
    "-b",
    "system",
    "NelomaiQA:I",
    "Process:I",
    "am_proc_start:I",
    "am_proc_died:I",
    "am_kill:I",
    "am_freeze:I",
    "am_unfreeze:I",
    "NelomaiTunnel:I",
    "NelomaiExit:I",
    "AndroidRuntime:E",
    "DEBUG:F",
    "libc:F",
    "am_crash:I",
    "am_anr:I",
    "ActivityManager:E",
    "crash_dump32:F",
    "crash_dump64:F",
    "*:S",
]


@contextmanager
def watch_logcat(guest, before, gaps):
    """The main marker cannot detect independent rotation of events/crash/system."""
    marker = before["marker"]
    try:
        stream = subprocess.Popen(
            [*guest, "logcat", "-T", f"{int(before['at'])}.000", *LOGCAT_ARGS],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            errors="replace",
        )
    except OSError:
        gaps.append("logcat_stream_unavailable")
        yield
        return
    ready = threading.Event()
    complete = threading.Event()
    lines = []
    lifecycle = before["lifecycle"] = list(before.get("initial_launches", []))

    def drain():
        for line in stream.stdout:
            if line.rstrip().endswith("NelomaiQA: " + marker):
                if log_marker(line, marker)[1] == before["at"]:
                    ready.set()
                else:
                    gaps.append("logcat_stream_start_mismatch")
            elif line.rstrip().endswith("NelomaiQA: " + marker + "-end"):
                _, marked_at = log_marker(line, marker + "-end")
                if marked_at is not None and marked_at >= before["at"]:
                    before["stream_end"] = marked_at
                    complete.set()
                return
            elif ready.is_set():
                if len(lines) + len(lifecycle) >= 20000:
                    if not gaps or gaps[-1] != "logcat_stream_overflow":
                        gaps.append("logcat_stream_overflow")
                    continue
                item = android_exits.lifecycle_line(line)
                if item is not None:
                    lifecycle.append(item)
                elif "AndroidRuntime" in line or events.PACKAGE in line or events.WEBVIEW.search(line):
                    lines.append(line)

    reader = threading.Thread(target=drain)
    reader.start()
    try:
        if not ready.wait(5):
            gaps.append("logcat_stream_start_missing")
        yield
    finally:
        try:
            if stream.poll() is None:
                # Snapshot inside the stream. A process recycled during the
                # following adb round trips is outside this marker's interval.
                snapshot = execute(
                    [*guest, "shell", f"ps -A -o PID,NAME && log -t NelomaiQA {marker}-end"],
                    timeout=5,
                )
                before["end_processes"] = inventory(snapshot, "android", include_webview=True)
                complete.wait(5)
        except (ValueError, OSError, subprocess.SubprocessError):
            gaps.append("logcat_stream_unavailable")
        finally:
            if stream.poll() is None:
                stream.terminate()
                try:
                    stream.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    stream.kill()
                    stream.wait()
            reader.join()
            stream.stdout.close()
            if not complete.is_set():
                gaps.append("logcat_stream_truncated")
            if ready.is_set() and complete.is_set() and not gaps:
                before["logcat_stream"] = {
                    "marker": marker, "begin": before["at"], "end": before["stream_end"]
                }
            faults = events.android_log("".join(lines), before["at"], float("inf"), before["offset"])
            processes = android_exits.lifetimes(
                "\n".join(lifecycle), before["at"], float("inf"), before["offset"],
                before.get("processes", {}), [],
            )
            before["stream_events"] = list(android_exits.owned_faults(faults, processes))


@contextmanager
def watch_exits(case, before):
    """Collect evidence that cannot be reconstructed from the end snapshot."""
    if case.get("platform") == "linux" and "boot" in before:
        with linux_shutdown.observe(execute, case["guest"], before):
            yield
        return
    if case.get("platform") != "android" or "marker" not in before:
        yield
        return
    stopped = threading.Event()
    history = {}
    gaps = []

    def poll():
        while not stopped.wait(EXIT_POLL_SECONDS):
            try:
                raw = execute(
                    [*case["guest"], "shell", "dumpsys activity exit-info " + events.PACKAGE],
                    timeout=10,
                )
                add_exits(history, raw, before["at"], float("inf"), before["offset"], gaps)
            except (ValueError, OSError, subprocess.SubprocessError):
                gaps.append("exit_info_unavailable")

    worker = threading.Thread(target=poll)
    worker.start()
    try:
        with watch_logcat(case["guest"], before, gaps):
            yield
    finally:
        stopped.set()
        worker.join()
        # A dumpsys already in flight can finish after the Logcat end marker.
        # Bound both the normal capture and the fallback if ADB disappears.
        if "stream_end" in before:
            history = {k: e for k, e in history.items() if e["at"] <= before["stream_end"]}
        before["history"] = history
        before["errors"] = sorted(set(gaps))


def log_marker(log, marker):
    for index, line in enumerate(log.splitlines()):
        match = events.LOG_LINE.match(line)
        if match and match[4].strip() == "NelomaiQA" and match[5].strip() == marker:
            return index, events.instant(match[1])
    return None, None


def android_events(
    log,
    exits,
    marker,
    begin,
    end,
    offset,
    errors=None,
    *,
    earlier=None,
    initial=None,
    final=None,
    lifecycle=None,
    stream=None,
):
    gaps = []
    lines = log.splitlines()
    position, marked_at = log_marker(log, marker)
    if position is None or marked_at is None:
        if (
            lifecycle is None or stream != {"marker": marker, "begin": begin, "end": end}
            or not any(events.LOG_LINE.match(line) for line in lines)
        ):
            gaps.append("logcat_unavailable")
        # Also parse surviving faults when the ring no longer covers the start.
        window = log
    else:
        begin = max(begin, marked_at)
        window = "\n".join(lines[position + 1 :])
    faults = events.android_log(window, begin, end, offset)
    if lifecycle is not None:
        window = android_exits.merge_lifecycle(lifecycle, window)
    history = earlier if earlier is not None else {}
    add_exits(history, exits, begin, end, offset, gaps)
    records = [e for e in history.values() if begin <= e["at"] <= end]
    if len(records) != len(history):
        gaps.append("exit_clock_mismatch")
    found = android_exits.correlate(
        window, begin, end, offset, initial or {}, final, records, gaps, faults
    )
    if errors is not None:
        errors.extend(sorted(set(gaps)))
    elif gaps:
        raise ValueError(", ".join(gaps))
    return found


def log_records(raw, errors):
    for line in raw.splitlines():
        if not line.strip():
            continue
        try:
            row = json.loads(line)
            if not isinstance(row, dict):
                raise TypeError("invalid log record")
            yield row
        except (ValueError, TypeError):
            if errors is None:
                raise
            errors.append("invalid_log_record")


def journal(raw, cursor, errors=None, *, shutdown=None):
    stream = log_records(raw, errors)
    first = next(stream, {})
    if first.get("__CURSOR") != cursor:
        if errors is None:
            raise ValueError("Linux journal cursor lost")
        errors.append("journal_cursor_lost")
        if first:
            from itertools import chain

            stream = chain((first,), stream)
    found = []
    for row in stream:
        stamp = row.get("COREDUMP_TIMESTAMP") or row.get("_SOURCE_REALTIME_TIMESTAMP")
        try:
            at = int(stamp if stamp is not None else row["__REALTIME_TIMESTAMP"]) / 1e6
        except (ValueError, KeyError, TypeError, OverflowError):
            if errors is None:
                raise
            errors.append("journal_time_unknown")
            continue
        if shutdown is not None:
            linux_shutdown.journal_entry(row, at, shutdown)
        msg = " ".join(
            str(row.get(k, ""))
            for k in ("_EXE", "_COMM", "_SYSTEMD_UNIT", "COREDUMP_EXE", "COREDUMP_COMM", "MESSAGE")
        )
        if row.get("COREDUMP_EXE") or row.get("COREDUMP_COMM"):
            msg += " dumped core"
        image = Path(str(row.get("COREDUMP_EXE") or row.get("COREDUMP_COMM") or "")).name
        kernel = re.search(
            r"\b(WebKit\w+)\[(\d+)\]:\s+(?:segfault|trap\b)", str(row.get("MESSAGE", ""))
        )
        if kernel and row.get("_TRANSPORT") == "kernel":
            hits = [{**events.hit(at, kernel[1], "crash", "webview"), "pid": int(kernel[2])}]
        elif events.WEBKIT.fullmatch(image):
            pid = row.get("COREDUMP_PID")
            hits = [
                {
                    **events.hit(at, image, "crash", "webview"),
                    "pid": int(pid) if str(pid).isdigit() else None,
                }
            ]
        else:
            hits = events.native("linux", "journal", 0, msg, at)
        if stamp is None and (row.get("COREDUMP_EXE") or row.get("COREDUMP_COMM")):
            for hit in hits:
                hit["delivery_time_only"] = True
        found.extend(hits)
    return found


def apple_shutdown(row, at, image, message):
    """Retain only typed guest-clock markers, never unified log contents."""
    sender, pid = row.get("senderImagePath"), row.get("processID")
    name = Path(image).name
    if type(pid) is not int or pid < 1:
        return None
    if pid == 1 and image == sender == "/sbin/launchd":
        inactive = re.fullmatch(r"service inactive: com\.apple\.xpc\.launchd\.unmanaged\.Nelomai\.(\d+)", message)
        if inactive:
            return dict(pid=int(inactive[1]), at=at, process="launchd", client=None, marker="inactive")
        scope = re.fullmatch(r"pid/(\d+)/com\.apple\.WebKit\.WebContent\.[A-Fa-f0-9-]{36} \[(\d+)\]",
                             str(row.get("subsystem")))
        exited = re.fullmatch(r"exited due to exit\(1\), ran for (\d{1,12})ms", message)
        if scope and exited:
            return dict(pid=int(scope[2]), at=at, process="launchd", client=int(scope[1]),
                        marker="web_exit", ran_ms=int(exited[1]))
    if name in ("Nelomai", "nelomai-app") and image.endswith("/Contents/MacOS/" + name):
        if (message == "Exiting exit handler." and row.get("subsystem") == "com.apple.CoreAnalytics"
                and sender == "/System/Library/PrivateFrameworks/CoreAnalytics.framework/Versions/A/CoreAnalytics"):
            return dict(pid=pid, at=at, process=name, client=None, marker="exit_handler")
        if (name == "Nelomai" and message == "perform action for menu item"
                and sender == "/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit"):
            return dict(pid=pid, at=at, process=name, client=None, marker="menu")
    return None


def apple(log, previous, current, begin, end, errors=None, xpc=None):
    found = []
    for name in set(current) - set(previous):
        stamp, sep, path = name.partition("\t")
        at = events.instant(re.sub(r" (?=[+-]\d{4}$)", "", stamp)) if sep else None
        if at is not None and not begin <= at <= end:
            continue
        if sep:
            name = path
        file = Path(name)
        stem = re.split(r"[-_]20\d{2}[-_]", file.stem)[0]
        child = events.TUNNEL_CHILD.fullmatch(stem)
        if name.startswith(("webkit:", "webkit-owned:")) and file.suffix in (
            ".ips",
            ".crash",
            ".hang",
            ".spin",
        ):
            pid = name.split(":", 2)[1]
            kind = "anr" if file.suffix in (".hang", ".spin") else "crash"
            found.append(
                {
                    **events.hit(
                        at if at is not None else end,
                        stem,
                        kind,
                        "DiagnosticReports" if name.startswith("webkit-owned:") else "webview",
                    ),
                    "pid": int(pid) if pid.isdigit() else None,
                    "delivery_time_only": at is None,
                }
            )
            continue
        proc = events.PROC.search(stem) or child
        if proc and file.suffix in (".ips", ".crash", ".hang", ".spin"):
            found.append(
                events.hit(
                    at if at is not None else end,
                    proc[0].lower(),
                    "unattributed"
                    if child and not name.startswith("owned:")
                    else "anr"
                    if file.suffix in (".hang", ".spin")
                    else "crash",
                    "DiagnosticReports",
                )
            )
            if at is None:
                found[-1]["delivery_time_only"] = True
    for row in log_records(log, errors):
        if "eventMessage" not in row:
            continue
        at = events.instant(row.get("timestamp"))
        if at is None:
            if errors is None:
                raise ValueError("macOS log time unavailable")
            errors.append("unified_log_time_unknown")
            continue
        if begin <= at <= end:
            image = str(row.get("processImagePath", ""))
            if xpc is not None:
                marker = apple_shutdown(row, at, image, str(row["eventMessage"]))
                if marker:
                    xpc.append(marker)
            if xpc is not None and image == "/usr/libexec/runningboardd":
                # Bind the launchd wait status to the client of this XPC service.
                match = re.fullmatch(
                    r"\[xpcservice<com\.apple\.WebKit\.(WebContent|GPU)\(\[anon<Nelomai>\(\d+\):(\d+)\]\)"
                    r"\(\d+\)>.*?\{definition:com\.apple\.WebKit\.\1\[standard\]\[client\]\}"
                    r":(\d+):\3\] termination reported by launchd \((\d+), (\d+), (\d+)\)",
                    str(row["eventMessage"]),
                )
                if match:
                    client, pid, reason, signal, status = map(int, match.groups()[1:])
                    xpc.append(dict(pid=pid, client=client, at=at, process="com.apple.WebKit." + match[1],
                                    launchd=[reason, signal, status]))
            if xpc is not None and events.WEBKIT.fullmatch(Path(image).name):
                pid = row.get("processID")
                message = str(row["eventMessage"])
                invalid = re.fullmatch(
                    r"(?:\[0x[0-9a-fA-F]+\] )?invalidated because the client process "
                    r"\(pid (\d+)\) either cancelled the connection or exited", message,
                )
                if type(pid) is int and (invalid or message == "Exiting: Received XPC event type: XPC_ERROR_CONNECTION_INVALID"):
                    xpc.append(dict(pid=pid, at=at, process=Path(image).name,
                                    client=int(invalid[1]) if invalid else None))
            msg = image + " " + str(row["eventMessage"])
            found.extend(events.native("macos", "unified-log", 0, msg, at))
    return found


def windows(row, before, errors=None):
    if row["node"] != before["node"] or not row.get("boot") or row["boot"] != before["boot"]:
        raise ValueError("Windows guest changed")
    for channel in ("application", "system"):
        old = before[channel]
        if row[channel] < old or row["first" + channel.title()] > old + 1:
            if errors is None:
                raise ValueError("Windows event log reset or rotated")
            errors.append(f"windows_{channel}_history_lost")
    found = []
    for item in row["events"]:
        if item["text"] in ("msedgewebview2.exe", "APPHANG msedgewebview2.exe"):
            if item["source"].lower() in (
                "application error",
                "application hang",
                "windows error reporting",
                ".net runtime",
            ):
                kind = "anr" if item["id"] == 1002 or "APPHANG" in item["text"] else "crash"
                found.append(
                    {
                        **events.hit(item["at"], "msedgewebview2.exe", kind, "webview"),
                        "pid": item.get("pid"),
                        "delivery_time_only": item["id"] == 1001,
                    }
                )
            continue
        hits = events.native("windows", item["source"], item["id"], item["text"], item["at"])
        if item["id"] == 1000 and type(item.get("pid")) is int and 0 < item["pid"] <= 0xffffffff:
            for hit in hits:
                if hit["process"] == events.WINDOWS_SERVICE:
                    hit["pid"] = item["pid"]
                    ticks = str(item.get("creation"))
                    exception = str(item.get("exception"))
                    if re.fullmatch(r"(?:0x)?[0-9a-f]{8}", exception, re.I):
                        hit["exit_code"] = int(exception, 16)
                    if re.fullmatch(r"0x[0-9a-f]{1,16}|[0-9]{17,19}", ticks, re.I):
                        filetime = int(ticks, 16 if ticks.lower().startswith("0x") else 10)
                        hit["creation_filetime"] = str(filetime)
                        hit["created"] = (filetime - 116444736000000000) / 1e7
        if item["id"] == 1001:
            for hit in hits:
                hit["delivery_time_only"] = True
        found.extend(hits)
    return found


def windows_stops(guest, begin, end, version, sid=""):
    import hashlib
    script = Path(__file__).with_name("windows-stops.ps1").read_text()
    if not re.fullmatch(r"[0-9]+(?:[.][0-9]+){2}", version):
        raise ValueError("invalid version")
    profile = r"S-1-5-21-(?:[0-9]+-){3}[0-9]+"
    if sid and not re.fullmatch(profile, sid):
        raise ValueError("invalid guest profile")
    script = script.replace("CANDIDATE_VERSION", version).replace("PROFILE_SID", sid)
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "stops.ps1"
        path.write_text(script.replace("BEGIN_SECOND", str(int(begin))).replace("END_SECOND", str(int(end))))
        snapshot = json.loads(execute([*guest, str(path)]))
    if not isinstance(snapshot, dict) or not re.fullmatch(profile, str(snapshot.get("sid"))) or (
        sid and sid != snapshot["sid"]
    ):
        raise ValueError("unexpected guest profile")
    ids = snapshot.get("ids")
    if not isinstance(ids, list) or not all(
        isinstance(r, str) and re.fullmatch(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}", r)
        for r in ids
    ):
        raise ValueError("invalid Windows Stop queue")
    return snapshot["sid"], sorted({hashlib.sha256(r.encode()).hexdigest() for r in ids})


def windows_snapshot(guest, before):
    template = Path(__file__).with_name("windows.ps1").read_text()
    script = template.replace("APP_RECORD", str(int(before.get("application", 0)))).replace(
        "SYS_RECORD", str(int(before.get("system", 0)))
    )
    # The existing Hyper-V guest wrapper takes the path of a local .ps1 file.
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "collect.ps1"
        path.write_text(script)
        response = json.loads(execute([*guest, str(path)]))
    if (
        not response["node"]
        or not response.get("boot")
        or response["at"] <= 0
        or (not before and not all(response[k] > 0 for k in ("application", "system")))
    ):
        raise ValueError("invalid guest event channels")
    return response


def inventory(raw, platform, *, include_webview=False, launchd_webkit=None):
    processes = {}
    children = {}
    for line in raw.splitlines():
        fields = line.split(maxsplit=1)
        if len(fields) != 2 or not fields[0].isdigit():
            continue
        if platform in ("linux", "macos"):
            parent, space, image = fields[1].partition(" ")
            if space and parent.isdigit():
                fields[1] = image.strip()
                name = Path(fields[1]).name
                if events.WEBKIT.fullmatch(name):
                    if launchd_webkit is not None and parent == "1":
                        launchd_webkit[int(fields[0])] = name
                    children[int(fields[0])] = (int(parent), name)
                    continue
        name = Path(fields[1]).name
        if (include_webview and events.WEBVIEW.fullmatch(name)) or (
            events.APP if platform == "android" else events.PROC
        ).fullmatch(name) or (
            platform in ("linux", "macos") and events.CHILD_IMAGE.fullmatch(fields[1])
        ):
            processes[int(fields[0])] = name
    while children:
        owned = {pid: name for pid, (parent, name) in children.items() if parent in processes}
        if not owned:
            break
        processes.update(owned)
        for pid in owned:
            del children[pid]
    return processes


def capture(case, before=None):
    """guest is adb -s SERIAL, a VM SSH argv prefix or the Windows guest wrapper."""
    platform = case["platform"]
    guest = case["guest"]
    if not guest or not all(isinstance(s, str) and s for s in guest):
        raise ValueError("explicit guest transport required")
    if platform == "windows":
        snap = windows_snapshot(guest, before or {})
        if before is None:
            if case.get("installation") == "upgrade" and snap.get("runtime_monitor") is not True:
                raise ValueError("ProcessExitMonitor unavailable for baseline runtime")
            return snap
        gaps = []
        found = windows(snap, before, gaps)
        return {"at": snap["at"], "events": found, "processes": snap["processes"], "errors": gaps,
                "windows_exits": snap.get("exits", [])}

    def shell(script):
        cmd = (
            ["shell", script]
            if platform == "android"
            else ["sh -c " + shlex.quote("set -eu; " + script)]
        )
        return execute([*guest, *cmd])

    if platform == "android":
        if "-s" not in guest:
            raise ValueError("adb serial required")
        if before is None:
            marker = "qa-" + secrets.token_hex(12)
            info = shell(f"date '+%s %z' && ps -A -o PID,NAME && log -t NelomaiQA {marker}")
            clock, _, snapshot = info.partition("\n")
            stamp, zone = clock.split()
            if not re.fullmatch(r"[+-]\d{4}", zone):
                raise ValueError("Android timezone unavailable")
            offset = (int(zone[1:3]) * 3600 + int(zone[3:]) * 60) * (1 if zone[0] == "+" else -1)
            # ExitInfo and panel events must use the same subsecond boundary
            # as logcat, not the preceding date command rounded to seconds.
            initial = inventory(snapshot, platform, include_webview=True)
            # A sandbox may belong to a different app and predate the marker.
            # Retain only the redacted launch, never the older log itself.
            existing = any(image in (android_exits.VPN, android_exits.RUNTIME) or events.WEBVIEW.fullmatch(image)
                           for image in initial.values())
            since = [] if existing else ["-T", f"{int(stamp)}.000"]
            baseline = execute([*guest, "logcat", "-d", *since, *LOGCAT_ARGS])
            _, marked_at = log_marker(baseline, marker)
            if marked_at is None or marked_at < int(stamp):
                raise ValueError("Android baseline unavailable")
            launches = android_exits.baseline_launches(baseline, marked_at, initial) if existing else []
            return {
                "initial_launches": launches,
                "at": marked_at,
                "offset": offset,
                "marker": marker,
                "processes": initial,
            }
        end = int(shell("date +%s")) + 1
        end = min(end, before.get("stream_end", end))
        # A later inventory cannot stand in for a missing final snapshot.
        # We can still recover crashes from Logcat and the exit history.
        if "verify_end" in before:
            processes = before.get("verify_processes")
            end = min(end, before["verify_end"])
        elif "end_processes" in before:
            processes = before["end_processes"]
        else:
            processes = inventory(shell("ps -A -o PID,NAME"), platform, include_webview=True)
        try:
            exits = shell("dumpsys activity exit-info " + events.PACKAGE)
        except (ValueError, OSError, subprocess.SubprocessError):
            exits = ""
        try:
            log = execute(
                [
                    *guest,
                    "logcat",
                    "-d",
                    *LOGCAT_ARGS,
                ]
            )
        except (ValueError, OSError, subprocess.SubprocessError):
            log = ""
        gaps = list(before.get("errors", []))
        history = before.get("history", {})
        found = android_events(
            log,
            exits,
            before["marker"],
            before["at"],
            end,
            before["offset"],
            gaps,
            earlier=history,
            lifecycle=before.get("lifecycle"),
            stream=before.get("logcat_stream"),
            initial=before.get("processes"),
            final=processes,
        )
        return {
            "at": end,
            "events": found,
            "processes": processes,
            "errors": gaps,
            "exit_history": list(history.values()),
        }

    gaps = []

    def read_source(source, script):
        try:
            return shell(script)
        except (ValueError, OSError, subprocess.SubprocessError):
            if before is None:
                raise
            gaps.append(source + "_unavailable")
            return ""

    if platform == "linux":
        # procps comm contains no path. Resolve only candidate engines, never
        # collect command lines or treat a foreign VPN as our own.
        processes = inventory(
            read_source(
                "processes",
                r"""snapshot=$(ps -ax -o pid=,ppid=,comm=) || exit 5
          printf '%s\n' "$snapshot" | while read -r pid parent comm; do
            case "$comm" in
              amneziawg-go|wireguard-go)
                if ! image=$(readlink "/proc/$pid/exe"); then
                  [ ! -d "/proc/$pid" ] && continue
                  exit 5
                fi
                case "$image" in
                  /usr/local/libexec/nelomai/releases/*) printf '%s %s\n' "$pid" "$image" ;;
                esac ;;
              nelomai*|Nelomai*|WebKit*) printf '%s %s %s\n' "$pid" "$parent" "$comm" ;;
            esac
          done""",
            ),
            platform,
        )
        boot = shell("cat /proc/sys/kernel/random/boot_id").strip()
        if not boot or (before is not None and boot != before["boot"]):
            raise ValueError("Linux guest changed or restarted")
        # Reading the user journal alone would miss the service and kernel.
        fields = (
            "MESSAGE,_TRANSPORT,_EXE,_COMM,_SYSTEMD_UNIT,COREDUMP_EXE,COREDUMP_COMM,"
            "COREDUMP_PID,COREDUMP_TIMESTAMP,_SOURCE_REALTIME_TIMESTAMP"
        )
        journal_cmd = (
            'if [ "$(id -u)" != 0 ]; then id -Gn | grep -Eq "(^| )(adm|systemd-journal)( |$)" || exit 4; fi; '
            f"journalctl -q --no-pager -o json --output-fields={fields} "
        )
        if before is None:
            at = int(shell("date +%s"))
            row = json.loads(shell(journal_cmd + "-n 1"))
            return {"at": at, "boot": boot, "cursor": row["__CURSOR"], "processes": processes}
        # Keep the existing command prefix used by the Linux guest transport.
        raw = read_source(
            "journal",
            journal_cmd + "--cursor=" + shlex.quote(before["cursor"])
            + f" --output-fields={fields},_PID,UNIT,MESSAGE_ID,INVOCATION_ID,JOB_RESULT,SYSLOG_IDENTIFIER",
        )
        shutdown = []
        return {
            "at": int(shell("date +%s")) + 1,
            "events": journal(raw, before["cursor"], gaps, shutdown=shutdown),
            "linux_journal": shutdown,
            "errors": gaps,
            "processes": processes,
        }

    if platform == "macos":
        launchd_webkit = {}
        processes = inventory(
            read_source("processes", "ps -ax -o pid=,ppid=,comm="),
            platform,
            launchd_webkit=launchd_webkit,
        )
        # Snapshot both user reports and system reports for the privileged helper.
        files = read_source(
            "diagnostic_reports",
            r"""for d in "$HOME/Library/Logs/DiagnosticReports" /Library/Logs/DiagnosticReports; do
          [ -d "$d" ] || continue
          files=$(find "$d" -type f \( -iname '*nelomai*' -o -name 'com.apple.WebKit.*' -o -name 'wireguard-go[-_]*' -o -name 'amneziawg-go[-_]*' \)) || exit 5
          printf '%s\n' "$files" | while IFS= read -r f; do
            [ -n "$f" ] || continue
            owned=''
            case "${f##*/}" in
              com.apple.WebKit.*)
                process_id=$(head -n 100 "$f" | sed -nE 's/.*"pid"[[:space:]]*:[[:space:]]*([0-9]+).*/\1/p; s/^Process:.*\[([0-9]+)\].*/\1/p' | head -n 1)
                owned="webkit:$process_id:"
                if grep -Eiq '"responsibleProc"[[:space:]]*:[[:space:]]*"nelomai(-app|-runtime)?"|^Responsible:[[:space:]]*nelomai(-app|-runtime)?[[:space:]]+\[' "$f"; then
                  owned="webkit-owned:$process_id:"
                fi ;;
              wireguard-go[-_]*|amneziawg-go[-_]*)
                image=$(sed -nE 's#\\/#/#g; s/.*"procPath"[[:space:]]*:[[:space:]]*"([^"]+)".*/\1/p; s/^Path:[[:space:]]*(.*)/\1/p' "$f" | head -n 1)
                if printf '%s\n' "$image" | grep -Eq '^/Library/PrivilegedHelperTools/ru\.nelomai\.tunnel/releases/[^/]+/engines/(stable|latest)/[^"]*/(wireguard-go|amneziawg-go)$'; then
                  owned='owned:'
                elif [ "${image#/}" != "$image" ]; then
                  continue
                fi ;;
            esac
            stamp=$(head -n 80 "$f" | sed -nE 's/.*"(timestamp|captureTime)"[[:space:]]*:[[:space:]]*"([0-9T: .+-]+)".*/\2/p; s/^Date\/Time:[[:space:]]*([0-9T: .+-]+).*/\1/p' | head -n 1)
            printf '%s\t%s%s\n' "$stamp" "$owned" "$f"
          done
        done""",
        )
        clock = shell("date '+%s %Y-%m-%d %H:%M:%S'; sysctl -n kern.bootsessionuuid").splitlines()
        at, local = clock[0].split(" ", 1)
        if before is None:
            return {
                "at": int(at),
                "local": local,
                "node": clock[1],
                "files": files.splitlines(),
                "processes": processes,
            }
        if before["node"] != clock[1]:
            raise ValueError("macOS guest restarted during capture")
        raw = read_source(
            "unified_log",
            "/usr/bin/log show --style ndjson --start "
            + shlex.quote(before["local"])
            + """ --predicate 'eventMessage CONTAINS[c] "nelomai" OR processImagePath CONTAINS[c] "nelomai" OR eventMessage CONTAINS[c] "amneziawg-go" OR eventMessage CONTAINS[c] "wireguard-go" OR (processID == 1 AND subsystem CONTAINS "com.apple.WebKit.WebContent." AND eventMessage BEGINSWITH "exited due to exit(1)") OR (processImagePath CONTAINS "com.apple.WebKit." AND (eventMessage CONTAINS "invalidated because the client process" OR eventMessage == "Exiting: Received XPC event type: XPC_ERROR_CONNECTION_INVALID"))' """,
        )
        end = int(at) + 1
        xpc = []
        return {
            "at": end,
            "events": apple(raw, before["files"], files.splitlines(), before["at"], end, gaps, xpc),
            "webkit_xpc": xpc,
            "launchd_webkit": launchd_webkit,
            "errors": gaps,
            "processes": processes,
        }
    raise ValueError("unsupported platform")
