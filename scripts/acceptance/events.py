"""Crash evidence shared by the acceptance host and the read-only panel query.

Only timestamps, process identities and fixed classifications leave the parser.
"""

import datetime as dt
import json
import re

PACKAGE = "ru.nelomai.client"
APP = re.compile(r"ru\.nelomai\.client(?::[\w.-]+)?")
WEBVIEW = re.compile(
    r"com\.(?:google\.)?android\.webview:sandboxed_process\d+:"
    r"(org\.chromium\.content\.app\.SandboxedProcessService\d+:\d+)"
)
PROC = re.compile(
    r"(?<![\w.-])(?:ru\.nelomai\.(?:client|tunnel)(?:[.:][\w-]+)*|"
    r"nelomai-\d{3,}-[a-z0-9]{8}-\d+\.\d+\.\d+(?:\.exe)?|"
    r"nelomai-\d+\.\d+\.\d+-windows-x86_64(?:\.exe)?|nelomai(?:tunnelmanager)?(?:[-_][a-z0-9_-]+)*(?:\.exe|\.service|\.app)?)(?![\w.-])",
    re.IGNORECASE,
)
WEBKIT = re.compile(r"(?:com\.apple\.WebKit\.[\w.-]+|WebKit(?:Web|Network|GPU)[\w.-]*)")
TUNNEL_CHILD = re.compile(r"(?<![\w.-])(?:amneziawg-go|wireguard-go)(?![\w.-])")
CHILD_IMAGE = re.compile(
    r"(?<![\w./-])(?:/usr/local/libexec/nelomai|/Library/PrivilegedHelperTools/ru\.nelomai\.tunnel)"
    r"/releases/[^/\s]+/engines/(?:latest|stable)/[^\s]*?/(amneziawg-go|wireguard-go)(?![\w.-])"
)
EXIT = {
    "crash": "crash",
    "native_crash": "crash",
    "crash_native": "crash",
    "initialization_failure": "crash",
    "anr": "anr",
}
REASONS = {4: "crash", 5: "crash", 6: "anr", 7: "crash"}


def hit(at, process, kind, source):
    return {"at": at, "process": process, "kind": kind, "source": source}


def instant(value, offset=0):
    if isinstance(value, (int, float)):
        return value / 1000 if value > 10**11 else value
    if not isinstance(value, str):
        return None
    if re.fullmatch(r"\d{10}(?:\.\d+)?|\d{13}", value):
        return instant(float(value))
    try:
        date = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
        if date.tzinfo is None:
            date = date.replace(tzinfo=dt.timezone(dt.timedelta(seconds=offset)))
        return date.timestamp()
    except ValueError:
        return None


def log_time(stamp, begin, offset):
    if stamp[2:3] != "-":
        return instant(stamp, offset)
    # Logcat threadtime lacks the year. Use the run's clock, including New Year.
    year = dt.datetime.fromtimestamp(begin + offset, dt.timezone.utc).year
    candidates = [instant(f"{y}-{stamp}", offset) for y in range(year - 1, year + 2)]
    return min((v for v in candidates if v is not None), key=lambda v: abs(v - begin), default=None)


LOG_LINE = re.compile(
    r"^\s*((?:\d{4}-)?\d\d-\d\d \d\d:\d\d:\d\d\.\d+|\d{10}\.\d+)"
    r"\s+(\d+)\s+(\d+)\s+[A-Z]\s+([^:]+):\s*(.*)"
)


def has_stop_logcat(body, begin, end, offset):
    raw = body.get("logcat_log")
    if not isinstance(raw, str):
        return False
    # Interval endpoints have whole-second precision. A later upload can
    # capture a nonempty ring with no records left from the original Stop.
    lower = body.get("interval_started_at_unix")
    upper = body.get("interval_ended_at_unix")
    for line in raw.splitlines():
        match = LOG_LINE.match(line)
        if not match:
            continue
        at = log_time(match[1], begin, offset)
        if at is None or not begin <= at <= end:
            continue
        if lower is not None and (type(lower) is not int or at < lower):
            continue
        if upper is not None and (type(upper) is not int or at >= upper + 1):
            continue
        return True
    return False


def android_log(raw, begin, end, offset):
    def candidate(name):
        return APP.fullmatch(name) or WEBVIEW.fullmatch(name)

    pending, found = {}, []
    for line in raw.splitlines():
        match = LOG_LINE.match(line)
        if not match:
            continue
        stamp, pid, _tid, tag, body = match.groups()
        tag = tag.strip()
        when = log_time(stamp, begin, offset)
        if when is None or not begin <= when <= end:
            continue
        if tag == "AndroidRuntime":
            if body.startswith("FATAL EXCEPTION"):
                pending[pid] = when
            match = re.match(r"Process:\s*([^, ]+),\s*PID:\s*(\d+)", body)
            if match and pid == match[2] and pid in pending:
                t = pending.pop(pid)
                if 0 <= when - t <= 5 and candidate(match[1]):
                    found.append({**hit(t, match[1], "crash", "logcat"), "pid": int(pid)})
        elif tag in ("am_crash", "am_anr"):
            fields = body.strip("[]").split(",")
            if len(fields) > 2 and candidate(fields[2].strip()):
                item = hit(when, fields[2].strip(), "anr" if tag == "am_anr" else "crash", "events")
                if fields[1].strip().isdigit():
                    item["pid"] = int(fields[1])
                found.append(item)
        else:
            if tag not in (
                "DEBUG",
                "libc",
                "ActivityManager",
                "crash_dump32",
                "crash_dump64",
            ):
                continue
            for match in re.finditer(
                r"(?:>>> |ANR in |Fatal signal .*?, pid \d+ \()"
                r"([\w.:-]+)(?=\s|\)|$)",
                body,
            ):
                if not candidate(match[1]):
                    continue
                item = hit(when, match[1], "anr" if "ANR in " in body else "crash", "logcat")
                # The sender may be crash_dump or ActivityManager.
                target = re.search(r"\bpid:?\s+([1-9]\d*)\b", body, re.IGNORECASE)
                if target:
                    item["pid"] = int(target[1])
                found.append(item)
    return found


def exit_kind(reason, number, status):
    failure = EXIT.get(reason) or REASONS.get(number)
    if failure:
        return failure
    # SIGTERM alone does not establish that the exit was requested.
    if reason == "signaled" or number == 2:
        if status in (4, 5, 6, 7, 8, 11, 31):
            return "crash"
        return "unexplained_exit"
    if reason == "exit_self" or number == 1:
        return "unexplained_exit" if status not in (0, None) else None
    if number is not None and number not in (8, 10, 11, 15, 16):
        return "unexplained_exit"
    if reason.startswith("unknown") or reason in (
        "other",
        "dependency_died",
        "freezer",
        "low_memory",
        "excessive_resource_usage",
    ):
        return "unexplained_exit"
    return None


def exit_records(raw, begin, end, offset):
    """Keep normal exits too, so PID ownership can be closed on update/force-stop."""
    if not re.search(
        "PROCESS EXIT INFO|ApplicationExitInfo|Historical Process Exit|no.*exit info",
        raw,
        re.IGNORECASE,
    ):
        raise ValueError("Android exit info unavailable")
    malformed = False
    for block in re.split(r"ApplicationExitInfo\s*#\d+:", raw)[1:]:
        proc = re.search(r"\bprocess(?:Name)?=([^\s,]+)", block)
        pid = re.search(r"\bpid=([1-9]\d*)\b", block)
        reason = re.search(r"\breason=(\d+)", block)
        stamp = re.search(r"timestamp=(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(?:\.\d+)?|\d{13})", block)
        when = instant(stamp[1], offset) if stamp else None
        status = re.search(r"\bstatus=(\d+)", block)
        if (
            not proc
            or not reason
            or when is None
            or not pid
            or (reason[1] in ("1", "2") and not status)
        ):
            malformed = True
            continue
        isolated = WEBVIEW.fullmatch(proc[1])
        if (APP.fullmatch(proc[1]) or isolated) and begin <= when <= end:
            extra = {}
            if isolated or (proc[1] == PACKAGE + ":vpn" and reason[1] == "13"):
                uid = re.search(r"\brealUid=(\d+)\b", block)
                sub = re.search(r"\bsubreason=(\d+)\b", block)
                extra = {"uid": uid[1] if uid else None, "subreason": int(sub[1]) if sub else None}
            importance = re.search(r"\bimportance=(\d+)\b", block)
            if importance:
                extra["importance"] = int(importance[1])
            yield {
                **extra,
                "at": when,
                "process": proc[1],
                "pid": int(pid[1]),
                "reason": int(reason[1]),
                "status": int(status[1]) if status else None,
            }
    if malformed:
        # Do not let one damaged record suppress a crash later in the same dump.
        raise ValueError("incomplete Android exit record")


def exit_findings(records):
    for row in records:
        kind = exit_kind("", row["reason"], row["status"])
        if kind:
            item = dict(hit(row["at"], row["process"], kind, "exit-info"), pid=row["pid"])
            if row["reason"] == 2:
                item["signal"] = row["status"]
            yield item


def exit_history(raw, begin, end, offset):
    return list(exit_findings(exit_records(raw, begin, end, offset)))


WINDOWS_SERVICE = "nelomai-windows-service"
# Access violation, illegal instruction, integer divide by zero, stack overflow,
# heap corruption, fast fail and fatal application exit. Other exits need review.
WINDOWS_CRASH_CODES = {0xC0000005, 0xC000001D, 0xC0000094, 0xC00000FD,
                       0xC0000374, 0xC0000409, 0x40000015}


def windows_service_exit(when, pid, code, source):
    kind = "crash" if code in WINDOWS_CRASH_CODES else "unexplained_exit"
    return dict(hit(when, WINDOWS_SERVICE, kind, source), pid=pid, exit_code=code)


def windows_process_name(name):
    if name.lower().removesuffix(".exe") == WINDOWS_SERVICE:
        return WINDOWS_SERVICE
    return name


def native(platform, source, number, message, when):
    # Prefer the executable to a parent directory such as /opt/Nelomai/.
    proc = next(
        (p for p in PROC.finditer(message) if not message[p.end() :].startswith(("/", "\\"))), None
    )
    child = TUNNEL_CHILD.search(message) if platform in ("linux", "macos") else None
    image = CHILD_IMAGE.search(message) if child else None
    uninstall = platform == "windows" and re.search(
        r"\\(?:AppData\\Local|Program Files(?: \(x86\))?)\\Nelomai\\uninstall\.exe\b",
        message,
        re.IGNORECASE,
    )
    if not proc and not child and not uninstall:
        return []
    application = (
        "nelomai-uninstaller" if uninstall else image[1] if image else (proc or child)[0].lower()
    )
    if platform == "windows":
        application = windows_process_name(application)
        allowed = {
            "application error": (1000,),
            "windows error reporting": (1001,),
            "application hang": (1002,),
            ".net runtime": (1026,),
            "service control manager": (7023, 7024, 7031, 7034),
        }
        if number not in allowed.get(source.lower(), ()):
            return []
        if number in (1000, 1001, 1002, 1026):
            executable = re.search(r"[\w.-]+\.exe\b", message, re.IGNORECASE)
            if (
                executable
                and not PROC.fullmatch(executable[0])
                and not (uninstall and executable[0].lower() == "uninstall.exe")
            ):
                return []
        if number == 1001 and not re.search(
            r"APPCRASH|APPHANG|BEX|CLR20r3|MoAppCrash|StackHash", message, re.IGNORECASE
        ):
            return []
        kind = "anr" if number == 1002 or "apphang" in message.lower() else "crash"
    else:
        if not re.search(
            r"segfault|dumped core|core.dump|fatal (?:error|signal)|"
            r"SIG(?:SEGV|ABRT|BUS|ILL|FPE|TRAP|KILL)|panicked at|"
            r"code=(?:killed|dumped), status=(?!15/TERM)|code=exited, status=[1-9]\d*/|status=\d+/FAILURE|"
            r"saved crash report|crashed|exited with (?:exit )?code[: ]+[1-9]\d*",
            message,
            re.IGNORECASE,
        ):
            return []
        if child and not image and not proc:
            # A bare kernel comm cannot identify which installation crashed.
            if "/" + child[0] in message:
                return []
            return [hit(when, application, "unattributed", platform)]
        kind = "crash"
    return [hit(when, application, kind, platform)]


def records(data):
    if isinstance(data, str):
        for line in data.splitlines():
            if line.lstrip().startswith(("{", "[")):
                try:
                    value = json.loads(line)
                except ValueError:  # reports can start with a partial line
                    continue
                yield from records(value)
    elif isinstance(data, list):
        for item in data:
            yield from records(item)
    elif isinstance(data, dict):
        yield data
        for item in data.values():
            if isinstance(item, (dict, list)):
                yield from records(item)


def report(body, platform, begin, end, offset):
    found = []
    if platform == "android":
        # A manual report also includes threadtime logcat in helper_log.
        # Parse independently: either tail can be truncated or absent.
        for key in ("logcat_log", "helper_log"):
            raw = body.get(key)
            if isinstance(raw, str):
                found.extend(android_log(raw, begin, end, offset))
    if platform == "windows" and isinstance(body.get("helper_log"), str):
        for line in body["helper_log"].splitlines():
            match = re.fullmatch(
                r"([0-9]{10}) tunnel process exit: pid=([1-9][0-9]{0,9}) code=([1-9][0-9]{0,9}) exit_ms=([0-9]{13})",
                line.lstrip("\ufeff"),
            )
            if (match and int(match[2]) <= 0xffffffff and int(match[3]) <= 0xffffffff
                    and match[4].startswith(match[1])):
                when = int(match[4]) / 1000
                code = int(match[3])
                if begin <= when <= end:
                    found.append(windows_service_exit(when, int(match[2]), code, "helper_log"))
    for src in ("application_log", "helper_log", "network_incidents"):
        for j in records(body.get(src)):
            name = str(j.get("kind") or j.get("event") or "").lower()
            reason = str(j.get("exit_reason", "")).lower()
            kind = exit_kind(reason, j.get("exit_reason_code"), j.get("exit_status"))
            if not kind and re.search(
                r"(?:^|[._])(?:crash|crashed|panic|anr|fatal_exception|unexpected_exit)$", name
            ):
                kind = "anr" if name.endswith("anr") else "crash"
            if not kind:
                continue
            stamp = j.get("exit_timestamp_unix_ms") or j.get("exit_timestamp_unix")
            if stamp is None and not name.endswith("previous_process_exit"):
                stamp = j.get("timestamp_unix") or j.get("timestamp")
            when = instant(stamp, offset)
            proc = str(j.get("process") or "")
            if platform == "android" and proc in ("vpn", "runtime", "ui"):
                proc = PACKAGE + (":" + proc if proc != "ui" else "")
            if not PROC.fullmatch(proc):
                proc = "unknown"
            if when is None:
                found.append(hit(begin, proc, "unattributed", src))
            elif begin <= when <= end:
                event = hit(when, proc, kind, src)
                if platform == "android" and name.endswith("previous_process_exit"):
                    pid = j.get("pid")
                    if type(pid) is int and pid > 0:
                        event["pid"] = pid
                    if kind == "unexplained_exit":
                        if reason == "signaled" or j.get("exit_reason_code") == 2:
                            event["signal"] = j.get("exit_status")
                        event["precise"] = type(j.get("exit_timestamp_unix_ms")) is int
                        # Older startup logs collapse runtime and WebView to "ui".
                        # Preserve the snapshot identity separately from exact PID matches.
                        recorded = j.get("timestamp_unix")
                        if (
                            name == "startup.android.previous_process_exit"
                            and src == "application_log" and j.get("process") in ("ui", "vpn")
                            and all(k not in j for k in ("pid", "exit_timestamp_unix_ms", "exit_reason_code"))
                            and type(recorded) is int and type(stamp) is int and 0 <= recorded - stamp <= 3
                            and type(j.get("importance")) is int and j["importance"] > 0
                            and type(j.get("exit_status")) is int
                            and (reason, j["exit_status"]) in (("other", 0), ("signaled", 9))
                        ):
                            event.update(legacy_snapshot=recorded, importance=j["importance"])
                            if type(j.get("elapsed_ms")) is int and j["elapsed_ms"] >= 0:
                                event["legacy_elapsed_ms"] = j["elapsed_ms"]
                        # StartupDiagnostics maps every non-package image to
                        # "unknown". Only the OS can establish WebView ownership.
                        if (
                            name == "startup.android.previous_process_exit"
                            and j.get("process") == "unknown"
                            and reason == "other" and j.get("exit_reason_code", 13) == 13
                            and j.get("exit_status") == 0
                        ):
                            event["isolated"] = True
                found.append(event)
    return found
