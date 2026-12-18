"""Driver measurements for real Start → HTTPS and Stop → usable Start cycles."""

import json
import os
import re
import statistics
import time
import uuid
from pathlib import Path


REPEATS = 3
SYSTEM = {"android": "tile", "macos": "tray", "windows": "tray", "linux": "tray"}
INTERFACE = {
    "android": r"tun[0-9]+",
    "macos": r"utun[0-9]+",
    "linux": r"nlm-a?wg[a-z0-9-]+",
    "windows": r"(?i)nelomai[a-z0-9-]*|neloworker-[a-z0-9-]+",
}


def matrix(platform):
    for layer in ("tic", "stray"):
        for source in ("app", SYSTEM[platform]):
            for reserve in (False, True):
                yield layer, source, reserve


def _key(row):
    layer, source, reserve = row["layer"], row["source"], row["reserve"]
    if type(reserve) is not bool or (layer, source, reserve) not in matrix(row["platform"]):
        raise ValueError("invalid action or mode")
    return f"{row['platform']}/{layer}/{source}/{'on' if reserve else 'off'}"


def _matches(sample, action):
    return (sample["action"] == action and sample["visible"] is True
            and sample["enabled"] is True)


def _folder(folder):
    path = Path(folder) if folder is not None else Path(os.environ["NELOMAI_RECEIPT"]).parent
    if (path / "local.json").exists() or (path / "done").exists():
        raise ValueError("closed interval")
    return path


def run_series(driver, *, folder=None, layers=("tic", "stray")):
    """Alternate reserve off/on within each pair. The driver owns guest cleanup."""
    folder = _folder(folder)
    platform = json.loads((folder / "started.json").read_text())["platform"]
    for attempt in range(1, REPEATS + 1):
        for layer, source, reserve in matrix(platform):
            if layer in layers:
                driver.prepare(layer, reserve, source, attempt)
                result = measure(layer, reserve, source, start=driver.start,
                                 stop=driver.stop, button=driver.button, folder=folder)
                print(platform, layer, source, reserve, attempt, result, flush=True)
                driver.confirm_stopped()


def _fields(data, *names):
    # Never persist arbitrary driver state, request headers or window contents.
    return {name: data[name] for name in names}


def _button(read):
    return _fields(read(), "at_ms", "action", "visible", "enabled")


def measure(layer, reserve, source, *, start, stop, button, folder=None, timeout=60):
    """Run one driver cycle. All callbacks use guest epoch milliseconds.

    start(source) drives the real control, confirms HTTPS and returns evidence.
    stop(source) dispatches the real Stop and returns its input evidence immediately.
    button() reads the live app button, including while it is disabled.
    """
    folder = _folder(folder)
    identity = json.loads((folder / "started.json").read_text())
    row = {k: identity[k] for k in ("case", "platform", "artifact_sha256", "plan_sha256")}
    row.update(layer=layer, reserve=reserve, source=source)
    _key(row)
    directory = folder / "actions"
    directory.mkdir(mode=0o700, exist_ok=True)
    # Reserve the attempt before the first input. An interruption must remain visible.
    path = directory / (uuid.uuid4().hex + ".json")
    with path.open("x", encoding="utf-8") as out:
        try:
            row["start"] = _fields(start(source), "input_ms", "request_ms", "https_ms",
                                   "interface", "confirmed", "http_status", "layer", "reserve", "source", "panel_primary_id")
            row["before"] = _button(button)
            if not _matches(row["before"], "stop"):
                raise ValueError("no enabled Stop before input")
            row["stop"] = _fields(stop(source), "input_ms", "source")
            deadline = time.monotonic() + timeout
            samples = row["samples"] = []
            while time.monotonic() < deadline:
                sample = _button(button)
                samples.append(sample)
                if time.monotonic() <= deadline and _matches(sample, "start"):
                    row["complete"] = True
                    return durations(row, identity)
                time.sleep(.1)
            raise TimeoutError("Start did not become available")
        finally:
            json.dump(row, out, allow_nan=False)


def durations(row, identity):
    """Recompute from raw observations, including when rechecking a finished run."""
    for field in ("case", "platform", "artifact_sha256", "plan_sha256"):
        if row[field] != identity[field]:
            raise ValueError("wrong scenario or build")
    _key(row)
    start = row["start"]
    if (row["complete"] is not True or start["source"] != row["source"]
            or row["stop"]["source"] != row["source"] or start["layer"] != row["layer"]
            or start["reserve"] is not row["reserve"]):
        raise ValueError("wrong input, applied mode or incomplete attempt")
    if type(start["panel_primary_id"]) is not int or start["panel_primary_id"] <= 0:
        raise ValueError("unconfirmed primary server")
    if (start["http_status"] != 200 or start["confirmed"] is not True
            or not re.fullmatch(INTERFACE[row["platform"]], start["interface"])):
        raise ValueError("missing confirmed tunnel HTTPS")
    before = row["before"]
    samples = row["samples"]
    if not _matches(before, "stop") or not samples or not _matches(samples[-1], "start"):
        raise ValueError("no Stop to enabled Start transition")
    tap, request, https = start["input_ms"], start["request_ms"], start["https_ms"]
    stop = row["stop"]["input_ms"]
    times = [tap, request, https, before["at_ms"], stop, *(s["at_ms"] for s in samples)]
    if (any(type(t) is not int for t in times) or times != sorted(times)
            or tap < identity["begin"] * 1000 or request >= https or stop >= times[-1]
            or ("end" in identity and times[-1] > identity["end"] * 1000)):
        raise ValueError("inconsistent guest times")
    first = next(s["at_ms"] for s in samples if _matches(s, "start"))
    if first != times[-1]:
        raise ValueError("samples continued past first usable Start")
    return {"start_https_ms": https - tap, "stop_start_enabled_ms": first - stop}


def summarize(output, cases, plan_sha256):
    """Include every attempt and every required mode, even when no driver ran."""
    groups = {}
    for platform in SYSTEM:
        for layer, source, reserve in matrix(platform):
            key = _key(dict(platform=platform, layer=layer, source=source, reserve=reserve))
            groups[key] = []
    invalid = []
    intervals = {platform: [] for platform in SYSTEM}
    primary = {}
    order = {}
    for name, case in cases.items():
        folder = output / name
        if not re.fullmatch(r"[a-zA-Z0-9_-]+", name):
            raise ValueError("invalid case name")
        identity = None
        for path in sorted((folder / "actions").glob("*.json")):
            try:
                if identity is None:
                    identity = json.loads((folder / "local.json").read_text())
                if (identity["plan_sha256"] != plan_sha256 or identity["case"] != name
                        or identity["platform"] != case["platform"] or "end" not in identity):
                    raise ValueError("wrong scenario")
                row = json.loads(path.read_text())
                result = durations(row, identity)
                server = row["start"]["panel_primary_id"]
                pair = (row["platform"], row["layer"])
                primary.setdefault(pair, set()).add(server)
                order.setdefault((*pair, row["source"]), []).append((row["start"]["input_ms"], row["reserve"]))
                intervals[row["platform"]].append((row["start"]["input_ms"], row["samples"][-1]["at_ms"]))
                groups[_key(row)].append(dict(case=name, file=path.name, input_ms=row["start"]["input_ms"],
                                              ready_ms=row["samples"][-1]["at_ms"], panel_primary_id=server, **result))
            except (ValueError, KeyError, TypeError, IndexError, OSError) as exc:
                invalid.append({"file": str(path.relative_to(output)), "error": type(exc).__name__})
    for platform, spans in intervals.items():
        spans.sort()
        if any(a[1] >= b[0] for a, b in zip(spans, spans[1:])):
            invalid.append({"platform": platform, "error": "overlapping or repeated actions"})
    for pair, servers in primary.items():
        if len(servers) != 1:
            invalid.append({"series": "/".join(pair), "error": "different primary servers"})
    for key, attempts in order.items():
        attempts.sort()
        if any(a[1] == b[1] for a, b in zip(attempts, attempts[1:])):
            invalid.append({"series": "/".join(key), "error": "non-alternating reserve"})
    missing, series = [], {}
    for key, rows in groups.items():
        rows.sort(key=lambda r: r["input_ms"])
        if len(rows) < REPEATS:
            missing.append(key)
        series[key] = {
            "samples": rows,
            "medians": {metric: statistics.median(r[metric] for r in rows)
                        for metric in ("start_https_ms", "stop_start_enabled_ms")} if rows else {},
        }
    return {"status": "INCOMPLETE" if invalid or missing else "PASS",
            "invalid": invalid, "missing": missing, "series": series}
