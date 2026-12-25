"""Run with python3 -B -m unittest discover -s scripts/tests -p test_acceptance_crashes.py."""

import datetime as dt
import hashlib
import json
import os
import shlex
import subprocess
import sys
import tempfile
import threading
import unittest
from contextlib import contextmanager, nullcontext
from pathlib import Path
from types import SimpleNamespace
from typing import ClassVar
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "acceptance"))
import audit
import collect
import events
import panel
import linux_stop_https

T = int(dt.datetime(2026, 12, 11, 18, 13, 13, tzinfo=dt.timezone.utc).timestamp())
PACKAGE = "ru.nelomai.client"


def fatal(process, at="12-11 21:13:13.243", pid=27757):
    tag = f"{at} {pid} 1246 E AndroidRuntime: "
    return (
        tag
        + "FATAL EXCEPTION: nelomai-tunnel\n"
        + tag
        + f"Process: {process}, PID: {pid}\n"
        + tag
        + "w3.c6\n"
        + tag
        + "at w3.I2.a(SourceFile:67)\n"
    )


class Android(unittest.TestCase):
    def scan(self, body):
        return events.report(body, "android", T - 5, T + 10, 10800)

    def test_signed_out_and_stopped_do_not_hide_vpn_crash(self):
        found = self.scan({"trigger": "tunnel_stopped", "logcat_log": fatal(PACKAGE + ":vpn")})
        self.assertEqual([(e["process"], e["kind"]) for e in found], [(PACKAGE + ":vpn", "crash")])
        self.assertAlmostEqual(found[0]["at"], T + 0.243, places=3)

    def test_embedded_logcat_survives_missing_attachment_and_deduplicates(self):
        raw = fatal(PACKAGE + ":vpn")
        body = {"helper_log": "[persistent.previous]\n[persistent.current]\n[logcat]\n" + raw}
        for attachment in (None, raw):
            body["logcat_log"] = attachment
            hits = audit.distinct(self.scan(body))
            self.assertEqual(
                [(e["process"], e["kind"]) for e in hits], [(PACKAGE + ":vpn", "crash")]
            )

    def test_package_and_any_child_not_foreign_or_old_events(self):
        logs = fatal("ru.nelomai.client2:vpn") + fatal(PACKAGE, "12-10 21:13:13.243")
        self.assertFalse(self.scan({"logcat_log": logs}))
        for suffix in ("", ":runtime", ":vpn", ":new_worker"):
            with self.subTest(suffix=suffix):
                self.assertEqual(
                    self.scan({"logcat_log": fatal(PACKAGE + suffix)})[0]["process"],
                    PACKAGE + suffix,
                )

    def test_rapid_restarts_do_not_merge_two_crashed_processes(self):
        proc = PACKAGE + ":vpn"
        raw = f"{T}.090 8 9 F DEBUG : >>> {proc} <<<\n"
        for pid in (42, 43):
            raw += fatal(proc, f"{T}.1{pid}", pid)
            raw += f"{T}.2{pid} 12 12 I am_crash: [0,{pid},{proc},0]\n"
            raw += f"{T}.3{pid} 12 12 I am_anr: [0,{pid},{proc},0]\n"
            raw += f"{T}.4{pid} 12 12 F DEBUG: pid: {pid}, tid: 4 >>> {proc} <<<\n"
        found = audit.distinct(self.scan({"logcat_log": raw}))
        self.assertCountEqual(
            [(e["kind"], e.get("pid")) for e in found],
            [(kind, pid) for kind in ("crash", "anr") for pid in (42, 43)],
        )

    def test_native_anr_and_other_process_interleaved(self):
        text = (
            f"{T}.130 3 4 E AndroidRuntime: FATAL EXCEPTION: main\n"
            f"{T}.131 6 7 E AndroidRuntime: Process: {PACKAGE}, PID: 6\n"
            f"{T}.140 8 9 F DEBUG : pid: 3, tid: 4 >>> {PACKAGE}:runtime <<<\n"
            f"{T}.160 3 4 E ActivityManager: ANR in {PACKAGE}:vpn (a)\n"
        )
        found = self.scan({"logcat_log": text})
        self.assertEqual(
            {(e["kind"], e["process"]) for e in found},
            {("crash", PACKAGE + ":runtime"), ("anr", PACKAGE + ":vpn")},
        )

    def test_exit_info_uses_exit_time_not_next_boot_and_keeps_real_reason(self):
        def event(reason, when):
            return {
                "event": "tunnel.previous_process_exit",
                "timestamp_unix": T + 1,
                "exit_timestamp_unix_ms": when * 1000,
                "process": "vpn",
                "exit_reason": reason,
            }

        data = {
            "helper_log": "\n".join(
                json.dumps(event(r, t))
                for r, t in [
                    ("crash", T - 6),
                    ("exit_self", T),
                    ("user_requested", T),
                    ("permission_change", T),
                ]
            )
        }
        self.assertFalse(self.scan(data))
        data["helper_log"] += "\n" + json.dumps(event("native_crash", T))
        self.assertEqual(self.scan(data)[0]["at"], T)
        data = {
            "application_log": json.dumps(
                {
                    "kind": "startup.android.previous_process_exit",
                    "process": "ui",
                    "exit_reason": "anr",
                    "exit_timestamp_unix": T,
                    "timestamp_unix": T + 500,
                }
            )
        }
        self.assertEqual(self.scan(data)[0]["kind"], "anr")

    def test_exit_history_with_pid_reuse(self):
        raw = (
            "ApplicationExitInfo #0:\n  timestamp=2026-12-11 21:13:13.243 pid=37 "
            "process=ru.nelomai.client:vpn reason=4 (CRASH) status=0\n"
            "ApplicationExitInfo #1:\n  timestamp=2026-12-11 21:13:15.001 pid=37 "
            "process=ru.nelomai.client reason=10 (USER REQUESTED) status=0\n"
        )
        hits = events.exit_history(raw, T - 2, T + 6, 10800)
        self.assertEqual([x["process"] for x in hits], [PACKAGE + ":vpn"])

    def test_previous_december_in_january(self):
        new_year = dt.datetime(2027, 1, 1, tzinfo=dt.timezone.utc).timestamp()
        rows = events.android_log(
            fatal(PACKAGE, "12-31 23:59:59.600"), new_year - 2, new_year + 2, 0
        )
        self.assertEqual(len(rows), 1)


class AndroidTermination(unittest.TestCase):
    marker = f"{T}.000 1 1 I NelomaiQA: start\n"
    ui = f"{T}.001 1 1 I am_proc_start: [0,42,10001,{PACKAGE},activity]\n"
    child = f"{T}.020 1 1 I am_proc_start: [0,51,10001,{PACKAGE}:vpn,service]\n"
    recycle = f"{T}.090 51 51 I NelomaiTunnel: service.process_recycled\n"
    signal = f"{T}.100 42 53 I Process : Sending signal. PID: 51 SIG: 9\n"
    death = f"{T}.115 1 1 I am_proc_died: [0,51,{PACKAGE}:vpn,0,0]\n"
    log = marker + ui + child + signal + death
    raw = (
        f"ApplicationExitInfo #0:\n  timestamp={T}120 pid=51 "
        f"process={PACKAGE}:vpn reason=2 (SIGNALED) status=9\n"
    )
    payload: ClassVar[dict] = {
        "kind": "startup.android.previous_process_exit",
        "process": "vpn",
        "pid": 51,
        "exit_timestamp_unix_ms": T * 1000 + 120,
        "exit_timestamp_unix": T,
        "exit_reason": "signaled",
        "exit_status": 9,
    }

    def verdict(self, log, raw, panel=(), **options):
        errors = []
        found = collect.android_events(log, raw, "start", T, T + 5, 0, errors, **options)
        report = {"id": "1234abcd", "sha256": "c" * 64, "trigger": "tunnel_stopped"}
        report["events"] = events.report(
            {"application_log": "\n".join(map(json.dumps, panel))}, "android", T, T + 5, 0
        )
        return audit.compare(
            {"platform": "android", "events": found, "errors": errors, "driver_exit": 0},
            {"receipt": True, "reports": [report]},
        )

    def test_preexisting_renderer_fault_cannot_vanish_or_prove_ownership(self):
        image = "com.google.android.webview:sandboxed_process0:org.chromium.content.app.SandboxedProcessService0:0"
        case = {"platform": "android", "guest": ["adb", "-s", "qa"]}
        with patch.object(collect.secrets, "token_hex", return_value="start"), patch.object(
            collect, "execute", side_effect=[f"{T} +0000\n51 {image}", self.marker.replace("start", "qa-start")]
        ):
            baseline = collect.capture(case)
        initial = baseline["processes"]
        self.assertEqual(initial, {51: image})
        self.assertEqual(self.verdict(
            self.marker, "PROCESS EXIT INFO", initial=initial, final={}
        )["status"], "INCOMPLETE")
        anr = f"{T}.110 1 1 I am_anr: [0,51,{image},0]\n"
        self.assertEqual(self.verdict(
            self.marker + anr, "PROCESS EXIT INFO", initial=initial, final={51: image}
        )["status"], "INCOMPLETE")
        report = {"id": "1234abcd", "sha256": "c" * 64, "trigger": "tunnel_stopped",
                  "events": events.android_log(anr, T, T+2, 0)}
        row = dict(platform="android", begin=T, end=T+2, offset=0, lifecycle=[],
                   processes_before=initial, events=[], errors=[], driver_exit=0)
        self.assertEqual(audit.compare(row, {"receipt": True, "reports": [report]})["status"], "INCOMPLETE")
        # A foreign process reused the PID before this fault.
        row["lifecycle"] = []
        row["processes_before"] = {}
        self.assertEqual(audit.compare(row, {"receipt": True, "reports": [report]})["status"], "INCOMPLETE")
        service = events.WEBVIEW.fullmatch(image)[1]
        foreign = f"{T}.050 1 1 I am_proc_start: [0,51,99001,{image},,{{unrelated.app/{service}}}]"
        row["processes_before"] = initial
        row["lifecycle"] = [collect.android_exits.lifecycle_line(foreign)]
        self.assertNotIn("unrelated.app", row["lifecycle"][0])
        self.assertEqual(audit.compare(row, {"receipt": True, "reports": [report]})["status"], "PASS")

    def test_preexisting_renderer_loss_requires_exit_evidence(self):
        image = "com.google.android.webview:sandboxed_process0:org.chromium.content.app.SandboxedProcessService0:0"
        death = f"{T}.134 1 1 I am_proc_died: [0,51,{image},0,10]\n"
        reuse = f"{T}.150 1 1 I am_proc_start: [0,51,10005,other,service]\n"
        for trailer, final, expected in [
            ("", {51: image}, "PASS"),
            (death, {}, "INCOMPLETE"),
            ("", {}, "INCOMPLETE"),
            (reuse, {51: image}, "INCOMPLETE"),
        ]:
            with self.subTest(trailer=trailer, final=final):
                verdict = self.verdict(self.marker + trailer, "PROCESS EXIT INFO",
                                       initial={51: image}, final=final)
                self.assertEqual(verdict["status"], expected)

    def test_renderer_death_without_observed_owner_cannot_pass(self):
        service = "org.chromium.content.app.SandboxedProcessService0:0"
        image = "com.google.android.webview:sandboxed_process0:" + service
        death = f"{T}.134 1 1 I am_proc_died: [0,51,{image},0,10]"
        unknown = f"{T}.010 1 1 I am_proc_start: [0,51,99003,{image},service]"
        foreign = f"{T}.010 1 1 I am_proc_start: [0,51,99003,{image},,{{unrelated.app/{service}}}]"
        for lines, expected in [
            ([death], "INCOMPLETE"), ([unknown, death], "INCOMPLETE"),
            ([foreign, death], "PASS"), ([foreign, unknown, death], "INCOMPLETE"),
        ]:
            with self.subTest(lines=lines):
                lifecycle = [collect.android_exits.lifecycle_line(line) for line in lines]
                result = self.verdict(self.marker, "PROCESS EXIT INFO", initial={}, final={}, lifecycle=lifecycle)
                self.assertEqual(result["status"], expected)

    def test_reused_vpn_pid_requires_owned_webview_and_manager_kill(self):
        service = "org.chromium.content.app.SandboxedProcessService0:0"
        image = "com.google.android.webview:sandboxed_process0:" + service
        start = f"{T}.210 1 1 I am_proc_start: [0,51,99003,{image},,{{{PACKAGE}/{service}}}]\n"
        kill = f"{T}.320 1 1 I am_kill: [0,51,{image},0,isolated not needed,0]\n"
        death = f"{T}.334 1 1 I am_proc_died: [0,51,{image},0,10]\n"
        raw = self.raw + (f"ApplicationExitInfo #1: timestamp={T}320 pid=51 realUid=10001 "
                          f"process={PACKAGE}:vpn reason=13 subreason=17 status=0")
        panel = [self.payload, dict(self.payload, exit_reason="other", exit_status=0,
                                    exit_timestamp_unix_ms=T*1000+320)]
        log = self.log + start + kill + death
        self.assertIn("am_kill:I", collect.LOGCAT_ARGS)
        result = self.verdict(log, raw, panel)
        self.assertEqual(result["status"], "PASS", result)
        self.assertIn(image, [m["local"].get("resolved_process") for m in result["matched"]])
        sanitize = collect.android_exits.lifecycle_line
        self.assertEqual(self.verdict(log, raw, panel, lifecycle=[sanitize(kill)])["status"], "PASS")
        for extra in (kill.replace("isolated not needed", "another reason"),
                      kill.replace("isolated not needed", "another reason,extra"),
                      kill.replace("320 1 1", "320 2 1")):
            conflict = log.replace(kill, kill+extra)
            self.assertEqual(self.verdict(conflict, raw, panel)["status"], "INCOMPLETE")
            self.assertNotIn("another reason", sanitize(extra))
            self.assertEqual(self.verdict(log, raw, panel, lifecycle=[sanitize(extra)])["status"],
                             "INCOMPLETE")
        for bad in (log.replace(kill, ""), log.replace(kill, kill*2), log.replace(death, ""),
                    log.replace("320 1 1", "320 2 1"), log.replace(".320", ".319"),
                    log.replace("isolated not needed", "other"), log.replace(PACKAGE+"/", "other/"),
                    log.replace(self.signal, ""), log.replace("99003", "10001")):
            self.assertNotEqual(self.verdict(bad, raw, panel)["status"], "PASS")
        for bad in (raw.replace("10001", "10002"), raw.replace("=17", "=18"), raw.replace("status=0", "status=1")):
            self.assertNotEqual(self.verdict(log, bad, panel)["status"], "PASS")
        for reason in (4, 5, 6):
            self.assertEqual(self.verdict(log, raw.replace("reason=13", f"reason={reason}"), panel)["status"], "FAIL")

    def test_isolated_webview_needs_owned_lifetime_and_exact_exit(self):
        service = "org.chromium.content.app.SandboxedProcessService0:0"
        image = "com.google.android.webview:sandboxed_process0:" + service
        start = f"{T}.010 1 1 I am_proc_start: [0,51,99003,{image},,{{{PACKAGE}/{service}}}]\n"
        death = f"{T}.134 1 1 I am_proc_died: [0,51,{image},0,10]\n"
        raw = (
            f"ApplicationExitInfo #0: timestamp={T}120 pid=51 realUid=99003 packageUid=10207 "
            f"process={image} reason=13 (OTHER KILLS BY SYSTEM) "
            "subreason=17 (ISOLATED NOT NEEDED) status=0"
        )
        panel = dict(self.payload, process="unknown", exit_reason="other", exit_status=0)
        lifecycle = [collect.android_exits.lifecycle_line(line) for line in (start, death)]
        result = self.verdict(self.marker, raw, [panel], lifecycle=lifecycle, final={})
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["matched"][0]["local"]["process"], image)
        log = self.marker + start + death
        for bad in (
            log.replace(PACKAGE, PACKAGE + "2"), log.replace("99003", "99004"),
            log.replace(start, ""), log.replace(death, ""), log.replace(".134", ".099"),
            log.replace(death, start.replace(".010", ".090").replace(PACKAGE, "other") + death),
        ):
            self.assertEqual(self.verdict(bad, raw, [panel])["status"], "INCOMPLETE")
        for key, value in (("subreason=17", "subreason=18"), ("status=0", "status=1")):
            self.assertEqual(self.verdict(log, raw.replace(key, value), [panel])["status"], "INCOMPLETE")
        for change in ({"pid": 52}, {"exit_timestamp_unix_ms": T * 1000 + 121},
                       {"exit_reason": "low_memory"}, {"exit_status": 2}, {"process": "vpn"}):
            self.assertEqual(self.verdict(log, raw, [panel, dict(panel, **change)])["status"], "INCOMPLETE")
        failure = raw.replace("reason=13", "reason=5")
        self.assertEqual(self.verdict(log, failure, [panel])["status"], "FAIL")
        anr = f"{T}.110 1 1 I am_anr: [0,51,{image},0]\n"
        self.assertEqual(self.verdict(log + anr, raw, [panel])["status"], "FAIL")
        unknown = anr.replace(",51,", ",52,")
        self.assertEqual(self.verdict(log + unknown, raw, [panel])["status"], "INCOMPLETE")
        foreign = start.replace(",51,", ",52,").replace(PACKAGE, "unrelated.app")
        self.assertEqual(self.verdict(log + foreign + unknown, raw, [panel])["status"], "PASS")
        late = f"{T}.210 12 12 F DEBUG: pid: 51, tid: 4 >>> {image} <<<\n"
        self.assertEqual(self.verdict(log + late, raw, [panel])["status"], "INCOMPLETE")
        reused = f"{T}.190 1 1 I am_proc_start: [0,51,10005,other,service]\n"
        self.assertEqual(self.verdict(log + reused + late, raw, [panel])["status"], "INCOMPLETE")
        # A manual report may be the only source of a renderer crash.
        row = dict(platform="android", begin=T, end=T+5, offset=0, lifecycle=lifecycle,
                   events=[result["matched"][0]["local"]], errors=[], driver_exit=0)
        row["lifecycle"] = [*lifecycle, collect.android_exits.lifecycle_line(foreign)]
        for pid, status in ((51, "FAIL"), (52, "PASS"), (53, "INCOMPLETE")):
            report = dict(result["reports"][0])
            report["events"] = events.report(
                {"application_log": json.dumps(panel), "logcat_log": fatal(image, f"{T}.110", pid)},
                "android", T, T+5, 0,
            )
            reply = {"receipt": True, "reports": [report]}
            self.assertEqual(audit.compare(row, reply)["status"], status)
        self.assertEqual(self.verdict(
            self.marker + start, "PROCESS EXIT INFO", final={51: image}
        )["status"], "PASS")

    def test_exact_signal_and_repeated_startup_records(self):
        for role in ("vpn", "runtime"):
            with self.subTest(role=role):
                payload = dict(self.payload, process=role)
                out = self.verdict(
                    self.log.replace(":vpn", ":" + role),
                    self.raw.replace(":vpn", ":" + role),
                    [payload, payload],
                )
                self.assertEqual(out["status"], "PASS")
                self.assertEqual(len(out["matched"]), 1)
                evidence = out["matched"][0]["local"]
                self.assertEqual(evidence["kind"], "expected_exit")
                self.assertEqual((evidence["sender_pid"], evidence["pid"]), (42, 51))
                self.assertEqual(evidence["sender"], PACKAGE)

    def test_pid_reuse_wrong_target_signal_or_sender_are_not_explained(self):
        for original, replacement in (
            (self.ui, ""),
            (self.child, ""),
            (self.death, ""),
            ("PID: 51", "PID: 52"),
            ("SIG: 9", "SIG: 15"),
            (",51,10001,", ",51,20002,"),
            (":vpn,0,0", ":runtime,0,0"),
            (self.ui, self.ui.replace(PACKAGE, PACKAGE + "2")),
            (self.signal, self.signal + self.signal),
            (self.signal, self.ui.replace(PACKAGE, "other") + self.signal),
            (self.signal, self.signal + self.child.replace(".020", ".105")),
            (self.signal, f"{T}.070 1 1 I am_proc_died: [0,42,{PACKAGE}]\n" + self.signal),
        ):
            with self.subTest(replacement=replacement):
                out = self.verdict(self.log.replace(original, replacement), self.raw)
                self.assertEqual(out["status"], "INCOMPLETE")
        for at in (T * 1000 + 99, T * 1000 + 2100):
            with self.subTest(at=at):
                raw = self.raw.replace(str(T * 1000 + 120), str(at))
                self.assertEqual(self.verdict(self.log, raw)["status"], "INCOMPLETE")

    def test_vpn_self_kill_requires_fresh_recycle_in_that_process(self):
        signal = self.signal.replace("42 53", "51 51")
        for marker in (
            "",
            self.recycle.replace("51 51", "52 52"),
            self.recycle.replace(".090", ".101"),
        ):
            log = self.log.replace(self.signal, marker + signal)
            self.assertEqual(self.verdict(log, self.raw)["status"], "INCOMPLETE")
        log = self.log.replace(self.signal, self.recycle + signal)
        self.assertEqual(self.verdict(log, self.raw)["status"], "PASS")
        stale = log.replace(f"{T}.1", f"{T + 1}.1").replace(".090", ".100")
        raw = self.raw.replace(f"{T}120", f"{T + 1}120")
        self.assertEqual(self.verdict(stale, raw)["status"], "INCOMPLETE")
        log = log.replace(":vpn", ":runtime")
        raw = self.raw.replace(":vpn", ":runtime")
        self.assertEqual(self.verdict(log, raw)["status"], "INCOMPLETE")

    def test_orderly_self_exit_requires_correct_lifetime_reason_and_thread(self):
        for role, code in (
            ("runtime", "runtime.finished"),
            ("runtime", "runtime.relaunch"),
            ("vpn", "vpn.retired"),
            ("vpn", "vpn.tile_retired"),
        ):
            marker = f"{T}.090 51 51 I NelomaiExit: {code}\n"
            signal = self.signal.replace("42 53", "51 51")
            raw = self.raw.replace(":vpn", ":" + role)
            log = self.log.replace(":vpn", ":" + role).replace(self.signal, marker + signal)
            self.assertEqual(self.verdict(log, raw)["status"], "PASS")
            for bad in (
                log.replace(marker, ""),
                log.replace("51 51 I Process", "51 93 I Process"),
                log.replace(code, "vpn.retired" if role == "runtime" else "runtime.finished"),
            ):
                self.assertEqual(self.verdict(bad, raw)["status"], "INCOMPLETE")

    def test_panel_must_identify_the_same_exit_even_with_another_exact_match(self):
        for change in (
            {"exit_reason": "other"},
            {"exit_status": 1},
            {"pid": 52},
            {"pid": None},
            {"process": "ui"},
            {"exit_timestamp_unix_ms": None},
            {"exit_timestamp_unix_ms": T * 1000 + 121},
        ):
            with self.subTest(change=change):
                out = self.verdict(self.log, self.raw, [self.payload, {**self.payload, **change}])
                self.assertEqual(out["status"], "INCOMPLETE")
                self.assertEqual(len(out["panel_only"]), 1)
        for reason in ("crash", "native_crash", "anr"):
            bad = dict(self.payload, exit_reason=reason)
            self.assertEqual(self.verdict(self.log, self.raw, [bad])["status"], "FAIL")
        self.assertEqual(
            self.verdict(self.log + fatal(PACKAGE + ":vpn", f"{T}.200"), self.raw)["status"], "FAIL"
        )

    def test_suspended_vpn_exit_counts_only_awake_time(self):
        module = collect.android_exits
        name = PACKAGE + ":vpn"
        lines = [
            f"{T}.100 567 600 I am_proc_start: [0,51,10005,{name},service]",
            f"{T}.200 51 51 I NelomaiTunnel: service.process_recycled",
            f"{T}.200 567 601 I am_freeze: [51,{name}]",
            f"{T+85}.615 567 602 I am_unfreeze: [51,{name},6]",
            f"{T+85}.617 51 51 I Process: Sending signal. PID: 51 SIG: 9",
            f"{T+85}.621 567 601 I am_proc_died: [0,51,{name}]",
        ]
        def verdict(log):
            history = [dict(pid=51, process=name, at=T+85.620, reason=2, status=9)]
            clean = module.merge_lifecycle([], "\n".join(log))
            return module.correlate(clean, T, T+90, 0, {}, {}, history, [])[0]["kind"]
        self.assertEqual(verdict(lines), "expected_exit")
        earlier = [lines[2].replace(".200", ".120"), lines[3].replace(f"{T+85}.615", f"{T}.150")]
        self.assertEqual(verdict(lines[:1]+earlier+lines[1:]), "expected_exit")
        history = [dict(pid=51, process=name, at=T+85.620, reason=2, status=9)]
        prior = module.merge_lifecycle([], "\n".join(lines))
        found = module.correlate(prior, T+.15, T+90, 0, {51:name}, {}, history, [])
        self.assertEqual(found[0]["kind"], "expected_exit")
        for idx, change in [(2,""), (3,""), (3,lines[3].replace("567","568")),
                            (2,lines[2].replace("51,", "52,")),
                            (3,lines[3].replace("615","617").replace(str(T+85),str(T+84))),
                            (4,lines[4].replace("51 51", "51 81"))]:
            self.assertEqual(verdict(lines[:idx]+[change]+lines[idx+1:]), "unexplained_exit")

    def test_webview_alive_at_baseline_requires_a_matching_surviving_launch(self):
        service = "org.chromium.content.app.SandboxedProcessService0:0"
        image = "com.google.android.webview:sandboxed_process0:" + service
        start = f"{T-5}.010 567 600 I am_proc_start: [0,51,99003,{image},,{{unrelated.app/{service}}}]"
        death = f"{T-2}.134 567 600 I am_proc_died: [0,51,{image}]"
        def baseline(raw):
            return collect.android_exits.baseline_launches(raw, T, {51:image})
        lines = baseline(start)
        self.assertEqual(len(lines), 1)
        self.assertNotIn("unrelated.app", lines[0])
        self.assertFalse(baseline(start+"\n"+death))
        self.assertFalse(baseline(start+"\n"+start.replace(str(T-5), str(T-1)).replace(image,"other")))
        self.assertFalse(baseline(start.replace(str(T-5),str(T+1))))
        gone = death.replace(str(T-2), str(T+1))
        for owner, expected in [("unrelated.app","PASS"), (PACKAGE,"INCOMPLETE")]:
            log = baseline(start.replace("unrelated.app",owner))
            out = self.verdict(self.marker, "PROCESS EXIT INFO", initial={51:image}, final={},
                               lifecycle=log+[collect.android_exits.lifecycle_line(gone)])
            self.assertEqual(out["status"], expected)

    def test_legacy_switch_needs_a_unique_os_cohort_and_shared_sender(self):
        def logged(role, importance):
            return dict(kind="startup.android.previous_process_exit", process=role,
                        timestamp_unix=T+1, exit_timestamp_unix=T, importance=importance,
                        exit_reason="signaled", exit_status=9)

        records = [logged("vpn", 300), logged("ui", 100)]
        history = [dict(pid=51, process=PACKAGE+":vpn", reason=2, status=9, at=T+.1, importance=300),
                   dict(pid=52, process=PACKAGE+":runtime", reason=2, status=9, at=T+.2, importance=100)]
        local = [dict(r, source="exit-info", kind="expected_exit", sender=PACKAGE,
                      sender_pid=42, signal=9) for r in history]

        def check(entries=records, exits=history, findings=local, repeat=False):
            remote = events.report({"application_log":"\n".join(map(json.dumps, entries))}, "android", T, T+2, 0)
            report = dict(id="deadbeef", sha256="d"*64, trigger="tunnel_stopped", events=remote)
            return audit.compare(dict(platform="android", events=findings, exit_history=exits,
                                      errors=[], driver_exit=0), dict(receipt=True, reports=[report] + (
                                          [dict(report, id="abcdefff", sha256="e"*64,
                                                events=[dict(x) for x in remote[:1 if repeat=="partial" else None]])]
                                          if repeat else [])))

        good = check()
        self.assertEqual(good["status"], "PASS")
        self.assertEqual(len(good["legacy_cohorts"]), 2)
        self.assertFalse(good["matched"])
        repeated = check(repeat=True)
        self.assertFalse(repeated["local_only"])
        partial = check(repeat="partial")
        self.assertEqual(partial["status"], "PASS")
        self.assertEqual(partial["legacy_cohorts"][0]["report_ids"], ["deadbeef", "abcdefff"])
        self.assertEqual(len(repeated["legacy_cohorts"]), 2)
        self.assertEqual(repeated["legacy_cohorts"][0]["report_ids"], ["deadbeef", "abcdefff"])
        precise = [dict(x, pid=r["pid"], process=role, exit_timestamp_unix_ms=int(r["at"]*1000))
                   for x,r,role in zip(records,history,("vpn","runtime"))]
        mixed = check(records+precise)
        self.assertEqual(len(mixed["matched"]), 2)
        self.assertFalse(mixed["legacy_cohorts"])
        across = [dict(records[0], elapsed_ms=110), dict(records[1], timestamp_unix=T+2, elapsed_ms=113)]
        self.assertEqual(check(across)["status"], "PASS")
        self.assertEqual(check([across[0], dict(across[1], elapsed_ms=2)])["status"], "INCOMPLETE")
        reset = [dict(records[0], elapsed_ms=110), dict(records[1], elapsed_ms=2)]
        self.assertEqual(check(reset)["status"], "INCOMPLETE")
        repeated_snapshot = [dict(x, timestamp_unix=T+2) for x in records]
        for bad in (check(records[:1]), check([*records, records[0]]), check(records+repeated_snapshot),
                    check(exits=history+[dict(history[0], pid=55)]),
                    check([records[0],dict(records[1], importance=300)]),
                    check([records[0],dict(records[1], pid=52)]),
                    check(findings=[local[0], dict(local[1], sender_pid=43)])):
            self.assertEqual(bad["status"], "INCOMPLETE")
        self.assertEqual(check(findings=[local[0],dict(local[1],kind="crash")])["status"],"FAIL")

    def test_legacy_three_exits_across_slow_switch(self):
        names = [PACKAGE+":vpn", PACKAGE+":vpn", PACKAGE+":runtime"]
        stamps = [T+.59, T+1.79, T+1.85]
        local = [dict(at=t, pid=40+i, process=p, signal=9, sender_pid=33, sender=PACKAGE,
                      source='exit-info', kind='expected_exit') for i,(p,t) in enumerate(zip(names,stamps))]
        history = [dict(at=e['at'], pid=e['pid'], process=e['process'], importance=100,
                        status=9, reason=2) for e in local]
        remote = [dict(at=int(e['at']), process=e['process'] if i!=2 else PACKAGE, importance=100,
                       signal=9, source="application_log", kind="unexplained_exit",
                       legacy_snapshot=T+3, legacy_elapsed_ms=i+1) for i,e in enumerate(local)]
        def check(entries=remote, findings=local, rows=history):
            return audit.android_exits.legacy_cohorts(dict(events=findings, exit_history=rows),
                                                       [dict(events=entries, id='12345678')])
        self.assertEqual(len(check()), 3)
        self.assertFalse(check([*remote[:2], dict(remote[2], legacy_snapshot=T+4)]))
        self.assertFalse(check(remote[::2]))
        self.assertFalse(check(remote[::-1]))
        self.assertFalse(check(findings=[*local[:2],dict(local[2],sender_pid=61)]))
        self.assertFalse(check(findings=[dict(local[0],kind='crash'),*local[1:]]))
        self.assertFalse(check(rows=history+[dict(history[0],pid=65)]))

    def test_legacy_three_record_limit_with_two_vpn_exits_in_one_second(self):
        def event(pid, fraction, process, importance):
            isolated = process.startswith("com.google.android.webview")
            return dict(pid=pid, at=T+fraction, process=process, importance=importance,
                        reason=13 if isolated else 2, subreason=17 if isolated else None,
                        status=0 if isolated else 9)
        history = [event(10, .1, PACKAGE+":vpn", 230), event(11, .8, PACKAGE+":vpn", 230),
                   event(12, .85, "com.google.android.webview:sandboxed_process0", 300),
                   event(13, .86, PACKAGE+":runtime", 100)]
        def check(rows):
            local = [dict(e, kind="expected_exit", source="exit-info", sender=PACKAGE,
                          sender_pid=42, signal=e["status"], isolated=e["reason"] == 13) for e in rows]
            remote = [dict(kind="unexplained_exit", process=PACKAGE+(":vpn" if v==230 else ""),
                           importance=v, signal=None if v==300 else 9, at=T, legacy_snapshot=T+1,
                           legacy_elapsed_ms=3, source="application_log") for v in [230,300,100]]
            return audit.android_exits.legacy_cohorts(dict(events=local, exit_history=rows),
                                                       [dict(events=remote,id="12345678")])
        self.assertEqual([p["local"]["pid"] for p in check(history)], [11,12,13])
        self.assertFalse(check([dict(history[0],at=T+.8), *history[1:]]))
        self.assertFalse(check([history[0], *history[2:], dict(history[1], at=T+.95)]))

    def test_android_late_history_preserves_additional_possible_exit_on_recheck(self):
        item = dict(pid=51, process=PACKAGE+":vpn", reason=2, status=9, at=T+.1, importance=300)
        second = dict(item, pid=52, at=T+.2)
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            audit.save(folder/"baseline.json", dict(at=T))
            partial = {k:v for k,v in item.items() if k != "importance"}
            for current in ([item, second], [partial]):
                row = dict(platform="android", begin=T, end=T+1, errors=[], events=[],
                           processes_before={}, processes_after={}, exit_history=[partial])
                with patch.object(collect, "capture", return_value=dict(at=T+1, events=[], exit_history=current)):
                    audit.refresh_guest(dict(platform="android"), folder, row)
                self.assertEqual(row["exit_history"], [item, second])
                self.assertFalse(row["errors"])
            with patch.object(collect, "capture", return_value=dict(
                at=T+1, events=[], exit_history=[dict(item, importance=100)]
            )):
                audit.refresh_guest(dict(platform="android"), folder, row)
            self.assertIn("exit_info_conflict",row["errors"])

    def test_exact_second_is_not_enough_without_reported_milliseconds(self):
        raw = self.raw.replace(f"{T}120", f"{T + 1}000")
        payload = dict(
            self.payload, exit_timestamp_unix=T + 1, exit_timestamp_unix_ms=(T + 1) * 1000
        )
        self.assertEqual(self.verdict(self.log, raw, [payload])["status"], "PASS")
        del payload["exit_timestamp_unix_ms"]
        self.assertEqual(self.verdict(self.log, raw, [payload])["status"], "INCOMPLETE")

    def test_missing_history_must_block_even_when_only_start_and_death_survive(self):
        empty = "ACTIVITY MANAGER PROCESS EXIT INFO"
        out = self.verdict(self.log.replace(self.signal, ""), empty)
        self.assertEqual(out["status"], "INCOMPLETE")
        self.assertIn("exit_history_incomplete", out["gaps"])
        self.assertEqual(
            self.verdict(self.marker + self.ui, empty, final={})["status"], "INCOMPLETE"
        )

    def test_bad_record_or_lost_marker_cannot_suppress_another_crash(self):
        broken = "ApplicationExitInfo #2: unreadable\n"
        out = self.verdict(self.log, broken + self.raw.replace("reason=2", "reason=5"))
        self.assertIn("exit_info_unavailable", out["gaps"])
        self.assertEqual(out["status"], "FAIL")
        out = self.verdict(fatal(PACKAGE, f"{T}.700"), "ACTIVITY MANAGER PROCESS EXIT INFO")
        self.assertIn("logcat_unavailable", out["gaps"])
        self.assertEqual(out["status"], "FAIL")

    def test_reused_pid_has_separate_lifetimes_and_cannot_reuse_a_signal(self):
        child = self.child.replace(".020", ".200")
        kill = self.signal.replace(".100", ".300")
        death = self.death.replace(".115", ".315")
        raw = self.raw + self.raw.replace(f"{T}120", f"{T}320")
        result = self.verdict(self.log + child + kill + death, raw)
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(len(result["local_only"]), 2)
        self.assertEqual(self.verdict(self.log + child + death, raw)["status"], "INCOMPLETE")
        # A force-stop may have exit-info but no am_proc_died. Its PID cannot
        # continue to identify the sender of a later signal.
        stop = (
            f"ApplicationExitInfo #1: timestamp={T}080 pid=42 process={PACKAGE} reason=10 status=0"
        )
        self.assertEqual(self.verdict(self.log, self.raw + stop)["status"], "INCOMPLETE")

    def test_logcat_stream_retains_rotated_anr_and_detects_reader_death(self):
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / "source.py"
            script.write_text(
                "import sys, time, pathlib\n"
                "done = pathlib.Path(__file__).with_suffix('.done')\n"
                "if 'shell' in sys.argv:\n"
                " print('42 ru.nelomai.client',flush=True)\n"
                " done.touch(); sys.exit(0)\n"
                "assert 'events' in sys.argv and 'am_anr:I' in sys.argv\n"
                f"print('{T}.010 1 1 I NelomaiQA: qa-mark',flush=True)\n"
                f"print('{T}.020 1 1 I am_anr: [0,42,{PACKAGE}:vpn,0]',flush=True)\n"
                f"print({(self.child + self.recycle + self.signal.replace('42 53', '51 51') + self.death)!r}, flush=True)\n"
                "if 'die' in sys.argv: sys.exit(1)\n"
                "while not done.exists(): time.sleep(0.01)\n"
                f"print('{T}.500 1 1 I NelomaiQA: qa-mark-end',flush=True)\n"
            )
            for die in (False, True):
                guest = [sys.executable, "-B", str(script)] + (["die"] if die else [])
                before = {"at": T + 0.010, "offset": 0, "marker": "qa-mark", "processes": {42: PACKAGE}}
                with collect.watch_exits({"guest": guest, "platform": "android"}, before):
                    pass
                self.assertEqual([e["kind"] for e in before.get("stream_events", [])], ["anr"])
                self.assertEqual(bool(before.get("errors")), die)

                if die:
                    continue
                case = {"guest": ["adb", "-s", "qa"], "platform": "android"}
                for dump in (
                    "",
                    self.child + self.recycle + self.signal.replace("42 53", "51 51") + self.death,
                ):

                    def transport(cmd, dump=dump, **kwargs):
                        if "logcat" in cmd:
                            return self.marker.replace("QA: start", "QA: qa-mark") + dump
                        if "exit-info" in cmd[-1]:
                            return self.raw
                        if "date +%s" in cmd[-1]:
                            return str(T + 2)
                        return ""

                    with patch.object(collect, "execute", side_effect=transport):
                        snapshot = collect.capture(case, before)
                    self.assertFalse(snapshot["errors"])
                    self.assertEqual(snapshot["at"], T + 0.500)
                    self.assertEqual(snapshot["processes"], {42: PACKAGE})
                    self.assertEqual([e["kind"] for e in snapshot["events"]], ["expected_exit"])

                with patch.object(collect, "execute", side_effect=lambda cmd, **kw: (
                    f"{T}.500 1 1 I NelomaiQA: qa-mark-end\n" if "logcat" in cmd else transport(cmd)
                )):
                    rotated = collect.capture(case, before)
                    self.assertFalse(rotated["errors"])
                    for proof in (None, dict(before["logcat_stream"], begin=T)):
                        incomplete = collect.capture(case, dict(before, logcat_stream=proof))
                        self.assertIn("logcat_unavailable", incomplete["errors"])
                with patch.object(collect, "execute", side_effect=lambda cmd, **kw: (
                    "permission denied" if "logcat" in cmd else transport(cmd)
                )):
                    self.assertIn("logcat_unavailable", collect.capture(case, before)["errors"])

                errors = []
                collect.android_events(
                    self.marker,
                    "ACTIVITY MANAGER PROCESS EXIT INFO",
                    "start",
                    T,
                    T + 2,
                    0,
                    errors,
                    lifecycle=before["lifecycle"],
                    final={},
                )
                self.assertIn("exit_history_incomplete", errors)

    def test_inflight_exit_poll_does_not_assign_a_later_crash_to_this_run(self):
        case = {"platform": "android", "guest": ["adb", "-s", "qa"], "driver": ["scenario"]}
        report = dict(id="1234abcd", sha256="c" * 64, trigger="tunnel_stopped", events=[])
        late = self.raw.replace(f"{T}120", f"{T}121").replace("reason=2", "reason=5")
        started = threading.Event()
        marked = threading.Event()

        @contextmanager
        def stream(guest, before, gaps):
            yield
            before.update(stream_end=T + 0.120, end_processes={42: PACKAGE})
            marked.set()

        def transport(cmd, **kwargs):
            if "exit-info" in cmd[-1]:
                started.set()
                if not marked.wait(2):
                    raise OSError("marker missing")
                return self.raw + late
            if cmd[-1] == "date +%s":
                if unavailable:
                    raise OSError("offline after end marker")
                return str(T + 1)
            if "logcat" in cmd:
                return self.log
            self.fail(str(cmd))

        def driver(cmd, env, cwd, check):
            self.assertTrue(started.wait(2))
            audit.save(Path(env["NELOMAI_RECEIPT"]), {"artifact_sha256": "test", "device_id": "qa"})
            return subprocess.CompletedProcess(cmd, 0)

        capture = collect.capture
        for unavailable in (False, True):
            started.clear()
            marked.clear()
            baseline = {"at": T, "marker": "start", "offset": 0, "processes": {}}
            row = dict(case="android", platform="android", artifact_sha256="test")
            with (
                self.subTest(unavailable=unavailable),
                tempfile.TemporaryDirectory() as tmp,
                patch.object(collect, "watch_logcat", stream),
                patch.object(collect, "EXIT_POLL_SECONDS", 0.01),
                patch.object(collect, "execute", side_effect=transport),
                patch.object(collect, "capture", lambda c, b=None: baseline if b is None else capture(c, b)),
                patch.object(audit.subprocess, "run", side_effect=driver),
                patch.object(audit, "fetch", return_value={"receipt": True, "reports": [report]}),
            ):
                folder = Path(tmp) / "process-audit/android"
                result = audit.run({"wait": 0, "settle": 0}, case, folder, row)
                self.assertEqual(result, "INCOMPLETE" if unavailable else "PASS")
                saved = audit.read(folder / "local.json")
                self.assertEqual([e["at"] for e in saved["exit_history"]], [T + 0.120])

    def test_poll_retains_early_exit_after_rotation_and_reconciles_again(self):
        sampled = threading.Event()
        case = {"platform": "android", "guest": ["adb", "-s", "qa"], "driver": ["scenario"]}
        row = {"case": "android", "platform": "android", "artifact_sha256": "test"}
        report = {"id": "1234abcd", "sha256": "c" * 64, "trigger": "manual", "events": []}
        reply = {"receipt": True, "reports": [report]}

        @contextmanager
        def watch(guest, before, gaps):
            yield
            before.update(
                stream_end=T + 1,
                lifecycle=[collect.android_exits.lifecycle_line(line) for line in self.log.splitlines()[1:]],
                logcat_stream=dict(marker=before["marker"], begin=T, end=T+1),
            )

        def transport(cmd, **kwargs):
            if cmd[-1].startswith("date '+%s"):
                return str(T) + " +0000"
            if "date +%s" in cmd[-1]:
                return str(T + 4)
            if "ps " in cmd[-1]:
                return "42 ru.nelomai.client" if sampled.is_set() else ""
            if "exit-info" in cmd[-1]:
                if sampled.is_set():
                    return "ACTIVITY MANAGER PROCESS EXIT INFO"
                sampled.set()
                return self.raw + self.raw
            if "logcat" in cmd:
                tags = {"Process:I", "am_proc_start:I", "am_proc_died:I", "NelomaiTunnel:I"}
                self.assertTrue(tags <= set(cmd))
                if sampled.is_set():
                    return f"{T+1}.000 1 1 I NelomaiQA: qa-mark-end\n"
                return self.log.replace("NelomaiQA: start", "NelomaiQA: qa-mark")
            self.fail(str(cmd))

        def driver(cmd, env, cwd, check):
            self.assertTrue(sampled.wait(2))
            receipt = {"artifact_sha256": "test", "report_id": report["id"]}
            audit.save(Path(env["NELOMAI_RECEIPT"]), receipt)
            return audit.subprocess.CompletedProcess(cmd, 0)

        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.object(collect, "execute", side_effect=transport),
            patch.object(collect, "watch_logcat", watch),
            patch.object(collect, "EXIT_POLL_SECONDS", 0.01),
            patch.object(collect.secrets, "token_hex", return_value="mark"),
            patch.object(audit.subprocess, "run", side_effect=driver),
            patch.object(audit, "fetch", return_value=reply),
        ):
            folder = Path(tmp) / "process-audit" / "android"
            self.assertEqual(audit.run({"wait": 0, "settle": 0}, case, folder, row), "PASS")
            saved = audit.read(folder / "local.json")
            self.assertEqual(len(saved["exit_history"]), 1)
            self.assertEqual(saved["events"][0]["kind"], "expected_exit")
            audit.refresh_guest(case, folder, saved)
            self.assertFalse(saved["errors"])
            helper = {**self.payload, "event": "tunnel.previous_process_exit"}
            del helper["kind"]
            report["events"] = events.report(
                {"helper_log": json.dumps(helper)}, "android", T, T + 5, 0
            )
            self.assertEqual(audit.reconcile({}, saved, folder, 0), "PASS")
            self.assertEqual(len(audit.read(folder / "result.json")["matched"]), 1)
            report["events"][0]["pid"] += 1
            self.assertEqual(audit.reconcile({}, saved, folder, 0), "INCOMPLETE")


def macos_es_sample():
    return [
        dict(checkpoint=0, gap=False, time=T-1),
        dict(kind="exec", pid=8, seq=1, process="nelomai-app", time=T+1),
        dict(kind="exit", pid=8, seq=2, process="nelomai-app", stat=0, time=T+2),
        dict(checkpoint=3, gap=False, time=T+5),
    ]


class Desktop(unittest.TestCase):
    def test_windows_queue_requires_every_exact_stop_even_when_minimum_met(self):
        first, second = "a"*64, "b"*64
        row = dict(expected_stops=1, queued_stops=[first,second])
        one = dict(trigger="tunnel_stopped", id_hash=first, sha256="d"*64)
        two = dict(trigger="tunnel_stopped", id_hash=second, sha256="e"*64)
        for other in (one, dict(two,trigger="manual"), dict(two,invalid=True)):
            self.assertTrue(audit.missing_stops(row,[one,other]))
        self.assertFalse(audit.missing_stops(row,[one,two]))
        self.assertTrue(audit.missing_stops(dict(queued_stops=[]), [one]))
        rid = "01234567-aaaa-bbbb-cccc-0123456789ab"
        with patch.object(collect,"execute",return_value=json.dumps(dict(ids=[rid,rid],sid="S-1-5-21-1-2-3-4"))):
            self.assertEqual(collect.windows_stops(["guest"],T,T+5,"0.5.3"),
                             ("S-1-5-21-1-2-3-4", [hashlib.sha256(rid.encode()).hexdigest()]))

    def test_concurrent_renderer_starts_and_macos_responsibility(self):
        for platform, name in (("windows", "msedgewebview2.exe"), ("macos", "com.apple.WebKit.GPU")):
            root = dict(pid=7, process="nelomai-app", at=T)
            parent = dict(pid=8, process=name, at=T, parent_pid=7)
            if platform == "macos":
                parent.update(parent_pid=1, responsible_pid=7)
            child = dict(pid=9, process=name, at=T, parent_pid=8)
            starts = [child, parent, root]
            row = dict(platform=platform, begin=T, end=T+5, observed_starts=starts,
                       observed_exits=[dict(p, at=T+3, exit_code=0) for p in starts],
                       events=[dict(events.hit(T, name, "crash", "webview"), pid=9)])
            local = []
            self.assertFalse(audit.desktop_exit_gaps(row, local))
            self.assertEqual(local, row["events"])
            if platform == "macos":
                candidates = {}
                final = collect.inventory(
                    f"7 1 nelomai-app\n8 1 {name}\n77 1 {name}", platform, launchd_webkit=candidates
                )
                row.update(processes_after=final, launchd_webkit=candidates,
                           observed_exits=row["observed_exits"][:1])
                self.assertFalse(audit.desktop_exit_gaps(row, []))
                candidates.pop(8)
                self.assertIn("desktop_process_history_incomplete", audit.desktop_exit_gaps(row, []))
            root["at"] += 1
            self.assertIn("unattributed_webview_process", audit.desktop_exit_gaps(row, []))

    def test_linux_systemd_stop_needs_matching_service_and_signal(self):
        name = "nelomai-unix-se"
        proof = dict(source="systemd", sender_pid=1, target_pid=71, signal=15, at=T+2,
                     unit="nelomai-tunnel.service", stopping_at=T+1, stopped_at=T+4)
        instance = "a" * 32
        proof.update(invocation=instance, main_pid=71, sampled_at=T+0.75)
        end = dict(pid=71, process=name, at=T+3, parent_pid=1, exit_code=-15,
                   wait_status=15, termination=proof)
        row = dict(platform="linux", begin=T, end=T+5, processes_before={"71": name},
                   observed_exits=[end], events=[])
        self.assertEqual(audit.desktop_exit_gaps(row, []), [])
        for bad in (dict(main_pid=None), dict(main_pid=72), dict(invocation=""),
                    dict(sampled_at=T-1), dict(sampled_at=T+1.5)):
            self.assertIn("desktop_exit_unexplained", audit.desktop_exit_gaps(
                dict(row, observed_exits=[dict(end, termination=dict(proof, **bad))]), []))
        second = dict(end, pid=72, termination=dict(proof, main_pid=72, target_pid=72))
        for duplicate in (second, dict(second, termination=dict(second["termination"], invocation="b"*32))):
            conflict = dict(row, processes_before={"71": name, "72": name}, observed_exits=[end, duplicate])
            self.assertIn("desktop_exit_unexplained", audit.desktop_exit_gaps(conflict, []))
        guardian = dict(pid=71, parent_pid=1, process=name, role="guardian", at=T+0.25)
        self.assertIn("desktop_exit_unexplained", audit.desktop_exit_gaps(
            dict(row, processes_before={}, observed_starts=[guardian]), []))
        start = dict(pid=71, process=name, at=T+0.5, parent_pid=1)
        launched = dict(row, processes_before={}, observed_starts=[start])
        self.assertEqual(audit.desktop_exit_gaps(launched, []), [])
        fault = dict(events.hit(T+3, name, "crash", "journal"), pid=71)
        report = dict(id="1234abcd", sha256="c" * 64, trigger="tunnel_stopped", events=[])
        reply = {"receipt": True, "reports": [report]}
        for source in ("os", "panel"):
            report["events"] = [fault] if source == "panel" else []
            observed = dict(row, errors=[], driver_exit=0, events=[fault] if source == "os" else [])
            self.assertEqual(audit.compare(observed, reply)["status"], "FAIL")
        delayed = dict(end, at=T+2.0001, termination=dict(proof, stopping_at=T+2.0002))
        self.assertEqual(audit.desktop_exit_gaps(dict(row, observed_exits=[delayed]), []), [])
        foreign = dict(end, parent_pid=2, termination=dict(proof, sender_pid=2))
        self.assertIn("desktop_exit_unexplained", audit.desktop_exit_gaps(dict(row, observed_exits=[foreign]), []))
        for bad in (dict(sender_pid=2), dict(unit="other.service"), dict(signal=9),
                    dict(stopped_at=T+2), dict(stopped_at=T+6), dict(stopping_at=T+2.002),
                    dict(at=T-1), dict(target_pid=72), dict(sender_pid=True)):
            event = dict(end, termination=dict(proof, **bad))
            self.assertIn("desktop_exit_unexplained", audit.desktop_exit_gaps(dict(row, observed_exits=[event]), []))
        for bad in (dict(parent_pid=4), dict(wait_status=143), dict(termination=None)):
            self.assertIn("desktop_exit_unexplained", audit.desktop_exit_gaps(
                dict(row, observed_exits=[dict(end, **bad)]), []))
        for bad in (dict(platform="macos"), dict(observed_starts=[dict(start, parent_pid=7)])):
            self.assertIn("desktop_exit_unexplained", audit.desktop_exit_gaps(dict(launched, **bad), []))

    def test_linux_install_cannot_start_without_active_trace(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(collect, "capture") as capture:
            folder = Path(tmp)/"process-audit"/"linux-clean"
            with self.assertRaises(FileNotFoundError):
                audit.run({}, {}, folder, dict(platform="linux", installation="clean"))
            with self.assertRaises(FileNotFoundError):
                audit.run({}, dict(linux_trace_ready=[sys.executable, "-B", "-c", "print('life extra')"]),
                          folder, dict(platform="linux", installation="clean"))
            capture.assert_not_called()
            self.assertFalse(folder.exists())

    @unittest.skipIf(sys.platform == "win32", "Unix collector host")
    def test_linux_monitors_cannot_share_a_single_writer(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            logs = root/"linux"
            logs.mkdir()
            with (logs/"lifecycle.log").open("w") as out:
                proc = subprocess.Popen([sys.executable, "-B", "-c",
                                         "import sys;print('ready');print('H 1',flush=True);sys.stderr.write('ok\\n');sys.stderr.flush();sys.stdin.read()"],
                                        stdout=out, stdin=subprocess.PIPE, stderr=subprocess.PIPE)
                try:
                    self.assertEqual(proc.stderr.readline().strip(), b"ok")
                    (logs/"extra.log").hardlink_to(logs/"lifecycle.log")
                    for name in ("extra", "lifecycle"):
                        (logs/(name+".pid")).write_text(str(proc.pid))
                        (logs/(name+".err")).touch()
                    with self.assertRaises(ValueError):
                        audit.linux_shutdown.require_monitors(root)
                finally:
                    proc.communicate(timeout=5)

    @unittest.skipIf(sys.platform == "win32", "Unix collector host")
    def test_linux_idle_or_read_only_descriptors_are_not_live_traces(self):
        for mode in ("r", "a"):
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                logs = root/"linux"
                logs.mkdir()
                writers = []
                try:
                    for name in ("extra", "lifecycle"):
                        path = logs/(name+".log")
                        path.write_text("ready\nH 1\n")
                        with path.open(mode) as stream:
                            p = subprocess.Popen([sys.executable, "-B", "-c", "import sys;sys.stdin.read()"],
                                                 stdin=subprocess.PIPE, stdout=stream)
                        writers.append(p)
                        (logs/(name+".pid")).write_text(str(p.pid))
                        (logs/(name+".err")).touch()
                    if mode == "r":
                        with self.assertRaises(ValueError):
                            audit.linux_shutdown.require_monitors(root)
                    else:
                        with self.assertRaises(ValueError):
                            audit.linux_shutdown.require_monitors(root)
                finally:
                    for writer in writers:
                        writer.communicate(timeout=5)

    def test_linux_trace_progress_needs_a_matching_launch_and_later_fork(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            logs = root/"linux"
            logs.mkdir()
            (logs/"clean-offset").write_text(str(T))
            start = "H 0\nS 1000000000 81 70 nelomai-app /usr/bin/nelomai-app\nH 1000000000\nH 2000000000\n"
            fork = "H 0\nH 1000000000\nF 1200000000 90 81 nelomai-app\nH 2000000000\n"
            (logs/"lifecycle.log").write_text(start)
            receipt = root/"receipt.json"
            audit.save(receipt,dict(observed_exits=[],observed_starts=[dict(pid=81, parent_pid=70, process="nelomai-app", at=T+1)]))
            def check(line):
                (logs/"extra.log").write_text(line)
                audit.linux_shutdown.trace_progress(root, dict(begin=T, end=T+2, installation="clean"),
                                                    receipt, dict(lifecycle=0,extra=0))
            check(fork)
            child_start = "S 1300000000 90 81 nelomai-runtime /usr/bin/nelomai-runtime\n"
            child_exit = "E 1500000000 90 81 nelomai-runtime 9\n"
            (logs/"lifecycle.log").write_text(start+child_start+child_exit)
            with self.assertRaises(ValueError):
                check(fork)
            observed = audit.read(receipt)
            observed["observed_starts"].append(dict(pid=90,process="nelomai-runtime",at=T+1.3,parent_pid=81))
            exit_item = dict(pid=90,parent_pid=81,process="nelomai-runtime",at=T+1.5,exit_code=-9,wait_status=9)
            audit.save(receipt,dict(observed,observed_exits=[exit_item]))
            check(fork)
            for mutation in (dict(exit_code=0),dict(parent_pid=999)):
                audit.save(receipt,dict(observed,observed_exits=[dict(exit_item, **mutation)]))
                with self.assertRaises(ValueError):
                    check(fork)
            audit.save(receipt,dict(observed_exits=[],observed_starts=observed["observed_starts"][:1]))
            (logs/"lifecycle.log").write_text(start)
            for bad in (fork+"truncated",fork.rsplit("H ",1)[0],fork.replace("81","82"),fork.replace("1200","3500"),
                        fork.replace("1200","900"),fork.replace("nelomai-app","other"),"F \n"):
                with self.assertRaises(ValueError):
                    check(bad)
            (logs/"lifecycle.log").write_text(start.replace("nelomai-app","nelomai-unix-se"))
            audit.save(receipt,dict(observed_exits=[],observed_starts=[dict(pid=81, process="nelomai-unix-se", at=T+1),
                                                     dict(pid=82, process="nelomai-app", at=T+1.1)]))
            with self.assertRaises(ValueError):
                check(fork.replace("nelomai-app","nelomai-unix-se"))

    def test_linux_signal_must_be_inside_digest_range(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            logs = root/"linux"
            logs.mkdir()
            (logs/"clean-offset").write_text(str(T))
            (logs/"extra.err").touch()
            record = b"K 1200000000 81 80 nelomai-runtime 9 tokio-rt-worker\n"
            content = record+b"F 1100000000 81 80 nelomai-app\n"
            (logs/"extra.log").write_bytes(content+record)
            sealed = dict(offsets=[0,len(record)],ends=[1,len(content)])
            self.assertEqual(audit.linux_shutdown.signals(root,"clean",T,T+2,sealed),[])
            sealed["offsets"][1] = 0
            self.assertEqual(len(audit.linux_shutdown.signals(root,"clean",T,T+2,sealed)),1)

    def test_linux_seal_waits_for_inflight_ssh_line_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            logs = root/"linux"
            logs.mkdir()
            (logs/"clean-offset").write_text("123.0")
            for name in ("extra","lifecycle"):
                (logs/(name+".log")).write_bytes(b"ready\nH 10\n")
                (logs/(name+".err")).touch()
            with (logs/"extra.log").open("ab",buffering=0) as writer:
                writer.write(b"H 11")
                with patch("time.sleep",side_effect=lambda _:writer.write(b"\nH 12")):
                    evidence = audit.linux_shutdown.trace_digest(root,"clean",[6,6])
            self.assertEqual(evidence["ends"][1],len(b"ready\nH 10\nH 11\n"))
            self.assertEqual(evidence,audit.linux_shutdown.trace_digest(root,"clean",[6,6],evidence["ends"]))

    def test_linux_verify_rejects_lost_trace_segments_and_allows_append(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            folder = root/"process-audit"/"linux-clean"
            folder.mkdir(parents=True)
            audit.save(folder/"baseline.json",dict(at=T))
            logs = root/"linux"
            logs.mkdir()
            (logs/"clean-offset").write_text("123.0")
            for name in ("extra","lifecycle"):
                (logs/(name+".log")).write_bytes(b"ready\ninitial\n")
                (logs/(name+".err")).touch()
            sealed = audit.linux_shutdown.trace_digest(root, "clean", [6,6])
            def check():
                row = dict(platform="linux", installation="clean", begin=T, end=T+1,
                           events=[], errors=[], linux_trace=sealed)
                with patch.object(collect,"capture",return_value=dict(at=T+1,events=[])):
                    audit.refresh_guest(dict(platform="linux"),folder,row)
                return row["errors"]
            (logs/"extra.log").write_bytes(b"ready\ninitial\nappended")
            self.assertFalse(check())
            (logs/"lifecycle.err").write_text("Lost 2 events")
            self.assertIn("linux_trace_changed",check())
            (logs/"lifecycle.err").write_text("")
            (logs/"extra.log").write_bytes(b"ready\nchanged\nappended")
            self.assertIn("linux_trace_changed",check())
            (logs/"extra.log").unlink()
            self.assertIn("linux_trace_changed",check())

    def test_linux_driver_can_close_history_after_settle(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)/"process-audit"/"linux-clean"
            row = dict(platform="linux", installation="clean")
            capture = []
            def run(cmd, env, **kwargs):
                capture.append((cmd, env.get("NELOMAI_INTERVAL_END")))
                return subprocess.CompletedProcess(cmd,0)
            case = dict(platform="linux", driver=["driver"], linux_trace_finish=["finalize"])
            with (patch.object(collect, "capture", side_effect=[dict(at=T),dict(at=T+2,events=[])]),
                  patch.object(audit.linux_shutdown, "require_monitors", side_effect=[(),ValueError()]),
                  patch.object(audit.time, "sleep"),patch.object(audit.subprocess,"run",side_effect=run),
                  patch.object(audit, "reconcile")):
                audit.run(dict(settle=0),case,folder,row)
            self.assertEqual(capture,[(["driver"],None),(["finalize"],str(T+2))])

    def test_linux_interruption_during_final_check_retains_os_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)/"process-audit"/"linux-clean"
            row = dict(platform="linux", installation="clean")
            crash = events.hit(T+1, "nelomai-app", "crash", "journal")
            with (patch.object(collect, "capture", side_effect=[dict(at=T),dict(at=T+2,events=[crash])]),
                  patch.object(audit.linux_shutdown, "require_monitors", return_value=()),
                  patch.object(audit.time, "sleep", side_effect=[None,KeyboardInterrupt]),
                  patch.object(audit.subprocess,"run",return_value=subprocess.CompletedProcess([],0)),
                  self.assertRaises(KeyboardInterrupt)):
                audit.run(dict(settle=0),dict(platform="linux",driver=["driver"]),folder,row)
            saved = audit.read(folder/"local.json")
            self.assertIn("linux_trace_interrupted", saved["errors"])
            self.assertEqual(saved["events"], [crash])

    def test_linux_monitors_must_survive_the_interval(self):
        for end in (OSError("lost writer"), ("replacement",)):
            with tempfile.TemporaryDirectory() as tmp:
                folder = Path(tmp)/"process-audit"/"linux-clean"
                row = dict(platform="linux", installation="clean")
                case = dict(platform="linux", driver=["driver"])
                with (patch.object(collect, "capture", side_effect=[dict(at=T),dict(at=T+2,events=[])]),
                      patch.object(audit.linux_shutdown, "require_monitors", side_effect=[("original",),end]),
                      patch.object(audit.subprocess,"run",return_value=subprocess.CompletedProcess([],0)),
                      patch.object(audit,"reconcile")):
                    audit.run(dict(settle=0),case,folder,row)
                self.assertIn("linux_trace_interrupted", row["errors"])

    def test_linux_runtime_kill_requires_quit_and_same_live_container_exiting_cleanly(self):
        owner = dict(pid=70, process="nelomai-app", at=T)
        child = dict(pid=71, process="nelomai-runtime", parent_pid=70, at=T+1)
        proof = dict(source="container_quit", sender_pid=70, target_pid=71, signal=9,
                     at=T+2, quit_requested_at=T+1.5)
        end = dict(child, at=T+2.1, exit_code=-9, wait_status=9, termination=proof)
        done = dict(owner, at=T+2.2, exit_code=0, wait_status=0)
        row = dict(platform="linux", begin=T, end=T+8, observed_starts=[owner, child],
                   observed_exits=[end, done], events=[])
        self.assertEqual(audit.desktop_exit_gaps(row, []), [])
        on_time = dict(done, at=T+3.5)
        self.assertEqual(audit.desktop_exit_gaps(dict(row, observed_exits=[end, on_time]), []), [])
        for bad in (dict(parent_pid=72), dict(process="other"), dict(at=T+2.01)):
            changed = dict(row, observed_starts=[owner, dict(child, **bad)])
            self.assertIn("desktop_exit_unexplained", audit.desktop_exit_gaps(changed, []))
        for bad in (dict(sender_pid=7), dict(quit_requested_at=T+3), dict(quit_requested_at=None),
                    dict(at=T+2.2), dict(target_pid=72), dict(signal=15)):
            x = dict(end, termination=dict(proof, **bad))
            self.assertIn("desktop_exit_unexplained", audit.desktop_exit_gaps(dict(row, observed_exits=[x, done]), []))
        for owner_end in (None, dict(done, at=T+1.9), dict(done, at=T+3.501), dict(done, wait_status=9)):
            exits = [end] if owner_end is None else [end, owner_end]
            self.assertIn("desktop_exit_unexplained", audit.desktop_exit_gaps(dict(row, observed_exits=exits), []))
        reused = dict(row, observed_starts=[owner, child, dict(owner, at=T+1.7)],
                      observed_exits=[dict(done, at=T+1.6), end, done])
        self.assertIn("desktop_exit_unexplained", audit.desktop_exit_gaps(reused, []))
        self.assertIn("desktop_exit_unexplained", audit.desktop_exit_gaps(dict(row, platform="macos"), []))

    def test_windows_upgrade_exit_requires_independent_matching_caller(self):
        starts = [dict(pid=8, process="nelomai-app", at=T),
                  dict(pid=9, process="nelomai-runtime", parent_pid=8, at=T+1),
                  dict(pid=10, process="nelomai-runtime", parent_pid=9, at=T+1),
                  dict(pid=11, process="nelomai-0.5.3-windows-x86_64", at=T+7)]
        exits = [dict(starts[1], exit_code=1), dict(starts[2], at=T+4, exit_code=1),
                 dict(starts[0], at=T+4.1, exit_code=0), dict(starts[3], at=T+8, exit_code=0)]
        def record(pid, when):
            return dict(kind=3001, at=T+when, values=["nelomai-runtime.exe", "nelomai-app.exe", "1",
                        f"{(T+11644473600)*10000000+pid:016x}", str(pid), "8"])
        donor, runtime = record(9, .3), record(10, 4)
        action = dict(kind="quit", owner_pid=8, requested_at=T+3, completed_at=T+5)
        row = dict(platform="windows", installation="upgrade", version="0.5.3", begin=T, end=T+10,
                   events=[], observed_starts=starts, observed_exits=exits, windows_actions=[action],
                   windows_exits=[donor, runtime], errors=[], driver_exit=0, stop_profile="qa", queued_stops=[])
        # Provider timestamps can precede a coalesced WMI start batch.
        owner = (dict(starts[0], at=T+.08), exits[2])
        start = dict(starts[1], at=T+.08)
        end = dict(exits[0], at=T+1.09)
        def batched(offset, parent=owner, code="1"):
            entry = record(9, offset)
            entry["values"][2] = code
            return audit.windows_termination(dict(row, windows_exits=[entry]), start, end, parent, T+7)
        self.assertTrue(batched(.01))
        self.assertFalse(batched(.01, (starts[0], exits[2])))
        self.assertFalse(batched(.01, code="0"))
        self.assertFalse(batched(-.1))
        report = dict(id="11223344", sha256="b"*64, events=[], trigger="manual")
        reply = dict(receipt=True, reports=[report])
        # Candidate 369: WMI reported the controller one timestamp tick
        # before both runtime starts and the donor exit in the next batch.
        nearby = dict(row, windows_exits=[record(9, .05), runtime],
                      observed_starts=[dict(owner[0], at=T+.08-.00000024), start,
                                       dict(starts[2], at=start["at"]), starts[3]],
                      observed_exits=[end, dict(exits[1], exit_code=0), *exits[2:]])
        self.assertEqual(audit.compare(nearby, reply)["status"], "PASS")
        for invalid in (
            dict(nearby, observed_starts=[dict(owner[0], at=T+.08-.000002), *nearby["observed_starts"][1:]]),
            dict(nearby, observed_starts=[*nearby["observed_starts"][:2],
                                          dict(starts[2], at=start["at"]+.00000024), starts[3]]),
            dict(nearby, observed_exits=[dict(end, at=T+1.14), *nearby["observed_exits"][1:]]),
            dict(nearby, windows_exits=[runtime]),
            dict(nearby, windows_exits=[record(9, .05), record(9, .05), runtime]),
            dict(nearby, windows_exits=[dict(record(9, .05), values=[*donor["values"][:-1], "7"]), runtime]),
        ):
            self.assertEqual(audit.compare(invalid, reply)["status"], "INCOMPLETE")
        # The controller was observed earlier, but both runtime starts and
        # retirement of the suspended donor arrived together ~1.02s later.
        batch = dict(row, observed_starts=[starts[0], dict(starts[1], at=T+1.02),
                                           dict(starts[2], at=T+1.02), starts[3]],
                     observed_exits=[dict(exits[0], at=T+1.020001), dict(exits[1], exit_code=0), *exits[2:]])
        self.assertEqual(audit.compare(batch, reply)["status"], "PASS")
        foreign = dict(donor, values=[*donor["values"][:-1], "7"])
        for invalid in (
            dict(batch, windows_exits=[foreign, runtime]),
            dict(batch, observed_starts=batch["observed_starts"]+[dict(starts[1], at=T+2)]),
            dict(batch, observed_starts=[starts[0], batch["observed_starts"][1],
                                         dict(starts[2], at=T+1.020001), starts[3]]),
            dict(batch, observed_exits=[dict(exits[0], at=T+1.03), *exits[1:]]),
        ):
            self.assertEqual(audit.compare(invalid, reply)["status"], "INCOMPLETE")
        self.assertEqual(audit.compare(row, reply)["status"], "PASS")
        self.assertEqual([e["pid"] for e in row["windows_runtime_trees"][0]["confirmed"]], [9, 10])
        delayed = dict(row, observed_exits=[exits[0], dict(exits[1], exit_code=0),
                                            dict(exits[2], at=T+6.6), exits[3]], windows_exits=[donor])
        self.assertEqual(audit.compare(delayed, reply)["status"], "PASS")
        self.assertEqual(audit.compare(dict(delayed, windows_exits=[]), reply)["status"], "INCOMPLETE")
        delayed_quit = dict(row, windows_actions=[dict(action, completed_at=T+6.8)],
                            observed_exits=[*exits[:2], dict(exits[2], at=T+6.6), exits[3]])
        self.assertEqual(audit.compare(delayed_quit, reply)["status"], "INCOMPLETE")
        crash = dict(kind="crash", at=T+4, pid=10, process="nelomai-runtime", source="wer")
        self.assertEqual(audit.compare(dict(delayed, events=[crash]), reply)["status"], "FAIL")
        later = dict(starts[2], at=T+8, parent_pid=11)
        new_exit = record(10, 9)
        new_exit["values"][3] = f"{(T+8+11644473600)*10000000:016x}"
        reused = dict(row, observed_starts=starts+[later],
                      observed_exits=exits+[dict(later, at=T+9, exit_code=0)],
                      windows_exits=[donor, runtime, new_exit])
        self.assertEqual(audit.compare(reused, reply)["status"], "PASS")
        self.assertNotEqual(audit.compare(dict(reused, windows_exits=[
            donor, runtime, dict(runtime, at=T+9)]), reply)["status"], "PASS")
        self.assertNotEqual(audit.compare(dict(reused, observed_exits=exits+[
            dict(later, at=T+9, exit_code=1)]), reply)["status"], "PASS")
        self.assertFalse(audit.desktop_exit_gaps(dict(row, windows_actions=[], windows_exits=[donor],
                         observed_exits=[exits[0], dict(exits[1], exit_code=0), *exits[2:]]), []))
        for bad in (dict(windows_actions=[]), dict(windows_actions=[dict(action, owner_pid=10)]),
                    dict(windows_exits=[donor]), dict(windows_exits=[donor, runtime, runtime]),
                    dict(windows_exits=[donor, runtime, dict(kind=3000, at=T+4,
                         values=["nelomai-runtime.exe", "0", runtime["values"][3], "10"])]),
                    dict(windows_exits=[donor, dict(runtime, at=T+6)]),
                    dict(windows_exits=[donor, dict(runtime, values=runtime["values"][:-1]+["12"])]),
                    dict(windows_exits=[dict(donor, values=donor["values"][:3]+["0"*16,"9","8"]), runtime]),
                    dict(observed_starts=starts[:-1]), dict(installation="clean"),
                    dict(observed_exits=[exits[0], dict(exits[1], exit_code=-1), *exits[2:]])):
            with self.subTest(bad=bad):
                self.assertIn("desktop_exit_unexplained", audit.desktop_exit_gaps(dict(row, **bad), []))
        fault = events.hit(T+4, "nelomai-runtime", "crash", "Application Error")
        self.assertEqual(audit.compare(dict(row, events=[fault]), reply)["status"], "FAIL")
        self.assertEqual(audit.compare(row, dict(receipt=True, reports=[dict(report, events=[fault])]))["status"], "FAIL")

        # #354: Application enumerates newest first. ProcessExitMonitor
        # records both requests. WMI independently reports the final code.
        kill = dict(runtime, record=2041, at=T+3.972)
        values = ["nelomai-runtime.exe", "0", runtime["values"][3], "10"]
        own = dict(kind=3000, record=2042, at=T+3.978, values=values)
        pair = dict(row, windows_exits=[own, kill, donor])
        self.assertEqual(audit.compare(pair, reply)["status"], "PASS")
        self.assertEqual(audit.compare(dict(pair, windows_exits=[donor, kill, own]), reply)["status"], "PASS")
        # 370: a corroborated TerminateProcess/ExitProcess pair, followed
        # by a single delayed WMI batch for the runtime and controller.
        stops = [exits[0], dict(exits[1], at=T+5.096), dict(exits[2], at=T+5.0964), exits[3]]
        late = dict(pair, observed_exits=stops, windows_actions=[dict(action, completed_at=T+6)])
        self.assertEqual(audit.compare(late, reply)["status"], "PASS")
        for changed in (
            dict(windows_exits=[kill, donor]),
            dict(windows_exits=[dict(own, record=2043), kill, donor]),
            dict(windows_exits=[dict(own, at=T+4.1), kill, donor]),
            dict(observed_exits=[*stops[:2], dict(stops[2], at=T+5.11), exits[3]]),
            dict(observed_exits=[stops[0], dict(stops[1], at=T+5.3), dict(stops[2], at=T+5.3001), exits[3]]),
            dict(observed_exits=[stops[0], dict(stops[1], exit_code=3221225477), *stops[2:]]),
        ):
            self.assertEqual(audit.compare(dict(late, **changed), reply)["status"], "INCOMPLETE")
        self.assertEqual(audit.compare(dict(late, events=[fault]), reply)["status"], "FAIL")
        for changed in (dict(own, record=2041), dict(own, record=2040), dict(own, at=T+3.96),
                        dict(own, at=T+4.5), dict(own, values=[values[0],"1",*values[2:]]),
                        dict(own, values=[*values[:2],"0"*16,"10"]),
                        dict(own, values=["other.exe",*values[1:]])):
            with self.subTest(changed=changed):
                self.assertEqual(audit.compare(dict(pair, windows_exits=[donor, kill, changed]), reply)["status"],
                                 "INCOMPLETE")
        for bad in (dict(windows_actions=[]), dict(windows_exits=[donor, own]),
                    dict(windows_exits=[donor, own, kill, own]),
                    dict(windows_exits=[donor, own, dict(kill, values=kill["values"][:-1]+["12"])]),
                    dict(observed_exits=[exits[0], dict(exits[1], exit_code=3221225477), *exits[2:]])):
            self.assertEqual(audit.compare(dict(pair, **bad), reply)["status"], "INCOMPLETE")
        for kind in ("crash", "anr"):
            incident = dict(fault, kind=kind)
            self.assertEqual(audit.compare(dict(pair, events=[incident]), reply)["status"], "FAIL")
            self.assertEqual(audit.compare(pair, dict(receipt=True, reports=[dict(report, events=[incident])]))["status"],
                             "FAIL")

    def test_switch_renderer_needs_clean_host_and_independent_service_teardown(self):
        web = "com.apple.WebKit.WebContent"
        net = "com.apple.WebKit.Networking"
        app = "nelomai-app"
        notices = [dict(pid=9, at=T+.71, client=10, process=web, launchd=[0, 0, 256]),
                   dict(pid=12, at=T+.6, client=10, process=net)]
        logs = [
            dict(timestamp=T+.4, processID=10, processImagePath="/X/Contents/MacOS/Nelomai",
                 senderImagePath="/System/Library/PrivateFrameworks/CoreAnalytics.framework/Versions/A/CoreAnalytics",
                 subsystem="com.apple.CoreAnalytics", eventMessage="Exiting exit handler."),
            dict(timestamp=T+.5, processID=1, processImagePath="/sbin/launchd", senderImagePath="/sbin/launchd",
                 eventMessage="service inactive: com.apple.xpc.launchd.unmanaged.Nelomai.10"),
            dict(timestamp=T+.705, processID=1, processImagePath="/sbin/launchd", senderImagePath="/sbin/launchd",
                 subsystem="pid/10/com.apple.WebKit.WebContent.12345678-ABCD-1234-1234-123456789012 [9]",
                 eventMessage="exited due to exit(1), ran for 503ms"),
        ]
        collect.apple("\n".join(map(json.dumps, logs)), [], [], T, T+2, xpc=notices)
        self.assertEqual(len(notices), 5)
        items = [
            dict(kind="exec", pid=8, parent_pid=1, process=app, at=.01),
            dict(kind="exec", pid=10, parent_pid=8, process="Nelomai", at=.1),
            dict(kind="exec", pid=9, parent_pid=1, process=web, responsible_pid=8, at=.2),
            dict(kind="exec", pid=12, parent_pid=1, process=net, responsible_pid=8, at=.25),
            dict(kind="exit", pid=9, process=web, stat=256, at=.7),
            dict(kind="exit", pid=10, process="Nelomai", stat=0, at=.704),
            dict(kind="exit", pid=12, process=net, stat=0, at=.8),
            dict(kind="exit", pid=8, process=app, stat=0, at=.9),
            dict(kind="exec", pid=11, parent_pid=1, process=app, at=1),
        ]
        action = dict(kind="switch", phase="complete", owner_pid=8, successor_pid=11,
                      requested_at=T+.3, completed_at=T+1.5, to="latest", **{"from": "stable"})

        def run(messages=notices, change=action, status=256, network_owner=8):
            records = [dict(e, target_app=True, time=T+e["at"], seq=i) for i,e in enumerate(items,1)]
            records[4]["stat"] = status
            row = dict(platform="macos", begin=T, end=T+2, events=[], webkit_xpc=messages,
                       processes_before={}, processes_after={"11":app}, errors=[], driver_exit=0,
                       observed_starts=[dict(e, at=e["time"]) for e in records if e["kind"]=="exec"],
                       observed_exits=[dict(pid=e["pid"], process=e["process"], at=e["time"],
                                           exit_code=(status//256 if status==256 else -status) if e["pid"]==9 else 0)
                                       for e in records if e["kind"]=="exit"])
            records[3]["responsible_pid"] = network_owner
            trace = [dict(checkpoint=0,gap=False,time=T-1), *records, dict(checkpoint=10,gap=False,time=T+3)]
            self.assertEqual(audit.macos_guardian.attach(row,trace,actions=[change]), [])
            return audit.desktop_exit_gaps(row, [])

        self.assertFalse(run())
        for n in range(len(notices)):
            self.assertIn("desktop_exit_unexplained", run(notices[:n]+notices[n+1:]))
        for bad in ([dict(notices[0], client=99), *notices[1:]], [*notices, notices[0]],
                    [*notices[:-1], dict(notices[-1],client=42)],
                    [*notices[:-1], dict(notices[-1],ran_ms=1533)],
                    [*notices[:-1], dict(notices[-1],ran_ms=999999)],
                    [dict(notices[0],launchd=[0,9,9]), *notices[1:]]):
            self.assertIn("desktop_exit_unexplained", run(bad))
        self.assertIn("desktop_exit_unexplained", run(change=dict(action, phase="local_stopped")))
        self.assertIn("desktop_exit_unexplained", run(status=9))
        renderer = dict(pid=9, at=T+.61, client=10, process=web)
        self.assertFalse(run([*notices, renderer, dict(renderer, at=T+.62, client=None)]))
        self.assertIn("desktop_exit_unexplained", run([*notices, dict(renderer, client=99)]))
        self.assertIn("desktop_exit_unexplained", run(network_owner=10))
        self.assertIn("desktop_exit_unexplained", run([*notices, dict(notices[1], at=T+.601, client=99)]))
        fake = []
        collect.apple(json.dumps(dict(logs[-1],processID=3)), [], [], T, T+2, xpc=fake)
        self.assertFalse(fake)

    def test_webcontent_upgrade_needs_exact_runningboard_client_and_es_quit(self):
        web = "com.apple.WebKit.WebContent"
        service = "nelomai-unix-service"
        items = [
            dict(kind="exec", pid=7, parent_pid=1, process=service),
            dict(kind="exec", pid=8, parent_pid=1, process="nelomai-app"),
            dict(kind="exec", pid=10, parent_pid=8, process="Nelomai"),
            dict(kind="exec", pid=9, parent_pid=1, process=web, responsible_pid=8),
            dict(kind="signal", pid=10, sender_pid=8, signal=9, process="Nelomai"),
            dict(kind="exit", pid=9, process=web, stat=256),
            dict(kind="exit", pid=10, process="Nelomai", stat=9),
            dict(kind="exit", pid=8, process="nelomai-app", stat=0),
            dict(kind="signal", pid=7, sender_pid=1, signal=15, process=service),
            dict(kind="exit", pid=7, process=service, stat=15),
            dict(kind="exec", pid=11, parent_pid=1, process=service),
        ]
        for n, item in enumerate(items, 1):
            item.update(time=T+n*.1, seq=n, target_app=True)
        actions = [dict(kind="quit", owner_pid=8, requested_at=T+.45, completed_at=T+.82),
                   dict(kind="replace_service", owner_pid=7, successor_pid=11, requested_at=T+.85, completed_at=T+2)]
        msg = ("[xpcservice<com.apple.WebKit.WebContent([anon<Nelomai>(501):10])(501)>{vt hash: 0}"
               "[uuid:abc]{definition:com.apple.WebKit.WebContent[standard][client]}:9:9] "
               "termination reported by launchd (0, 0, 256)")
        def run(message=msg, source="/usr/libexec/runningboardd", evidence=actions, mode="upgrade",
                when=T+.75, stopped=256, sender=8, clients=(10, None), extra=()):
            notices = [dict(pid=9, at=T+.51+n*.01, process=web, client=client)
                       for n, client in enumerate(clients)]
            notices.extend(extra)
            collect.apple(json.dumps(dict(processImagePath=source, eventMessage=message, timestamp=when)),
                          [], [], T, T+3, xpc=notices)
            records = [dict(e) for e in items]
            records[4]["sender_pid"] = sender
            records[5]["stat"] = stopped
            row = dict(platform="macos", begin=T, end=T+3, installation=mode, events=[], webkit_xpc=notices,
                       processes_before={}, processes_after={"11":service}, errors=[], driver_exit=0,
                       observed_starts=[dict(e, at=e["time"]) for e in records if e["kind"]=="exec"],
                       observed_exits=[dict(pid=e["pid"], process=e["process"], at=e["time"],
                                            exit_code=1 if e["pid"]==9 else -e["stat"])
                                       for e in records if e["kind"]=="exit"])
            trace = [dict(checkpoint=0, gap=False, time=T-1), *records, dict(checkpoint=12, gap=False, time=T+4)]
            row["errors"].extend(audit.macos_guardian.attach(row, trace, actions=evidence))
            return row
        delayed = [dict(actions[0],requested_at=T+.805), actions[1]]
        markers = [dict(pid=10, process="Nelomai", client=None, marker="menu", at=T+.45),
                   dict(pid=8, process="nelomai-app", client=None, marker="exit_handler", at=T+.79)]
        self.assertFalse(audit.desktop_exit_gaps(run(evidence=delayed, extra=markers), []))
        for bad in (markers[1:], markers[:1], markers+[markers[0]],
                    [markers[0], dict(markers[1], at=T+.3)],
                    [markers[0], dict(markers[1], at=T+.49)],
                    [dict(markers[0], pid=11), markers[1]], [dict(markers[0], at=T+.51), markers[1]]):
            self.assertIn("desktop_exit_unexplained", audit.desktop_exit_gaps(run(evidence=delayed, extra=bad), []))
        original = web
        web = "com.apple.WebKit.GPU"
        items[3]["process"] = items[5]["process"] = web
        gpu = msg.replace(original, web)
        self.assertFalse(audit.desktop_exit_gaps(run(message=gpu), []))
        for bad in (msg, msg.replace(original, web, 1), gpu.replace("256", "9")):
            self.assertIn("desktop_exit_unexplained", audit.desktop_exit_gaps(run(message=bad), []))
        web = original
        items[3]["process"] = items[5]["process"] = web
        row = run()
        self.assertEqual(row["errors"], [])
        self.assertFalse(audit.desktop_exit_gaps(row, []))
        for clients in ((), (10,), (None,), (12, None), (None, 10)):
            with self.subTest(clients=clients):
                self.assertIn("desktop_exit_unexplained", audit.desktop_exit_gaps(run(clients=clients), []))
        for bad in (dict(message=msg.replace(":10]",":12]")), dict(message=msg.replace("256","9")),
                    dict(source="/tmp/runningboardd"), dict(evidence=actions[1:]), dict(evidence=actions[:1]),
                    dict(mode="clean"), dict(when=T+1.9), dict(sender=12), dict(stopped=9)):
            with self.subTest(bad=bad):
                invalid = run(**bad)
                audit.desktop_exit_gaps(invalid, [])
                self.assertIn(9, [e["pid"] for e in invalid["unconfirmed_exits"]])
        fault = dict(events.hit(T+.6, web, "crash", "DiagnosticReports"), source="webview", pid=9)
        report = dict(id="11223344", sha256="b"*64, events=[], trigger="manual")
        self.assertEqual(audit.compare(dict(row, events=[fault]), dict(receipt=True, reports=[report]))["status"], "FAIL")

    def test_windows_legacy_tree_does_not_invent_the_terminator(self):
        starts = [dict(pid=8, process="nelomai-app", at=T),
                  dict(pid=9, process="nelomai-runtime", parent_pid=8, at=T+1),
                  dict(pid=10, process="nelomai-runtime", parent_pid=9, at=T+1)]
        exits = [dict(starts[1], at=T+1, exit_code=1), dict(starts[2], at=T+4, exit_code=1),
                 dict(starts[0], at=T+5, exit_code=0)]
        row = dict(platform="windows", installation="upgrade", begin=T, end=T+6, events=[],
                   observed_starts=starts, observed_exits=exits, processes_before={}, processes_after={})
        self.assertEqual(audit.desktop_exit_gaps(row, []).count("desktop_exit_unexplained"), 2)
        self.assertEqual(row["windows_runtime_trees"][0]["short_lived_parent"], 9)
        self.assertEqual([e["pid"] for e in row["unconfirmed_exits"]], [9, 10])
        self.assertEqual({e["evidence"] for e in row["unconfirmed_exits"]}, {"observed_tree_only"})
        damaged = dict(row, errors=[], driver_exit=0,
                       observed_starts=starts+[dict(pid=10,parent_pid=9,process="nelomai-runtime")])
        crash = events.hit(T+3,"nelomai-runtime","crash","helper_log")
        report = dict(id="11223344",sha256="b"*64,events=[crash],trigger="manual")
        result = audit.compare(damaged,dict(receipt=True,reports=[report]))
        self.assertIn("invalid_desktop_event", result["gaps"])
        self.assertEqual(result["status"], "FAIL")
        starts[2]["parent_pid"] = 8
        audit.desktop_exit_gaps(row, [])
        self.assertFalse(row["windows_runtime_trees"])

    def test_nonzero_desktop_exit_needs_os_termination_evidence(self):
        for platform, name in (("windows", "nelomai-runtime"), ("linux", "nelomai-unix-se"),
                               ("macos", "nelomai-unix-service")):
            windows = platform == "windows"
            owner = "nelomai-app" if windows else name
            start = dict(pid=71, process=name, at=T+1, parent_pid=70 if windows else 69)
            proof = dict(sender_pid=70, at=T+2)
            if windows:
                start["role"] = "donor"
            else:
                start["role"] = "guardian"
                proof.update(signal=9, leader_pid=69, leader_at=T+0.5, owner_pid=70)
            end = dict(pid=71, process=name, at=T+3, exit_code=1 if windows else -9,
                       termination=proof)
            row = dict(platform=platform, begin=T, end=T+5, observed_starts=[start],
                       observed_exits=[end], events=[], processes_before={70:owner},
                       processes_after={70:owner})
            self.assertFalse(audit.desktop_exit_gaps(row, []))
            owner_end = dict(pid=70, process=owner, at=end["at"], exit_code=0)
            for pair in ([owner_end, end], [end, owner_end]):
                same_tick = dict(row, observed_exits=pair, processes_after={})
                self.assertFalse(audit.desktop_exit_gaps(same_tick, []))
            earlier = dict(row, observed_exits=[dict(owner_end, at=T+1.5), end], processes_after={})
            self.assertIn("desktop_exit_unexplained", audit.desktop_exit_gaps(earlier, []))
            for source in ("os", "panel"):
                event = dict(events.hit(T+2, name, "crash", source), pid=71)
                report = dict(id="1234abcd", sha256="c" * 64, trigger="manual",
                              events=[event] if source == "panel" else [])
                local = dict(row, errors=[], driver_exit=0, events=[event] if source == "os" else [])
                reply = {"receipt": True, "reports": [report]}
                self.assertEqual(audit.compare(local, reply)["status"], "FAIL")
            for bad in (None, {}, dict(proof, sender_pid=72), dict(proof, at=T+4),
                        dict(proof, at=T)):
                row["observed_exits"] = [dict(end, termination=bad)]
                self.assertIn("desktop_exit_unexplained", audit.desktop_exit_gaps(row, []))
            row["observed_exits"] = [end]
            if windows:
                start.pop("role")
            else:
                proof["signal"] = 15
            self.assertIn("desktop_exit_unexplained", audit.desktop_exit_gaps(row, []))

    def test_android_https_retains_late_tls_and_requires_matching_tunnel(self):
        import android_https
        from unittest.mock import Mock

        flow = dict(begin=dict(guest_epoch=T+15, ip="192.0.2.1", local_port=40321),
                    tls_ready=dict(guest_epoch=T+18), finished=dict(guest_epoch=T+23, result="200"))
        with tempfile.TemporaryDirectory() as root:
            directory = Path(root)
            (directory / "packets.log").write_text("trace")
            (directory / "capture.log").write_text("0 packets dropped by kernel")
            fixture = Mock(PROBE="qa", TARGETS=("192.0.2.1",))
            fixture.uid_for.return_value = "10209"
            fixture.capture.return_value = nullcontext()
            fixture.probe_phase.return_value = [flow]
            fixture.handshake_interfaces.return_value = ["tun0"]
            fixture.matching_packets.return_value = [dict(epoch=T+16, interface="tun0")]
            result = android_https.confirm(directory, ["tun0"], fixture)
            self.assertEqual(result[0]["time"], T+23)
            self.assertGreaterEqual(fixture.capture.call_args.args[2], 27+7)
            fixture.matching_packets.return_value = [dict(epoch=T+16, interface="wlan0")]
            with self.assertRaises(ValueError):
                android_https.confirm(directory, ["tun0"], fixture)
            fixture.matching_packets.return_value = []
            with self.assertRaises(ValueError):
                android_https.confirm(directory, ["tun0"], fixture)

    def test_macos_interval_cannot_claim_es_confirmation_from_the_receipt(self):
        service = "nelomai-unix-service"
        start = dict(pid=70, process="amneziawg-go", parent_pid=69, at=T+3)
        guardian = dict(pid=71, process=service, parent_pid=70, role="guardian", at=T+2)
        proof = dict(source="es_guardian", sender_pid=71, target_pid=70, at=T+4,
                     leader_at=T+1, group=70, signal=9)
        with tempfile.TemporaryDirectory() as root:
            folder = Path(root) / "process-audit" / "macos-retry"
            folder.mkdir(parents=True)
            row = dict(platform="macos", case="macos-retry", installation="interval",
                       begin=T, end=T+7, errors=[], artifact_sha256="test",
                       events=[], driver_exit=0, processes_before={69:service}, processes_after={69:service})
            audit.save(folder / "receipt.json", dict(
                artifact_sha256="test", observed_starts=[guardian, start],
                observed_exits=[dict(start, at=T+5, exit_code=-9, termination=proof),
                                dict(guardian, at=T+6, exit_code=0)]))
            reply = dict(receipt=True, reports=[dict(id="1234abcd", sha256="d"*64, trigger="manual", events=[])])
            with patch.object(audit, "fetch", return_value=reply):
                self.assertEqual(audit.reconcile({}, row, folder, 0), "INCOMPLETE")
            self.assertIn("desktop_exit_unexplained", audit.read(folder / "result.json")["gaps"])

    def test_macos_recheck_rejects_replaced_signal_evidence(self):
        with tempfile.TemporaryDirectory() as root:
            folder = Path(root) / "process-audit" / "macos-clean"
            folder.mkdir(parents=True)
            trace = Path(root) / "macos" / "clean-es.jsonl"
            trace.parent.mkdir()
            trace.write_text("\n".join(map(json.dumps, macos_es_sample())))
            row = dict(platform="macos", case="macos-clean", installation="clean",
                       begin=T, end=T+4, errors=[], artifact_sha256="test",
                       events=[], driver_exit=0, processes_before={}, processes_after={})
            start = dict(pid=8, process="nelomai-app", at=T+1)
            audit.save(folder / "receipt.json", dict(artifact_sha256="test",
                       observed_starts=[start], observed_exits=[dict(start, at=T+2, exit_code=0)]))
            reply = dict(receipt=True, reports=[dict(id="1234abcd", sha256="d"*64, trigger="manual", events=[])])
            with patch.object(audit, "fetch", return_value=reply):
                self.assertEqual(audit.reconcile({}, dict(row, errors=[]), folder, 0), "PASS")
                trace.write_text('{"checkpoint":5}\n')
                self.assertEqual(audit.reconcile({}, dict(row, errors=[]), folder, 0), "INCOMPLETE")

    def test_macos_traces_belong_to_one_case_and_report_capture_gaps(self):
        with tempfile.TemporaryDirectory() as root:
            plan = {"cases": {name: dict(platform="macos", installation="clean")
                              for name in ("first", "second", "absent", "empty", "late", "early", "partial", "wrong", "omitted")}}
            start = dict(pid=8, process="nelomai-app", at=T+1)
            reply = dict(receipt=True, reports=[dict(id="1234abcd", sha256="d"*64, trigger="manual", events=[])])
            for name in (*plan["cases"], "first"):
                folder = Path(root) / "process-audit" / name
                folder.mkdir(parents=True, exist_ok=True)
                row = dict(platform="macos", case=name, installation="clean", begin=T, end=T+4,
                           errors=[], artifact_sha256="test", events=[], driver_exit=0,
                           processes_before={}, processes_after={})
                audit.save(folder / "receipt.json", dict(artifact_sha256="test",
                           observed_starts=[start], observed_exits=[dict(start, at=T+2, exit_code=0)]))
                if name != "absent":
                    records = macos_es_sample()
                    if name == "second":
                        records[0].update(gap=True, time=T)
                    elif name == "empty":
                        del records[1:3]
                    elif name == "late":
                        records.pop(0)
                    elif name == "early":
                        records.pop()
                    elif name == "partial":
                        records.pop(2)
                    elif name == "wrong":
                        records[2].update(stat=9)
                    elif name == "omitted":
                        records.insert(3, dict(records[2], pid=9, seq=3, stat=9))
                    (folder / "macos-es.jsonl").write_text("\n".join(map(json.dumps, records)))
                with patch.object(audit, "fetch", return_value=reply):
                    status = audit.reconcile(plan, row, folder, 0)
                self.assertEqual(status, "PASS" if name == "first" else "INCOMPLETE", name)

    def test_staged_windows_installer_is_included_in_exit_history(self):
        for name in ("Nelomai-053-c2uXDoVu-0.5.1", "nelomai-054-abc31245-0.5.3.exe"):
            self.assertTrue(events.PROC.fullmatch(name))
            start = dict(pid=71, process=name, at=T+1)
            row = dict(platform="windows", begin=T, end=T+5, observed_starts=[start],
                       observed_exits=[dict(start, at=T+2, exit_code=0)], events=[])
            self.assertFalse(audit.desktop_exit_gaps(row, []))
            row["observed_exits"][0]["exit_code"] = 1
            self.assertIn("desktop_exit_unexplained", audit.desktop_exit_gaps(row, []))
        self.assertFalse(events.PROC.fullmatch("Nelomai-053-c2uXDoVu-0.5.1.exe.extra"))

    def test_macos_unrelated_process_events_do_not_prove_trace_boundaries(self):
        row = dict(begin=T, end=T+4, observed_starts=[dict(pid=8, process="nelomai-app", at=T+1)],
                   observed_exits=[dict(pid=8, process="nelomai-app", at=T+2, exit_code=0)])
        for missing in ((0,), (-1,), (0, -1)):
            records = macos_es_sample()
            for index in missing:
                mark = records[index]
                records[index] = dict(seq=mark["checkpoint"], time=mark["time"], kind="exec",
                                      pid=55, process="other", target_app=False)
            self.assertIn("macos_signal_trace_truncated", audit.macos_guardian.attach(row, records))

    def test_macos_gap_on_next_checkpoint_can_overlap_the_observation_tail(self):
        row = dict(begin=T, end=T+4, observed_starts=[dict(pid=8, process="nelomai-app", at=T+1)],
                   observed_exits=[dict(pid=8, process="nelomai-app", at=T+2, exit_code=0)])
        for last, affected in [(T+2, True), (T+4, True), (T+5, False)]:
            records = macos_es_sample()
            records[-1].update(time=last)
            records.append(dict(checkpoint=6, time=T+7, gap=True))
            self.assertEqual("macos_signal_trace_gap" in audit.macos_guardian.attach(row, records), affected)

    def test_macos_es_catches_missing_short_lived_owned_webkit_after_driver_exit(self):
        for parent, responsible, owned in [(8, 1, True), (1, 8, True), (1, 123, False)]:
            row = dict(begin=T, end=T+4, observed_starts=[], observed_exits=[],
                       processes_before={"8": "nelomai-app"})
            renderer = dict(pid=77, process="com.apple.WebKit.WebContent", target_app=True,
                            parent_pid=parent, responsible_pid=responsible)
            records = [dict(checkpoint=0, gap=False, time=T-1),
                       dict(renderer, kind="exec", seq=1, time=T+1),
                       dict(kind="exit", seq=2, time=T+2, pid=8, process="nelomai-app", stat=0),
                       dict(renderer, kind="exit", seq=3, time=T+3, stat=9, parent_pid=1),
                       dict(checkpoint=4, gap=False, time=T+5)]
            row["observed_exits"].append(dict(pid=8, process="nelomai-app", at=T+2, exit_code=0))
            gaps = audit.macos_guardian.attach(row, records)
            self.assertEqual("macos_signal_history_mismatch" in gaps, owned)

    def test_macos_es_requires_owned_live_webkit_in_the_receipt(self):
        renderer = "com.apple.WebKit.WebContent"
        for kind in ("fork", "exec"):
            row = dict(platform="macos", begin=T, end=T+4, events=[], observed_starts=[],
                       observed_exits=[], processes_before={"8": "nelomai-app"},
                       processes_after={"8": "nelomai-app"}, launchd_webkit={"77": renderer})
            start = dict(pid=77, process=renderer, parent_pid=1, responsible_pid=8, at=T+1)
            records = [dict(checkpoint=0, gap=False, time=T-1),
                       dict(start, kind=kind, seq=1, time=T+1, target_app=True),
                       dict(checkpoint=2, gap=False, time=T+5)]
            self.assertFalse(audit.desktop_exit_gaps(row, []))
            self.assertIn("macos_signal_history_mismatch", audit.macos_guardian.attach(row, records))
            row["observed_starts"] = [start]
            self.assertFalse(audit.macos_guardian.attach(row, records))
            self.assertFalse(audit.desktop_exit_gaps(row, []))

    def test_macos_webkit_ownership_survives_launchd_reparenting_before_baseline(self):
        renderer = "com.apple.WebKit.WebContent"
        baseline = collect.inventory(f"77 1 {renderer}", "macos")
        self.assertEqual(baseline, {})
        row = dict(begin=T, end=T+4, observed_starts=[], observed_exits=[], processes_before=baseline)
        records = [
            dict(checkpoint=0, time=T-4, gap=False),
            dict(kind="exec", seq=1, time=T-3, pid=8, process="nelomai-app"),
            dict(kind="exec", seq=2, time=T-2, pid=77, process=renderer, parent_pid=1, responsible_pid=8),
            dict(kind="exit", seq=3, time=T-1, pid=8, process="nelomai-app", stat=0),
            dict(kind="exit", seq=6, time=T+2, pid=77, process=renderer, parent_pid=1, stat=9),
            dict(checkpoint=7, time=T+5, gap=False),
        ]
        self.assertIn("macos_signal_history_mismatch", audit.macos_guardian.attach(row, records))
        records[4:4] = [dict(records[4], time=T-0.8, seq=4, stat=0),
                        dict(records[2], time=T-0.4, seq=5, responsible_pid=999)]
        self.assertFalse(audit.macos_guardian.attach(row, records))

    def test_macos_es_attributes_an_existing_launchd_renderer_hang(self):
        renderer = "com.apple.WebKit.WebContent"
        reports = [f"{T+1}\twebkit:77:/tmp/{renderer}-2026-12-01.hang"]
        faults = collect.apple("", [], reports, T, T+4)
        self.assertEqual(len(faults), 1)
        for responsible in (8, 999):
            row = dict(platform="macos", begin=T, end=T+4, events=faults, observed_starts=[],
                       observed_exits=[], processes_before={}, processes_after={},
                       launchd_webkit={"77":renderer}, errors=[], driver_exit=0)
            records = [
                dict(checkpoint=0, time=T-4, gap=False),
                dict(kind="exec", seq=1, time=T-3, pid=8, process="nelomai-app"),
                dict(kind="exec", seq=2, time=T-2, pid=77, process=renderer, parent_pid=1,
                     responsible_pid=responsible),
                dict(kind="exit", seq=3, time=T-1, pid=8, process="nelomai-app", stat=0),
                dict(checkpoint=4, time=T+5, gap=False),
            ]
            self.assertFalse(audit.macos_guardian.attach(row, records))
            report = dict(id="1234abcd", sha256="d"*64, trigger="manual", events=[])
            result = audit.compare(row, dict(receipt=True, reports=[report]))
            self.assertEqual(result["status"], "FAIL" if responsible == 8 else "PASS")
            # The owner may be older than ES and still present at baseline.
            row.update(processes_before={"8": "nelomai-app"}, processes_after={"8": "nelomai-app"})
            self.assertFalse(audit.macos_guardian.attach(row, [records[0], records[2], records[4]]))
            result = audit.compare(row, dict(receipt=True, reports=[report]))
            self.assertEqual(result["status"], "FAIL" if responsible == 8 else "PASS")
            # A different process reusing the owner's PID is not evidence.
            later_owner = dict(records[1], time=T-1, seq=3)
            self.assertFalse(audit.macos_guardian.attach(row, [records[0], records[2], later_owner, records[4]]))
            self.assertEqual(audit.compare(row, dict(receipt=True, reports=[report]))["status"], "PASS")

    def test_macos_engine_requires_direct_guardian_signal_and_pre_exec_fork(self):
        service = "nelomai-unix-service"
        engine = "amneziawg-go"
        guardian = dict(pid=71, parent_pid=70, process=service, at=T+2, role="guardian")
        start = dict(pid=70, parent_pid=69, process=engine, at=T+3)
        end = dict(start, at=T+5, exit_code=-9)
        orphan = dict(guardian, at=T+6, parent_pid=1, exit_code=-9)
        row = dict(platform="macos", begin=T, end=T+7, observed_starts=[guardian, start],
                   observed_exits=[end, orphan], events=[], processes_before={69:service},
                   processes_after={69:service})
        es = [
            dict(kind="fork", pid=70, parent_pid=69, sender_pid=69, process=service),
            dict(kind="fork", pid=71, parent_pid=70, sender_pid=70, process=service),
            dict(kind="exec", pid=70, parent_pid=69, sender_pid=70, process=engine),
            dict(kind="signal", pid=70, parent_pid=69, sender_pid=71, process=engine, signal=9),
            dict(kind="exit", pid=70, parent_pid=69, sender_pid=70, process=engine, stat=9),
            dict(kind="exit", pid=71, parent_pid=1, sender_pid=71, process=service, stat=9),
        ]
        for n, item in enumerate(es, 1):
            item.update(time=T+n, seq=n, group=70)
        # A service which sent a signal and stayed alive has no exit in the interval.
        live = dict(row, observed_starts=[dict(pid=69, process=service, at=T), start],
                    observed_exits=[dict(end)], processes_before={})
        service_signal = [es[0], es[2], dict(es[3], sender_pid=69), es[4]]
        audit.macos_guardian.attach(live, service_signal)
        self.assertIn("desktop_exit_unexplained", audit.desktop_exit_gaps(live, []))
        with self.assertRaises(ValueError):
            audit.macos_guardian.attach(row, [*es[:2], dict(es[2], seq=1), *es[3:]])
        for index, change in [(1, dict(group=99)), (3, dict(signal=15)),
                              (3, dict(sender_pid=69)), (4, dict(stat=0)), (5, dict(time=T+3))]:
            bad = list(es)
            bad[index] = dict(es[index], **change)
            audit.macos_guardian.attach(row, bad)
            self.assertEqual(audit.desktop_exit_gaps(row, []).count("desktop_exit_unexplained"), 2)
        # Both exits follow the same group signal. Either may arrive first.
        earlier = dict(orphan, at=T+5, parent_pid=70)
        later = dict(end, at=T+6)
        reverse = dict(row, observed_exits=[earlier, later])
        reverse_es = [*es[:4], dict(es[5], time=T+5, seq=5, parent_pid=70), dict(es[4], time=T+6, seq=6)]
        audit.macos_guardian.attach(reverse, reverse_es)
        self.assertEqual(audit.desktop_exit_gaps(reverse, []), ["desktop_exit_unexplained"])
        self.assertNotIn("termination", earlier)
        self.assertEqual(later["termination"]["sender_pid"], 71)
        audit.macos_guardian.attach(row, es)
        self.assertEqual(audit.desktop_exit_gaps(row, []), ["desktop_exit_unexplained"])
        self.assertNotIn("termination", orphan)
        self.assertEqual(end["termination"]["sender_pid"], 71)
        end["termination"]["sender_pid"] = 69
        self.assertEqual(audit.desktop_exit_gaps(row, []).count("desktop_exit_unexplained"), 2)

    def test_macos_preexisting_service_replacement_requires_covered_prior_exec(self):
        service = "nelomai-unix-service"
        es = [
            dict(checkpoint=0, gap=False, time=T-2),
            dict(kind="exec", pid=8, seq=1, time=T-1, parent_pid=1, process=service, target_app=True),
            dict(kind="signal", pid=8, seq=2, time=T+1, sender_pid=1, signal=15, process=service, target_app=True),
            dict(kind="exit", pid=8, seq=3, time=T+1.1, stat=15, process=service, target_app=True),
            dict(kind="exec", pid=9, seq=4, time=T+1.2, parent_pid=1, process=service, target_app=True),
            dict(checkpoint=5, gap=False, time=T+3),
        ]
        for records, confirmed in [(es, True), (es[:1]+es[2:], False),
                                   ([dict(es[0],time=T-.5)]+es[1:], False)]:
            row = dict(platform="macos", installation="upgrade", begin=T, end=T+2, events=[],
                       processes_before={"8":service}, processes_after={"9":service},
                       observed_starts=[dict(pid=9, process=service, at=T+1.2, parent_pid=1)],
                       observed_exits=[dict(pid=8, process=service, at=T+1.1, exit_code=-15)])
            action = dict(kind="replace_service", owner_pid=8, successor_pid=9,
                          requested_at=T+.5, completed_at=T+1.5)
            audit.macos_guardian.attach(row, records, actions=[action])
            self.assertEqual(not audit.desktop_exit_gaps(row, []), confirmed)

    def test_slow_upgrade_needs_immediate_service_successor(self):
        service = "nelomai-unix-service"
        for delay, sender, expected in ((.025,1,True), (.251,1,False), (.025,2,False)):
            records = [
                dict(kind="exec", pid=8, parent_pid=1, time=T+.1),
                dict(kind="signal", pid=8, sender_pid=sender, signal=15, time=T+30),
                dict(kind="exit", pid=8, stat=15, time=T+30.1),
                dict(kind="exec", pid=9, parent_pid=1, time=T+30.1+delay),
            ]
            for n, e in enumerate(records,1):
                e.update(process=service, target_app=True, seq=n)
            trace = [dict(checkpoint=0,gap=False,time=T-1), *records, dict(checkpoint=5,gap=False,time=T+71)]
            row = dict(platform="macos",installation="upgrade",begin=T,end=T+70,events=[],
                       processes_before={}, processes_after={"9":service},
                       observed_starts=[dict(e, at=e["time"]) for e in records if e["kind"]=="exec"],
                       observed_exits=[dict(pid=8,process=service,at=T+30.1,exit_code=-15)])
            action = dict(kind="replace_service", owner_pid=8, successor_pid=9,
                          requested_at=T+1, completed_at=T+69)
            self.assertEqual(audit.macos_guardian.attach(row,trace,actions=[action]), [])
            self.assertEqual(not audit.desktop_exit_gaps(row, []), expected)

    def test_macos_snapshot_receipt_preserves_actions(self):
        action = dict(kind="quit", owner_pid=8, requested_at=T+.5, completed_at=T+1.5)
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)/"process-audit"/"macos"
            row = dict(platform="macos", artifact_sha256="b"*64)
            def driver(cmd, env, cwd, check):
                audit.save(Path(env["NELOMAI_RECEIPT"]), dict(macos_actions=[action], observed_starts=[],
                           observed_exits=[], owner=999))
                return subprocess.CompletedProcess(cmd, 0)
            with (patch.object(collect, "capture", side_effect=[dict(at=T),dict(at=T+2,events=[])]),
                  patch.object(audit.subprocess,"run",side_effect=driver),
                  patch.object(audit,"snapshot_receipt",return_value=dict(owner=1)),
                  patch.object(audit,"reconcile")):
                audit.run(dict(settle=0),dict(platform="macos", driver=["driver"],proof={}),folder,row)
            receipt = audit.read(folder/"receipt.json")
            self.assertEqual(receipt["owner"], 1)
            self.assertEqual(receipt["macos_actions"], [action])

    def test_intermediate_controller_requires_its_own_exit_and_xpc_evidence(self):
        app, web = "nelomai-app", "com.apple.WebKit.Networking"
        starts = [(8, app, 1, .1), (12, app, 1, .4), (13, "Nelomai", 12, .5),
                  (9, web, 1, .6), (10, app, 1, 1.2)]
        exits = [(8, app, .3, 0), (13, "Nelomai", .7, 0), (9, web, .8, -9), (12, app, 1., 0)]
        action = dict(kind="switch", owner_pid=8, successor_pid=10, requested_at=T+.2,
                      completed_at=T+2, phase="complete", to="latest", **{"from":"stable"})
        def check(client=13, sender=1, code=0, signal=.72, owner=12, phase="complete"):
            begin = [dict(pid=i, process=name, at=T+t, parent_pid=parent,
                          responsible_pid=owner if i==9 else parent) for i,name,parent,t in starts]
            end = [dict(pid=i, process=name, at=T+t, exit_code=code if i==13 else status)
                   for i,name,t,status in exits]
            trace = [dict(kind="exec",time=r["at"],**r) for r in begin]
            trace += [dict(kind="exit",time=e["at"],stat=9 if e["pid"]==9 else e["exit_code"]*256,
                           **e) for e in end]
            trace.append(dict(kind="signal", time=T+signal, pid=9, sender_pid=sender, signal=9, process=web))
            trace.sort(key=lambda e:e["time"])
            for i,e in enumerate(trace,1):
                e.update(seq=i,target_app=True)
            row = dict(platform="macos", begin=T, end=T+3, events=[], processes_before={},
                       processes_after={"10":app}, observed_starts=begin, observed_exits=end,
                       webkit_xpc=[dict(at=T+.75,client=client,pid=9,process=web)])
            es = [dict(checkpoint=0,gap=False,time=T-1), *trace,
                  dict(checkpoint=len(trace)+1,gap=False,time=T+4)]
            return audit.macos_guardian.attach(row,es,actions=[dict(action,phase=phase)]) + audit.desktop_exit_gaps(row,[])
        self.assertFalse(check())
        for arg in (dict(client=42),dict(sender=8),dict(code=1),dict(signal=.65),
                    dict(owner=8),dict(phase="pending")):
            self.assertIn("desktop_exit_unexplained",check(**arg))
        starts.append((18, app, 1, .9))
        self.assertIn("desktop_exit_unexplained", check())

    def test_windows_upgrade_requires_monitor_before_first_action(self):
        case = dict(platform="windows", installation="upgrade", guest=["qa"])
        with patch.object(collect, "windows_snapshot", return_value={}) as fetch:
            with self.assertRaisesRegex(ValueError, "ProcessExitMonitor"):
                collect.capture(case)
            fetch.return_value = {"runtime_monitor":True}
            self.assertTrue(collect.capture(case)["runtime_monitor"])
            fetch.return_value = {"runtime_monitor":False}
            self.assertFalse(collect.capture(dict(case, installation="clean"))["runtime_monitor"])

    def test_macos_switch_requires_launchd_signal_and_a_completed_relaunch(self):
        app, web = "nelomai-app", "com.apple.WebKit.Networking"
        es = [
            dict(checkpoint=0, gap=False, time=T-1),
            dict(kind="exec", pid=8, parent_pid=1, process=app),
            dict(kind="exec", pid=9, parent_pid=1, process=web, responsible_pid=8),
            dict(kind="signal", pid=9, sender_pid=1, signal=9, process=web),
            dict(kind="exit", pid=9, process=web, stat=9),
            dict(kind="exit", pid=8, process=app, stat=0),
            dict(kind="exec", pid=10, parent_pid=1, process=app),
            dict(checkpoint=7, gap=False, time=T+8),
        ]
        for n, item in enumerate(es[1:-1], 1):
            item.update(time=T+n*.1, seq=n, target_app=True)
        request = dict(kind="switch", owner_pid=8, successor_pid=10, requested_at=T+.25,
                       completed_at=T+1, phase="complete", to="stable", **{"from":"latest"})

        def check(action, trace=es):
            row = dict(platform="macos", begin=T, end=T+7, events=[],
                       processes_before={}, processes_after={"10":app},
                       observed_starts=[dict(pid=r["pid"], process=r["process"], at=r["time"],
                                             parent_pid=1, responsible_pid=r.get("responsible_pid"))
                                        for r in (es[1], es[2], es[6])],
                       observed_exits=[dict(pid=9, process=web, at=T+.4, exit_code=-9),
                                       dict(pid=8, process=app, at=T+.5, exit_code=0)])
            return audit.macos_guardian.attach(row, trace, actions=[action])+audit.desktop_exit_gaps(row, [])
        self.assertFalse(check(request))
        for bad in (dict(phase="pending"), dict(owner_pid=7), dict(successor_pid=8), dict(requested_at=T+.31)):
            self.assertIn("desktop_exit_unexplained", check(dict(request, **bad)))
        self.assertIn("desktop_exit_unexplained", check(request, es[:3]+[dict(es[3],sender_pid=5)]+es[4:]))
        self.assertIn("desktop_exit_unexplained", check(request, es[:6]+[dict(es[6],parent_pid=42)]+es[7:]))

    def test_macos_networking_quit_requires_confirmed_runtime_exit(self):
        app, web = "nelomai-app", "com.apple.WebKit.Networking"
        es = [
            dict(checkpoint=0, gap=False, time=T-1),
            dict(kind="exec", pid=8, parent_pid=1, process=app),
            dict(kind="exec", pid=9, parent_pid=1, process=web, responsible_pid=8),
            dict(kind="exec", pid=10, parent_pid=8, process="Nelomai"),
            dict(kind="signal", pid=10, sender_pid=8, signal=9, process="Nelomai"),
            dict(kind="exit", pid=10, process="Nelomai", stat=9),
            dict(kind="signal", pid=9, sender_pid=1, signal=9, process=web),
            dict(kind="exit", pid=9, process=web, stat=9),
            dict(kind="exit", pid=8, process=app, stat=0),
            dict(checkpoint=9, gap=False, time=T+8),
        ]
        for n, item in enumerate(es[1:-1], 1):
            item.update(time=T+n*.1, seq=n, target_app=True)
        for sender in (8, 77):
            es[4]["sender_pid"] = sender
            web_exit = dict(pid=9, process=web, at=es[7]["time"], exit_code=-9)
            row = dict(platform="macos", begin=T, end=T+7, events=[],
                       processes_before={}, processes_after={},
                       observed_starts=[dict(r, at=r["time"]) for r in es[1:4]],
                       observed_exits=[web_exit, dict(pid=8, process=app, at=es[8]["time"], exit_code=0),
                                       dict(pid=10, process="Nelomai", at=es[5]["time"], exit_code=-9)])
            action = dict(kind="quit", owner_pid=8, requested_at=T+.35, completed_at=T+1, phase="complete")
            self.assertFalse(audit.macos_guardian.attach(row, es, actions=[action]))
            self.assertEqual("termination" in web_exit, sender == 8)

    def test_linux_stop_waits_for_direct_route_and_matching_https_source(self):
        def answer(output):
            return subprocess.CompletedProcess([], 0, stdout=output)
        physical = answer('[{"dev":"eth0","prefsrc":"192.0.2.1"}]')
        with (patch.object(linux_stop_https.subprocess, "run", side_effect=[
                subprocess.TimeoutExpired(["ip"], 2),
                answer('[{"dev":"nlm-wga","prefsrc":"10.0.0.1"}]'),
                physical, answer("200 10.0.0.1 2234"), physical, answer("200 192.0.2.1 5678")]) as run,
              patch.object(linux_stop_https.time, "sleep")):
            result = linux_stop_https.measure("93.184.216.34", "eth0")
            self.assertEqual(result["status"], 200)
            self.assertEqual(result["local_port"], 5678)
            self.assertIn("443", run.call_args_list[0].args[0])
            self.assertEqual([x.args[0][0] for x in run.call_args_list], ["ip","ip","ip","curl","ip","curl"])
        with self.assertRaises(TimeoutError):
            linux_stop_https.measure("93.184.216.34", "eth0", 0)

    def test_macos_clock_fallback_requires_consistent_pairs_on_both_sides(self):
        adjust = audit.macos_guardian.group_time
        anchors = [(T+t, .10, .1001) for t in (-.20, -.10, 30.1, 30.2)]
        call = T + .099
        self.assertLess(adjust(anchors, T, call, call+.0001, None)[1], T)
        for insufficient in (anchors[1:], anchors[:-1], [*anchors[:3], (T+30.2, .11, .12)],
                             [*anchors[:2], (T+32, .1, .1001), (T+32.1, .1, .1001)]):
            self.assertEqual(adjust(insufficient, T, call, call+.0001, None)[0], call)
        slow = [(T-.2, .10, .1001), (T-.1, .10, .104), (T+.1, .10, .1001), (T+.2, .10, .1001)]
        self.assertLess(adjust(slow, T, call, call+.0001, None)[1], T)
        self.assertIsNone(adjust(slow, T, call, call+.0001, T-.5))

    def test_macos_gpu_exit_one_requires_runtime_and_renderer_xpc_evidence(self):
        for web in ("com.apple.WebKit.GPU", "com.apple.WebKit.WebContent"):
            with self.subTest(renderer=web):
                self.check_renderer_quit(web)

    def check_renderer_quit(self, web):
        app = "nelomai-app"
        es = [
            dict(checkpoint=0, gap=False, time=T-1),
            dict(kind="exec", pid=8, parent_pid=1, process=app),
            dict(kind="exec", pid=9, parent_pid=1, process=web, responsible_pid=8),
            dict(kind="exec", pid=10, parent_pid=8, process="Nelomai"),
            dict(kind="signal", pid=10, sender_pid=8, signal=9, process="Nelomai"),
            dict(kind="exit", pid=10, process="Nelomai", stat=9),
            dict(kind="signal", pid=9, sender_pid=1, signal=9, process=web),
            dict(kind="exit", pid=9, process=web, stat=256),
            dict(kind="exit", pid=8, process=app, stat=0),
            dict(checkpoint=9, gap=False, time=T+8),
        ]
        for n, item in enumerate(es[1:-1], 1):
            item.update(time=T+n*.1, seq=n, target_app=True)
        for client, renderer, expected in ((10, 9, True), (11, 9, False), (10, 11, False)):
            notices = []
            lines = [
                dict(timestamp=T+.41, processID=9, processImagePath=web,
                     eventMessage=f"[0x1234] invalidated because the client process (pid {client}) either cancelled the connection or exited"),
                dict(timestamp=T+.42, processID=renderer, processImagePath=web,
                     eventMessage="Exiting: Received XPC event type: XPC_ERROR_CONNECTION_INVALID"),
            ]
            collect.apple("\n".join(map(json.dumps, lines)), [], [], T, T+2, xpc=notices)
            web_exit = dict(pid=9, process=web, at=es[7]["time"], exit_code=1)
            row = dict(platform="macos", begin=T, end=T+7, events=[], webkit_xpc=notices,
                       processes_before={}, processes_after={},
                       observed_starts=[dict(r, at=r["time"]) for r in es[1:4]],
                       observed_exits=[web_exit, dict(pid=8, process=app, at=es[8]["time"], exit_code=0),
                                       dict(pid=10, process="Nelomai", at=es[5]["time"], exit_code=-9)])
            action = dict(kind="quit", owner_pid=8, requested_at=T+.35, completed_at=T+1)
            self.assertFalse(audit.macos_guardian.attach(row, es, actions=[action]))
            self.assertEqual("termination" in web_exit, expected)
            self.assertEqual("desktop_exit_unexplained" not in audit.desktop_exit_gaps(row, []), expected)
            if not expected:
                self.assertEqual(row["unconfirmed_exits"][0]["evidence"], "renderer_shutdown_unconfirmed")

    def test_guardian_many_anchors_constrain_long_switch(self):
        def samples(rate, offsets):
            return [(T+t, .005+t*rate, .005+t*rate+.00003) for t in offsets]
        raw = T+.0046, T+.00462
        for rate, offsets in [(-.00003, (-6,-4,-2,-.09,18,18.1,18.2,18.3)),
                              (.00001, (-7,-5,-3,-1.7,32,32.01,32.02,32.03))]:
            anchors = samples(rate, offsets)
            adjusted = audit.macos_guardian.group_time(anchors, T, *raw, None)
            self.assertIsNotNone(adjusted)
            self.assertLess(adjusted[1], T)
            self.assertIsNone(audit.macos_guardian.group_time(anchors,T,T+.0049,T+.0051,None))
            self.assertIsNone(audit.macos_guardian.group_time(anchors,T,*raw,T-.1))
            self.assertIsNone(audit.macos_guardian.group_time(anchors,T,T-1+.0051,T+.00462,None))

    def test_guardian_drift_requires_consistent_bracketing_and_completed_call(self):
        adjust = audit.macos_guardian.group_time
        anchors = [(T+t, .06165+t*.000036, .06168+t*.000036)
                   for t in (-6, -4, -2, -.1, 32.7, 32.71, 32.72, 32.73)]
        raw = T+.0614, T+.06142
        self.assertLess(adjust(anchors, T, *raw, None)[1], T)
        for bad in (anchors[1:], anchors[:-1], anchors[:3]+[anchors[2]]+anchors[4:],
                    anchors[:4]+[(t, lo+.001, hi+.001) for t, lo, hi in anchors[4:]]):
            self.assertEqual(adjust(bad, T, *raw, None), raw)
        self.assertIsNone(adjust(anchors, T, *raw, T-.002))
        # A long syscall experiences clock drift even during its execution.
        for rate in [-.00005, .00005]:
            samples = [(T+t, .061649+t*rate, .061651+t*rate)
                       for t in (-6, -4, -2, -.1, 32.7, 32.71, 32.72, 32.73)]
            enter, leave = (T+.06165+t*(1+rate) for t in (-.9, -.01))
            first, last = adjust(samples, T, enter, leave, None)
            self.assertLessEqual(first, T-.9)
            self.assertGreaterEqual(last, T-.01)
        late = T+.06164, T+.06166
        self.assertIsNone(adjust(anchors, T, *late, None))

    def test_guardian_long_idle_needs_direct_group_delivery_and_tight_drift(self):
        adjust = audit.macos_guardian.group_time
        anchors = [(T-1.549,-.006321,-.006278), (T-.034,-.006327,-.006155),
                   (T+38.534,-.006353,-.006300), (T+38.539,-.006368,-.006327)]
        raw = T-.008402, T-.008270
        signal = T-.002067
        a, b = adjust(anchors, T, *raw, signal)
        self.assertLessEqual(a, signal)
        self.assertGreaterEqual(b, signal)
        self.assertLess(b, T)
        self.assertEqual(adjust(anchors, T, *raw, None), raw)
        for bad in (anchors[1:], anchors[:-1], anchors[:3]+[(T+62,-.006368,-.006327)],
                    anchors[:2]+[(T+38.534,.009,.00901)]+anchors[3:]):
            self.assertEqual(adjust(bad, T, *raw, signal), raw)
        self.assertIsNone(adjust(anchors, T, *raw, T-.001))

    def test_guardian_tight_fit_across_an_idle_vm_requires_independent_samples(self):
        adjust = audit.macos_guardian.group_time
        anchors = [(T+t, .02365+t*.000007, .02365+t*.000007+width) for t, width in (
            (-9,.00003),(-7,.00008),(-4.9,.00004),(-4.69,.00005),
            (43.24,.00005),(43.26,.000156),(43.31,.00006),(43.34,.00007))]
        raw = T+.023148, T+.023163
        self.assertLess(adjust(anchors, T, *raw, None)[1], T)
        for bad in (anchors[:-1], anchors[1:], anchors[:4]+[(t, x+.006, y+.006) for t,x,y in anchors[4:]],
                    anchors[:1]+[(anchors[1][0], anchors[1][1], anchors[1][1]+.00018)]+anchors[2:]):
            self.assertEqual(adjust(bad,T,*raw,None), raw)
        self.assertIsNone(adjust(anchors,T,T+.0237,T+.0241,None))

    def test_guardian_sparse_clock_requires_four_precise_anchors(self):
        adjust = audit.macos_guardian.group_time
        anchors = [(T+t, .0043, .00432) for t in (-1.6, -.09)]
        anchors += [(T+t, .0045, .00453) for t in (31.08, 31.09)]
        # A midpoint would put the return before death or the call inside
        # the last second even though the full interval proves neither.
        for ambiguous in ((T+.00429, T+.004305), (T-1+.004315, T+.00396)):
            self.assertIsNone(adjust(anchors, T, *ambiguous, None))
        # A -5 ppm drift fits all samples. The nearest pair's intersection
        # alone would falsely date the return before the guardian exited.
        drifting = [(T-1.6,.004506,.004510), (T-.09,.004498,.004510),
                    (T+31.08,.004340,.004349), (T+31.09,.004340,.004349)]
        self.assertIsNone(adjust(drifting, T, T+.004490, T+.004504, None))
        negative = [(t, lo-.01, hi-.01) for t, lo, hi in anchors]
        self.assertIsNone(adjust(negative, T, T-.00571, T-.005695, None))
        raw = T+.00395, T+.00396
        self.assertLess(adjust(anchors, T, *raw, None)[1], T)
        signal = T-.00036
        start, end = adjust(anchors, T, *raw, signal)
        self.assertLessEqual(start, signal)
        self.assertGreaterEqual(end, signal)
        for index, value in [(0, (T-3, .0043, .00432)), (1, (T-.4, .0043, .00432)),
                             (2, (T+31.08, .0045, .005)), (3, (T+31.09, .005, .0051)),
                             (3, anchors[2]), (3, (T+35, .0045, .00453))]:
            bad = anchors.copy()
            bad[index] = value
            self.assertEqual(adjust(bad, T, *raw, None), raw)
        self.assertIsNone(adjust(anchors, T, *raw, T-.001))

    def test_sparse_delivery_requires_both_pairs_of_anchors(self):
        anchors = [(T-1.6, .0043, .00432), (T-.09, .004305, .004390),
                   (T+31.08, .0045, .00453), (T+31.09, .0045, .00453)]
        call = T+.00395
        adjust = audit.macos_guardian.group_time
        self.assertIsNone(adjust(anchors, T, call, call+.00001, call-.00459))
        self.assertIsNotNone(adjust(anchors, T, call, call+.00001, call-.00431))

    def test_delivery_must_fit_the_projected_clock_not_just_the_outer_bounds(self):
        anchors = [(T-10, .100, .10001), (T+10, .1015, .10151)]
        call = T+.08075
        done = call+.00001
        adjust = audit.macos_guardian.group_time
        self.assertIsNone(adjust(anchors, T, call, done, done-.1+.000080))
        self.assertIsNotNone(adjust(anchors, T, call, done, done-.10075+.000080))

    def test_macos_drift_needs_consistent_bracketing_signals(self):
        adjust = audit.macos_guardian.group_time
        anchors = [(T, .09999, .10001), (T+2, .09999, .10001)]
        call = T+1.09
        done = call+.0001
        first, last = adjust(anchors, T+1, call, done, None)
        self.assertLessEqual(first, call-.10001)
        self.assertGreaterEqual(last, done-.09999)
        # ES can lag each anchor by 250 us, even at a constant offset.
        self.assertLessEqual(first, call-.10026)
        self.assertLess(last-first, .00038)
        for insufficient in ([], anchors[:1], anchors[1:], [anchors[0],(T+2,.2,.201)],
                             [anchors[0],(T+60,.09999,.10001)]):
            self.assertEqual(adjust(insufficient,T+1,call,done,None), (call,done))
        self.assertIsNone(adjust(anchors,T+1,call,done,T+.5))

    def test_macos_guardian_uses_successful_group_syscall_after_leader_exit(self):
        service = "nelomai-unix-service"
        es = [
            dict(checkpoint=0, gap=False, time=T-1),
            dict(kind="fork", pid=70, parent_pid=69, sender_pid=69),
            dict(kind="fork", pid=71, parent_pid=70, sender_pid=70),
            dict(kind="exec", pid=70, parent_pid=69, sender_pid=70),
            dict(kind="exit", pid=70, parent_pid=69, sender_pid=70, stat=0),
            dict(kind="exit", pid=71, parent_pid=1, sender_pid=71, stat=9),
            dict(checkpoint=6, gap=False, time=T+7),
        ]
        for n, item in enumerate(es[1:-1], 1):
            item.update(time=T+n, seq=n, group=70, target_app=True, process=service)
        def utc(n):
            return dt.datetime.fromtimestamp(T+n, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fUTC")
        call = dict(pid=71, threadid="123", debugid=67895445, args=["0","9"], walltime=utc(4.99))
        done = dict(call, debugid=67895446, args=["0","0"], walltime=utc(4.991))

        def verdict(calls, trace=es, *, require_unproved=False, actions=()):
            row = dict(platform="macos", begin=T, end=T+6, events=[],
                       processes_before={"69":service}, processes_after={"69":service},
                       observed_starts=[dict(pid=71, process=service, parent_pid=70, at=T+2, role="guardian"),
                                        dict(pid=70, process=trace[3]["process"], parent_pid=69, at=T+3)],
                       observed_exits=[dict(pid=70, process=trace[3]["process"], at=trace[-3]["time"], exit_code=os.waitstatus_to_exitcode(trace[-3]["stat"])),
                                       dict(pid=71, process=service, at=T+5, exit_code=-9)])
            errors = audit.macos_guardian.attach(row, trace, calls, actions)
            if require_unproved:
                self.assertFalse(errors)
                self.assertNotIn("termination", row["observed_exits"][1])
            return errors + audit.desktop_exit_gaps(row, [])
        self.assertFalse(verdict([call, done]))
        # The leader's normal exit record can trail the guardian syscall.
        late = [dict(e) for e in es]
        late[4]["time"] = T+4.994
        self.assertFalse(verdict([call, done], late))
        for stat in (9, 256):
            self.assertIn("desktop_exit_unexplained", verdict([call, done],
                late[:4]+[dict(late[4], stat=stat)]+late[5:], require_unproved=True))
        self.assertIn("desktop_exit_unexplained", verdict([call, done],
            late[:4]+[dict(late[4], time=T+4.996)]+late[5:], require_unproved=True))
        for sig in (0, 15, 9):
            probe = [dict(e) for e in es]
            probe.insert(4, dict(probe[4], kind="signal", signal=sig, sender_pid=72, time=T+3.1))
            probe[5]["seq"], probe[6]["seq"], probe[7]["checkpoint"] = 5, 6, 7
            self.assertEqual("desktop_exit_unexplained" in verdict([call, done], probe), sig != 0)
        # Only the injected TERM may precede a clean engine exit.
        term = [dict(e) for e in es]
        for n in (3, 4):
            term[n]["process"] = "wireguard-go"
        term.insert(4, dict(term[4], kind="signal", signal=15, sender_pid=72, time=T+3.99))
        term[5]["seq"], term[6]["seq"], term[7]["checkpoint"] = 5, 6, 7
        action = dict(kind="engine_term", owner_pid=70, sender_pid=72,
                      requested_at=T+3.985, completed_at=T+3.995)
        self.assertFalse(verdict([call, done], term, actions=[action]))
        # The midpoint places the syscall just after the leader's exit,
        # but the earliest possible time is still before that exit.
        with patch.object(audit.macos_guardian, "clock_anchors",
                          return_value=[(T+4.9, .0043, .00432), (T+5.1, .0043, .00432)]):
            later = [dict(e) for e in term]
            later[5]["time"] = T+4.01
            for us, uncertain in [(4315, True), (4321, True), (4421, True), (4701, False)]:
                calls = [dict(call, walltime=utc(4.01+us/1e6)), dict(done, walltime=utc(4.015))]
                gaps = verdict(calls, later, actions=[action])
                self.assertEqual("desktop_exit_unexplained" in gaps, uncertain)
        for actions in ([], [action, action], [dict(action, sender_pid=75)],
                        [dict(action, owner_pid=71)], [dict(action, requested_at=T+3.991)],
                        [dict(action, completed_at=T+3.988)], [dict(action, kind="quit")]):
            self.assertIn("desktop_exit_unexplained", verdict([call, done], term,
                          actions=actions, require_unproved=True))
        for index, fields in [(5, dict(stat=9)), (5, dict(stat=256)), (4, dict(signal=11)),
                              (4, dict(group=73)), (4, dict(time=T+3.5))]:
            bad = list(term)
            bad[index] = dict(term[index], **fields)
            self.assertIn("desktop_exit_unexplained", verdict([call, done], bad,
                          actions=[action], require_unproved=True))

        def delivered(lag, sender=71):
            trace = [dict(e) for e in es]
            trace.insert(4, dict(trace[4], kind="signal", signal=9, sender_pid=sender,
                                 time=T+4.991+lag))
            trace[5].update(seq=5, time=T+4.999)
            trace[6]["seq"] = 6
            trace[7]["checkpoint"] = 7
            return verdict([call, done], trace)
        self.assertFalse(delivered(.000101))
        self.assertIn("desktop_exit_unexplained", delivered(.0003))
        self.assertIn("desktop_exit_unexplained", delivered(.000101, sender=72))
        # Calibrated clocks must preserve the same bounded ES delivery lag.
        with patch.object(audit.macos_guardian, "clock_anchors",
                          return_value=[(T+4.9, -.000005, .000005), (T+5.1, -.000005, .000005)]):
            self.assertFalse(delivered(.000101))
            self.assertIn("desktop_exit_unexplained", delivered(.0003))
            self.assertIn("desktop_exit_unexplained", delivered(.000101, sender=72))
        for bad in ([call], [call, dict(done, args=["1","0"])], [dict(call, args=["70","9"]),done],
                    [call,dict(done, threadid="124")], [call,dict(done, walltime=utc(5.1))],
                    [call, done, call], [dict(call, pid=72),done]):
            self.assertIn("desktop_exit_unexplained", verdict(bad))
        self.assertIn("desktop_exit_unexplained", verdict([call, done], es[:2]+[dict(es[2],group=99)]+es[3:]))

    def test_guardian_signal_matches_the_recorded_leader_and_group(self):
        for platform, name in (("linux", "nelomai-unix-se"), ("macos", "nelomai-unix-service")):
            leader = dict(pid=69, process=name, at=T+0.5, parent_pid=70)
            start = dict(pid=71, process=name, at=T+1, parent_pid=69, role="guardian")
            proof = dict(sender_pid=70, owner_pid=70, at=T+2, leader_at=T+0.5,
                         leader_pid=69, signal=9, group=69)
            end = dict(pid=71, process=name, at=T+3, exit_code=-9, termination=proof)
            row = dict(platform=platform, begin=T, end=T+5, processes_before={70:name},
                       processes_after={70:name}, observed_starts=[leader, start],
                       observed_exits=[dict(leader, at=T+1.5, exit_code=0), end], events=[])
            self.assertFalse(audit.desktop_exit_gaps(row, []))
            for wrong in (dict(leader, parent_pid=88), dict(leader, at=T+0.6), dict(leader, at=T+0.3)):
                altered = dict(row, observed_starts=[wrong, start])
                self.assertIn("desktop_exit_unexplained", audit.desktop_exit_gaps(altered, []))
            early = dict(row, observed_exits=[dict(leader, at=T+0.8, exit_code=0), end])
            self.assertIn("desktop_exit_unexplained", audit.desktop_exit_gaps(early, []))
            proof.update(sender_pid=71, signal_group=69)
            self.assertFalse(audit.desktop_exit_gaps(row, []))
            # The dispatcher may exit normally before the guardian reads EOF.
            closed = dict(pid=70, process=name, at=T+1.6, exit_code=0)
            delayed = dict(row, processes_after={}, observed_exits=[*row["observed_exits"], closed])
            self.assertFalse(audit.desktop_exit_gaps(delayed, []))
            without_owner = dict(delayed, processes_before={},
                                 observed_exits=[*row["observed_exits"], dict(closed, at=T+1.8)],
                                 observed_starts=[leader, start, dict(closed, at=T+1.3)])
            self.assertIn("desktop_exit_unexplained", audit.desktop_exit_gaps(without_owner, []))
            by_owner = dict(end, termination=dict(proof, sender_pid=70))
            self.assertIn("desktop_exit_unexplained", audit.desktop_exit_gaps(
                dict(delayed, observed_exits=[closed, row["observed_exits"][0], by_owner]), []
            ))
            in_flight = dict(delayed, observed_exits=[dict(closed, at=T+2.5), row["observed_exits"][0], by_owner])
            self.assertFalse(audit.desktop_exit_gaps(in_flight, []))
            for bad in (dict(proof, signal_group=72), dict(proof, signal_group=None),
                        dict(proof, group=72), dict(proof, owner_pid=71), dict(proof, owner_pid=88)):
                changed = dict(row, observed_exits=[row["observed_exits"][0], dict(end, termination=bad)])
                self.assertIn("desktop_exit_unexplained", audit.desktop_exit_gaps(changed, []))

    def test_crashes_in_helpers_despite_surviving_ui(self):
        cases = [
            (
                "windows",
                "Application Error",
                1000,
                "Faulting application name: nelomai-windows-worker.exe",
            ),
            ("windows", "Service Control Manager", 7031, "Nelomai Tunnel Service"),
            ("windows", "Application Hang", 1002, "Nelomai.exe"),
            ("macos", "ReportCrash", 0, "Saved crash report for nelomai-runtime[3]"),
            ("macos", "launchd", 0, "[ru.nelomai.tunnel] exited due to SIGSEGV"),
            ("linux", "systemd-coredump", 0, "Process 4423 (nelomai-unix-se) dumped core."),
            ("linux", "kernel", 0, "nelomai-runtime[43]: segfault at 12"),
            (
                "linux",
                "systemd",
                0,
                "nelomai-tunnel.service: Main process exited, code=killed, status=9/KILL",
            ),
        ]
        for platform, source, number, message in cases:
            with self.subTest(message=message):
                self.assertTrue(events.native(platform, source, number, message, T))

    def test_normal_shutdown_unrelated_error_and_plain_diagnostic_code_do_not_fail(self):
        for platform, source, number, msg in (
            ("windows", "Application Error", 1000, "calculator.exe"),
            ("windows", "Service Control Manager", 7036, "Nelomai stopped"),
            ("linux", "systemd", 0, "nelomai-tunnel.service: Deactivated successfully."),
            (
                "linux",
                "systemd",
                0,
                "nelomai.service: Main process exited, code=killed, status=15/TERM",
            ),
            ("macos", "launchd", 0, "ru.nelomai.tunnel exited with code 0"),
        ):
            self.assertFalse(events.native(platform, source, number, msg, T))
        self.assertFalse(
            events.report(
                {
                    "application_log": json.dumps(
                        {"kind": "kill_switch.enable_failed", "timestamp_unix": T}
                    )
                },
                "windows",
                T - 5,
                T + 5,
                0,
            )
        )

    def test_panel_nested_helper_and_time_scope(self):
        for platform in ("macos", "linux", "windows"):
            helper = {
                "service_log": {
                    "events": [
                        {"event": "service.crash", "timestamp_unix": T - 10},
                        {"event": "worker.panic", "process": "nelomai-worker", "timestamp_unix": T},
                    ]
                }
            }
            rows = events.report({"helper_log": json.dumps(helper)}, platform, T - 1, T + 1, 0)
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["kind"], "crash")


class NativeEvidence(unittest.TestCase):
    def test_android_marker_lost_is_not_clean(self):
        with self.assertRaises(ValueError):
            collect.android_events(
                "", "ACTIVITY MANAGER PROCESS EXIT INFO", "missing", T, T + 10, 0
            )
        marker = f"{T}.100 1 1 I NelomaiQA: start-123\n"
        raw = marker + fatal(PACKAGE + ":vpn")
        hits = collect.android_events(
            raw, "ACTIVITY MANAGER PROCESS EXIT INFO", "start-123", T, T + 5, 10800
        )
        self.assertEqual(hits[0]["process"], PACKAGE + ":vpn")
        with self.assertRaises(ValueError):
            collect.android_events(marker, "Permission Denial: dumpsys", "start-123", T, T + 5, 0)

    def test_child_crashes_require_owned_image_or_incomplete_attribution(self):
        def journal(path):
            rows = [
                {"__CURSOR": "old"},
                {
                    "__REALTIME_TIMESTAMP": str(T * 1000000),
                    "COREDUMP_EXE": path,
                    "COREDUMP_COMM": "amneziawg-go",
                },
            ]
            return collect.journal("\n".join(map(json.dumps, rows)), "old")

        linux = "/usr/local/libexec/nelomai/releases/r/engines/latest/0.5.3/amneziawg-go"
        mac = "/Library/PrivilegedHelperTools/ru.nelomai.tunnel/releases/r/engines/stable/0.5.2/wireguard-go"
        self.assertEqual(journal(linux)[0]["process"], "amneziawg-go")
        self.assertEqual(journal(linux)[0]["kind"], "crash")
        self.assertFalse(journal("/other/amneziawg-go"))
        self.assertEqual(journal("")[0]["kind"], "unattributed")
        log = json.dumps({"timestamp": T, "processImagePath": mac, "eventMessage": "fatal signal"})
        self.assertEqual(collect.apple(log, [], [], T, T + 2)[0]["process"], "wireguard-go")
        self.assertFalse(collect.apple(log.replace(mac, "/other/wireguard-go"), [], [], T, T + 2))
        reports = ["owned:/reports/wireguard-go-2026-01.ips", "/reports/amneziawg-go-2026-01.ips"]
        self.assertEqual(
            {e["kind"] for e in collect.apple("", [], reports, T, T + 2)}, {"crash", "unattributed"}
        )

    def test_journal_requires_exact_old_cursor_and_catches_core(self):
        def row(cursor, msg):
            return json.dumps(
                {"__CURSOR": cursor, "__REALTIME_TIMESTAMP": str(T * 1000000), "MESSAGE": msg}
            )

        log = (
            row("old", "nelomai-runtime[1]: segfault")
            + "\n"
            + row("new", "Process 3 (nelomai-unix-se) dumped core.")
        )
        self.assertEqual(len(collect.journal(log, "old")), 1)
        with self.assertRaises(ValueError):
            collect.journal(log, "rotated")

    def test_macos_new_helper_ips_and_unified_log(self):
        raw = json.dumps(
            {
                "timestamp": "2026-12-11 21:13:13.123456+0300",
                "processImagePath": "/usr/libexec/launchd",
                "eventMessage": "ru.nelomai.tunnel exited due to SIGABRT",
            }
        )
        self.assertEqual(
            len(
                collect.apple(
                    raw, ["old.ips"], ["old.ips", "nelomai-unix-service-01.ips"], T, T + 2
                )
            ),
            2,
        )
        self.assertFalse(
            collect.apple("", ["nelomai-app-01.crash"], ["nelomai-app-01.crash"], T, T + 2)
        )

    def test_unix_damaged_record_does_not_hide_independent_crashes(self):
        raw = json.dumps(
            {
                "__CURSOR": "new",
                "__REALTIME_TIMESTAMP": str(T * 1000000),
                "MESSAGE": "nelomai-runtime[42]: segfault",
            }
        )
        gaps = []
        self.assertEqual(len(collect.journal("bad\n" + raw, "old", gaps)), 1)
        self.assertIn("journal_cursor_lost", gaps)
        gaps = []
        self.assertEqual(
            len(collect.apple("bad", [], ["nelomai-runtime-2026-01.ips"], T, T + 1, gaps)), 1
        )
        self.assertTrue(gaps)

    def test_windows_rotated_channel_does_not_hide_independent_crashes(self):
        before = {"node": "qa", "boot": 1, "application": 100, "system": 200}
        for changes in ({"firstApplication": 105}, {"system": 45}):
            now = {
                **before,
                "at": T,
                "processes": {},
                "firstApplication": 90,
                "firstSystem": 150,
                "events": [
                    {"source": "Application Error", "id": 1000, "text": "nelomai-app.exe", "at": T},
                    {
                        "source": "Service Control Manager",
                        "id": 7031,
                        "text": "NelomaiTunnelManager",
                        "at": T,
                    },
                ],
                **changes,
            }
            with patch.object(collect, "windows_snapshot", return_value=now):
                result = collect.capture({"platform": "windows", "guest": ["qa"]}, before)
            self.assertTrue(result["errors"])
            self.assertEqual(len(result["events"]), 2)

    def test_windows_rolled_channel_or_wrong_machine_blocks(self):
        before = {"node": "qa", "boot": 1, "application": 100, "system": 200}
        now = {
            "node": "qa",
            "boot": 1,
            "application": 101,
            "system": 200,
            "firstApplication": 92,
            "firstSystem": 199,
            "events": [
                {"source": "Application Error", "id": 1000, "text": "nelomai-runtime.exe", "at": T}
            ],
        }
        self.assertEqual(len(collect.windows(now, before)), 1)
        for changes in ({"node": "other"}, {"boot": 2}, {"firstApplication": 102}, {"system": 42}):
            with self.assertRaises(ValueError):
                collect.windows({**now, **changes}, before)


class CrossCheck(unittest.TestCase):
    def setUp(self):
        self.report = {"id": "a1234567", "sha256": "e" * 64, "trigger": "manual", "events": []}
        self.row = {
            "case": "upgrade",
            "platform": "android",
            "begin": T - 30,
            "end": T + 20,
            "errors": [],
            "driver_exit": 0,
            "events": [],
        }
        self.fatal = events.hit(T, PACKAGE + ":vpn", "crash", "logcat")

    def compare(self, reports):
        return audit.compare(self.row, {"receipt": True, "reports": reports})

    def test_windows_tunnel_access_violation_survives_successful_stop(self):
        name = "nelomai-windows-service"
        self.row.update(platform="windows", observed_starts=[
            dict(pid=4692, process=name, at=T-5, parent_pid=856)],
            observed_exits=[dict(pid=4692, process=name, at=T, exit_code=0xC0000005)])
        result = self.compare([self.report])
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["local_only"][0]["pid"], 4692)
        line = f"{T} tunnel process exit: pid=4692 code=3221225477 exit_ms={T}760"
        self.report["events"] = events.report(
            dict(helper_log=line), "windows", T-30, T+20, 0)
        result = self.compare([self.report])
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(len(result["matched"]), 1)
        # A PID-less Application Error could be a different service instance.
        self.row["events"] = events.native(
            "windows", "Application Error", 1000, "Faulting application name: Nelomai-Windows-Service.exe", T+.1)
        for field in ("observed_starts", "observed_exits"):
            self.row[field][0]["process"] = "NELOMAI-WINDOWS-SERVICE.EXE"
        result = self.compare([self.report])
        self.assertEqual(result["status"], "FAIL")
        self.assertEqual(result["local_only"], self.row["events"])
        self.assertEqual(result["matched"][0]["local"]["pid"], 4692)
        self.row["events"] = []
        self.assertEqual(self.compare([])["status"], "FAIL")
        self.assertFalse(events.report(dict(helper_log=line), "windows", T-1, T+.7, 0))
        self.assertEqual(events.report(dict(helper_log=line), "windows", T+.5, T+1, 0)[0]["at"], T+.76)
        for malformed in (line+" extra", line.replace("4692", "0"), line.replace(f"{T} ", f"{T+1} "),
                          line.replace("3221225477", "0"), line.replace(str(T), str(T-100))):
            self.assertFalse(events.report(dict(helper_log=malformed), "windows", T-30, T+20, 0))
        self.row["observed_exits"][0]["exit_code"] = 1
        self.assertEqual(self.compare([dict(self.report, events=[])])["status"], "INCOMPLETE")

    def test_windows_tunnel_other_failures_and_late_errors(self):
        name = "nelomai-windows-service"
        self.row.update(platform="windows")
        for code, verdict in [(0xc0000409, "FAIL"), (0xc0000374, "FAIL"), (1, "INCOMPLETE")]:
            line = f"{T} tunnel process exit: pid=77 code={code} exit_ms={T}000"
            hits = events.report(dict(helper_log=line), "windows", T-30, T+20, 0)
            self.assertEqual(self.compare([dict(self.report, events=hits)])["status"], verdict)
            self.row.update(observed_starts=[dict(pid=77, process=name, at=T-5, parent_pid=856)],
                            observed_exits=[dict(pid=77, process=name, at=T, exit_code=code-2**32 if code>1 else code)])
            self.assertEqual(self.compare([])["status"], verdict)
            together = self.compare([dict(self.report, events=hits)])
            self.assertEqual(together["status"], verdict)
            self.assertEqual(len(together["matched"]), 1)
            self.assertFalse(together["local_only"] or together["panel_only"])
            for other in (dict(exit_code=2), dict(pid=78), dict(at=T+3)):
                mismatch = self.compare([dict(self.report, events=[dict(hits[0], **other)])])
                self.assertFalse(mismatch["matched"])
            self.row.update(observed_starts=[], observed_exits=[])
        late = events.native("windows", "Application Error", 1000, name+".exe", T+22)[0]
        self.assertTrue(audit.in_interval(late, self.row, set()))
        self.row["events"] = [late]
        self.assertEqual(self.compare([])["status"], "INCOMPLETE")
        self.assertFalse(audit.in_interval(dict(late, created=T+21), self.row, set()))

    def test_reused_service_pid_keeps_panel_exit_in_its_own_lifetime(self):
        name = "nelomai-windows-service"
        start = dict(pid=77, process=name, at=T-5, parent_pid=856)
        end = dict(pid=77, process=name, at=T, exit_code=0xC0000005)
        self.row.update(platform="windows", observed_starts=[start, dict(start, at=T+.2)],
                        observed_exits=[end, dict(end, at=T+.5)])
        # A newer process may already have exited before its WMI start
        # was delivered. A panel time in that overlap proves neither exit.
        ambiguous = events.windows_service_exit(T-.1, 77, end["exit_code"], "helper_log")
        self.assertFalse(self.compare([dict(self.report, events=[ambiguous])])["matched"])
        fault = dict(events.native("windows", "Application Error", 1000, name+".exe", T+.2)[0],
                     pid=77, created=T-5, exit_code=end["exit_code"])
        self.row["events"] = [fault]
        overlap = dict(ambiguous, at=T+.1)
        self.assertFalse(self.compare([dict(self.report, events=[overlap])])["matched"])
        self.row["events"] = []
        for delta in (0, .0005):
            self.row["observed_starts"][1]["at"] = T+delta
            self.assertFalse(self.compare([dict(self.report, events=[dict(ambiguous, at=T)])])["matched"])
        self.row["observed_starts"][1]["at"] = T+.2
        for actual, other in [(T+.5, T), (T, T+1.5)]:
            if actual == T:
                self.row["observed_starts"][1]["at"] = T+1.2
                self.row["observed_exits"][1]["at"] = other
            hit = events.windows_service_exit(actual, 77, end["exit_code"], "helper_log")
            result = self.compare([dict(self.report, events=[hit])])
            self.assertEqual(result["status"], "FAIL")
            self.assertEqual(result["matched"][0]["local"]["at"], actual)
            self.assertEqual(result["local_only"][0]["at"], other)
            self.assertFalse(self.compare([dict(self.report, events=[dict(hit, at=T+.1)])])["matched"])

    def test_windows_service_report_cannot_predate_application_error_process(self):
        name = "nelomai-windows-service"
        fault = dict(events.native("windows", "Application Error", 1000, name+".exe", T+1)[0],
                     pid=77, created=T+.5, exit_code=0xC0000005)
        self.row.update(platform="windows", events=[fault])
        hit = events.windows_service_exit(T, 77, fault["exit_code"], "helper_log")
        self.row["events"] = [events.native("windows", "Application Error", 1000, name+".exe", T)[0]]
        unlinked = self.compare([dict(self.report, events=[hit])])
        self.assertFalse(unlinked["matched"])
        self.assertEqual(len(unlinked["local_only"]), 1)
        self.assertEqual(unlinked["panel_only"], [hit])
        self.row["events"] = [fault]
        self.assertFalse(self.compare([dict(self.report, events=[hit])])["matched"])
        self.assertTrue(self.compare([dict(self.report, events=[dict(hit, at=T+.9)])])["matched"])
        self.row.update(observed_starts=[dict(pid=77, process=name, at=T+.6, parent_pid=856)],
                        observed_exits=[dict(pid=77, process=name, at=T+1, exit_code=fault["exit_code"])])
        self.assertFalse(self.compare([dict(self.report, events=[hit])])["matched"])
        self.assertTrue(self.compare([dict(self.report, events=[dict(hit, at=T+.9)])])["matched"])

    def test_delayed_service_error_needs_the_same_windows_lifetime(self):
        name = "nelomai-windows-service"
        start = dict(pid=77, process=name, at=T-5, parent_pid=856)
        end = dict(pid=77, process=name, at=T, exit_code=0xC0000005)
        self.row.update(platform="windows", observed_starts=[start], observed_exits=[end])
        before = dict(node="qa", boot=1, application=1, system=1)
        stamp = hex((T-5)*10_000_000 + 116444736000000000)
        error = dict(source="Application Error", id=1000, text=name+".exe", at=T+3,
                     pid=77, creation=stamp, exception="c0000005")
        self.report["events"] = [dict(events.hit(T, name, "crash", "helper_log"), pid=77)]

        def check(**changes):
            now = dict(before, firstApplication=1, firstSystem=1, events=[dict(error, **changes)])
            self.row["events"] = collect.windows(now, before)
            result = self.compare([self.report])
            self.assertEqual(result["status"], "FAIL")
            self.assertEqual(len(result["matched"]), 1)
            return result["local_only"]

        self.assertEqual(check(), [])
        for bad in (dict(pid=88), dict(creation=None), dict(exception="c0000409"),
                    dict(creation=hex(int(stamp, 16)-100_000_000))):
            self.assertEqual(len(check(**bad)), 1)
            self.assertEqual(len(check(at=T+.1, **bad)), 1)
        self.assertEqual(check(at=T+.1), [])
        self.assertEqual(check(at=T-.1), [])
        self.assertEqual(len(check(at=T-6)), 1)
        self.assertEqual(check(at=T+22), [])
        self.assertTrue(audit.in_interval(self.row["events"][0], self.row, set()))
        for source in ("wmi", "helper_log"):
            first = dict(events.hit(T, name, "crash", source), pid=77)
            second = dict(first, at=T+.4)
            self.assertEqual(audit.distinct([first, second, first.copy()]), [first, second])
        # A service already running at the start has no WMI start in the
        # interval. Only its actual creation FILETIME identifies that lifetime.
        self.row.update(processes_before={"77": name}, observed_starts=[])
        old_ticks = int(stamp, 16)-600_000_000
        self.row["service_created"] = {"77": str(old_ticks)}
        self.assertEqual(check(creation=hex(old_ticks)), [])
        self.assertEqual(len(check(creation=hex(old_ticks-1))), 1)
        self.row.update(observed_starts=[dict(start, at=T+10)],
                        observed_exits=[end, dict(end, at=T+12, exit_code=0)])
        self.report["events"][0]["exit_code"] = end["exit_code"]
        self.assertEqual(check(creation=hex(old_ticks)), [])
        self.assertEqual(len(check(creation=hex(old_ticks-1))), 1)
        self.row.update(processes_before={}, observed_starts=[start], observed_exits=[end], service_created={})
        self.row["observed_starts"].append(dict(start, at=T+1.2))
        self.row["observed_exits"].append(dict(end, at=T+2, exit_code=0))
        self.assertEqual(len(check()), 1)

    def test_silent_vpn_crash_after_successful_driver_is_red_even_without_panel(self):
        self.row["events"] = [self.fatal]
        outcome = audit.compare(self.row, None)
        self.assertEqual(outcome["status"], "FAIL")
        self.assertEqual(outcome["local_only"], [self.fatal])
        self.assertIn("panel_unavailable", outcome["gaps"])

    def test_both_channels_must_be_accounted_for(self):
        self.assertEqual(self.compare([self.report])["status"], "PASS")
        self.assertEqual(self.compare([])["status"], "INCOMPLETE")
        reply = {"receipt": False, "reports": [self.report]}
        self.assertEqual(audit.compare(self.row, reply)["status"], "INCOMPLETE")
        self.row["errors"] = ["guest_unavailable"]
        self.assertEqual(self.compare([self.report])["status"], "INCOMPLETE")
        self.row["driver_exit"] = 2
        self.assertEqual(self.compare([self.report])["status"], "FAIL")

    def test_delayed_panel_only_crash_and_duplicate_uploads(self):
        self.report["events"] = [self.fatal]
        reports = [self.report, {**self.report, "id": "b1234567"}]
        out = self.compare(reports)
        self.assertEqual(out["status"], "FAIL")
        self.assertEqual(len(out["panel_only"]), 1)
        self.row["events"] = [{**self.fatal, "at": T + 0.4}]
        out = self.compare(reports)
        self.assertEqual(len(out["matched"]), 1)
        self.assertFalse(out["panel_only"] or out["local_only"])
        self.assertEqual(out["status"], "FAIL")

    def test_tunnel_interruption_needs_investigation_when_exit_info_missing(self):
        self.report["trigger"] = "tunnel_interrupted"
        self.assertEqual(self.compare([self.report])["status"], "INCOMPLETE")

    def test_different_process_or_time_must_not_be_reconciled(self):
        self.row["events"] = [self.fatal]
        for modified in ({"process": PACKAGE + ":runtime"}, {"at": T + 19}):
            self.report["events"] = [{**self.fatal, **modified}]
            result = self.compare([self.report])
            self.assertFalse(result["matched"])
            self.assertEqual(len(result["local_only"]), 1)
            self.assertEqual(len(result["panel_only"]), 1)


class Suite(unittest.TestCase):
    def setUp(self):
        # This suite simulates all four guest transports. Monitor integration
        # and kernel records are tested separately with real descriptors.
        def simulated_writers(root, previous=None, row=None, receipt=None):
            if row is not None:
                path = root/"linux"/"extra.log"
                row["linux_trace"] = dict(offsets=[0,0], ends=[1, path.stat().st_size if path.exists() else 1],
                                          sha256="test")
            return ()
        digest = patch.object(audit.linux_shutdown, "trace_digest",
                              side_effect=lambda root, mode, offsets, ends: dict(offsets=offsets, ends=ends, sha256="test"))
        digest.start()
        self.addCleanup(digest.stop)
        monitors = patch.object(audit.linux_shutdown, "require_monitors", side_effect=simulated_writers)
        monitors.start()
        self.addCleanup(monitors.stop)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.plan = self.root / "plan.json"
        self.config = {
            "inventory": "candidate-inventory.json",
            "panel": ["ssh", "qa"],
            "admin": "qa",
            "version": "0.5.3",
            "settle": 0,
            "wait": 0,
            "cases": {},
        }
        assets = {}
        for platform, suffix in (
            ("android", "android-aarch64.apk"),
            ("linux", "linux-x86_64.AppImage"),
            ("macos", "macos-aarch64.dmg"),
            ("windows", "windows-x86_64.exe"),
        ):
            name = "nelomai-0.5.3-" + suffix
            (self.root / name).write_bytes(platform.encode())
            assets[name] = hashlib.sha256(platform.encode()).hexdigest()
            program = (
                "import os,json,pathlib;pathlib.Path(os.environ['NELOMAI_RECEIPT']).write_text("
                f"json.dumps(dict(observed_starts=[dict(pid=8, process='nelomai-app', at={T + 1})],"
                f"observed_exits=[dict(pid=8, process='nelomai-app', at={T + 2}, exit_code=0)],"
                "report_id='1234abcd',artifact_sha256='" + assets[name] + "')))"
            )
            self.config["cases"][platform] = {
                "platform": platform,
                "guest": ["ssh", "vm"],
                "driver": [sys.executable, "-B", "-c", program],
            }
            if platform == "macos":
                sample = "\n".join(map(json.dumps, macos_es_sample()))
                self.config["cases"][platform]["macos_es_finish"] = [
                    sys.executable, "-B", "-c",
                    "import os,pathlib; assert int(os.environ['NELOMAI_INTERVAL_END']) >= " + str(T) +
                    ";pathlib.Path(os.environ['NELOMAI_RECEIPT']).with_name('macos-es.jsonl').write_text("
                    + repr(sample) + ")",
                ]
        self.plan.write_text(json.dumps(self.config))
        (self.root / self.config["inventory"]).write_text(
            json.dumps(
                {
                    "run_id": "343",
                    "source_sha": "a" * 40,
                    "assets": assets,
                    "mode": "sign_candidate",
                    "release_scope": "all",
                    "trust": "release",
                    "purpose": "shipping",
                }
            )
        )
        self.reply = {
            "receipt": True,
            "reports": [{"id": "1234abcd", "sha256": "c" * 64, "events": [], "trigger": "manual"}],
        }

        queue = patch.object(collect, "windows_stops", return_value=("S-1-5-21-1-2-3-4", ["a"*64]))
        self.stop_queue = queue.start()
        self.addCleanup(queue.stop)
        self.reply["reports"][0]["id_hash"] = "a"*64

    def run_case(self, key):
        with patch.object(collect, "capture", side_effect=[{"at": T}, {"at": T + 3, "events": []}]):
            return audit.main(["run", str(self.plan), key])

    def add_action_samples(self):
        # Each synthetic cycle must have a distinct delivered Stop.
        reports = self.reply["reports"]
        reports.extend(dict(reports[0], id=f"{n:08x}", sha256=f"{n:064x}",
                            id_hash=f"{100+n:064x}") for n in range(1, 24))
        self.stop_queue.return_value = (self.stop_queue.return_value[0], [r["id_hash"] for r in reports])
        # These process-only test drivers operate inside a three-second synthetic guest interval.
        for name, case in self.config["cases"].items():
            if case.get("installation") != "upgrade":
                continue
            folder = self.root / "process-audit" / name
            identity = audit.read(folder / "started.json")
            directory = folder / "actions"
            directory.mkdir()
            platform = case["platform"]
            nic = {"android": "tun0", "linux": "nlm-wg0", "macos": "utun3", "windows": "nelomai"}[platform]
            for i, (layer, source, reserve) in enumerate(audit.action_timings.matrix(platform)):
                for j in range(3):
                    at = T * 1000 + (8*j+i) * 100
                    audit.save(directory / f"{i}-{j}.json", dict(
                        identity, layer=layer, source=source, reserve=reserve, complete=True,
                        start=dict(input_ms=at, request_ms=at+10, https_ms=at+20, source=source,
                                   layer=layer, reserve=reserve, interface=nic, panel_primary_id=28, http_status=200, confirmed=True),
                        before=dict(at_ms=at+30, action="stop", enabled=True, visible=True),
                        stop=dict(input_ms=at+40, source=source),
                        samples=[dict(at_ms=at+50, action="start", enabled=True, visible=True)],
                    ))

    def verify(self):
        with patch.object(collect, "capture", return_value={"at": T + 5, "events": []}):
            return audit.main(["verify", str(self.plan)])

    def test_systemd_workers_need_exact_fork_chain_and_one_stop(self):
        instance = "a"*32
        name = "nelomai-unix-se"
        journal = []
        for n, message in enumerate((audit.linux_shutdown.STOPPING, audit.linux_shutdown.STOPPED)):
            audit.linux_shutdown.journal_entry(dict(
                _PID="1", UNIT=audit.linux_shutdown.UNIT, MESSAGE_ID=message, JOB_RESULT="done",
                INVOCATION_ID=instance, __MONOTONIC_TIMESTAMP=str(2000000+n*300000)
            ), T+2.864+n*.3, journal)
        main = dict(pid=71, invocation=instance, begin=T+.1, end=T+.2)
        starts = [dict(pid=pid, parent_pid=pid-1, process=name, at=T+.6) for pid in (72, 73)]
        exits = [dict(pid=pid, parent_pid=1, process=name, at=T+2.2, exit_code=-15, wait_status=15)
                 for pid in (73, 72, 71)]
        signal = dict(process=name, target_pid=71, sender_pid=1, at=T+2, mono_ns=2000000000, signal=15)
        worker = dict(signal, target_pid=72, fork_parent=71, fork_at=T+.3)
        repeat = dict(worker, at=T+2.1, mono_ns=2100000000)
        child = dict(signal, target_pid=73, fork_parent=72, fork_at=T+.4)
        def gaps(first=signal, second=repeat, leaf=child, logs=journal, deaths=exits):
            facts = dict(mains=[main], journal=logs, signals=[first, worker, second, leaf])
            row = dict(platform="linux", begin=T, end=T+4, events=[], processes_before={"71":name},
                       observed_starts=starts, observed_exits=[dict(e) for e in deaths], linux_shutdown=facts)
            audit.linux_shutdown.attach(row)
            return audit.desktop_exit_gaps(row, [])
        self.assertEqual(gaps(), [])
        for change in (dict(first=dict(signal, sender_pid=2)), dict(second=worker),
                       dict(second=dict(repeat, sender_pid=3)), dict(leaf=dict(child, fork_parent=99)),
                       dict(leaf=dict(child, fork_at=T+.1)), dict(logs=[dict(journal[0], mono_us=2002000), journal[1]]),
                       dict(deaths=[dict(exits[0], wait_status=9), *exits[1:]])):
            with self.subTest(change=change):
                self.assertIn("desktop_exit_unexplained", gaps(**change))

    def test_linux_rejects_unbound_or_ambiguous_evidence(self):
        instance = "a" * 32
        owner = dict(pid=71, invocation=instance, begin=T+0.1, end=T+0.2)
        stop = dict(invocation=instance, stopping=True, at=T+1)
        stopped = dict(stop, stopping=False, at=T+3)
        signal = dict(process="nelomai-unix-se", target_pid=71, sender_pid=1, at=T+2, signal=15)
        facts = dict(mains=[owner], journal=[stop, stopped], signals=[signal])
        event = dict(pid=71, process=signal["process"], at=T+2.1, parent_pid=1, exit_code=-15, wait_status=15)
        base = dict(platform="linux", begin=T, end=T+4, errors=[], events=[], driver_exit=0,
                    processes_before={"71": signal["process"]})
        good = dict(base, linux_shutdown=facts, observed_exits=[dict(event)])
        audit.linux_shutdown.attach(good)
        self.assertEqual(audit.compare(good, self.reply)["status"], "PASS")
        for bad in (
            dict(mains=[]), dict(mains=[dict(owner, pid=72)]),
            dict(mains=[owner, dict(owner, pid=72)]), dict(mains=[dict(owner, pid=72), owner]),
            dict(mains=[dict(owner, invocation="b"*32)]),
            dict(mains=[dict(owner, end=T+2.1)]),
            dict(journal=[stop]), dict(journal=[stop, stopped, stopped]),
            dict(journal=[stopped, stop]), dict(journal=[stop, dict(stopped, invocation="b"*32)]),
            dict(signals=[]), dict(signals=[signal, signal]),
        ):
            with self.subTest(bad=bad):
                # Even a well-formed proof in the receipt cannot replace an OS snapshot.
                row = dict(base, linux_shutdown=dict(facts, **bad), observed_exits=[dict(good["observed_exits"][0])])
                audit.linux_shutdown.attach(row)
                self.assertEqual(audit.compare(row, self.reply)["status"], "INCOMPLETE")

    def test_linux_rejects_wrong_journal_identity_and_failed_job(self):
        stopped = dict(_PID="1", UNIT="nelomai-tunnel.service", INVOCATION_ID="c"*32,
                       MESSAGE_ID=audit.linux_shutdown.STOPPED, JOB_RESULT="done")
        for change in (dict(_PID="7"), dict(UNIT="wrong.service"), dict(INVOCATION_ID=None),
                       dict(MESSAGE_ID="unrelated"), dict(JOB_RESULT="failed")):
            output = []
            audit.linux_shutdown.journal_entry(dict(stopped, **change), T, output)
            self.assertFalse(output)

    def test_linux_shutdown_collection_run_then_verify(self):
        # The driver reports lifetimes and raw kernel records, no termination decisions.
        name = "nelomai-unix-se"
        instance = "a" * 32
        app = dict(pid=80, process="nelomai-app", at=T+3)
        child = dict(pid=81, process="nelomai-runtime", parent_pid=80, at=T+4)
        receipt = dict(
            artifact_sha256=hashlib.sha256(b"linux").hexdigest(), report_id="1234abcd",
            observed_starts=[app, child],
            observed_exits=[
                dict(pid=71, process=name, at=T+2.1, parent_pid=1, exit_code=-15, wait_status=15),
                dict(child, at=T+6.1, exit_code=-9, wait_status=9),
                dict(app, at=T+6.2, exit_code=0, wait_status=0),
            ],
        )
        self.config["cases"] = {"linux": self.config["cases"]["linux"]}
        self.config["cases"]["linux"].update(
            installation="upgrade", expected_stops=1,
            driver=[sys.executable, "-B", "-c", "import os,pathlib;"
                    "pathlib.Path(os.environ['NELOMAI_RECEIPT']).write_text(" + repr(json.dumps(receipt)) + ")"],
        )
        audit.save(self.plan, self.config)
        self.reply["reports"][0]["trigger"] = "tunnel_stopped"
        folder = self.root / "process-audit/linux"
        trace = self.root / "linux"
        trace.mkdir()
        (trace / "extra.err").touch()
        (trace / "upgrade-offset").write_text(str(T))
        (trace / "extra.log").write_text(
            "K 2000000000 71 1 nelomai-unix-se 15 systemd\n"
            "K 6000000000 81 80 nelomai-runtime 9 tokio-rt-worker\n"
        )
        manager = dict(_PID="1", UNIT="nelomai-tunnel.service", INVOCATION_ID=instance)
        entries = [
            dict(__CURSOR="cursor"),
            dict(manager, MESSAGE_ID="de5b426a63be47a7b6ac3eaac82e2f6f", __REALTIME_TIMESTAMP=(T+1)*10**6),
            dict(manager, MESSAGE_ID="9d1aaa27d60140bd96365438aad20286", JOB_RESULT="done",
                 __REALTIME_TIMESTAMP=(T+3)*10**6),
            dict(SYSLOG_IDENTIFIER="nelomai-qa-quit", _TRANSPORT="journal",
                 MESSAGE_ID="417f52e3e3da45a498735122b8b01749",
                 MESSAGE=f"confirmed 80 81 {T+5}.000", __REALTIME_TIMESTAMP=(T+7)*10**6),
        ]
        snapshots = iter(["71 1 " + name, "", ""])
        times = iter([T, T+8, T+9])

        def transport(argv, **kwargs):
            cmd = argv[-1]
            if "systemctl show" in cmd:
                return f"{T}.1\nMainPID=71\nActiveState=active\nInvocationID={instance}\n{T}.2"
            if "ps -ax" in cmd:
                return next(snapshots)
            if "boot_id" in cmd:
                return "boot"
            if "date +%s" in cmd:
                return str(next(times))
            if "-n 1" in cmd:
                return json.dumps(entries[0])
            self.assertIn("INVOCATION_ID", cmd)
            self.assertIn("--cursor=cursor", cmd)
            return "\n".join(map(json.dumps, entries))

        with patch.object(collect, "execute", side_effect=transport), patch.object(audit, "fetch", return_value=self.reply):
            self.assertEqual(audit.main(["run", str(self.plan), "linux"]), 0)
            self.assertEqual(audit.read(folder / "receipt.json"), receipt)
            result = audit.read(folder / "result.json")
            self.assertEqual([e["termination"]["source"] for e in result["observed_exits"][:2]],
                             ["systemd", "container_quit"])
            (trace / "extra.log").unlink()
            # Verify reads the old evidence and still checks for late OS faults.
            entries.append(dict(MESSAGE="nelomai-runtime[81]: segfault at 12", __REALTIME_TIMESTAMP=(T+6)*10**6))
            self.assertEqual(audit.main(["verify", str(self.plan)]), 1)
            result = audit.read(folder / "result.json")
            self.assertNotIn("desktop_exit_unexplained", result["gaps"])
            self.assertEqual(result["status"], "FAIL")

    def test_only_upgrades_cannot_cover_clean_installations(self):
        for case in self.config["cases"].values():
            case.update(installation="upgrade", expected_stops=1)
        self.plan.write_text(json.dumps(self.config))
        self.reply["reports"][0]["trigger"] = "tunnel_stopped"
        with patch.object(audit, "fetch", return_value=self.reply):
            for name in self.config["cases"]:
                self.assertEqual(self.run_case(name), 0)
            with patch.object(collect, "capture", return_value={"at": T + 5, "events": []}):
                self.assertEqual(self.verify(), 2)

    def test_missing_stop_or_duplicate_delivery_cannot_pass(self):
        manual = self.reply["reports"][0]
        stop = dict(manual, trigger="tunnel_stopped", sha256="d" * 64, id="1234abce")
        extra = dict(stop, sha256="e" * 64, id="1234abcf")
        row = {"events": [], "errors": [], "driver_exit": 0, "expected_stops": 2}
        for reports in ([manual], [manual, stop, stop], [manual, stop, extra]):
            verdict = audit.compare(row, {"receipt": True, "reports": reports})
            self.assertEqual(verdict["status"], "PASS" if extra in reports else "INCOMPLETE")

    def test_measured_stop_missing_before_queue_is_still_required(self):
        stop = dict(trigger="tunnel_stopped", sha256="d" * 64, id_hash="first")
        row = dict(expected_stops=1, measured_stops=2, queued_stops=["first"])
        self.assertTrue(audit.missing_stops(row, [stop, stop]))
        row["queued_stops"].append("second")
        self.assertFalse(audit.missing_stops(row, [stop, dict(stop, sha256="e"*64, id_hash="second")]))
        row["expected_stops"] = 3
        self.assertTrue(audit.missing_stops(row, [stop, dict(stop, sha256="e"*64, id_hash="second")]))

    def test_wait_for_stop_must_keep_the_original_receipt_after_transport_retry(self):
        self.config["wait"] = 60
        self.config["cases"]["android"]["expected_stops"] = 1
        self.plan.write_text(json.dumps(self.config))
        manual = self.reply["reports"][0]
        stop = dict(manual, trigger="tunnel_stopped", sha256="d" * 64, id="1234abce")
        folder = self.root / "process-audit/android"

        def wait(seconds):
            if seconds:
                path = folder / "receipt.json"
                audit.save(path, dict(audit.read(path), report_id="ff001122"))

        replies = [self.reply, OSError("panel offline"), {"receipt": True, "reports": [manual, stop]}]
        with patch.object(audit, "fetch", side_effect=replies), patch.object(audit.time, "sleep", wait):
            self.assertEqual(self.run_case("android"), 2)
        verdict = audit.read(folder / "result.json")
        self.assertEqual(verdict["gaps"], ["receipt_changed"])

    def test_unexplained_desktop_pid_change_blocks_pass(self):
        for platform in ("linux", "windows", "macos"):
            row = {
                "platform": platform,
                "events": [],
                "errors": [],
                "driver_exit": 0,
                "processes_before": {"42": "nelomai-worker"},
                "processes_after": {"43": "nelomai-worker"},
            }
            self.assertEqual(audit.compare(row, self.reply)["status"], "INCOMPLETE")
            row["processes_after"] = {42: "nelomai-worker"}
            self.assertEqual(audit.compare(row, self.reply)["status"], "PASS")

    def test_driver_observed_normal_desktop_exit_is_bound_to_pid_image_and_interval(self):
        row = {
            "platform": "windows",
            "events": [],
            "errors": [],
            "driver_exit": 0,
            "begin": T,
            "end": T + 10,
            "processes_before": {"42": "nelomai-worker"},
            "processes_after": {"43": "nelomai-worker"},
            "observed_starts": [{"pid": 43, "process": "nelomai-worker", "at": T + 3}],
        }
        proof = {"pid": 42, "process": "nelomai-worker", "at": T + 1, "exit_code": 0}
        for changes in (
            {"pid": 43},
            {"process": "nelomai"},
            {"at": T - 1},
            {"exit_code": 1},
            {},
        ):
            row["observed_exits"] = [dict(proof, **changes)]
            self.assertEqual(
                audit.compare(row, self.reply)["status"], "INCOMPLETE" if changes else "PASS"
            )

    def test_unexplained_android_exit_status_blocks_pass(self):
        for reason, status in [(0, 0), (12, 0), (13, 0), (1, 23), (2, 15), (2, 1)]:
            row = {
                "at": T,
                "process": PACKAGE + ":vpn",
                "pid": 42,
                "reason": reason,
                "status": status,
            }
            findings = list(events.exit_findings([row]))
            result = audit.compare({"errors": [], "driver_exit": 0, "events": findings}, self.reply)
            self.assertEqual(result["status"], "INCOMPLETE", row)

    def test_lost_android_end_snapshot_still_reads_late_crash_on_verify(self):
        case = self.config["cases"]["android"]
        case["guest"] = ["adb", "-s", "qa"]
        self.config["cases"] = {"android": case}
        audit.save(self.plan, self.config)
        before = {"at": T, "offset": 0, "marker": "start", "processes": {}}
        with patch.object(audit, "fetch", return_value=self.reply):
            with (
                patch.object(collect, "watch_exits", return_value=nullcontext()),
                patch.object(collect, "capture", side_effect=[before, OSError("adb unavailable")]),
            ):
                self.assertEqual(audit.main(["run", str(self.plan), "android"]), 2)

            def transport(cmd, **kwargs):
                if cmd[-1] == "date +%s":
                    return str(T + 30)
                if "exit-info" in cmd[-1]:
                    return "ACTIVITY MANAGER PROCESS EXIT INFO"
                if "logcat" in cmd:
                    return AndroidTermination.marker + fatal(PACKAGE + ":vpn", f"{T}.243")
                self.fail(f"unexpected read after the original interval: {cmd}")

            with patch.object(collect, "execute", side_effect=transport):
                self.assertEqual(audit.main(["verify", str(self.plan)]), 1)
            verdict = audit.read(self.root / "process-audit/android/result.json")
            self.assertIn("incomplete_guest_capture", verdict["gaps"])
            self.assertEqual(verdict["local_only"][0]["kind"], "crash")
            self.assertEqual(self.verify(), 1)

    def test_interrupt_during_final_read_keeps_stream_crash_for_verify(self):
        self.config["cases"] = {"android": self.config["cases"]["android"]}
        audit.save(self.plan, self.config)
        crash = events.hit(T + 0.2, PACKAGE + ":vpn", "crash", "logcat")

        @contextmanager
        def watch(case, before):
            yield
            before.update(stream_events=[crash], stream_end=T + 0.5)

        with (
            patch.object(collect, "watch_exits", watch),
            patch.object(collect, "capture", side_effect=[{"at": T}, KeyboardInterrupt]),
            self.assertRaises(KeyboardInterrupt),
        ):
            audit.main(["run", str(self.plan), "android"])
        self.reply["reports"][0]["events"] = [dict(crash, source="panel")]
        with patch.object(audit, "fetch", return_value=self.reply):
            self.assertEqual(self.verify(), 1)
        result = audit.read(self.root / "process-audit/android/result.json")
        self.assertIn("incomplete_guest_capture", result["gaps"])
        self.assertEqual(result["matched"][0]["local"], crash)

    def test_interrupted_driver_has_no_exit_code_and_does_not_mask_a_crash(self):
        self.config["cases"] = {"android": self.config["cases"]["android"]}
        audit.save(self.plan, self.config)
        with patch.object(audit.subprocess, "run", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                self.run_case("android")
        folder = self.root / "process-audit/android"
        self.assertEqual(self.verify(), 2)
        result = audit.read(folder / "result.json")
        self.assertIsNone(result["driver_exit"])
        self.assertIn("observation_interrupted", result["gaps"])
        late = events.hit(T + 1, PACKAGE, "crash", "logcat")
        with patch.object(collect, "capture", return_value={"at": T + 5, "events": [late]}):
            self.assertEqual(audit.main(["verify", str(self.plan)]), 1)

    def test_interrupted_settle_cannot_certify_a_shortened_interval(self):
        self.config["settle"] = 15
        self.config["cases"]["android"].update(installation="upgrade", expected_stops=1)
        audit.save(self.plan, self.config)
        self.reply["reports"][0]["trigger"] = "tunnel_stopped"
        with patch.object(audit, "fetch", return_value=self.reply):
            with patch.object(audit.time, "sleep", side_effect=KeyboardInterrupt):
                with self.assertRaises(KeyboardInterrupt):
                    self.run_case("android")
            self.verify()
        folder = self.root / "process-audit/android"
        self.assertEqual(audit.read(folder / "local.json")["driver_exit"], 0)
        verdict = audit.read(folder / "result.json")
        self.assertEqual(verdict["status"], "INCOMPLETE")
        self.assertIn("observation_interrupted", verdict["gaps"])

    def test_full_run_owns_the_matrix_through_final_verification(self):
        for name, case in list(self.config["cases"].items()):
            case.update(installation="upgrade", expected_stops=1)
            self.config["cases"][name + "-clean"] = dict(case, installation="clean")
        audit.save(self.plan, self.config)
        self.reply["reports"][0]["trigger"] = "tunnel_stopped"
        contenders = []

        def capture(case, before=None):
            if before is None:
                return {"at": T}
            return {"at": T + 3, "events": []}

        def during_matrix(plan, row, receipt, timeout):
            if row["case"] == "android":
                with patch.object(audit, "fetch", return_value=self.reply):
                    contenders.append(self.run_case("windows"))
                    contenders.append(self.verify())
            return self.reply

        with (
            patch.object(collect, "capture", side_effect=capture),
            patch.object(audit, "fetch", side_effect=during_matrix),
        ):
            # The synthetic process drivers have no user action evidence.
            self.assertEqual(audit.main(["run", str(self.plan)]), 2)
        self.assertEqual(contenders, [2, 2, 2, 2])
        summary = audit.read(self.root / "process-audit/summary.json")
        self.assertEqual(summary["cases"], dict.fromkeys(self.config["cases"], "PASS"))
        self.assertEqual(summary["status"], "INCOMPLETE")
        self.assertEqual(summary["action_timings"], "INCOMPLETE")
        timings = audit.read(self.root / "process-audit/action-timings.json")
        self.assertEqual(len(timings["missing"]), 32)

    def test_overlapping_verify_cannot_overwrite_a_late_failure(self):
        self.config["cases"] = {"android": self.config["cases"]["android"]}
        audit.save(self.plan, self.config)
        crash = dict(self.reply["reports"][0], events=[events.hit(T + 1, PACKAGE, "crash", "logcat")])
        failed = {"receipt": True, "reports": [crash]}
        with patch.object(audit, "fetch", return_value=self.reply):
            self.assertEqual(self.run_case("android"), 0)
        overlapping = []

        def while_fetching(*args, **kwargs):
            with patch.object(audit, "fetch", return_value=failed):
                overlapping.append(self.verify())
            return self.reply

        with patch.object(audit, "fetch", side_effect=while_fetching):
            self.verify()
        self.assertEqual(overlapping, [2])
        with patch.object(audit, "fetch", return_value=failed):
            self.assertEqual(self.verify(), 1)
        with patch.object(audit, "fetch", return_value=self.reply):
            self.assertEqual(self.verify(), 1)

    def test_interrupted_recheck_cannot_leave_pass_after_a_late_crash(self):
        self.config["cases"] = {
            f"{name}-{mode}": dict(case, installation=mode, expected_stops=1)
            for name, case in self.config["cases"].items()
            for mode in ("clean", "upgrade")
        }
        audit.save(self.plan, self.config)
        self.reply["reports"][0]["trigger"] = "tunnel_stopped"
        folder = self.root / "process-audit"
        late = events.hit(T + 1, PACKAGE + ":vpn", "crash", "logcat")
        with patch.object(audit, "fetch", return_value=self.reply):
            for name in self.config["cases"]:
                self.assertEqual(self.run_case(name), 0)
            self.add_action_samples()
            self.assertEqual(self.verify(), 0)
            self.assertEqual(audit.read(folder / "summary.json")["status"], "PASS")
            with patch.object(
                collect, "capture", side_effect=[{"at": T + 5, "events": [late]}, KeyboardInterrupt]
            ), self.assertRaises(KeyboardInterrupt):
                audit.main(["verify", str(self.plan)])
            self.assertEqual(audit.read(folder / "android-clean/result.json")["status"], "FAIL")
            self.assertNotEqual(audit.read(folder / "summary.json")["status"], "PASS")
            self.assertEqual(self.verify(), 1)
            self.assertEqual(audit.read(folder / "summary.json")["status"], "FAIL")

    def test_previous_crash_survives_candidate_disappearance(self):
        with patch.object(audit, "fetch", return_value=self.reply):
            self.reply["reports"][0]["events"] = [events.hit(T + 1, PACKAGE, "crash", "logcat")]
            self.assertEqual(self.run_case("android"), 1)
            (self.root / "nelomai-0.5.3-android-aarch64.apk").unlink()
            self.assertEqual(self.verify(), 1)
            summary = audit.read(self.root / "process-audit/summary.json")
            self.assertEqual(summary["cases"]["android"], "FAIL")

    def test_worker_started_inside_desktop_interval_must_have_an_outcome(self):
        worker = {"process": "nelomai-worker", "pid": 72, "at": T + 1}
        row = {
            "platform": "linux",
            "events": [],
            "errors": [],
            "driver_exit": 0,
            "begin": T,
            "end": T + 10,
            "processes_before": {},
            "processes_after": {},
            "observed_starts": [worker],
            "observed_exits": [],
        }
        self.assertEqual(audit.compare(row, self.reply)["status"], "INCOMPLETE")
        row["observed_exits"] = [dict(worker, at=T, exit_code=0)]
        self.assertEqual(audit.compare(row, self.reply)["status"], "INCOMPLETE")
        row["observed_exits"] = [dict(worker, at=T + 2, exit_code=0)]
        self.assertEqual(audit.compare(row, self.reply)["status"], "PASS")

    def test_untimed_wer_requires_review_but_does_not_mask_a_timed_crash(self):
        before = {"node": "qa", "boot": 1, "application": 1, "system": 1}
        now = {
            **before,
            "firstApplication": 1,
            "firstSystem": 1,
            "application": 2,
            "events": [
                {
                    "source": "Windows Error Reporting",
                    "id": 1001,
                    "text": "APPCRASH nelomai-app.exe",
                    "at": T + 1,
                }
            ],
        }
        row = {
            "begin": T,
            "end": T + 6,
            "platform": "windows",
            "errors": [],
            "driver_exit": 0,
            "events": collect.windows(now, before),
        }
        self.assertEqual(audit.compare(row, self.reply)["status"], "INCOMPLETE")
        timed = events.hit(T + 1, "nelomai-app.exe", "crash", "windows")
        row["events"].append(timed)
        self.assertEqual(audit.compare(row, self.reply)["status"], "FAIL")
        row["events"].pop()
        self.reply["reports"][0]["events"] = [timed]
        self.assertEqual(audit.compare(row, self.reply)["status"], "FAIL")

    def test_wer_does_not_blame_a_foreign_executable(self):
        def scan(text):
            return events.native("windows", "Windows Error Reporting", 1001, text, T)

        self.assertFalse(scan("APPCRASH explorer.exe nelomai-app.exe"))
        self.assertEqual(scan("APPCRASH nelomai-app.exe helper.dll")[0]["kind"], "crash")
        self.assertEqual(scan("AppHangB1 nelomai-runtime.exe")[0]["kind"], "anr")

    def test_initial_run_ignores_delayed_core_from_previous_case(self):
        crash = events.hit(T - 2, "nelomai-worker", "crash", "linux")
        with (
            patch.object(
                collect, "capture", side_effect=[{"at": T}, {"at": T + 3, "events": [crash]}]
            ),
            patch.object(audit, "fetch", return_value=self.reply),
        ):
            self.assertEqual(audit.main(["run", str(self.plan), "linux"]), 0)
        self.assertFalse(audit.read(self.root / "process-audit/linux/local.json")["events"])

    def test_late_core_belongs_to_the_original_interval_only(self):
        def snapshot(when):
            raw = (
                json.dumps({"__CURSOR": "old"})
                + "\n"
                + json.dumps(
                    {
                        "__REALTIME_TIMESTAMP": str((T + 30) * 1000000),
                        "COREDUMP_TIMESTAMP": str(when * 1000000),
                        "COREDUMP_EXE": "/opt/nelomai/nelomai-worker",
                    }
                )
            )
            return {"at": T + 40, "events": collect.journal(raw, "old")}

        for when in (T + 1, T + 20):
            folder = self.root / str(when)
            folder.mkdir()
            audit.save(folder / "baseline.json", {"at": T})
            row = {"begin": T, "end": T + 5, "errors": [], "events": []}
            with patch.object(collect, "capture", return_value=snapshot(when)):
                audit.refresh_guest({"platform": "linux"}, folder, row)
            self.assertEqual(row["errors"], [])
            self.assertEqual(len(row["events"]), int(when == T + 1))

    def test_unrelated_bad_history_cannot_hide_a_confirmed_renderer_crash(self):
        renderer = "msedgewebview2.exe"
        crash = {**events.hit(T + 2, renderer, "crash", "webview"), "pid": 24}
        for bad in (
            None,
            {"pid": 9, "process": "nelomai-app", "at": T + 1},
            {"pid": 17, "process": renderer, "at": T + 1, "parent_pid": 999},
        ):
            row = {
                "begin": T,
                "end": T + 4,
                "errors": [],
                "driver_exit": 0,
                "platform": "windows",
                "processes_before": {"9": "nelomai-app", "24": renderer},
                "processes_after": {"9": "nelomai-app"},
                "observed_starts": [bad],
                "observed_exits": [],
                "events": [crash],
            }
            outcome = audit.compare(row, self.reply)
            self.assertEqual(outcome["status"], "FAIL")
            self.assertEqual(outcome["local_only"], [crash])
            self.assertTrue(outcome["gaps"])

    def test_late_foreign_wer_must_not_poison_previous_scenario(self):
        for pid, status in [(24, "INCOMPLETE"), (None, "INCOMPLETE"), (53, "PASS")]:
            with tempfile.TemporaryDirectory() as tmp:
                folder = Path(tmp)
                audit.save(folder / "baseline.json", {"at": T})
                renderer = "msedgewebview2.exe"
                fault = {
                    **events.hit(T + 8, renderer, "anr", "webview"),
                    "pid": pid,
                    "delivery_time_only": True,
                }
                for current in ([fault], []):
                    row = {
                        "begin": T,
                        "end": T + 6,
                        "errors": [],
                        "driver_exit": 0,
                        "platform": "windows",
                        "processes_before": {"24": renderer},
                        "processes_after": {"24": renderer},
                        "events": [],
                    }
                    with patch.object(
                        collect, "capture", return_value={"at": T + 10, "events": current}
                    ):
                        audit.refresh_guest({"platform": "windows"}, folder, row)
                    self.assertEqual(audit.compare(row, self.reply)["status"], status)

    def test_late_wer_cannot_be_ignored_or_attributed_to_reused_pid(self):
        renderer = "msedgewebview2.exe"
        for pid, reuse, status in [
            (None, False, "INCOMPLETE"),
            (24, False, "FAIL"),
            (24, True, "INCOMPLETE"),
            (42, False, "PASS"),
        ]:
            row = {
                "begin": T,
                "end": T + 6,
                "errors": [],
                "driver_exit": 0,
                "platform": "windows",
                "processes_before": {"9": "nelomai-app", "24": renderer},
                "processes_after": {"9": "nelomai-app"},
                "observed_starts": [],
                "observed_exits": [{"pid": 24, "at": T + 1, "process": renderer, "exit_code": 0}],
                "events": [
                    {
                        **events.hit(T + 4, renderer, "anr", "webview"),
                        "pid": pid,
                        "delivery_time_only": True,
                    }
                ],
            }
            if reuse:
                row["observed_starts"].append({"pid": 24, "at": T + 2, "process": "nelomai-worker"})
                row["processes_after"]["24"] = "nelomai-worker"
            self.assertEqual(audit.compare(row, self.reply)["status"], status)

    def test_webkit_uses_owned_pid_across_guest_sources(self):
        for platform, name in (
            ("macos", "com.apple.WebKit.WebContent"),
            ("linux", "WebKitWebProces"),
        ):
            before = collect.inventory(f"9 1 nelomai-app\n24 9 {name}\n42 1 {name}", platform)
            self.assertEqual(before, {9: "nelomai-app", 24: name})
            for pid in (24, 42):
                if platform == "macos":
                    faults = collect.apple(
                        "", [], [f"webkit:{pid}:/reports/{name}-2026-01.ips"], T, T + 5
                    )
                else:
                    raw = (
                        json.dumps({"__CURSOR": "old"})
                        + "\n"
                        + json.dumps(
                            {
                                "__REALTIME_TIMESTAMP": str((T + 2) * 1000000),
                                "COREDUMP_PID": str(pid),
                                "COREDUMP_COMM": name,
                                "COREDUMP_EXE": "/usr/bin/WebKitWebProcess",
                            }
                        )
                    )
                    faults = collect.journal(raw, "old")
                row = {
                    "begin": T,
                    "end": T + 6,
                    "errors": [],
                    "driver_exit": 0,
                    "platform": platform,
                    "processes_before": before,
                    "processes_after": before,
                    "observed_starts": [],
                    "observed_exits": [],
                    "events": faults,
                }
                self.assertEqual(
                    audit.compare(row, self.reply)["status"], "FAIL" if pid == 24 else "PASS"
                )
                row["processes_before"] = {9: "nelomai-app"}
                row["observed_starts"] = [
                    {"pid": 24, "parent_pid": 9, "at": T + 1, "process": name}
                ]
                self.assertEqual(
                    audit.compare(row, self.reply)["status"], "FAIL" if pid == 24 else "PASS"
                )

    def test_renderer_crash_belongs_only_to_the_observed_webview_process(self):
        before = {"node": "qa", "boot": 1, "application": 1, "system": 1}
        for pid in (24, 25):
            snapshot = {
                **before,
                "firstApplication": 1,
                "firstSystem": 1,
                "application": 2,
                "events": [
                    {
                        "source": "Application Error",
                        "id": 1000,
                        "text": "msedgewebview2.exe",
                        "at": T + 2,
                        "pid": pid,
                    }
                ],
            }
            row = {
                "begin": T,
                "end": T + 4,
                "errors": [],
                "driver_exit": 0,
                "platform": "windows",
                "processes_before": {"9": "nelomai-app"},
                "processes_after": {"9": "nelomai-app"},
                "observed_starts": [
                    {"pid": 24, "at": T + 1, "process": "msedgewebview2.exe", "parent_pid": 9}
                ],
                "observed_exits": [
                    {"pid": 24, "at": T + 3, "process": "msedgewebview2.exe", "exit_code": 0}
                ],
                "events": collect.windows(snapshot, before),
            }
            self.assertEqual(
                audit.compare(row, self.reply)["status"], "FAIL" if pid == 24 else "PASS"
            )
            row["observed_starts"][0]["parent_pid"] = 63
            self.assertEqual(audit.compare(row, self.reply)["status"], "INCOMPLETE")

    def test_windows_installer_lifetime_uses_process_name_without_extension(self):
        for suffix in ("", ".exe"):
            installer = {"pid": 42, "process": "nelomai-0.5.3-windows-x86_64" + suffix, "at": T}
            row = {
                "begin": T,
                "end": T + 6,
                "errors": [],
                "driver_exit": 0,
                "platform": "windows",
                "processes_before": {},
                "processes_after": {},
                "observed_starts": [installer],
                "observed_exits": [{**installer, "at": T + 1, "exit_code": 0}],
                "events": [],
            }
            self.assertEqual(audit.compare(row, self.reply)["status"], "PASS")

    def test_windows_installers_are_attributed_to_this_product(self):
        def scan(text):
            return events.native("windows", "Application Error", 1000, text, T)

        for name in (
            "nelomai-0.5.3-windows-x86_64.exe",
            r"uninstall.exe C:\Users\qa\AppData\Local\Nelomai\uninstall.exe",
        ):
            self.assertEqual(scan(name)[0]["kind"], "crash")
        self.assertFalse(scan(r"uninstall.exe C:\Users\qa\AppData\Local\Other\uninstall.exe"))
        self.assertFalse(scan(r"explorer.exe C:\Users\qa\AppData\Local\Nelomai\uninstall.exe"))

    def test_windows_prior_seal_can_confirm_delivery_but_never_meet_the_minimum(self):
        old = SimpleNamespace(id="1234abcd", sha256="d"*64, app_version="0.5.3", user_id=4, generated_at=T-1)
        key = hashlib.sha256(old.id.encode()).hexdigest()
        request = dict(platform="windows", begin=T, end=T+3, offset=0, version="0.5.3", queued_stops=[key])
        audit.save(self.root / old.id, dict(device=dict(id="dev", platform="windows", app_version="0.5.3"),
                   report_id=old.id, trigger="tunnel_stopped", application_log="{}"))
        reports = panel.read_reports([old], self.root.joinpath, "dev", 4, request,
                                     events.report, T, T+3, events.has_stop_logcat)
        self.assertFalse(audit.missing_stops(request, reports))
        request["expected_stops"] = 1
        self.assertTrue(audit.missing_stops(request, reports))
        reports.append(dict(trigger="tunnel_stopped", sha256="e"*64, id_hash="a"*64))
        self.assertTrue(audit.missing_stops(request, reports))
        request["queued_stops"].append("a"*64)
        self.assertFalse(audit.missing_stops(request, reports))

    def test_android_stop_needs_attached_logcat_and_preserves_independent_crashes(self):
        row = SimpleNamespace(
            id="1234abcd", sha256="d" * 64, app_version="0.5.3", user_id=4, generated_at=T
        )
        request = {"platform": "android", "begin": T, "end": T + 3, "offset": 0, "version": "0.5.3"}
        sample = dict(platform="android", errors=[], events=[], driver_exit=0, expected_stops=1)
        for log, expected in [(None, "INCOMPLETE"), ("", "INCOMPLETE"), ("   ", "INCOMPLETE"),
                              (f"{T}.200 77 77 I Nelomai: Stop", "PASS"),
                              ("12-11 18:13:13.003 77 77 I Nelomai: Stop", "PASS"),
                              (f"{T+40}.200 77 77 I Nelomai: rotated", "INCOMPLETE"),
                              (f"{T+2}.200 77 77 I Nelomai: after stop", "INCOMPLETE"),
                              (fatal(PACKAGE, f"{T}.100"), "FAIL")]:
            for crash in (False, True):
                data = {
                    "device": {"id": "dev", "platform": "android", "app_version": "0.5.3"},
                    "report_id": row.id, "trigger": "tunnel_stopped",
                    "interval_started_at_unix": T, "interval_ended_at_unix": T,
                    "application_log": json.dumps({"kind":"crash", "timestamp_unix":T}) if crash else "diagnostics",
                }
                if log is not None:
                    data["logcat_log"] = log
                (self.root / row.id).write_text(json.dumps(data))
                reports = panel.read_reports(
                    [row], self.root.joinpath, "dev", 4, request, events.report, T, T + 3, events.has_stop_logcat
                )
                result = audit.compare(sample, {"receipt": True, "reports": reports})
                self.assertEqual(result["status"], "FAIL" if crash else expected)
                self.assertEqual("missing_stop_logcat" in result["gaps"], expected == "INCOMPLETE")

    def test_upgrade_crash_in_old_version_cannot_certify_candidate_stop(self):
        row = SimpleNamespace(
            id="1234abcd", sha256="d" * 64, app_version="0.5.1", user_id=4, generated_at=T
        )
        data = {
            "device": {"id": "dev", "platform": "android", "app_version": "0.5.1"},
            "report_id": row.id,
            "trigger": "tunnel_stopped",
            "logcat_log": fatal(PACKAGE, f"{T}.100"),
        }
        (self.root / row.id).write_text(json.dumps(data))
        request = {"platform": "android", "begin": T, "end": T + 3, "offset": 0, "version": "0.5.3"}
        reports = panel.read_reports(
            [row], self.root.joinpath, "dev", 4, request, events.report, T, T + 3, events.has_stop_logcat
        )
        self.assertEqual(reports[0]["events"][0]["kind"], "crash")
        self.assertEqual(reports[0]["trigger"], "other")

    def test_upgrade_interruption_on_prior_version_requires_review(self):
        row = SimpleNamespace(
            id="1234abcd", sha256="d" * 64, app_version="0.5.1", user_id=4, generated_at=T
        )
        data = {
            "device": {"id": "dev", "platform": "android", "app_version": "0.5.1"},
            "report_id": row.id,
            "trigger": "tunnel_interrupted",
            "application_log": "diagnostics",
        }
        (self.root / row.id).write_text(json.dumps(data))
        request = {"platform": "android", "begin": T, "end": T + 3, "offset": 0, "version": "0.5.3"}
        reports = panel.read_reports(
            [row], self.root.joinpath, "dev", 4, request, events.report, T, T + 3, events.has_stop_logcat
        )
        self.reply["reports"].extend(reports)
        result = audit.compare({"errors": [], "events": [], "driver_exit": 0}, self.reply)
        self.assertIn("interruption_requires_review", result["gaps"])

    def test_missing_driver_still_records_failure(self):
        self.config["cases"]["linux"]["driver"] = [str(self.root / "missing")]
        self.plan.write_text(json.dumps(self.config))
        self.assertEqual(self.run_case("linux"), 1)
        result = audit.read(self.root / "process-audit/linux/result.json")
        self.assertEqual(result["status"], "FAIL")
        self.assertIn("driver_launch_failed", result["gaps"])

    def test_bad_file_does_not_hide_another_report_with_crash(self):
        rows = [
            SimpleNamespace(
                id=str(i) * 8, sha256=str(i) * 64, app_version="0.5.3", user_id=4, generated_at=T
            )
            for i in (1, 2, 3)
        ]
        data = {
            "device": {"id": "dev", "platform": "android", "app_version": "0.5.3"},
            "report_id": "33333333",
            "logcat_log": fatal(PACKAGE, f"{T}.100"),
        }
        (self.root / "22222222").write_text("invalid")
        (self.root / "33333333").write_text(json.dumps(data))
        request = {"platform": "android", "begin": T, "end": T + 3, "offset": 0, "version": "0.5.3"}
        reports = panel.read_reports(
            rows, self.root.joinpath, "dev", 4, request, events.report, T, T + 3, events.has_stop_logcat
        )
        result = audit.compare(
            {"errors": [], "events": [], "driver_exit": 0}, {"receipt": True, "reports": reports}
        )
        self.assertIn("invalid_panel_record", result["gaps"])
        self.assertEqual(result["status"], "FAIL")

    def test_desktop_short_lived_worker_exit_code_matters(self):
        row = {
            "platform": "linux",
            "events": [],
            "errors": [],
            "driver_exit": 0,
            "begin": T,
            "end": T + 10,
            "processes_before": {},
            "processes_after": {},
        }
        row["observed_starts"] = [{"pid": 8, "process": "nelomai-worker", "at": T + 1}]
        for code in (1, 0):
            row["observed_exits"] = [
                {"pid": 8, "process": "nelomai-worker", "at": T + 3, "exit_code": code}
            ]
            result = audit.compare(row, self.reply)
            self.assertEqual(result["status"], "INCOMPLETE" if code else "PASS")

    def test_late_apple_ips_uses_incident_time_not_reread(self):
        raw = "2026-12-11 21:13:13.230 +0300\t/reports/nelomai-runtime-2026-12-11.ips"
        (hit,) = collect.apple("", [], [raw], T, T + 240)
        self.assertAlmostEqual(hit["at"], T + 0.23)

    def test_late_os_evidence_cannot_be_erased_by_next_verify(self):
        for event, gap in (
            (
                dict(
                    events.hit(T + 8, "nelomai-worker", "crash", "windows"), delivery_time_only=True
                ),
                "late_os_event_requires_review",
            ),
            (
                events.hit(T + 1, "nelomai-worker", "unexplained_exit", "windows"),
                "unexplained_exit",
            ),
        ):
            with tempfile.TemporaryDirectory() as tmp:
                folder = Path(tmp)
                audit.save(folder / "baseline.json", {"at": T})
                for current in ([event], []):
                    row = {"begin": T, "end": T + 3, "errors": [], "events": [], "driver_exit": 0}
                    with patch.object(
                        collect, "capture", return_value={"at": T + 10, "events": current}
                    ):
                        audit.refresh_guest({"platform": "windows"}, folder, row)
                    self.assertIn(gap, audit.compare(row, self.reply)["gaps"])

    def test_windows_late_stop_survives_rotation_and_next_verify(self):
        sid = "S-1-5-21-1-2-3-4"
        row = dict(begin=T, end=T+3, version="0.5.3", stop_profile=sid,
                   queued_stops=["a"*64], events=[], errors=[])
        case = dict(platform="windows", guest=["guest"])
        with tempfile.TemporaryDirectory() as tmp, patch.object(
            collect, "capture", return_value=dict(at=T+5, events=[])
        ):
            folder = Path(tmp)
            audit.save(folder/"baseline.json", dict(at=T))
            for current in (["b"*64], []):
                self.stop_queue.return_value = (sid, current)
                updated = dict(row)
                audit.refresh_guest(case, folder, updated)
                self.assertEqual(updated["queued_stops"], ["a"*64, "b"*64])
                self.stop_queue.assert_called_with(["guest"], T, T+3, "0.5.3", sid)

    def test_late_webkit_evidence_stays_in_original_interval_and_survives_recheck(self):
        first = dict(pid=8, at=T+1, process="com.apple.WebKit.GPU", client=7)
        second = dict(first, at=T+2, client=None)
        case = dict(platform="macos", guest=["guest"])
        with tempfile.TemporaryDirectory() as tmp, patch.object(collect, "capture") as capture:
            folder = Path(tmp)
            audit.save(folder/"baseline.json", dict(at=T))
            for messages in ([first, second, second, dict(first, at=T+4)], []):
                row = dict(begin=T, end=T+3, events=[], errors=[], webkit_xpc=[first])
                capture.return_value = dict(at=T+5, events=[], webkit_xpc=messages)
                audit.refresh_guest(case, folder, row)
                self.assertEqual(row["errors"], [])
                self.assertEqual(row["webkit_xpc"], [first, second])

    def test_windows_late_monitor_evidence_survives_repeat_without_duplicates(self):
        item = dict(kind=3001, at=T+1, record=41, values=["nelomai-runtime.exe", "nelomai-app.exe",
                                                       "1", "01dd8f1fdc1aaa86", "200", "2692"])
        with tempfile.TemporaryDirectory() as tmp, patch.object(collect, "capture") as capture:
            folder = Path(tmp)
            audit.save(folder/"baseline.json", dict(at=T))
            for records in ([item, dict(item, at=T+6)], [item], []):
                capture.return_value = dict(at=T+7, events=[], windows_exits=records)
                row = dict(begin=T, end=T+3, errors=[], events=[])
                audit.refresh_guest(dict(platform="windows", guest=["guest"]), folder, row)
                self.assertEqual(row["windows_exits"], [item])
                self.assertEqual(row["errors"], [])

    def test_windows_stop_queue_failure_still_collects_late_wer(self):
        row = dict(begin=T, end=T+3, version="0.5.3", stop_profile="S-1-5-21-1-2-3-4",
                   queued_stops=[], events=[], errors=[])
        crash = events.hit(T+2, "nelomai-worker", "crash", "windows")
        with tempfile.TemporaryDirectory() as tmp, patch.object(
            collect, "capture", return_value=dict(at=T+5, events=[crash])
        ):
            folder = Path(tmp)
            audit.save(folder/"baseline.json", dict(at=T))
            self.stop_queue.side_effect = ValueError()
            audit.refresh_guest(dict(platform="windows", guest=["guest"]), folder, row)
            self.assertIn("late_stop_queue_unavailable", row["errors"])
            self.assertIn(crash, audit.read(folder/"late-os.json")["events"])
            self.stop_queue.side_effect = None
            repeated = dict(row, errors=[], events=[])
            audit.refresh_guest(dict(platform="windows", guest=["guest"]), folder, repeated)
            self.assertIn("late_stop_queue_unavailable", repeated["errors"])

    def test_windows_interval_requires_delivery_even_without_expected_stops(self):
        with patch.object(audit, "fetch", return_value=self.reply):
            self.assertNotEqual(self.run_case("windows"), 0)

    def test_late_os_failure_survives_verify(self):
        self.stop_queue.return_value = ("S-1-5-21-1-2-3-4", [])
        with patch.object(audit, "fetch", return_value=self.reply):
            self.assertEqual(self.run_case("windows"), 0)
            late = {
                "at": T + 9,
                "events": [events.hit(T + 2, "nelomai-worker", "crash", "windows")],
            }
            with patch.object(collect, "capture", return_value=late):
                self.assertEqual(audit.main(["verify", str(self.plan)]), 1)
            with patch.object(collect, "capture", side_effect=ValueError()):
                self.assertEqual(audit.main(["verify", str(self.plan)]), 1)

    def test_four_platforms_then_late_failure_blocks_even_if_next_query_is_clean(self):
        for platform, case in list(self.config["cases"].items()):
            case.update(installation="upgrade", expected_stops=1)
            self.config["cases"][platform + "-clean"] = dict(case, installation="clean")
        self.reply["reports"][0]["trigger"] = "tunnel_stopped"
        self.plan.write_text(json.dumps(self.config))
        with patch.object(audit, "fetch", return_value=self.reply):
            for name in self.config["cases"]:
                if name == "windows":
                    continue
                self.assertEqual(self.run_case(name), 0)
            self.assertNotEqual(self.verify(), 0)
            self.assertEqual(self.run_case("windows"), 0)
            self.add_action_samples()
            missing = self.reply["reports"].pop()
            self.assertEqual(self.verify(), 2)
            result = audit.read(self.root / "process-audit/linux/result.json")
            self.assertIn("missing_stop_report", result["gaps"])
            self.reply["reports"].append(missing)
            self.assertEqual(self.verify(), 0)
            self.reply["reports"][0]["events"] = [
                events.hit(T + 1, "nelomai-worker", "crash", "helper_log")
            ]
            self.assertNotEqual(self.verify(), 0)
            self.reply["reports"][0]["events"] = []
            self.assertNotEqual(self.verify(), 0)

    def test_changed_candidate_or_failed_driver_does_not_pass(self):
        with patch.object(audit, "fetch", return_value=self.reply):
            self.assertEqual(self.run_case("linux"), 0)
            (self.root / "nelomai-0.5.3-linux-x86_64.AppImage").write_bytes(b"other")
            self.assertNotEqual(self.verify(), 0)
            self.config["cases"]["android"]["driver"] = [
                sys.executable,
                "-B",
                "-c",
                "raise SystemExit(4)",
            ]
            self.plan.write_text(json.dumps(self.config))
            self.assertNotEqual(self.run_case("android"), 0)

    def test_interrupted_run_and_stale_receipt_are_not_success(self):
        with patch.object(audit, "fetch", return_value=self.reply):
            self.assertEqual(self.run_case("macos"), 0)
            self.assertNotEqual(self.run_case("macos"), 0)
            with patch.object(
                collect, "capture", side_effect=[{"at": T}, ValueError("inaccessible source")]
            ):
                self.assertNotEqual(audit.main(["run", str(self.plan), "android"]), 0)


class CoverageRegressions(unittest.TestCase):
    def test_service_manager_and_child_executables(self):
        for name in (
            "NelomaiTunnelManager",
            "nelomai-windows-worker.exe",
            "nelomai-update-helper.exe",
        ):
            self.assertTrue(events.native("windows", "Service Control Manager", 7034, name, T))

    def test_report_for_unrelated_app_mentioning_installation_path_is_ignored(self):
        self.assertFalse(
            events.native("windows", "Application Error", 1000, "explorer.exe nelomai-app.exe", T)
        )

    def test_legacy_exit_reason_and_native_signal(self):
        for signal in (6, 11):
            body = {
                "helper_log": json.dumps(
                    {
                        "event": "tunnel.previous_process_exit",
                        "exit_reason": "signaled",
                        "exit_status": signal,
                        "exit_timestamp_unix_ms": T * 1000,
                        "process": "vpn",
                    }
                )
            }
            self.assertEqual(events.report(body, "android", T - 5, T + 5, 0)[0]["kind"], "crash")
        body = {
            "application_log": json.dumps(
                {
                    "kind": "startup.android.previous_process_exit",
                    "exit_status": 15,
                    "exit_reason": "signaled",
                    "exit_timestamp_unix": T,
                }
            )
        }
        self.assertEqual(
            events.report(body, "android", T - 5, T + 5, 0)[0]["kind"], "unexplained_exit"
        )

    def test_silent_log_wrap_cannot_match_an_earlier_failure_in_same_second(self):
        log = fatal(PACKAGE) + f"{T}.700 2 3 I NelomaiQA: start-123\n"
        self.assertFalse(
            collect.android_events(
                log,
                f"ApplicationExitInfo #0: timestamp={T}100 pid=45 process={PACKAGE} reason=4 status=0",
                "start-123",
                T,
                T + 5,
                10800,
            )
        )

    def test_panels_without_a_receipt_can_supply_failures_but_never_green(self):
        row = {"errors": [], "driver_exit": 0, "events": []}
        remote = {"trigger": "other", "events": []}
        reply = {"receipt": False, "reports": [remote]}
        self.assertEqual(audit.compare(row, reply)["status"], "INCOMPLETE")
        remote["events"].append(events.hit(T, PACKAGE + ":vpn", "crash", "logcat"))
        self.assertEqual(audit.compare(row, reply)["status"], "FAIL")

    def test_missing_channel_and_nonzero_driver_cannot_be_green(self):
        with self.assertRaises(ValueError):
            collect.journal("", "missing")
        with self.assertRaises(ValueError):
            collect.android_events(
                f"{T}.700 2 3 I NelomaiQA: id\n",
                "ApplicationExitInfo #0: bad format",
                "id",
                T,
                T + 1,
                0,
            )

    def test_macos_crash_and_hang_for_same_process_cannot_collapse(self):
        rows = collect.apple(
            "",
            [],
            ["nelomai-runtime-2026-01-03-131513.ips", "nelomai-runtime-2026-01-03-131523.hang"],
            T - 50,
            T,
        )
        self.assertEqual({r["process"] for r in rows}, {"nelomai-runtime"})
        self.assertEqual({r["kind"] for r in rows}, {"crash", "anr"})


class ExistingDrivers(unittest.TestCase):
    def test_exact_device_from_clean_or_upgrade_snapshot(self):
        def snap(device, version):
            return {"id": device, "os": "android", "v": version}

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            settings = {
                "before": "pre.jsonl",
                "after": "post.jsonl",
                "owner": 42,
                "installed": "guest.json",
            }
            (root / "guest.json").write_text(json.dumps({"sha256": "a" * 64}))

            def write(key, devices):
                (root / settings[key]).write_text(
                    json.dumps({"owner": 42, "devices": devices})
                    + "\n"
                    + json.dumps({"owner": 43, "devices": [snap("foreign", "0.5.3")]})
                )

            row = {"version": "0.5.3", "platform": "android"}
            write("before", [snap("other", "0.5.3"), snap("up", "0.5.1")])
            for which in ("clean", "up"):
                write("after", [snap("other", "0.5.3"), snap(which, "0.5.3")])
                self.assertEqual(
                    audit.snapshot_receipt(root, settings, row),
                    {"device_id": which, "owner": 42, "artifact_sha256": "a" * 64},
                )
            for bad in ([snap("other", "0.5.3")], [snap("x", "0.5.3"), snap("y", "0.5.3")]):
                write("after", bad)
                with self.assertRaises(ValueError):
                    audit.snapshot_receipt(root, settings, row)

    def test_incomplete_plan_cannot_be_passed_by_truncating_the_matrix(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "plan.json"
            path.write_text('{"cases":{}}')
            self.assertEqual(audit.main(["verify", str(path)]), 2)

    def test_does_not_infer_package_from_filename_alone(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            settings = {"before": "pre", "after": "post", "owner": 42, "installed": "guest"}
            (root / "pre").write_text('{"owner":42,"devices":[]}')
            (root / "post").write_text(
                '{"owner":42,"devices":[{"id":"device","os":"android","v":"0.5.3"}]}'
            )
            (root / "guest").write_text("nelomai-0.5.3-android-aarch64.apk")
            with self.assertRaises(ValueError):
                audit.snapshot_receipt(root, settings, {"version": "0.5.3", "platform": "android"})


class InstallEvidence(unittest.TestCase):
    def test_consumes_existing_guest_logs_ignoring_the_baseline(self):
        old = "b" * 64
        new = "a" * 64
        examples = [
            ("android", json.dumps({"versionName": "0.5.3", "sha256": new})),
            (
                "linux",
                f"{old}  nelomai-0.5.1-linux-x86_64.AppImage\n{new}  nelomai-0.5.3-linux-x86_64.AppImage",
            ),
            (
                "windows",
                json.dumps(
                    {"from": "0.5.1", "to": "0.5.3", "package_sha256": new, "upgrade_exit": 0}
                ),
            ),
            ("macos", f"stable_release_set_sha256={old}\nInstalled 0.5.3, sha256 {new}"),
        ]
        for platform, raw in examples:
            with self.subTest(platform=platform):
                self.assertEqual(audit.installed_hash(raw, platform, "0.5.3"), new)

    def test_mismatched_version_or_multiple_guest_installer_hashes_block(self):
        wrong = "b" * 64
        good = "a" * 64
        for raw in (
            f"{wrong}  nelomai-0.5.1-linux-x86_64.AppImage",
            f"{wrong}  nelomai-0.5.3-linux-x86_64.AppImage\n{good}  nelomai-0.5.3-linux-x86_64.AppImage",
        ):
            with self.assertRaises(ValueError):
                audit.installed_hash(raw, "linux", "0.5.3")


class CollectionFailures(unittest.TestCase):
    def test_slow_baseline_and_lost_guest_do_not_truncate_panel_crash_window(self):
        case = {"platform": "android", "driver": ["scenario"]}
        row = dict(case="android", platform="android", artifact_sha256="test")
        now = 0.0
        crash = events.hit(T + 6, PACKAGE + ":vpn", "crash", "logcat")

        def capture(case, before=None):
            nonlocal now
            if before is None:
                # The guest writes the marker before the baseline Logcat read.
                now += 4
                return {"at": T}
            raise OSError("adb disconnected")

        def driver(cmd, env, cwd, check):
            nonlocal now
            now += 3
            audit.save(Path(env["NELOMAI_RECEIPT"]), {"artifact_sha256": "test", "device_id": "qa"})
            return subprocess.CompletedProcess(cmd, 0)

        def panel_reply(plan, row, receipt, timeout):
            findings = [crash] if row["begin"] <= crash["at"] <= row["end"] else []
            report = dict(id="1234abcd", sha256="c" * 64, trigger="manual", events=findings)
            return {"receipt": True, "reports": [report]}

        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.object(collect, "capture", side_effect=capture),
            patch.object(audit.subprocess, "run", side_effect=driver),
            patch.object(audit.time, "monotonic", lambda: now),
            patch.object(audit, "fetch", side_effect=panel_reply),
        ):
            folder = Path(tmp) / "process-audit/android"
            self.assertEqual(audit.run({"wait": 0, "settle": 0}, case, folder, row), "FAIL")
            verdict = audit.read(folder / "result.json")
            self.assertIn("incomplete_guest_capture", verdict["gaps"])
            self.assertEqual(verdict["panel_only"], [crash])

    def test_guest_loss_must_not_suppress_panel_crash(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp) / "process-audit" / "phone"
            driver = [
                sys.executable,
                "-B",
                "-c",
                "import json,os,pathlib;pathlib.Path(os.environ['NELOMAI_RECEIPT']).write_text(json.dumps({'report_id':'1234abcd','artifact_sha256':'test'}))",
            ]
            row = {"case": "phone", "artifact_sha256": "test"}
            reply = {
                "receipt": True,
                "reports": [
                    {
                        "trigger": "manual",
                        "events": [events.hit(T, PACKAGE + ":vpn", "crash", "logcat")],
                    }
                ],
            }
            with (
                patch.object(collect, "capture", side_effect=[{"at": T}, OSError("lost guest")]),
                patch.object(audit, "fetch", return_value=reply),
            ):
                self.assertEqual(
                    audit.run({"wait": 0, "settle": 0}, {"driver": driver}, folder, row), "FAIL"
                )
            verdict = audit.read(folder / "result.json")
            self.assertIn("incomplete_guest_capture", verdict["gaps"])
            self.assertEqual(verdict["panel_only"][0]["process"], PACKAGE + ":vpn")

    def test_unexplained_sigkill_needs_review_not_a_claim_of_crash(self):
        body = {
            "helper_log": json.dumps(
                {
                    "event": "tunnel.previous_process_exit",
                    "exit_reason": "signaled",
                    "exit_status": 9,
                    "exit_timestamp_unix_ms": T * 1000,
                    "process": "vpn",
                }
            )
        }
        diagnosis = events.report(body, "android", T - 5, T + 5, 0)
        self.assertEqual(diagnosis[0]["kind"], "unexplained_exit")
        row = {"events": diagnosis, "errors": [], "driver_exit": 0}
        outcome = audit.compare(
            row, {"receipt": True, "reports": [{"trigger": "manual", "events": []}]}
        )
        self.assertEqual(outcome["status"], "INCOMPLETE")
        self.assertIn("unexplained_exit", outcome["gaps"])

    def test_empty_or_invalid_evidence_cannot_turn_green(self):
        row = {"events": [], "errors": [], "driver_exit": 0}
        for payload in (
            {"receipt": True, "reports": [{"trigger": "manual", "events": [], "sha256": "x"}]},
            {
                "receipt": True,
                "reports": [
                    {
                        "trigger": "manual",
                        "events": [],
                        "sha256": "c" * 64,
                        "id": "00000000",
                        "invalid": True,
                    }
                ],
            },
        ):
            self.assertNotEqual(audit.compare(row, payload)["status"], "PASS")

    def test_timeout_keeps_observed_reports_without_claiming_recheck(self):
        manual = dict(id="1234abcd", sha256="c" * 64, trigger="manual", events=[])
        row = dict(case="phone", artifact_sha256="test", events=[], errors=[], driver_exit=0,
                   end=T, expected_stops=1)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            audit.save(root / "receipt.json", {"artifact_sha256": "test", "device_id": "phone"})
            with patch.object(audit, "fetch", return_value={"receipt": True, "reports": [manual]}):
                self.assertEqual(audit.reconcile({}, row, root, 0), "INCOMPLETE")
            with patch.object(audit, "fetch", side_effect=subprocess.TimeoutExpired("ssh", 1)):
                self.assertEqual(audit.reconcile({}, row, root, 0), "INCOMPLETE")
            result = audit.read(root / "result.json")
            self.assertEqual(result["reports"], [manual])
            self.assertIn("panel_unavailable", result["gaps"])
            self.assertIn("missing_stop_report", result["gaps"])
            self.assertNotIn("panel_evidence_lost", result["gaps"])

    def test_slow_poll_does_not_replace_a_successful_reply_with_a_short_timeout(self):
        manual = dict(id="1234abcd", sha256="c" * 64, trigger="manual", events=[])
        row = dict(case="phone", artifact_sha256="test", events=[], errors=[], driver_exit=0,
                   end=T, expected_stops=1)
        now = 0

        def sleep(seconds):
            nonlocal now
            now += seconds

        def fetch(*args, timeout):
            self.assertGreaterEqual(timeout, 2)
            self.assertLessEqual(now + timeout, 5)
            sleep(2)
            return {"receipt": True, "reports": [manual]}

        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.object(audit, "fetch", side_effect=fetch) as polls,
            patch.object(audit.time, "monotonic", lambda: now),
            patch.object(audit.time, "sleep", sleep),
        ):
            root = Path(tmp)
            audit.save(root / "receipt.json", {"artifact_sha256": "test", "device_id": "phone"})
            self.assertEqual(audit.reconcile({}, row, root, 5), "INCOMPLETE")
            self.assertEqual(polls.call_count, 2)
            self.assertEqual(audit.read(root / "result.json")["gaps"], ["missing_stop_report"])

    def test_short_wait_rechecks_stop_before_the_deadline(self):
        manual = dict(id="1234abcd", sha256="c" * 64, trigger="manual", events=[])
        stop = dict(id="abcdef12", sha256="d" * 64, trigger="tunnel_stopped", events=[])
        row = dict(
            case="phone", artifact_sha256="test", events=[], driver_exit=0, end=T, expected_stops=1
        )
        now = 0.0

        def sleep(seconds):
            nonlocal now
            now += seconds

        def fetch(*args, timeout):
            self.assertGreater(timeout, 0)
            self.assertLessEqual(now + timeout, 5)
            sleep(0.1)
            return {"receipt": True, "reports": [manual, stop] if now >= 3 else [manual]}

        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.object(audit, "fetch", side_effect=fetch),
            patch.object(audit.time, "monotonic", lambda: now),
            patch.object(audit.time, "sleep", sleep),
        ):
            root = Path(tmp)
            audit.save(root / "receipt.json", {"artifact_sha256": "test", "device_id": "phone"})
            self.assertEqual(audit.reconcile({}, dict(row, errors=[]), root, 5), "PASS")
            self.assertLessEqual(now, 5)

    def test_report_seen_while_waiting_for_stop_survives_recheck_and_interruption(self):
        early = dict(id="1234abcd", sha256="c" * 64, trigger="tunnel_interrupted", events=[])
        stop = {"id": "abcdef12", "sha256": "d" * 64, "trigger": "tunnel_stopped", "events": []}
        first = {"receipt": True, "reports": [early]}
        last = {"receipt": True, "reports": [stop]}
        row = dict(
            case="phone", platform="android", artifact_sha256="test",
            events=[], driver_exit=0, end=T, expected_stops=1,
        )
        for interrupted in (False, True):
            with self.subTest(interrupted=interrupted), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                audit.save(root / "receipt.json", {"artifact_sha256": "test", "device_id": "phone"})
                with (
                    patch.object(audit, "fetch", side_effect=[first, last]),
                    patch.object(
                        audit.time, "sleep", side_effect=KeyboardInterrupt if interrupted else None
                    ),
                ):
                    if interrupted:
                        with self.assertRaises(KeyboardInterrupt):
                            audit.reconcile({}, dict(row, errors=[]), root, 60)
                    else:
                        verdict = audit.reconcile({}, dict(row, errors=[]), root, 60)
                        self.assertEqual(verdict, "INCOMPLETE")
                with patch.object(audit, "fetch", return_value=last):
                    self.assertEqual(audit.reconcile({}, dict(row, errors=[]), root, 0), "INCOMPLETE")
                result = audit.read(root / "result.json")
                self.assertIn("panel_evidence_lost", result["gaps"])
                self.assertEqual(result["observed_sha256"], ["c" * 64, "d" * 64])

    def test_disappearing_panel_evidence_must_block_even_after_success(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            audit.save(root / "receipt.json", {"artifact_sha256": "test", "report_id": "1234abcd"})
            row = {
                "case": "linux",
                "artifact_sha256": "test",
                "errors": [],
                "events": [],
                "driver_exit": 0,
                "end": T,
            }
            a = {"id": "1234abcd", "sha256": "c" * 64, "trigger": "manual", "events": []}
            b = {"id": "abcdef12", "sha256": "d" * 64, "trigger": "tunnel_stopped", "events": []}
            with patch.object(audit, "fetch", return_value={"receipt": True, "reports": [a, b]}):
                self.assertEqual(audit.reconcile({}, row, root, 0), "PASS")
            with patch.object(audit, "fetch", return_value={"receipt": True, "reports": [a]}):
                self.assertEqual(audit.reconcile({}, row, root, 0), "INCOMPLETE")


class ProcessCoverage(unittest.TestCase):
    def test_inventory_all_app_processes_without_command_lines_or_foreign_apps(self):
        raw = """PID NAME
123 ru.nelomai.client
124 ru.nelomai.client:runtime
125 ru.nelomai.client:vpn
126 ru.nelomai.client:other_service
127 ru.nelomai.client2:vpn
128 unrelated
"""
        self.assertEqual(
            collect.inventory(raw, "android"),
            {
                123: PACKAGE,
                124: PACKAGE + ":runtime",
                125: PACKAGE + ":vpn",
                126: PACKAGE + ":other_service",
            },
        )
        desktop = """  50 /Applications/Nelomai.app/Contents/MacOS/nelomai-app
  55 /Library/PrivilegedHelperTools/ru.nelomai.tunnel/nelomai-unix-service
  62 /usr/lib/Nelomai/engines/nelomai-runtime
  71 /Applications/Other.app/Contents/MacOS/Other"""
        self.assertEqual(
            collect.inventory(desktop, "macos"),
            {50: "nelomai-app", 55: "nelomai-unix-service", 62: "nelomai-runtime"},
        )

    def test_same_pid_after_restore_must_not_hide_the_os_event(self):
        case = {"guest": ["adb", "-s", "emulator-5554"], "platform": "android"}

        def response(cmd, **kwargs):
            if cmd[-1].startswith("date '+%s"):
                return str(T) + " +0300\nPID NAME\n42 ru.nelomai.client:vpn\n"
            if "logcat" in cmd:
                return f"{T}.100 1 1 I NelomaiQA: qa-mark\n" + fatal(PACKAGE + ":vpn")
            if "ps " in cmd[-1]:
                return "PID NAME\n42 ru.nelomai.client:vpn\n"
            if "exit-info" in cmd[-1]:
                return "ACTIVITY MANAGER PROCESS EXIT INFO"
            if "date +%s" in cmd[-1]:
                return str(T + 4)
            self.fail(str(cmd))

        with (
            patch.object(collect, "execute", side_effect=response),
            patch.object(collect.secrets, "token_hex", return_value="mark"),
        ):
            before = collect.capture(case)
            after = collect.capture(case, before)
        self.assertEqual(before["at"], T + 0.1)
        self.assertEqual(before["processes"], {42: PACKAGE + ":vpn"})
        self.assertEqual(after["processes"], before["processes"])
        self.assertEqual(after["events"][0]["kind"], "crash")


class NativeStreams(unittest.TestCase):
    def test_android_exit_permission_error_cannot_hide_a_logcat_crash(self):
        def simulate(cmd, **opts):
            if "logcat" in cmd:
                return f"{T}.100 1 1 I NelomaiQA: qa-mark\n" + fatal(PACKAGE + ":vpn")
            if "ps " in cmd[-1]:
                return "PID NAME\n42 ru.nelomai.client\n"
            if "exit-info" in cmd[-1]:
                return "Permission Denial: dumpsys"
            if "date +%s" in cmd[-1]:
                return str(T + 4)
            self.fail(str(cmd))

        with patch.object(collect, "execute", side_effect=simulate):
            result = collect.capture(
                {"guest": ["adb", "-s", "qa"], "platform": "android"},
                {"at": T, "offset": 10800, "marker": "qa-mark"},
            )
        self.assertIn("exit_info_unavailable", result["errors"])
        self.assertEqual(result["events"][0]["kind"], "crash")

    def test_user_stop_is_not_a_crash_but_failed_worker_exit_is(self):
        failed = "nelomai-tunnel.service: Main process exited, code=exited, status=101/n/a"
        self.assertTrue(events.native("linux", "journal", 0, failed, T))
        normal = failed.replace("101/n/a", "0/SUCCESS")
        self.assertFalse(events.native("linux", "journal", 0, normal, T))

    def test_android_marker_lost_does_not_hide_exit_information(self):
        def simulate(cmd, **opts):
            if "logcat" in cmd:
                return ""
            if "ps " in cmd[-1]:
                return "PID NAME\n42 ru.nelomai.client\n"
            if "exit-info" in cmd[-1]:
                return f"ApplicationExitInfo #0:\n  timestamp={T * 1000} pid=37 process={PACKAGE}:runtime reason=5 (CRASH NATIVE)"
            return str(T + 4)

        with patch.object(collect, "execute", side_effect=simulate):
            result = collect.capture(
                {"guest": ["adb", "-s", "qa"], "platform": "android"},
                {"at": T, "offset": 10800, "marker": "lost"},
            )
        self.assertIn("logcat_unavailable", result["errors"])
        self.assertEqual(result["events"][0]["process"], PACKAGE + ":runtime")

    @unittest.skipIf(sys.platform == "win32", "requires POSIX guest shell")
    def test_linux_owned_child_image_is_resolved_from_short_comm(self):
        def simulate(cmd, **opts):
            script = shlex.split(cmd[-1])[-1]
            if "ps -ax" in script:
                fixture = """
                ps() { printf '42 1 amneziawg-go\\n43 1 amneziawg-go\\n44 1 nelomai-app\\n'; }
                readlink() {
                    case "$1" in
                        /proc/42/exe) echo /usr/local/libexec/nelomai/releases/r/engines/latest/0.5.3/amneziawg-go ;;
                        /proc/43/exe) echo /opt/other/amneziawg-go ;;
                        *) exit 3 ;;
                    esac
                }
                """
                return subprocess.check_output(["sh", "-c", fixture + script], text=True)
            if "boot_id" in script:
                return "boot"
            if "date +%s" in script:
                return str(T)
            return json.dumps({"__CURSOR": "old"})

        case = {"guest": ["ssh", "vm"], "platform": "linux"}
        with patch.object(collect, "execute", side_effect=simulate):
            self.assertEqual(
                collect.capture(case)["processes"], {42: "amneziawg-go", 44: "nelomai-app"}
            )

    def test_persistent_linux_journal_cannot_bridge_guest_reboot(self):
        def simulate(cmd, **opts):
            script = cmd[-1]
            if "boot_id" in script:
                return "new"
            if "ps -ax" in script:
                return ""
            if "date +%s" in script:
                return str(T + 1)
            return json.dumps({"__CURSOR": "old"})

        case = {"guest": ["ssh", "vm"], "platform": "linux"}
        with patch.object(collect, "execute", side_effect=simulate), self.assertRaises(ValueError):
            collect.capture(case, {"boot": "first", "cursor": "old", "at": T})

    def test_linux_cursor_preserved_and_quick_worker_not_in_ps_still_fails(self):
        def simulate(cmd, **opts):
            if "ps -ax" in cmd[-1]:
                return "66 nelomai-app"
            if "boot_id" in cmd[-1]:
                return "first"
            if "date +%s" in cmd[-1]:
                return str(T)
            last = json.dumps({"__CURSOR": "c=123"})
            if "-n 1" in cmd[-1]:
                return last
            if "--cursor=c=123" in cmd[-1]:
                return (
                    last
                    + "\n"
                    + json.dumps(
                        {
                            "__CURSOR": "c=124",
                            "COREDUMP_EXE": "/opt/nelomai/nelomai-worker",
                            "__REALTIME_TIMESTAMP": str(T * 1000000),
                        }
                    )
                )
            self.fail(str(cmd))

        case = {"guest": ["ssh", "vm"], "platform": "linux"}
        with patch.object(collect, "execute", side_effect=simulate):
            result = collect.capture(case, collect.capture(case))
        self.assertEqual(
            [(x["process"], x["kind"]) for x in result["events"]], [("nelomai-worker", "crash")]
        )
        self.assertEqual(result["processes"], {66: "nelomai-app"})


class FullRun(unittest.TestCase):
    def test_driver_transport_and_final_panel_compare_are_both_mandatory(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            driver = root / "driver.py"
            driver.write_text(
                "import json,os,sys,pathlib\n"
                "pathlib.Path(os.environ['NELOMAI_RECEIPT']).write_text(json.dumps("
                "{'artifact_sha256':sys.argv[1],'report_id':'1a2b3c4d',"
                "'observed_starts':[],'observed_exits':[]}))\n"
            )
            plan = {
                "inventory": "candidate-inventory.json",
                "version": "0.5.3",
                "admin": "qa",
                "panel": ["ssh", "panel"],
                "cases": {},
                "settle": 0,
                "wait": 0,
            }
            data = {
                "run_id": "343",
                "source_sha": "a" * 40,
                "assets": {},
                "mode": "sign_candidate",
                "release_scope": "all",
                "trust": "release",
                "purpose": "shipping",
            }
            for platform, suffix in audit.PACKAGES.items():
                artifact = root / ("nelomai-0.5.3-" + suffix)
                artifact.write_bytes(platform.encode())
                digest = hashlib.sha256(platform.encode()).hexdigest()
                data["assets"][artifact.name] = digest
                plan["cases"][platform] = {
                    "platform": platform,
                    "guest": ["ssh", "vm"],
                    "driver": [sys.executable, "-B", str(driver), digest],
                }
            audit.save(root / plan["inventory"], data)
            path = root / "plan.json"
            audit.save(path, plan)
            checked = []

            def panel(plan, row, receipt, timeout):
                checked.append(row["platform"])
                late = len(checked) > 4 and row["platform"] == "android"
                return {
                    "receipt": True,
                    "reports": [
                        {
                            "id": "1a2b3c4d",
                            "sha256": "e" * 64,
                            "trigger": "manual",
                            "events": [events.hit(T, PACKAGE + ":vpn", "crash", "logcat")]
                            if late
                            else [],
                        }
                    ],
                }

            def guest(case, before=None):
                return (
                    {"at": T, "processes": {}}
                    if before is None
                    else {"at": T + 15, "events": [], "processes": {}}
                )

            with (
                patch.object(audit, "fetch", side_effect=panel),
                patch.object(collect, "windows_stops", return_value=("S-1-5-21-1-2-3-4", [])),
                patch.object(collect, "capture", side_effect=guest),
            ):
                self.assertEqual(audit.main(["run", str(path)]), 1)
            summary = audit.read(root / "process-audit/summary.json")
            self.assertEqual(summary["status"], "FAIL")
            self.assertEqual(summary["cases"]["android"], "FAIL")
            self.assertEqual(summary["cases"]["windows"], "PASS")

    def test_archived_events_from_another_device_do_not_mask_wrong_scope(self):
        row = {"errors": [], "driver_exit": 0, "events": []}
        reply = {
            "receipt": False,
            "reports": [{"id": "a1234567", "sha256": "a" * 64, "trigger": "manual", "events": []}],
        }
        self.assertIn("missing_panel_receipt", audit.compare(row, reply)["gaps"])


class GuestAdapterTests(unittest.TestCase):
    def test_windows_channel_records_cross_application_and_system(self):
        def simulate(guest, **opts):
            script = Path(guest[-1]).read_text()
            first = "[long]0" in script
            return json.dumps(
                {
                    "node": "test-vm",
                    "boot": 1,
                    "at": T if first else T + 8,
                    "application": 125 if first else 126,
                    "system": 190 if first else 191,
                    "firstApplication": 100,
                    "firstSystem": 150,
                    "processes": {"2": "nelomai-app"},
                    "events": []
                    if first
                    else [
                        {
                            "at": T + 1,
                            "source": "Application Error",
                            "id": 1000,
                            "text": "nelomai-runtime.exe",
                        },
                        {
                            "at": T + 3,
                            "source": "Service Control Manager",
                            "id": 7034,
                            "text": "NelomaiTunnelManager",
                        },
                    ],
                }
            )

        case = {"guest": ["guest-wrapper"], "platform": "windows"}
        with patch.object(collect, "execute", side_effect=simulate):
            result = collect.capture(case, collect.capture(case))
        self.assertEqual(
            [x["process"] for x in result["events"]],
            ["nelomai-runtime.exe", "nelomaitunnelmanager"],
        )

    def test_macos_diagnostic_record_when_ui_did_not_change(self):
        files = iter(
            [
                "/reports/nelomai-app-2026-01.ips",
                "/reports/nelomai-app-2026-01.ips\n/reports/nelomai-unix-service-2026-04.ips",
            ]
        )

        def simulate(guest, **opts):
            command = guest[-1]
            if "ps -ax" in command:
                return "6 /Applications/Nelomai.app/Contents/MacOS/nelomai-app"
            if "DiagnosticReports" in command:
                return next(files)
            if "sysctl" in command:
                return f"{T} 2026-12-11 21:13:13\nboot-id"
            if "log show" in command:
                return ""
            self.fail(command)

        case = {"guest": ["ssh", "vm"], "platform": "macos"}
        with patch.object(collect, "execute", side_effect=simulate):
            before = collect.capture(case)
            result = collect.capture(case, before)
        self.assertEqual(result["processes"], before["processes"])
        self.assertEqual([x["process"] for x in result["events"]], ["nelomai-unix-service"])
