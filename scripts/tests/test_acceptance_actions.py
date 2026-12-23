"""Synthetic driver traces for the acceptance tools, never installed-app evidence."""

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "acceptance"))
import action_timings as timings
import start_button


def button(at, action, enabled=True, visible=True):
    return dict(at_ms=at, action=action, enabled=enabled, visible=visible)


def start(source, layer="tic", reserve=False, device="tun0", at=1000):
    return dict(input_ms=at, source=source, layer=layer, reserve=reserve, panel_primary_id=28,
                request_ms=at+10, https_ms=at+50, confirmed=True, http_status=200, interface=device)


class MacTray(unittest.TestCase):
    menu = "2139,98 Открыть приложение\n2102,145 Отключить VPN\n2040,288 Выйти"

    class Frame:
        width, height = size = (2560, 1600)

        def __init__(self, value):
            self.value = value

        def crop(self, box):
            assert box == (1997, 131, 2207, 159)
            return self

        def getpixel(self, xy):
            return (8, 105, 204) if self.value else (9, 17, 22)

        def tobytes(self):
            return self.value

    def click(self, menus, frames, press):
        return start_button.click_macos_tray(
            "stop", open_menu=iter(menus).__next__, hover=lambda x, y: self.assertEqual((x, y), (2102, 145)),
            capture=map(self.Frame, frames).__next__, ocr=lambda _: self.menu,
            press=press, attempts=len(menus),
        )

    def test_other_consistent_retina_size(self):
        with patch.object(self.Frame, "size", (2880, 1800)):
            self.assertEqual(self.click([self.menu], [b"stop", b"stop"], lambda: 123), 123)
            pointer = Mock()
            with patch.object(start_button.time, "sleep"):
                start_button.click_macos_vnc(
                    "stop", pointer, icon=(2012, 29), size=(2880, 1800),
                    capture=lambda _: self.Frame(b"stop"), ocr=lambda _: self.menu)
            self.assertEqual(pointer.mouseDown.call_count, 2)

    def test_vnc_rechecks_after_hover_before_the_only_dispatch(self):
        actions = []
        class Pointer:
            def mouseMove(self, x, y):
                actions.append((x, y))

            def mouseDown(self, button):
                actions.append("down")

            def mouseUp(self, button):
                actions.append("up")

        pointer = Pointer()
        resized = self.Frame(b"stop")
        resized.size = (1280, 720)
        frames = iter([self.Frame(b"desktop"), self.Frame(b"open"), resized,
                       self.Frame(b"desktop"), self.Frame(b"open"), self.Frame(b"stop"), self.Frame(b""),
                       self.Frame(b"desktop"), self.Frame(b"open"), self.Frame(b"stop"), self.Frame(b"stop")])

        def capture(client):
            self.assertIs(client, pointer)
            actions.append("capture")
            return next(frames)

        with patch.object(start_button.time, "sleep"), patch.object(
                start_button.time, "time_ns", return_value=1234000000):
            stamp = start_button.click_macos_vnc(
                "stop", pointer, icon=(2012, 29), capture=capture, ocr=lambda _: self.menu)
        self.assertEqual(stamp, 1234)
        self.assertEqual(actions.count((2012, 29)), 3)
        self.assertEqual(actions.count("down"), 4)
        self.assertEqual(actions.count("up"), 4)
        self.assertEqual(actions[-5:], [(2102, 145), "capture", "capture", "down", "up"])

    def test_vnc_resize_before_open_does_not_press_the_icon(self):
        pointer = Mock()
        resized = self.Frame(b"other")
        resized.size = (1280, 720)
        with patch.object(start_button.time, "sleep"), self.assertRaises(TimeoutError):
            start_button.click_macos_vnc(
                "stop", pointer, icon=(2012, 29), capture=lambda _: resized, ocr=self.fail)
        pointer.mouseDown.assert_not_called()
        pointer.mouseUp.assert_not_called()

    def test_lost_mouse_down_reply_releases_without_retrying(self):
        for lost in (1, 2):
            pointer = Mock()
            pointer.mouseDown.side_effect = [None] * (lost - 1) + [TimeoutError("lost reply")]
            with patch.object(start_button.time, "sleep"), self.assertRaisesRegex(TimeoutError, "lost reply"):
                start_button.click_macos_vnc(
                    "stop", pointer, icon=(2012, 29), capture=lambda _: self.Frame(b"stop"),
                    ocr=lambda _: self.menu)
            self.assertEqual(pointer.mouseDown.call_count, lost)
            self.assertEqual(pointer.mouseUp.call_count, lost)
            pointer.mouseUp.assert_called_with(1)

    def test_closed_before_hover_and_closed_during_ocr_are_not_clicks(self):
        calls = []
        self.click([self.menu]*3, [b"", b"stop", b"", b"stop", b"stop"], lambda: calls.append(1))
        self.assertEqual(calls, [1])

    def test_changed_label_or_ambiguous_menu_never_dispatches(self):
        with self.assertRaises(TimeoutError):
            self.click([self.menu.replace("Отключить", "Включить"), self.menu+"\n"+self.menu,
                        self.menu], [b"stop", b"start"], self.fail)

    def test_no_retry_after_dispatch_even_if_acknowledgement_is_lost(self):
        def lost():
            raise OSError("no reply")
        with self.assertRaisesRegex(OSError, "no reply"):
            self.click([self.menu]*2, [b"stop", b"stop"], lost)


class Actions(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.output = Path(tmp.name)
        self.cases = {}
        self.folder = self.create("android")

    def create(self, platform):
        name = platform + "-upgrade"
        folder = self.output / name
        folder.mkdir()
        self.cases[name] = dict(platform=platform)
        identity = dict(case=name, platform=platform, artifact_sha256="build", plan_sha256="plan", begin=1)
        (folder / "started.json").write_text(json.dumps(identity))
        return folder

    def finish(self, folder):
        row = json.loads((folder / "started.json").read_text())
        (folder / "local.json").write_text(json.dumps(dict(row, end=50)))

    def summary(self):
        return timings.summarize(self.output, self.cases, "plan")

    def test_only_first_visible_enabled_start_counts(self):
        events = iter([button(1100, "stop"), button(1201, "stop"),
                       button(1300, "start", enabled=False), button(1400, "start", visible=False),
                       button(1500, "retry"), button(1650, "start"), button(1900, "start")])
        with patch.object(timings.time, "sleep"):
            result = timings.measure("tic", False, "tile", folder=self.folder,
                                     start=start, stop=lambda s: dict(input_ms=1200, source=s),
                                     button=lambda: next(events))
        self.assertEqual(result, dict(start_https_ms=50, stop_start_enabled_ms=450))
        self.assertEqual(next(events)["at_ms"], 1900)
        self.finish(self.folder)
        self.assertEqual(self.summary()["series"]["android/tic/tile/off"]["medians"], result)

    def test_interrupted_attempt_remains_incomplete(self):
        with self.assertRaises(TimeoutError):
            timings.measure("tic", False, "tile", folder=self.folder, timeout=0,
                            start=start, stop=lambda s: dict(input_ms=1200, source=s),
                            button=lambda: button(1100, "stop"))
        self.finish(self.folder)
        self.assertEqual(len(self.summary()["invalid"]), 1)

    def test_driver_dispatches_tile_and_app_with_alternating_reserve(self):
        calls = []

        class Driver:
            def prepare(self, layer, reserve, source, attempt):
                self.at = 1000 + len(calls)*1000
                self.layer, self.reserve = layer, reserve
                self.buttons = iter([button(self.at+100, "stop"), button(self.at+200, "start")])
                calls.append((layer, reserve, source, attempt))

            def start(self, source):
                return start(source, self.layer, self.reserve, at=self.at)

            def button(self):
                return next(self.buttons)

            def stop(self, source):
                return dict(input_ms=self.at+120, source=source)

            def confirm_stopped(self):
                self.stopped = True

        with patch("builtins.print"):
            timings.run_series(Driver(), folder=self.folder)
        self.assertEqual(len(calls), 24)
        self.assertEqual(calls[-2:], [("stray", False, "tile", 3), ("stray", True, "tile", 3)])
        self.finish(self.folder)
        self.assertFalse(any(k.startswith("android/") for k in self.summary()["missing"]))
        with self.assertRaises(ValueError):
            timings.run_series(Driver(), folder=self.folder)
        self.assertEqual(len(calls), 24)

    def test_android_tile_times_the_tap_on_guest_and_checks_action(self):
        commands = []

        def adb(*args):
            commands.append(args)
            return "1797535863982456000\n"

        node = dict(package="com.android.systemui", enabled="true", text="Nelomai, Off",
                    bounds="[100,60][300,140]")
        self.assertEqual(start_button.tap_tile(adb, node, "start"),
                         dict(source="tile", input_ms=1797535863982))
        self.assertEqual(commands, [("shell", "date +%s%N && input tap 200 100")])
        for bad in (dict(enabled="false"), dict(package="other"), dict(text="Nelomai, On")):
            with self.assertRaises(ValueError):
                start_button.tap_tile(adb, dict(node, **bad), "start")
        self.assertEqual(len(commands), 1)

    def test_complete_matrix_and_missing_stray(self):
        for platform, device in [("android", "tun0"), ("macos", "utun3"),
                                 ("windows", "NeloWorker-2345"), ("linux", "nlm-awga")]:
            folder = self.folder if platform == "android" else self.create(platform)
            for i, (layer, source, reserve) in enumerate(timings.matrix(platform)):
                for j, delay in enumerate((300, 50, 200)):
                    at = 1000 + (8*j+i)*1000
                    snapshots = iter([button(at+60, "stop"), button(at+100+delay, "start")])
                    timings.measure(layer, reserve, source, folder=folder,
                                    start=lambda s: start(s, layer, reserve, device, at),
                                    stop=lambda s: dict(source=s, input_ms=at+100),
                                    button=lambda: next(snapshots))
            self.finish(folder)
        data = self.summary()
        self.assertEqual(data["status"], "PASS")
        self.assertEqual(len(data["series"]), 32)
        for platform in ("android", "macos", "windows", "linux"):
            surface = "tile" if platform == "android" else "tray"
            for origin in ("app", surface):
                group = data["series"][f"{platform}/stray/{origin}/on"]
                self.assertEqual(group["medians"]["stop_start_enabled_ms"], 200)
        for file in (self.folder / "actions").glob("*.json"):
            row = json.loads(file.read_text())
            if row["source"] == "tile" and row["layer"] == "stray" and row["reserve"]:
                break
        raw = file.read_text()
        for key, value in (("panel_primary_id", 59), ("panel_primary_id", None)):
            changed = json.loads(raw)
            changed["start"][key] = value
            file.write_text(json.dumps(changed))
            self.assertEqual(self.summary()["status"], "INCOMPLETE")
        # Move the first off attempt past the second off attempt without overlap.
        off = self.summary()["series"]["android/stray/tile/off"]["samples"][0]
        other = file.parent / off["file"]
        original = other.read_text()
        shifted = json.loads(original)
        for part in (shifted["start"], shifted["before"], shifted["stop"], *shifted["samples"]):
            for name in part:
                if name.endswith("_ms"):
                    part[name] += 8500
        other.write_text(json.dumps(shifted))
        file.write_text(raw)
        self.assertIn("non-alternating reserve", [x["error"] for x in self.summary()["invalid"]])
        other.write_text(original)
        file.unlink()
        self.assertEqual(self.summary()["missing"], ["android/stray/tile/on"])
        self.assertEqual(self.summary()["status"], "INCOMPLETE")
        file.write_text(raw)
        (file.parent / "duplicate.json").write_text(raw)
        self.assertEqual(self.summary()["status"], "INCOMPLETE")

    def test_wrong_mode_route_input_or_clock_cannot_count(self):
        identity = json.loads((self.folder / "started.json").read_text())
        for bad in (dict(confirmed=False), dict(http_status=500), dict(interface="wlan0"),
                    dict(reserve=True), dict(layer="stray"), dict(source="app"),
                    dict(input_ms=999), dict(request_ms=999), dict(https_ms=1111)):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                timings.durations(dict(identity, layer="tic", reserve=False, source="tile",
                                       start=dict(start("tile"), **bad), before=button(1100, "stop"),
                                       stop=dict(input_ms=1200, source="tile"),
                                       samples=[button(1350, "start")], complete=True), identity)
