"""Button readers for QA drivers. Never infer clickability from a network event."""

import json
import re
import sys
import time


def sample(at_ms, name, enabled, visible):
    word = name.strip().split(maxsplit=1)
    action = {"Старт": "start", "Стоп": "stop"}.get(word[0] if word else "", "other")
    return dict(at_ms=at_ms, action=action, enabled=enabled, visible=visible)


def android(evaluate):
    """Run through the acceptance driver's existing WebView evaluator."""
    data = evaluate("""(() => {
      const b = document.querySelector('main button.connect-button');
      const r = b?.getBoundingClientRect();
      const visible = !!(r?.width && r.height && document.visibilityState === 'visible' && document.hasFocus()
        && b.contains(document.elementFromPoint(r.x+r.width/2, r.y+r.height/2)));
      return [Date.now(), b?.querySelector('span')?.innerText || '',
        !!b?.matches(':enabled') && !b.closest('[inert]'), visible];
    })()""")
    return sample(*data)


def _tray_point(text, action):
    label = {"start": "Включить VPN", "stop": "Отключить VPN"}[action]

    def unique(title):
        rows = re.findall(r"^(\d+),(\d+) " + re.escape(title) + r"$", text, re.M)
        return tuple(map(int, rows[0])) if len(rows) == 1 else None

    heading, item, quit_item = map(unique, ("Открыть приложение", label, "Выйти"))
    if not (heading and item and quit_item):
        return None
    x, y = item
    if not (heading[1] < y < quit_item[1] and max(abs(x-p[0]) for p in (heading, quit_item)) < 100):
        return None
    return item


def click_macos_tray(action, *, open_menu, hover, capture, ocr, press, attempts=3):
    """Retina QA guest, blue accent. Retry only before dispatch, never after it.

    open_menu returns OCR for a newly opened menu. capture returns a fresh
    RGB frame. Keep the pointer stationary and press on the same connection.
    """
    for _ in range(attempts):
        point = _tray_point(open_menu(), action)
        if point is None:
            continue
        x, y = point
        hover(x, y)
        selected = capture()
        current = _tray_point(ocr(selected), action)
        if current is None or abs(x-current[0]) > 4 or abs(y-current[1]) > 4:
            continue
        # OCR can outlive the menu. Check the highlighted row, including its
        # text, on a fresh frame immediately before mouse-down.
        box = (x-105, y-14, x+105, y+14)
        if box[0] < 0 or box[1] < 0 or box[2] > selected.width or box[3] > selected.height:
            continue
        row = selected.crop(box)
        if not all(b > 150 and b-g > 45 and r < 65
                   for r, g, b in (row.getpixel((dx, 14)) for dx in (3, 206))):
            continue
        latest = capture()
        if latest.size != selected.size or latest.crop(box).tobytes() != row.tobytes():
            continue
        return press()
    raise TimeoutError("macOS tray item disappeared or changed before click")


def click_macos_vnc(action, client, *, icon, capture, ocr, size=(2560, 1600)):
    """Send exactly one tray command through a live Retina VNC client.

    capture(client) returns a fresh RGB frame. Start the HTTPS observer
    before calling this function, never between opening the menu and pressing.
    """
    def read():
        return capture(client)

    def read_menu(frame):
        return ocr(frame) if frame.size == size else ""

    def open_menu():
        x, y = icon
        client.mouseMove(x, 1)
        time.sleep(.8)
        client.mouseMove(x, y)
        time.sleep(.1)
        # A retry may follow a resolution change. Do not send an icon
        # click using the previous Retina geometry on a smaller desktop.
        if read().size != size:
            return ""
        press(hold=0)
        time.sleep(.8)
        return read_menu(read())

    def hover(x, y):
        client.mouseMove(x, y)
        time.sleep(.6)

    def press(hold=.095):
        stamp = time.time_ns() // 1_000_000
        try:
            # A timeout can follow delivery. Release once and propagate the failure.
            client.mouseDown(1)
            if hold:
                time.sleep(hold)
        finally:
            client.mouseUp(1)
        return stamp

    return click_macos_tray(action, open_menu=open_menu, hover=hover, capture=read,
                            ocr=read_menu, press=press)


def tap_tile(adb, node, action):
    """Tap a visible System UI tile on the selected QA guest, time inside adb shell."""
    expected = {"start": "Nelomai, Off", "stop": "Nelomai, On"}[action]
    bounds = re.fullmatch(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]", node["bounds"])
    if (node.get("package") != "com.android.systemui" or node.get("text") != expected
            or node.get("enabled") != "true" or not bounds):
        raise ValueError("unexpected Android tile")
    left, top, right, bottom = map(int, bounds.groups())
    if left >= right or top >= bottom:
        raise ValueError("empty tile bounds")
    x, y = (left + right) // 2, (top + bottom) // 2
    timestamp = adb("shell", f"date +%s%N && input tap {x} {y}").strip()
    if not re.fullmatch(r"\d{19}", timestamp):
        raise ValueError("missing Android guest input time")
    return dict(source="tile", input_ms=int(timestamp[:13]))


def linux(pid):
    """Run on the guest display with the same accessibility bus as the app."""
    import pyatspi as spi

    def candidates():
        for app in spi.Registry.getDesktop(0):
            if app.get_process_id() != pid:
                continue
            for node in spi.findAllDescendants(app, lambda n: n.getRole() == spi.ROLE_PUSH_BUTTON):
                if not re.match(r"^Ст(?:арт|оп)(?:\s|$)", node.name):
                    continue
                root = node
                while root.parent is not None and root.parent.getRole() != spi.ROLE_APPLICATION:
                    root = root.parent
                if not root.getState().contains(spi.STATE_ACTIVE):
                    continue
                state = node.getState()
                yield (node.name, state.contains(spi.STATE_ENABLED) and state.contains(spi.STATE_SENSITIVE),
                       state.contains(spi.STATE_SHOWING) and state.contains(spi.STATE_VISIBLE))

    found = list(candidates())
    return sample(time.time_ns() // 1_000_000, *(found[0] if len(found) == 1 else ("", False, False)))


if __name__ == "__main__":
    print(json.dumps(linux(int(sys.argv[1]))))
