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
