import { describe, expect, it } from "vitest";

import {
  beginConnectionStart,
  connectionTransition,
  desktopStopNotice,
  visibleRuntimeWarning,
  needsProtectionReadback,
  shouldObserveConnection,
  beginConnectionStop,
  canBeginConnectionAction,
  initialConnectionActionState,
  isCurrentConnectionAction,
  prepareConnectionStartForPlatform,
  beginRuntimeStateSync,
  initialRuntimeStateSync,
} from "./connection-action";

describe("connection action coordination", () => {
  it("does not ask for another Stop after local closure or during automatic recovery", () => {
    const off = { enabled: true, state: "off" } as const;
    expect(desktopStopNotice(off, "stopping", "none", true)).toBeNull();
    expect(desktopStopNotice(off, "stopping", "none", false)).toBe("stopping");
    expect(desktopStopNotice(off, "stopping", "recovering", false)).toBeNull();
    expect(desktopStopNotice(off, "connecting", "recovering", false)).toBeNull();
    expect(desktopStopNotice(off, "connected", "none", false)).toBe("off");
    expect(desktopStopNotice({ enabled: false, state: "off" }, "connected", "none", false)).toBeNull();
    const blocked = { enabled: true, state: "blocked" } as const;
    expect(desktopStopNotice(blocked, "stopping", "recovering", false)).toBe("recovering");
    expect(desktopStopNotice(blocked, "ready", "none", true)).toBe("blocked");
    expect(desktopStopNotice({ enabled: true, state: "unknown" }, "ready", "none", true)).toBe("unknown");
  });

  it("offers a manual restart only when Start can be used after a system stop", () => {
    const stopped = "tunnel_runtime_stopped";
    expect(visibleRuntimeWarning(stopped, "stopping", "none", false)).toBeNull();
    expect(visibleRuntimeWarning(stopped, "ready", "none", true)).toBeNull();
    expect(visibleRuntimeWarning(stopped, "ready", "recovering", false)).toBeNull();
    expect(visibleRuntimeWarning(stopped, "ready", "blocked_terminal", false)).toBeNull();
    expect(visibleRuntimeWarning(stopped, "ready", "none", false)).toBe(stopped);
    expect(visibleRuntimeWarning("tunnel_status_unavailable", "connected", "none", false))
      .toBe("tunnel_status_unavailable");
  });
  it("keeps Start actionable throughout a passive state poll", () => {
    const poll = beginRuntimeStateSync(initialRuntimeStateSync(), false);
    expect(poll.started).toBe(true);
    expect(poll.state.pending).toBe(true);
    expect(poll.state.blocking).toBe(false);
    expect(canBeginConnectionAction(initialConnectionActionState(), false, false, poll.state.blocking)).toBe(true);
  });
  it("promotes an in-flight passive poll to a foreground barrier without a duplicate request", () => {
    const poll = beginRuntimeStateSync(initialRuntimeStateSync(), false);
    const foreground = beginRuntimeStateSync(poll.state, true);
    expect(foreground.started).toBe(false);
    expect(foreground.state.blocking).toBe(true);
    expect(canBeginConnectionAction(initialConnectionActionState(), false, false, foreground.state.blocking)).toBe(false);
    expect(canBeginConnectionAction(initialConnectionActionState(), false, true, foreground.state.blocking)).toBe(true);
    expect(beginRuntimeStateSync(foreground.state, false).state.blocking).toBe(true);
  });
  it("invalidates a pending poll when an action starts and finishes before its response", () => {
    const before = initialConnectionActionState();
    const poll = beginRuntimeStateSync(initialRuntimeStateSync(), false);
    expect(poll.started).toBe(true);
    const started = beginConnectionStart(before);
    const stopped = beginConnectionStop(started.state);
    expect(isCurrentConnectionAction(stopped.state, before.epoch)).toBe(false);
  });
  it("blocks stale Start during foreground reconciliation but keeps Stop available", () => {
    const state = initialConnectionActionState();
    expect(canBeginConnectionAction(state, false, false, true)).toBe(false);
    expect(canBeginConnectionAction(state, false, true, true)).toBe(true);
    expect(canBeginConnectionAction(state, false, false, false)).toBe(true);
  });
  it("allows Stop while Start is in flight but rejects a second cancellation", () => {
    const started = beginConnectionStart(initialConnectionActionState());

    expect(canBeginConnectionAction(started.state, true, true)).toBe(true);
    const stopping = beginConnectionStop(started.state);
    expect(canBeginConnectionAction(stopping.state, true, true)).toBe(false);
    expect(canBeginConnectionAction(stopping.state, true, false)).toBe(false);
  });

  it("invalidates a late Start result as soon as Stop begins", () => {
    const started = beginConnectionStart(initialConnectionActionState());
    expect(isCurrentConnectionAction(started.state, started.token)).toBe(true);

    const stopping = beginConnectionStop(started.state);

    expect(isCurrentConnectionAction(stopping.state, started.token)).toBe(false);
    expect(isCurrentConnectionAction(stopping.state, stopping.token)).toBe(true);
  });

  it("awaits Android VPN preparation before allowing start", async () => {
    const events: string[] = [];

    const current = await prepareConnectionStartForPlatform(
      "android",
      "device-1",
      async (deviceId) => { events.push(`prepare:${deviceId}`); },
      () => { events.push("current"); return true; },
    );

    expect(current).toBe(true);
    expect(events).toEqual(["prepare:device-1", "current"]);
  });

  it("rejects refused Android VPN preparation", async () => {
    const refusal = { code: "vpn_permission_denied" };
    let checkedCurrent = false;

    await expect(prepareConnectionStartForPlatform(
      "android",
      "device-1",
      async () => { throw refusal; },
      () => { checkedCurrent = true; return true; },
    )).rejects.toBe(refusal);
    expect(checkedCurrent).toBe(false);
  });

  it("does not prepare the tunnel on desktop", async () => {
    let preparations = 0;

    const current = await prepareConnectionStartForPlatform(
      "windows",
      "device-1",
      async () => { preparations += 1; },
      () => true,
    );

    expect(current).toBe(true);
    expect(preparations).toBe(0);
  });

  it("does not allow a stale start after Android preparation completes", async () => {
    let finishPreparation: (() => void) | undefined;
    let current = true;
    const preparation = prepareConnectionStartForPlatform(
      "android",
      "device-1",
      () => new Promise<void>((resolve) => { finishPreparation = resolve; }),
      () => current,
    );

    current = false;
    finishPreparation?.();

    await expect(preparation).resolves.toBe(false);
  });
});

describe("authoritative connection display", () => {
  const steady = {
    phase: "connected" as const, loggingOut: false, switching: false, stopping: false,
    stale: false, localStopPendingCleanup: false, androidProtection: null,
  };
  it("retires positive copy before the owner can release the tunnel", () => {
    expect(connectionTransition(steady)).toBeNull();
    for (const transition of ["loggingOut", "switching", "stopping", "stale"]) {
      expect(connectionTransition({ ...steady, [transition]: true })).toBeTruthy();
    }
  });
  it("does not claim Connected when desktop protection reports a lost or uncertain path", () => {
    for (const state of ["blocked", "unknown", "unavailable", "off"] as const) {
      const current = { ...steady, desktopProtection: { state, enabled: true, supported: true } };
      expect(connectionTransition(current)).toBeTruthy();
      expect(connectionTransition({ ...current, loggingOut: true })).toBe("Выходим из аккаунта");
    }
    for (const state of ["armed", "off"] as const) {
      expect(connectionTransition({ ...steady, desktopProtection: { state, enabled: state === "armed", supported: true } })).toBeNull();
    }
    // The preference may be off while native enforcement is still active.
    const unknown = { state: "unknown" as const, enabled: false, supported: true };
    expect(connectionTransition({ ...steady, desktopProtection: unknown })).toBeTruthy();
    // A failed service read sets supported=false, distinct from unsupported.
    const unreadable = { ...unknown, supported: false };
    expect(connectionTransition({ ...steady, desktopProtection: unreadable })).toBeTruthy();
    expect(connectionTransition({ ...steady, desktopProtection: { ...unreadable, state: "unavailable" } })).toBeNull();
  });
  it("shows a confirmed desktop block even when the tunnel poll is late", () => {
    const blocked = {
      ...steady, stale: true, desktopProtection: { state: "blocked" as const, enabled: true, supported: true },
    };
    expect(connectionTransition(blocked)).toBe("Интернет заблокирован");
    expect(connectionTransition({ ...blocked, desktopProtectionChecking: true })).toBe("Проверяем блокировку интернета");
    expect(connectionTransition({ ...blocked, loggingOut: true })).toBe("Выходим из аккаунта");
    expect(connectionTransition({ ...blocked, switching: true })).toBe("Переключение версии");
    expect(connectionTransition({ ...blocked, stopping: true })).toBe("Завершаем подключение");
    expect(connectionTransition({ ...blocked, desktopProtection: null })).toBe("Проверяем состояние");
  });
  it("shows a fresh Android block while the independent connection poll is pending", () => {
    const pending = { ...steady, stale: true, androidProtection: { vpnActive: true } };
    expect(connectionTransition(pending)).toBe("Проверяем состояние");
    const current = { ...pending, confirmedAndroidBlock: true };
    expect(connectionTransition(current)).toBe("Интернет заблокирован");
    expect(connectionTransition({ ...current, loggingOut: true })).toBe("Выходим из аккаунта");
    expect(connectionTransition({ ...current, stopping: true })).toBe("Завершаем подключение");
  });
  it("keeps stale VPN and Kill Switch claims hidden while a local Stop awaits cleanup", () => {
    for (const androidProtection of [null, { vpnActive: true }, { vpnActive: false }]) {
      const cleanup = { ...steady, localStopPendingCleanup: true, androidProtection };
      expect(connectionTransition(cleanup)).toBe("Туннель выключен");
      expect(connectionTransition({ ...cleanup, phase: "stopping", stopping: true })).toBe("Туннель выключен");
      expect(connectionTransition({ ...cleanup, loggingOut: true })).toBe("Выходим из аккаунта");
    }
  });
  it("does not claim security or readiness when the service disagrees", () => {
    for (const vpnActive of [false, null]) {
      expect(connectionTransition({ ...steady, androidProtection: { vpnActive } })).toBeTruthy();
    }
    for (const phase of ["ready", "measuring", "server_unavailable", "error"] as const) {
      expect(connectionTransition({ ...steady, phase, androidProtection: { vpnActive: true } })).toBeTruthy();
    }
    expect(connectionTransition({ ...steady, androidProtection: { vpnActive: true } })).toBeNull();
  });
  it("keeps polling after failed or interrupted actions without bypassing admission", () => {
    for (const phase of ["server_unavailable", "measuring", "ready"] as const) {
      expect(shouldObserveConnection("connection", phase, "none")).toBe(true);
      expect(shouldObserveConnection("unavailable", phase, "none")).toBe(false);
    }
    expect(shouldObserveConnection("sign_in", "ready", "none")).toBe(false);
    expect(shouldObserveConnection("connection", "signed_out", "none")).toBe(false);
  });
  it("rechecks active and uncertain enforcement, including a path that can become stale", () => {
    expect(needsProtectionReadback(null)).toBe(true);
    for (const state of ["off", "unknown", "unavailable", "blocked"] as const) {
      expect(needsProtectionReadback({ enabled: true, state })).toBe(true);
    }
    expect(needsProtectionReadback({ enabled: false, state: "off" })).toBe(false);
    expect(needsProtectionReadback({ enabled: true, state: "armed" })).toBe(true);
    expect(needsProtectionReadback({ enabled: false, state: "unavailable" })).toBe(false);
    expect(needsProtectionReadback({ enabled: false, state: "blocked" })).toBe(true);
  });
});
