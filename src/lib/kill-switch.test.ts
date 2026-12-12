import { describe, expect, it, vi } from "vitest";
import { render } from "svelte/server";
import KillSwitchPanel from "./KillSwitchPanel.svelte";
import { KillSwitchControls, confirmAndroidUpdate, type KillSwitchStatus } from "./kill-switch";

const armed: KillSwitchStatus = { vpnActive: false, supported: true, enabled: true, disclosed: true, state: "armed", error: null, cause: null, externalLockdown: false };
function fixture() {
  const api = { killSwitchStatus: vi.fn().mockResolvedValue(armed), setKillSwitchPreference: vi.fn().mockResolvedValue(armed), stopProtection: vi.fn().mockResolvedValue(undefined), retryProtectedConnection: vi.fn().mockResolvedValue(undefined) };
  const change = vi.fn();
  return { api, change, controls: new KillSwitchControls(api, change) };
}
function deferred<T>() { let resolve!: (value: T) => void; const promise = new Promise<T>((done) => resolve = done); return { promise, resolve }; }

describe("local protection controls", () => {
  it("keeps the previous block visible without claiming current protection when the next read stalls", async () => {
    vi.useFakeTimers();
    try {
      const { api, controls } = fixture();
      const next = deferred<KillSwitchStatus>();
      api.killSwitchStatus.mockResolvedValueOnce({ ...armed, state: "blocked" }).mockReturnValueOnce(next.promise);
      await controls.refresh();
      const pending = controls.refresh();
      const panel = () => render(KillSwitchPanel, { props: {
        status: controls.status!, checking: controls.checking, busy: controls.busy,
        onenabled: vi.fn(), onstop: vi.fn(), onretry: vi.fn(),
      } }).body;
      expect(panel()).toContain("Интернет заблокирован для защиты IP");
      vi.advanceTimersByTime(1_000);
      const waiting = panel();
      expect(waiting).toContain("При последней проверке интернет был заблокирован");
      expect(waiting).not.toContain("Интернет заблокирован для защиты IP");
      expect(waiting).toContain("Выключить VPN и блокировку");
      next.resolve({ ...armed, enabled: false, state: "off" });
      await pending;
      expect(panel()).toContain("Защита выключена");
      expect(panel()).not.toContain("был заблокирован");
    } finally { vi.useRealTimers(); }
  });

  it.each(["armed", "off"] as const)("keeps the previous block until a fresh %s sample arrives", async state => {
    vi.useFakeTimers();
    try {
      const { api, controls } = fixture();
      const next = deferred<KillSwitchStatus>();
      const active = { ...armed, state, vpnActive: true };
      api.killSwitchStatus.mockResolvedValueOnce({ ...armed, state: "blocked", vpnActive: true })
        .mockReturnValueOnce(next.promise).mockResolvedValueOnce(active);
      await controls.refresh();
      const pending = controls.refresh();
      vi.advanceTimersByTime(1_000);
      next.resolve(active);
      await pending;
      const panel = render(KillSwitchPanel, { props: {
        status: controls.status!, checking: controls.checking, busy: controls.busy,
        onenabled: vi.fn(), onstop: vi.fn(), onretry: vi.fn(),
      } }).body;
      expect(panel).toContain("При последней проверке интернет был заблокирован");
      expect(panel).toContain("Повторить сейчас");
      expect(panel).toContain("Выключить VPN и блокировку");
      await controls.refresh();
      expect(controls.checking).toBe(false);
      expect(controls.status).toEqual(active);
    } finally { vi.useRealTimers(); }
  });

  it("retires a stalled Android read and requires a fresh positive result", async () => {
    vi.useFakeTimers();
    try {
      const { api, controls } = fixture();
      const running = { ...armed, vpnActive: true };
      api.killSwitchStatus.mockResolvedValue(running);
      await controls.refresh();
      const read = deferred<KillSwitchStatus>();
      api.killSwitchStatus.mockReturnValueOnce(read.promise);
      const pending = controls.refresh();
      vi.advanceTimersByTime(999);
      expect(controls.checking).toBe(false);
      vi.advanceTimersByTime(1);
      expect(controls.checking).toBe(true);
      read.resolve(running);
      await pending;
      expect(controls.checking).toBe(true);
      await controls.refresh();
      expect(controls.checking).toBe(false);
      expect(controls.status?.vpnActive).toBe(true);
    } finally { vi.useRealTimers(); }
  });

  it("applies a late block and ignores timers superseded by a fresh observation", async () => {
    vi.useFakeTimers();
    try {
      const { api, controls } = fixture();
      const late = deferred<KillSwitchStatus>();
      api.killSwitchStatus.mockReturnValueOnce(late.promise);
      const pending = controls.refresh();
      vi.advanceTimersByTime(1_000);
      late.resolve({ ...armed, vpnActive: true, state: "blocked" });
      await pending;
      expect(controls.checking).toBe(true);
      expect(controls.status?.state).toBe("blocked");
      api.killSwitchStatus.mockResolvedValueOnce({ ...armed, vpnActive: true, state: "blocked" });
      await controls.refresh();
      expect(controls.checking).toBe(false);
      expect(controls.status?.state).toBe("blocked");
      const retired = deferred<KillSwitchStatus>();
      api.killSwitchStatus.mockReturnValueOnce(retired.promise);
      const old = controls.refresh();
      await controls.refresh(true);
      vi.advanceTimersByTime(1_000);
      expect(controls.checking).toBe(false);
      retired.resolve({ ...armed, state: "blocked" });
      await old;
      expect(controls.status?.state).toBe("armed");
    } finally { vi.useRealTimers(); }
  });
  it("does not mutate on dismissed first disclosure", async () => {
    const { api, controls } = fixture();
    api.killSwitchStatus.mockResolvedValue({ ...armed, enabled: false, disclosed: false, state: "off" });
    await controls.refresh();
    await controls.setEnabled(true, () => false);
    expect(api.setKillSwitchPreference).not.toHaveBeenCalled();
  });
  it("never lets an old armed snapshot overwrite a completed Stop", async () => {
    const { api, controls } = fixture();
    await controls.refresh();
    const read = deferred<KillSwitchStatus>();
    api.killSwitchStatus.mockReturnValueOnce(read.promise).mockResolvedValue({ ...armed, state: "off" });
    const old = controls.refresh();
    await controls.stop();
    read.resolve(armed); await old;
    expect(controls.status?.state).toBe("off");
    expect(api.stopProtection).toHaveBeenCalledOnce();
  });
  it("discards protection reads and write readback after confirmed logout", async () => {
    const { api, controls } = fixture();
    await controls.refresh();
    const read = deferred<KillSwitchStatus>();
    const write = deferred<KillSwitchStatus>();
    api.killSwitchStatus.mockReturnValueOnce(read.promise);
    api.setKillSwitchPreference.mockReturnValueOnce(write.promise);
    const oldRead = controls.refresh();
    const oldWrite = controls.setEnabled(false, () => true);

    controls.reset();
    read.resolve(armed);
    write.resolve(armed);
    await Promise.all([oldRead, oldWrite]);

    expect(controls.status).toBeNull();
    expect(controls.busy).toBe(false);
    expect(api.killSwitchStatus).toHaveBeenCalledTimes(2);
  });

  it("keeps a forced foreground check visible through superseded reads and resets on logout", async () => {
    const { api, controls, change } = fixture();
    await controls.refresh();
    const first = deferred<KillSwitchStatus>();
    const second = deferred<KillSwitchStatus>();
    api.killSwitchStatus.mockReturnValueOnce(first.promise).mockReturnValueOnce(second.promise);
    change.mockClear();
    const old = controls.refresh(true);
    expect(controls.checking).toBe(true);
    expect(controls.busy).toBe(false);
    expect(change).toHaveBeenCalled();
    const current = controls.refresh(true);
    first.resolve(armed);
    await old;
    expect(controls.checking).toBe(true);
    second.resolve({ ...armed, state: "off", vpnActive: false });
    await current;
    expect(controls.checking).toBe(false);
    expect(controls.status?.state).toBe("off");
    const late = deferred<KillSwitchStatus>();
    api.killSwitchStatus.mockReturnValueOnce(late.promise);
    const pending = controls.refresh(true);
    controls.reset();
    expect(controls.checking).toBe(false);
    late.resolve(armed);
    await pending;
    expect(controls.status).toBeNull();
  });

  it("reports unknown on IPC loss instead of retaining armed or claiming off", async () => {
    const { api, controls } = fixture(); await controls.refresh();
    api.killSwitchStatus.mockRejectedValue(new Error("unavailable"));
    await controls.refresh();
    expect(controls.status?.state).toBe("unknown");
    expect(controls.status?.enabled).toBeNull();
  });
  it("Stop remains dispatchable during a stuck preference operation", async () => {
    const { api, controls } = fixture(); await controls.refresh();
    const write = deferred<KillSwitchStatus>(); api.setKillSwitchPreference.mockReturnValue(write.promise);
    const pending = controls.setEnabled(false, () => true);
    api.killSwitchStatus.mockResolvedValue({ ...armed, state: "off" });
    await controls.stop(); expect(api.stopProtection).toHaveBeenCalledOnce();
    write.resolve(armed); await pending;
    expect(controls.status?.state).toBe("off");
  });
  it("does not erase saved preference or retry after failed Stop", async () => {
    const { api, controls } = fixture(); await controls.refresh();
    api.stopProtection.mockRejectedValue(new Error("tunnel_stop_unconfirmed"));
    await expect(controls.stop()).rejects.toThrow("tunnel_stop_unconfirmed");
    expect(api.setKillSwitchPreference).not.toHaveBeenCalled();
    expect(api.retryProtectedConnection).not.toHaveBeenCalled();
  });
  it("rechecks the last block throughout a disable after local Stop, even across a forced read", async () => {
    const { api, controls } = fixture();
    const write = deferred<KillSwitchStatus>();
    api.killSwitchStatus.mockResolvedValue({ ...armed, state: "blocked", vpnActive: true });
    api.setKillSwitchPreference.mockReturnValue(write.promise);
    await controls.refresh();
    const pending = controls.setEnabled(false, () => true);
    await Promise.resolve();
    expect(api.stopProtection).toHaveBeenCalledOnce();
    expect(api.setKillSwitchPreference).toHaveBeenCalledOnce();
    expect(controls.checking).toBe(true);
    await controls.refresh(true);
    expect(controls.checking).toBe(true);
    const off = { ...armed, state: "off" as const, enabled: false };
    api.killSwitchStatus.mockResolvedValue(off);
    write.resolve(off);
    await pending;
    expect(controls.checking).toBe(false);
    expect(controls.status).toEqual(off);
  });
  it("confirmed blocked disable carries explicit consent; cancellation is inert", async () => {
    const { api, controls } = fixture(); api.killSwitchStatus.mockResolvedValue({ ...armed, state: "blocked" });
    await controls.refresh(); await controls.setEnabled(false, () => false);
    expect(api.setKillSwitchPreference).not.toHaveBeenCalled();
    await controls.setEnabled(false, () => true);
    expect(api.setKillSwitchPreference).toHaveBeenCalledWith(false, true);
  });
});

describe("Android update confirmation", () => {
  it("requires confirmation for active protection or an unknown state", () => {
    const confirm = vi.fn().mockReturnValue(false);
    expect(confirmAndroidUpdate(armed, false, confirm)).toBe(false);
    expect(confirmAndroidUpdate({ ...armed, state: "unknown" }, false, confirm)).toBe(false);
    expect(confirm).toHaveBeenCalledTimes(2);
  });
  it("does not warn about an absent active protection, or change desktop flow", () => {
    const confirm = vi.fn().mockReturnValue(true);
    expect(confirmAndroidUpdate({ ...armed, state: "off" }, false, confirm)).toBe(true);
    expect(confirm.mock.calls[0][0]).toContain("если подключение успеет начаться");
    expect(confirmAndroidUpdate(null, true, confirm)).toBe(true);
    expect(confirm).toHaveBeenCalledOnce();
  });
});

it("warns about a native VPN even before bootstrap has loaded", () => {
  const confirm = vi.fn().mockReturnValue(false);
  expect(confirmAndroidUpdate({ ...armed, enabled: false, state: "off", vpnActive: true }, false, confirm)).toBe(false);
  expect(confirm).toHaveBeenCalledOnce();
});

it("an old poll cannot replace a fresh transition snapshot", async () => {
  const { api, controls } = fixture();
  const read = deferred<KillSwitchStatus>();
  api.killSwitchStatus.mockReturnValueOnce(read.promise).mockResolvedValue({ ...armed, state: "off" });
  const old = controls.refresh(); await controls.refresh(true);
  read.resolve(armed); await old;
  expect(controls.status?.state).toBe("off");
});

it("blocked disable verifies local Stop before saving the preference", async () => {
  const { api, controls } = fixture();
  api.killSwitchStatus.mockResolvedValue({ ...armed, state: "blocked" });
  await controls.refresh();
  api.stopProtection.mockRejectedValueOnce(new Error("stop unconfirmed"));
  await expect(controls.setEnabled(false, () => true)).rejects.toThrow("stop unconfirmed");
  expect(api.setKillSwitchPreference).not.toHaveBeenCalled();
  await controls.setEnabled(false, () => true);
  expect(api.setKillSwitchPreference).toHaveBeenCalledOnce();
  expect(api.stopProtection.mock.invocationCallOrder.at(-1)).toBeLessThan(api.setKillSwitchPreference.mock.invocationCallOrder[0]);
});
