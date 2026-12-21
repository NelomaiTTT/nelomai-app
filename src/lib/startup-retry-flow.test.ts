import page from "../routes/+page.svelte?raw";
import ts from "typescript";
import { parse } from "svelte/compiler";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { StartupRetry } from "./startup-retry";
import { RuntimeStatusRefresher } from "./runtime-status-refresher";
import { shouldObserveConnection, beginConnectionStop, beginRuntimeStateSync, initialConnectionActionState,
  initialRuntimeStateSync, isCurrentConnectionAction } from "./connection-action";
import { clearOwnedConnectionIntentNotice } from "./connection-intent-notice";
import { commandCode, commandMessage } from "./native-client";
import { viewForAppState } from "./app-model";
import { canConfirmUpdate, updatePrompt } from "./update-presentation";
import { updateDiagnosticStage, updateRefreshDiagnosticStage, updateStatusNeedsPolling } from "./update-diagnostics";
import type { UpdateStatus } from "./app-model";
import { KillSwitchControls, confirmAndroidUpdate, unknownProtection } from "./kill-switch";

// Exercise the page's real restore/retry and lifecycle callbacks, with only the
// native boundary replaced by controlled responses.
const script = page.match(/<script lang="ts">([\s\S]*?)<\/script>/)![1];
const ast = ts.createSourceFile("page.ts", script, ts.ScriptTarget.Latest, true);
const names = ["showCommandError", "applyConnectionActionSnapshot", "readConnectionSnapshot", "readActionState", "retireConnectionObservation", "refreshAfterRuntimeSelection", "isAndroidRuntime", "restore", "retryPendingStartup", "applyBootstrap", "applyRuntimeChannelClosure",
  "selectRuntime", "restartRuntime", "logout", "finishLogout", "observeUpdateStatus", "synchronizeRuntimeState",
  "updateViewFromRuntimeState", "refreshUpdateStatus", "restartForUpdate", "readDesktopTunnelBackend", "submitLogin",
  "confirmProtectionUpdate", "refreshProtection", "resetProtection", "installUpdate"];
const functions = ast.statements.filter((node) => ts.isFunctionDeclaration(node)
  && names.includes(node.name?.text ?? "")).map((node) => node.getText(ast)).join("\n");
const derivedExpression = (name: string) => (ast.statements.filter(ts.isVariableStatement)
  .flatMap((node) => [...node.declarationList.declarations])
  .find((node) => node.name.getText(ast) === name)!.initializer as ts.CallExpression)
  .arguments[0].getText(ast);
const callbacks = new Function("context", `with (context) { ${ts.transpile(functions,
  { target: ts.ScriptTarget.ES2022 })};
  return { ${names.join(",")}, startupConnection: () => (${derivedExpression("startupConnection")}),
    panelUnavailable: () => (${derivedExpression("panelUnavailable")}) }; }`);

// Evaluate the page's real presentation while native replies are still pending.
function elementsWithClass(node: any, className: string): any[] {
  if (!node || typeof node !== "object") return [];
  const matches = node.type === "RegularElement" && node.attributes.some((attribute: any) =>
    attribute.name === "class" && attribute.value?.some((value: any) =>
      value.data?.split(" ").includes(className))) ? [node] : [];
  for (const child of Object.values(node)) {
    for (const value of Array.isArray(child) ? child : [child]) {
      matches.push(...elementsWithClass(value, className));
    }
  }
  return matches;
}

function presentationExpression(element: any) {
  const expression = element.fragment.nodes.find((node: any) => node.type === "ExpressionTag").expression;
  return new Function("context", `with (context) { return ${page.slice(expression.start, expression.end)}; }`);
}

const template = parse(page, { modern: true });
const messagePanels = elementsWithClass(template.fragment, "message-panel");
const unavailableHeading = presentationExpression(messagePanels[messagePanels.length - 1].fragment.nodes
  .find((node: any) => node.type === "RegularElement" && node.name === "h1"));
const statusElement = elementsWithClass(template.fragment, "status")[0];
const headerStatus = presentationExpression(statusElement);
const statusPhase = statusElement.attributes.find((attribute: any) => attribute.name === "data-phase")
  .value.expression;
const headerPhase = new Function("context", `with (context) { return ${page.slice(statusPhase.start, statusPhase.end)}; }`);
const response = { defaults: { layer: "tic", tic_connection_mode: "personal", route_mode: "via_tak" },
  update: { required: false }, access: { can_connect: true }, binding: {}, device: { id: "own-device" } };
const androidResponse = { ...response, device: { ...response.device, platform: "android" } };

const installedUpdate: UpdateStatus = { protocol: 2, supported: true, automatic: true,
  phase: "ready_to_restart", version: "0.4.1", notes: null, required: false, downloaded: 0,
  total: null, errorCode: null, offerId: null, promptPending: false, updateAvailable: true };

function fixture(bootstrap: () => Promise<unknown>) {
  const context: Record<string, any> = {
    pageBusy: false, savingPeer: false, peerActionError: null,
    get busy() { return this.pageBusy || this.connectionActionState.startBusy || this.connectionActionState.cancelBusy; },
    set busy(value: boolean) { this.pageBusy = value; },
    navigator: {userAgent: "Android"}, bootstrap: null, runtimeChannelClosed: false, runtimeSelectionBusy: false,
    shouldObserveConnection, supportAvailable: false, transitionText: null, snapshotStale: false,
    loggingOut: false, connectionPollMs: 1_000, connectionObservationRevision: 0, lifecycleRevision: 0,
    protectionBusy: false, protectionActionEpoch: 0, protectionActionError: null,
    protectionStopPending: false, mayHaveLocalProtection: false, transitionConfirming: false, confirmAndroidUpdate, unknownProtection,
    protection: new KillSwitchControls({
      killSwitchStatus: async () => null,
      setKillSwitchPreference: async () => { throw new Error("not used by this fixture"); },
      stopProtection: async () => {}, retryProtectedConnection: async () => {},
    }, () => {}),
    connectionActionState: initialConnectionActionState(), startupRetry: new StartupRetry(),
    runtimeStateUnavailable: false, runtimeStateSync: initialRuntimeStateSync(), beginRuntimeStateSync, initialRuntimeStateSync,
    clearOwnedConnectionIntentNotice,
    startupPending: false, restoringLogout: false, bootstrapPending: false, refreshPending: false, startupSlow: false, startupTimer: null,
    localStopPendingCleanup: false, diagnosticsStatus: null, error: null, killSwitchNotice: null, unconfirmedStop: null, view: "unavailable",
    phase: "server_unavailable", pinnedStray: null, selectedLayer: "tic", ticConnectionMode: "personal",
    routeMode: "via_tak", connection: null, connectionIntentStatus: "none", nextRetryAtUnix: null,
    connectionMetrics: null, reserveState: null, runtimeWarning: null, splitTunnelOpen: false,
    ownedConnectionIntentNotice: null, runtimeStatus: null, killSwitch: null,
    desktopActiveSlot: null, desktopTunnelBackend: null, logoutRecoveryRequired: false,
    readDesktopActiveSlot: () => null, splitTunnelRequestId: 0, splitTunnelBusy: false,
    updateUiVisible: true, updateBusy: false, updateTimer: null, lastRecordedUpdateState: null,
    canConfirmUpdate, updatePrompt, updateDiagnosticStage, updateRefreshDiagnosticStage, updateStatusNeedsPolling,
    phaseLabels: { server_unavailable: "Сервер недоступен", error: "Ошибка" },
    window: { setTimeout, clearTimeout, confirm: () => true }, commandCode, commandMessage, isCurrentConnectionAction,
    viewForAppState, loadSplitTunnel: async () => {}, refreshProbes: async () => {},
    refreshUpdateOffer: async () => {}, refreshNotifications: () => {}, refreshRuntimeStatus: async () => {},
    scheduleRuntimeStatusRefresh: () => {}, runtimeStatusRefresher: new RuntimeStatusRefresher(),
    nativeClient: { bootstrap, state: async () => ({ phase: "ready", connection: null, warning: null,
      metrics: null, reserveState: null, connectionIntentStatus: "none", nextRetryAtUnix: null,
      localStopPendingCleanup: false }),
      recordStartupStage: () => {}, runtimeSelect: async () => ({ selectedSlot: "stable", pendingSlot: "stable" }), restartRuntime: async () => {},
      logout: async () => {},
      updateStatus: vi.fn(async () => ({ ...installedUpdate, phase: "idle", version: null, updateAvailable: false })),
      restartForUpdate: vi.fn(async () => {}) },
    peers: [], selectedPeerId: "", password: "", updateStatus: null, updateRequestSequence: 0, updateAppliedSequence: 0, splitTunnelState: null,
    manualUpdatePending: null, manualUpdateResult: null, updateDialogId: null,
    splitTunnelApplications: [], splitTunnelLoaded: false, notifications: [], notificationUnreadCount: 0,
    notificationNextCursor: null, notificationHistoryExpanded: false, notificationsOpen: false,
    changelogOpen: false, clearUpdateTimer: () => {},
  };
  const page = callbacks(context);
  Object.defineProperty(context, "startupConnection", { get: page.startupConnection });
  Object.defineProperty(context, "panelUnavailable", { get: page.panelUnavailable });
  return { context, page };
}

describe("bounded bootstrap recovery", () => {
  beforeEach(() => vi.useFakeTimers());
  afterEach(() => vi.useRealTimers());

  it("uses a guarded native read to retain emergency Stop when the panel refuses bootstrap", async () => {
    const f = fixture(async () => { throw { code: "signed_out" }; });
    const blocked = { ...unknownProtection(), state: "blocked" as const, vpnActive: true };
    const read = vi.fn().mockResolvedValue(blocked);
    f.context.protection = new KillSwitchControls({
      killSwitchStatus: read,
      setKillSwitchPreference: async () => blocked,
      stopProtection: async () => {},
      retryProtectedConnection: async () => {},
    }, () => {});
    await f.context.protection.refresh();
    read.mockClear();

    await f.page.restore();
    expect(f.context.view).toBe("sign_in");
    expect(f.context.protection.status?.state).toBe("blocked");
    expect(read).toHaveBeenCalledExactlyOnceWith(true);
  });

  it("keeps installed-update Restart available on a fresh UI when admission is pending", async () => {
    const f = fixture(async () => { throw { code: "runtime_startup_pending" }; });
    f.context.nativeClient.updateStatus.mockResolvedValue(installedUpdate);
    await f.page.restore();
    expect(f.context.bootstrap).toBeNull();
    expect(f.context.view).toBe("unavailable");
    await Promise.resolve();
    expect(f.context.updateStatus?.phase).toBe("ready_to_restart");
    expect(f.context.updateDialogId).toBeNull();
    await f.page.restartForUpdate();
    expect(f.context.nativeClient.restartForUpdate).toHaveBeenCalledOnce();
    expect(f.context.updateBusy).toBe(true);
  });

  it("does not offer installation before admission when reading recovery status", async () => {
    const f = fixture(async () => { throw { code: "runtime_startup_pending" }; });
    f.context.nativeClient.updateStatus.mockResolvedValue({ ...installedUpdate,
      phase: "ready_to_install", offerId: "not-installed", promptPending: true });
    await f.page.restore();
    expect(f.context.nativeClient.updateStatus).toHaveBeenCalledOnce();
    expect(f.context.updateStatus).toBeNull();
    expect(f.context.updateDialogId).toBeNull();
    expect(f.context.updateTimer).toBeNull();
    expect(f.context.view).toBe("unavailable");
  });

  it("keeps the original preparation error when the recovery status read fails", async () => {
    const f = fixture(async () => { throw { code: "runtime_startup_pending", message: "Preparation pending" }; });
    f.context.nativeClient.updateStatus.mockRejectedValue(new Error("Status unavailable"));
    await f.page.restore();
    expect(f.context.nativeClient.updateStatus).toHaveBeenCalledOnce();
    expect(f.context.updateStatus).toBeNull();
    expect(f.context.view).toBe("unavailable");
    expect(f.context.error).toBe("Preparation pending");
    expect(f.context.busy).toBe(false);
  });

  it("clears the previous peer refusal on confirmed logout", async () => {
    const f = fixture(async () => androidResponse);
    await f.page.restore();
    f.context.peerActionError = "Previous peer refusal";
    await f.page.logout();
    expect(f.context.view).toBe("sign_in");
    expect(f.context.peerActionError).toBeNull();
  });

  it("does not restore update presentation from a recovery read overtaken by logout", async () => {
    let finish!: (status: UpdateStatus) => void;
    const f = fixture(async () => { throw { code: "runtime_startup_pending" }; });
    f.context.nativeClient.updateStatus.mockReturnValue(new Promise<UpdateStatus>((resolve) => { finish = resolve; }));
    await f.page.restore();
    expect(f.context.nativeClient.updateStatus).toHaveBeenCalledOnce();
    await f.page.logout();
    finish(installedUpdate);
    await Promise.resolve();
    expect(f.context.view).toBe("sign_in");
    expect(f.context.bootstrap).toBeNull();
    expect(f.context.updateStatus).toBeNull();
    expect(f.context.updateDialogId).toBeNull();
  });

  it("requires protection confirmation before installing an update and reports native failure", async () => {
      const f = fixture(async () => response);
      const status = { vpnActive: true, supported: true, enabled: true, disclosed: true,
        state: "armed" as const, error: null, cause: null, externalLockdown: false };
      f.context.protection = new KillSwitchControls({
        killSwitchStatus: async () => status,
        setKillSwitchPreference: async () => status,
        stopProtection: async () => {}, retryProtectedConnection: async () => {},
      }, () => {});
      const confirm = vi.fn(() => false);
      f.context.window.confirm = confirm;
      f.context.updateBusy = false;
      f.context.updateTimer = null;
      const mutate = vi.fn(async () => { throw { code: "transition_failed", message: "Transition failed" }; });
      f.context.nativeClient.confirmUpdate = mutate;
      f.context.updateDialogId = "offer-1";
      await f.page.installUpdate();
      expect(confirm).toHaveBeenCalledOnce();
      expect(mutate).not.toHaveBeenCalled();
      expect(f.context.protection.status.state).toBe("armed");
      confirm.mockReturnValue(true);
      await f.page.installUpdate();
      expect(mutate).toHaveBeenCalledOnce();
      expect(f.context.error).not.toBeNull();
      expect(f.context.runtimeSelectionBusy).toBe(false);
      expect(f.context.updateBusy).toBe(false);
  });

  it.each(["installUpdate", "restartForUpdate"])(
    "waits for Android consent before %s when protection status is missing", async (action) => {
      const { context, page } = fixture(async () => androidResponse);
      const confirm = vi.fn(() => false);
      context.window.confirm = confirm;
      context.updateDialogId = "offer-1";
      const mutate = vi.fn(async () => {});
      Object.assign(context.nativeClient, {
        confirmUpdate: mutate,
        restartForUpdate: mutate,
      });

      await page[action](true);

      expect(confirm).toHaveBeenCalledExactlyOnceWith(expect.stringContaining("статус защиты неизвестен"));
      expect(mutate).not.toHaveBeenCalled();
    },
  );

  it("uses the existing desktop update consent without reading Android protection", async () => {
    const { context, page } = fixture(async () => response);
    context.navigator.userAgent = "Macintosh";
    context.protection.refresh = vi.fn();
    context.window.confirm = vi.fn();
    context.updateDialogId = "offer-1";
    context.nativeClient.confirmUpdate = vi.fn(async () => installedUpdate);

    await page.installUpdate();
    await page.restartForUpdate();

    expect(context.protection.refresh).not.toHaveBeenCalled();
    expect(context.window.confirm).not.toHaveBeenCalled();
    expect(context.nativeClient.confirmUpdate).toHaveBeenCalledExactlyOnceWith("offer-1");
    expect(context.nativeClient.restartForUpdate).toHaveBeenCalledOnce();
  });

  it("shows the Android connection panel while bootstrap is in flight", async () => {
    let finish!: (value: unknown) => void;
    const f = fixture(() => new Promise((resolve) => { finish = resolve; }));
    const running = f.page.restore();
    expect(f.context.busy).toBe(true);
    expect(f.context.view).toBe("unavailable");
    expect(f.context.startupConnection).toBe(true);
    expect(headerStatus(f.context)).toBe("Проверяем сессию");
    expect(headerPhase(f.context)).toBe("preparing");
    finish(response);
    await running;
    expect(f.context.view).toBe("connection");
    expect(f.context.busy).toBe(false);
  });

  it("keeps the Android connection panel guarded until runtime state arrives", async () => {
    let finish!: (value: unknown) => void;
    const f = fixture(async () => androidResponse);
    f.context.nativeClient.state = () => new Promise((resolve) => { finish = resolve; });
    const running = f.page.restore();
    await Promise.resolve();
    expect(f.context.busy).toBe(true);
    expect(f.context.view).toBe("unavailable");
    expect(f.context.startupConnection).toBe(true);
    expect(headerStatus(f.context)).toBe("Проверяем сессию");
    expect(headerPhase(f.context)).toBe("preparing");
    finish({ phase: "ready", connection: null, warning: null, metrics: null,
      reserveState: null, connectionIntentStatus: "none", nextRetryAtUnix: null,
      localStopPendingCleanup: false });
    await running;
    expect(f.context.view).toBe("connection");
    expect(f.context.phase).toBe("ready");
    expect(f.context.busy).toBe(false);
  });

  for (const stage of ["bootstrap", "state"]) {
    it(`shows an actual ${stage} failure after the request settles`, async () => {
      const f = fixture(async () => response);
      f.context.nativeClient[stage] = async () => { throw { code: "temporarily_unavailable" }; };
      await f.page.restore();
      expect(f.context.busy).toBe(false);
      expect(f.context.view).toBe("unavailable");
      expect(unavailableHeading(f.context)).toBe("Сейчас сервис недоступен");
      expect(headerStatus(f.context)).toBe("Сервер недоступен");
      expect(headerPhase(f.context)).toBe("server_unavailable");
      expect(f.context.error).toBeTruthy();
    });
  }

  for (const terminalPhase of ["error", "server_unavailable"]) {
    for (const ancillary of ["refreshRuntimeStatus", "loadSplitTunnel"]) {
      it(`shows returned ${terminalPhase} while ${ancillary} is pending`, async () => {
        const f = fixture(async () => response);
        f.context.nativeClient.state = async () => ({ phase: terminalPhase, connection: null,
          warning: null, metrics: null, reserveState: null, connectionIntentStatus: "none",
          nextRetryAtUnix: null, localStopPendingCleanup: false });
        let finish!: () => void;
        f.context[ancillary] = () => new Promise<void>((resolve) => { finish = resolve; });
        const running = f.page.restore();
        await vi.advanceTimersByTimeAsync(0);
        try {
          expect(f.context.phase).toBe(terminalPhase);
          expect(f.context.view).toBe("unavailable");
          expect(f.context.busy).toBe(true);
          expect(unavailableHeading(f.context)).toBe("Сейчас сервис недоступен");
          expect(headerStatus(f.context)).toBe(terminalPhase === "error" ? "Ошибка" : "Сервер недоступен");
          expect(headerPhase(f.context)).toBe(terminalPhase);
        } finally {
          finish();
          await running;
        }
      });
    }
  }

  it("does not let a pending startup hide confirmed owner channel closure", () => {
    const f = fixture(async () => response);
    Object.assign(f.context, { startupPending: true, bootstrapPending: true, refreshPending: true, busy: true });
    f.page.applyRuntimeChannelClosure({ code: "runtime_channel_closed" });
    expect(unavailableHeading(f.context)).toBe("Сейчас сервис недоступен");
    expect(headerStatus(f.context)).toBe("Статус защиты неизвестен");
    expect(headerPhase(f.context)).toBe("error");
    expect(f.context.connectionIntentStatus).toBe("blocked_terminal");
  });

  it("shows unknown protection after owner EOF even with pending local cleanup", () => {
    const f = fixture(async () => response);
    f.context.localStopPendingCleanup = true;
    f.page.applyRuntimeChannelClosure({ code: "runtime_channel_closed" });
    expect(headerStatus(f.context)).toBe("Статус защиты неизвестен");
    expect(headerPhase(f.context)).toBe("error");
    expect(f.context.localStopPendingCleanup).toBe(true);
  });

  it("keeps initial bootstrap owner EOF out of sign-in recovery", async () => {
    const f = fixture(async () => { throw { code: "runtime_channel_closed" }; });
    await f.page.restore();
    expect(f.context.view).toBe("unavailable");
    expect(f.context.runtimeChannelClosed).toBe(true);
    expect(f.context.logoutRecoveryRequired).toBe(false);
    expect(headerStatus(f.context)).toBe("Статус защиты неизвестен");
    expect(vi.getTimerCount()).toBe(0);
  });

  it("shows unknown protection instead of account recovery when Login loses its owner", async () => {
    const f = fixture(async () => response);
    Object.assign(f.context, { login: "synthetic", deviceName: "synthetic", password: "synthetic", DEVICE_NAME_MAX_LENGTH: 80 });
    f.context.nativeClient.login = async () => { throw { code: "runtime_channel_closed" }; };
    await f.page.submitLogin({ preventDefault() {} });
    expect(f.context.view).toBe("unavailable");
    expect(f.context.runtimeChannelClosed).toBe(true);
    expect(f.context.logoutRecoveryRequired).toBe(false);
    expect(headerStatus(f.context)).toBe("Статус защиты неизвестен");
    expect(f.context.busy).toBe(false);
    expect(vi.getTimerCount()).toBe(0);
  });

  it("keeps a real rejected password on the Login screen", async () => {
    const f = fixture(async () => response);
    Object.assign(f.context, { login: "synthetic", deviceName: "synthetic", password: "synthetic", DEVICE_NAME_MAX_LENGTH: 80 });
    f.context.nativeClient.login = async () => { throw { code: "invalid_credentials" }; };
    await f.page.submitLogin({ preventDefault() {} });
    expect(f.context.view).toBe("sign_in");
    expect(f.context.runtimeChannelClosed).toBe(false);
    expect(f.context.logoutRecoveryRequired).toBe(false);
  });

  it("recovers a temporary startup failure without a second click", async () => {
    let calls = 0;
    const f = fixture(async () => { if (++calls === 1) throw { code: "temporarily_unavailable" }; return response; });
    await f.page.restore();
    await vi.advanceTimersByTimeAsync(1999);
    expect(calls).toBe(1);
    await vi.advanceTimersByTimeAsync(1);
    expect(calls).toBe(2);
    expect(f.context.view).toBe("connection");
    expect(f.context.error).toBeNull();
    expect(vi.getTimerCount()).toBe(0);
  });

  it("stops after two automatic attempts during a sustained outage", async () => {
    let calls = 0;
    const f = fixture(async () => { calls++; throw { code: "temporarily_unavailable" }; });
    await f.page.restore();
    await vi.advanceTimersByTimeAsync(60000);
    expect(calls).toBe(3);
    expect(f.context.view).toBe("unavailable");
    expect(f.context.busy).toBe(false);
    expect(vi.getTimerCount()).toBe(0);
    await f.page.restore();
    await vi.advanceTimersByTimeAsync(60000);
    expect(calls).toBe(6);
  });

  it("manual retry retires the old timer", async () => {
    let calls = 0;
    const f = fixture(async () => { if (++calls === 1) throw { code: "temporarily_unavailable" }; return response; });
    await f.page.restore();
    await f.page.restore();
    await vi.advanceTimersByTimeAsync(60000);
    expect(calls).toBe(2);
  });

  for (const code of ["signed_out", "auth_recovery_required", "access_expired", "update_required", "runtime_channel_closed"]) {
    it(`stops automatic retry on ${code}`, async () => {
      let calls = 0;
      const f = fixture(async () => { calls++; throw { code: calls === 1 ? "temporarily_unavailable" : code }; });
      await f.page.restore();
      await vi.advanceTimersByTimeAsync(60000);
      expect(calls).toBe(2);
      expect(vi.getTimerCount()).toBe(0);
    });
  }

  for (const cancellation of ["stop", "account", "logout", "runtime", "restart", "closed", "unmount"]) {
    it(`does not issue a delayed bootstrap after ${cancellation}`, async () => {
      let calls = 0;
      const f = fixture(async () => { calls++; throw { code: "temporarily_unavailable" }; });
      await f.page.restore();
      if (cancellation === "stop") f.context.connectionActionState = beginConnectionStop(f.context.connectionActionState).state;
      if (cancellation === "account") f.context.bootstrap = { device: { id: "other-device" } };
      if (cancellation === "logout") await f.page.logout();
      if (cancellation === "runtime") await f.page.selectRuntime(true);
      if (cancellation === "restart") await f.page.restartRuntime();
      if (cancellation === "closed") f.page.applyRuntimeChannelClosure({ code: "runtime_channel_closed" });
      if (cancellation === "unmount") f.context.startupRetry.dispose();
      await vi.advanceTimersByTimeAsync(60000);
      expect(calls).toBe(1);
    });
  }

  it("does not let a retired request clear a newer bootstrap's busy state", async () => {
    const pending: { finish: (value: unknown) => void; reject: (reason: unknown) => void }[] = [];
    const f = fixture(() => new Promise((finish, reject) => { pending.push({ finish, reject }); }));
    const first = f.page.restore();
    const second = f.page.restore();
    pending[0].reject({ code: "temporarily_unavailable" });
    await first;
    expect(f.context.busy).toBe(true);
    expect(unavailableHeading(f.context)).toBe("Подключаемся к панели");
    pending[1].finish(response);
    await second;
    expect(f.context.busy).toBe(false);
    expect(f.context.view).toBe("connection");
  });

  it("does not hide an authoritative state failure after bootstrap succeeds", async () => {
    const f = fixture(async () => response);
    f.context.nativeClient.state = async () => { throw { code: "signed_out" }; };
    await f.page.restore();
    expect(f.context.view).toBe("sign_in");
    expect(vi.getTimerCount()).toBe(0);
  });

  it("does not reset the retry limit when state remains temporarily unavailable", async () => {
    let calls = 0;
    const f = fixture(async () => { calls++; return response; });
    f.context.nativeClient.state = async () => { throw { code: "temporarily_unavailable" }; };
    await f.page.restore();
    await vi.advanceTimersByTimeAsync(60000);
    expect(calls).toBe(3);
    expect(vi.getTimerCount()).toBe(0);
  });

  it("does not apply a late state snapshot after runtime selection", async () => {
    let finish!: (value: unknown) => void;
    const f = fixture(async () => response);
    f.context.nativeClient.state = () => new Promise((ok) => { finish = ok; });
    const running = f.page.restore();
    await Promise.resolve();
    await f.page.selectRuntime(true);
    finish({ phase: "ready" });
    await running;
    expect(f.context.view).toBe("unavailable");
  });

  it.each(["Macintosh", "Android"])("keeps the active runtime when %s declines temporary release", async (userAgent) => {
    let calls = 0;
    const f = fixture(async () => { calls++; throw { code: "temporarily_unavailable" }; });
    f.context.navigator.userAgent = userAgent;
    f.context.window.confirm = vi.fn();
    const current = { activeSlot: "latest", selectedSlot: "latest", pendingSlot: null };
    f.context.runtimeStatus = current;
    f.context.nativeClient.runtimeSelect = vi.fn(async () => current);
    await f.page.restore();
    await f.page.selectRuntime(true);
    expect(f.context.window.confirm).not.toHaveBeenCalled();
    expect(f.context.nativeClient.runtimeSelect).toHaveBeenCalledExactlyOnceWith(true);
    expect(f.context.runtimeStatus).toEqual(current);
    await vi.advanceTimersByTimeAsync(20000);
    expect(calls).toBeGreaterThan(1);
  });

  it("leaves Android runtime restart consent to Common and preserves retry when it is declined", async () => {
    let calls = 0;
    const f = fixture(async () => { calls++; throw { code: "temporarily_unavailable" }; });
    f.context.window.confirm = vi.fn();
    f.context.nativeClient.restartRuntime = vi.fn(async () => { throw { code: "runtime_switch_recovery_required" }; });
    await f.page.restore();
    await f.page.restartRuntime();
    expect(f.context.window.confirm).not.toHaveBeenCalled();
    expect(f.context.nativeClient.restartRuntime).toHaveBeenCalledOnce();
    await vi.advanceTimersByTimeAsync(20000);
    expect(calls).toBeGreaterThan(1);
  });

  it("does not rearm or apply a late response after runtime selection", async () => {
    for (const failed of [false, true]) {
      let finish!: (value: unknown) => void;
      let reject!: (error: unknown) => void;
      let calls = 0;
      const f = fixture(() => { calls++; return new Promise((ok, fail) => { finish = ok; reject = fail; }); });
      const running = f.page.restore();
      await f.page.selectRuntime(true);
      if (failed) reject({ code: "temporarily_unavailable" }); else finish(response);
      await running;
      await vi.advanceTimersByTimeAsync(60000);
      expect(calls).toBe(1);
      expect(f.context.bootstrap).toBeNull();
    }
  });
});
