import page from "../routes/+page.svelte?raw";
import ts from "typescript";
import { parse } from "svelte/compiler";
import { describe, expect, it, vi } from "vitest";
import { shouldObserveConnection, beginConnectionStart, beginConnectionStop, initialConnectionActionState, isCurrentConnectionAction,
  beginRuntimeStateSync, initialRuntimeStateSync, canBeginConnectionAction, finishConnectionStart, needsProtectionReadback,
  finishConnectionStop, prepareConnectionStartForPlatform, connectionTransition, desktopStopNotice } from "./connection-action";
import { clearOwnedConnectionIntentNotice, connectionIntentNoticeForPhase } from "./connection-intent-notice";
import { KillSwitchControls, unknownProtection } from "./kill-switch";
import { commandCode, commandMessage, waitForSettlement,
  START_FAILURE_DIAGNOSTICS_UI_TIMEOUT_MILLIS } from "./native-client";
import { bindingPreferenceUpdateRequest, connectionEgressMode, primaryAction,
  viewForAppState, requiresServerProbes, type Phase, type ConnectionIntentStatus } from "./app-model";
import type { SplitTunnelState } from "./split-tunnel";

// Execute the page's actual async callback with controlled native replies. No
// duplicate implementation of its application/epoch checks in the test.
const script = page.match(/<script lang="ts">([\s\S]*?)<\/script>/)![1];
const ast = ts.createSourceFile("page.ts", script, ts.ScriptTarget.Latest, true);
const callback = ast.statements.find((node) => ts.isFunctionDeclaration(node)
  && node.name?.text === "synchronizeRuntimeState")!;
const sharedFunctions = ast.statements.filter((node) => ts.isFunctionDeclaration(node)
  && ["showCommandError", "readConnectionSnapshot", "readActionState", "retireConnectionObservation", "observeCurrentConnection", "retireDesktopProtection", "applyRuntimeChannelClosure", "requireRuntimeChannelOpen", "observeUpdateStatus", "finishLogout", "readDesktopTunnelBackend", "defenderRepairStatusMessage", "changeSplitTunnelAddressRule", "isAndroidRuntime", "applyConnectionActionSnapshot",
    "updateViewFromRuntimeState", "refreshProtection", "resetProtection", "reportPeerRefusal"].includes(node.name?.text ?? ""))
  .map((node) => node.getText(ast)).join("\n");
const executable = ts.transpile(sharedFunctions + callback.getText(ast), { target: ts.ScriptTarget.ES2022 });
const derivedExpression = (name: string) => (ast.statements.flatMap((statement) => ts.isVariableStatement(statement)
  ? [...statement.declarationList.declarations] : [])
  .find((declaration) => declaration.name.getText(ast) === name)!
  .initializer as ts.CallExpression).arguments[0].getText(ast);
const showKillSwitchStop = new Function("desktopStopNotice", "killSwitch", "phase",
  "localStopPendingCleanup = false", "visibleConnectionIntent = 'none'", "connectionActionState = { cancelBusy: false }",
  `const stopNotice = ${derivedExpression("stopNotice")}; return ${derivedExpression("killSwitchNeedsStop")};`
).bind(null, desktopStopNotice);
const synchronize = new Function("context", "foreground = true", `with (context) { ${executable}; return synchronizeRuntimeState(foreground); }`);
const toggleCallback = ast.statements.find((node) => ts.isFunctionDeclaration(node)
  && node.name?.text === "toggleConnection")!;
const toggle = new Function("context", `with (context) { ${ts.transpile(sharedFunctions + toggleCallback.getText(ast),
  { target: ts.ScriptTarget.ES2022 })}; return toggleConnection(); }`);
function executePageFunction(name: string, context: unknown, ...args: unknown[]) {
  const fn = ast.statements.find((node) => ts.isFunctionDeclaration(node) && node.name?.text === name)!;
  return new Function("context", "args", `with (context) { ${ts.transpile(
    sharedFunctions + fn.getText(ast), { target: ts.ScriptTarget.ES2022 })};
    return ${name}(...args); }`)(context, args);
}

it("keeps a fresh Android block visible through a stalled app_state read but retires it at Logout", () => {
  const declarations = ast.statements.filter(node => ts.isVariableStatement(node)
    && node.declarationList.declarations.some(decl =>
      ["confirmedAndroidBlock", "transitionText"].includes(decl.name.getText(ast))));
  const checking = page.match(/<KillSwitchPanel \{status\} checking=\{([^}]+)\}/)![1];
  const read = new Function("context", `with(context) {
    const $derived = (value) => value;
    ${declarations.map(declaration => declaration.getText(ast)).join("\n")}
    return [transitionText, ${checking}];
  }`);
  const current = {
    connectionTransition, phase: "connected", view: "connection", loggingOut: false, stopInProgress: false,
    switchingRuntime: false, localStopPendingCleanup: false, runtimeChannelClosed: false, snapshotStale: true,
    protectionStatus: { state: "blocked", vpnActive: true }, protectionChecking: false,
    visibleConnectionIntent: "none", killSwitch: null, desktopProtectionChecking: false,
  };
  expect(read(current)).toEqual(["Интернет заблокирован", false]);
  expect(read({ ...current, protectionChecking: true })).toEqual(["Проверяем состояние", true]);
  expect(read({ ...current, loggingOut: true })).toEqual(["Выходим из аккаунта", true]);
});

it("offers background update preferences on Android regardless of protection status", () => {
  expect(page).toMatch(/\{#if updateStatus\?\.supported\}\s*<label class="update-preference">[\s\S]*?checked=\{updateStatus\.automatic\}\s*onchange=\{setAutomaticUpdates\}/);
});

// Evaluate the real Svelte rendering condition, not a copied UI predicate.
const template = parse(page, { modern: true });
const modalBlock = template.fragment.nodes.filter((node) => node.type === "IfBlock")
  .find((node) => node.consequent.nodes.some((child) => child.type === "Component"
    && child.name === "SplitTunnelSettings"))!;
// Svelte's Acorn nodes carry offsets omitted by the base ESTree declarations.
const modalTest = modalBlock.test as typeof modalBlock.test & { start: number; end: number };
const modalVisible = new Function("context",
  `with (context) { return ${page.slice(modalTest.start, modalTest.end)}; }`);

// Find and evaluate the actual button expression, including asynchronous phase
// changes. This catches presentation regressions that a callback-only test misses.
function findConnectButton(node: any, classes = "connect-button"): any {
  if (!node || typeof node !== "object") return null;
  if (node.type === "RegularElement" && node.name === "button" &&
      node.attributes.some((attribute: any) => attribute.name === "class" &&
        attribute.value?.some((value: any) => value.data === classes))) return node;
  for (const child of Object.values(node)) {
    for (const value of Array.isArray(child) ? child : [child]) {
      const found = findConnectButton(value, classes);
      if (found) return found;
    }
  }
  return null;
}
const connectButton = findConnectButton(template.fragment);
const buttonLabelExpression = connectButton.fragment.nodes
  .find((node: any) => node.type === "RegularElement" && node.name === "span")
  .fragment.nodes.find((node: any) => node.type === "ExpressionTag").expression;
const buttonLabel = new Function("context", `with (context) { return ${
  page.slice(buttonLabelExpression.start, buttonLabelExpression.end)}; }`);

function fixture() {
  let reply!: (value: unknown) => void;
  let reject!: (reason: unknown) => void;
  const response = new Promise((resolve, fail) => { reply = resolve; reject = fail; });
  const context = {
    pageBusy: false, savingPeer: false, retirePeerStopRead: null,
    get busy() { return this.pageBusy || this.savingPeer || this.connectionActionState.startBusy || this.connectionActionState.cancelBusy; },
    set busy(value: boolean) { this.pageBusy = value; },
    shouldObserveConnection, snapshotStale: false, loggingOut: false, transitionText: null,
    supportAvailable: false, desktopProtectionChecking: false, killSwitchMutation: null, killSwitchNotice: null, unconfirmedStop: null, killSwitchStopError: null, connectionObservationRevision: 0, lifecycleRevision: 0,
    connectionPollMs: 1_000,
    protectionBusy: false, protectionActionEpoch: 0, protectionActionError: null, protectionStopPending: false,
    mayHaveLocalProtection: false,
    protection: new KillSwitchControls({
      killSwitchStatus: async () => null,
      setKillSwitchPreference: async () => { throw new Error("not used by this fixture"); },
      stopProtection: async () => {}, retryProtectedConnection: async () => {},
    }, () => {}),
    bootstrapPending: false, restoringLogout: false, runtimeStateSync: initialRuntimeStateSync(), bootstrap: { binding: {} },
    phase: "ready", connection: null, runtimeWarning: "tunnel_runtime_stopped" as string | null,
    runtimeChannelClosed: false, runtimeSelectionBusy: false, runtimeStateUnavailable: false, startupConnection: false,
    startupRetry: { cancel: () => {}, checkpoint: () => () => true },
    splitTunnelOpen: false, splitTunnelState: null,
    splitTunnelBusy: false, splitTunnelLoaded: false, splitTunnelApplications: [], splitTunnelRequestId: 0,
    pinnedStray: null, savedStrayCheck: null, loadPeers: async () => {},
    connectionActionState: initialConnectionActionState(),
    localStopPendingCleanup: false, connectionMetrics: null, reserveState: null,
    desktopActiveSlot: null, connectionIntentStatus: "none", nextRetryAtUnix: null,
    ownedConnectionIntentNotice: null, error: null, peerActionError: null, view: "connection",
    nativeClient: { state: () => response, recordStartupStage: () => {} },
    readDesktopActiveSlot: () => null, viewForAppState: () => "connection",
    loadSplitTunnel: async () => {}, isCurrentConnectionAction, clearOwnedConnectionIntentNotice,
    beginRuntimeStateSync, initialRuntimeStateSync, commandCode, commandMessage,
  };
  const state = { phase: "connected", connection: null, warning: null, metrics: null,
    reserveState: null, connectionIntentStatus: "none", nextRetryAtUnix: null };
  return { context, reply, reject, state };
}

function logoutFixture() {
  const result = fixture();
  Object.assign(result.context, {
    bootstrap: { device: { platform: "android" }, binding: {} },
    startupRetry: { cancel: () => {}, schedule: () => {}, checkpoint: () => () => true }, startupPending: false,
    peers: [{ id: 1 }], selectedPeerId: "1", password: "test-password",
    diagnosticsStatus: null, updateStatus: null, updateRequestSequence: 0, updateAppliedSequence: 0, notifications: [],
    notificationUnreadCount: 0, notificationNextCursor: null,
    notificationHistoryExpanded: false, notificationsOpen: false, changelogOpen: false,
    clearUpdateTimer: () => {},
  });
  return result;
}

it.each(["ready", "connected", "stopping"])("keeps local measurement progress during a %s poll only while idle", async (phase) => {
  const { context, reply, state } = fixture();
  let complete!: () => void;
  Object.assign(context, {
    requiresServerProbes, probeBusy: false, availableCandidates: 0,
    selectedLayer: "tic", selectedEgressMode: "ipv4", ticConnectionMode: "dynamic",
  });
  Object.assign(context.nativeClient, {
    refreshProbes: () => new Promise(resolve => {
      complete = () => resolve({ layer: "tic", egress_mode: "ipv4", probes: [{}] });
    }),
  });
  const pending = executePageFunction("refreshProbes", context);
  expect(context.phase).toBe("measuring");
  const poll = synchronize(context, false);
  reply({ ...state, phase, warning: "split_tunnel_policy_unavailable" });
  await poll;
  expect(context.runtimeWarning).toBe("split_tunnel_policy_unavailable");
  expect(context.phase).toBe(phase === "ready" ? "measuring" : phase);
  complete();
  await pending;
  expect(context.phase).toBe(phase);
});

it("rejects older VPN and protection results on a native physical network wake", async () => {
  const { context, reply, state } = fixture();
  const armed = { ...unknownProtection(), state: "armed" as const, enabled: true, vpnActive: true };
  const stopped = { ...armed, state: "off" as const, vpnActive: false };
  const responses: ((value: typeof armed | typeof stopped) => void)[] = [];
  const protection = new KillSwitchControls({
    killSwitchStatus: () => new Promise(resolve => responses.push(resolve)),
    setKillSwitchPreference: async () => armed, stopProtection: async () => {}, retryProtectedConnection: async () => {},
  }, () => {});
  Object.assign(context, {
    protection, phase: "connected", wakeStartup: () => {},
    bootstrap: { device: { platform: "android" }, binding: {} },
  });
  const oldState = synchronize(context, false);
  const oldProtection = protection.refresh();
  let resolveState!: (value: unknown) => void;
  context.nativeClient.state = () => new Promise(resolve => { resolveState = resolve; });
  let handler!: ts.FunctionDeclaration;
  function find(node: ts.Node) {
    if (ts.isFunctionDeclaration(node) && node.name?.text === "networkRestored") handler = node;
    ts.forEachChild(node, find);
  }
  find(ast);
  new Function("context", `with (context) { ${ts.transpile(
    sharedFunctions + callback.getText(ast) + handler.getText(ast), { target: ts.ScriptTarget.ES2022 })};
    networkRestored(); }`)(context);
  reply({ ...state, metrics: { ping: 7 } });
  responses[0](armed);
  await Promise.all([oldState, oldProtection]);
  expect(context.snapshotStale).toBe(true);
  expect(context.connectionMetrics).toBeNull();
  expect(protection.checking).toBe(true);
  expect(protection.status).toBeNull();
  resolveState({ ...state, phase: "ready" });
  responses[1](stopped);
  await new Promise(resolve => setTimeout(resolve, 0));
  expect(context.phase).toBe("ready");
  expect(context.snapshotStale).toBe(false);
  expect(protection.status).toEqual(stopped);
  expect(protection.checking).toBe(false);
});

it("waits for the previous periodic Kill Switch read before polling the same desktop writer", async () => {
  const body = script.match(/stateTimer = window\.setInterval\(([\s\S]*?)\n    }, (?:1_000|connectionPollMs)\);/)![1];
  const tick = new Function("context", `with (context) { return (${body}\n})(); }`);
  const { context } = fixture();
  let release!: () => void;
  const reads: string[] = [];
  Object.assign(context, {
    phase: "connected", document: { visibilityState: "visible" }, disposed: false,
    supportAvailable: true, preferencesLoaded: true, protectionStatus: null,
    killSwitch: { enabled: true, state: "armed" }, killSwitchRead: null, nextProtectionRead: 0,
    periodicProtection: null, killSwitchRevision: 1, refreshProtection: () => {}, refreshUpdateStatus: () => {}, needsProtectionReadback,
    synchronizeRuntimeState: async () => { reads.push("state"); },
    refreshKillSwitch: () => {
      reads.push("protection");
      Object.assign(context, { killSwitchRead: 1 });
      return new Promise<void>(resolve => { release = () => {
        Object.assign(context, { killSwitchRead: null, nextProtectionRead: Infinity });
        resolve();
      }; });
    },
  });
  await tick(context);
  const next = tick(context);
  expect(reads).toEqual(["state", "protection"]);
  release();
  await next;
  expect(reads).toEqual(["state", "protection", "state"]);
});

it("polls desktop protection only after the current state read and discards a retired tick", async () => {
  const body = script.match(/stateTimer = window\.setInterval\(([\s\S]*?)\n    }, (?:1_000|connectionPollMs)\);/)![1];
  const tick = new Function("context", `with (context) { return (${body}\n})(); }`);
  for (const retire of [false, true]) {
    const { context, reply, state } = fixture();
    const reads: string[] = [];
    Object.assign(context, {
      phase: "connected", document: { visibilityState: "visible" }, disposed: false,
      supportAvailable: true, preferencesLoaded: true, protectionStatus: null,
      killSwitch: { enabled: true, state: "armed" }, killSwitchRead: null, nextProtectionRead: 0,
      periodicProtection: null, refreshProtection: () => {}, refreshUpdateStatus: () => {}, needsProtectionReadback,
      synchronizeRuntimeState: (foreground: boolean) => synchronize(context, foreground),
      refreshKillSwitch: () => reads.push("protection"),
    });
    const pending = tick(context);
    expect(context.runtimeStateSync.pending).toBe(true);
    expect(reads).toEqual([]);
    if (retire) executePageFunction("retireConnectionObservation", context);
    reply(state);
    await pending;
    expect(reads).toEqual(retire ? [] : ["protection"]);
  }
});

it.each(["ready", "measuring"])("rechecks the desktop block when a %s state poll stalls", async phase => {
  const body = script.match(/stateTimer = window\.setInterval\(([\s\S]*?)\n    }, (?:1_000|connectionPollMs)\);/)![1];
  const tick = new Function("context", `with (context) { return (${body}\n})(); }`);
  const { context, reply, state } = fixture();
  const refresh = vi.fn();
  Object.assign(context, {
    phase, probeBusy: phase === "measuring", document: { visibilityState: "visible" }, disposed: false,
    supportAvailable: true, preferencesLoaded: true, protectionStatus: null,
    killSwitch: { enabled: true, state: "blocked" }, killSwitchRead: null, nextProtectionRead: 0,
    periodicProtection: null, refreshProtection: () => {}, refreshUpdateStatus: () => {}, needsProtectionReadback,
    synchronizeRuntimeState: (foreground: boolean) => synchronize(context, foreground),
    refreshKillSwitch: refresh,
  });
  const pending = tick(context);
  expect(context.runtimeStateSync.pending).toBe(true);
  expect(refresh).not.toHaveBeenCalled();
  await tick(context);
  expect(refresh).toHaveBeenCalledOnce();
  reply({ ...state, phase });
  await pending;
});

it.each(["signed_out", "needs_peer_binding"])("rechecks an uncertain global block in %s without a focus event", async phase => {
  vi.useFakeTimers();
  try {
    const body = script.match(/stateTimer = window\.setInterval\(([\s\S]*?)\n    }, (?:1_000|connectionPollMs)\);/)![1];
    const tick = new Function("context", "with (context) { return (" + body + "\n})(); }");
    const { context } = fixture();
    const read = vi.fn().mockResolvedValueOnce({ enabled: true, state: "unknown" })
      .mockRejectedValueOnce(new Error("unavailable"))
      .mockResolvedValue({ enabled: true, state: "off" });
    Object.assign(context.nativeClient, { killSwitch: read });
    Object.assign(context, {
      phase, bootstrap: null, document: { visibilityState: "visible" }, disposed: false,
      supportAvailable: true, preferencesLoaded: true, protectionStatus: null,
      killSwitch: { enabled: true, state: "blocked" }, killSwitchRead: null, nextProtectionRead: 0,
      killSwitchBusy: false, killSwitchRevision: 0, periodicProtection: null, needsProtectionReadback,
      synchronizeRuntimeState: (foreground: boolean) => synchronize(context, foreground),
      refreshKillSwitch: () => executePageFunction("refreshKillSwitch", context),
    });
    for (const [ms, count, state] of [[0, 1, "unknown"], [2999, 1, "unknown"], [1, 2, "unknown"],
      [3000, 3, "off"], [3000, 3, "off"]] as const) {
      vi.advanceTimersByTime(ms);
      await tick(context);
      expect(read).toHaveBeenCalledTimes(count);
      expect(context).toMatchObject({ killSwitch: { state }, killSwitchRead: null });
    }
  } finally { vi.useRealTimers(); }
});

it("keeps the first rejected desktop status pending until a successful read", async () => {
  const { context } = fixture();
  Object.assign(context, { supportAvailable: true, phase: "connected", killSwitch: null,
    killSwitchRevision: 0, killSwitchRead: null, nextProtectionRead: 0, killSwitchBusy: false });
  Object.assign(context.nativeClient, { killSwitch: async () => { throw new Error("unavailable"); } });
  await executePageFunction("refreshKillSwitch", context, "confirm");
  expect(context).toMatchObject({ desktopProtectionChecking: true, killSwitchRead: null, nextProtectionRead: 0 });
  const off = { state: "off", enabled: false, disclosed: false, supported: true };
  Object.assign(context.nativeClient, { killSwitch: async () => off });
  await executePageFunction("refreshKillSwitch", context);
  expect(context).toMatchObject({ desktopProtectionChecking: false, killSwitch: off });
});

it.each([
  ["connected", "armed"], ["connected", "blocked"], ["ready", "blocked"], ["ready", "armed"],
])("expires %s protection during %s readback and rejects late confirmation", async (phase, state) => {
  vi.useFakeTimers();
  try {
    const { context } = fixture();
    const observation = { state, enabled: true, disclosed: true, supported: true };
    let reply!: (result: typeof observation) => void;
    Object.assign(context, { supportAvailable: true, phase, killSwitch: observation,
      killSwitchRevision: 0, killSwitchRead: null, nextProtectionRead: 0, killSwitchBusy: false });
    Object.assign(context.nativeClient, { killSwitch: () => new Promise(resolve => { reply = resolve; }) });
    const pending = executePageFunction("refreshKillSwitch", context);
    vi.advanceTimersByTime(999);
    expect(context.desktopProtectionChecking).toBe(false);
    vi.advanceTimersByTime(1);
    expect(context).toMatchObject({ desktopProtectionChecking: true, killSwitch: observation });
    reply(observation);
    await pending;
    expect(context).toMatchObject({ desktopProtectionChecking: true, killSwitch: observation });
    Object.assign(context.nativeClient, { killSwitch: async () => observation });
    await executePageFunction("refreshKillSwitch", context);
    expect(context).toMatchObject({ desktopProtectionChecking: false, killSwitch: observation });
  } finally { vi.useRealTimers(); }
});

it("applies a late blocked read immediately and never lets a retired timer obscure fresh data", async () => {
  vi.useFakeTimers();
  try {
    const { context } = fixture();
    const armed = { state: "armed", enabled: true, disclosed: true, supported: true };
    const blocked = { ...armed, state: "blocked" };
    const replies: ((value: unknown) => void)[] = [];
    Object.assign(context, { supportAvailable: true, phase: "connected", killSwitch: armed,
      killSwitchRevision: 0, killSwitchRead: null, nextProtectionRead: 0, killSwitchBusy: false });
    Object.assign(context.nativeClient, { killSwitch: () => new Promise(resolve => replies.push(resolve)) });
    const old = executePageFunction("refreshKillSwitch", context);
    vi.advanceTimersByTime(250);
    const current = executePageFunction("refreshKillSwitch", context);
    vi.advanceTimersByTime(750);
    expect(context.desktopProtectionChecking).toBe(false);
    vi.advanceTimersByTime(250);
    replies[1](blocked);
    await current;
    replies[0](armed);
    await old;
    expect(context).toMatchObject({ desktopProtectionChecking: true, nextProtectionRead: 0, killSwitch: blocked });
    const confirmed = executePageFunction("refreshKillSwitch", context);
    replies[2](blocked);
    await confirmed;
    expect(context).toMatchObject({ desktopProtectionChecking: false, killSwitch: blocked });
  } finally { vi.useRealTimers(); }
});

it("keeps the foreground protection check pending after a fast Connected and an older Armed", async () => {
  const { context, reply, state } = fixture();
  const armed = { state: "armed", enabled: true, disclosed: true, supported: true };
  const failed = { ...armed, state: "blocked" };
  const replies: ((value: unknown) => void)[] = [];
  Object.assign(context, {
    supportAvailable: true, killSwitch: armed, killSwitchRevision: 0, killSwitchBusy: false,
    killSwitchRead: null, nextProtectionRead: 0, phase: "connected", snapshotStale: true,
  });
  Object.assign(context.nativeClient, {
    killSwitch: () => new Promise(resolve => { replies.push(resolve); }),
  });
  const previous = executePageFunction("refreshKillSwitch", context);
  const resumed = executePageFunction("refreshKillSwitch", context, "confirm");
  const observing = synchronize(context);
  reply(state);
  await observing;
  replies[0](armed);
  await previous;
  expect(context).toMatchObject({ phase: "connected", snapshotStale: false, desktopProtectionChecking: true });
  const latest = executePageFunction("refreshKillSwitch", context);
  replies[1](armed);
  await resumed;
  expect(context.desktopProtectionChecking).toBe(true);
  replies[2](failed);
  await latest;
  expect(context).toMatchObject({ desktopProtectionChecking: false, killSwitch: failed });
});

it("retires blocked desktop status throughout Logout until a new read confirms Off", async () => {
  const { context } = logoutFixture();
  const blocked = { state: "blocked", enabled: true, disclosed: true, supported: true };
  const checking = { ...blocked, state: "unknown" };
  const off = { ...blocked, state: "off" };
  let finish!: () => void;
  let late!: (value: unknown) => void;
  let fresh!: (value: unknown) => void;
  let readback!: Promise<void>;
  let reads = 0;
  Object.assign(context, {
    bootstrap: { device: { platform: "windows" }, binding: {} },
    supportAvailable: true, killSwitch: blocked, killSwitchRevision: 0, killSwitchBusy: false,
    killSwitchRead: null, nextProtectionRead: 0, killSwitchDialog: null, killSwitchStopError: null,
    refreshKillSwitch: () => (readback = executePageFunction("refreshKillSwitch", context)),
  });
  Object.assign(context.nativeClient, {
    logout: () => new Promise<void>(resolve => { finish = resolve; }),
    killSwitch: () => new Promise(resolve => {
      if (++reads === 1) late = resolve;
      else fresh = resolve;
    }),
  });
  const pending = executePageFunction("refreshKillSwitch", context);
  const leaving = executePageFunction("logout", context);
  late(blocked);
  await pending;
  expect(context).toMatchObject({ killSwitch: checking, loggingOut: true });
  await executePageFunction("refreshKillSwitch", context);
  expect(reads).toBe(1);
  finish();
  await leaving;
  expect(context).toMatchObject({ killSwitch: checking, view: "sign_in" });
  expect(showKillSwitchStop(checking, context.phase)).toBe(true);
  expect(reads).toBe(2);
  fresh(off);
  await readback;
  expect(context).toMatchObject({ killSwitch: off, killSwitchRead: null });
  expect(showKillSwitchStop(off, context.phase)).toBe(false);
});

it("retains the Kill Switch control during an unreadable status and applies the latest observation", async () => {
  const { context } = fixture();
  const armed = { state: "armed", enabled: true, disclosed: true, supported: true };
  const failed = { ...armed, state: "unknown", enabled: false, supported: false };
  Object.assign(context, { killSwitch: armed, killSwitchRevision: 0, killSwitchBusy: false,
    killSwitchRead: null, nextProtectionRead: 0 });
  let complete!: (value: unknown) => void;
  const delayed = new Promise(resolve => { complete = resolve; });
  Object.assign(context.nativeClient, { killSwitch: () => delayed });
  const first = executePageFunction("refreshKillSwitch", context);
  Object.assign(context.nativeClient, { killSwitch: async () => failed });
  await executePageFunction("refreshKillSwitch", context);
  expect(context).toMatchObject({ killSwitch: failed, killSwitchRead: null });
  const condition = page.match(/\{#if (killSwitch && [^}]+)\}\s*<label class="update-preference"/)![1];
  expect(new Function("killSwitch", "return " + condition)(failed)).toBe(true);
  complete(armed);
  await first;
  expect(context).toMatchObject({ killSwitch: failed });
  Object.assign(context.nativeClient, { killSwitch: async () => armed });
  await executePageFunction("refreshKillSwitch", context);
  expect(context).toMatchObject({ killSwitch: armed });
});

describe("confirmed Kill Switch disable", () => {
  const durabilityWarning = {
    code: "killswitch_preference_not_durable",
    message: "Настройка Kill Switch применена. Сохранение после перезагрузки не подтверждено",
  };

  function disableFixture() {
    const result = fixture();
    const { context } = result;
    const activeConnection = { layer: "stray", lease_id: "active" };
    const observations: Promise<void>[] = [];
    Object.assign(context, {
      phase: "connected", connection: activeConnection,
      killSwitchBusy: false, killSwitchRevision: 0, killSwitch: { enabled: true },
      refreshKillSwitch: async () => {},
      refreshProtectionConnection: (epoch: number) => {
        observations.push(executePageFunction("refreshProtectionConnection", context, epoch));
      },
    });
    return { ...result, activeConnection, observations };
  }

  it.each(["blocked", "armed"])("retires the %s status through disable and its readback", async (status) => {
    const { context, observations, reply, state } = disableFixture();
    const previous = { state: status, enabled: true, disclosed: true, supported: true };
    const off = { ...previous, enabled: false, state: "off" };
    let apply!: (result: typeof off) => void;
    let read!: (result: typeof off) => void;
    Object.assign(context, { killSwitch: previous, killSwitchRead: null, nextProtectionRead: 0,
      refreshKillSwitch: () => observations.push(executePageFunction("refreshKillSwitch", context)) });
    Object.assign(context.nativeClient, {
      setKillSwitch: () => new Promise(resolve => { apply = resolve; }),
      killSwitch: () => new Promise(resolve => { read = resolve; }),
    });
    const pending = executePageFunction("applyKillSwitch", context, false, true);
    expect(context).toMatchObject({ desktopProtectionChecking: true, killSwitch: previous });
    if (status === "blocked") expect(showKillSwitchStop(previous, "ready")).toBe(true);
    apply(off);
    await pending;
    expect(context).toMatchObject({ desktopProtectionChecking: true, killSwitchMutation: null });
    reply({ ...state, phase: "ready" });
    read(off);
    await Promise.all(observations);
    expect(context).toMatchObject({ desktopProtectionChecking: false, killSwitch: off, phase: "ready" });
  });

  it.each([[false, false], [false, true], [true, false], [true, true]])(
    "retires only its own Kill Switch error (priority Stop %s, other error %s)", async (stop, other) => {
    const { context } = disableFixture();
    Object.assign(context.nativeClient, {
      setKillSwitch: async () => { throw { code: "tunnel_service_unavailable" }; },
    });
    await executePageFunction("applyKillSwitch", context, true, false);
    expect(context.error).toBeTruthy();
    if (stop) {
      const notice = context.error;
      Object.assign(context, {
        bootstrap: null, supportAvailable: true, killSwitchNeedsStop: true, killSwitchDialog: null, killSwitchRead: null,
        killSwitchStopError: null, canBeginConnectionAction, beginConnectionStop, finishConnectionStop,
        refreshProtection: () => {}, refreshProtectionConnection: () => {},
      });
      let stops = 0;
      Object.assign(context.nativeClient, { stop: async () => { stops++; return null; } });
      await executePageFunction("toggleConnection", context, true);
      expect(stops).toBe(1);
      expect(context.error).toBe(notice);
    }
    Object.assign(context.nativeClient, {
      setKillSwitch: async () => {
        if (other) Object.assign(context, { error: "another operation failed" });
        return { enabled: true, disclosed: true, state: "enforced", supported: true };
      },
    });
    await executePageFunction("applyKillSwitch", context, true, false);
    expect(context.error).toBe(other ? "another operation failed" : null);
  });

  it.each([null, durabilityWarning])("reads the stopped connection with result %j", async (warning) => {
    const { context, observations, reply, state } = disableFixture();
    Object.assign(context.nativeClient, {
      setKillSwitch: async () => {
        if (warning) throw warning;
        return { enabled: false };
      },
    });

    await executePageFunction("applyKillSwitch", context, false, true);
    reply({ ...state, phase: "ready" });
    await Promise.all(observations);

    expect(context.phase).toBe("ready");
    expect(context.connection).toBeNull();
    expect(context.killSwitchMutation).toBeNull();
    expect(context.error).toBe(warning?.message ?? null);
  });

  it("discards a disable observation superseded by a new connection action", async () => {
    const { context, activeConnection, observations, reply, state } = disableFixture();
    Object.assign(context.nativeClient, {
      setKillSwitch: async () => { throw durabilityWarning; },
    });

    await executePageFunction("applyKillSwitch", context, false, true);
    expect(observations).toHaveLength(1);
    context.connectionActionState = beginConnectionStart(context.connectionActionState).state;
    context.phase = "connecting";
    reply({ ...state, phase: "ready" });
    await Promise.all(observations);

    expect(context.phase).toBe("connecting");
    expect(context.connection).toBe(activeConnection);
  });

  it("observes the Stop after a live disable could not restore protection", async () => {
    const { context, observations, reply, state } = disableFixture();
    const restorationError = {
      code: "desktop_killswitch_restore_unconfirmed",
      message: "Не удалось восстановить Kill Switch",
    };
    Object.assign(context.nativeClient, {
      setKillSwitch: async () => { throw restorationError; },
    });

    await executePageFunction("applyKillSwitch", context, false, false);
    expect(observations).toHaveLength(1);
    reply({ ...state, phase: "ready" });
    await Promise.all(observations);

    expect(context.phase).toBe("ready");
    expect(context.connection).toBeNull();
    expect(context.error).toBe(restorationError.message);
  });

  it.each(["connected", "stopping"])("keeps Stop available when the enabled guard is off in %s", (phase) => {
    expect(showKillSwitchStop({ enabled: true, state: "off" }, phase)).toBe(true);
    expect(showKillSwitchStop({ enabled: true, state: "off" }, phase, true)).toBe(false);
    expect(showKillSwitchStop({ enabled: true, state: "off" }, phase, false, "none", { cancelBusy: true })).toBe(false);
    expect(showKillSwitchStop({ enabled: false, state: "off" }, phase)).toBe(false);
    expect(showKillSwitchStop({ enabled: true, state: "off" }, "ready")).toBe(false);
  });
});

describe("split-tunnel address rule changes", () => {
  const emptyRules: SplitTunnelState = {
    available: true, enabled: true, mode: "exclude_selected", excludeLocalNetworks: true,
    mandatoryExcludedPackages: [], suggestedNameFragments: [], selectedPackages: [],
    addressRules: [], warning: null,
    capabilities: {
      platform: "macos", androidApiLevel: null, addressSplitTunnel: true, applicationSplitTunnel: false,
    },
  };
  const withRule: SplitTunnelState = {
    ...emptyRules,
    addressRules: [{ id: 42, scope: "this_device", kind: "domain", value: "example.test" }],
    warning: "split_tunnel_policy_deferred",
  };
  for (const [name, args, before, saved] of [
    ["addSplitTunnelAddressRule", ["example.test", "this_device"], emptyRules, withRule],
    ["removeSplitTunnelAddressRule", [42, "this_device"], withRule, emptyRules],
  ] as const) {
    for (const issue of [
      null,
      { code: "split_tunnel_domain_resolution_unavailable", message: "Не удалось определить адрес домена." },
      { code: "split_tunnel_refresh_unconfirmed", message: "Служба не подтвердила новые правила." },
      { code: "split_tunnel_apply_deferred", message: "Правила применятся позднее." },
    ]) {
      it(`shows the saved list for ${name} with ${issue?.code ?? "successful apply"} in one request`, async () => {
        const { context } = fixture();
        Object.assign(context, { splitTunnelState: before });
        const requests: string[] = [];
        Object.assign(context.nativeClient, {
          [name]: async () => {
            requests.push(name);
            return { state: saved, applyIssue: issue };
          },
          splitTunnelState: async () => { requests.push("read"); return before; },
          refreshSplitTunnel: async () => { requests.push("refresh"); return before; },
        });

        await expect(executePageFunction(name, context, ...args)).resolves.toEqual({
          pendingMessage: issue ? `Изменение сохранено. ${issue.message}` : null,
        });
        expect(context.splitTunnelState).toEqual(saved);
        expect(context.runtimeWarning).toBe(saved.warning);
        expect(context.splitTunnelBusy).toBe(false);
        expect(requests).toEqual([name]);
      });
    }
  }

  it("uses the full policy from an address edit when other settings changed on the panel", async () => {
    const { context } = fixture();
    const saved = {
      ...withRule,
      enabled: false,
      mode: "include_selected",
      excludeLocalNetworks: false,
      selectedPackages: ["com.example.browser"],
    };
    Object.assign(context, { splitTunnelState: emptyRules });
    Object.assign(context.nativeClient, {
      addSplitTunnelAddressRule: async () => ({ state: saved, applyIssue: null }),
    });

    await executePageFunction("addSplitTunnelAddressRule", context, "example.test", "this_device");

    expect(context.splitTunnelState).toEqual(saved);
    expect(context.runtimeWarning).toBe(saved.warning);
  });

  for (const code of ["split_tunnel_address_rule_invalid", "signed_out", "storage_unavailable",
    "temporarily_unavailable", "split_tunnel_apply_deferred"]) {
    it(`preserves the list when the mutation rejects with ${code}`, async () => {
      const { context } = fixture();
      const failure = { code };
      Object.assign(context, { splitTunnelState: emptyRules });
      let reads = 0;
      Object.assign(context.nativeClient, {
        addSplitTunnelAddressRule: async () => { throw failure; },
        splitTunnelState: async () => { reads++; return withRule; },
      });

      await expect(executePageFunction("addSplitTunnelAddressRule", context, "invalid", "this_device"))
        .rejects.toBe(failure);
      expect(context.splitTunnelState).toEqual(emptyRules);
      expect(context.splitTunnelBusy).toBe(false);
      expect(reads).toBe(0);
    });
  }

  for (const supersededBy of ["account", "action", "closure"] as const) {
    it(`discards an address mutation superseded by ${supersededBy}`, async () => {
      const { context } = fixture();
      let finish!: () => void;
      Object.assign(context, { splitTunnelState: emptyRules });
      Object.assign(context.nativeClient, {
        addSplitTunnelAddressRule: () => new Promise((resolve) => {
          finish = () => resolve({ state: withRule, applyIssue: null });
        }),
      });
      const result = executePageFunction("addSplitTunnelAddressRule", context, "example.test", "this_device");
      if (supersededBy === "account") {
        context.bootstrap = { binding: {} };
      } else if (supersededBy === "action") {
        context.connectionActionState = beginConnectionStop(context.connectionActionState).state;
      } else {
        executePageFunction("applyRuntimeChannelClosure", context, { code: "runtime_channel_closed" });
      }
      finish();

      await expect(result).resolves.toBeNull();
      expect(context.splitTunnelState).toEqual(emptyRules);
      expect(context.splitTunnelBusy).toBe(false);
      expect(context.runtimeWarning).toBe(supersededBy === "closure" ? "runtime_channel_closed" : "tunnel_runtime_stopped");
    });
  }

  it("discards another account's pending status read and keeps its successor busy", async () => {
    const { context } = fixture();
    let finish!: () => void;
    let enter!: () => void;
    const reading = new Promise<void>((resolve) => { enter = resolve; });
    Object.assign(context.nativeClient, {
      splitTunnelInstalledApplications: async () => [],
      splitTunnelState: () => new Promise((resolve) => {
        finish = () => resolve(withRule);
        enter();
      }),
    });
    const pending = executePageFunction("loadSplitTunnel", context, false);
    await reading;
    context.bootstrap = { binding: {} };
    context.splitTunnelRequestId++;
    context.splitTunnelBusy = true;
    finish();
    await pending;
    expect(context.splitTunnelState).toBeNull();
    expect(context.splitTunnelLoaded).toBe(false);
    expect(context.splitTunnelBusy).toBe(true);
  });

  it("closes the split-tunnel overlay when the mutation discovers owner EOF", async () => {
    const { context } = fixture();
    const closure = { code: "runtime_channel_closed" };
    Object.assign(context, { splitTunnelOpen: true, splitTunnelState: emptyRules });
    Object.assign(context.nativeClient, {
      addSplitTunnelAddressRule: async () => { throw closure; },
    });

    await expect(executePageFunction("addSplitTunnelAddressRule", context, "example.test", "this_device"))
      .rejects.toBe(closure);
    expect(context.runtimeChannelClosed).toBe(true);
    expect(context.splitTunnelOpen).toBe(false);
    expect(context.splitTunnelBusy).toBe(false);
  });
});

// Execute the registered listener itself, including its authoritative poll.
let listener: ts.Node | undefined;
function visit(node: ts.Node) {
  if (ts.isCallExpression(node) && ts.isIdentifier(node.expression)
    && node.expression.text === "listen" && ts.isStringLiteral(node.arguments[0])
    && node.arguments[0].text === "native-connection-changed") listener = node.arguments[1];
  ts.forEachChild(node, visit);
}
visit(ast);
const notify = new Function("context", "event", `with (context) {
  ${ts.transpile(sharedFunctions + "\nconst handler = " + listener!.getText(ast), { target: ts.ScriptTarget.ES2022 })};
  return handler(event);
}`);

describe("retired Start cancellation", () => {
  function startFixture() {
    const { context, state } = fixture();
    const current = { ...state, connection: { leaseId: "own-lease" }, reserveState: "ready" };
    Object.assign(context, {
      bootstrap: { device: { id: "own-device", platform: "android" }, binding: {} },
      connectionAction: "start", runtimeStatus: null, splitTunnelBlocksStart: false,
      runtimeStartBlocked: () => false, selectedLayer: "stray", ticConnectionMode: "dynamic",
      routeMode: "standalone", selectedEgressMode: "ipv4", antivirusStartFailure: false,
      canBeginConnectionAction, beginConnectionStart, beginConnectionStop,
      finishConnectionStart, finishConnectionStop, prepareConnectionStartForPlatform,
      pendingBindingPreferenceRequest: () => null,
      waitForSettlement, START_FAILURE_DIAGNOSTICS_UI_TIMEOUT_MILLIS,
    });
    Object.assign(context.nativeClient, {
      prepareTunnel: async () => {}, state: async () => current,
      start: async () => { throw { code: "connection_intent_cancelled" }; },
      queueStartFailureDiagnostics: async () => {},
    });
    return { context, current };
  }

  it.each(["off", "blocked", "unknown", "start", "newer", "late"])(
    "clears a tray Stop warning only on a fresh Off after a successful Stop (%s)", async outcome => {
      const { context } = startFixture();
      const failure = { code: "desktop_killswitch_stop_unconfirmed",
        message: "Не удалось подтвердить отключение VPN и блокировки" };
      const reads: Promise<unknown>[] = [];
      let reply!: (value: unknown) => void;
      Object.assign(context, {
        supportAvailable: true, preferencesLoaded: true, killSwitchBusy: false, killSwitchRevision: 0,
        killSwitch: { enabled: true }, synchronizeRuntimeState: async () => {},
        refreshKillSwitch: (why: string) => reads.push(executePageFunction("refreshKillSwitch", context, why)),
      });
      Object.assign(context.nativeClient, {
        killSwitch: () => new Promise(resolve => { reply = resolve; }),
      });
      notify(context, { payload: { action: "stop", error: failure } });
      expect(context.error).toBe(failure.message);
      if (outcome === "late") context.connectionActionState.cancelBusy = true;
      else {
        reply({ enabled: true, supported: true, state: "blocked" });
        await reads[0];
      }
      notify(context, { payload: { action: outcome === "start" ? "start" : "stop", error: null } });
      if (outcome === "newer") executePageFunction("showCommandError", context, failure, "stop");
      reply({ enabled: true, supported: true, state: outcome === "blocked" || outcome === "unknown" ? outcome : "off" });
      await reads.at(-1);
      expect(context.error).toBe(outcome === "off" ? null : failure.message);
      if (outcome === "late") {
        context.connectionActionState.cancelBusy = false;
        const fresh = executePageFunction("refreshKillSwitch", context);
        reply({ enabled: true, supported: true, state: "off" });
        await fresh;
        expect(context.error).toBeNull();
      }
    });

  it.each([["banner", "tray"], ["banner", "banner"], ["settings", "tray"], ["settings", "banner"]])(
    "clears a failed %s Stop after a confirmed %s retry", async (source, via) => {
      const { context } = startFixture();
      const failure = { code: "desktop_killswitch_stop_unconfirmed",
        message: "Не удалось подтвердить отключение VPN и блокировки" };
      const reads: Promise<unknown>[] = [];
      let state = "blocked";
      Object.assign(context, {
        supportAvailable: true, preferencesLoaded: true, phase: "connected",
        killSwitchBusy: false, killSwitchRevision: 0, killSwitch: { enabled: true },
        killSwitchRead: null, nextProtectionRead: 0, killSwitchDialog: null, killSwitchNeedsStop: true,
        refreshKillSwitch: (why: string) => reads.push(executePageFunction("refreshKillSwitch", context, why)),
        refreshProtectionConnection: async () => {}, synchronizeRuntimeState: async () => {},
      });
      let firstStop = true;
      Object.assign(context.nativeClient, {
        setKillSwitch: async () => { throw failure; },
        stop: async () => {
          if (source === "banner" && firstStop) {
            firstStop = false;
            throw failure;
          }
          return null;
        },
        killSwitch: async () => ({ enabled: true, supported: true, state }),
      });
      if (source === "settings") await executePageFunction("applyKillSwitch", context, true, true);
      else await executePageFunction("toggleConnection", context, true);
      await Promise.all(reads);
      if (source === "banner") expect(context.killSwitchStopError).toBeTruthy();
      else expect(context.error).toBe(failure.message);
      if (via === "tray") notify(context, { payload: { action: "stop", error: null } });
      else await executePageFunction("toggleConnection", context, true);
      await Promise.all(reads);
      if (source === "banner") expect(context.killSwitchStopError).toBeTruthy();
      else expect(context.error).toBe(failure.message);
      state = "off";
      await executePageFunction("refreshKillSwitch", context);
      expect(context.error).toBeNull();
      expect(context.killSwitchNotice).toBeNull();
      expect(context.killSwitchStopError).toBeNull();
    });

  it.each(["stopped", "healthy", "newer", "unknown"])(
    "ties a confirmed Kill Switch disable to the actual Stop receipt (%s)", async outcome => {
      const { context } = startFixture();
      const failure = { code: "desktop_killswitch_stop_unconfirmed",
        message: "Не удалось подтвердить отключение VPN и блокировки" };
      const reads: Promise<unknown>[] = [];
      let state = "blocked";
      Object.assign(context, {
        supportAvailable: true, preferencesLoaded: true, killSwitchBusy: false, killSwitchRevision: 0,
        killSwitch: { enabled: true }, synchronizeRuntimeState: async () => {},
        refreshProtectionConnection: async () => {},
        refreshKillSwitch: (why: string) => reads.push(executePageFunction("refreshKillSwitch", context, why)),
      });
      Object.assign(context.nativeClient, {
        setKillSwitch: async () => {
          if (outcome === "newer") notify(context, { payload: { action: "stop", error: failure } });
          state = outcome === "unknown" ? "unknown" : "off";
          return { enabled: false, supported: true, state, stopConfirmed: outcome !== "healthy" };
        },
        killSwitch: async () => ({ enabled: state === "blocked", supported: true, state }),
      });
      notify(context, { payload: { action: "stop", error: failure } });
      await Promise.all(reads);
      expect(context.error).toBe(failure.message);
      await executePageFunction("applyKillSwitch", context, false, true);
      await Promise.all(reads);
      expect(context.error).toBe(outcome === "stopped" ? null : failure.message);
    });

  it.each(["desktop_killswitch_unconfirmed", "tunnel_service_unavailable"])(
    "distinguishes a failed disable from the later tray Stop (%s)", async code => {
      const { context } = startFixture();
      const reads: Promise<unknown>[] = [];
      let state = "blocked";
      Object.assign(context, {
        supportAvailable: true, preferencesLoaded: true, killSwitchBusy: false, killSwitchRevision: 0,
        killSwitch: { enabled: true }, synchronizeRuntimeState: async () => {},
        refreshProtectionConnection: async () => {},
        refreshKillSwitch: (why: string) => reads.push(executePageFunction("refreshKillSwitch", context, why)),
      });
      Object.assign(context.nativeClient, {
        setKillSwitch: async () => { throw { code, message: "Не удалось подтвердить состояние Kill Switch" }; },
        killSwitch: async () => ({ enabled: true, supported: true, state }),
      });
      await executePageFunction("applyKillSwitch", context, false, true);
      await Promise.all(reads);
      state = "off";
      notify(context, { payload: { action: "stop", error: null } });
      await Promise.all(reads);
      expect(context.error).toContain("отключение Kill Switch в настройках");
    });

  it("retains a later tray Stop error with the same text after a successful Kill Switch retry", async () => {
    const { context } = startFixture();
    const failure = { code: "desktop_killswitch_stop_unconfirmed",
      message: "Не удалось подтвердить отключение VPN и блокировки" };
    Object.assign(context, {
      killSwitchBusy: false, killSwitchRevision: 0, killSwitch: { enabled: true },
      refreshKillSwitch: async () => {}, refreshProtectionConnection: async () => {},
      synchronizeRuntimeState: async () => {},
    });
    Object.assign(context.nativeClient, { setKillSwitch: async () => { throw failure; } });
    await executePageFunction("applyKillSwitch", context, true, true);
    expect(context.error).toBe(failure.message);
    notify(context, { payload: { action: "stop", error: failure } });
    Object.assign(context.nativeClient, {
      setKillSwitch: async () => ({ enabled: true, disclosed: true, state: "enforced", supported: true }),
    });
    await executePageFunction("applyKillSwitch", context, true, true);
    expect(context.error).toBe(failure.message);
  });

  it.each(["connected", "connecting"])("does not show cancellation over %s recovery", async (phase) => {
    const { context, current } = startFixture();
    current.phase = phase;
    await toggle(context);
    expect(context.phase).toBe(phase);
    expect(context.error).toBeNull();
    expect(context.busy).toBe(false);
  });

  it("retires the unavailable Stop observation when a new Start begins", async () => {
    const { context, current } = startFixture();
    context.phase = "server_unavailable";
    context.runtimeStateUnavailable = true;
    Object.assign(context.nativeClient, {
      start: async () => ({ status: "connected", connection: current.connection }),
    });
    await toggle(context);
    expect(context.phase).toBe("connected");

    current.phase = "connecting";
    await synchronize(context, false);

    expect(context.phase).toBe("connecting");
    expect(context.runtimeStateUnavailable).toBe(false);
  });

  it.each(["invalid_access_token", "preferences_unavailable"])(
    "preserves a newer %s error while the old Start reply was pending", async (code) => {
      const { context } = startFixture();
      let fail!: (reason: unknown) => void;
      let entered!: () => void;
      const started = new Promise<void>(resolve => { entered = resolve; });
      Object.assign(context.nativeClient, { start: () => {
        entered(); return new Promise((_, reject) => { fail = reject; });
      } });
      const pending = toggle(context);
      await started;
      const notice = commandMessage({ code }, "preferences");
      context.error = notice as any;
      fail({ code: "connection_intent_cancelled" });
      await pending;
      expect(context.error).toBe(notice);
      expect(context.phase).toBe("connected");
    },
  );

  it("discards an old Start rejection after a newer Stop", async () => {
    const { context } = startFixture();
    let fail!: (reason: unknown) => void;
    let entered!: () => void;
    const started = new Promise<void>(resolve => { entered = resolve; });
    Object.assign(context.nativeClient, { start: () => {
      entered(); return new Promise((_, reject) => { fail = reject; });
    } });
    const pending = toggle(context);
    await started;
    context.connectionActionState = beginConnectionStop(context.connectionActionState).state;
    context.phase = "stopping";
    context.error = "Current Stop error" as any;
    fail({ code: "connection_intent_cancelled" });
    await pending;
    expect(context.phase).toBe("stopping");
    expect(context.error).toBe("Current Stop error");
  });

  it.each(["connected", "recovering"])("reconciles an accepted %s Start after a transient state read failure", async (status) => {
    const { context, current } = startFixture();
    let starts = 0;
    let reads = 0;
    Object.assign(context.nativeClient, {
      start: async () => { starts++; return { status, connection: current.connection }; },
      state: async () => {
        if (++reads === 1) throw { code: "temporarily_unavailable" };
        return current;
      },
    });
    await toggle(context);
    expect(starts).toBe(1);
    expect(reads).toBe(2);
    expect(context.phase).toBe("connected");
    expect(context.snapshotStale).toBe(false);
    expect(context.error).toBeNull();
  });

  it("keeps Windows Start unconfirmed until the first native readback", async () => {
    const { context, current } = startFixture();
    Object.assign(context, { supportAvailable: true,
      bootstrap: { device: { id: "own-device", platform: "windows" }, binding: {} } });
    let finish!: (value: unknown) => void;
    let entered!: () => void;
    const reading = new Promise<void>(resolve => { entered = resolve; });
    Object.assign(context.nativeClient, {
      start: async () => ({ status: "connected", connection: current.connection }),
      state: () => new Promise(resolve => { finish = resolve; entered(); }),
    });
    const pending = toggle(context);
    await reading;
    const stale = context.snapshotStale;
    finish({ ...current, connectionCheckPending: true });
    await pending;
    expect(stale).toBe(true);
    expect(context.snapshotStale).toBe(true);
    context.nativeClient.state = async () => current;
    await synchronize(context, false);
    expect(context.snapshotStale).toBe(false);
  });

  it("expires a desktop Start readback even while the periodic state poll is suppressed", async () => {
    vi.useFakeTimers();
    try {
      const { context, current } = startFixture();
      Object.assign(context, { supportAvailable: true,
        bootstrap: { device: { id: "own-device", platform: "windows" }, binding: {} } });
      let finish!: (value: unknown) => void;
      Object.assign(context.nativeClient, {
        start: async () => ({ status: "connected", connection: current.connection }),
        state: () => new Promise(resolve => { finish = resolve; }),
      });
      const pending = toggle(context);
      await vi.advanceTimersByTimeAsync(1_000);
      expect(context.phase).toBe("connected");
      expect(context.snapshotStale).toBe(true);
      expect(canBeginConnectionAction(context.connectionActionState, context.busy, true, true)).toBe(true);
      finish(current);
      await pending;
      expect(context.snapshotStale).toBe(true);
      context.nativeClient.state = async () => current;
      await synchronize(context, false);
      expect(context.snapshotStale).toBe(false);
    } finally { vi.useRealTimers(); }
  });

  it("still presents a genuine failure of the current Start", async () => {
    const { context, current } = startFixture();
    current.phase = "error";
    Object.assign(context.nativeClient, { start: async () => { throw { code: "tunnel_handshake_timeout" }; } });
    await toggle(context);
    expect(context.phase).toBe("error");
    expect(context.error).toBe(commandMessage({ code: "tunnel_handshake_timeout" }, "start"));
  });

  it.each([
    ["start", "connection_intent_cancelled", "Current settings error"],
    ["start", "tunnel_failed", null],
    ["stop", "connection_intent_cancelled", null],
  ] as const)("keeps cancellation filtering scoped to a Start event: %s/%s", async (action, code, preserved) => {
    const { context } = startFixture();
    context.phase = "connected";
    context.error = "Current settings error" as any;
    let pending!: Promise<unknown>;
    Object.assign(context, { synchronizeRuntimeState: () => { pending = synchronize(context); } });
    const failure = { code };
    notify(context, { payload: { action, error: failure } });
    await pending;
    expect(context.error).toBe(preserved ?? commandMessage(failure, action));
    expect(context.phase).toBe("connected");
  });

  it("keeps confirmed channel closure after a cancelled Start", async () => {
    const { context } = startFixture();
    Object.assign(context.nativeClient, { state: async () => { throw { code: "runtime_channel_closed" }; } });
    await toggle(context);
    expect(context.runtimeChannelClosed).toBe(true);
    expect(context.view).toBe("unavailable");
    expect(context.error).toContain("службой подключения");
  });
});

describe("async Stop presentation", () => {
  // Evaluate the connection panel's error lines in display order.
  const errorLines = Array.from(page.matchAll(/\{#if (!startupConnection && [^}]+)\}\s*<p class="error-message">\{(\w+)\}<\/p>/g),
    ([, visible, message]) => new Function("context", `with(context) { return (${visible}) ? ${message} : null; }`));
  const visibleErrors = (context: unknown) => errorLines.map(read => read(context)).filter(Boolean);

  it("keeps a late Stray pin from replacing the stopped connection", async () => {
    const { context } = fixture();
    let finishPin!: (value: unknown) => void;
    const pinned = { lease_id: "old-lease", layer: "stray", pinned: true };
    Object.assign(context.nativeClient, {
      pinStray: () => new Promise((resolve) => { finishPin = resolve; }),
    });
    const pending = executePageFunction("toggleSavedStray", context);
    context.connectionActionState = beginConnectionStop(context.connectionActionState).state;
    finishPin(pinned);
    await pending;
    expect(context.connection).toBeNull();
    expect(context.pinnedStray).toEqual(pinned);
    expect(context.busy).toBe(true);
  });

  function stopFixture() {
    const result = fixture();
    const { context } = result;
    Object.assign(context, {
      phase: "connected", splitTunnelBlocksStart: false, runtimeStatus: null,
      bootstrap: { device: { id: "own-device", platform: "android" }, binding: {} },
      canBeginConnectionAction, beginConnectionStart, beginConnectionStop,
      finishConnectionStart, finishConnectionStop,
    });
    Object.defineProperty(context, "connectionAction", { get: () => primaryAction({
      phase: context.phase as Phase,
      connectionIntentStatus: context.connectionIntentStatus as ConnectionIntentStatus,
    }) });
    return result;
  }

  function strayButtonEnabled(context: unknown, handler: string) {
    const button = page.match(new RegExp(
      `\\{#if ([^}]+)\\}\\s*<button[^>]+onclick=\\{${handler}\\}\\s*disabled=\\{([^}]+)\\}`,
    ));
    return !!button && new Function("context",
      `with(context) { return !!(${button[1]}) && !(${button[2]}); }`)(context);
  }

  const saved = { layer: "stray", lease_id: "old", pinned: true, status: "warm" };
  const strayAction = new Function("context", `with(context) { return ${
    page.match(/onclick=\{toggleSavedStray\}[^>]*>\s*\{([^}]+)\}/)![1]}; }`);
  async function failedSave(pinned: boolean, platform = "macos", code = "temporarily_unavailable") {
    const { context, state } = stopFixture();
    Object.assign(context, {
      bootstrap: { device: { id: "own-device", platform }, binding: {} },
      selectedLayer: "stray", selectedEgressMode: "ipv4", runtimeStartBlocked: () => false,
      prepareConnectionStartForPlatform, pendingBindingPreferenceRequest: () => null,
      synchronizeRuntimeState: (foreground: boolean) => synchronize(context, foreground),
      connection: { ...saved, status: "connected", pinned }, pinnedStray: pinned ? saved : null,
    });
    const read = vi.fn();
    Object.assign(context.nativeClient, {
      [pinned ? "unpinStray" : "pinStray"]: async () => { throw { code }; },
      stop: async () => null, state: async () => ({ ...state, phase: "ready" }), savedStray: read,
    });
    expect(strayButtonEnabled(context, "checkSavedStray")).toBe(false);
    await executePageFunction("toggleSavedStray", context);
    expect(read).not.toHaveBeenCalled();
    return { context, state, read };
  }

  it.each([false, true])("uses the live Stray action after checking a lost reply ahead of an old poll (pinned=%s)", async pinned => {
    const { context, state, read } = await failedSave(pinned);
    const old = context.connection;
    const current = { ...saved, status: "connected", pinned: !pinned };
    let finish!: (value: unknown) => void;
    const poll = vi.fn().mockImplementationOnce(() => new Promise(resolve => { finish = resolve; }))
      .mockResolvedValue({ ...state, connection: current });
    Object.assign(context.nativeClient, { state: poll });
    const pending = synchronize(context, false);
    read.mockResolvedValue(pinned ? null : current);
    await executePageFunction("checkSavedStray", context);
    finish({ ...state, connection: old });
    await pending;
    expect(strayAction(context)).toBe(pinned ? "Сохранить подключение" : "Отменить сохранение Stray");
    expect(context).toMatchObject({ connection: current, phase: "connected", busy: false });
    const change = vi.fn(async () => old);
    Object.assign(context.nativeClient, { [pinned ? "pinStray" : "unpinStray"]: change });
    await executePageFunction("toggleSavedStray", context);
    expect(change).toHaveBeenCalledOnce();
  });

  it("discards the active Stray readback when a newer Unpin has already succeeded", async () => {
    const { context, state, read } = await failedSave(false);
    const current = { ...saved, status: "connected" };
    const unpinned = { ...current, pinned: false };
    let finish!: (value: unknown) => void;
    const poll = vi.fn(() => new Promise(resolve => { finish = resolve; }));
    Object.assign(context.nativeClient, { state: poll, unpinStray: async () => unpinned });
    read.mockResolvedValue(current);
    const pending = executePageFunction("checkSavedStray", context);
    await Promise.resolve();
    expect(poll).toHaveBeenCalledOnce();
    await executePageFunction("toggleSavedStray", context);
    finish({ ...state, connection: current });
    await pending;
    expect(context).toMatchObject({ connection: unpinned, pinnedStray: null, phase: "connected" });
    expect(strayAction(context)).toBe("Сохранить подключение");
  });

  it.each([false, true])("rechecks a lost Stray reply after Stop until worker confirmation (pinned=%s)", async pinned => {
    const { context, read } = await failedSave(pinned);
    await toggle(context);
    expect(context.phase).toBe("ready");
    read.mockRejectedValueOnce({ code: "temporarily_unavailable" })
      .mockResolvedValueOnce(pinned ? saved : null).mockResolvedValueOnce(pinned ? null : saved);
    for (const available of [pinned, pinned, !pinned]) {
      expect(strayButtonEnabled(context, "checkSavedStray")).toBe(true);
      await executePageFunction("checkSavedStray", context);
      expect(read).toHaveBeenLastCalledWith("own-device");
      expect(strayButtonEnabled(context, "toggleSavedStray")).toBe(available);
      expect(context).toMatchObject({ connection: null, phase: "ready", busy: false });
    }
    if (!pinned) {
      const unpinStray = vi.fn(async () => ({ ...saved, pinned: false }));
      Object.assign(context.nativeClient, { unpinStray });
      await executePageFunction("toggleSavedStray", context);
      expect(unpinStray).toHaveBeenCalledWith(saved.lease_id);
      expect(strayButtonEnabled(context, "checkSavedStray")).toBe(false);
    }
  });

  it("allows Stop and an alternate Stray Start while checking a refused Pin", async () => {
    const { context, state, read } = await failedSave(false, "linux", "connection_not_pinnable");
    let finish!: (value: unknown) => void;
    read.mockImplementationOnce(() => new Promise(resolve => { finish = resolve; })).mockResolvedValue(saved);
    const pending = executePageFunction("checkSavedStray", context);
    expect(strayButtonEnabled(context, "checkSavedStray")).toBe(false);
    await toggle(context);
    expect(context.phase).toBe("ready");
    const alternate = { layer: "stray", lease_id: "alternate", pinned: false };
    Object.assign(context.nativeClient, {
      start: async () => ({ status: "connected", connection: alternate }),
      state: async () => ({ ...state, connection: alternate }),
    });
    await toggle(context);
    finish(null);
    await pending;
    expect(strayButtonEnabled(context, "checkSavedStray")).toBe(true);
    await executePageFunction("checkSavedStray", context);
    expect(context).toMatchObject({ phase: "connected", connection: alternate, pinnedStray: saved, busy: false });
  });

  it.each(["account", "pin"])("discards a Stray check superseded by a new %s", async change => {
    const { context, read } = await failedSave(false, "windows");
    let finish!: (value: unknown) => void;
    read.mockImplementation(() => new Promise(resolve => { finish = resolve; }));
    const pending = executePageFunction("checkSavedStray", context);
    if (change === "account") context.bootstrap = { binding: {} };
    else {
      Object.assign(context.nativeClient, { pinStray: async () => saved });
      await executePageFunction("toggleSavedStray", context);
    }
    finish(change === "account" ? saved : null);
    await pending;
    expect(context.pinnedStray).toEqual(change === "account" ? null : saved);
  });

  it("keeps the existing Android pin error without desktop checks", async () => {
    const { context } = await failedSave(false, "android");
    expect(strayButtonEnabled(context, "checkSavedStray")).toBe(false);
    expect(context.peerActionError).toBeTruthy();
  });

  it("uses a fresh macOS Stop read after cleanup races the in-flight window observation", async () => {
    const { context, state, reply } = stopFixture();
    const reads: Promise<void>[] = [];
    Object.assign(context, {
      bootstrap: { device: { id: "own-device", platform: "macos" }, binding: {} },
      runtimeStartBlocked: () => false, splitTunnelLoaded: true,
      synchronizeRuntimeState: () => reads.push(synchronize(context)),
    });
    const disabled = connectButton.attributes.find((a: any) => a.name === "disabled").value.expression;
    const isDisabled = new Function("context", `with(context) { return ${page.slice(disabled.start, disabled.end)}; }`);
    const first = context.nativeClient.state;
    let started!: () => void;
    const reading = new Promise<void>(resolve => { started = resolve; });
    const read = vi.fn(first).mockImplementationOnce(() => { started(); return first(); })
      .mockResolvedValue({ ...state, phase: "ready", localStopPendingCleanup: false });
    Object.assign(context.nativeClient, { stop: async () => null, state: read });
    const stop = toggle(context);
    await reading;
    notify(context, { payload: { action: "stop_cleanup", error: null } });
    expect(context.connectionActionState.cancelBusy).toBe(true);
    expect(buttonLabel(context)).toBe("Выключаем");
    expect(isDisabled(context)).toBe(true);
    reply({ ...state, phase: "stopping", localStopPendingCleanup: true });
    await stop;
    await Promise.all(reads);
    expect(buttonLabel(context)).toBe("Старт");
    expect(read).toHaveBeenCalledTimes(2);
    expect(context.busy).toBe(false);
    expect(isDisabled(context)).toBe(false);
  });

  it("keeps the macOS Stop barrier until a current native read confirms cleanup", async () => {
    const { context, state, reply } = stopFixture();
    const reads: Promise<void>[] = [];
    Object.assign(context, {
      phase: "stopping", localStopPendingCleanup: true,
      bootstrap: { device: { id: "own-device", platform: "macos" }, binding: {} },
      synchronizeRuntimeState: () => reads.push(synchronize(context)),
    });
    notify(context, { payload: { action: "stop_cleanup", error: null } });
    expect(buttonLabel(context)).toBe("Выключен");
    reply({ ...state, phase: "stopping", localStopPendingCleanup: true });
    await Promise.all(reads);
    expect(context.localStopPendingCleanup).toBe(true);
    expect(buttonLabel(context)).toBe("Выключен");
  });

  it.each([false, true])("refreshes a macOS tray Stop despite an old poll (Kill Switch failure: %s)", async failed => {
    const { context, state, reply } = stopFixture();
    const reads: Promise<void>[] = [];
    const warning = { code: "desktop_killswitch_stop_unconfirmed",
      message: "Не удалось подтвердить отключение VPN и блокировки" };
    const refreshKillSwitch = vi.fn();
    Object.assign(context, {
      bootstrap: { device: { id: "own-device", platform: "macos" }, binding: {} },
      synchronizeRuntimeState: () => reads.push(synchronize(context)),
      supportAvailable: true, preferencesLoaded: true, refreshKillSwitch,
      killSwitchRevision: 4,
    });
    notify(context, { payload: { action: "stop", error: failed ? warning : null } });
    expect(reads).toHaveLength(1);
    expect(context.runtimeStateSync.pending).toBe(true);
    context.nativeClient.state = async () => ({ ...state, phase: "ready", localStopPendingCleanup: false });
    notify(context, { payload: { action: "stop_cleanup", error: null } });
    expect(reads).toHaveLength(2);
    await reads[1];
    expect(buttonLabel(context)).toBe("Старт");
    reply({ ...state, phase: "stopping", localStopPendingCleanup: true });
    await reads[0];
    expect(context.localStopPendingCleanup).toBe(false);
    expect(context.snapshotStale).toBe(false);
    if (failed) {
      expect(context.unconfirmedStop).toEqual({ message: warning.message, retryRevision: null });
      expect(context.error).toBe(warning.message);
    }
    expect(refreshKillSwitch).toHaveBeenCalledTimes(1);
  });

  it.each(["start", "switch", "logout", "channel"])(
    "ignores late macOS Stop cleanup during %s", async changed => {
      const { context } = stopFixture();
      const observe = vi.fn();
      Object.assign(context, {
        bootstrap: { device: { id: "own-device", platform: "macos" }, binding: {} },
        synchronizeRuntimeState: observe, phase: "stopping", localStopPendingCleanup: true,
        runtimeChannelClosed: changed === "channel", loggingOut: changed === "logout",
        runtimeSelectionBusy: changed === "switch",
      });
      if (changed === "start") context.connectionActionState = beginConnectionStart(context.connectionActionState).state;
      notify(context, { payload: { action: "stop_cleanup", error: null } });
      expect(observe).not.toHaveBeenCalled();
      expect(context.snapshotStale).toBe(false);
      expect(context.localStopPendingCleanup).toBe(true);
    });

  it.each(["off", "blocked", "unknown", "failed", "newer", "other"])(
    "clears only the original Stop failure after confirmed priority release (%s)", async (outcome) => {
      const { context, state } = stopFixture();
      const reason = { code: "desktop_killswitch_stop_unconfirmed",
        message: "Не удалось подтвердить отключение VPN и блокировки" };
      const reads: Promise<void>[] = [];
      let attempts = 0;
      Object.assign(context, {
        supportAvailable: true, killSwitch: { enabled: true, supported: true, state: "blocked" },
        killSwitchRead: null, nextProtectionRead: 0, killSwitchDialog: null, killSwitchRevision: 0,
        killSwitchStopError: null, killSwitchBusy: false, killSwitchNeedsStop: true,
        refreshKillSwitch: (why: string) => reads.push(executePageFunction("refreshKillSwitch", context, why)),
        refreshProtectionConnection: () => {},
      });
      Object.assign(context.nativeClient, {
        stop: async () => {
          if (++attempts === 1 || outcome === "failed") throw reason;
          if (outcome === "newer") executePageFunction("showCommandError", context, reason, "stop");
          if (outcome === "other") executePageFunction("showCommandError", context, reason, "preferences");
          return null;
        },
        state: async () => ({ ...state, phase: "ready" }),
        killSwitch: async () => ({ enabled: true, supported: true, state: attempts === 1 ? "blocked"
          : outcome === "blocked" || outcome === "unknown" ? outcome : "off" }),
      });
      await executePageFunction("toggleConnection", context, false);
      await Promise.all(reads);
      expect(context.error).toBe(reason.message);
      await executePageFunction("toggleConnection", context, true);
      await Promise.all(reads);
      expect(attempts).toBe(2);
      expect(context.error).toBe(outcome === "off" ? null : reason.message);
    });

  it("keeps secondary Stop available while removing a saved Stray in terminal recovery", async () => {
    const { context, state } = stopFixture();
    Object.assign(context, {
      pinnedStray: { layer: "stray", lease_id: "old", pinned: true },
      phase: "error", connectionIntentStatus: "blocked_terminal", killSwitchNeedsStop: false,
    });
    let finish!: () => void;
    const stop = vi.fn(async () => null);
    Object.assign(context.nativeClient, {
      unpinStray: () => new Promise<void>(resolve => { finish = resolve; }), stop,
      state: async () => ({ ...state, phase: "ready" }),
    });
    const pending = executePageFunction("toggleSavedStray", context);
    const button = findConnectButton(template.fragment, "secondary-button blocked-stop-button");
    const disabled = button.attributes.find((a: any) => a.name === "disabled").value.expression;
    const isDisabled = new Function("context", `with(context) { return ${page.slice(disabled.start, disabled.end)}; }`);
    expect(context.busy).toBe(true);
    expect(isDisabled(context)).toBe(false);
    await executePageFunction("toggleConnection", context, true);
    expect(stop).toHaveBeenCalledOnce();
    finish();
    await pending;
    expect(context).toMatchObject({ pinnedStray: null, busy: false, phase: "ready" });
  });

  it.each([false, true])("expires the snapshot and allows Stop during a slow Stray update (pinned=%s)", async pinned => {
    vi.useFakeTimers();
    try {
      const { context, state } = stopFixture();
      const current = { layer: "stray", lease_id: "old", pinned };
      Object.assign(context, { connection: current, pinnedStray: pinned ? current : null });
      let finish!: (value: unknown) => void;
      const update = () => new Promise(resolve => { finish = resolve; });
      const stop = vi.fn(async () => null);
      Object.assign(context.nativeClient, {
        pinStray: update, unpinStray: update, stop,
        state: async () => ({ ...state, phase: "ready" }),
      });
      const pending = executePageFunction("toggleSavedStray", context);
      expect(context.busy).toBe(true);
      vi.advanceTimersByTime(999);
      expect(context.snapshotStale).toBe(false);
      vi.advanceTimersByTime(1);
      expect(context.snapshotStale).toBe(true);
      await toggle(context);
      expect(stop).toHaveBeenCalledOnce();
      expect(context.phase).toBe("ready");
      expect(context.busy).toBe(true);
      finish({ ...current, pinned: !pinned });
      await pending;
      expect(context).toMatchObject({ connection: null, busy: false, phase: "ready" });
    } finally { vi.useRealTimers(); }
  });

  it("does not revive a lasting Connected sample when a failed Stop overlaps a slow Pin", async () => {
    vi.useFakeTimers();
    try {
      const { context, state } = stopFixture();
      let finish!: (value: unknown) => void;
      Object.assign(context.nativeClient, {
        pinStray: () => new Promise(resolve => { finish = resolve; }),
        stop: async () => { throw { code: "temporarily_unavailable" }; },
        state: async () => ({ ...state, metrics: { ping: 8 } }),
      });
      const pin = executePageFunction("toggleSavedStray", context);
      vi.advanceTimersByTime(1_000);
      await toggle(context);
      expect(context.error).not.toBeNull();
      vi.advanceTimersByTime(1_000);
      expect(context.snapshotStale).toBe(true);
      expect(buttonLabel(context)).toBe("Стоп");
      finish({ layer: "stray", lease_id: "old", pinned: true });
      await pin;
      await synchronize(context, false);
      expect(context.snapshotStale).toBe(false);
    } finally { vi.useRealTimers(); }
  });

  it.each([true, false])("allows Stop during peer change and ignores the retired binding (unbind first=%s)", async first => {
    const { context, state } = stopFixture();
    let finish!: () => void;
    let stopped!: (value: unknown) => void;
    const stop = vi.fn(() => new Promise(resolve => { stopped = resolve; }));
    Object.assign(context.nativeClient, {
      unbindPeer: () => new Promise<void>(resolve => { finish = resolve; }),
      stop, state: async () => ({ ...state, phase: "ready" }),
    });
    const change = executePageFunction("unbindPeer", context);
    expect(context.snapshotStale).toBe(true);
    const stopping = toggle(context);
    expect(stop).toHaveBeenCalledOnce();
    if (first) { finish(); await change; expect(context.busy).toBe(true); }
    stopped({ lease_id: "old" });
    await stopping;
    if (!first) { finish(); await change; }
    expect(context).toMatchObject({
      busy: false, phase: "needs_peer_binding", view: "peer_selection",
      connection: null, bootstrap: { binding: null },
    });
  });

  it.each([false, true])("releases the old Stop readback after confirmed unbind (stop failed=%s)", async failed => {
    const { context, reply, state } = stopFixture();
    let finish!: () => void;
    const read = vi.fn(context.nativeClient.state);
    Object.assign(context.nativeClient, {
      unbindPeer: () => new Promise<void>(resolve => { finish = resolve; }),
      stop: async () => { if (failed) throw { code: "connection_stop_failed" }; return null; },
      state: read,
    });
    const change = executePageFunction("unbindPeer", context);
    const stopping = toggle(context);
    await Promise.resolve();
    expect(read).toHaveBeenCalledOnce();
    finish();
    await change;
    await Promise.resolve();
    expect(context).toMatchObject({ busy: false, view: "peer_selection", phase: "needs_peer_binding" });
    await stopping;
    const next = beginConnectionStop(context.connectionActionState);
    context.connectionActionState = next.state;
    reply({ ...state, connection: { lease_id: "old" } });
    await new Promise(resolve => setTimeout(resolve, 0));
    expect(context).toMatchObject({ busy: true, connection: null, error: null, view: "peer_selection" });
  });

  for (const method of ["pinStray", "unpinStray", "unbindPeer"] as const) {
    it.each([false, true])(`shows Stop failure before the ${method} refusal (Stop replies first=%s)`, async stopFirst => {
      const { context, state } = stopFixture();
      const current = { layer: "stray", lease_id: "old", pinned: method === "unpinStray" };
      Object.assign(context, { connection: current, pinnedStray: current.pinned ? current : null });
      let rejectPeer!: (reason: unknown) => void;
      let rejectStop!: (reason: unknown) => void;
      const refusal = { code: "temporarily_unavailable" };
      const failure = { code: "connection_stop_failed" };
      Object.assign(context.nativeClient, {
        [method]: () => new Promise((_, reject) => { rejectPeer = reject; }),
        stop: () => new Promise((_, reject) => { rejectStop = reject; }),
        state: async () => ({ ...state, connection: current }),
      });
      const peer = executePageFunction(method === "unbindPeer" ? "unbindPeer" : "toggleSavedStray", context);
      const stopping = toggle(context);
      if (!stopFirst) { rejectPeer(refusal); await peer; }
      rejectStop(failure);
      await stopping;
      if (stopFirst) { rejectPeer(refusal); await peer; }
      expect(context).toMatchObject({ busy: false, phase: "connected", connection: current, view: "connection" });
      expect(visibleErrors(context)).toEqual([
        commandMessage(failure, "stop"),
        commandMessage(refusal, method === "unbindPeer" ? "unbind_peer" : "saved_stray"),
      ]);
      Object.assign(context.nativeClient, { stop: async () => null, state: async () => ({ ...state, phase: "ready" }) });
      await toggle(context);
      expect(visibleErrors(context)).toEqual([]);
    });
  }

  it.each([false, true])("keeps an unpin refusal when the recovery notice arrives first=%s", async first => {
    const { context } = stopFixture();
    Object.assign(context, {
      pinnedStray: { lease_id: "old", pinned: true }, phase: "error", connectionIntentStatus: "recovering",
      connectionIntentNoticeForPhase,
    });
    const callback = page.match(/"native-connection-intent-notification",\s*(\(event\) => \{[\s\S]*?\n      \}),/)![1];
    const notify = new Function("context", `with(context) { return (${callback})({
      payload: { title: "Проверяем подключение", body: "Идёт восстановление" }
    }); }`);
    let reject!: (reason: unknown) => void;
    const reason = { code: "connection_not_pinnable" };
    Object.assign(context.nativeClient, {
      unpinStray: () => new Promise((_, fail) => { reject = fail; }),
    });
    const pending = executePageFunction("toggleSavedStray", context);
    if (first) {
      notify(context);
      expect(context.error).toContain("Проверяем подключение");
    }
    reject(reason);
    await pending;
    if (!first) notify(context);
    expect(visibleErrors(context)).toEqual([commandMessage(reason, "saved_stray")]);
    const cleared = clearOwnedConnectionIntentNotice(context.error, context.ownedConnectionIntentNotice);
    Object.assign(context, { error: cleared.error, ownedConnectionIntentNotice: cleared.ownedNotice });
    expect(visibleErrors(context)).toEqual([commandMessage(reason, "saved_stray")]);
  });

  it.each([false, true])("reports a refused save after Stop only for the same account (replaced=%s)", async replaced => {
    const { context, state } = stopFixture();
    let reject!: (reason: unknown) => void;
    const reason = { code: "connection_not_pinnable" };
    Object.assign(context.nativeClient, {
      pinStray: () => new Promise((_, fail) => { reject = fail; }),
      stop: async () => null,
      state: async () => ({ ...state, phase: "ready" }),
    });
    const pending = executePageFunction("toggleSavedStray", context);
    await toggle(context);
    if (replaced) context.bootstrap = { binding: {} };
    reject(reason);
    await pending;
    expect(visibleErrors(context)).toEqual(replaced ? [] : [commandMessage(reason, "saved_stray")]);
  });

  it.each([false, true])("ignores an old account's Unbind reply (refused=%s)", async refused => {
    const { context } = stopFixture();
    let finish!: () => void;
    Object.assign(context.nativeClient, {
      unbindPeer: () => new Promise<void>((resolve, reject) => {
        finish = refused ? () => reject({ code: "temporarily_unavailable" }) : resolve;
      }),
    });
    const pending = executePageFunction("unbindPeer", context);
    const replacement = { binding: {} };
    context.bootstrap = replacement;
    finish();
    await pending;
    expect(context.bootstrap).toBe(replacement);
    expect(context.view).toBe("connection");
    expect(visibleErrors(context)).toEqual([]);
  });

  it("shows confirmed local closure while Stop is still waiting for panel cleanup", async () => {
    const { context, state } = stopFixture();
    let finishStop!: () => void;
    Object.assign(context.nativeClient, {
      stop: () => new Promise<void>((resolve) => { finishStop = resolve; }),
      state: async () => ({ ...state, phase: "stopping", localStopPendingCleanup: true }),
    });
    const stopping = toggle(context);
    await synchronize(context, false);
    expect(buttonLabel(context)).toBe("Выключен");
    expect(context.connectionActionState.cancelBusy).toBe(true);
    expect(canBeginConnectionAction(context.connectionActionState, context.busy, false)).toBe(false);
    finishStop();
    await stopping;
  });

  it("does not expire a fresh desktop readback from a failed Stop when its progress poll hangs", async () => {
    vi.useFakeTimers();
    try {
      const { context, state } = stopFixture();
      Object.assign(context, { supportAvailable: true, killSwitch: null, killSwitchDialog: null,
        killSwitchRevision: 0, killSwitchRead: null, killSwitchStopError: null,
        refreshKillSwitch: async () => {}, bootstrap: { device: { platform: "windows" }, binding: {} } });
      let rejectStop!: (reason: unknown) => void;
      let finishProgress!: (value: unknown) => void;
      let reads = 0;
      Object.assign(context.nativeClient, {
        stop: () => new Promise((_, reject) => { rejectStop = reject; }),
        state: () => ++reads === 1 ? new Promise(resolve => { finishProgress = resolve; }) : Promise.resolve(state),
      });
      const stopping = toggle(context);
      const poll = synchronize(context, false);
      rejectStop({ code: "stop_failed" });
      await stopping;
      expect(context).toMatchObject({ phase: "connected", snapshotStale: false });
      vi.advanceTimersByTime(1_000);
      finishProgress({ ...state, phase: "stopping" });
      await poll;
      expect(context).toMatchObject({ phase: "connected", snapshotStale: false });
    } finally { vi.useRealTimers(); }
  });

  it("ignores a Stop progress poll that arrives after Stop has completed", async () => {
    const { context, state } = stopFixture();
    let finishStop!: () => void;
    let replyProgress!: (value: unknown) => void;
    let reads = 0;
    Object.assign(context.nativeClient, {
      stop: () => new Promise<void>((resolve) => { finishStop = resolve; }),
      state: () => ++reads === 1
        ? new Promise((resolve) => { replyProgress = resolve; })
        : Promise.resolve({ ...state, phase: "ready", localStopPendingCleanup: false }),
    });
    const stopping = toggle(context);
    const poll = synchronize(context, false);
    finishStop();
    await stopping;
    expect(buttonLabel(context)).toBe("Старт");
    replyProgress({ ...state, phase: "stopping", localStopPendingCleanup: true });
    await poll;
    expect(buttonLabel(context)).toBe("Старт");
    expect(context.localStopPendingCleanup).toBe(false);
  });

  it("does not restore a green or connected state from a poll while Stop is pending", async () => {
    for (const phase of ["ready", "connected"]) {
      const { context, state } = stopFixture();
      let finishStop!: () => void;
      Object.assign(context.nativeClient, {
        stop: () => new Promise<void>((resolve) => { finishStop = resolve; }),
        state: async () => ({ ...state, phase, localStopPendingCleanup: false }),
      });
      const stopping = toggle(context);
      await synchronize(context, false);
      expect(context.phase).toBe("stopping");
      expect(buttonLabel(context)).toBe("Выключаем");
      finishStop();
      await stopping;
    }
  });

  it("keeps shutdown presentation between Stop acceptance and the authoritative state reply", async () => {
    const { context, reply, state } = stopFixture();
    let acceptStop!: () => void;
    let stateRequested!: () => void;
    const requested = new Promise<void>((resolve) => { stateRequested = resolve; });
    const readState = context.nativeClient.state;
    Object.assign(context.nativeClient, {
      stop: () => new Promise<void>((resolve) => { acceptStop = resolve; }),
      state: () => { stateRequested(); return readState(); },
    });
    const pending = toggle(context);
    expect(context.phase).toBe("stopping");
    expect(buttonLabel(context)).toBe("Выключаем");
    acceptStop();
    await requested;
    const phaseAfterAcceptance = context.phase;
    reply({ ...state, phase: "stopping", connectionIntentStatus: "none" });
    await pending;
    expect(phaseAfterAcceptance).toBe("stopping");
    expect(context.connectionActionState.cancelBusy).toBe(false);
    expect(buttonLabel(context)).toBe("Выключаем");
  });

  it("keeps Выключаем after IPC settles until a later poll confirms completion", async () => {
    const { context, reply, state } = stopFixture();
    Object.assign(context.nativeClient, { stop: async () => null });
    const pending = toggle(context);
    reply({ ...state, phase: "stopping" });
    await pending;
    expect(context.busy).toBe(false);
    expect(buttonLabel(context)).toBe("Выключаем");
    context.nativeClient.state = async () => ({ ...state, phase: "ready" });
    await synchronize(context, false);
    expect(buttonLabel(context)).toBe("Старт");
  });

  it("returns to Start when Android recovers after an unavailable Stop snapshot", async () => {
    const { context, reply, state } = stopFixture();
    Object.assign(context, { viewForAppState });
    Object.assign(context.nativeClient, { stop: async () => null });

    const stopping = toggle(context);
    reply({ ...state, phase: "server_unavailable" });
    await stopping;
    expect(context.view).toBe("connection");
    expect(context.phase).toBe("server_unavailable");

    context.nativeClient.state = async () => ({ ...state, phase: "ready" });
    await synchronize(context, false);

    expect(context.view).toBe("connection");
    expect(buttonLabel(context)).toBe("Старт");
  });

  it("keeps automatic recovery cancellable instead of presenting it as user shutdown", () => {
    const { context } = stopFixture();
    context.phase = "stopping";
    context.connectionIntentStatus = "recovering";
    expect(buttonLabel(context)).toBe("Стоп");
    expect(canBeginConnectionAction(context.connectionActionState, false, true)).toBe(true);
  });

  it("shows confirmed local shutdown separately from a pending Stop", () => {
    const { context } = stopFixture();
    context.phase = "stopping";
    context.localStopPendingCleanup = true;
    expect(buttonLabel(context)).toBe("Выключен");
  });

  it("rereads the post-Stop snapshot after a foreground wake while busy", async () => {
    const { context, reply, state } = stopFixture();
    let started!: () => void;
    const requested = new Promise<void>(resolve => { started = resolve; });
    const first = context.nativeClient.state;
    let reads = 0;
    Object.assign(context.nativeClient, {
      stop: async () => null,
      state: () => { started(); return ++reads === 1 ? first() : Promise.resolve({ ...state, phase: "ready" }); },
    });
    const stopping = toggle(context);
    await requested;
    executePageFunction("retireConnectionObservation", context);
    reply(state);
    await stopping;
    expect(context.phase).toBe("ready");
    expect(context.snapshotStale).toBe(false);
    expect(reads).toBe(2);
  });

  it("does not revive a protected heading on a trailing connected sample after Android accepted Stop", async () => {
    const { context, reply, state } = stopFixture();
    Object.assign(context.nativeClient, { stop: async () => null });
    const stopping = toggle(context);
    reply(state);
    await stopping;
    expect(context.snapshotStale).toBe(true);
    expect(buttonLabel(context)).toBe("Стоп");
    context.nativeClient.state = async () => ({ ...state, phase: "ready" });
    await synchronize(context, false);
    expect(context.snapshotStale).toBe(false);
    expect(buttonLabel(context)).toBe("Старт");
  });

  it("keeps a trailing connected sample stale even if the first post-Stop read failed", async () => {
    const { context, state } = stopFixture();
    let reads = 0;
    Object.assign(context.nativeClient, {
      stop: async () => null,
      state: async () => {
        if (++reads === 1) throw { code: "temporarily_unavailable" };
        return state;
      },
    });
    await toggle(context);
    expect(reads).toBe(2);
    expect(context.snapshotStale).toBe(true);
    expect(buttonLabel(context)).toBe("Стоп");
    expect(context.error).toBeNull();
  });

  it("restores Stop after a failed cancellation while the tunnel remains connected", async () => {
    const { context, reply, state } = stopFixture();
    Object.assign(context.nativeClient, { stop: async () => { throw { code: "temporarily_unavailable" }; } });
    const pending = toggle(context);
    reply(state);
    await pending;
    expect(context.phase).toBe("connected");
    expect(context.connectionActionState.cancelBusy).toBe(false);
    expect(buttonLabel(context)).toBe("Стоп");
    expect(context.error).not.toBeNull();
  });
});

describe("binding changed outside the open UI", () => {
  it.each(["peer_binding_required", "binding_conflict"])("refreshes after preference sync rejects %s", async (code) => {
    let refreshed = 0;
    const context = {
      bootstrap: {}, connectionActionState: initialConnectionActionState(), isCurrentConnectionAction,
      appPreferences: null, ticConnectionMode: "personal", error: null,
      nativeClient: { setTicEgressMode: async () => ({}) },
      syncBindingPreferences: async () => { throw { code }; },
      refreshProbes: async () => {}, commandCode, commandMessage,
      restore: async () => { refreshed++; },
    };
    await executePageFunction("setTicEgressMode", context, { currentTarget: { value: "prefer_ipv6" } });
    expect(refreshed).toBe(1);
  });

  it("does not refresh from a preference rejection after a newer Stop", async () => {
    let reject!: (error: unknown) => void;
    let refreshed = 0;
    const context = {
      bootstrap: {}, connectionActionState: initialConnectionActionState(), isCurrentConnectionAction,
      appPreferences: null, ticConnectionMode: "personal", error: null,
      nativeClient: { setTicEgressMode: async () => ({}) },
      syncBindingPreferences: () => new Promise((_resolve, fail) => { reject = fail; }),
      refreshProbes: async () => {}, commandCode, commandMessage,
      restore: async () => { refreshed++; },
    };
    const pending = executePageFunction("setTicEgressMode", context, { currentTarget: { value: "prefer_ipv6" } });
    await Promise.resolve();
    context.connectionActionState = beginConnectionStop(context.connectionActionState).state;
    reject({ code: "binding_conflict" });
    await pending;
    expect(refreshed).toBe(0);
  });

  it("discards a bootstrap refresh overtaken by Stop without clearing its busy state", async () => {
    const { context } = fixture();
    let complete!: (value: unknown) => void;
    let applied = 0;
    Object.assign(context, {
      startupRetry: { cancel: () => {}, checkpoint: () => () => true }, startupPending: false, refreshPending: false,
      diagnosticsStatus: null, startupSlow: false, startupTimer: null,
      window: { setTimeout: () => 1, clearTimeout: () => {} },
      applyBootstrap: async () => { applied++; },
    });
    Object.assign(context.nativeClient, { bootstrap: () => new Promise((resolve) => { complete = resolve; }) });
    const pending = executePageFunction("restore", context);
    context.connectionActionState = beginConnectionStop(context.connectionActionState).state;
    context.phase = "stopping";
    complete({ binding: null });
    await pending;
    expect(applied).toBe(0);
    expect(context.phase).toBe("stopping");
    expect(context.busy).toBe(true);
  });

  it("discards the bootstrap state read if Stop takes ownership while it waits", async () => {
    const { context, reply, state } = fixture();
    Object.assign(context, {
      startupRetry: { cancel: () => {}, checkpoint: () => () => true }, startupPending: false,
      selectedLayer: "tic", ticConnectionMode: "personal", routeMode: "via_tak",
      refreshUpdateStatus: () => {}, refreshUpdateOffer: async () => {}, refreshNotifications: () => {}, refreshRuntimeStatus: async () => {},
      refreshProbes: async () => {},
    });
    const response = { defaults: { layer: "tic", tic_connection_mode: "personal", route_mode: "via_tak" },
      update: { required: false }, access: { can_connect: true }, binding: {} };
    const pending = executePageFunction("applyBootstrap", context, response);
    context.connectionActionState = beginConnectionStop(context.connectionActionState).state;
    context.phase = "stopping";
    reply({ ...state, phase: "ready" });
    await pending;
    expect(context.phase).toBe("stopping");
  });

  it("applies a current bootstrap even when reactive state wraps the response", async () => {
    const { context, reply, state } = fixture();
    let stored = context.bootstrap;
    Object.defineProperty(context, "bootstrap", {
      get: () => stored,
      set: (value) => { stored = new Proxy(value, {}); },
    });
    Object.assign(context, {
      startupRetry: { cancel: () => {}, checkpoint: () => () => true }, startupPending: false,
      selectedLayer: "tic", ticConnectionMode: "personal", routeMode: "via_tak",
      refreshUpdateStatus: () => {}, refreshUpdateOffer: async () => {}, refreshNotifications: () => {}, refreshRuntimeStatus: async () => {},
      refreshProbes: async () => {},
    });
    const response = { defaults: { layer: "tic", tic_connection_mode: "personal", route_mode: "via_tak" },
      update: { required: false }, access: { can_connect: true }, binding: {} };
    const pending = executePageFunction("applyBootstrap", context, response);
    reply(state);
    await pending;
    expect(context.phase).toBe("connected");
  });

  it.each(["peer_binding_required", "binding_conflict"])("refreshes after Start rejects %s without retrying Start", async (code) => {
    const { context } = fixture();
    let starts = 0;
    let refreshed = 0;
    Object.assign(context, {
      bootstrap: { device: { id: "own-device", platform: "android" }, binding: {} },
      connectionAction: "start", runtimeStatus: null, splitTunnelBlocksStart: false,
      runtimeStartBlocked: () => false, selectedLayer: "tic", ticConnectionMode: "dynamic",
      routeMode: "via_tak", selectedEgressMode: "ipv4", antivirusStartFailure: false,
      prepareConnectionStartForPlatform, canBeginConnectionAction, beginConnectionStart,
      beginConnectionStop, finishConnectionStart, finishConnectionStop,
      pendingBindingPreferenceRequest: () => ({ expected_binding_id: "old" }),
      waitForSettlement: async () => {}, START_FAILURE_DIAGNOSTICS_UI_TIMEOUT_MILLIS: 10,
      restore: async () => { refreshed++; context.phase = "needs_peer_binding"; context.view = "peer_selection"; },
    });
    Object.assign(context.nativeClient, {
      prepareTunnel: async () => {},
      start: async () => { starts++; throw { code }; },
      state: async () => ({ phase: "ready", connection: null }),
      queueStartFailureDiagnostics: async () => {},
    });
    await toggle(context);
    expect(refreshed).toBe(1);
    expect(starts).toBe(1);
    expect(context.view).toBe("peer_selection");
    expect(context.busy).toBe(false);
  });
});

describe("binding preferences across native Start", () => {
  function bindingFixture() {
    const { context } = fixture();
    let server = { id: "binding-1", peer_id: "peer-1", preferred_layer: "stray",
      tic_connection_mode: "dynamic", route_mode: "standalone", egress_mode: "ipv4" };
    const requests: any[] = [];
    const c: any = Object.assign(context, {
      bootstrap: { device: { id: "own-device", platform: "android" }, binding: { ...server } },
      connectionAction: "start", runtimeStatus: null, splitTunnelBlocksStart: false,
      runtimeStartBlocked: () => false, selectedLayer: "tic", ticConnectionMode: "dynamic",
      routeMode: "via_tak", selectedEgressMode: "ipv4", antivirusStartFailure: false,
      appPreferences: { dynamicTicEgressMode: "ipv4", personalTicEgressMode: "ipv4" },
      prepareConnectionStartForPlatform, canBeginConnectionAction, beginConnectionStart,
      beginConnectionStop, finishConnectionStart, finishConnectionStop,
      connectionEgressMode, bindingPreferenceUpdateRequest,
      waitForSettlement: async () => {}, START_FAILURE_DIAGNOSTICS_UI_TIMEOUT_MILLIS: 10,
      restore: async () => {},
    });
    c.pendingBindingPreferenceRequest = () => executePageFunction("pendingBindingPreferenceRequest", c);
    Object.assign(c.nativeClient, {
      prepareTunnel: async () => {},
      start: async (request: any) => {
        requests.push(request);
        if (request.bindingRequest) {
          expect(request.bindingRequest.expected_binding_id).toBe(server.id);
          expect(request.bindingRequest.peer_id).toBe(server.peer_id);
          server = { ...server, ...request.bindingRequest };
        }
        return { status: "connected", connection: { layer: request.layer }, nextRetryAtUnix: null };
      },
      stop: async () => null,
      state: async () => ({ phase: "ready", connection: null, connectionIntentStatus: "none" }),
      queueStartFailureDiagnostics: async () => {},
    });
    return { c, requests, get server() { return server; } };
  }

  it.each(["connected", "recovering", "failed"])("saves the return to Stray after %s Start", async (outcome) => {
    const f = bindingFixture();
    const start = f.c.nativeClient.start;
    f.c.nativeClient.start = async (request: any) => {
      const result = await start(request); // Binding can commit before the tunnel outcome.
      if (f.requests.length !== 1) return result;
      if (outcome === "failed") throw { code: "temporarily_unavailable" };
      return { ...result, status: outcome };
    };
    await toggle(f.c);
    expect(f.server.preferred_layer).toBe("tic");
    f.c.connectionAction = "stop";
    await toggle(f.c);
    f.c.connectionAction = "start";
    f.c.selectedLayer = "stray";
    f.c.routeMode = "standalone";
    await toggle(f.c);
    expect(f.requests[1].bindingRequest).toMatchObject({ preferred_layer: "stray",
      expected_binding_id: "binding-1", peer_id: "peer-1" });
    expect(f.server.preferred_layer).toBe("stray");
    expect(f.c.error).toBeNull();
  });

  it("does not skip restoring dynamic Tic after a personal Start", async () => {
    const f = bindingFixture();
    Object.assign(f.c.bootstrap.binding, { preferred_layer: "tic", route_mode: "via_tak" });
    f.c.ticConnectionMode = "personal";
    await toggle(f.c);
    f.c.connectionAction = "stop";
    await toggle(f.c);
    f.c.connectionAction = "start";
    f.c.ticConnectionMode = "dynamic";
    await toggle(f.c);
    expect(f.requests[1].bindingRequest?.tic_connection_mode).toBe("dynamic");
    expect(f.server.tic_connection_mode).toBe("dynamic");
  });

  it("saves the desired mode even when a native bind changed it after bootstrap", async () => {
    const f = bindingFixture();
    f.server.preferred_layer = "tic";
    f.server.route_mode = "via_tak";
    f.c.selectedLayer = "stray";
    f.c.routeMode = "standalone";
    await toggle(f.c);
    expect(f.server.preferred_layer).toBe("stray");
    expect(f.requests[0].bindingRequest).toMatchObject({ expected_binding_id: "binding-1",
      peer_id: "peer-1", preferred_layer: "stray" });
  });

  it("does not dispatch Start if preparation was cancelled", async () => {
    const f = bindingFixture();
    f.c.nativeClient.prepareTunnel = async () => {
      f.c.connectionActionState = beginConnectionStop(f.c.connectionActionState).state;
    };
    await toggle(f.c);
    expect(f.requests).toHaveLength(0);
  });

  it.each([
    ["connecting", "recovering"], ["connected", "none"],
    ["error", "blocked_terminal"], ["ready", "none"],
  ])("restores Stray after UI recreation while native state is %s/%s", async (phase, intentStatus) => {
    const first = bindingFixture();
    const commitBinding = first.c.nativeClient.start;
    let pendingRequest: any;
    first.c.nativeClient.start = async (request: any) => {
      pendingRequest = request;
      return { status: "recovering", connection: null, nextRetryAtUnix: 42 };
    };
    await toggle(first.c);
    expect(first.server.preferred_layer).toBe("stray");

    // A different page instance bootstraps before the independent native bind
    // commits. The state reply alone cannot prove which preferences were saved.
    const second = bindingFixture();
    let nativePhase = phase;
    Object.assign(second.c, { startupPending: false,
      refreshUpdateStatus: () => {}, refreshUpdateOffer: async () => {}, refreshNotifications: () => {},
      refreshRuntimeStatus: async () => {}, refreshProbes: async () => {},
    });
    second.c.nativeClient.state = async () => ({ phase: nativePhase, connection: null,
      connectionIntentStatus: intentStatus, nextRetryAtUnix: null });
    await executePageFunction("applyBootstrap", second.c, {
      ...second.c.bootstrap, defaults: { layer: "stray", tic_connection_mode: "dynamic", route_mode: "standalone" },
      access: { can_connect: true, state: "active" }, update: { required: false }, pinned_stray: null,
    });
    await commitBinding(pendingRequest);
    expect(first.server.preferred_layer).toBe("tic");
    second.c.nativeClient.stop = async () => { nativePhase = "ready"; return null; };
    second.c.connectionAction = "stop";
    await toggle(second.c);
    let repeatedRequest: any;
    second.c.nativeClient.start = async (request: any) => {
      repeatedRequest = request;
      nativePhase = "connected";
      return commitBinding(request);
    };
    second.c.connectionAction = "start";
    await toggle(second.c);
    expect(first.server.preferred_layer).toBe("stray");
    expect(repeatedRequest.bindingRequest).toMatchObject({ expected_binding_id: "binding-1",
      peer_id: "peer-1", preferred_layer: "stray" });
    expect(second.c.error).toBeNull();
  });

  it.each(["service_start_reply_timeout", "service_start_reply_eof", "service_start_reply_io",
    "tunnel_failed", "tunnel_service_unavailable", "storage_unavailable"])(
    "keeps Stop and polls after an ambiguous desktop Start (%s) and an unreadable state", async (code) => {
      const { c } = bindingFixture();
      c.bootstrap.device.platform = "macos";
      c.connectionIntentStatus = "blocked_terminal";
      let sends = 0;
      c.nativeClient.start = async () => { sends++; throw { code }; };
      c.nativeClient.state = async () => { throw { code: "temporarily_unavailable" }; };
      await toggle(c);
      expect(sends).toBe(1);
      expect(c.snapshotStale).toBe(true);
      c.connectionAction = primaryAction(c);
      expect(c.connectionAction).toBe("stop");
      expect(buttonLabel(c)).toBe("Стоп");
      expect(canBeginConnectionAction(c.connectionActionState, c.busy, true, c.snapshotStale)).toBe(true);
      await synchronize(c, false);
      expect(c.snapshotStale).toBe(true);
      c.nativeClient.state = async () => ({ phase: "ready", connection: null, connectionIntentStatus: "none" });
      await synchronize(c, false);
      expect(c.snapshotStale).toBe(false);
      expect(primaryAction(c)).toBe("start");
      expect(sends).toBe(1);
    },
  );

  it("does not leave Start blocked after a permission wake and a failed state read", async () => {
    const { c } = bindingFixture();
    c.nativeClient.start = async () => {
      executePageFunction("retireConnectionObservation", c);
      throw { code: "vpn_permission_denied" };
    };
    c.nativeClient.state = async () => { throw { code: "temporarily_unavailable" }; };
    await toggle(c);
    expect(c.phase).toBe("error");
    expect(c.snapshotStale).toBe(false);
    expect(c.error).toContain("Разрешите VPN");
    expect(c.busy).toBe(false);
  });

  it("retries the desired preferences even if a rejected Start did not commit the bind", async () => {
    const f = bindingFixture();
    const start = f.c.nativeClient.start;
    f.c.nativeClient.start = async () => { throw { code: "temporarily_unavailable" }; };
    await toggle(f.c);
    expect(f.server.preferred_layer).toBe("stray");
    f.c.nativeClient.start = start;
    f.c.selectedLayer = "stray";
    f.c.routeMode = "standalone";
    await toggle(f.c);
    expect(f.requests[0].bindingRequest).toMatchObject({ preferred_layer: "stray",
      expected_binding_id: "binding-1" });
  });

  it("never constructs a new binding or reuses an old binding ID from uncertain preferences", async () => {
    const f = bindingFixture();
    await toggle(f.c);
    f.c.bootstrap = { device: { id: "another-device", platform: "android" }, binding: null };
    expect(f.c.pendingBindingPreferenceRequest()).toBeNull();
    f.c.bootstrap.binding = { ...f.server, id: "binding-2", peer_id: "peer-2" };
    expect(f.c.pendingBindingPreferenceRequest()).toMatchObject({ expected_binding_id: "binding-2",
      peer_id: "peer-2" });
  });

  it("does not trust the old snapshot after Stop overtakes a dispatched Start", async () => {
    const f = bindingFixture();
    let finish!: (value: unknown) => void;
    let dispatched!: () => void;
    const started = new Promise<void>(resolve => { dispatched = resolve; });
    const start = f.c.nativeClient.start;
    f.c.nativeClient.start = async (request: any) => {
      await start(request);
      return new Promise(resolve => { finish = resolve; dispatched(); });
    };
    const pending = toggle(f.c);
    await started;
    f.c.connectionActionState = beginConnectionStop(f.c.connectionActionState).state;
    f.c.phase = "stopping";
    finish({ status: "connected", connection: { layer: "tic" }, nextRetryAtUnix: null });
    await pending;
    expect(f.c.phase).toBe("stopping");
    f.c.selectedLayer = "stray";
    f.c.routeMode = "standalone";
    expect(f.c.pendingBindingPreferenceRequest()).toMatchObject({ preferred_layer: "stray",
      expected_binding_id: "binding-1" });
  });
});

describe("foreground native state callback", () => {
  it("finishes an explicit logout without replacing the confirmed-closure screen with login", async () => {
    const { context, reject } = logoutFixture();
    context.phase = "connected";
    let finishLogout!: () => void;
    Object.assign(context.nativeClient, {
      logout: () => new Promise<void>((resolve) => { finishLogout = resolve; }),
    });
    const sync = synchronize(context);
    const logout = executePageFunction("logout", context);
    expect(context.loggingOut).toBe(true);
    expect(context.snapshotStale).toBe(true);
    reject({ code: "runtime_channel_closed" });
    await sync;
    expect(context.view).toBe("unavailable");
    finishLogout();
    await logout;
    expect(context.bootstrap).toBeNull(); // Explicit owner-confirmed sign-out still completes.
    expect(context.phase).toBe("error");
    expect(context.view).toBe("unavailable");
    expect(context.runtimeChannelClosed).toBe(true);
    expect(context.runtimeWarning).toBe("runtime_channel_closed");
    expect(context.error).toContain("службой подключения");
    expect(context.busy).toBe(false);
  });

  it("still presents login after a normal successful logout on an open channel", async () => {
    const { context } = logoutFixture();
    Object.assign(context.nativeClient, { logout: async () => {} });
    await executePageFunction("logout", context);
    expect(context.bootstrap).toBeNull();
    expect(context.phase).toBe("signed_out");
    expect(context.view).toBe("sign_in");
    expect(context.runtimeChannelClosed).toBe(false);
    expect(context.busy).toBe(false);
  });

  it("shows the relaunch screen when Android Logout discovers EOF before a state poll", async () => {
    const { context } = logoutFixture();
    let restores = 0;
    Object.assign(context, { restore: async () => { restores++; } });
    Object.assign(context.nativeClient, {
      logout: async () => { throw { code: "runtime_channel_closed" }; },
    });
    await executePageFunction("logout", context);
    expect(context.bootstrap).not.toBeNull();
    expect(context.runtimeChannelClosed).toBe(true);
    expect(context.view).toBe("unavailable");
    expect(context.phase).toBe("error");
    expect(restores).toBe(0);
  });

  it("rechecks Android protection after a failed Logout even when bootstrap also fails", async () => {
    const { context } = logoutFixture();
    const armed = { ...unknownProtection(), state: "armed" as const, enabled: true, vpnActive: true };
    const stopped = { ...armed, state: "off" as const, vpnActive: false };
    const reads: ((value: typeof armed | typeof stopped) => void)[] = [];
    const checked: boolean[] = [];
    const protection = new KillSwitchControls({
      killSwitchStatus: (check) => {
        checked.push(!!check);
        return new Promise(resolve => reads.push(resolve));
      },
      setKillSwitchPreference: async () => armed, stopProtection: async () => {}, retryProtectedConnection: async () => {},
    }, () => {});
    protection.status = armed;
    const beforeLogout = protection.refresh();
    let failBootstrap!: (reason: unknown) => void;
    let restoring: Promise<void> | undefined;
    Object.assign(context, {
      protection, phase: "connected", refreshPending: false, startupSlow: false, startupTimer: null,
      window: { setTimeout: () => 1, clearTimeout: () => {} },
      restore: () => restoring = executePageFunction("restore", context),
    });
    Object.assign(context.nativeClient, {
      logout: async () => { throw { code: "temporarily_unavailable" }; },
      bootstrap: () => new Promise((_resolve, reject) => { failBootstrap = reject; }),
    });
    await executePageFunction("logout", context);
    expect(context.snapshotStale).toBe(true);
    failBootstrap({ code: "auth_recovery_required" });
    await restoring;
    expect(context.view).toBe("unavailable");
    reads[0](armed);
    await beforeLogout;
    expect(protection.checking).toBe(true);
    expect(protection.status).not.toBeNull(); // Keep the emergency Stop.
    expect(checked).toEqual([false, true]);
    reads[1](stopped);
    await Promise.resolve();
    expect(protection.status).toEqual(stopped);
    expect(protection.checking).toBe(false);
  });

  it("reconciles an Android logout from peer selection once the owner confirms it", async () => {
    const { context } = logoutFixture();
    let finish!: (reason: unknown) => void;
    let restoring: Promise<void> | undefined;
    Object.assign(context, {
      bootstrap: { device: { platform: "android" }, binding: null },
      phase: "needs_peer_binding", view: "peer_selection",
      refreshPending: false, startupSlow: false, startupTimer: null,
      window: { setTimeout: () => 1, clearTimeout: () => {} },
      restore: () => restoring = executePageFunction("restore", context),
    });
    Object.assign(context.nativeClient, {
      logout: async () => { throw { code: "temporarily_unavailable" }; },
      bootstrap: () => new Promise((_resolve, reject) => { finish = reject; }),
    });

    await executePageFunction("logout", context);
    expect(restoring).toBeDefined();
    expect(context.bootstrap).not.toBeNull();
    expect(context.view).toBe("peer_selection");
    finish({ code: "signed_out" });
    await restoring;
    expect(context.bootstrap).toBeNull();
    expect(context.phase).toBe("signed_out");
    expect(context.view).toBe("sign_in");
    expect(context.busy).toBe(false);
  });

  it("ignores a queued login submission after closure without losing the recovery presentation", async () => {
    const { context } = fixture();
    let logins = 0;
    Object.assign(context, {
      diagnosticsStatus: null, login: "test", password: "test-password", deviceName: "test",
      DEVICE_NAME_MAX_LENGTH: 100,
    });
    Object.assign(context.nativeClient, {
      login: async () => { logins++; throw { code: "start_cancelled" }; },
    });
    executePageFunction("applyRuntimeChannelClosure", context, { code: "runtime_channel_closed" });
    const closureError = context.error;
    await executePageFunction("submitLogin", context, { preventDefault: () => {} });
    expect(logins).toBe(0);
    expect(context.phase).toBe("error");
    expect(context.view).toBe("unavailable");
    expect(context.error).toBe(closureError);
    expect(context.busy).toBe(false);
  });

  it("handles confirmed EOF during an unrelated busy action without losing the cleanup barrier", async () => {
    const { context, reject } = fixture();
    context.phase = "connected";
    context.localStopPendingCleanup = true;
    const account = context.bootstrap;
    const pending = synchronize(context);
    context.busy = true;
    reject({ code: "runtime_channel_closed" });
    await pending;
    expect(context.phase).toBe("error");
    expect(context.view).toBe("unavailable");
    expect(context.runtimeChannelClosed).toBe(true);
    expect(context.bootstrap).toBe(account);
    expect(context.localStopPendingCleanup).toBe(true);
  });

  it("still discards a successful snapshot during an unrelated busy action", async () => {
    const { context, reply, state } = fixture();
    const pending = synchronize(context);
    context.busy = true;
    reply(state);
    await pending;
    expect(context.phase).toBe("ready");
    expect(context.runtimeChannelClosed).toBe(false);
  });

  it("closes split settings on EOF and does not render them if history reopens the overlay", () => {
    const { context } = fixture();
    Object.assign(context, { splitTunnelOpen: true, splitTunnelState: { warning: null } });
    expect(modalVisible(context)).toBeTruthy();
    executePageFunction("applyRuntimeChannelClosure", context, { code: "runtime_channel_closed" });
    expect(context.splitTunnelOpen).toBe(false);
    context.splitTunnelOpen = true; // A queued history event cannot expose the modal again.
    expect(modalVisible(context)).toBeFalsy();
  });

  for (const [name, args] of [
    ["saveSplitTunnel", [{}]],
    ["loadSplitTunnel", [true]],
    ["addSplitTunnelAddressRule", ["example.test", "this_device"]],
    ["removeSplitTunnelAddressRule", [1, "this_device"]],
  ] as const) {
    it(`rejects ${name} without issuing a native request after confirmed closure`, async () => {
      const { context } = fixture();
      context.runtimeChannelClosed = true;
      let requests = 0;
      const nativeState = async () => { requests++; return { warning: null }; };
      Object.assign(context.nativeClient, {
        saveSplitTunnel: async () => { requests++; return { saved: true, state: { warning: null } }; },
        splitTunnelInstalledApplications: async () => { requests++; return []; },
        refreshSplitTunnel: nativeState, addSplitTunnelAddressRule: nativeState,
        removeSplitTunnelAddressRule: nativeState,
      });
      await expect(executePageFunction(name, context, ...args)).rejects.toMatchObject({
        code: "runtime_channel_closed",
      });
      expect(requests).toBe(0);
    });
  }

  it("keeps the closure screen when an already queued unbind succeeds late", async () => {
    const { context, reject } = fixture();
    context.phase = "connected";
    let stateRequested!: () => void;
    const entered = new Promise<void>((resolve) => { stateRequested = resolve; });
    const state = context.nativeClient.state;
    let finishUnbind!: () => void;
    Object.assign(context.nativeClient, {
      saveSplitTunnel: async () => { throw { code: "temporarily_unavailable" }; },
      state: () => { stateRequested(); return state(); },
      unbindPeer: () => new Promise<void>((resolve) => { finishUnbind = resolve; }),
    });
    const account = context.bootstrap;
    const split = executePageFunction("saveSplitTunnel", context, {}).catch(() => {});
    await entered;
    const unbind = executePageFunction("unbindPeer", context);
    reject({ code: "runtime_channel_closed" });
    await split;
    expect(context.view).toBe("unavailable");
    finishUnbind();
    await unbind;
    expect(context.phase).toBe("error");
    expect(context.view).toBe("unavailable");
    expect(context.bootstrap).toBe(account);
    expect(context.runtimeChannelClosed).toBe(true);
  });

  it("does not confirm or resubmit a split restart when its first Save reply arrives after EOF", async () => {
    const { context } = fixture();
    let finish!: (value: unknown) => void;
    let saves = 0;
    let confirmations = 0;
    Object.assign(context, { window: { confirm: () => { confirmations++; return true; } } });
    Object.assign(context.nativeClient, {
      saveSplitTunnel: () => { saves++; return new Promise((resolve) => { finish = resolve; }); },
    });
    const pending = executePageFunction("saveSplitTunnel", context, {});
    executePageFunction("applyRuntimeChannelClosure", context, { code: "runtime_channel_closed" });
    finish({ saved: false, requiresReconnectConfirmation: true, state: { warning: null } });
    await expect(pending).rejects.toMatchObject({ code: "runtime_channel_closed" });
    expect(confirmations).toBe(0);
    expect(saves).toBe(1);
    expect(context.splitTunnelState).toBeNull();
  });

  it("does not issue forced synchronization after EOF arrives during the application-list read", async () => {
    const { context } = fixture();
    let finish!: (value: unknown) => void;
    let refreshes = 0;
    Object.assign(context.nativeClient, {
      splitTunnelInstalledApplications: () => new Promise((resolve) => { finish = resolve; }),
      refreshSplitTunnel: async () => { refreshes++; return { warning: null }; },
    });
    const pending = executePageFunction("loadSplitTunnel", context, true);
    executePageFunction("applyRuntimeChannelClosure", context, { code: "runtime_channel_closed" });
    finish([{ packageName: "test.package" }]);
    await pending;
    expect(refreshes).toBe(0);
    expect(context.splitTunnelApplications).toEqual([]);
    expect(context.splitTunnelState).toBeNull();
    expect(context.view).toBe("unavailable");
  });
  it("removes protected presentation on confirmed owner closure without losing the account or cleanup barrier", async () => {
    const { context, reject } = fixture();
    context.phase = "connected";
    context.localStopPendingCleanup = true;
    Object.assign(context, {
      connection: { leaseId: "old" }, connectionMetrics: { bytes: 42 }, reserveState: "ready",
    });
    const account = context.bootstrap;
    const pending = synchronize(context);
    reject({ code: "runtime_channel_closed", message: "private detail" });
    await pending;
    expect(context.phase).toBe("error");
    expect(context.view).toBe("unavailable");
    expect(context.error).toContain("службой подключения");
    expect(context.bootstrap).toBe(account);
    expect(context.localStopPendingCleanup).toBe(true);
    expect(context.connection).toBeNull();
    expect(context.connectionMetrics).toBeNull();
    expect(context.reserveState).toBeNull();
    expect(context.runtimeStateSync.pending).toBe(false);
  });

  it("does not confuse a transient network error with closed IPC", async () => {
    const { context, reject } = fixture();
    context.phase = "connected";
    const pending = synchronize(context);
    reject({ code: "temporarily_unavailable" });
    await pending;
    expect(context.phase).toBe("connected");
    expect(context.error).toBeNull();
  });

  it("ignores a closed-channel reply retired by a newer Stop", async () => {
    const { context, reject } = fixture();
    context.phase = "connected";
    const pending = synchronize(context);
    context.connectionActionState = beginConnectionStop(context.connectionActionState).state;
    context.phase = "stopping";
    reject({ code: "runtime_channel_closed" });
    await pending;
    expect(context.phase).toBe("stopping");
    expect(context.error).toBeNull();
  });

  it("does not apply owner closure to a replaced account view", async () => {
    const { context, reject } = fixture();
    context.phase = "connected";
    const pending = synchronize(context);
    context.bootstrap = { binding: {} };
    context.phase = "signed_out";
    reject({ code: "runtime_channel_closed" });
    await pending;
    expect(context.phase).toBe("signed_out");
    expect(context.error).toBeNull();
  });

  it("does not expose a fresh Start if EOF follows a successful Start", async () => {
    const { context } = fixture();
    let starts = 0;
    Object.assign(context, {
      bootstrap: { device: { id: "own-device", platform: "android" }, binding: {} },
      connectionAction: "start", runtimeStatus: null, splitTunnelBlocksStart: false,
      runtimeStartBlocked: () => false, selectedLayer: "tic", ticConnectionMode: "dynamic",
      routeMode: "via_tak", selectedEgressMode: "ipv4", antivirusStartFailure: false,
      prepareConnectionStartForPlatform, canBeginConnectionAction, beginConnectionStart,
      beginConnectionStop, finishConnectionStart, finishConnectionStop,
      pendingBindingPreferenceRequest: () => null,
    });
    Object.assign(context.nativeClient, {
      prepareTunnel: async () => {},
      start: async () => { starts++; return { status: "connected", connection: { leaseId: "own" } }; },
      state: async () => { throw { code: "runtime_channel_closed" }; },
    });
    await toggle(context);
    expect(context.view).toBe("unavailable");
    expect(context.phase).toBe("error");
    expect(context.connectionIntentStatus).toBe("blocked_terminal");
    expect(context.error).toContain("службой подключения");
    await toggle(context);
    expect(starts).toBe(1);
  });

  it("does not advertise retry through the same permanently closed owner", async () => {
    const { context } = fixture();
    context.runtimeChannelClosed = true;
    context.runtimeWarning = "runtime_channel_closed";
    context.localStopPendingCleanup = true;
    let bootstraps = 0;
    Object.assign(context.nativeClient, { bootstrap: async () => { bootstraps++; } });
    await executePageFunction("restore", context);
    expect(bootstraps).toBe(0);
    expect(context.localStopPendingCleanup).toBe(true);
    expect(page).toContain("{#if !runtimeChannelClosed}");
  });

  it("removes protected presentation if the split-error state read discovers EOF", async () => {
    const { context } = fixture();
    context.phase = "connected";
    const failure = { code: "temporarily_unavailable" };
    Object.assign(context.nativeClient, {
      saveSplitTunnel: async () => { throw failure; },
      state: async () => { throw { code: "runtime_channel_closed" }; },
    });
    await expect(executePageFunction("saveSplitTunnel", context, {})).rejects.toBe(failure);
    expect(context.view).toBe("unavailable");
    expect(context.phase).toBe("error");
    expect(context.connectionIntentStatus).toBe("blocked_terminal");
  });

  for (const first of ["periodic", "split"] as const) {
    it(`discards a late successful ${first} reply after the other reader observes EOF`, async () => {
      const { context, reply, state } = fixture();
      context.phase = "connected";
      const response = context.nativeClient.state();
      let reads = 0;
      Object.assign(context.nativeClient, {
        state: () => ++reads === 1 ? response : Promise.reject({ code: "runtime_channel_closed" }),
        saveSplitTunnel: async () => { throw { code: "temporarily_unavailable" }; },
      });
      const split = () => executePageFunction("saveSplitTunnel", context, {}).catch(() => {});
      const pending = first === "periodic" ? synchronize(context) : split();
      await Promise.resolve();
      await (first === "periodic" ? split() : synchronize(context));
      expect(context.phase).toBe("error");
      reply(state);
      await pending;
      expect(context.phase).toBe("error");
      expect(context.view).toBe("unavailable");
      expect(context.runtimeChannelClosed).toBe(true);
    });
  }

  it("keeps closure sticky when a late split warning update clears ordinary warnings", async () => {
    const { context } = fixture();
    executePageFunction("applyRuntimeChannelClosure", context, { code: "runtime_channel_closed" });
    context.runtimeWarning = null;
    let bootstraps = 0;
    Object.assign(context.nativeClient, { bootstrap: async () => { bootstraps++; } });
    await executePageFunction("restore", context);
    expect(bootstraps).toBe(0);
    expect(context.runtimeChannelClosed).toBe(true);
    expect(context.view).toBe("unavailable");
  });

  it("renders full-relaunch guidance from the closure latch, not a mutable action error", () => {
    const closedView = page.match(/\{#if runtimeChannelClosed\}([\s\S]*?)\{:else if error\}/)?.[1];
    expect(closedView).toBeDefined();
    expect(closedView).toContain("Полностью завершите Nelomai");
    expect(closedView).toContain("Данные очищать не нужно");
    expect(closedView).not.toContain("{error}");
  });

  it.each(["ready", "connected"])("polls a failed bound Start again and accepts %s", async (phase) => {
    const { context, reply, state } = fixture();
    Object.assign(context, { phase: "server_unavailable", runtimeStateUnavailable: true,
      bootstrap: { device: { platform: "android" }, binding: {} }, viewForAppState });
    const pending = synchronize(context, false);
    reply({ ...state, phase });
    await pending;
    expect(context.phase).toBe(phase);
    expect(context.view).toBe("connection");
    expect(context.runtimeStateUnavailable).toBe(false);
  });

  it("keeps Stop without generating an error when another reader held the connection gate", async () => {
    const { context, state } = fixture();
    context.phase = "connected";
    context.nativeClient.state = async () => ({ ...state, connectionCheckPending: true,
      metrics: { latencyMs: 24 }, reserveState: "ready" });
    await synchronize(context, false);
    expect(context).toMatchObject({ snapshotStale: true, runtimeWarning: null,
      connectionMetrics: null, reserveState: null, phase: "connected" });
    expect(primaryAction({ phase: context.phase as Phase, connectionIntentStatus: "none" })).toBe("stop");
    context.nativeClient.state = async () => state;
    await synchronize(context, false);
    expect(context.snapshotStale).toBe(false);
  });

  it.each(["windows", "android"])("expires a pending %s observation, admits a late stop but requires fresh Running", async (platform) => {
    vi.useFakeTimers();
    try {
      for (const phase of ["connected", "stopping"]) {
        const { context, state, reply } = fixture();
        Object.assign(context, { supportAvailable: platform !== "android", bootstrap: { device: { platform }, binding: {} } });
        context.phase = "connected";
        const pending = synchronize(context, false);
        vi.advanceTimersByTime(999);
        expect(context.snapshotStale).toBe(false);
        vi.advanceTimersByTime(1);
        expect(context.snapshotStale).toBe(true);
        reply({ ...state, phase, metrics: { latencyMs: 12 } });
        await pending;
        expect(context.phase).toBe(phase);
        expect(context.snapshotStale).toBe(phase === "connected");
        if (phase === "connected") expect(context.connectionMetrics).toBeNull();
        context.nativeClient.state = async () => state;
        await synchronize(context, false);
        expect(context.snapshotStale).toBe(false);
      }
    } finally { vi.useRealTimers(); }
  });

  it("identifies the HTTPS probe endpoint and distinguishes failed probes from packet loss", () => {
    const metrics = page.match(/<dl class="connection-metrics"[\s\S]*?<\/dl>/)![0];
    const labels = [...metrics.matchAll(/<dt>([^<]+)<\/dt>/g)].map(match => match[1]);
    const render = (android: boolean) => labels.map(label => label.replace(/\{([^}]+)\}/g,
      (_, expression) => new Function("isAndroidRuntime", "return " + expression)(() => android)));
    expect(render(false)).toEqual(["Трафик сессии", "До панели", "Сбои проб"]);
    expect(render(true)).toEqual(["Трафик сессии", "До узла", "Сбои проб"]);
    expect(metrics).toContain("HTTPS");
  });

  it("distinguishes failed desktop panel probes from a stopped tunnel, then restores the same session", async () => {
    const { context, state } = fixture();
    const status = page.match(/<span class="status" data-phase=\{([^}]+)\}>\s*<span[^>]*><\/span>\s*\{([^}]+)\}/)!;
    const declarations = ast.statements.filter(node => ts.isVariableStatement(node)
      && node.declarationList.declarations.some(decl =>
        ["panelUnavailable", "connectedHeading"].includes(decl.name.getText(ast))));
    const read = new Function("context", `with(context) {
      const $derived = (value) => value;
      ${ts.transpile(sharedFunctions, { target: ts.ScriptTarget.ES2022 })}
      ${declarations.map(declaration => declaration.getText(ast)).join("\n")}
      return [${status[1]}, ${status[2]}, connectedHeading];
    }`);
    Object.assign(context, {
      bootstrap: { device: { platform: "linux" }, binding: {} },
      startupPending: false, protectionStatus: null, connectionPresentation: { statusText: "Подключено" },
    });
    for (const metrics of [null, { latencyMs: null, packetLossPercent: null, panelUnavailable: false }]) {
      context.nativeClient.state = async () => ({ ...state, metrics });
      await synchronize(context, false);
      expect(read(context)).toEqual(["connected", "Подключено", "VPN подключён"]);
      expect(read({ ...context, bootstrap: { device: { platform: "android" } } })[2]).toBe("Интернет защищён");
    }
    const metrics = { latencyMs: null, packetLossPercent: 63, panelUnavailable: true };
    context.nativeClient.state = async () => ({ ...state, metrics });
    await synchronize(context, false);
    expect(read(context)).toEqual(["preparing", "Панель недоступна", "VPN подключён"]);
    expect(context.connectionMetrics).toEqual(metrics);
    expect(primaryAction({ phase: context.phase as Phase, connectionIntentStatus: "none" })).toBe("stop");
    expect(read({ ...context, transitionText: "Интернет заблокирован" })[1]).toBe("Интернет заблокирован");
    context.nativeClient.state = async () => ({ ...state, metrics: { latencyMs: 149, packetLossPercent: 56 } });
    await synchronize(context, false);
    expect(read(context)).toEqual(["connected", "Подключено", "Интернет защищён"]);
    expect(context.connectionMetrics).toMatchObject({ latencyMs: 149 });
  });

  it("keeps Stop but hides unverified protection and metrics until native Status recovers", async () => {
    const { context, state } = fixture();
    context.phase = "connected";
    executePageFunction("retireConnectionObservation", context);
    const unavailable = { ...state, warning: "tunnel_status_unavailable", metrics: { latencyMs: 42 }, reserveState: "ready" };
    context.nativeClient.state = async () => unavailable;
    await synchronize(context);
    expect(context.snapshotStale).toBe(true);
    expect(context.connectionMetrics).toBeNull();
    expect(context.reserveState).toBeNull();
    expect(primaryAction({ phase: context.phase as Phase, connectionIntentStatus: "none" })).toBe("stop");
    context.nativeClient.state = async () => ({ ...unavailable, warning: null });
    await synchronize(context, false);
    expect(context.snapshotStale).toBe(false);
    expect(context.connectionMetrics).toEqual({ latencyMs: 42 });
    expect(context.reserveState).toBe("ready");
  });

  it("keeps a suspended snapshot invalid before another poll starts", async () => {
    const { context, reply, state } = fixture();
    const old = synchronize(context, false);
    executePageFunction("retireConnectionObservation", context);
    reply(state);
    await old;
    expect(context.phase).toBe("ready");
    expect(context.snapshotStale).toBe(true);
    expect(context.runtimeStateSync.pending).toBe(false);
  });

  it("rejects a pre-suspend connected reply after a fresh foreground observation", async () => {
    const { context, reply, state } = fixture();
    context.phase = "connected";
    const old = synchronize(context, false);
    executePageFunction("retireConnectionObservation", context);
    expect(context.snapshotStale).toBe(true);
    context.nativeClient.state = async () => ({ ...state, phase: "ready" });
    await synchronize(context);
    reply(state);
    await old;
    expect(context.phase).toBe("ready");
    expect(context.snapshotStale).toBe(false);
  });

  it("does not expose a blocking state during a periodic poll", async () => {
    const { context, reply, state } = fixture();
    const pending = synchronize(context, false);
    const blocking = context.runtimeStateSync.blocking;
    reply(state);
    await pending;
    expect(blocking).toBe(false);
  });
  it("exposes pending reconciliation and applies the authoritative local reply", async () => {
    const { context, reply, state } = fixture();
    const pending = synchronize(context);
    expect(context.runtimeStateSync.blocking).toBe(true);
    reply(state);
    await pending;
    expect(context.phase).toBe("connected");
    expect(context.runtimeWarning).toBeNull();
    expect(context.runtimeStateSync.blocking).toBe(false);
  });

  it.each([true, false])("reconciles a recovering intent after an error on foreground=%s", async (foreground) => {
    const { context, reply, state } = fixture();
    context.phase = "error";
    context.connectionIntentStatus = "recovering";
    const pending = synchronize(context, foreground);
    reply(state);
    await pending;
    expect(context.phase).toBe("connected");
    expect(context.connectionIntentStatus).toBe("none");
    expect(context.runtimeStateSync.pending).toBe(false);
  });

  it.each(["none", "blocked_terminal"])("does not poll an error with intent status %s", async (status) => {
    const { context, reply, state } = fixture();
    context.phase = "error";
    context.connectionIntentStatus = status;
    const pending = synchronize(context);
    reply(state);
    await pending;
    expect(context.phase).toBe("error");
    expect(context.connectionIntentStatus).toBe(status);
    expect(context.runtimeStateSync.pending).toBe(false);
  });

  it("does not disable Start on periodic polls, and ignores a late poll after Start", async () => {
    const { context, reply, state } = fixture();
    const pending = synchronize(context, false);
    expect(context.runtimeStateSync.pending).toBe(true);
    expect(context.runtimeStateSync.blocking).toBe(false);
    expect(canBeginConnectionAction(context.connectionActionState, context.busy, false, context.runtimeStateSync.blocking)).toBe(true);
    context.connectionActionState = beginConnectionStart(context.connectionActionState).state;
    context.phase = "connecting";
    reply({ ...state, phase: "ready" });
    await pending;
    expect(context.phase).toBe("connecting");
    expect(context.runtimeStateSync.pending).toBe(false);
  });

  it("promotes the same pending request on foreground wake and releases the barrier on failure", async () => {
    const { context, reply } = fixture();
    let calls = 0;
    const nativeState = context.nativeClient.state;
    context.nativeClient.state = () => { calls++; return nativeState(); };
    const pending = synchronize(context, false);
    await synchronize(context);
    expect(calls).toBe(1);
    expect(context.runtimeStateSync.blocking).toBe(true);
    reply(null);
    await pending;
    expect(context.runtimeStateSync.blocking).toBe(false);
    expect(context.phase).toBe("ready");
  });

  it("discards a reply captured before a newer Stop", async () => {
    const { context, reply, state } = fixture();
    const pending = synchronize(context);
    context.connectionActionState = beginConnectionStop(context.connectionActionState).state;
    context.phase = "stopping";
    context.runtimeWarning = null;
    reply(state);
    await pending;
    expect(context.phase).toBe("stopping");
    expect(context.runtimeWarning).toBeNull();
  });

  it("discards a reply from a previous authenticated view", async () => {
    const { context, reply, state } = fixture();
    const pending = synchronize(context);
    context.bootstrap = { binding: {} };
    context.phase = "signed_out";
    reply(state);
    await pending;
    expect(context.phase).toBe("signed_out");
  });

  it("does not invent an unexpected-stop notice for a confirmed voluntary stop", async () => {
    const { context, reply, state } = fixture();
    context.phase = "connected";
    const pending = synchronize(context);
    reply({ ...state, phase: "ready", localStopPendingCleanup: true });
    await pending;
    expect(context.phase).toBe("ready");
    expect(context.localStopPendingCleanup).toBe(true);
    expect(context.error).toBeNull();
  });
});

describe("binding changed outside the open UI", () => {
  it.each(["peer_binding_required", "binding_conflict"])("refreshes after preference sync rejects %s", async (code) => {
    let refreshed = 0;
    const context = {
      runtimeChannelClosed: false, bootstrapPending: false,
      bootstrap: {}, connectionActionState: initialConnectionActionState(), isCurrentConnectionAction,
      appPreferences: null, ticConnectionMode: "personal", error: null,
      nativeClient: { setTicEgressMode: async () => ({}) },
      syncBindingPreferences: async () => { throw { code }; },
      refreshProbes: async () => {}, commandCode, commandMessage,
      restore: async () => { refreshed++; },
    };
    await executePageFunction("setTicEgressMode", context, { currentTarget: { value: "prefer_ipv6" } });
    expect(refreshed).toBe(1);
  });

  it("does not refresh from a preference rejection after a newer Stop", async () => {
    let reject!: (error: unknown) => void;
    let refreshed = 0;
    const context = {
      runtimeChannelClosed: false, bootstrapPending: false,
      bootstrap: {}, connectionActionState: initialConnectionActionState(), isCurrentConnectionAction,
      appPreferences: null, ticConnectionMode: "personal", error: null,
      nativeClient: { setTicEgressMode: async () => ({}) },
      syncBindingPreferences: () => new Promise((_resolve, fail) => { reject = fail; }),
      refreshProbes: async () => {}, commandCode, commandMessage,
      restore: async () => { refreshed++; },
    };
    const pending = executePageFunction("setTicEgressMode", context, { currentTarget: { value: "prefer_ipv6" } });
    await Promise.resolve();
    context.connectionActionState = beginConnectionStop(context.connectionActionState).state;
    reject({ code: "binding_conflict" });
    await pending;
    expect(refreshed).toBe(0);
  });

  it("discards a bootstrap refresh overtaken by Stop without clearing its busy state", async () => {
    const { context } = fixture();
    let complete!: (value: unknown) => void;
    let applied = 0;
    Object.assign(context, {
      startupRetry: { cancel: () => {}, checkpoint: () => () => true }, startupPending: false, refreshPending: false,
      diagnosticsStatus: null, startupSlow: false, startupTimer: null,
      window: { setTimeout: () => 1, clearTimeout: () => {} },
      applyBootstrap: async () => { applied++; },
    });
    Object.assign(context.nativeClient, { bootstrap: () => new Promise((resolve) => { complete = resolve; }) });
    const pending = executePageFunction("restore", context);
    context.connectionActionState = beginConnectionStop(context.connectionActionState).state;
    context.busy = true;
    context.phase = "stopping";
    complete({ binding: null });
    await pending;
    expect(applied).toBe(0);
    expect(context.phase).toBe("stopping");
    expect(context.busy).toBe(true);
  });

  it.each(["signed_out", "authentication_outcome_unknown"])("shows explicit Login after bootstrap reports %s", async (code) => {
    const { context } = fixture();
    let passwordSubmissions = 0;
    Object.assign(context, {
      startupRetry: { cancel: () => {}, schedule: () => {}, checkpoint: () => () => true }, startupPending: false, refreshPending: false,
      retryPendingStartup: () => {},
      diagnosticsStatus: null, startupSlow: false, startupTimer: null,
      window: { setTimeout: () => 1, clearTimeout: () => {} },
      nativeClient: { bootstrap: async () => { throw { code }; }, recordStartupStage: () => {},
        login: () => { passwordSubmissions++; } },
    });
    await executePageFunction("restore", context);
    expect(context.view).toBe("sign_in");
    expect(context.phase).toBe("signed_out");
    expect(context.error).toBe(code === "signed_out" ? null : commandMessage({ code }, "login"));
    expect(passwordSubmissions).toBe(0);
  });

  it("discards the bootstrap state read if Stop takes ownership while it waits", async () => {
    const { context, reply, state } = fixture();
    Object.assign(context, {
      startupRetry: { cancel: () => {}, checkpoint: () => () => true }, startupPending: false,
      selectedLayer: "tic", ticConnectionMode: "personal", routeMode: "via_tak",
      refreshUpdateStatus: () => {}, refreshUpdateOffer: () => {}, refreshNotifications: () => {}, refreshRuntimeStatus: async () => {},
      refreshProbes: async () => {},
    });
    const response = { defaults: { layer: "tic", tic_connection_mode: "personal", route_mode: "via_tak" },
      update: { required: false }, access: { can_connect: true }, binding: {} };
    const pending = executePageFunction("applyBootstrap", context, response);
    context.connectionActionState = beginConnectionStop(context.connectionActionState).state;
    context.busy = true;
    context.phase = "stopping";
    reply({ ...state, phase: "ready" });
    await pending;
    expect(context.phase).toBe("stopping");
  });

  it("applies a current bootstrap even when reactive state wraps the response", async () => {
    const { context, reply, state } = fixture();
    let stored = context.bootstrap;
    Object.defineProperty(context, "bootstrap", {
      get: () => stored,
      set: (value) => { stored = new Proxy(value, {}); },
    });
    Object.assign(context, {
      startupRetry: { cancel: () => {}, checkpoint: () => () => true }, startupPending: false,
      selectedLayer: "tic", ticConnectionMode: "personal", routeMode: "via_tak",
      refreshUpdateStatus: () => {}, refreshUpdateOffer: () => {}, refreshNotifications: () => {}, refreshRuntimeStatus: async () => {},
      refreshProbes: async () => {},
    });
    const response = { defaults: { layer: "tic", tic_connection_mode: "personal", route_mode: "via_tak" },
      update: { required: false }, access: { can_connect: true }, binding: {} };
    const pending = executePageFunction("applyBootstrap", context, response);
    reply(state);
    await pending;
    expect(context.phase).toBe("connected");
  });

  it.each(["peer_binding_required", "binding_conflict"])("refreshes after Start rejects %s without retrying Start", async (code) => {
    const { context } = fixture();
    let starts = 0;
    let refreshed = 0;
    Object.assign(context, {
      bootstrap: { device: { id: "own-device", platform: "windows" }, binding: {} },
      connectionAction: "start", runtimeStatus: null, splitTunnelBlocksStart: false,
      runtimeStartBlocked: () => false, selectedLayer: "tic", ticConnectionMode: "dynamic",
      routeMode: "via_tak", selectedEgressMode: "ipv4", antivirusStartFailure: false,
      prepareConnectionStartForPlatform, canBeginConnectionAction, beginConnectionStart,
      beginConnectionStop, finishConnectionStart, finishConnectionStop,
      pendingBindingPreferenceRequest: () => ({ expected_binding_id: "old" }),
      waitForSettlement: async () => {}, START_FAILURE_DIAGNOSTICS_UI_TIMEOUT_MILLIS: 10,
      restore: async () => { refreshed++; context.phase = "needs_peer_binding"; context.view = "peer_selection"; },
    });
    Object.assign(context.nativeClient, {
      prepareTunnel: async () => {},
      start: async () => { starts++; throw { code }; },
      state: async () => ({ phase: "ready", connection: null }),
      queueStartFailureDiagnostics: async () => {},
    });
    await toggle(context);
    expect(refreshed).toBe(1);
    expect(starts).toBe(1);
    expect(context.view).toBe("peer_selection");
    expect(context.busy).toBe(false);
  });
});


describe("binding preferences across native Start", () => {
  function bindingFixture() {
    const { context } = fixture();
    let server = { id: "binding-1", peer_id: "peer-1", preferred_layer: "stray",
      tic_connection_mode: "dynamic", route_mode: "standalone", egress_mode: "ipv4" };
    const requests: any[] = [];
    const c: any = Object.assign(context, {
      startupRetry: { cancel: () => {}, checkpoint: () => () => true }, pinnedStray: null,
      bootstrap: { device: { id: "own-device", platform: "android" }, binding: { ...server } },
      connectionAction: "start", runtimeStatus: null, splitTunnelBlocksStart: false,
      runtimeStartBlocked: () => false, selectedLayer: "tic", ticConnectionMode: "dynamic",
      routeMode: "via_tak", selectedEgressMode: "ipv4", antivirusStartFailure: false,
      appPreferences: { dynamicTicEgressMode: "ipv4", personalTicEgressMode: "ipv4" },
      prepareConnectionStartForPlatform, canBeginConnectionAction, beginConnectionStart,
      beginConnectionStop, finishConnectionStart, finishConnectionStop,
      connectionEgressMode, bindingPreferenceUpdateRequest,
      waitForSettlement: async () => {}, START_FAILURE_DIAGNOSTICS_UI_TIMEOUT_MILLIS: 10,
      restore: async () => {},
    });
    c.pendingBindingPreferenceRequest = () => executePageFunction("pendingBindingPreferenceRequest", c);
    Object.assign(c.nativeClient, {
      prepareTunnel: async () => {},
      start: async (request: any) => {
        requests.push(request);
        if (request.bindingRequest) {
          expect(request.bindingRequest.expected_binding_id).toBe(server.id);
          expect(request.bindingRequest.peer_id).toBe(server.peer_id);
          server = { ...server, ...request.bindingRequest };
        }
        return { status: "connected", connection: { layer: request.layer }, nextRetryAtUnix: null };
      },
      stop: async () => null,
      state: async () => ({ phase: "ready", connection: null, connectionIntentStatus: "none" }),
      queueStartFailureDiagnostics: async () => {},
    });
    return { c, requests, get server() { return server; } };
  }

  it.each(["connected", "recovering", "failed"])("saves the return to Stray after %s Start", async (outcome) => {
    const f = bindingFixture();
    const start = f.c.nativeClient.start;
    f.c.nativeClient.start = async (request: any) => {
      const result = await start(request); // Binding can commit before the tunnel outcome.
      if (f.requests.length !== 1) return result;
      if (outcome === "failed") throw { code: "temporarily_unavailable" };
      return { ...result, status: outcome };
    };
    await toggle(f.c);
    expect(f.server.preferred_layer).toBe("tic");
    f.c.connectionAction = "stop";
    await toggle(f.c);
    f.c.connectionAction = "start";
    f.c.selectedLayer = "stray";
    f.c.routeMode = "standalone";
    await toggle(f.c);
    expect(f.requests[1].bindingRequest).toMatchObject({ preferred_layer: "stray",
      expected_binding_id: "binding-1", peer_id: "peer-1" });
    expect(f.server.preferred_layer).toBe("stray");
    expect(f.c.error).toBeNull();
  });

  it("does not skip restoring dynamic Tic after a personal Start", async () => {
    const f = bindingFixture();
    Object.assign(f.c.bootstrap.binding, { preferred_layer: "tic", route_mode: "via_tak" });
    f.c.ticConnectionMode = "personal";
    await toggle(f.c);
    f.c.connectionAction = "stop";
    await toggle(f.c);
    f.c.connectionAction = "start";
    f.c.ticConnectionMode = "dynamic";
    await toggle(f.c);
    expect(f.requests[1].bindingRequest?.tic_connection_mode).toBe("dynamic");
    expect(f.server.tic_connection_mode).toBe("dynamic");
  });

  it("saves the desired mode even when a native bind changed it after bootstrap", async () => {
    const f = bindingFixture();
    f.server.preferred_layer = "tic";
    f.server.route_mode = "via_tak";
    f.c.selectedLayer = "stray";
    f.c.routeMode = "standalone";
    await toggle(f.c);
    expect(f.server.preferred_layer).toBe("stray");
    expect(f.requests[0].bindingRequest).toMatchObject({ expected_binding_id: "binding-1",
      peer_id: "peer-1", preferred_layer: "stray" });
  });

  it("does not dispatch Start if preparation was cancelled", async () => {
    const f = bindingFixture();
    f.c.nativeClient.prepareTunnel = async () => {
      f.c.connectionActionState = beginConnectionStop(f.c.connectionActionState).state;
    };
    await toggle(f.c);
    expect(f.requests).toHaveLength(0);
  });

  it.each([
    ["connecting", "recovering"], ["connected", "none"],
    ["error", "blocked_terminal"], ["ready", "none"],
  ])("restores Stray after UI recreation while native state is %s/%s", async (phase, intentStatus) => {
    const first = bindingFixture();
    const commitBinding = first.c.nativeClient.start;
    let pendingRequest: any;
    first.c.nativeClient.start = async (request: any) => {
      pendingRequest = request;
      return { status: "recovering", connection: null, nextRetryAtUnix: 42 };
    };
    await toggle(first.c);
    expect(first.server.preferred_layer).toBe("stray");

    // A different page instance bootstraps before the independent native bind
    // commits. The state reply alone cannot prove which preferences were saved.
    const second = bindingFixture();
    let nativePhase = phase;
    Object.assign(second.c, { startupPending: false,
      refreshUpdateStatus: () => {}, refreshUpdateOffer: () => {}, refreshNotifications: () => {},
      refreshRuntimeStatus: async () => {}, refreshProbes: async () => {},
    });
    second.c.nativeClient.state = async () => ({ phase: nativePhase, connection: null,
      connectionIntentStatus: intentStatus, nextRetryAtUnix: null });
    await executePageFunction("applyBootstrap", second.c, {
      ...second.c.bootstrap, defaults: { layer: "stray", tic_connection_mode: "dynamic", route_mode: "standalone" },
      access: { can_connect: true, state: "active" }, update: { required: false }, pinned_stray: null,
    });
    await commitBinding(pendingRequest);
    expect(first.server.preferred_layer).toBe("tic");
    second.c.nativeClient.stop = async () => { nativePhase = "ready"; return null; };
    second.c.connectionAction = "stop";
    await toggle(second.c);
    let repeatedRequest: any;
    second.c.nativeClient.start = async (request: any) => {
      repeatedRequest = request;
      nativePhase = "connected";
      return commitBinding(request);
    };
    second.c.connectionAction = "start";
    await toggle(second.c);
    expect(first.server.preferred_layer).toBe("stray");
    expect(repeatedRequest.bindingRequest).toMatchObject({ expected_binding_id: "binding-1",
      peer_id: "peer-1", preferred_layer: "stray" });
    expect(second.c.error).toBeNull();
  });

  it("retries the desired preferences even if a rejected Start did not commit the bind", async () => {
    const f = bindingFixture();
    const start = f.c.nativeClient.start;
    f.c.nativeClient.start = async () => { throw { code: "temporarily_unavailable" }; };
    await toggle(f.c);
    expect(f.server.preferred_layer).toBe("stray");
    f.c.nativeClient.start = start;
    f.c.selectedLayer = "stray";
    f.c.routeMode = "standalone";
    await toggle(f.c);
    expect(f.requests[0].bindingRequest).toMatchObject({ preferred_layer: "stray",
      expected_binding_id: "binding-1" });
  });

  it("never constructs a new binding or reuses an old binding ID from uncertain preferences", async () => {
    const f = bindingFixture();
    await toggle(f.c);
    f.c.bootstrap = { device: { id: "another-device", platform: "android" }, binding: null };
    expect(f.c.pendingBindingPreferenceRequest()).toBeNull();
    f.c.bootstrap.binding = { ...f.server, id: "binding-2", peer_id: "peer-2" };
    expect(f.c.pendingBindingPreferenceRequest()).toMatchObject({ expected_binding_id: "binding-2",
      peer_id: "peer-2" });
  });

  it("does not trust the old snapshot after Stop overtakes a dispatched Start", async () => {
    const f = bindingFixture();
    let finish!: (value: unknown) => void;
    let dispatched!: () => void;
    const started = new Promise<void>(resolve => { dispatched = resolve; });
    const start = f.c.nativeClient.start;
    f.c.nativeClient.start = async (request: any) => {
      await start(request);
      return new Promise(resolve => { finish = resolve; dispatched(); });
    };
    const pending = toggle(f.c);
    await started;
    f.c.connectionActionState = beginConnectionStop(f.c.connectionActionState).state;
    f.c.phase = "stopping";
    finish({ status: "connected", connection: { layer: "tic" }, nextRetryAtUnix: null });
    await pending;
    expect(f.c.phase).toBe("stopping");
    f.c.selectedLayer = "stray";
    f.c.routeMode = "standalone";
    expect(f.c.pendingBindingPreferenceRequest()).toMatchObject({ preferred_layer: "stray",
      expected_binding_id: "binding-1" });
  });
});

describe("desktop async Stop", () => {
  it("keeps stopping until the authoritative state reply", async () => {
    const { context, reply, state } = fixture();
    let accepted!: () => void;
    let stateRequested!: () => void;
    const requested = new Promise<void>(resolve => { stateRequested = resolve; });
    const readState = context.nativeClient.state;
    Object.assign(context, {
      phase: "connected", connectionAction: "stop", splitTunnelBlocksStart: false, runtimeStatus: null,
      bootstrap: { device: { id: "own-device", platform: "windows" }, binding: {} },
      canBeginConnectionAction, beginConnectionStart, beginConnectionStop, finishConnectionStart, finishConnectionStop,
    });
    Object.assign(context.nativeClient, {
      stop: () => new Promise<void>(resolve => { accepted = resolve; }),
      state: () => { stateRequested(); return readState(); },
    });
    const pending = toggle(context);
    const immediatePhase = context.phase;
    accepted();
    await requested;
    const acceptedPhase = context.phase;
    reply({ ...state, phase: "ready" });
    await pending;
    expect(immediatePhase).toBe("stopping");
    expect(acceptedPhase).toBe("stopping");
    expect(context.phase).toBe("ready");
  });
});


describe("Windows Defender repair and transport warning", () => {
  function findBannerBlock(node: any): any {
    if (!node || typeof node !== "object") return null;
    if (node.type === "IfBlock" && node.consequent.nodes.some((child: any) => child.type === "RegularElement"
      && child.name === "section" && child.attributes.some((a: any) => a.name === "class"
        && a.value?.some((v: any) => v.data === "defender-banner")))) return node;
    for (const child of Object.values(node)) {
      for (const value of Array.isArray(child) ? child : [child]) {
        const found = findBannerBlock(value);
        if (found) return found;
      }
    }
    return null;
  }
  const block = findBannerBlock(template.fragment);
  const test = block.test as typeof block.test & { start: number; end: number };
  const helpers = ast.statements.filter((node) => ts.isFunctionDeclaration(node)
    && ["usesLegacyAwgDll", "defenderBannerVisible"].includes(node.name?.text ?? ""))
    .map((node) => node.getText(ast)).join("\n");
  const visible = new Function("context", `with (context) { ${ts.transpile(helpers,
    { target: ts.ScriptTarget.ES2022 })}; return !!(${page.slice(test.start, test.end)}); }`);
  const feedback = block.alternate?.nodes.find((node: any) => node.type === "IfBlock")?.test;
  const feedbackVisible = new Function("context", `with (context) { ${ts.transpile(helpers,
    { target: ts.ScriptTarget.ES2022 })}; return !!(${feedback ? page.slice(feedback.start, feedback.end) : "false"}); }`);
  const blockerDeclaration = ast.statements.filter(ts.isVariableStatement)
    .flatMap((node) => [...node.declarationList.declarations])
    .find((node) => node.name.getText(ast) === "reportedThirdPartyBlocker")!;
  const blockerExpression = (blockerDeclaration.initializer as ts.CallExpression).arguments[0].getText(ast);
  const readBlocker = new Function("context", `with (context) { return (${blockerExpression}); }`);
  function defenderFixture(): any {
    return {
      phase: "ready", selectedLayer: "stray", connection: null,
      desktopActiveSlot: null, reserveState: null, desktopTunnelBackend: "legacy",
      runtimeChannelClosed: false,
      appPreferences: { useReserveConnection: false },
      reportedThirdPartyBlocker: null,
      windowsDefender: { supported: true, state: "missing", dllPresent: true },
      defenderRepairBusy: false, defenderRepairMessage: null,
      defenderStatusRevision: 0,
      nativeClient: { repairWindowsDefender: async () => ({ supported: true, state: "missing", dllPresent: true }) },
    };
  }
  it("warns for the selected legacy DLL transport and a missing component", () => {
    const c = defenderFixture();
    expect(visible(c)).toBe(true);
    c.windowsDefender.state = "excluded";
    expect(visible(c)).toBe(false);
    c.windowsDefender.dllPresent = false;
    expect(visible(c)).toBe(true);
  });
  it("does not warn about the DLL for a prospective reserve worker or TIC", () => {
    const c = defenderFixture();
    c.appPreferences.useReserveConnection = true;
    expect(visible(c)).toBe(false);
    c.appPreferences.useReserveConnection = false;
    c.selectedLayer = "tic";
    expect(visible(c)).toBe(false);
  });
  it.each(["warming", "ready", "unavailable", "failover", "degraded"])("uses actual worker state %s after preferences change", (reserve) => {
    const c = defenderFixture();
    Object.assign(c, { phase: "connected", connection: { layer: "stray" }, reserveState: reserve, desktopTunnelBackend: "worker" });
    expect(visible(c)).toBe(false);
    c.windowsDefender.dllPresent = false;
    expect(visible(c)).toBe(false);
  });
  it("uses the actual active slot before reserve status arrives", () => {
    const c = defenderFixture();
    Object.assign(c, { phase: "connected", connection: { layer: "stray" }, desktopActiveSlot: "A", desktopTunnelBackend: "worker" });
    expect(visible(c)).toBe(false);
  });
  it("does not hide a running legacy DLL warning when next-start preferences change", () => {
    const c = defenderFixture();
    Object.assign(c, { phase: "connected", connection: { layer: "stray" }, selectedLayer: "tic" });
    c.appPreferences.useReserveConnection = true;
    expect(visible(c)).toBe(true);
  });
  it.each([null, undefined, "invalid"])("does not infer legacy from an unknown initial backend marker %s", (backend) => {
    const c = defenderFixture();
    Object.assign(c, { phase: "connected", connection: { layer: "stray", lease_id: "worker" }, desktopTunnelBackend: backend });
    expect(visible(c)).toBe(false);
  });
  it.each([null, "worker"])("does not label a pending connection with backend %s as legacy", (backend) => {
    const c = defenderFixture();
    Object.assign(c, { phase: "connecting", desktopTunnelBackend: backend });
    expect(visible(c)).toBe(false);
  });
  it("uses next-start preferences after a worker has stopped", () => {
    const c = defenderFixture();
    Object.assign(c, { phase: "ready", desktopTunnelBackend: "worker" });
    expect(visible(c)).toBe(true);
  });
  it.each([["legacy", true], ["worker", false], [null, false]])("uses confirmed backend %s rather than next-start preferences in error", (backend, warning) => {
    const c = defenderFixture();
    Object.assign(c, { phase: "error", connection: { layer: "stray" }, desktopTunnelBackend: backend });
    c.appPreferences.useReserveConnection = backend === "legacy";
    expect(visible(c)).toBe(warning);
  });
  it("keeps a successful worker Start unknown after two non-EOF state failures", async () => {
    const f = fixture();
    const c: any = Object.assign(f.context, defenderFixture(), {
      bootstrap: { device: { id: "own-device", platform: "windows" }, binding: {} },
      connectionAction: "start", runtimeStatus: null, splitTunnelBlocksStart: false,
      runtimeStartBlocked: () => false, ticConnectionMode: "dynamic",
      routeMode: "standalone", selectedEgressMode: "ipv4", antivirusStartFailure: false,
      prepareConnectionStartForPlatform, canBeginConnectionAction, beginConnectionStart,
      beginConnectionStop, finishConnectionStart, finishConnectionStop,
      pendingBindingPreferenceRequest: () => null,
    });
    c.appPreferences.useReserveConnection = true;
    let finishStart!: (value: unknown) => void;
    let startRequested!: () => void;
    const requested = new Promise<void>(resolve => { startRequested = resolve; });
    c.nativeClient.start = () => {
      startRequested();
      return new Promise(resolve => { finishStart = resolve; });
    };
    let reads = 0;
    c.nativeClient.state = async () => { reads++; throw { code: "tunnel_failed" }; };
    const pending = toggle(c);
    await requested;
    // The new preference belongs to the next connection only.
    c.appPreferences.useReserveConnection = false;
    finishStart({ status: "connected", connection: { layer: "stray", lease_id: "worker" }, nextRetryAtUnix: null });
    await pending;
    expect(reads).toBe(2);
    expect(c.phase).toBe("connected");
    expect(c.snapshotStale).toBe(true);
    expect(c.error).toBeNull();
    expect(c.runtimeChannelClosed).toBe(false);
    expect(c.connection.lease_id).toBe("worker");
    expect(c.desktopTunnelBackend).toBeNull();
    expect(c.busy).toBe(false);
    expect(visible(c)).toBe(false);
    c.connectionAction = primaryAction(c);
    expect(buttonLabel(c)).toBe("Стоп");
    expect(canBeginConnectionAction(c.connectionActionState, c.busy,
      c.connectionAction === "stop", c.snapshotStale)).toBe(true);

    c.nativeClient.state = async () => ({ ...f.state, connection: c.connection, desktopTunnelBackend: "worker" });
    await synchronize(c, false);
    expect(c.snapshotStale).toBe(false);
    expect(c.desktopTunnelBackend).toBe("worker");
    expect(visible(c)).toBe(false);
  });
  it.each([["worker", false], ["legacy", true], [null, false]])("keeps backend %s unknown after runtime channel closure", (backend, before) => {
    const f = fixture();
    const c: any = Object.assign(f.context, defenderFixture(), {
      phase: "connected", connection: { layer: "stray" }, desktopTunnelBackend: backend,
    });
    // This preference applies to the next Start, not the unobserved runtime.
    c.appPreferences.useReserveConnection = false;
    expect(visible(c)).toBe(before);
    executePageFunction("applyRuntimeChannelClosure", c, { code: "runtime_channel_closed" });
    expect(c.runtimeChannelClosed).toBe(true);
    expect(c.phase).toBe("error");
    expect(c.desktopTunnelBackend).toBeNull();
    expect(visible(c)).toBe(false);
  });
  it.each(["worker", "replacement"])("keeps worker status loss unknown and recognizes confirmed legacy lease %s", async (nextLease) => {
    const f = fixture();
    const c: any = Object.assign(f.context, defenderFixture());
    let current: any = { ...f.state, phase: "connected", connection: { layer: "stray", lease_id: "worker" },
      reserveState: "ready", desktopActiveSlot: "A", desktopTunnelBackend: "worker" };
    c.nativeClient.state = async () => current;
    c.readDesktopActiveSlot = (value: unknown) => executePageFunction("readDesktopActiveSlot", c, value);
    await synchronize(c);
    expect(visible(c)).toBe(false);
    // The native timeout/error reply omits both slot and backend. Actual async
    // reconciliation must retire old values rather than guess a legacy DLL.
    current = { ...current, reserveState: null, desktopActiveSlot: undefined, desktopTunnelBackend: undefined };
    c.appPreferences.useReserveConnection = false;
    await synchronize(c);
    expect(c.desktopTunnelBackend).toBeNull();
    expect(visible(c)).toBe(false);
    // A new confirmed legacy start must not inherit the old worker kind,
    // even when a pinned connection reuses the same lease identifier.
    current = { ...current, connection: { layer: "stray", lease_id: nextLease }, desktopTunnelBackend: "legacy" };
    c.appPreferences.useReserveConnection = true;
    await synchronize(c);
    expect(c.desktopTunnelBackend).toBe("legacy");
    expect(visible(c)).toBe(true);
  });
  it("uses a confirmed legacy reply even if an error path retains old reserve presentation", () => {
    const c = defenderFixture();
    Object.assign(c, { phase: "connected", connection: { layer: "stray" }, reserveState: "ready", desktopActiveSlot: "A" });
    expect(visible(c)).toBe(true);
  });
  it("keeps a specifically reported antivirus blocker visible", () => {
    const c = defenderFixture();
    Object.assign(c, { desktopActiveSlot: "B", reserveState: "ready", antivirusStartFailure: true,
      activeThirdPartyAntivirus: { name: "Test AV" } });
    c.reportedThirdPartyBlocker = readBlocker(c);
    expect(visible(c)).toBe(true);
    c.runtimeChannelClosed = true;
    expect(visible(c)).toBe(true);
  });
  it.each(["missing", "unavailable", "inactive"])("does not report successful repair for %s status", async (state) => {
    const c = defenderFixture();
    c.nativeClient.repairWindowsDefender = async () => ({ supported: true, state, dllPresent: true });
    await executePageFunction("repairWindowsDefender", c);
    expect(c.windowsDefender.state).toBe(state);
    expect(c.defenderRepairMessage).not.toMatch(/Исключение добавлено|готов к запуску/);
    expect(c.defenderRepairBusy).toBe(false);
    expect(visible(c) || feedbackVisible(c)).toBe(true);
  });
  it.each(["missing", "unavailable", "inactive"])("keeps explicit %s repair feedback after an accepted unknown transport reply", async (state) => {
    const f = fixture();
    const c: any = Object.assign(f.context, defenderFixture(), {
      phase: "connected", connection: { layer: "stray", lease_id: "legacy" },
    });
    c.nativeClient.repairWindowsDefender = async () => ({ supported: true, state, dllPresent: true });
    await executePageFunction("repairWindowsDefender", c);
    expect(visible(c) || feedbackVisible(c)).toBe(true);
    c.nativeClient.state = async () => ({ ...f.state, phase: "connected", connection: c.connection,
      reserveState: null, desktopTunnelBackend: undefined });
    await synchronize(c);
    expect(c.desktopTunnelBackend).toBeNull();
    expect(c.defenderRepairBusy).toBe(false);
    expect(c.defenderRepairMessage).toBeTruthy();
    expect(visible(c)).toBe(false);
    expect(feedbackVisible(c)).toBe(true);
  });
  it.each(["defender_exclusion_repair_cancelled", "defender_exclusion_repair_failed"])("keeps explicit %s feedback under unknown transport", async (code) => {
    const f = fixture();
    const c: any = Object.assign(f.context, defenderFixture(), {
      phase: "connected", connection: { layer: "stray", lease_id: "legacy" }, commandMessage,
    });
    c.nativeClient.repairWindowsDefender = async () => { throw { code }; };
    c.nativeClient.windowsDefenderStatus = async () => c.windowsDefender;
    c.refreshWindowsDefender = () => executePageFunction("refreshWindowsDefender", c);
    await executePageFunction("repairWindowsDefender", c);
    c.nativeClient.state = async () => ({ ...f.state, phase: "connected", connection: c.connection,
      reserveState: null, desktopTunnelBackend: undefined });
    await synchronize(c);
    expect(c.defenderRepairMessage).toBe(commandMessage({ code }, "start"));
    expect(visible(c)).toBe(false);
    expect(feedbackVisible(c)).toBe(true);
    expect(c.defenderRepairBusy).toBe(false);
  });
  it("reports success only for a confirmed exclusion with an intact component", async () => {
    const c = defenderFixture();
    c.nativeClient.repairWindowsDefender = async () => ({ supported: true, state: "excluded", dllPresent: true });
    await executePageFunction("repairWindowsDefender", c);
    expect(visible(c) || feedbackVisible(c)).toBe(false);
    c.nativeClient.repairWindowsDefender = async () => ({ supported: true, state: "excluded", dllPresent: false });
    await executePageFunction("repairWindowsDefender", c);
    expect(c.defenderRepairMessage).not.toMatch(/готов к запуску/);
    expect(c.defenderRepairMessage).toMatch(/восстановить/);
  });
  it.each(["before", "after"])("keeps missing-component repair feedback when backend becomes unknown %s repair", async (order) => {
    const f = fixture();
    const c: any = Object.assign(f.context, defenderFixture(), {
      phase: "connected", connection: { layer: "stray", lease_id: "legacy" },
    });
    c.nativeClient.repairWindowsDefender = async () => ({ supported: true, state: "excluded", dllPresent: false });
    c.nativeClient.state = async () => ({ ...f.state, phase: "connected", connection: c.connection,
      reserveState: null, desktopTunnelBackend: undefined });
    if (order === "before") await synchronize(c);
    await executePageFunction("repairWindowsDefender", c);
    if (order === "after") await synchronize(c);
    expect(c.desktopTunnelBackend).toBeNull();
    expect(c.defenderRepairMessage).toMatch(/восстановить/);
    expect(c.defenderRepairBusy).toBe(false);
    expect(visible(c)).toBe(false);
    expect(feedbackVisible(c)).toBe(true);
  });
  it("does not reveal completed repair success after a later missing-component status", async () => {
    const c = defenderFixture();
    Object.assign(c, { phase: "connected", desktopTunnelBackend: "worker" });
    c.nativeClient.repairWindowsDefender = async () => ({ supported: true, state: "excluded", dllPresent: true });
    await executePageFunction("repairWindowsDefender", c);
    expect(visible(c) || feedbackVisible(c)).toBe(false);
    c.nativeClient.windowsDefenderStatus = async () => ({ supported: true, state: "excluded", dllPresent: false });
    await executePageFunction("refreshWindowsDefender", c);
    expect(c.windowsDefender.dllPresent).toBe(false);
    expect(visible(c) || feedbackVisible(c)).toBe(false);
  });
  it.each(["missing", "unavailable"])("reconciles repair guidance with fresh %s status", async (state) => {
    const c = defenderFixture();
    Object.assign(c, { phase: "connected", desktopTunnelBackend: null });
    c.nativeClient.repairWindowsDefender = async () => ({ supported: true, state: "excluded", dllPresent: false });
    await executePageFunction("repairWindowsDefender", c);
    expect(feedbackVisible(c)).toBe(true);
    c.nativeClient.windowsDefenderStatus = async () => ({ supported: true, state, dllPresent: state === "missing" });
    await executePageFunction("refreshWindowsDefender", c);
    expect(c.defenderRepairMessage).not.toMatch(/Исключение подтверждено|переустановите/);
    expect(feedbackVisible(c)).toBe(true);
  });
  it("does not restore obsolete reinstall guidance after a healthy status resolves it", async () => {
    const c = defenderFixture();
    Object.assign(c, { phase: "connected", desktopTunnelBackend: null });
    c.nativeClient.repairWindowsDefender = async () => ({ supported: true, state: "excluded", dllPresent: false });
    await executePageFunction("repairWindowsDefender", c);
    c.nativeClient.windowsDefenderStatus = async () => ({ supported: true, state: "excluded", dllPresent: true });
    await executePageFunction("refreshWindowsDefender", c);
    expect(feedbackVisible(c)).toBe(false);
    c.nativeClient.windowsDefenderStatus = async () => ({ supported: true, state: "missing", dllPresent: true });
    await executePageFunction("refreshWindowsDefender", c);
    expect(feedbackVisible(c)).toBe(false);
  });
  it.each(["before", "during"])("does not overwrite a newer Repair result with a status request started %s Repair", async (order) => {
    const c = defenderFixture();
    Object.assign(c, { phase: "connected", desktopTunnelBackend: null });
    let finishStatus!: (value: unknown) => void;
    c.nativeClient.windowsDefenderStatus = () => new Promise(resolve => { finishStatus = resolve; });
    let pending: any;
    if (order === "before") pending = executePageFunction("refreshWindowsDefender", c);
    let finishRepair!: (value: unknown) => void;
    c.nativeClient.repairWindowsDefender = () => new Promise(resolve => { finishRepair = resolve; });
    const repair = executePageFunction("repairWindowsDefender", c);
    if (order === "during") pending = executePageFunction("refreshWindowsDefender", c);
    finishRepair({ supported: true, state: "excluded", dllPresent: false });
    await repair;
    finishStatus({ supported: true, state: "excluded", dllPresent: true });
    await pending;
    expect(c.windowsDefender.dllPresent).toBe(false);
    expect(feedbackVisible(c)).toBe(true);
  });
  it.each(["older", "newer"])("keeps the latest requested status when the %s reply completes first", async (first) => {
    const c = defenderFixture();
    const replies: Array<(value: unknown) => void> = [];
    c.nativeClient.windowsDefenderStatus = () => new Promise(resolve => { replies.push(resolve); });
    const older = executePageFunction("refreshWindowsDefender", c);
    const newer = executePageFunction("refreshWindowsDefender", c);
    const oldStatus = { supported: true, state: "excluded", dllPresent: false };
    const newStatus = { supported: true, state: "unavailable", dllPresent: true };
    if (first === "older") { replies[0](oldStatus); await older; replies[1](newStatus); }
    else { replies[1](newStatus); await newer; replies[0](oldStatus); }
    await Promise.all([older, newer]);
    expect(c.windowsDefender).toEqual(newStatus);
  });
  it("preserves a newer Repair error when an older status request completes", async () => {
    const c = defenderFixture();
    Object.assign(c, { phase: "connected", desktopTunnelBackend: null, commandMessage });
    c.nativeClient.repairWindowsDefender = async () => ({ supported: true, state: "excluded", dllPresent: false });
    await executePageFunction("repairWindowsDefender", c);
    let finishStatus!: (value: unknown) => void;
    let reads = 0;
    c.nativeClient.windowsDefenderStatus = () => ++reads === 1
      ? new Promise(resolve => { finishStatus = resolve; })
      : Promise.reject({ code: "tunnel_failed" });
    const pending = executePageFunction("refreshWindowsDefender", c);
    c.nativeClient.repairWindowsDefender = async () => { throw { code: "tunnel_failed" }; };
    c.refreshWindowsDefender = () => executePageFunction("refreshWindowsDefender", c);
    await executePageFunction("repairWindowsDefender", c);
    finishStatus({ supported: true, state: "unavailable", dllPresent: false });
    await pending;
    expect(c.defenderRepairMessage).toBe(commandMessage({ code: "tunnel_failed" }, "start"));
    expect(feedbackVisible(c)).toBe(true);
    expect(c.defenderRepairBusy).toBe(false);
  });
  it.each(["before", "during"])("preserves an identical newer Repair error when a status request starts %s Repair", async (order) => {
    const c = defenderFixture();
    Object.assign(c, { phase: "connected", desktopTunnelBackend: null, commandMessage });
    c.nativeClient.repairWindowsDefender = async () => { throw { code: "tunnel_failed" }; };
    c.nativeClient.windowsDefenderStatus = async () => { throw { code: "tunnel_failed" }; };
    c.refreshWindowsDefender = () => executePageFunction("refreshWindowsDefender", c);
    await executePageFunction("repairWindowsDefender", c);
    let finishStatus!: (value: unknown) => void;
    let reads = 0;
    c.nativeClient.windowsDefenderStatus = () => ++reads === 1
      ? new Promise(resolve => { finishStatus = resolve; })
      : Promise.reject({ code: "tunnel_failed" });
    let failRepair!: (reason: unknown) => void;
    c.nativeClient.repairWindowsDefender = () => new Promise((_, reject) => { failRepair = reject; });
    let pendingStatus: any;
    if (order === "before") pendingStatus = executePageFunction("refreshWindowsDefender", c);
    const pendingRepair = executePageFunction("repairWindowsDefender", c);
    if (order === "during") pendingStatus = executePageFunction("refreshWindowsDefender", c);
    failRepair({ code: "tunnel_failed" });
    await pendingRepair;
    finishStatus({ supported: true, state: "unavailable", dllPresent: false });
    await pendingStatus;
    expect(c.defenderRepairMessage).toBe(commandMessage({ code: "tunnel_failed" }, "start"));
    expect(feedbackVisible(c)).toBe(true);
    expect(c.defenderRepairBusy).toBe(false);
  });
  it.each(["defender_exclusion_repair_cancelled", "tunnel_failed"])("retains the current Repair error %s after a changed status refresh", async (code) => {
    const c = defenderFixture();
    Object.assign(c, { phase: "connected", desktopTunnelBackend: null, commandMessage });
    c.nativeClient.repairWindowsDefender = async () => { throw { code }; };
    c.nativeClient.windowsDefenderStatus = async () => ({ supported: true, state: "unavailable", dllPresent: false });
    c.refreshWindowsDefender = () => executePageFunction("refreshWindowsDefender", c);
    await executePageFunction("repairWindowsDefender", c);
    expect(c.defenderRepairMessage).toBe(commandMessage({ code }, "start"));
    expect(feedbackVisible(c)).toBe(true);
    expect(c.defenderRepairBusy).toBe(false);
  });
  it("does not hide a failed Repair behind an interim healthy status when confirmation fails", async () => {
    const c = defenderFixture();
    Object.assign(c, { commandMessage });
    let failRepair!: (reason: unknown) => void;
    c.nativeClient.repairWindowsDefender = () => new Promise((_, reject) => { failRepair = reject; });
    let reads = 0;
    c.nativeClient.windowsDefenderStatus = async () => {
      if (++reads === 1) return { supported: true, state: "excluded", dllPresent: true };
      throw { code: "tunnel_failed" };
    };
    c.refreshWindowsDefender = () => executePageFunction("refreshWindowsDefender", c);
    const pending = executePageFunction("repairWindowsDefender", c);
    await executePageFunction("refreshWindowsDefender", c);
    failRepair({ code: "tunnel_failed" });
    await pending;
    expect(c.defenderRepairMessage).toBe(commandMessage({ code: "tunnel_failed" }, "start"));
    expect(visible(c) || feedbackVisible(c)).toBe(true);
    expect(c.defenderRepairBusy).toBe(false);
  });
  it("hides repair failure feedback if a fresh post-failure check confirms an intact exclusion", async () => {
    const c = defenderFixture();
    Object.assign(c, { commandMessage });
    c.nativeClient.repairWindowsDefender = async () => { throw { code: "tunnel_failed" }; };
    c.nativeClient.windowsDefenderStatus = async () => ({ supported: true, state: "excluded", dllPresent: true });
    c.refreshWindowsDefender = () => executePageFunction("refreshWindowsDefender", c);
    await executePageFunction("repairWindowsDefender", c);
    expect(visible(c) || feedbackVisible(c)).toBe(false);
    expect(c.defenderRepairBusy).toBe(false);
  });
});
