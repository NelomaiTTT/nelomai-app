import { ownerDisagreesWithIdlePhase, type AppView, type ConnectionIntentStatus, type KillSwitchStatus, type Phase } from "./app-model";
import type { KillSwitchStatus as AndroidProtection } from "./kill-switch";

export const connectionPollMs = 1_000;

export function desktopStopNotice(
  status: Pick<KillSwitchStatus, "enabled" | "state"> | null,
  phase: Phase,
  intent: ConnectionIntentStatus,
  stopPending: boolean,
): "blocked" | "recovering" | "off" | "stopping" | "unknown" | null {
  // An actual block can outlive the tunnel. Keep its explicit release action.
  if (status?.state === "blocked") return intent === "recovering" ? "recovering" : "blocked";
  if (!status?.enabled) return null;
  if (status.state === "unknown") return "unknown";
  if (status.state !== "off" || stopPending) return null;
  if (phase === "stopping" && intent === "none") return "stopping";
  return phase === "connected" ? "off" : null;
}

export function visibleRuntimeWarning(
  warning: string | null, phase: Phase, intent: ConnectionIntentStatus, localStopPendingCleanup: boolean,
): string | null {
  if (warning !== "tunnel_runtime_stopped") return warning;
  return phase === "ready" && intent === "none" && !localStopPendingCleanup ? warning : null;
}

export function protectionCheckText(last: KillSwitchStatus["state"]): string {
  return last === "blocked"
    ? "При последней проверке интернет был заблокирован. Уточняем состояние"
    : "Проверяем состояние защиты";
}

// The account/upgrade gates still own admission. A failed action on an
// already admitted connection screen must not turn off state polling.
export function shouldObserveConnection(view: AppView, phase: Phase, intent: ConnectionIntentStatus): boolean {
  if (phase === "error") return view === "connection" && intent === "recovering";
  return view === "connection" && [
    "ready", "measuring", "connecting", "connected", "stopping", "server_unavailable",
  ].includes(phase);
}

export function needsProtectionReadback(status: Pick<KillSwitchStatus, "enabled" | "state"> | null): boolean {
  // A handshake can age out even while the same tunnel and slot are Running.
  return !status || status.enabled || status.state === "unknown" ||
    status.state === "blocked" || status.state === "armed";
}

export function connectionTransition(input: {
  phase: Phase;
  loggingOut: boolean;
  switching: boolean;
  stopping: boolean;
  localStopPendingCleanup: boolean;
  stale: boolean;
  androidProtection: Pick<AndroidProtection, "vpnActive"> | null;
  confirmedAndroidBlock?: boolean;
  desktopProtection?: Pick<KillSwitchStatus, "enabled" | "state" | "supported"> | null;
  desktopProtectionChecking?: boolean;
}): string | null {
  if (input.loggingOut) return "Выходим из аккаунта";
  if (input.stopping && !input.localStopPendingCleanup) return "Завершаем подключение";
  if (input.switching) return "Переключение версии";
  if (input.phase === "connected" && !input.localStopPendingCleanup && input.confirmedAndroidBlock) {
    return "Интернет заблокирован";
  }
  const protection = input.desktopProtection;
  if (input.phase === "connected" && !input.localStopPendingCleanup && protection?.state === "blocked") {
    return input.desktopProtectionChecking ? "Проверяем блокировку интернета" : "Интернет заблокирован";
  }
  if (input.stale) return "Проверяем состояние";
  // Native Stop can confirm closure before the independent protection
  // readback. Keep that stale status and metrics behind the same transition.
  if (input.localStopPendingCleanup) return "Туннель выключен";
  if (input.phase === "connected" && protection) {
    if (protection.state === "unknown" || (protection.enabled && protection.state !== "armed")) {
      return "Состояние защиты не подтверждено";
    }
  }
  const owner = input.androidProtection;
  if (owner && input.phase === "connected" && owner.vpnActive !== true) return "Статус VPN не подтверждён";
  if (ownerDisagreesWithIdlePhase(input.phase, owner?.vpnActive)) return "Уточняем состояние VPN";
  return null;
}

export interface ConnectionActionState {
  epoch: number;
  startBusy: boolean;
  cancelBusy: boolean;
}

export interface BegunConnectionAction {
  state: ConnectionActionState;
  token: number;
}

export interface RuntimeStateSync {
  pending: boolean;
  blocking: boolean;
}

export function initialRuntimeStateSync(): RuntimeStateSync {
  return { pending: false, blocking: false };
}

// Periodic observation must not flash/disable Start. A foreground wake or
// native event can promote the same request to a barrier without duplicating it.
export function beginRuntimeStateSync(
  state: RuntimeStateSync,
  foreground: boolean,
): { state: RuntimeStateSync; started: boolean } {
  return {
    state: { pending: true, blocking: state.blocking || foreground },
    started: !state.pending,
  };
}

export function initialConnectionActionState(): ConnectionActionState {
  return { epoch: 0, startBusy: false, cancelBusy: false };
}

export function canBeginConnectionAction(
  state: ConnectionActionState,
  globallyBusy: boolean,
  stopping: boolean,
  reconciling = false,
): boolean {
  if (reconciling && !stopping) return false;
  if (state.cancelBusy) return false;
  if (stopping && state.startBusy) return true;
  return !globallyBusy && !state.startBusy;
}

export function beginConnectionStart(
  state: ConnectionActionState,
): BegunConnectionAction {
  const epoch = state.epoch + 1;
  return {
    token: epoch,
    state: { epoch, startBusy: true, cancelBusy: state.cancelBusy },
  };
}

export function beginConnectionStop(
  state: ConnectionActionState,
): BegunConnectionAction {
  const epoch = state.epoch + 1;
  return {
    token: epoch,
    state: { epoch, startBusy: state.startBusy, cancelBusy: true },
  };
}

export function finishConnectionStart(
  state: ConnectionActionState,
): ConnectionActionState {
  return { ...state, startBusy: false };
}

export function finishConnectionStop(
  state: ConnectionActionState,
): ConnectionActionState {
  return { ...state, cancelBusy: false };
}

export function isCurrentConnectionAction(
  state: ConnectionActionState,
  token: number,
): boolean {
  return state.epoch === token;
}

export async function prepareConnectionStartForPlatform(
  platform: string,
  deviceId: string,
  prepareTunnel: (deviceId: string) => Promise<void>,
  isCurrent: () => boolean,
): Promise<boolean> {
  if (platform === "android") await prepareTunnel(deviceId);
  return isCurrent();
}
