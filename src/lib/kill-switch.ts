import { connectionPollMs } from "./connection-action";

export interface KillSwitchStatus {
  vpnActive: boolean | null;
  supported: boolean;
  enabled: boolean | null;
  disclosed: boolean;
  state: "off" | "armed" | "blocked" | "unknown";
  error: string | null;
  cause: string | null;
  externalLockdown: boolean | null;
}
export const killSwitchDisclosure = "Защита включается после успешного VPN-подключения. При сбое выбранный для VPN трафик будет заблокирован до восстановления или вашего Stop. Исключения split tunneling сохраняют прямой доступ. Защита не гарантируется после принудительной остановки, гибели VPN-процесса или перезагрузки устройства. Это не системная блокировка Android. Включить?";
export function unknownProtection(): KillSwitchStatus {
  return { vpnActive: null, supported: true, enabled: null, disclosed: false, state: "unknown", error: "protection_status_unavailable", cause: null, externalLockdown: null };
}
interface ProtectionApi {
  killSwitchStatus(checkSession?: boolean): Promise<KillSwitchStatus | null>;
  setKillSwitchPreference(enabled: boolean, confirmed: boolean): Promise<KillSwitchStatus>;
  stopProtection(): Promise<void>;
  retryProtectedConnection(): Promise<void>;
}
/** One polling stream, but Stop may supersede a hung settings request. */
export class KillSwitchControls {
  status: KillSwitchStatus | null = null;
  busy = false;
  private readChecking = false;
  // A mutation may already have stopped the VPN while its reply is pending.
  get checking(): boolean { return this.busy || this.readChecking; }
  private revision = 0;
  private polling = false;
  private readRevision = 0;
  constructor(private api: ProtectionApi, private changed: () => void) {}
  async refresh(force = false, checkSession = false): Promise<void> {
    if (!force && (this.polling || this.busy)) return;
    const revision = this.revision;
    const readRevision = ++this.readRevision;
    this.polling = true;
    if (force) {
      this.readChecking = true;
      this.changed();
    }
    const started = performance.now();
    const current = () => revision === this.revision && readRevision === this.readRevision;
    let stale = false;
    const expiry = setTimeout(() => {
      if (!current()) return;
      this.readChecking = true;
      this.changed();
    }, connectionPollMs);
    try {
      const status = await this.api.killSwitchStatus(checkSession);
      if (!current()) return;
      // Keep Stop and the last known block visible, but a delayed sample
      // cannot prove that enforcement or the block is still in effect.
      stale = performance.now() - started >= connectionPollMs &&
        (status?.state === "armed" || status?.state === "blocked" ||
          (status?.state === "off" && status.vpnActive === true));
      if (stale && this.status?.state === "blocked" && status?.state !== "blocked" && !status?.error) return;
      this.status = status;
    } catch {
      if (current()) this.status = unknownProtection();
    } finally {
      clearTimeout(expiry);
      if (readRevision === this.readRevision) {
        this.polling = false;
        this.readChecking = stale;
      }
      this.changed();
    }
  }
  reset(): void {
    ++this.revision;
    ++this.readRevision;
    this.polling = false;
    this.readChecking = false;
    this.busy = false;
    this.status = null;
    this.changed();
  }
  async setEnabled(enabled: boolean, confirm: (message: string) => boolean): Promise<void> {
    if (this.busy || !this.status?.supported || this.status.enabled === null) return;
    if (enabled && !this.status.disclosed && !confirm(killSwitchDisclosure)) return;
    const localStop = !enabled && ["blocked", "unknown"].includes(this.status.state);
    if (localStop &&
        !confirm("VPN и блокировка будут выключены. Трафик сможет идти напрямую, если это разрешено настройками Android. Продолжить?")) return;
    await this.mutate(async () => {
      if (localStop) await this.api.stopProtection();
      return this.api.setKillSwitchPreference(enabled, true);
    });
  }
  async stop(): Promise<void> {
    await this.mutate(async () => { await this.api.stopProtection(); return undefined; });
  }
  async retry(): Promise<void> {
    if (this.busy) return;
    await this.mutate(async () => { await this.api.retryProtectedConnection(); return undefined; });
  }
  private async mutate(action: () => Promise<KillSwitchStatus | undefined>): Promise<void> {
    const revision = ++this.revision;
    this.busy = true; this.changed();
    try {
      const result = await action();
      if (revision === this.revision && result) this.status = result;
    } finally {
      if (revision === this.revision) {
        this.busy = false;
        await this.refresh(true);
      }
    }
  }
}
export function confirmAndroidUpdate(status: KillSwitchStatus | null, vpnActive: boolean, confirm: (message: string) => boolean): boolean {
  if (status === null) return true;
  // Consent also covers a Start racing with this snapshot. Do not claim a VPN
  // is active when the native owner has confirmed that it is stopped.
  if (status.state === "off" && status.vpnActive === false && !vpnActive) {
    return confirm("Установить обновление? Перед установкой VPN будет остановлен, если подключение успеет начаться. Во время установки защита от утечки не действует. Продолжить?");
  }
  const unknown = status.state === "unknown";
  return confirm(`${unknown ? "Текущий статус защиты неизвестен. " : ""}Для установки обновления VPN и защита от утечки будут выключены. Трафик сможет идти напрямую. Системная блокировка Android, если включена, сохранится. Продолжить?`);
}
