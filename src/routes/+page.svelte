<script lang="ts">
  import { onMount, untrack } from "svelte";
  import { isTauri } from "@tauri-apps/api/core";
  import SupportDiagnostics from "$lib/SupportDiagnostics.svelte";
  import { StartupRetry } from "$lib/startup-retry";
  import { listen, type UnlistenFn } from "@tauri-apps/api/event";
  import UpdatePrompt from "$lib/UpdatePrompt.svelte";
  import {canConfirmUpdate,updatePrompt,updateMessage} from "$lib/update-presentation";
  import ChangelogPanel from "$lib/ChangelogPanel.svelte";
  import KillSwitchPanel from "$lib/KillSwitchPanel.svelte";
  import {
    KillSwitchControls,
    confirmAndroidUpdate,
    unknownProtection,
    type KillSwitchStatus as AndroidKillSwitchStatus,
  } from "$lib/kill-switch";
  import SplitTunnelSettings from "$lib/SplitTunnelSettings.svelte";
  import NotificationsPanel from "$lib/NotificationsPanel.svelte";
  import RuntimeSelector from "$lib/RuntimeSelector.svelte";
  import SupportDiagnosticsButton from "$lib/SupportDiagnosticsButton.svelte";
  import LogoutRecovery from "$lib/LogoutRecovery.svelte";
  import { ReleaseHistory } from "$lib/release-history";
  import { appendNotificationPage, mergeRefreshedNotifications } from "$lib/notifications";
  import {
    clearOwnedConnectionIntentNotice,
    connectionIntentNoticeForPhase,
  } from "$lib/connection-intent-notice";
  import {
    beginConnectionStart,
    beginConnectionStop,
    canBeginConnectionAction,
    connectionPollMs,
    desktopStopNotice,
    visibleRuntimeWarning,
    protectionCheckText,
    connectionTransition,
    needsProtectionReadback,
    shouldObserveConnection,
    finishConnectionStart,
    finishConnectionStop,
    initialConnectionActionState,
    isCurrentConnectionAction,
    prepareConnectionStartForPlatform,
    beginRuntimeStateSync,
    initialRuntimeStateSync,
  } from "$lib/connection-action";
  import {
    historyStateForOverlay,
    overlayFromHistoryState,
    type AppOverlay,
  } from "$lib/navigation";

  import {
    bindingPreferenceUpdateRequest,
    dns46DotHostname,
    bindingRequest,
    connectionEgressMode,
    connectionView,
    defaultRouteModeForLayer,
    hasSecondaryStop,
    primaryAction,
    recoveryCopy,
    runtimeStartBlocked,
    visibleConnectionIntentStatus,
    requiresServerProbes,
    viewForAppState,
    viewForPhase,
    type AppState,
    type AppView,
    type AppPreferences,
    type BindPeerRequest,
    type DnsProvider,
    type EgressMode,
    type KillSwitchStatus,
    type Bootstrap,
    type Connection,
    type ConnectionIntentStatus,
    type ConnectionMetrics,
    type Layer,
    type PeerOption,
    type Phase,
    type RouteMode,
    type ReserveState,
    type RuntimeStatus,
    type TicConnectionMode,
    type UpdateStatus,
  } from "$lib/app-model";
  import {
    commandCode,
    commandMessage,
    nativeClient,
    START_FAILURE_DIAGNOSTICS_UI_TIMEOUT_MILLIS,
    waitForSettlement,
    type AppNotification,
    type LoginRequest,
    type NativeConnectionChangedEvent,
    type WindowsDefenderStatus,
  } from "$lib/native-client";
  import {
    emptyIncludeSelection,
    splitTunnelWarningMessage,
    type InstalledApplication,
    type SplitTunnelSettingsUpdate,
    type SplitTunnelAddressRule,
    type SplitTunnelAddressRuleChange,
    type SavedSplitTunnelAddressRules,
    type SplitTunnelState,
  } from "$lib/split-tunnel";
  import { UpdateOfferRefresher } from "$lib/update-offer-refresher";
  import { RuntimeStatusRefresher } from "$lib/runtime-status-refresher";
  import {
    updateDiagnosticStage,
    updateRefreshDiagnosticStage,
    updateStatusNeedsPolling,
  } from "$lib/update-diagnostics";

  let protectionStatus = $state<AndroidKillSwitchStatus | null>(null);
  let protectionBusy = $state(false);
  let protectionChecking = $state(false);
  let protectionStopPending = $state(false);
  let slowStop = $state(false);
  let protectionActionError = $state<string | null>(null);
  let protectionActionEpoch = 0;
  const protection = new KillSwitchControls(nativeClient, () => {
    protectionStatus = protection.status;
    protectionBusy = protection.busy;
    protectionChecking = protection.checking;
  });
  function refreshProtection(force = false) {
    if (isAndroidRuntime() && (view !== "sign_in" || mayHaveLocalProtection)) {
      return protection.refresh(force, bootstrap === null || view === "sign_in");
    }
  }
  function resetProtection() {
    ++protectionActionEpoch;
    protectionActionError = null;
    protectionStopPending = false;
    protection.reset();
  }
  async function protectionAction(action: () => Promise<void>, stopping = false) {
    const epoch = ++protectionActionEpoch;
    protectionActionError = null;
    if (stopping) protectionStopPending = true;
    try { await action(); }
    catch (reason) { if (epoch === protectionActionEpoch) protectionActionError = commandMessage(reason, "stop"); }
    finally {
      if (epoch === protectionActionEpoch) {
        protectionStopPending = false;
        retireConnectionObservation();
        void synchronizeRuntimeState();
      }
    }
  }
  let transitionConfirming = false;
  async function confirmProtectionUpdate() {
    if (!isAndroidRuntime()) return true;
    if (transitionConfirming) return false;
    transitionConfirming = true;
    try {
      await protection.refresh(true, bootstrap === null);
      return confirmAndroidUpdate(protection.status ?? unknownProtection(),
        ["connected", "connecting", "stopping"].includes(phase), (message) => window.confirm(message));
    } finally { transitionConfirming = false; }
  }
  let vpnNotificationSettings = $state<{ open(): void } | null>(null);
  let supportAvailable = $state(false);
  let supportOpen = $state(false);
  let supportDialog: { show(): void } | undefined = $state();
  const openSupportDiagnostics = () => supportDialog?.show();

  let view = $state<AppView>("loading");
  let phase = $state<Phase>("signed_out");
  let runtimeStateUnavailable = false;
  let localStopPendingCleanup = $state(false);
  // A private client cannot reopen a closed channel. Reset only on full launch,
  // never through mutable split warnings or a delayed successful state reply.
  let runtimeChannelClosed = $state(false);
  let bootstrap = $state<Bootstrap | null>(null);
  let peers = $state<PeerOption[]>([]);
  let selectedPeerId = $state("");
  let selectedLayer = $state<Layer>("stray");
  let ticConnectionMode = $state<TicConnectionMode>("dynamic");
  let routeMode = $state<RouteMode>("standalone");
  let pageBusy = $state(false);
  let connectionActionState = $state(initialConnectionActionState());
  let savingPeer = $state(false);
  let retirePeerStopRead: (() => void) | null = null;
  let peerActionError = $state<string | null>(null);
  let busy = $derived(pageBusy || savingPeer || connectionActionState.startBusy || connectionActionState.cancelBusy);
  let connectionObservationRevision = 0;
  let lifecycleRevision = 0;
  let snapshotStale = $state(false);
  let loggingOut = $state(false);
  function retireConnectionObservation() {
    ++lifecycleRevision;
    ++connectionObservationRevision;
    runtimeStateSync = initialRuntimeStateSync();
    snapshotStale = shouldObserveConnection(view, phase, connectionIntentStatus);
  }
  function observeCurrentConnection() {
    // Pre-suspension or pre-handoff polls cannot confirm the current path.
    retireConnectionObservation();
    void refreshProtection(true);
    if (supportAvailable && preferencesLoaded) void refreshKillSwitch("confirm");
    void synchronizeRuntimeState();
  }
  let probeBusy = $state(false);
  let availableCandidates = $state(0);
  let connection = $state<Connection | null>(null);
  let connectionIntentStatus = $state<ConnectionIntentStatus>("none");
  let visibleConnectionIntent = $derived(
    visibleConnectionIntentStatus(phase, connectionIntentStatus),
  );
  const stopInProgress = $derived(
    protectionStopPending || connectionActionState.cancelBusy || phase === "stopping" || localStopPendingCleanup,
  );
  const mayHaveLocalProtection = $derived(protectionStatus !== null && protectionStatus.vpnActive !== false);
  const showProtectionAtTop = $derived(
    protectionStatus !== null &&
      (protectionStatus.state === "blocked" ||
        protectionStatus.error === "protection_lost" ||
        visibleConnectionIntent !== "none" ||
        slowStop ||
        ((view === "unavailable" || view === "sign_in") && mayHaveLocalProtection)),
  );
  $effect(() => {
    if (!isAndroidRuntime() || !stopInProgress) {
      slowStop = false;
      return;
    }
    const timer = window.setTimeout(() => { slowStop = true; }, 5_000);
    return () => window.clearTimeout(timer);
  });
  let nextRetryAtUnix = $state<number | null>(null);
  let connectionAction = $derived(
    primaryAction({ phase, connectionIntentStatus, vpnActive: protectionStatus?.vpnActive }),
  );
  let connectionHasSecondaryStop = $derived(
    hasSecondaryStop({ connectionIntentStatus }),
  );
  let connectionRecoveryCopy = $derived(recoveryCopy(visibleConnectionIntent));
  let connectionMetrics = $state<ConnectionMetrics | null>(null);
  let reserveState = $state<ReserveState | "degraded" | null>(null);
  let desktopActiveSlot = $state<"A" | "B" | null>(null);
  let desktopTunnelBackend = $state<"worker" | "legacy" | null>(null);
  let connectionPresentation = $derived(connectionView({
    reserveState: reserveState === "degraded" ? "unavailable" : reserveState,
  }));
  function readDesktopActiveSlot(value: unknown): "A" | "B" | null {
    if (!value || typeof value !== "object" || !("desktopActiveSlot" in value)) return null;
    return value.desktopActiveSlot === "A" || value.desktopActiveSlot === "B"
      ? value.desktopActiveSlot : null;
  }
  function readDesktopTunnelBackend(value: unknown): "worker" | "legacy" | null {
    if (!value || typeof value !== "object" || !("desktopTunnelBackend" in value)) return null;
    return value.desktopTunnelBackend === "worker" || value.desktopTunnelBackend === "legacy"
      ? value.desktopTunnelBackend : null;
  }
  let pinnedStray = $state<Connection | null>(null);
  let savedStrayCheck = $state<{ pending: boolean; message: string | null } | null>(null);
  let error = $state<string | null>(null);
  let logoutRecoveryRequired = $state(false);
  let diagnosticsBusy = $state(false);
  let diagnosticsStatus = $state<string | null>(null);
  let updateStatus = $state<UpdateStatus | null>(null);
  let lastRecordedUpdateState: string | null = null;
  const updateOfferRefresher = new UpdateOfferRefresher<UpdateStatus>();
  let updateRequestSequence = 0;
  let updateAppliedSequence = 0;
  const runtimeStatusRefresher = new RuntimeStatusRefresher<RuntimeStatus>();
  let updateBusy = $state(false);
  let updateDialogId = $state<string|null>(null);
  let updateUiVisible = $state(true);
  let manualUpdateResult = $state<string|null>(null);
  let manualUpdatePending: { acknowledged: boolean } | null = null;
  let runtimeStatus = $state<RuntimeStatus | null>(null);
  let runtimeSelectionBusy = $state(false);
  let updateTimer: number | null = null;
  let stateTimer: number | null = null;
  let startupTimer: number | null = null;
  let startupKickoffTimer: number | null = null;
  let runtimeStatusTimer: number | null = null;
  let startupSlow = $state(false);
  let startupPending = $state(false);
  let restoringLogout = false;
  let bootstrapPending = $state(false);
  let refreshPending = $state(false);
  // Keep the logical startup view for retry and sign-out handling. The
  // connection panel is presentation only until the native bootstrap settles.
  const startupConnection = $derived(
    !runtimeChannelClosed && isAndroidRuntime() &&
      (view === "loading" || (view === "unavailable" && (startupPending || bootstrapPending))),
  );
  const startupRetry = new StartupRetry();
  let runtimeStateSync = $state(initialRuntimeStateSync());
  let splitTunnelState = $state<SplitTunnelState | null>(null);
  let androidLanAutomatic = $state<boolean | null>(null);
  let splitTunnelApplications = $state<InstalledApplication[]>([]);
  let splitTunnelOpen = $state(false);
  let splitTunnelBusy = $state(false);
  let splitTunnelRequestId = 0;
  let splitTunnelLoaded = $state(false);
  let runtimeWarning = $state<string | null>(null);
  let notifications = $state<AppNotification[]>([]);
  let notificationUnreadCount = $state(0);
  let notificationNextCursor = $state<number | null>(null);
  let notificationHistoryExpanded = $state(false);
  let notificationsOpen = $state(false);
  let changelogOpen = $state(false);
  let releaseHistory: ReleaseHistory | null = null;

  function getReleaseHistory(): ReleaseHistory {
    if (!releaseHistory) {
      let storage: Storage | null = null;
      try { storage = window.localStorage; } catch { /* private mode */ }
      releaseHistory = new ReleaseHistory(storage, nativeClient.releaseHistory);
    }
    return releaseHistory;
  }
  let notificationsBusy = $state(false);
  let notificationsError = $state<string | null>(null);
  let appPreferences = $state<AppPreferences | null>(null);
  let preferencesLoaded = $state(false);
  let killSwitch = $state<KillSwitchStatus | null>(null);
  let killSwitchMutation = $state<"setting" | "confirmed-disable" | null>(null);
  let killSwitchBusy = $derived(killSwitchMutation !== null);
  let killSwitchRevision = 0;
  let desktopProtectionChecking = $state(false);
  let killSwitchNotice: string | null = null;
  type StopNotice = { message: string; retryRevision: number | null };
  let unconfirmedStop: StopNotice | null = null;
  let killSwitchStopError = $state<StopNotice | null>(null);
  let killSwitchDialog = $state<HTMLDialogElement>();
  let killSwitchConfirmation = $state<"enable" | "disable">("enable");
  const switchingRuntime = $derived(runtimeSelectionBusy || runtimeStartBlocked(runtimeStatus));
  // The Android protection read is independent of the connection poll.
  const confirmedAndroidBlock = $derived(protectionStatus?.state === "blocked" &&
    !protectionChecking && !runtimeChannelClosed && !loggingOut && !stopInProgress && !switchingRuntime);
  const transitionText = $derived(connectionTransition({
    phase, loggingOut, switching: switchingRuntime, confirmedAndroidBlock,
    stopping: stopInProgress, localStopPendingCleanup,
    stale: (snapshotStale || ((protectionChecking || desktopProtectionChecking) && phase === "connected")) && view === "connection",
    androidProtection: visibleConnectionIntent === "none" ? protectionStatus : null,
    desktopProtection: killSwitch, desktopProtectionChecking,
  }));
  const panelUnavailable = $derived(phase === "connected" && connectionMetrics?.panelUnavailable === true);
  let connectedHeading = $derived(
    panelUnavailable || (!isAndroidRuntime() && connectionMetrics?.latencyMs == null) ||
      protectionStatus?.state === "blocked" || (protectionStatus?.enabled && protectionStatus.state !== "armed")
      ? "VPN подключён"
      : "Интернет защищён",
  );
  const stopNotice = $derived(desktopStopNotice(
    killSwitch, phase, visibleConnectionIntent, localStopPendingCleanup || connectionActionState.cancelBusy,
  ));
  const killSwitchNeedsStop = $derived(stopNotice !== null);
  const shownWarning = $derived(visibleRuntimeWarning(
    runtimeWarning, phase, connectionIntentStatus, localStopPendingCleanup || connectionActionState.cancelBusy,
  ));
  const killSwitchMessages: Record<KillSwitchStatus["state"], string> = {
    off: "Защита включится после подключения к VPN",
    armed: "Защита действует",
    blocked: "Доступ в интернет заблокирован",
    unknown: "Состояние защиты не подтверждено",
    unavailable: "Системная защита недоступна",
  };
  let selectedEgressMode = $derived(
    connectionEgressMode(
      selectedLayer,
      routeMode,
      ticConnectionMode,
      appPreferences,
    ),
  );
  let windowsDefender = $state<WindowsDefenderStatus | null>(null);
  let defenderRepairBusy = $state(false);
  let defenderRepairMessage = $state<string | null>(null);
  let defenderStatusRevision = 0;
  let antivirusStartFailure = $state(false);
  let activeThirdPartyAntivirus = $derived(
    windowsDefender?.antivirusProducts.find(
      (product) =>
        product.state === "on" &&
        !product.isMicrosoftDefender &&
        product.isDefault !== false,
    ) ??
      windowsDefender?.antivirusProducts.find(
        (product) => product.state === "on" && !product.isMicrosoftDefender,
      ) ??
      null,
  );
  let reportedThirdPartyBlocker = $derived(
    antivirusStartFailure ? activeThirdPartyAntivirus : null,
  );
  function usesLegacyAwgDll(): boolean {
    if (runtimeChannelClosed) return false;
    const plannedLegacy = selectedLayer === "stray" && !appPreferences?.useReserveConnection;
    if (["connecting", "connected", "stopping", "error"].includes(phase)) {
      // A missing/error status is unknown, never proof of the DLL transport.
      if (desktopTunnelBackend !== "legacy") return false;
      return connection ? connection.layer === "stray" : plannedLegacy;
    }
    return plannedLegacy;
  }
  function defenderBannerVisible(): boolean {
    return Boolean(windowsDefender && (reportedThirdPartyBlocker ||
      (usesLegacyAwgDll() &&
        (windowsDefender.state === "missing" || !windowsDefender.dllPresent))));
  }
  let nativeStateUnlisten: UnlistenFn | null = null;
  let connectionIntentNotificationUnlisten: UnlistenFn | null = null;
  let ownedConnectionIntentNotice: string | null = null;
  let splitTunnelBlocksStart = $derived(
    splitTunnelState !== null &&
      emptyIncludeSelection(splitTunnelState, splitTunnelApplications),
  );

  let login = $state("");
  let password = $state("");
  const DEVICE_NAME_MAX_LENGTH = 40;
  let deviceName = $state("Это устройство");

  const phaseLabels: Record<Phase, string> = {
    signed_out: "Вход не выполнен",
    authenticating: "Входим",
    needs_peer_binding: "Нужно выбрать пир",
    access_expired: "Доступ истёк",
    ready: "Готово к подключению",
    measuring: "Проверяем серверы",
    connecting: "Подключаемся",
    connected: "Подключено",
    stopping: "Отключаемся",
    update_required: "Требуется обновление",
    server_unavailable: "Сервер недоступен",
    error: "Что-то пошло не так",
  };

  onMount(() => {
    const bridge = (window as Window & {
      NelomaiVpnNotificationSettings?: { open(): void };
    }).NelomaiVpnNotificationSettings;
    if (typeof bridge?.open === "function") vpnNotificationSettings = bridge;
    supportAvailable = isTauri() && !/Android/i.test(navigator.userAgent);
    updateUiVisible=document.visibilityState === "visible";
    let disposed = false;
    void refreshProtection();
    void nativeClient.recordStartupStage("frontend_mounted");
    window.requestAnimationFrame(() => {
      startupKickoffTimer = window.setTimeout(() => {
        startupKickoffTimer = null;
        if (disposed) return;
        void nativeClient.recordStartupStage("frontend_first_frame");
        void restore();
        void loadAppPreferences();
        void refreshWindowsDefender();
        void refreshRuntimeStatus();
      }, 0);
    });
    void listen<NativeConnectionChangedEvent>("native-connection-changed", (event) => {
      if (event.payload.action === "stop_cleanup") {
        // The worker can finish after the Stop response but before the
        // window or tray's first state read returns. Invalidate that read
        // without treating cleanup as a new Stop or a Kill Switch receipt.
        if (runtimeChannelClosed || loggingOut || runtimeSelectionBusy ||
          view !== "connection" || !bootstrap?.binding ||
          (busy && !connectionActionState.cancelBusy)) return;
        if (connectionActionState.cancelBusy) {
          // readActionState rechecks the revision under the same action token.
          retireConnectionObservation();
        } else if (phase === "stopping" || localStopPendingCleanup || runtimeStateSync.pending) {
          retireConnectionObservation();
          void synchronizeRuntimeState();
        }
        return;
      }
      if (event.payload.error) {
        const code = commandCode(event.payload.error);
        if (event.payload.action !== "start" || code !== "connection_intent_cancelled") {
          showCommandError(event.payload.error, event.payload.action, {
            personalPeer:
              event.payload.action === "start" &&
              selectedLayer === "tic" &&
              ticConnectionMode === "personal",
          });
        }
        if (
          code === "defender_exclusion_missing" ||
          code === "amneziawg_component_missing" ||
          code === "antivirus_may_block_amneziawg"
        ) {
          antivirusStartFailure = code === "antivirus_may_block_amneziawg";
          void refreshWindowsDefender();
        }
      } else if (event.payload.action === "stop") {
        // A poll started before the tray receipt cannot confirm this retry.
        if (unconfirmedStop) unconfirmedStop.retryRevision = killSwitchRevision;
        if (killSwitchStopError) killSwitchStopError.retryRevision = killSwitchRevision;
      }
      observeCurrentConnection();
    }).then((unlisten) => {
      if (disposed) unlisten();
      else nativeStateUnlisten = unlisten;
    });
    void listen<{ title: string; body: string }>(
      "native-connection-intent-notification",
      (event) => {
        const notice = connectionIntentNoticeForPhase(
          phase,
          event.payload.title,
          event.payload.body,
        );
        if (notice === null || peerActionError || (error && error !== ownedConnectionIntentNotice)) return;
        killSwitchNotice = null;
        unconfirmedStop = null;
        error = notice;
        ownedConnectionIntentNotice = notice;
      },
    ).then((unlisten) => {
      if (disposed) unlisten();
      else connectionIntentNotificationUnlisten = unlisten;
    });
    let periodicProtection: { revision: number; done: Promise<void> } | null = null;
    stateTimer = window.setInterval(async () => {
      if (document.visibilityState === "visible") {
        if (bootstrap || protectionStatus !== null) {
          void refreshProtection();
        }
        if (bootstrap) void refreshUpdateStatus();
        // The enforced-path read holds the same gate the state poll tries to
        // acquire. Let the poll finish before starting a periodic readback.
        const lifecycle = lifecycleRevision;
        // A read started near the end of the last tick may still own the
        // writer. Only one tick may wait on it, so a hung read cannot
        // suspend later state polls or Stop.
        const previous = periodicProtection;
        periodicProtection = null;
        if (previous && previous.revision === killSwitchRead && !desktopProtectionChecking) {
          await previous.done;
          if (disposed || lifecycle !== lifecycleRevision || document.visibilityState !== "visible" ||
              previous.revision !== killSwitchRevision) return;
        }
        await synchronizeRuntimeState(false);
        // Only Connected has a snapshot-expiry timer. A stalled idle poll
        // must not suppress independent checks of the global block banner.
        if (disposed || lifecycle !== lifecycleRevision ||
            (phase === "connected" && runtimeStateSync.pending && !snapshotStale)) return;
        if (supportAvailable && preferencesLoaded &&
            (phase === "connected" || killSwitch?.state === "blocked" ||
              (killSwitch?.enabled && killSwitch.state === "unknown") || (phase === "ready" &&
              killSwitch?.state !== "off" && killSwitch?.state !== "unavailable")) &&
            (desktopProtectionChecking || needsProtectionReadback(killSwitch)) && killSwitchRead === null &&
            performance.now() >= nextProtectionRead) {
          const done = refreshKillSwitch();
          if (killSwitchRead !== null) periodicProtection = { revision: killSwitchRead, done };
        }
      }
    }, connectionPollMs);
    const timer = window.setInterval(() => {
      if (document.visibilityState === "visible") void refreshProbes();
    }, 300_000);
    const notificationTimer = window.setInterval(() => {
      if (document.visibilityState === "visible" && bootstrap) {
        void refreshNotifications(false, true);
      }
    }, 60_000);
    const handleVisibility = () => {
      updateUiVisible = document.visibilityState === "visible";
      if (document.visibilityState === "visible") {
        observeCurrentConnection();
        wakeStartup();
        void nativeClient.wakeConnectionIntent();
        void refreshProbes();
        void refreshRuntimeStatus();
        if (bootstrap) {
          void refreshNotifications(false, true);
          void refreshUpdateStatus();
        }
      } else {
        retireConnectionObservation();
      }
    };
    document.addEventListener("visibilitychange", handleVisibility);
    const handleOnline = () => {
      networkRestored();
      void nativeClient.wakeConnectionIntent();
    };
    function networkRestored() {
      if (view === "connection") observeCurrentConnection();
      wakeStartup();
    }
    window.addEventListener("online", handleOnline);
    window.addEventListener("nelomai-network-restored", networkRestored);
    const handleHistoryChange = () => {
      const overlay = bootstrap
        ? overlayFromHistoryState(window.history.state)
        : null;
      splitTunnelOpen = !runtimeChannelClosed && overlay === "split_tunnel" && splitTunnelState !== null;
      notificationsOpen = overlay === "notifications";
      changelogOpen = overlay === "changelog";
    };
    window.addEventListener("popstate", handleHistoryChange);
    return () => {
      disposed = true;
      startupRetry.dispose();
      window.clearInterval(timer);
      window.clearInterval(notificationTimer);
      if (stateTimer !== null) window.clearInterval(stateTimer);
      if (startupTimer !== null) window.clearTimeout(startupTimer);
      if (startupKickoffTimer !== null) window.clearTimeout(startupKickoffTimer);
      if (runtimeStatusTimer !== null) window.clearTimeout(runtimeStatusTimer);
      document.removeEventListener("visibilitychange", handleVisibility);
      window.removeEventListener("online", handleOnline);
      window.removeEventListener("nelomai-network-restored", networkRestored);
      window.removeEventListener("popstate", handleHistoryChange);
      clearUpdateTimer();
      nativeStateUnlisten?.();
      connectionIntentNotificationUnlisten?.();
    };
  });

  function showOverlay(overlay: AppOverlay) {
    if (!bootstrap) return;
    if (runtimeChannelClosed && overlay === "split_tunnel") return;
    if (overlayFromHistoryState(window.history.state) !== overlay) {
      window.history.pushState(
        historyStateForOverlay(window.history.state, overlay),
        "",
      );
    }
    splitTunnelOpen = overlay === "split_tunnel";
    notificationsOpen = overlay === "notifications";
    changelogOpen = overlay === "changelog";
  }

  function closeOverlay(overlay: AppOverlay) {
    if (overlayFromHistoryState(window.history.state) === overlay) {
      window.history.back();
      return;
    }
    if (overlay === "split_tunnel") splitTunnelOpen = false;
    else if (overlay === "notifications") notificationsOpen = false;
    else changelogOpen = false;
  }

  async function loadAppPreferences() {
    appPreferences = await nativeClient.preferences().catch(() => null);
    preferencesLoaded = true;
    if (appPreferences && bootstrap?.binding && phase === "ready") {
      void refreshProbes();
    }
  }

  let killSwitchRead: number | null = null;
  let nextProtectionRead = 0;
  $effect(() => {
    // A failover can change the enforced path without a phase change.
    void desktopActiveSlot;
    if (preferencesLoaded && supportAvailable && (connectionIntentStatus !== "none" ||
      (phase !== "connecting" && phase !== "stopping"))) {
      untrack(() => void refreshKillSwitch("confirm"));
    }
  });

  function showCommandError(...args: Parameters<typeof commandMessage>) {
    // A later operation (including tray Stop) may have the same message.
    killSwitchNotice = null;
    error = commandMessage(...args);
    unconfirmedStop = args[1] === "stop" && commandCode(args[0]) === "desktop_killswitch_stop_unconfirmed"
      ? { message: error, retryRevision: null } : null;
  }

  function retireDesktopProtection(keepNotice = false) {
    // The owner can release enforcement even when account or slot cleanup fails.
    ++killSwitchRevision;
    killSwitchRead = null;
    desktopProtectionChecking = false;
    killSwitchMutation = null;
    killSwitchDialog?.close();
    if (!keepNotice) {
      killSwitchStopError = null;
      killSwitchNotice = null;
      unconfirmedStop = null;
    }
    if (killSwitch && (killSwitch.supported || killSwitch.enabled)) {
      killSwitch = { ...killSwitch, state: "unknown" };
    }
  }

  async function refreshKillSwitch(reason: "poll" | "confirm" | "stop" = "poll") {
    if (loggingOut || runtimeSelectionBusy || (connectionActionState.cancelBusy && reason !== "stop")) return;
    // A fast Connected reply cannot confirm enforcement on the resumed path.
    // Keep this check through any newer read or pending preference mutation.
    if (reason === "confirm" && (!killSwitch || killSwitch.enabled ||
      killSwitch.state === "armed" || killSwitch.state === "blocked")) desktopProtectionChecking = true;
    if (killSwitchBusy) return;
    const revision = ++killSwitchRevision;
    killSwitchRead = revision;
    const started = performance.now();
    let retry = false;
    const expiry = setTimeout(() => {
      // The global block warning can outlive a Connected phase.
      if (revision === killSwitchRevision) desktopProtectionChecking = true;
    }, connectionPollMs);
    try {
      const observed = await nativeClient.killSwitch();
      if (revision !== killSwitchRevision) return;
      if (performance.now() - started >= connectionPollMs) {
        // A late block still needs an immediate warning and a Stop action.
        // Show it as the last observation until a fresh read confirms it.
        retry = observed.state === "armed" || observed.state === "blocked";
        if (observed.state === "armed") return;
      }
      killSwitch = observed;
      if (observed.state === "off") {
        if (unconfirmedStop?.retryRevision != null && revision > unconfirmedStop.retryRevision) {
          if (error === unconfirmedStop.message) error = null;
          killSwitchNotice = null;
          unconfirmedStop = null;
        }
        if (killSwitchStopError?.retryRevision != null && revision > killSwitchStopError.retryRevision) {
          killSwitchStopError = null;
        }
      }
    } catch {
      if (revision === killSwitchRevision) {
        if (killSwitch) killSwitch = { ...killSwitch, state: "unknown" };
        else retry = true;
      }
    } finally {
      clearTimeout(expiry);
      if (killSwitchRead === revision) {
        killSwitchRead = null;
        if (revision === killSwitchRevision) desktopProtectionChecking = retry;
        nextProtectionRead = retry ? 0 : performance.now() + 3_000;
      }
    }
  }

  function setKillSwitch(event: Event) {
    const input = event.currentTarget as HTMLInputElement;
    const previous = killSwitch;
    const enabled = input.checked;
    input.checked = previous?.enabled ?? false;
    if (!previous || killSwitchBusy || connectionActionState.cancelBusy) return;
    if (enabled && !previous.disclosed) {
      killSwitchConfirmation = "enable";
      killSwitchDialog?.showModal();
      return;
    }
    void applyKillSwitch(enabled, false);
  }

  function confirmKillSwitch() {
    if (!killSwitchDialog?.open) return;
    killSwitchDialog.close();
    void applyKillSwitch(killSwitchConfirmation === "enable", true);
  }

  async function applyKillSwitch(enabled: boolean, confirmed: boolean) {
    if (killSwitchBusy || connectionActionState.cancelBusy) return;
    const revision = ++killSwitchRevision;
    const actionEpoch = connectionActionState.epoch;
    const confirmedDisable = !enabled && confirmed;
    const previousStop = unconfirmedStop;
    const previousBanner = killSwitchStopError;
    let refreshConnection = confirmedDisable;
    killSwitchMutation = confirmedDisable ? "confirmed-disable" : "setting";
    // Enforcement may change before the command replies. Keep Stop available
    // and treat the previous state as historical until the next readback.
    desktopProtectionChecking = true;
    try {
      const observed = await nativeClient.setKillSwitch(enabled, confirmed);
      if (revision !== killSwitchRevision) return;
      killSwitch = observed;
      if (error === killSwitchNotice) error = null;
      killSwitchNotice = null;
      if (confirmedDisable && observed.stopConfirmed) {
        if (previousStop && previousStop === unconfirmedStop) previousStop.retryRevision = revision;
        if (previousBanner && previousBanner === killSwitchStopError) previousBanner.retryRevision = revision;
      }
    } catch (reason) {
      if (revision !== killSwitchRevision) return;
      const code = commandCode(reason);
      if (!enabled && !confirmed && code === "killswitch_disable_confirmation_required") {
        killSwitchConfirmation = "disable";
        killSwitchDialog?.showModal();
        return;
      }
      const committedEnable = enabled && (code === "desktop_killswitch_enable_unconfirmed" ||
        code === "killswitch_preference_not_durable");
      if (committedEnable || code === "desktop_killswitch_stop_unconfirmed" ||
        (!enabled && code === "desktop_killswitch_restore_unconfirmed")) {
        // Enable saves consent before Arm and any fallback Stop.
        if (killSwitch) {
          killSwitch = {
            ...killSwitch,
            enabled: enabled || killSwitch.enabled,
            disclosed: enabled || killSwitch.disclosed,
            state: "unknown",
          };
        }
        refreshConnection = true;
      }
      if (code === "desktop_killswitch_stop_unconfirmed") {
        showCommandError(reason, "stop");
        return;
      }
      if (confirmedDisable && (code === "desktop_killswitch_unconfirmed" || code === "tunnel_service_unavailable")) {
        killSwitchNotice = "Не удалось подтвердить отключение Kill Switch в настройках. Проверьте переключатель.";
      } else {
        killSwitchNotice = code === "tunnel_service_unavailable"
          ? "Служба VPN не ответила. Не удалось подтвердить состояние Kill Switch. Проверьте настройку и повторите попытку."
          : commandMessage(reason, "preferences");
      }
      unconfirmedStop = null;
      error = killSwitchNotice;
    } finally {
      if (revision === killSwitchRevision) {
        killSwitchMutation = null;
        // Either preference change can trigger a fallback Stop.
        if (refreshConnection && isCurrentConnectionAction(connectionActionState, actionEpoch)) {
          void refreshProtectionConnection(actionEpoch);
        }
        void refreshKillSwitch();
      }
    }
  }

  function defenderRepairStatusMessage(status: WindowsDefenderStatus): string | null {
    return status.state === "excluded"
      ? status.dllPresent
        ? null
        : "Исключение подтверждено. Теперь переустановите последнюю версию Nelomai, чтобы восстановить удалённый компонент."
      : status.state === "inactive"
        ? "Microsoft Defender сейчас неактивен."
        : "Defender не подтвердил действующее исключение. Проверьте настройки защиты Windows и повторите попытку.";
  }

  async function refreshWindowsDefender() {
    const revision = ++defenderStatusRevision;
    const previous = windowsDefender;
    const status = await nativeClient.windowsDefenderStatus().catch(() => null);
    if (!status?.supported || revision !== defenderStatusRevision) return;
    windowsDefender = status;
    if (defenderRepairMessage &&
        (previous?.state !== status.state || previous?.dllPresent !== status.dllPresent)) {
      defenderRepairMessage = defenderRepairStatusMessage(status);
    }
  }

  async function repairWindowsDefender() {
    if (defenderRepairBusy) return;
    defenderStatusRevision++;
    defenderRepairBusy = true;
    defenderRepairMessage = null;
    try {
      windowsDefender = await nativeClient.repairWindowsDefender();
      defenderRepairMessage = defenderRepairStatusMessage(windowsDefender);
    } catch (reason) {
      // Repair may change the exclusion before failing; confirm it again.
      if (windowsDefender?.state === "excluded") {
        windowsDefender = { ...windowsDefender, state: "unavailable" };
      }
      await refreshWindowsDefender();
      defenderRepairMessage = commandMessage(reason, "start");
    } finally {
      // Retire status reads started while this repair was pending.
      defenderStatusRevision++;
      defenderRepairBusy = false;
    }
  }

  async function setCloseToTray(event: Event) {
    const enabled = (event.currentTarget as HTMLInputElement).checked;
    try {
      appPreferences = await nativeClient.setCloseToTray(enabled);
    } catch (reason) {
      showCommandError(reason, "preferences");
    }
  }

  async function setDnsProvider(event: Event) {
    const provider = (event.currentTarget as HTMLSelectElement)
      .value as DnsProvider;
    try {
      appPreferences = await nativeClient.setDnsProvider(provider);
    } catch (reason) {
      showCommandError(reason, "preferences");
    }
  }

  async function setTicEgressMode(event: Event) {
    const egressMode = (event.currentTarget as HTMLSelectElement)
      .value as EgressMode;
    const observedBootstrap = bootstrap;
    const actionEpoch = connectionActionState.epoch;
    try {
      appPreferences = await nativeClient.setTicEgressMode(
        ticConnectionMode,
        egressMode,
      );
      await syncBindingPreferences();
      void refreshProbes();
    } catch (reason) {
      if (["peer_binding_required", "binding_conflict"].includes(commandCode(reason) ?? "")) {
        if (bootstrap !== observedBootstrap ||
          !isCurrentConnectionAction(connectionActionState, actionEpoch)) return;
        await restore();
        return;
      }
      showCommandError(reason, "preferences");
    }
  }

  async function setUseReserveConnection(event: Event) {
    const input = event.currentTarget as HTMLInputElement;
    const previous = appPreferences?.useReserveConnection ?? (bootstrap?.device?.platform === "android");
    try {
      appPreferences = await nativeClient.setUseReserveConnection(input.checked);
      void synchronizeRuntimeState();
    } catch (reason) {
      appPreferences = await nativeClient.preferences().catch(() => appPreferences);
      input.checked = appPreferences?.useReserveConnection ?? previous;
      showCommandError(reason, "preferences");
    }
  }

  async function refreshRuntimeStatus() {
    await runtimeStatusRefresher.run(nativeClient.runtimeStatus, (status) => {
      runtimeStatus = status;
    });
    scheduleRuntimeStatusRefresh();
  }

  function scheduleRuntimeStatusRefresh() {
    if (runtimeStatusTimer !== null) window.clearTimeout(runtimeStatusTimer);
    runtimeStatusTimer = null;
    if (
      runtimeStatus?.phase !== null &&
      runtimeStatus?.phase !== "complete"
    ) {
      runtimeStatusTimer = window.setTimeout(() => {
        runtimeStatusTimer = null;
        void refreshRuntimeStatus();
      }, 1_000);
    }
  }

  async function selectRuntime(useStable: boolean) {
    if (runtimeSelectionBusy) return;
    const previous = runtimeStatus;
    const desired = useStable ? "stable" : "latest";
    runtimeSelectionBusy = true;
    retireConnectionObservation();
    if (supportAvailable) retireDesktopProtection();
    error = null;
    try {
      runtimeStatusRefresher.commit(
        await nativeClient.runtimeSelect(useStable),
        (status) => {
          if ((status.pendingSlot ?? status.selectedSlot) === desired &&
            (previous?.selectedSlot !== status.selectedSlot || previous?.pendingSlot !== status.pendingSlot)) {
            startupRetry.cancel();
          }
          runtimeStatus = status;
        },
      );
      scheduleRuntimeStatusRefresh();
    } catch (reason) {
      showCommandError(reason, "runtime");
      await refreshRuntimeStatus();
    } finally {
      runtimeSelectionBusy = false;
      refreshAfterRuntimeSelection();
    }
  }

  function refreshAfterRuntimeSelection() {
    if (supportAvailable) void refreshKillSwitch();
    if (view !== "connection" || runtimeChannelClosed) return;
    void synchronizeRuntimeState();
    void refreshProtection(true);
  }

  async function restartRuntime() {
    if (runtimeSelectionBusy) return;
    const android = isAndroidRuntime();
    if (!android) startupRetry.cancel();
    runtimeSelectionBusy = true;
    retireConnectionObservation();
    if (supportAvailable) retireDesktopProtection();
    error = null;
    try {
      await nativeClient.restartRuntime();
      if (android) startupRetry.cancel();
    } catch (reason) {
      showCommandError(reason, "runtime");
      await refreshRuntimeStatus();
      runtimeSelectionBusy = false;
      refreshAfterRuntimeSelection();
    }
  }

  function applyRuntimeChannelClosure(reason: unknown): boolean {
    if (commandCode(reason) !== "runtime_channel_closed") return false;
    // Owner EOF is not logout, remote cleanup success, or a network timeout.
    // Keep the account/cleanup barrier; only retire unverified presentation.
    void refreshProtection(true);
    runtimeChannelClosed = true;
    desktopActiveSlot = null;
    desktopTunnelBackend = null;
    startupRetry.cancel();
    splitTunnelOpen = false;
    phase = "error";
    connection = null;
    connectionMetrics = null;
    reserveState = null;
    runtimeWarning = "runtime_channel_closed";
    connectionIntentStatus = "blocked_terminal";
    nextRetryAtUnix = null;
    ownedConnectionIntentNotice = null;
    error = "Потеряна связь со службой подключения. Статус защиты неизвестен.";
    view = "unavailable";
    return true;
  }

  function requireRuntimeChannelOpen() {
    if (runtimeChannelClosed) {
      throw {
        code: "runtime_channel_closed",
        message: "Потеряна связь со службой подключения",
      };
    }
  }

  function updateViewFromRuntimeState(state: AppState, keepView = false) {
    const nextView = viewForAppState(state);
    runtimeStateUnavailable = nextView === "unavailable";
    if (!keepView) view = nextView;
  }

  async function readConnectionSnapshot(): Promise<AppState> {
    const revision = connectionObservationRevision;
    const started = performance.now();
    // Stop progress is advisory. Its timer must not retire a newer readback
    // when the Stop itself has finished or failed.
    const expiry = phase === "connected" && !connectionActionState.cancelBusy ? setTimeout(() => {
      if (revision === connectionObservationRevision &&
          view === "connection" && phase === "connected") snapshotStale = true;
    }, connectionPollMs) : undefined;
    try {
      const current = await nativeClient.state();
      // The service may have observed Running before waiting for secondary
      // details. Keep Stop available but require fresh proof for positive UI.
      if (current.phase === "connected" && performance.now() - started >= connectionPollMs) {
        return { ...current, connectionCheckPending: true };
      }
      return current;
    } finally {
      clearTimeout(expiry);
    }
  }

  // Action reads run while normal foreground polling can be suppressed by
  // busy. A resume invalidates the observation, not Start/Stop itself. Read
  // again only for the same action and binding, never replay the mutation.
  async function readActionState(epoch: number, admitted: () => boolean = () => true): Promise<AppState> {
    const owner = bootstrap;
    for (;;) {
      const revision = lifecycleRevision;
      const needsFreshRead = () => revision !== lifecycleRevision && bootstrap === owner && admitted() &&
        !runtimeChannelClosed && isCurrentConnectionAction(connectionActionState, epoch);
      try {
        const state = await readConnectionSnapshot();
        if (!needsFreshRead()) return state;
      } catch (reason) {
        if (commandCode(reason) === "runtime_channel_closed" || !needsFreshRead()) throw reason;
      }
    }
  }

  async function synchronizeRuntimeState(foreground = true) {
    // Only a native state snapshot can keep the recovery poll active.
    // A failed bootstrap must not recover from cached state alone.
    const observingUnavailable = runtimeStateUnavailable && isAndroidRuntime() &&
      view === "unavailable";
    if (
      runtimeChannelClosed || (busy && !connectionActionState.cancelBusy) ||
      runtimeSelectionBusy || !bootstrap?.binding ||
      (!observingUnavailable && !shouldObserveConnection(view, phase, connectionIntentStatus))
    ) {
      return;
    }
    const sync = beginRuntimeStateSync(runtimeStateSync, foreground);
    runtimeStateSync = sync.state;
    if (!sync.started) return;
    const observationRevision = ++connectionObservationRevision;
    const isRecoveryCurrent = observingUnavailable ? startupRetry.checkpoint() : null;
    try {
      const previous = phase;
      const observingStop = connectionActionState.cancelBusy;
      const observedBootstrap = bootstrap;
      const actionEpoch = connectionActionState.epoch;
      let stateError: unknown;
      const current = await readConnectionSnapshot().catch((reason) => {
        stateError = reason;
        return null;
      });
      if (runtimeChannelClosed || !isCurrentConnectionAction(connectionActionState, actionEpoch)) return;
      const sameBootstrap = bootstrap === observedBootstrap;
      // A confirmed EOF for this device remains valid across a startup retry.
      if ((sameBootstrap || (observingUnavailable && bootstrap?.device.id === observedBootstrap.device.id)) &&
        applyRuntimeChannelClosure(stateError)) return;
      if (observationRevision !== connectionObservationRevision) return;
      if (!sameBootstrap || (isRecoveryCurrent !== null && !isRecoveryCurrent())) return;
      if (!current) {
        if (view === "connection" && phase === "connected") snapshotStale = true;
        return;
      }
      if (observingStop && !connectionActionState.cancelBusy) return;
      if (connectionActionState.cancelBusy) {
        // Observe local closure while the same Stop still awaits server cleanup.
        // Do not retire the action or enable Start from an intermediate snapshot.
        localStopPendingCleanup = current.localStopPendingCleanup === true;
        return;
      }
      if (busy) return;
      if (observingUnavailable) {
        localStopPendingCleanup = current.localStopPendingCleanup === true;
        // Bootstrap still owns admission before an unavailable screen can expose Start.
        if (view === "unavailable" && current.phase === "ready" &&
            current.connectionIntentStatus === "none" && !localStopPendingCleanup) await restore();
        return;
      }
      // Measuring is local to this page. A normal idle poll can update
      // warnings, but only the probe owner finishes its progress indicator.
      const keepMeasuring = phase === "measuring" && probeBusy && current.phase === "ready" &&
        current.connectionIntentStatus === "none" && !current.localStopPendingCleanup;
      const phaseChanged = current.phase !== phase && !keepMeasuring;
      applyConnectionActionSnapshot(current);
      if (keepMeasuring) phase = "measuring";
      if (
        ownedConnectionIntentNotice !== null &&
        (current.phase === "connected" || current.connectionIntentStatus === "none")
      ) {
        const cleared = clearOwnedConnectionIntentNotice(error, ownedConnectionIntentNotice);
        error = cleared.error;
        ownedConnectionIntentNotice = cleared.ownedNotice;
      }
      if (!phaseChanged) return;
      updateViewFromRuntimeState(current);
      if (view === "sign_in") {
        void nativeClient.recordStartupStage("sign_in_bootstrap_signed_out");
      }
      if (
        (previous === "connected" || previous === "connecting") &&
        current.warning === "tunnel_runtime_stopped" &&
        current.connectionIntentStatus === "none" &&
        current.phase !== "connected" &&
        current.phase !== "connecting" &&
        current.phase !== "stopping"
      ) {
        error = "Подключение остановилось. Запустите его снова.";
        await loadSplitTunnel(false);
      }
    } finally {
      if (observationRevision === connectionObservationRevision) {
        runtimeStateSync = initialRuntimeStateSync();
      }
    }
  }

  function isAndroidRuntime() {
    return bootstrap?.device?.platform === "android" ||
      (!bootstrap && typeof navigator !== "undefined" && /Android/i.test(navigator.userAgent));
  }

  function wakeStartup() {
    if (runtimeChannelClosed || !isAndroidRuntime() || document.visibilityState !== "visible" ||
      runtimeSelectionBusy || localStopPendingCleanup || connectionActionState.cancelBusy ||
      view !== "unavailable" || phase !== "server_unavailable") return;
    if (startupRetry.wake() && !busy) retryPendingStartup("temporarily_unavailable");
  }

  async function restore(automaticRetry = false) {
    if (runtimeChannelClosed || runtimeSelectionBusy || (automaticRetry && busy)) return;
    runtimeStateUnavailable = false;
    const actionEpoch = connectionActionState.epoch;
    let expectedBootstrap = bootstrap;
    startupRetry.cancel(!automaticRetry);
    let isStartupCurrent = startupRetry.checkpoint();
    startupPending = false;
    refreshPending = false;
    bootstrapPending = true;
    pageBusy = true;
    localStopPendingCleanup = false;
    error = null;
    diagnosticsStatus = null;
    startupSlow = false;
    if (startupTimer !== null) window.clearTimeout(startupTimer);
    const timer = window.setTimeout(() => {
      startupSlow = true;
      void nativeClient.recordStartupStage("bootstrap_slow");
    }, 8_000);
    startupTimer = timer;
    try {
      const response = await nativeClient.bootstrap();
      if (!isStartupCurrent() || runtimeChannelClosed || bootstrap !== expectedBootstrap ||
        !isCurrentConnectionAction(connectionActionState, actionEpoch)) return;
      restoringLogout = false;
      const applying = applyBootstrap(response);
      isStartupCurrent = startupRetry.checkpoint();
      // Svelte may wrap the response; retain the assigned state identity.
      expectedBootstrap = bootstrap;
      await applying;
      if (isStartupCurrent()) startupRetry.cancel();
    } catch (reason) {
      if (!isStartupCurrent() || bootstrap !== expectedBootstrap ||
        !isCurrentConnectionAction(connectionActionState, actionEpoch)) return;
      if (applyRuntimeChannelClosure(reason) || runtimeChannelClosed) return;
      const code = commandCode(reason);
      refreshPending = code === "auth_refresh_pending";
      startupPending = code === "runtime_startup_pending" || refreshPending;
      // A newer Android Stop can retire the first state read during startup.
      const retryCode = code === "connection_intent_cancelled" && isAndroidRuntime()
        ? "temporarily_unavailable" : code;
      startupRetry.schedule(retryCode, () => {
        if (!isStartupCurrent() || bootstrap !== expectedBootstrap ||
          !isCurrentConnectionAction(connectionActionState, actionEpoch)) return;
        retryPendingStartup(retryCode);
      });
      if (code === "signed_out" && restoringLogout) {
        finishLogout();
      } else if (code === "signed_out" || (isAndroidRuntime()
        ? code === "authentication_outcome_unknown"
        : code === "auth_recovery_required" || code === "authentication_outcome_unknown")) {
        if (code === "authentication_outcome_unknown") showCommandError(reason, "startup");
        reserveState = null;
        desktopActiveSlot = null;
        desktopTunnelBackend = null;
        phase = "signed_out";
        view = "sign_in";
        // A panel refusal can coexist with a retained TUN. Only the local
        // owner's confirmed logout may clear the emergency Stop.
        if (code === "signed_out" && isAndroidRuntime() && protection.status !== null) {
          void protection.refresh(true, true);
        }
        logoutRecoveryRequired = code === "auth_recovery_required";
        if (code !== "signed_out") showCommandError(reason, "login");
        void nativeClient.recordStartupStage("sign_in_bootstrap_signed_out");
      } else if (code === "access_expired") {
        phase = "access_expired";
        view = "access_expired";
      } else if (code === "update_required") {
        phase = "update_required";
        view = "update_required";
      } else {
        phase = "server_unavailable";
        view = "unavailable";
        showCommandError(reason, "startup");
      }
      // An installed update can itself keep the old runtime unadmitted.
      if (code === "runtime_startup_pending") void refreshUpdateStatus(true);
    } finally {
      const ownsStartup = startupTimer === timer;
      window.clearTimeout(timer);
      if (ownsStartup) {
        startupTimer = null;
        bootstrapPending = false;
        pageBusy = false;
      }
    }
  }

  async function applyBootstrap(response: Bootstrap) {
    if (runtimeChannelClosed) return;
    const actionEpoch = connectionActionState.epoch;
    startupRetry.cancel(false);
    const isStartupCurrent = startupRetry.checkpoint();
    startupPending = false;
    localStopPendingCleanup = false;
    bootstrap = response;
    peerActionError = null;
    const observedBootstrap = bootstrap;
    pinnedStray = response.pinned_stray;
    savedStrayCheck = null;
    selectedLayer = response.defaults.layer;
    ticConnectionMode = response.defaults.tic_connection_mode;
    routeMode = response.defaults.route_mode;
    void refreshUpdateStatus();
    void refreshUpdateOffer("startup");
    void refreshNotifications(false, true);

    if (response.update.required) {
      bootstrapPending = false;
      phase = "update_required";
      view = "update_required";
      return;
    }
    if (!response.access.can_connect || response.access.state === "expired") {
      bootstrapPending = false;
      phase = "access_expired";
      view = "access_expired";
      return;
    }
    if (!response.binding) {
      bootstrapPending = false;
      phase = "needs_peer_binding";
      view = "peer_selection";
      await loadPeers();
      return;
    }

    const state = await readActionState(actionEpoch, isStartupCurrent);
    if (!isStartupCurrent() || runtimeChannelClosed || bootstrap !== observedBootstrap ||
      !isCurrentConnectionAction(connectionActionState, actionEpoch)) return;
    if (runtimeChannelClosed) return;
    bootstrapPending = false;
    applyConnectionActionSnapshot(state);
    updateViewFromRuntimeState(state);
    void refreshProtection(true);
    if (view === "sign_in") {
      void nativeClient.recordStartupStage("sign_in_bootstrap_signed_out");
    }
    await refreshRuntimeStatus();
    await loadSplitTunnel(false);
    if (state.phase === "ready") void refreshProbes();
  }

  async function submitLogin(event: SubmitEvent) {
    event.preventDefault();
    if (runtimeChannelClosed || busy) return;
    startupRetry.cancel();
    pageBusy = true;
    error = null;
    diagnosticsStatus = null;
    phase = "authenticating";
    try {
      const request: LoginRequest = {
        login: login.trim(),
        password,
        deviceName: deviceName.trim().slice(0, DEVICE_NAME_MAX_LENGTH) || "Это устройство",
        platformVersion: null,
      };
      const response = await nativeClient.login(request);
      restoringLogout = false;
      password = "";
      logoutRecoveryRequired = false;
      await applyBootstrap(response);
    } catch (reason) {
      if (applyRuntimeChannelClosure(reason) || runtimeChannelClosed) return;
      phase = "signed_out";
      view = "sign_in";
      if (commandCode(reason) === "auth_recovery_required") logoutRecoveryRequired = true;
      void nativeClient.recordStartupStage("sign_in_login_failed");
      showCommandError(reason, "login");
    } finally {
      pageBusy = false;
    }
  }

  async function loadPeers() {
    error = null;
    try {
      const response = await nativeClient.peerOptions();
      peers = response.peers;
      selectedPeerId =
        response.peers.find((peer) => peer.selectable)?.id ?? "";
    } catch (reason) {
      peers = [];
      selectedPeerId = "";
      showCommandError(reason, "peer_list");
    }
  }

  function changeLayer(event: Event) {
    selectedLayer = (event.currentTarget as HTMLInputElement).value as Layer;
    routeMode = defaultRouteModeForLayer(selectedLayer);
    void refreshProbes();
  }

  async function bindSelectedPeer() {
    if (!bootstrap || !selectedPeerId || busy) return;
    pageBusy = true;
    error = null;
    try {
      await nativeClient.bindPeer(
        bindingRequest(selectedPeerId, bootstrap, selectedEgressMode),
      );
      await restore();
    } catch (reason) {
      showCommandError(reason, "peer_bind");
    } finally {
      pageBusy = false;
    }
  }

  function applyConnectionActionSnapshot(current: AppState) {
    // Core preserves Connected on a failed native status read to allow Stop.
    // Only a subsequent confirmed observation can restore positive claims.
    snapshotStale = current.phase === "connected" &&
      (savingPeer || current.connectionCheckPending === true || current.warning === "tunnel_status_unavailable");
    localStopPendingCleanup = current.localStopPendingCleanup === true;
    connection = current.connection;
    connectionIntentStatus = current.connectionIntentStatus;
    nextRetryAtUnix = current.nextRetryAtUnix;
    phase = current.phase;
    runtimeWarning = current.warning;
    connectionMetrics = snapshotStale ? null : current.metrics;
    reserveState = snapshotStale ? null : current.reserveState;
    desktopActiveSlot = readDesktopActiveSlot(current);
    desktopTunnelBackend = readDesktopTunnelBackend(current);
  }

  async function refreshProtectionConnection(actionEpoch: number) {
    const observedBootstrap = bootstrap;
    // A previous foreground read must not hold the controls after this read.
    runtimeStateSync = initialRuntimeStateSync();
    const observationRevision = ++connectionObservationRevision;
    const isCurrent = () => !runtimeChannelClosed && view === "connection" &&
      bootstrap === observedBootstrap && isCurrentConnectionAction(connectionActionState, actionEpoch);
    try {
      const current = await readConnectionSnapshot();
      if (!isCurrent() || observationRevision !== connectionObservationRevision) return;
      applyConnectionActionSnapshot(current);
      updateViewFromRuntimeState(current);
    } catch (reason) {
      if (isCurrent()) applyRuntimeChannelClosure(reason);
    }
  }

  async function toggleConnection(forceStop = false) {
    if (!forceStop && (startupConnection || runtimeChannelClosed)) return;
    if (localStopPendingCleanup && !forceStop) return;
    if (
      !forceStop &&
      connectionAction !== "stop" &&
      runtimeStartBlocked(runtimeStatus)
    ) {
      error = "Перезапустите Nelomai, чтобы завершить переключение runtime.";
      return;
    }
    if (!forceStop && connectionAction === "start" && splitTunnelBlocksStart) {
      showOverlay("split_tunnel");
      return;
    }
    const stopping =
      forceStop || connectionAction === "stop" || connectionActionState.startBusy;
    if (!stopping && (snapshotStale || runtimeSelectionBusy || protectionBusy || killSwitchMutation === "confirmed-disable")) return;
    const priorityStop = forceStop && killSwitchNeedsStop;
    if (!canBeginConnectionAction(connectionActionState, (stopping ? pageBusy : busy) && !priorityStop, stopping, runtimeStateSync.blocking)) return;
    const keepAdmissionView = priorityStop && view !== "connection";
    const restartBootstrap = keepAdmissionView && (bootstrapPending || startupPending || view === "loading");
    const startDeviceId = bootstrap?.device.id;
    const startPlatform = bootstrap?.device.platform;
    if (!stopping && !startDeviceId) return;
    const action = stopping
      ? beginConnectionStop(connectionActionState)
      : beginConnectionStart(connectionActionState);
    connectionActionState = action.state;
    retireConnectionObservation();
    snapshotStale = false;
    runtimeStateUnavailable = false;
    let shouldReportStartFailure = !stopping;
    let startDispatched = false;
    const refreshProtectionAfterStop = stopping && supportAvailable;
    const readAfterAction = () => {
      const read = readActionState(action.token);
      if (!stopping || !savingPeer) return read;
      // Only a secondary read can be superseded by a confirmed Unbind.
      // Keep the native Stop itself serialized with the next binding.
      return Promise.race([read, new Promise<null>(resolve => {
        retirePeerStopRead = () => resolve(null);
      })]);
    };
    const retriedStop = priorityStop ? unconfirmedStop : null;
    const retriedBanner = priorityStop ? killSwitchStopError : null;
    if (refreshProtectionAfterStop) retireDesktopProtection(priorityStop);
    if (!priorityStop) {
      error = null;
      peerActionError = null;
    }
    try {
      if (stopping) {
        if (!keepAdmissionView) phase = "stopping";
        try {
          const stopped = await nativeClient.stop();
          if (!isCurrentConnectionAction(connectionActionState, action.token)) return;
          connection = stopped;
          // Only the same failed Stop can be retired by the fresh Off read.
          if (retriedStop && unconfirmedStop === retriedStop) retriedStop.retryRevision = killSwitchRevision;
          if (retriedBanner && killSwitchStopError === retriedBanner) retriedBanner.retryRevision = killSwitchRevision;
        } finally {
          if (refreshProtectionAfterStop) {
            // Read native enforcement even if the full connection state is still pending.
            void refreshKillSwitch("stop");
          }
        }
        if (runtimeChannelClosed) return;
        connectionMetrics = null;
        reserveState = null;
        desktopActiveSlot = null;
        desktopTunnelBackend = null;
        connectionIntentStatus = "none";
        nextRetryAtUnix = null;
        if (keepAdmissionView) return;
        if (priorityStop) {
          void refreshProtectionConnection(action.token);
          return;
        }
      } else {
        if (!startDeviceId) return;
        phase = "connecting";
        desktopTunnelBackend = null;
        connectionMetrics = null;
        if (!await prepareConnectionStartForPlatform(
          startPlatform ?? "unknown",
          startDeviceId,
          nativeClient.prepareTunnel,
          () => isCurrentConnectionAction(connectionActionState, action.token),
        )) return;
        const effectiveTicConnectionMode =
          selectedLayer === "stray" ? "dynamic" : ticConnectionMode;
        startDispatched = true;
        const startResult = await nativeClient.start({
          deviceId: startDeviceId,
          bindingRequest: pendingBindingPreferenceRequest(),
          layer: selectedLayer,
          ticConnectionMode: effectiveTicConnectionMode,
          routeMode: selectedLayer === "stray" ? "standalone" : routeMode,
          egressMode: selectedEgressMode,
          allowAlternate: true,
        });
        if (runtimeChannelClosed || !isCurrentConnectionAction(connectionActionState, action.token)) return;
        connection = startResult.connection;
        connectionIntentStatus = startResult.status === "recovering" ? "recovering" : "none";
        nextRetryAtUnix = startResult.nextRetryAtUnix;
        antivirusStartFailure = false;
        shouldReportStartFailure = false;
        phase = startResult.status === "connected" ? "connected" : "connecting";
        // The Windows service may own a running adapter before Windows
        // allows traffic from its address. Wait for the first native readback.
        if (phase === "connected" && startPlatform === "windows") snapshotStale = true;
        const clearedNotice = clearOwnedConnectionIntentNotice(
          error,
          ownedConnectionIntentNotice,
          phase,
        );
        error = clearedNotice.error;
        ownedConnectionIntentNotice = clearedNotice.ownedNotice;
      }
      view = "connection";
      // The mutation succeeded. Retry its observation once, then let polling
      // reconcile the accepted phase. Never turn a live Start into another Start.
      let current: AppState | null = null;
      for (let attempt = 0; attempt < 2; attempt++) {
        try {
          current = await readAfterAction();
          break;
        } catch (reason) {
          if (runtimeChannelClosed || !isCurrentConnectionAction(connectionActionState, action.token)) return;
          if (applyRuntimeChannelClosure(reason)) return;
          snapshotStale = true;
        }
      }
      if (!current || runtimeChannelClosed || !isCurrentConnectionAction(connectionActionState, action.token)) return;
      applyConnectionActionSnapshot(current);
      if (stopping && isAndroidRuntime()) {
        // The owner accepted Stop; a trailing Core snapshot can still describe
        // the prior tunnel. Keep Stop available until the separate poll agrees.
        snapshotStale = current.phase === "connected";
        updateViewFromRuntimeState(current, true);
      }
    } catch (reason) {
      if (runtimeChannelClosed || !isCurrentConnectionAction(connectionActionState, action.token)) return;
      if (applyRuntimeChannelClosure(reason)) return;
      if (priorityStop) {
        killSwitchStopError = { message: commandMessage(reason, "stop"), retryRevision: null };
        if (!keepAdmissionView) void refreshProtectionConnection(action.token);
        return;
      }
      const failureCode = commandCode(reason);
      if (!stopping && ["peer_binding_required", "binding_conflict"].includes(failureCode ?? "")) {
        await restore();
        return;
      }
      if (shouldReportStartFailure && startDeviceId) {
        await waitForSettlement(
          nativeClient.queueStartFailureDiagnostics(
            startDeviceId,
            commandCode(reason) ?? "connection_start_failed",
          ),
          START_FAILURE_DIAGNOSTICS_UI_TIMEOUT_MILLIS,
        );
      }
      let stateError: unknown;
      const current = await readAfterAction().catch((reason) => {
        stateError = reason;
        return null;
      });
      if (runtimeChannelClosed || !isCurrentConnectionAction(connectionActionState, action.token)) return;
      if (applyRuntimeChannelClosure(stateError)) return;
      if (current) {
        applyConnectionActionSnapshot(current);
        if (stopping && isAndroidRuntime()) updateViewFromRuntimeState(current, true);
      } else {
        // A lost service reply or failed compensation can leave a live tunnel.
        // Keep polling with Stop available until native state settles ownership.
        const uncertainStart = startDispatched && [
          "service_start_reply_timeout", "service_start_reply_eof", "service_start_reply_io",
          "tunnel_failed", "tunnel_service_unavailable", "storage_unavailable",
        ].includes(failureCode ?? "");
        snapshotStale = uncertainStart;
        localStopPendingCleanup = false;
        if (uncertainStart) {
          connectionIntentStatus = "none";
          nextRetryAtUnix = null;
        }
        phase = stopping ? "stopping" : uncertainStart ? "connecting" : "error";
        desktopActiveSlot = null;
        desktopTunnelBackend = null;
      }
      if (failureCode !== "connection_intent_cancelled") {
        showCommandError(reason, stopping ? "stop" : "start", {
          personalPeer:
            !stopping &&
            selectedLayer === "tic" &&
            ticConnectionMode === "personal",
        });
      }
      if (
        failureCode === "defender_exclusion_missing" ||
        failureCode === "amneziawg_component_missing" ||
        failureCode === "antivirus_may_block_amneziawg"
      ) {
        antivirusStartFailure = failureCode === "antivirus_may_block_amneziawg";
        await refreshWindowsDefender();
      }
    } finally {
      if (stopping) retirePeerStopRead = null;
      connectionActionState = stopping
        ? finishConnectionStop(connectionActionState)
        : finishConnectionStart(connectionActionState);
      if (isCurrentConnectionAction(connectionActionState, action.token)) void refreshProtection(true);
      // The stop epoch retired any pending bootstrap snapshot along with Start.
      if (restartBootstrap) void restore();
    }
  }

  async function syncBindingPreferences() {
    const request = pendingBindingPreferenceRequest();
    if (!request) return;
    const response = await nativeClient.bindPeer(request);
    if (response.binding && bootstrap) {
      bootstrap = {
        ...bootstrap,
        binding: response.binding,
        defaults: {
          layer: selectedLayer,
          tic_connection_mode: selectedLayer === "stray" ? "dynamic" : ticConnectionMode,
          route_mode: selectedLayer === "stray" ? "standalone" : routeMode,
        },
      };
    }
  }

  function pendingBindingPreferenceRequest(): BindPeerRequest | null {
    const binding = bootstrap?.binding;
    if (!binding) return null;
    const desiredMode =
      selectedLayer === "stray" ? "dynamic" : ticConnectionMode;
    const desiredRoute =
      selectedLayer === "stray" ? "standalone" : routeMode;
    const desiredEgressMode = connectionEgressMode(
      selectedLayer,
      desiredRoute,
      desiredMode,
      appPreferences,
    );
    return bindingPreferenceUpdateRequest(
      binding,
      selectedLayer,
      desiredMode,
      desiredRoute,
      desiredEgressMode,
    );
  }

  function reportPeerRefusal(reason: unknown, action: "saved_stray" | "unbind_peer") {
    // Stop and a peer change can fail independently, in either reply order.
    // Only a transient recovery notice should yield to the panel refusal.
    if (error === ownedConnectionIntentNotice) error = null;
    peerActionError = commandMessage(reason, action);
  }

  async function checkSavedStray() {
    const owner = bootstrap;
    const check = savedStrayCheck;
    if (!owner || runtimeChannelClosed || busy || !check || check.pending) return;
    check.pending = true;
    check.message = null;
    try {
      const saved = await nativeClient.savedStray(owner.device.id);
      if (runtimeChannelClosed || bootstrap !== owner || check !== savedStrayCheck) return;
      // The panel may still be waiting for cleanup. Keep the check available
      // across Stop and alternate Start, without changing the live connection.
      pinnedStray = saved;
      check.message = saved
        ? "На панели есть сохранённое подключение Stray."
        : "На панели нет сохранённого подключения Stray.";
      if (!busy && !runtimeSelectionBusy && phase === "connected" && connection?.layer === "stray" &&
        connection.pinned !== (saved?.lease_id === connection.lease_id)) {
        // Only Core can confirm the live session. A poll already in flight
        // may still carry the flag from before that confirmation.
        if (runtimeStateSync.pending) retireConnectionObservation();
        await synchronizeRuntimeState(false);
      }
    } catch {
      check.message = "Не удалось проверить сохранение Stray. Попробуйте ещё раз.";
    } finally {
      check.pending = false;
    }
  }

  async function toggleSavedStray() {
    if (busy) return;
    if (savedStrayCheck?.pending && runtimeStateSync.pending) retireConnectionObservation();
    savedStrayCheck = null;
    const actionEpoch = connectionActionState.epoch;
    const owner = bootstrap;
    const leaseId =
      pinnedStray?.lease_id ??
      (connection?.layer === "stray" && connection.pinned
        ? connection.lease_id
        : null);
    savingPeer = true;
    // Pin and Unpin suppress periodic state reads until the panel replies.
    // Expire the last sample without blocking a user Stop during that wait.
    const expiry = setTimeout(() => {
      if (phase === "connected" && isCurrentConnectionAction(connectionActionState, actionEpoch)) {
        snapshotStale = true;
      }
    }, connectionPollMs);
    error = null;
    peerActionError = null;
    try {
      if (leaseId) {
        const updated = await nativeClient.unpinStray(leaseId);
        if (runtimeChannelClosed || bootstrap !== owner) return;
        if (isCurrentConnectionAction(connectionActionState, actionEpoch) && connection?.lease_id === leaseId) {
          connection = updated;
        }
        pinnedStray = null;
      } else {
        const pinned = await nativeClient.pinStray();
        if (runtimeChannelClosed || bootstrap !== owner) return;
        if (isCurrentConnectionAction(connectionActionState, actionEpoch)) connection = pinned;
        pinnedStray = pinned;
      }
    } catch (reason) {
      if (!runtimeChannelClosed && bootstrap === owner) {
        reportPeerRefusal(reason, "saved_stray");
        if (!isAndroidRuntime()) savedStrayCheck = { pending: false, message: null };
      }
    } finally {
      clearTimeout(expiry);
      savingPeer = false;
    }
  }

  async function unbindPeer() {
    if (runtimeChannelClosed || busy) return;
    const owner = bootstrap;
    savingPeer = true;
    retireConnectionObservation();
    error = null;
    peerActionError = null;
    try {
      await nativeClient.unbindPeer();
      if (runtimeChannelClosed || bootstrap !== owner) return;
      // The panel released this binding and Core confirmed local Stop.
      // A late Stop for that peer must not reopen the connection screen.
      connectionActionState = { ...connectionActionState, epoch: connectionActionState.epoch + 1 };
      retirePeerStopRead?.();
      retireConnectionObservation();
      snapshotStale = false;
      localStopPendingCleanup = false;
      connectionIntentStatus = "none";
      nextRetryAtUnix = null;
      connectionMetrics = null;
      connection = null;
      reserveState = null;
      desktopActiveSlot = null;
      desktopTunnelBackend = null;
      pinnedStray = null;
      savedStrayCheck = null;
      bootstrap = bootstrap
        ? { ...bootstrap, binding: null, connection: null, pinned_stray: null }
        : null;
      phase = "needs_peer_binding";
      view = "peer_selection";
      await loadPeers();
    } catch (reason) {
      if (applyRuntimeChannelClosure(reason) || runtimeChannelClosed) return;
      if (bootstrap === owner) reportPeerRefusal(reason, "unbind_peer");
    } finally {
      savingPeer = false;
    }
  }

  async function refreshProbes() {
    if (!requiresServerProbes(selectedLayer, ticConnectionMode)) {
      availableCandidates = 0;
      return;
    }
    if (
      probeBusy ||
      !bootstrap?.binding ||
      phase === "connected" ||
      phase === "connecting" ||
      phase === "stopping"
    ) {
      return;
    }
    probeBusy = true;
    const measuredLayer = selectedLayer;
    const measuredEgressMode = selectedEgressMode;
    if (phase === "ready") phase = "measuring";
    try {
      const results = await nativeClient.refreshProbes(
        measuredLayer,
        measuredEgressMode,
      );
      if (
        results.layer === selectedLayer &&
        results.egress_mode === selectedEgressMode
      ) {
        availableCandidates = results.probes.length;
        error = null;
      }
    } catch {
      availableCandidates = 0;
    } finally {
      probeBusy = false;
      if (phase === "measuring") phase = "ready";
      if (
        measuredLayer !== selectedLayer ||
        measuredEgressMode !== selectedEgressMode
      ) {
        void refreshProbes();
      }
    }
  }

  function finishLogout() {
    logoutRecoveryRequired = false;
    snapshotStale = false;
    connectionIntentStatus = "none";
    nextRetryAtUnix = null;
    connectionMetrics = null;
    reserveState = null;
    desktopActiveSlot = null;
    desktopTunnelBackend = null;
    splitTunnelRequestId++;
    splitTunnelBusy = false;
    restoringLogout = false;
    error = null;
    startupPending = false;
    localStopPendingCleanup = false;
    bootstrap = null;
    peerActionError = null;
    resetProtection();
    connection = null;
    pinnedStray = null;
    savedStrayCheck = null;
    peers = [];
    selectedPeerId = "";
    password = "";
    diagnosticsStatus = null;
    manualUpdatePending = null;
    manualUpdateResult = null;
    observeUpdateStatus(null);
    updateDialogId = null;
    splitTunnelState = null;
    splitTunnelApplications = [];
    splitTunnelOpen = false;
    splitTunnelLoaded = false;
    runtimeWarning = null;
    notifications = [];
    notificationUnreadCount = 0;
    notificationNextCursor = null;
    notificationHistoryExpanded = false;
    notificationsOpen = false;
    changelogOpen = false;
    clearUpdateTimer();
    // The confirmed sign-out clears the account above, but cannot reopen a
    // closed owner channel or replace its mandatory relaunch presentation.
    if (runtimeChannelClosed) {
      applyRuntimeChannelClosure({ code: "runtime_channel_closed" });
    } else {
      phase = "signed_out";
      view = "sign_in";
    }
    void nativeClient.recordStartupStage("sign_in_logout_completed");
  }

  async function logout() {
    if (busy || runtimeSelectionBusy) return;
    startupRetry.cancel();
    loggingOut = true;
    retireConnectionObservation();
    if (supportAvailable) retireDesktopProtection();
    const android = isAndroidRuntime();
    pageBusy = true;
    error = null;
    try {
      await nativeClient.logout();
      finishLogout();
    } catch (reason) {
      logoutRecoveryRequired = true;
      showCommandError(reason, "logout");
      // Bootstrap waits for the owner to confirm any pending Logout. This
      // also reconciles the account screen when no peer is bound to poll.
      restoringLogout = android && !applyRuntimeChannelClosure(reason);
    } finally {
      loggingOut = false;
      pageBusy = false;
      if (supportAvailable) void refreshKillSwitch();
      if (restoringLogout) {
        // Local Stop may have succeeded before revocation failed. Supersede
        // earlier reads even if bootstrap cannot return to the connection view.
        void protection.refresh(true, true);
        void restore();
      } else if (!runtimeChannelClosed && snapshotStale) void synchronizeRuntimeState();
      else if (startupPending) startupRetry.schedule("runtime_startup_pending", retryPendingStartup);
    }
  }

  function retryPendingStartup(code: string | null = "runtime_startup_pending") {
    if (runtimeChannelClosed || runtimeSelectionBusy || view !== "unavailable" ||
      (!startupPending && code !== "temporarily_unavailable")) return;
    if (isAndroidRuntime() && (localStopPendingCleanup || connectionActionState.cancelBusy)) return;
    if (busy) {
      // New foreground work takes priority over a temporary network retry.
      if (code !== "temporarily_unavailable") {
        startupRetry.schedule(code, () => retryPendingStartup(code));
      }
    } else {
      void restore(true);
    }
  }

  async function sendDiagnostics() {
    if (diagnosticsBusy) return;
    diagnosticsBusy = true;
    diagnosticsStatus = null;
    try {
      const response = await nativeClient.sendDiagnostics();
      diagnosticsStatus = `Отчёт ${response.report_id.slice(0, 8)} отправлен`;
    } catch (reason) {
      diagnosticsStatus = commandMessage(reason, "diagnostics");
    } finally {
      diagnosticsBusy = false;
    }
  }

  async function refreshNotifications(append: boolean, silent = false) {
    if (notificationsBusy || !bootstrap) return;
    notificationsBusy = true;
    if (!silent) notificationsError = null;
    try {
      const response = await nativeClient.notifications(
        append ? notificationNextCursor : null,
      );
      if (append) {
        notifications = appendNotificationPage(notifications, response.notifications);
        notificationHistoryExpanded = true;
        notificationNextCursor = response.next_cursor;
      } else if (silent && notificationsOpen && notificationHistoryExpanded) {
        notifications = mergeRefreshedNotifications(notifications, response.notifications);
      } else {
        notifications = response.notifications;
        notificationHistoryExpanded = false;
        notificationNextCursor = response.next_cursor;
      }
      notificationUnreadCount = response.unread_count;
    } catch (reason) {
      if (!silent || notificationsOpen) {
        notificationsError = commandMessage(reason, "notifications");
      }
    } finally {
      notificationsBusy = false;
    }
  }

  async function openNotifications() {
    showOverlay("notifications");
    await refreshNotifications(false);
  }

  function openChangelog() {
    showOverlay("changelog");
  }

  async function markNotificationRead(messageId: number) {
    if (notificationsBusy) return;
    notificationsBusy = true;
    notificationsError = null;
    try {
      const response = await nativeClient.markNotificationRead(messageId);
      const readAt = new Date().toISOString();
      notifications = notifications.map((notification) =>
        notification.id === messageId
          ? { ...notification, read_at: notification.read_at ?? readAt }
          : notification,
      );
      notificationUnreadCount = response.unread_count;
    } catch (reason) {
      notificationsError = commandMessage(reason, "notifications");
    } finally {
      notificationsBusy = false;
    }
  }

  async function markAllNotificationsRead() {
    if (notificationsBusy) return;
    notificationsBusy = true;
    notificationsError = null;
    try {
      const response = await nativeClient.markAllNotificationsRead();
      const readAt = new Date().toISOString();
      notifications = notifications.map((notification) => ({
        ...notification,
        read_at: notification.read_at ?? readAt,
      }));
      notificationUnreadCount = response.unread_count;
    } catch (reason) {
      notificationsError = commandMessage(reason, "notifications");
    } finally {
      notificationsBusy = false;
    }
  }

  async function refreshUpdateStatus(restartOnly = false) {
    const sequence = ++updateRequestSequence;
    // Only reads started after this Manual's acknowledgement can finish it.
    const manualCheck = manualUpdatePending?.acknowledged ? manualUpdatePending : null;
    clearUpdateTimer();
    const status = await nativeClient.updateStatus().catch(() => null);
    if (restartOnly && status?.phase !== "ready_to_restart") return;
    const applied = observeUpdateStatus(status, sequence, manualCheck);
    // An unrelated reply can supersede this read without finishing Manual.
    // In that case, a new read keeps Manual tied to its own acknowledgement.
    const retryManualRead = !applied && bootstrap && manualCheck && manualCheck === manualUpdatePending;
    if (updateUiVisible && updateTimer === null &&
        (retryManualRead || (applied && status && updateStatusNeedsPolling(status)))) {
      updateTimer = window.setTimeout(refreshUpdateStatus, 500);
    }
  }

  function observeUpdateStatus(
    status: UpdateStatus | null,
    sequence = ++updateRequestSequence,
    manualCheck: typeof manualUpdatePending = null,
  ): boolean {
    // User-action replies commit a new sequence. Older polls/checks (including
    // failures) must not overwrite a newer decision. Pending reads do not
    // suppress completed reads, so a slow IPC cannot starve presentation.
    if (sequence < updateAppliedSequence) return false;
    updateAppliedSequence = sequence;
    if (!status) {
      updateStatus = null;
      if (manualCheck && manualCheck === manualUpdatePending) {
        manualUpdatePending = null;
        manualUpdateResult = "Не удалось проверить обновление. Повторите позже.";
      }
      return true;
    }
    const refreshStage = updateRefreshDiagnosticStage(
      updateStatus?.errorCode === "update_refresh_pending",
      status,
    );
    updateStatus = status;
    const checkingSameOffer = status.phase === "checking" && status.protocol === 2 && status.supported;
    if(updateDialogId && (updateDialogId!==status.offerId || (!canConfirmUpdate(status) && !checkingSameOffer)))updateDialogId=null;
    if(!updateDialogId)updateDialogId=updatePrompt(status,updateUiVisible && view!=="sign_in");
    if(manualCheck && manualCheck === manualUpdatePending && status.phase!=="checking" && status.errorCode!=="update_refresh_pending") {
      manualUpdatePending=null;
      if (status.errorCode?.startsWith("update_refresh_")) {
        manualUpdateResult = "Не удалось проверить обновление. Повторите позже.";
      } else if (status.phase === "ready_to_restart" || status.phase === "awaiting_installation") {
        manualUpdateResult = updateMessage(status);
      } else {
        manualUpdateResult = status.updateAvailable && status.version
          ? `Найдена версия ${status.version}`
          : "У вас актуальная версия.";
      }
    }
    if (refreshStage) void nativeClient.recordStartupStage(refreshStage);
    const stage = updateDiagnosticStage(status.phase);
    const key = stage ? `${stage}:${status.version ?? "none"}` : null;
    if (stage && key !== lastRecordedUpdateState) {
      lastRecordedUpdateState = key;
      void nativeClient.recordStartupStage(stage);
    }
    return true;
  }

  async function refreshUpdateOffer(reason:"startup"|"manual"="manual") {
    if (!bootstrap) return;
    const manualCheck = reason === "manual" ? { acknowledged: false } : null;
    if(manualCheck){manualUpdatePending=manualCheck;manualUpdateResult="Проверяем…";}
    let sequence: number | null = null;
    const result=await updateOfferRefresher.run(
      () => {
        sequence = ++updateRequestSequence;
        return nativeClient.checkUpdate(reason);
      },
      (status) => {
        if (sequence === null) return;
        if (manualCheck === manualUpdatePending && manualCheck) manualCheck.acknowledged = true;
        const applied = observeUpdateStatus(status, sequence, manualCheck);
        // A pre-ACK poll may already have applied a newer sequence. Preserve
        // that presentation fence, but still request a fresh Manual result.
        // Successful logout clears bootstrap and must not resurrect polling.
        if ((!applied && bootstrap && manualCheck && manualCheck === manualUpdatePending)
          || (applied && updateStatusNeedsPolling(status))) {
          clearUpdateTimer();
          updateTimer = window.setTimeout(refreshUpdateStatus, 500);
        }
      },
      reason === "manual",
    );
    if (!result && manualCheck && manualCheck === manualUpdatePending && sequence !== null) {
      updateAppliedSequence = Math.max(updateAppliedSequence, sequence);
      manualUpdatePending = null;
      manualUpdateResult = "Не удалось проверить обновление. Повторите позже.";
    }
  }

  function showUpdatePrompt(){if(updateStatus && canConfirmUpdate(updateStatus))updateDialogId=updateStatus.offerId!;}
  async function markUpdatePresented(){const id=updateDialogId;if(id)try{await nativeClient.presentedUpdate(id);}catch{await refreshUpdateStatus();}}
  async function deferUpdate(){const id=updateDialogId;if(!id)return;try{observeUpdateStatus(await nativeClient.deferUpdate(id));updateDialogId=null;}catch(reason){showCommandError(reason,"update");await refreshUpdateStatus();}}

  async function installUpdate() {
    const id=updateDialogId;
    if (updateBusy || !id) return;
    if (isAndroidRuntime() && (!await confirmProtectionUpdate() || updateBusy || updateDialogId !== id)) return;
    updateBusy = true;
    error = null;
    void nativeClient.recordStartupStage("update_install_requested");
    updateTimer = window.setTimeout(refreshUpdateStatus, 100);
    try {
      observeUpdateStatus(await nativeClient.confirmUpdate(id));
      updateDialogId=null;
    } catch (reason) {
      showCommandError(reason, "update");
      await refreshUpdateStatus();
    } finally {
      updateBusy = false;
    }
  }

  async function setAutomaticUpdates(event: Event) {
    const input = event.currentTarget as HTMLInputElement;
    try {
      observeUpdateStatus(await nativeClient.setAutomaticUpdates(input.checked));
      if (input.checked) {
        updateTimer = window.setTimeout(refreshUpdateStatus, 100);
      }
    } catch (reason) {
      input.checked = !input.checked;
      showCommandError(reason, "update");
    }
  }

  async function restartForUpdate() {
    if (updateBusy) return;
    if (isAndroidRuntime() && !await confirmProtectionUpdate()) return;
    updateBusy = true;
    try {
      await nativeClient.restartForUpdate();
    } catch (reason) {
      showCommandError(reason, "update");
      updateBusy = false;
    }
  }

  function clearUpdateTimer() {
    if (updateTimer !== null) {
      window.clearTimeout(updateTimer);
      updateTimer = null;
    }
  }

  async function loadSplitTunnel(force: boolean) {
    if (runtimeChannelClosed) {
      if (force) requireRuntimeChannelOpen();
      return;
    }
    if (splitTunnelBusy) return;
    const requestId = ++splitTunnelRequestId;
    const observedBootstrap = bootstrap;
    const isCurrent = () => requestId === splitTunnelRequestId && bootstrap === observedBootstrap;
    splitTunnelBusy = true;
    try {
      const applications =
        await nativeClient.splitTunnelInstalledApplications();
      if (!isCurrent() || runtimeChannelClosed) return;
      const state = force
        ? await nativeClient.refreshSplitTunnel()
        : await nativeClient.splitTunnelState();
      if (!isCurrent() || runtimeChannelClosed) return;
      splitTunnelApplications = applications;
      splitTunnelState = state;
      runtimeWarning = state.warning;
    } catch (reason) {
      if (!isCurrent()) return;
      if (applyRuntimeChannelClosure(reason) || runtimeChannelClosed) {
        if (force) throw reason;
        return;
      }
      if (force) throw new Error("split_tunnel_refresh_failed");
    } finally {
      if (requestId === splitTunnelRequestId) {
        splitTunnelLoaded = isCurrent();
        splitTunnelBusy = false;
      }
    }
  }

  async function openSplitTunnel() {
    if (runtimeChannelClosed) return;
    await loadSplitTunnel(false);
    if (runtimeChannelClosed) return;
    if (!splitTunnelState) return;
    const observed = bootstrap;
    const { capabilities } = splitTunnelState;
    if (capabilities.platform === "android" && (capabilities.androidApiLevel ?? 0) >= 33) {
      const mode = await nativeClient.androidLanMode().catch(() => null);
      if (runtimeChannelClosed || bootstrap !== observed) return;
      androidLanAutomatic = mode;
    }
    showOverlay("split_tunnel");
  }

  async function saveAndroidLanMode(automatic: boolean): Promise<void> {
    const observed = bootstrap;
    const saved = await nativeClient.androidLanMode(automatic);
    if (!runtimeChannelClosed && bootstrap === observed) androidLanAutomatic = saved;
  }

  async function saveSplitTunnel(
    request: SplitTunnelSettingsUpdate,
  ): Promise<boolean> {
    requireRuntimeChannelOpen();
    const observedBootstrap = bootstrap;
    const actionEpoch = connectionActionState.epoch;
    try {
      let response = await nativeClient.saveSplitTunnel(request, false);
      requireRuntimeChannelOpen();
      if (response.requiresReconnectConfirmation) {
        const confirmed = window.confirm(
          "Чтобы применить настройки, текущее подключение будет кратковременно перезапущено. Продолжить?",
        );
        if (!confirmed) return false;
        response = await nativeClient.saveSplitTunnel(request, true);
        requireRuntimeChannelOpen();
      }
      splitTunnelState = response.state;
      return response.saved;
    } catch (reason) {
      if (runtimeChannelClosed || bootstrap !== observedBootstrap ||
        !isCurrentConnectionAction(connectionActionState, actionEpoch)) throw reason;
      if (applyRuntimeChannelClosure(reason)) throw reason;
      let stateError: unknown;
      const current = await readActionState(actionEpoch).catch((reason) => {
        stateError = reason;
        return null;
      });
      if (runtimeChannelClosed || bootstrap !== observedBootstrap ||
        !isCurrentConnectionAction(connectionActionState, actionEpoch)) throw reason;
      if (applyRuntimeChannelClosure(stateError)) throw reason;
      if (current) {
        applyConnectionActionSnapshot(current);
        view = viewForAppState(current);
      }
      await loadSplitTunnel(false);
      throw reason;
    }
  }

  function addSplitTunnelAddressRule(
    value: string,
    scope: SplitTunnelAddressRule["scope"],
  ): Promise<SplitTunnelAddressRuleChange | null> {
    return changeSplitTunnelAddressRule(() => nativeClient.addSplitTunnelAddressRule(value, scope));
  }

  function removeSplitTunnelAddressRule(
    ruleId: number,
    scope: SplitTunnelAddressRule["scope"],
  ): Promise<SplitTunnelAddressRuleChange | null> {
    return changeSplitTunnelAddressRule(() => nativeClient.removeSplitTunnelAddressRule(ruleId, scope));
  }

  async function changeSplitTunnelAddressRule(
    change: () => Promise<SavedSplitTunnelAddressRules>,
  ): Promise<SplitTunnelAddressRuleChange | null> {
    requireRuntimeChannelOpen();
    if (splitTunnelBusy || !splitTunnelState) return null;
    const requestId = ++splitTunnelRequestId;
    const observedBootstrap = bootstrap;
    const actionEpoch = connectionActionState.epoch;
    const isCurrent = () => requestId === splitTunnelRequestId && !runtimeChannelClosed && bootstrap === observedBootstrap &&
      isCurrentConnectionAction(connectionActionState, actionEpoch);
    splitTunnelBusy = true;
    try {
      const saved = await change();
      if (!isCurrent() || !splitTunnelState) return null;
      splitTunnelState = saved.state;
      runtimeWarning = saved.state.warning;
      return {
        pendingMessage: saved.applyIssue ? `Изменение сохранено. ${saved.applyIssue.message}` : null,
      };
    } catch (reason) {
      if (!isCurrent()) return null;
      applyRuntimeChannelClosure(reason);
      throw reason;
    } finally {
      if (requestId === splitTunnelRequestId) splitTunnelBusy = false;
    }
  }

  function updateProgress(status: UpdateStatus): string {
    if (!status.total || status.total <= 0) {
      return formatBytes(status.downloaded);
    }
    const percent = Math.min(
      100,
      Math.round((status.downloaded / status.total) * 100),
    );
    return `${percent}%`;
  }

  function formatBytes(value: number): string {
    if (value < 1024 * 1024) return `${Math.round(value / 1024)} КБ`;
    if (value >= 1024 * 1024 * 1024) {
      return `${(value / (1024 * 1024 * 1024)).toFixed(1)} ГБ`;
    }
    return `${(value / (1024 * 1024)).toFixed(1)} МБ`;
  }

</script>

<svelte:head>
  <title>Nelomai</title>
</svelte:head>

{#snippet protectionPanel(status: AndroidKillSwitchStatus)}
  <KillSwitchPanel {status} checking={protectionChecking || (transitionText !== null && !confirmedAndroidBlock) || runtimeChannelClosed} busy={protectionBusy} actionError={protectionActionError}
    onenabled={(enabled) => void protectionAction(() => protection.setEnabled(enabled, (message) => window.confirm(message)))}
    onstop={() => void protectionAction(() => protection.stop(), true)}
    onretry={() => void protectionAction(() => protection.retry())} />
{/snippet}

<main class="app-shell" class:has-protection={showProtectionAtTop}>
  <header>
    <a class="brand" href="/" aria-label="Nelomai">
      <span class="brand-mark" aria-hidden="true">✦</span>
      <span>Nelomai</span>
    </a>
    <div class="header-actions">
      <span class="status" data-phase={transitionText || panelUnavailable || startupConnection || (!runtimeChannelClosed && (startupPending || (bootstrapPending && view === "unavailable"))) ? "preparing" : phase}>
        <span aria-hidden="true"></span>
        {runtimeChannelClosed ? "Статус защиты неизвестен" : startupConnection ? "Проверяем сессию"
          : !runtimeChannelClosed && (startupPending || (bootstrapPending && view === "unavailable"))
          ? (refreshPending ? "Восстановление соединения" : "Подготовка приложения")
          : transitionText ?? (panelUnavailable ? "Панель недоступна"
            : phase === "connected" ? connectionPresentation.statusText : phaseLabels[phase])}
      </span>
      {#if bootstrap}
        <button class="quiet-button" type="button" onclick={openChangelog}>
          Что нового
        </button>
      {/if}
      {#if supportAvailable}
        <button class="quiet-button" type="button" onclick={openSupportDiagnostics}>
          Диагностика
        </button>
      {/if}
      {#if view !== "loading" && view !== "sign_in"}
        <button
          class="quiet-button notification-button"
          type="button"
          onclick={openNotifications}
          aria-label={notificationUnreadCount
            ? `Уведомления, непрочитанных: ${notificationUnreadCount}`
            : "Уведомления"}
        >
          Уведомления
          {#if notificationUnreadCount}
            <span>{Math.min(notificationUnreadCount, 99)}</span>
          {/if}
        </button>
        <button
          class="quiet-button"
          type="button"
          onclick={sendDiagnostics}
          disabled={diagnosticsBusy}
        >
          {diagnosticsBusy ? "Отправляем…" : "Отправить логи"}
        </button>
        <button class="quiet-button" type="button" onclick={logout} disabled={busy || runtimeSelectionBusy}>
          Выйти
        </button>
      {/if}
    </div>
  </header>
  {#if protectionStatus && showProtectionAtTop}
    <div class="protection-priority">{@render protectionPanel(protectionStatus)}</div>
  {/if}
  {#if diagnosticsStatus}
    <p class="diagnostics-status" aria-live="polite">{diagnosticsStatus}</p>
  {/if}
  {#if killSwitch && killSwitchNeedsStop}
    <section class="killswitch-banner" aria-live="polite">
      <div>
        <strong>Kill Switch</strong>
        <span>{desktopProtectionChecking ? protectionCheckText(killSwitch.state)
          : stopNotice === "recovering" ? "Интернет заблокирован до восстановления VPN. Отключение VPN отменит повторы и снимет блокировку."
          : stopNotice === "stopping" ? "Проверяем завершение остановки VPN."
          : killSwitch.state === "off"
          ? "Защита не действует. Нажмите «Отключить VPN»."
          : killSwitchMessages[killSwitch.state]}</span>
        {#if killSwitchStopError}<p role="alert">{killSwitchStopError.message}</p>{/if}
      </div>
      <button class="secondary-button defender-action" type="button"
        onclick={() => toggleConnection(true)} disabled={connectionActionState.cancelBusy}>
        {stopNotice === "stopping" ? "Повторить остановку" : "Отключить VPN"}
      </button>
    </section>
  {:else if killSwitch?.enabled && killSwitch.state === "unavailable" && view !== "connection"}
    <p class="diagnostics-status" role="status">Kill Switch недоступен в текущем runtime</p>
  {/if}
  {#if windowsDefender && defenderBannerVisible()}
    <section class="defender-banner" aria-live="polite">
      <div>
        <p class="eyebrow">
          {reportedThirdPartyBlocker?.name ??
            activeThirdPartyAntivirus?.name ??
            "Защита Windows"}
        </p>
        <strong>
          {reportedThirdPartyBlocker
            ? `${reportedThirdPartyBlocker.name} может блокировать компонент Stray`
            : windowsDefender.dllPresent
            ? "Microsoft Defender может заблокировать Stray"
            : activeThirdPartyAntivirus
              ? `${activeThirdPartyAntivirus.name} мог удалить компонент Stray`
              : "Антивирус мог удалить компонент Stray"}
        </strong>
        <span>
          {reportedThirdPartyBlocker
            ? `Добавьте ${windowsDefender.dllPath ?? "amneziawg-tunnel.dll"} в исключения ${reportedThirdPartyBlocker.name} и нажмите «Старт» снова.`
            : windowsDefender.dllPresent
            ? "Добавьте компонент AmneziaWG в исключения перед подключением."
            : `Проверьте карантин, восстановите ${windowsDefender.dllPath ?? "amneziawg-tunnel.dll"} и добавьте файл в исключения. Если восстановление недоступно — настройте исключение и переустановите Nelomai.`}
        </span>
        {#if defenderRepairMessage}<span>{defenderRepairMessage}</span>{/if}
      </div>
      {#if windowsDefender.state === "missing"}
        <button
          class="secondary-button defender-action"
          type="button"
          onclick={repairWindowsDefender}
          disabled={defenderRepairBusy}
        >
          {defenderRepairBusy ? "Исправляем…" : "Исправить"}
        </button>
      {/if}
    </section>
  {:else if defenderRepairMessage && !(windowsDefender?.state === "excluded" && windowsDefender?.dllPresent)}
    <p class="diagnostics-status" role="status">{defenderRepairMessage}</p>
  {/if}
  {#if updateDialogId && updateStatus && updateDialogId===updateStatus.offerId}
    <UpdatePrompt status={updateStatus} visible={updateUiVisible} busy={updateBusy} onconfirm={installUpdate} onlater={deferUpdate} onpresented={markUpdatePresented}
      diagnosticsOpen={supportOpen} ondiagnostics={supportAvailable ? openSupportDiagnostics : undefined}
    />
  {/if}
  {#if updateStatus && updateStatus.phase !== "idle" && view !== "sign_in"}
    <section class="update-banner" aria-live="polite">
      <div><p class="eyebrow">Обновление</p><strong>{updateStatus.version ? `Nelomai ${updateStatus.version}` : "Проверка версии"}</strong>
      <span>{updateMessage(updateStatus)}</span>{#if updateStatus.phase==="downloading"}<span>{updateProgress(updateStatus)}</span>{/if}</div>
      {#if updateStatus.phase==="ready_to_restart"}
        <button class="primary-button update-action" type="button" onclick={restartForUpdate} disabled={updateBusy}>Перезапустить</button>
      {:else if canConfirmUpdate(updateStatus)}
        <button class="secondary-button update-action" type="button" onclick={showUpdatePrompt} disabled={updateBusy}>Обновить</button>
      {/if}
    </section>
  {/if}

  <section class="workspace" aria-live="polite">
    {#if view === "loading" && !startupConnection}
      <div class="center-state">
        <div class="loader" aria-hidden="true"></div>
        <h1>{startupSlow ? "Запуск занимает больше времени" : "Открываем приложение"}</h1>
        {#if startupSlow}
          <p>Проверяем сеть. Ожидание будет остановлено автоматически.</p>
        {/if}
      </div>
    {:else if view === "sign_in"}
      <form class="panel sign-in" onsubmit={submitLogin}>
        <div>
          <p class="eyebrow">Личный аккаунт</p>
          <h1>Вход в Nelomai</h1>
        </div>
        <label>
          <span>Логин</span>
          <input
            bind:value={login}
            autocomplete="username"
            required
            spellcheck="false"
          />
        </label>
        <label>
          <span>Пароль</span>
          <input
            bind:value={password}
            type="password"
            autocomplete="current-password"
            required
          />
        </label>
        <label>
          <span>Название устройства</span>
          <input bind:value={deviceName} maxlength={DEVICE_NAME_MAX_LENGTH} required />
        </label>
        {#if error}<p class="error-message">{error}</p>{/if}
        <LogoutRecovery required={logoutRecoveryRequired} {busy} onretry={logout} />
        <button class="primary-button" type="submit" disabled={busy}>
          {busy ? "Входим…" : "Войти"}
        </button>
        <SupportDiagnosticsButton />
      </form>
    {:else if view === "peer_selection"}
      <div class="panel peer-panel">
        <div class="panel-heading">
          <div>
            <p class="eyebrow">Это устройство</p>
            <h1>Выберите пир</h1>
          </div>
          <span class="counter">{peers.length}</span>
        </div>

        {#if peers.length}
          <div class="peer-list">
            {#each peers as peer}
              <label class:disabled={!peer.selectable} class="peer-row">
                <input
                  type="radio"
                  name="peer"
                  value={peer.id}
                  bind:group={selectedPeerId}
                  disabled={!peer.selectable}
                />
                <span class="peer-copy">
                  <strong>{peer.name}</strong>
                  <span>{peer.interface_name} · пир {peer.slot}</span>
                  <span class="peer-comment">
                    {peer.comment || "Комментария ещё нет"}
                  </span>
                </span>
                <span class="peer-state">
                  {peer.last_handshake_at ? "Использовался" : "Свободен"}
                </span>
              </label>
            {/each}
          </div>
          {#if error}<p class="error-message">{error}</p>{/if}
          <button
            class="primary-button"
            type="button"
            onclick={bindSelectedPeer}
            disabled={!selectedPeerId || busy}
          >
            {busy ? "Сохраняем…" : "Использовать этот пир"}
          </button>
        {:else}
          <div class="empty-state">
            <h2>{error ? "Не удалось загрузить пиры" : "Нет доступных пиров"}</h2>
            {#if error}<p class="error-message">{error}</p>{/if}
            {#if !error}
              <p>Все пиры уже заняты. Освободите один из них в панели и проверьте снова.</p>
            {/if}
            <button class="secondary-button" type="button" onclick={loadPeers}>
              Проверить ещё раз
            </button>
          </div>
        {/if}
      </div>
    {:else if view === "connection" || startupConnection}
      <div class="connection-layout">
        <section class="panel connection-panel">
          <div>
            {#if !startupConnection}<p class="eyebrow">Подключение</p>{/if}
            <h1>
              {startupConnection ? "Подключение"
                : transitionText ? transitionText
                : visibleConnectionIntent === "recovering"
                ? "Восстанавливаем подключение"
                : visibleConnectionIntent === "blocked_terminal"
                  ? "Нужно ваше действие"
                : phase === "connected"
                ? connectedHeading
                : phase === "connecting"
                  ? "Подключаемся"
                : phase === "stopping"
                  ? "Завершаем подключение"
                  : "Готово к запуску"}
            </h1>
          </div>

          {#if !startupConnection && bootstrap?.device?.platform === "android" && dns46DotHostname(bootstrap.capabilities)}
            <p class="hint">Private DNS Nelomai: <strong>{dns46DotHostname(bootstrap.capabilities)}</strong>.
              В настройках Android откройте «Частный DNS», выберите имя хоста и укажите этот адрес.</p>
          {/if}

          <button
            class:stop={!startupConnection && connectionAction === "stop" && !localStopPendingCleanup}
            class="connect-button"
            type="button"
            onclick={() => toggleConnection()}
            disabled={startupConnection || localStopPendingCleanup || !canBeginConnectionAction(
              connectionActionState,
              connectionAction === "stop" ? pageBusy : busy,
              connectionAction === "stop" || connectionActionState.startBusy,
              runtimeStateSync.blocking || snapshotStale || runtimeSelectionBusy,
            ) ||
              (connectionAction === "start" &&
                (!splitTunnelLoaded || splitTunnelBlocksStart)) ||
              (protectionBusy && connectionAction !== "stop" && !connectionActionState.startBusy) ||
              (connectionAction !== "stop" && killSwitchMutation === "confirmed-disable") ||
              (connectionAction !== "stop" && runtimeStartBlocked(runtimeStatus))}
          >
            <span>
              {startupConnection ? "Старт"
                : localStopPendingCleanup ? "Выключен"
                : connectionActionState.cancelBusy ||
                  (phase === "stopping" && connectionIntentStatus === "none")
                  ? "Выключаем"
                : connectionAction === "stop"
                ? "Стоп"
                : runtimeStateSync.blocking || snapshotStale ? "Проверяем состояние"
                : connectionAction === "retry"
                  ? "Повторить"
                  : "Старт"}
            </span>
            <small>
              {startupConnection
                ? "Станет доступен после проверки"
                : localStopPendingCleanup
                ? "Завершаем очистку на сервере"
                : transitionText ? transitionText
                : busy
                ? phaseLabels[phase]
                : connectionAction === "stop"
                  ? "Остановить и отменить повторы"
                  : connectionAction === "retry"
                    ? "Возобновить восстановление"
                  : "Нажмите для переключения"}
            </small>
          </button>

          {#if startupConnection && startupPending && !bootstrapPending}
            <button class="secondary-button" type="button" onclick={() => restore()} disabled={busy}>
              Повторить
            </button>
          {/if}
          {#if !startupConnection && localStopPendingCleanup}
            <p role="status">
              VPN на устройстве выключен. Очистка на сервере выполняется в фоне.
              {#if connectionIntentStatus === "recovering"}
                Автоматическое восстановление остаётся включённым.
              {:else}
                Повторное подключение станет доступно после её завершения.
              {/if}
            </p>
          {/if}

          {#if !startupConnection && (connectionHasSecondaryStop || (localStopPendingCleanup && connectionIntentStatus === "recovering"))}
            <button
              class="secondary-button blocked-stop-button"
              type="button"
              onclick={() => toggleConnection(true)}
              disabled={!canBeginConnectionAction(connectionActionState, pageBusy, true)}
            >
              Стоп
            </button>
          {/if}

          {#if !startupConnection && connectionRecoveryCopy}
            <p class:warning-message={visibleConnectionIntent === "blocked_terminal"}>
              {connectionRecoveryCopy}
              {#if visibleConnectionIntent === "recovering" && nextRetryAtUnix !== null}
                Следующая попытка запланирована автоматически.
              {/if}
            </p>
          {/if}

          {#if !startupConnection && !transitionText && phase === "connected" && reserveState !== null}
            <p class="reserve-status" aria-live="polite">
              {connectionPresentation.statusText}
              {#if desktopActiveSlot !== null}
                · Активный канал {desktopActiveSlot}
              {/if}
            </p>
          {/if}

          {#if !startupConnection && !transitionText && phase === "connected"}
            <dl class="connection-metrics" aria-label="Показатели подключения"
              title={isAndroidRuntime()
                ? "Задержка и доля неудачных HTTPS-запросов до узла вне VPN"
                : "Задержка и доля неудачных HTTPS-запросов к панели"}>
              <div>
                <dt>Трафик сессии</dt>
                <dd>
                  ↓ {formatBytes(connectionMetrics?.receivedBytes ?? 0)}
                  <span>↑ {formatBytes(connectionMetrics?.sentBytes ?? 0)}</span>
                </dd>
              </div>
              <div>
                <dt>{isAndroidRuntime() ? "До узла" : "До панели"}</dt>
                <dd>
                  {connectionMetrics?.latencyMs == null
                    ? "—"
                    : `${connectionMetrics.latencyMs} мс`}
                </dd>
              </div>
              <div>
                <dt>Сбои проб</dt>
                <dd>
                  {connectionMetrics?.packetLossPercent == null
                    ? "—"
                    : `${connectionMetrics.packetLossPercent}%`}
                </dd>
              </div>
            </dl>
            {#if isAndroidRuntime()}
              <small class="probe-note">Задержка и доля неудачных HTTPS-запросов до узла вне VPN.</small>
            {/if}
          {/if}

          {#if !startupConnection && error}<p class="error-message">{error}</p>{/if}
          {#if !startupConnection && peerActionError && peerActionError !== error}<p class="error-message">{peerActionError}</p>{/if}
          {#if !startupConnection && shownWarning}
            <p class="warning-message">
              {splitTunnelWarningMessage(shownWarning)}
            </p>
          {/if}
          {#if !startupConnection && splitTunnelBlocksStart &&
            phase !== "connecting" &&
            phase !== "connected" &&
            phase !== "stopping"}
            <p class="error-message">
              Выберите хотя бы одно приложение для подключения через VPN
            </p>
          {/if}
        </section>

        {#if !startupConnection}
        <aside class="panel settings-panel">
          <div>
            <p class="eyebrow">Маршрут</p>
            <h2>Параметры подключения</h2>
          </div>

          <fieldset
            disabled={busy ||
              connectionIntentStatus !== "none" ||
              phase === "connecting" ||
              phase === "connected" ||
              phase === "stopping"}
          >
            <legend>Система</legend>
            <div class="segmented">
              <label>
                <input
                  type="radio"
                  value="tic"
                  bind:group={selectedLayer}
                  onchange={changeLayer}
                />
                <span>Tic / Tak</span>
              </label>
              <label>
                <input
                  type="radio"
                  value="stray"
                  bind:group={selectedLayer}
                  onchange={changeLayer}
                />
                <span>Stray</span>
              </label>
            </div>
          </fieldset>

          {#if selectedLayer === "tic"}
            <label class="select-field">
              <span>Режим</span>
              <select
                bind:value={ticConnectionMode}
                onchange={refreshProbes}
                disabled={busy ||
                  connectionIntentStatus !== "none" ||
                  phase === "connecting" ||
                  phase === "connected" ||
                  phase === "stopping"}
              >
                <option value="personal">Постоянный пир</option>
                <option value="dynamic">Динамический</option>
              </select>
            </label>
            <label class="select-field">
              <span>Маршрут</span>
              <select
                bind:value={routeMode}
                onchange={refreshProbes}
                disabled={busy ||
                  connectionIntentStatus !== "none" ||
                  phase === "connecting" ||
                  phase === "connected" ||
                  phase === "stopping"}
              >
                <option value="via_tak">Через Tak</option>
                <option value="standalone">Напрямую</option>
              </select>
            </label>
            {#if routeMode === "via_tak" && appPreferences}
              <label class="select-field">
                <span>Выход в интернет</span>
                <select
                  value={selectedEgressMode}
                  onchange={setTicEgressMode}
                  disabled={busy ||
                    connectionIntentStatus !== "none" ||
                    phase === "connecting" ||
                    phase === "connected" ||
                    phase === "stopping"}
                >
                  <option value="ipv4">IPv4</option>
                  <option value="prefer_ipv6">IPv6, если доступен</option>
                </select>
                <small>
                  Настройка сохраняется отдельно для постоянного и динамического режима
                </small>
              </label>
            {/if}
          {/if}

          {#if bootstrap?.binding}
            <div class="binding-summary">
              <span>Используемый пир</span>
              <strong>{bootstrap.binding.interface_name} · {bootstrap.binding.slot}</strong>
            </div>
          {/if}
          <div class="binding-summary">
            <span>Доступные серверы</span>
            <strong>
              {requiresServerProbes(selectedLayer, ticConnectionMode)
                ? probeBusy
                  ? "Проверяем"
                  : availableCandidates
                : "Личный пир"}
            </strong>
          </div>
          {#if appPreferences}
              <label class="update-preference">
                <span>
                  <strong>Использовать резервное подключение</strong>
                  <small>{bootstrap?.device?.platform === "android"
                    ? "Выключение освободит резерв; включение применится после переподключения"
                    : "Изменение настройки применится при следующем подключении"}</small>
                </span>
                <input
                  type="checkbox"
                  checked={appPreferences.useReserveConnection}
                  onchange={setUseReserveConnection}
                />
              </label>
            <label class="select-field">
              <span>DNS</span>
              <select
                value={appPreferences.dnsProvider}
                onchange={setDnsProvider}
                disabled={busy ||
                  connectionIntentStatus !== "none" ||
                  phase === "connecting" ||
                  phase === "connected" ||
                  phase === "stopping"}
              >
                <option value="auto">Автовыбор</option>
                <option value="google">Google</option>
                <option value="yandex">Яндекс</option>
                <option value="quad9">Quad9</option>
              </select>
              <small>
                {appPreferences.dnsProvider === "auto"
                  ? "Используется наиболее подходящий доступный DNS"
                  : "Используются только DNS выбранного провайдера"}
              </small>
            </label>
          {/if}
          {#if killSwitch && (killSwitch.supported || killSwitch.enabled || killSwitch.state === "unknown")}
            <label class="update-preference">
              <span>
                <strong>Kill Switch</strong>
                <small id="kill-switch-status" aria-live="polite">
                  {desktopProtectionChecking || (transitionText && killSwitch.state === "armed") ? protectionCheckText(killSwitch.state)
                    : killSwitch.enabled || killSwitch.state !== "off"
                    ? stopNotice === "off"
                      ? "Защита не действует"
                      : killSwitchMessages[killSwitch.state]
                    : "Блокирует прямой доступ в интернет при потере VPN"}
                </small>
              </span>
              <input
                type="checkbox"
                aria-label="Kill Switch"
                aria-describedby="kill-switch-status"
                checked={killSwitch.enabled}
                disabled={killSwitchBusy || busy || runtimeSelectionBusy || (!killSwitch.supported && !killSwitch.enabled) || phase === "connecting" ||
                  (phase === "stopping" && !(killSwitch.enabled && killSwitchNeedsStop))}
                onchange={setKillSwitch}
              />
            </label>
            <dialog
              class="killswitch-confirmation"
              bind:this={killSwitchDialog}
              aria-labelledby="killswitch-confirmation-title"
              aria-describedby="killswitch-confirmation-description"
            >
              <h2 id="killswitch-confirmation-title">
                {killSwitchConfirmation === "enable" ? "Включить Kill Switch?" : "Отключить Kill Switch?"}
              </h2>
              <p id="killswitch-confirmation-description">
                {#if killSwitchConfirmation === "enable"}
                  Kill Switch заблокирует прямой доступ в интернет при потере VPN.
                  Чтобы снять блокировку, нажмите «Отключить VPN».
                {:else}
                  Для отключения защиты нужно остановить VPN. Трафик сможет идти напрямую.
                {/if}
              </p>
              <div class="killswitch-confirmation-actions">
                <button class="secondary-button" type="button" onclick={() => killSwitchDialog?.close()}>Отмена</button>
                <button class="primary-button" type="button" onclick={confirmKillSwitch}>
                  {killSwitchConfirmation === "enable" ? "Включить" : "Отключить VPN и защиту"}
                </button>
              </div>
            </dialog>
          {/if}
          {#if updateStatus?.supported}
            <label class="update-preference">
              <span>
                <strong>Проверять и скачивать обновления</strong>
                <small>{bootstrap?.device?.platform === "android" ? "Проверять при открытии приложения. Установка — с вашего согласия." : "Проверять каждые 30 минут. Установка — с вашего согласия."}</small>
              </span>
              <input
                type="checkbox"
                checked={updateStatus.automatic}
                onchange={setAutomaticUpdates}
              />
            </label>
          {/if}
          {#if updateStatus?.supported || (updateStatus === null && manualUpdateResult !== null)}
            <button class="secondary-button" type="button" onclick={()=>refreshUpdateOffer("manual")} disabled={updateStatus?.phase==="checking"}>Проверить обновления</button>
            {#if manualUpdateResult}<p aria-live="polite">{manualUpdateResult}</p>{/if}
          {/if}
          {#if runtimeStatus}
            <RuntimeSelector
              status={runtimeStatus}
              busy={busy || runtimeSelectionBusy}
              onselect={selectRuntime}
              onrestart={restartRuntime}
            />
          {/if}
          {#if vpnNotificationSettings}
            <button class="secondary-button" type="button" onclick={() => vpnNotificationSettings?.open()}>
              Уведомление VPN
            </button>
            <small>В настройках Android можно скрыть уведомление из шторки.</small>
          {/if}
          {#if appPreferences?.closeToTraySupported}
            <label class="update-preference">
              <span>
                <strong>Крестик сворачивает в трей</strong>
                <small>Приложение продолжит работать в фоне</small>
              </span>
              <input
                type="checkbox"
                checked={appPreferences.closeToTray}
                onchange={setCloseToTray}
              />
            </label>
          {/if}
          <button
            class="secondary-button"
            type="button"
            onclick={openSplitTunnel}
            disabled={busy || splitTunnelBusy}
          >
            {splitTunnelBusy ? "Открываем…" : "Split-tunnel"}
          </button>
          {#if pinnedStray || (selectedLayer === "stray" && phase === "connected")}
            <button
              class="secondary-button"
              type="button"
              onclick={toggleSavedStray}
              disabled={busy}
            >
              {pinnedStray || connection?.pinned
                ? "Отменить сохранение Stray"
                : "Сохранить подключение"}
            </button>
          {/if}
          {#if savedStrayCheck}
            <button
              class="secondary-button"
              type="button"
              onclick={checkSavedStray}
              disabled={busy || savedStrayCheck.pending}
            >
              {savedStrayCheck.pending ? "Проверяем…" : "Проверить сохранение Stray"}
            </button>
            {#if savedStrayCheck.message}<small aria-live="polite">{savedStrayCheck.message}</small>{/if}
          {/if}
          <button
            class="quiet-button binding-action"
            type="button"
            onclick={unbindPeer}
            disabled={busy}
          >
            Выбрать другой пир
          </button>
          {#if runtimeStatus?.containerVersion}
            <p class="installed-version">Версия приложения {runtimeStatus.containerVersion}</p>
          {/if}
        </aside>
        {#if protectionStatus && !showProtectionAtTop}
          <div class="protection-settings">{@render protectionPanel(protectionStatus)}</div>
        {/if}
        {/if}
      </div>
    {:else if view === "access_expired"}
      <div class="panel message-panel">
        <p class="eyebrow">Доступ</p>
        <h1>Подключение пока недоступно</h1>
        <p>Срок доступа истёк. Продлите его в панели, затем нажмите «Проверить снова».</p>
        <button class="secondary-button" type="button" onclick={() => restore()} disabled={busy}>
          Проверить снова
        </button>
      </div>
    {:else if view === "update_required"}
      <div class="panel message-panel">
        <p class="eyebrow">Обновление</p>
        <h1>Нужно обновить Nelomai</h1>
        {#if bootstrap?.update.release_notes}
          <p>{bootstrap.update.release_notes}</p>
        {/if}
        {#if updateStatus?.supported}
          {#if updateStatus.phase === "ready_to_restart"}
            <button
              class="primary-button"
              type="button"
              onclick={restartForUpdate}
              disabled={updateBusy}
            >
              Перезапустить
            </button>
          {:else if updateStatus.phase === "awaiting_installation"}
            <p>Завершите обновление в системном окне Android.</p>
            <button
              class="primary-button"
              type="button"
              onclick={installUpdate}
              disabled={updateBusy}
            >
              {updateBusy ? "Открываем…" : "Открыть снова"}
            </button>
          {:else if canConfirmUpdate(updateStatus)}
            <button
              class="primary-button"
              type="button"
              onclick={showUpdatePrompt}
              disabled={updateBusy}
            >
              {updateBusy ? "Начинаем…" : "Обновить"}
            </button>
          {/if}
        {:else}
          <p>Установите новую версию приложения вручную.</p>
        {/if}
      </div>
    {:else}
      <div class="panel message-panel">
        <p class="eyebrow">{runtimeChannelClosed ? "Служба подключения" : "Подключение к панели"}</p>
        <h1>{!runtimeChannelClosed && (startupPending || bootstrapPending)
          ? (refreshPending ? "Восстанавливаем соединение с аккаунтом"
            : startupPending ? "Завершаем подготовку приложения" : "Подключаемся к панели")
          : "Сейчас сервис недоступен"}</h1>
        {#if runtimeChannelClosed}
          <p class="error-message">Потеряна связь со службой подключения. Статус защиты неизвестен.</p>
          <p>Полностью завершите Nelomai и заново откройте приложение. На Android: Настройки → Приложения → Nelomai → Остановить. Данные очищать не нужно.</p>
        {:else if error}
          <p class="error-message">{error}</p>
        {/if}
        {#if !runtimeChannelClosed}
          <button class="secondary-button" type="button" onclick={() => restore()} disabled={busy}>
            {busy ? "Проверяем…" : "Повторить"}
          </button>
        {/if}
      </div>
    {/if}
  </section>
</main>

{#if !runtimeChannelClosed && splitTunnelOpen && splitTunnelState}
  <SplitTunnelSettings
    state={splitTunnelState}
    applications={splitTunnelApplications}
    busy={splitTunnelBusy}
    killSwitchEnabled={killSwitch?.enabled || killSwitch?.state === "armed" || killSwitch?.state === "blocked"}
    allowCloseWhileBusy={killSwitchNeedsStop}
    ondiagnostics={supportAvailable ? openSupportDiagnostics : undefined}
    onclose={() => closeOverlay("split_tunnel")}
    onsave={saveSplitTunnel}
    {androidLanAutomatic}
    onandroidlanmode={saveAndroidLanMode}
    onrefresh={() => loadSplitTunnel(true)}
    onaddaddressrule={addSplitTunnelAddressRule}
    onremoveaddressrule={removeSplitTunnelAddressRule}
  />
{/if}

{#if notificationsOpen}
  <NotificationsPanel
    {notifications}
    unreadCount={notificationUnreadCount}
    nextCursor={notificationNextCursor}
    busy={notificationsBusy}
    error={notificationsError}
    ondiagnostics={supportAvailable ? openSupportDiagnostics : undefined}
    onclose={() => closeOverlay("notifications")}
    onread={markNotificationRead}
    onreadall={markAllNotificationsRead}
    onloadmore={() => refreshNotifications(true)}
  />
{/if}

{#if changelogOpen}
  <ChangelogPanel
    history={getReleaseHistory()}
    ondiagnostics={supportAvailable ? openSupportDiagnostics : undefined}
    diagnosticsOpen={supportOpen}
    onclose={() => closeOverlay("changelog")}
  />
{/if}


{#if supportAvailable}
  <SupportDiagnostics bind:this={supportDialog} bind:open={supportOpen} />
{/if}

<style>
  .killswitch-confirmation {
    width: min(420px, calc(100vw - 48px));
    padding: 28px;
    border: 1px solid #68707855;
    border-radius: 8px;
    background: #101418;
    color: #f5f6f8;
  }

  .killswitch-confirmation::backdrop {
    background: #10182088;
  }

  .killswitch-confirmation h2 {
    margin: 0 0 16px;
  }

  .killswitch-confirmation p {
    line-height: 1.5;
  }

  .killswitch-confirmation-actions {
    display: flex;
    flex-wrap: wrap;
    justify-content: flex-end;
    gap: 10px;
    margin-top: 24px;
  }

  :global(*) {
    box-sizing: border-box;
  }

  :global(html) {
    min-width: 320px;
    min-height: 100%;
    color-scheme: dark;
  }

  :global(body) {
    margin: 0;
    min-width: 320px;
    min-height: 100dvh;
    color: #f5f6f8;
    background:
      linear-gradient(180deg, rgba(12, 35, 43, 0.34), transparent 42%),
      #080a0d;
    font-family:
      Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI",
      sans-serif;
  }

  :global(button),
  :global(input),
  :global(select) {
    font: inherit;
  }

  :global(button) {
    letter-spacing: 0;
  }

  .app-shell {
    min-height: 100dvh;
    padding:
      env(safe-area-inset-top, 0px)
      env(safe-area-inset-right, 0px)
      env(safe-area-inset-bottom, 0px)
      env(safe-area-inset-left, 0px);
    display: grid;
    grid-template-rows: auto 1fr;
  }

  .app-shell.has-protection {
    grid-template-rows: auto auto 1fr;
  }

  .protection-priority {
    width: min(1180px, calc(100% - 40px));
    margin: 0 auto;
  }

  .protection-settings {
    grid-column: 2;
  }

  header {
    width: min(1180px, calc(100% - 40px));
    min-height: 72px;
    margin: 0 auto;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 20px;
    border-bottom: 1px solid #242a30;
  }

  .brand {
    display: inline-flex;
    align-items: center;
    gap: 10px;
    color: #fff;
    font-size: 21px;
    font-weight: 720;
    text-decoration: none;
  }

  .brand-mark {
    width: 34px;
    height: 34px;
    display: grid;
    place-items: center;
    color: #071011;
    background: #f4f6f7;
    border-radius: 7px;
    font-size: 21px;
  }

  .header-actions,
  .status {
    display: flex;
    align-items: center;
  }

  .header-actions {
    gap: 16px;
  }

  .status {
    gap: 8px;
    color: #aeb6bd;
    font-size: 13px;
  }

  .status > span {
    width: 8px;
    height: 8px;
    border-radius: 50%;
    background: #85909a;
  }

  .status[data-phase="ready"] > span,
  .status[data-phase="connected"] > span {
    background: #59d6bd;
  }

  .status[data-phase="error"] > span,
  .status[data-phase="server_unavailable"] > span,
  .status[data-phase="access_expired"] > span {
    background: #e97171;
  }

  .workspace {
    width: min(1180px, calc(100% - 40px));
    margin: 0 auto;
    padding: 48px 0 64px;
    display: grid;
    place-items: center;
  }

  .diagnostics-status {
    width: min(1180px, calc(100% - 40px));
    margin: 10px auto 0;
    color: #aeb6bd;
    font-size: 13px;
    text-align: right;
  }

  .update-banner,
  .killswitch-banner,
  .defender-banner {
    width: min(1180px, calc(100% - 40px));
    margin: 14px auto 0;
    padding: 16px 18px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 18px;
    border: 1px solid #32675f;
    border-radius: 8px;
    background: #102923;
  }

  .update-banner > div,
  .killswitch-banner > div,
  .defender-banner > div {
    min-width: 0;
    display: grid;
    gap: 4px;
  }

  .update-banner .eyebrow,
  .killswitch-banner [role="alert"],
  .defender-banner .eyebrow {
    margin: 0;
  }

  .update-banner strong,
  .update-banner span,
  .killswitch-banner strong,
  .killswitch-banner span,
  .defender-banner strong,
  .defender-banner span {
    overflow-wrap: anywhere;
  }

  .update-banner span,
  .killswitch-banner span,
  .defender-banner span {
    color: #b7c7c3;
    font-size: 13px;
  }

  .update-action {
    flex: 0 0 auto;
  }

  .killswitch-banner,
  .defender-banner {
    border-color: #8a6434;
    background: #302313;
  }

  .defender-action {
    flex: 0 0 auto;
  }

  .panel {
    width: 100%;
    border: 1px solid #303841;
    border-radius: 8px;
    background: rgba(16, 20, 24, 0.94);
    box-shadow: 0 18px 48px rgba(0, 0, 0, 0.22);
  }

  .sign-in {
    width: min(440px, 100%);
    padding: 32px;
    display: grid;
    gap: 20px;
  }

  h1,
  h2,
  p {
    margin-top: 0;
  }

  h1 {
    margin-bottom: 0;
    font-size: clamp(28px, 4vw, 40px);
    line-height: 1.08;
    letter-spacing: 0;
  }

  h2 {
    margin-bottom: 0;
    font-size: 20px;
    letter-spacing: 0;
  }

  .eyebrow {
    margin-bottom: 7px;
    color: #68cfc0;
    font-size: 12px;
    font-weight: 720;
    text-transform: uppercase;
  }

  label {
    display: grid;
    gap: 8px;
    color: #cbd1d6;
    font-size: 13px;
  }

  input,
  select {
    width: 100%;
    min-height: 44px;
    padding: 0 12px;
    color: #fff;
    border: 1px solid #3a444d;
    border-radius: 6px;
    outline: none;
    background: #0c1014;
  }

  input:focus,
  select:focus {
    border-color: #67d5c4;
    box-shadow: 0 0 0 3px rgba(103, 213, 196, 0.14);
  }

  button {
    min-height: 42px;
    border: 0;
    border-radius: 6px;
    cursor: pointer;
  }

  button:disabled {
    cursor: wait;
    opacity: 0.58;
  }

  .primary-button,
  .secondary-button {
    padding: 0 18px;
    color: #06110f;
    background: #67d5c4;
    font-weight: 740;
  }

  .secondary-button {
    color: #effaf8;
    border: 1px solid #3a8075;
    background: #173d38;
  }

  .blocked-stop-button {
    width: 100%;
  }

  .quiet-button {
    min-height: 34px;
    padding: 0 12px;
    color: #d1d7dc;
    border: 1px solid #343c44;
    background: transparent;
  }

  .notification-button {
    position: relative;
    display: inline-flex;
    align-items: center;
    gap: 8px;
  }

  .notification-button > span {
    min-width: 20px;
    height: 20px;
    padding: 0 6px;
    display: grid;
    place-items: center;
    color: #06110f;
    border-radius: 10px;
    background: #67d5c4;
    font-size: 11px;
    font-weight: 760;
  }

  .binding-action {
    width: 100%;
  }

  .installed-version {
    margin: 0;
    color: #9ca5ad;
    font-size: 12px;
  }

  .error-message {
    margin: 0;
    color: #ff9999;
    font-size: 13px;
  }

  .warning-message {
    margin: 0;
    padding: 10px 12px;
    color: #ffe5ae;
    border: 1px solid #6f562b;
    border-radius: 6px;
    background: #2a2112;
    font-size: 13px;
    line-height: 1.45;
  }

  .reserve-status {
    margin: 0;
    color: #aebfc0;
    font-size: 13px;
    text-align: center;
  }

  .center-state {
    display: grid;
    justify-items: center;
    gap: 18px;
    text-align: center;
  }

  .center-state p {
    max-width: 360px;
    margin: -8px 0 0;
    color: #9ca8b0;
    font-size: 13px;
    line-height: 1.5;
  }

  .loader {
    width: 30px;
    height: 30px;
    border: 3px solid #2d393d;
    border-top-color: #67d5c4;
    border-radius: 50%;
    animation: spin 0.8s linear infinite;
  }

  @keyframes spin {
    to {
      transform: rotate(360deg);
    }
  }

  .peer-panel {
    max-width: 780px;
    padding: 28px;
    display: grid;
    gap: 24px;
  }

  .panel-heading {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 20px;
  }

  .counter {
    min-width: 38px;
    height: 30px;
    padding: 0 10px;
    display: grid;
    place-items: center;
    color: #9ee5da;
    border: 1px solid #326a62;
    border-radius: 15px;
    font-size: 13px;
  }

  .peer-list {
    display: grid;
    border-top: 1px solid #2a3036;
  }

  .peer-row {
    min-height: 86px;
    padding: 14px 4px;
    display: grid;
    grid-template-columns: 20px minmax(0, 1fr) auto;
    align-items: center;
    gap: 14px;
    border-bottom: 1px solid #2a3036;
    cursor: pointer;
  }

  .peer-row.disabled {
    opacity: 0.45;
    cursor: not-allowed;
  }

  .peer-row input {
    width: 18px;
    min-height: 18px;
    accent-color: #67d5c4;
  }

  .peer-copy {
    min-width: 0;
    display: grid;
    gap: 3px;
  }

  .peer-copy strong,
  .peer-copy span {
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .peer-copy strong {
    color: #fff;
    font-size: 16px;
  }

  .peer-copy span {
    color: #909aa3;
  }

  .peer-comment {
    color: #c5ccd2 !important;
  }

  .peer-state {
    color: #9ca6af;
    font-size: 12px;
  }

  .connection-layout {
    width: 100%;
    display: grid;
    grid-template-columns: minmax(0, 1.5fr) minmax(300px, 0.75fr);
    gap: 20px;
  }

  .connection-panel,
  .settings-panel {
    padding: 30px;
  }

  .connection-panel {
    min-height: 450px;
    display: grid;
    /* A delayed state read hides metrics. Keep Stop anchored above them
       even when the adjacent settings panel stretches the grid row. */
    align-content: start;
    gap: 36px;
  }

  .connect-button {
    width: min(250px, 64vw);
    aspect-ratio: 1;
    min-height: 0;
    justify-self: center;
    display: grid;
    place-content: center;
    gap: 6px;
    color: #07110f;
    border: 10px solid rgba(130, 236, 218, 0.32);
    border-radius: 50%;
    background: #67d5c4;
    box-shadow: 0 0 40px rgba(103, 213, 196, 0.17);
  }

  .connect-button.stop {
    color: #fff;
    border-color: rgba(229, 105, 105, 0.28);
    background: #a52931;
    box-shadow: 0 0 40px rgba(229, 105, 105, 0.15);
  }

  .connect-button span {
    font-size: 32px;
    font-weight: 780;
  }

  .connect-button small {
    font-size: 11px;
  }

  .connection-metrics {
    margin: 0;
    display: grid;
    grid-template-columns: minmax(0, 1.6fr) repeat(2, minmax(90px, 0.7fr));
    gap: 8px;
  }

  .connection-metrics > div {
    min-width: 0;
    padding: 12px 14px;
    border: 1px solid rgba(118, 137, 151, 0.3);
    border-radius: 7px;
    background: rgba(10, 15, 20, 0.72);
  }

  .connection-metrics dt {
    color: #929da6;
    font-size: 11px;
  }

  .probe-note {
    color: #aeb9c0;
    font-size: 11px;
  }

  .connection-metrics dd {
    margin: 5px 0 0;
    color: #f4f7f8;
    font-size: 15px;
    font-weight: 720;
    white-space: nowrap;
  }

  .connection-metrics dd span {
    margin-left: 8px;
    color: #aeb9c0;
  }

  .settings-panel {
    display: grid;
    align-content: start;
    gap: 28px;
  }

  fieldset {
    margin: 0;
    padding: 0;
    border: 0;
  }

  legend,
  .select-field > span,
  .binding-summary > span {
    margin-bottom: 8px;
    color: #9ca5ad;
    font-size: 12px;
  }

  .segmented {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 4px;
    padding: 4px;
    border: 1px solid #333b43;
    border-radius: 7px;
    background: #0c1014;
  }

  .segmented label {
    position: relative;
  }

  .segmented input {
    position: absolute;
    opacity: 0;
    pointer-events: none;
  }

  .segmented span {
    min-height: 38px;
    display: grid;
    place-items: center;
    border-radius: 5px;
  }

  .segmented input:checked + span {
    color: #eafffb;
    background: #225d55;
  }

  .select-field {
    gap: 0;
  }

  .select-field > small {
    margin-top: 7px;
    color: #7f8a92;
    font-size: 11px;
  }

  .binding-summary {
    padding-top: 18px;
    display: grid;
    gap: 4px;
    border-top: 1px solid #2a3036;
  }

  .update-preference {
    padding-top: 18px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 18px;
    border-top: 1px solid #2a3036;
  }

  .update-preference > span {
    display: grid;
    gap: 4px;
  }

  .update-preference small {
    color: #9ca5ad;
    font-size: 12px;
  }

  .update-preference input {
    width: 44px;
    min-height: 24px;
    margin: 0;
    accent-color: #67d5c4;
  }

  .message-panel {
    max-width: 600px;
    padding: 36px;
    display: grid;
    justify-items: start;
    gap: 20px;
  }

  .message-panel p:not(.eyebrow) {
    margin-bottom: 0;
    color: #aeb6bd;
    line-height: 1.55;
  }

  .empty-state {
    min-height: 220px;
    display: grid;
    place-content: center;
    justify-items: center;
    gap: 20px;
    text-align: center;
  }

  @media (max-width: 760px) {
    header,
    .workspace,
    .protection-priority,
    .update-banner,
    .killswitch-banner,
    .defender-banner {
      width: min(100% - 28px, 620px);
    }

    header {
      min-height: 64px;
      padding: 12px 0;
      flex-wrap: wrap;
    }

    .status {
      display: none;
    }

    .header-actions {
      width: 100%;
      order: 2;
      display: grid;
      grid-template-columns: repeat(2, minmax(0, 1fr));
      gap: 8px;
    }

    .header-actions .quiet-button {
      min-width: 0;
      padding: 0 9px;
      font-size: 12px;
    }

    .workspace {
      padding: 24px 0 36px;
      align-items: start;
    }

    .sign-in,
    .peer-panel,
    .connection-panel,
    .settings-panel,
    .message-panel {
      padding: 22px;
    }

    .connection-layout {
      grid-template-columns: 1fr;
    }

    .connection-panel {
      min-height: 390px;
    }

    .connection-metrics {
      grid-template-columns: 1fr 1fr;
    }

    .connection-metrics > div:first-child {
      grid-column: 1 / -1;
    }

    .settings-panel {
      order: 2;
    }

    .protection-settings {
      grid-column: 1;
      order: 3;
    }

    .update-banner,
    .killswitch-banner,
    .defender-banner {
      align-items: stretch;
      flex-direction: column;
    }

    .update-action,
    .defender-action {
      width: 100%;
    }

    .peer-row {
      grid-template-columns: 20px minmax(0, 1fr);
    }

    .peer-state {
      grid-column: 2;
    }
  }

  @media (max-width: 420px) {
    .brand {
      font-size: 19px;
    }

    h1 {
      font-size: 29px;
    }

    .connect-button {
      width: min(230px, 70vw);
    }
  }

  @media (prefers-reduced-motion: reduce) {
    .loader {
      animation-duration: 1.8s;
    }
  }
</style>
