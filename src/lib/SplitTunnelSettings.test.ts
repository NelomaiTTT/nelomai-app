import { render } from "svelte/server";
import { describe, expect, it } from "vitest";

import SplitTunnelSettings from "./SplitTunnelSettings.svelte";
import type {
  InstalledApplication,
  SplitTunnelState,
} from "./split-tunnel";

const applications: InstalledApplication[] = [
  {
    packageId: "com.example.browser",
    displayName: "Browser",
    system: false,
  },
];

function state(androidApiLevel: number): SplitTunnelState {
  return {
    available: true,
    enabled: true,
    mode: "exclude_selected",
    excludeLocalNetworks: true,
    mandatoryExcludedPackages: [],
    suggestedNameFragments: [],
    selectedPackages: [],
    warning: null,
    capabilities: {
      platform: "android",
      androidApiLevel,
      addressSplitTunnel: androidApiLevel >= 33,
      applicationSplitTunnel: androidApiLevel >= 33,
    },
  };
}

describe("SplitTunnelSettings", () => {
  it("keeps the overlay dismissible during a pending mutation when Stop is needed", () => {
    const renderBusySettings = (allowCloseWhileBusy: boolean) => render(SplitTunnelSettings, {
      props: {
        state: state(35),
        applications,
        busy: true,
        allowCloseWhileBusy,
        onclose: () => {},
        onsave: async () => true,
        onrefresh: async () => {},
      },
    }).body.match(/<button[^>]*aria-label="Закрыть"[^>]*>/)?.[0];

    expect(renderBusySettings(false)).toContain("disabled");
    expect(renderBusySettings(true)).toBeDefined();
    expect(renderBusySettings(true)).not.toContain("disabled");
  });

  it("shows the mode, local-network option, search, and application", () => {
    const { body } = render(SplitTunnelSettings, {
      props: {
        state: state(35),
        applications,
        busy: false,
        onclose: () => {},
        onsave: async () => true,
        onrefresh: async () => {},
      },
    });

    expect(body).toContain("Исключить выбранные");
    expect(body).toContain("Исключить локальные адреса");
    expect(body).toContain("Поиск приложений");
    expect(body).toContain("Browser");
  });

  it("shows local-device choice independently of the policy value", () => {
    const { body } = render(SplitTunnelSettings, {
      props: {
        state: state(35),
        applications,
        busy: false,
        androidLanAutomatic: false,
        onclose: () => {},
        onsave: async () => true,
        onrefresh: async () => {},
      },
    });

    expect(body).toContain("Локальные адреса остаются в VPN");
    expect(body).toContain("Применится при следующем подключении");
  });

  it("labels mandatory packages as always outside the VPN in include-only mode", () => {
    const includeOnly = state(35);
    includeOnly.mode = "include_selected";
    includeOnly.mandatoryExcludedPackages = ["com.example.browser"];
    const { body } = render(SplitTunnelSettings, {
      props: {
        state: includeOnly,
        applications,
        busy: false,
        onclose: () => {},
        onsave: async () => true,
        onrefresh: async () => {},
      },
    });

    expect(body).toContain("Всегда вне VPN");
  });

  it("keeps settings visible but explains the Android 12 limitation", () => {
    const { body } = render(SplitTunnelSettings, {
      props: {
        state: state(32),
        applications,
        busy: false,
        onclose: () => {},
        onsave: async () => true,
        onrefresh: async () => {},
      },
    });

    expect(body).toContain("Split-tunnel доступен на Android 13 и новее");
    expect(body).toContain("Browser");
  });

  it("shows only address settings on desktop", () => {
    const desktop = state(35);
    desktop.addressRules = [
      {
        id: 42,
        scope: "all_devices",
        kind: "domain",
        value: "example.com",
      },
    ];
    desktop.capabilities = {
      platform: "windows",
      androidApiLevel: null,
      addressSplitTunnel: true,
      applicationSplitTunnel: false,
    };
    const { body } = render(SplitTunnelSettings, {
      props: {
        state: desktop,
        applications,
        busy: false,
        onclose: () => {},
        onsave: async () => true,
        onrefresh: async () => {},
      },
    });

    expect(body).toContain("Исключить локальные адреса");
    expect(body).toContain(
      "На компьютере локальная сеть всегда доступна напрямую",
    );
    expect(body).toContain("Исключить ресурс из VPN");
    expect(body).toContain("example.com");
    expect(body).toContain("Все мои устройства");
    expect(body).not.toContain("Режим приложений");
    expect(body).not.toContain("Browser");
  });

  it("explains the IPv4 LAN exception requirement with Linux Kill Switch enabled", () => {
    const linux = state(35);
    linux.capabilities = {
      platform: "linux",
      androidApiLevel: null,
      addressSplitTunnel: true,
      applicationSplitTunnel: false,
    };
    const { body } = render(SplitTunnelSettings, {
      props: {
        state: linux,
        applications,
        busy: false,
        killSwitchEnabled: true,
        onclose: () => {},
        onsave: async () => true,
        onrefresh: async () => {},
      },
    });

    expect(body).toContain("Для локальных IPv4-адресов при активном Kill Switch нужны отдельные исключения.");
    expect(body).not.toContain("локальная сеть всегда доступна напрямую");
  });

  it.each([
    ["windows", "Windows подтверждает маршрут без шлюза"],
    ["macos", "при работающем VPN и подтверждённом прямом маршруте"],
  ] as const)("explains automatic on-link access on %s with Kill Switch enabled", (platform, description) => {
    const desktop = state(35);
    desktop.capabilities = {
      platform,
      androidApiLevel: null,
      addressSplitTunnel: true,
      applicationSplitTunnel: false,
    };
    const { body } = render(SplitTunnelSettings, {
      props: {
        state: desktop,
        applications,
        busy: false,
        killSwitchEnabled: true,
        onclose: () => {},
        onsave: async () => true,
        onrefresh: async () => {},
      },
    });

    expect(body).toContain(description);
    expect(body).not.toContain("локальная сеть всегда доступна напрямую");
  });

  it("hides personal address controls while split-tunnel is globally disabled", () => {
    const disabled = state(35);
    disabled.enabled = false;
    disabled.addressRules = [
      {
        id: 42,
        scope: "all_devices",
        kind: "domain",
        value: "example.com",
      },
    ];
    const { body } = render(SplitTunnelSettings, {
      props: {
        state: disabled,
        applications,
        busy: false,
        onclose: () => {},
        onsave: async () => true,
        onrefresh: async () => {},
      },
    });

    expect(body).toContain("Функция пока выключена");
    expect(body).not.toContain("Исключить ресурс из VPN");
    expect(body).not.toContain("example.com");
  });

  it("explains a failed reconnect after the physical network changes", () => {
    const warningState = state(35);
    warningState.warning = "split_tunnel_network_reconnect_failed";
    const { body } = render(SplitTunnelSettings, {
      props: {
        state: warningState,
        applications,
        busy: false,
        onclose: () => {},
        onsave: async () => true,
        onrefresh: async () => {},
      },
    });

    expect(body).toContain(
      "Не удалось обновить подключение после смены сети",
    );
    expect(body).not.toContain("Панель временно недоступна");
  });
});
