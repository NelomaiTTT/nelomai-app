package ru.nelomai.tunnel

import org.junit.Assert.*
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class AndroidLanModePreferenceTest {
    @get:Rule val folder = TemporaryFolder()

    @Test fun missingPreferenceKeepsLanInVpnButSavedChoiceStillApplies() {
        val record = folder.root.resolve("android-lan-mode")
        assertFalse(AndroidLanModePreference(record).automatic())
        assertFalse(record.exists())

        AndroidLanModePreference(record).save(true)
        assertTrue(AndroidLanModePreference(record).automatic())
        AndroidLanModePreference(record).save(false)
        assertFalse(AndroidLanModePreference(record).automatic())
    }

    @Test fun lanModeIsIndependentOfApplicationSplitRulesOnSupportedAndroid() {
        val args = TunnelOptionsArgs().apply { excludeLocalNetworks = true }
        val supported = AndroidSplitTunnel.resolveOptions(35, args)
        assertTrue(supported.excludeLocalNetworks)
        assertFalse(supported.splitSupported)
        assertFalse(AndroidSplitTunnel.resolveOptions(32, args).excludeLocalNetworks)
    }
}
