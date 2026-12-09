package ru.nelomai.client

import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Looper
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.annotation.Implementation
import org.robolectric.annotation.Implements
import org.robolectric.shadows.ShadowConnectivityManager
import org.robolectric.shadows.ShadowNetwork

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34], manifest = Config.NONE, shadows = [BootstrapConnectivityShadow::class])
class BootstrapNetworkMonitorTest {
    @Test fun physicalReturnWakesBootstrapEvenWhenVpnRemainsTheDefaultNetwork() {
        val context = RuntimeEnvironment.getApplication()
        val connectivity = shadowOf(context.getSystemService(ConnectivityManager::class.java)) as BootstrapConnectivityShadow
        var wakes = 0
        val monitor = BootstrapNetworkMonitor(context) { wakes++ }
        monitor.start()
        monitor.start()
        try {
            assertEquals(1, connectivity.networkCallbacks.size)
            assertTrue(connectivity.request!!.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN))
            assertTrue(connectivity.request!!.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET))
            val callback = connectivity.networkCallbacks.single()
            val network = ShadowNetwork.newInstance(42)
            val caps = NetworkCapabilities()
            shadowOf(caps).addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            shadowOf(caps).addTransportType(NetworkCapabilities.TRANSPORT_VPN)
            callback.onCapabilitiesChanged(network, caps)
            shadowOf(Looper.getMainLooper()).idle()
            assertEquals(0, wakes)
            shadowOf(caps).removeTransportType(NetworkCapabilities.TRANSPORT_VPN)
            shadowOf(caps).addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
            callback.onCapabilitiesChanged(network, caps)
            callback.onCapabilitiesChanged(network, caps)
            shadowOf(Looper.getMainLooper()).idle()
            assertEquals("a new physical link wakes once, without waiting for OS validation", 1, wakes)
            shadowOf(caps).addCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
            callback.onCapabilitiesChanged(network, caps)
            callback.onCapabilitiesChanged(network, caps)
            shadowOf(Looper.getMainLooper()).idle()
            assertEquals("new validation gives an early attempt another chance", 2, wakes)
            callback.onLost(network)
            callback.onCapabilitiesChanged(network, caps)
            shadowOf(Looper.getMainLooper()).idle()
            assertEquals(3, wakes)
            callback.onCapabilitiesChanged(ShadowNetwork.newInstance(46), caps)
            monitor.stop()
            shadowOf(Looper.getMainLooper()).idle()
            assertEquals("queued callbacks cannot outlive the subscription", 3, wakes)
            callback.onCapabilitiesChanged(ShadowNetwork.newInstance(43), caps)
            shadowOf(Looper.getMainLooper()).idle()
            assertEquals("late callbacks from a stopped monitor are ignored", 3, wakes)
            monitor.start()
            callback.onCapabilitiesChanged(ShadowNetwork.newInstance(44), caps)
            shadowOf(Looper.getMainLooper()).idle()
            assertEquals("an old subscription cannot wake the next lifecycle", 3, wakes)
            connectivity.networkCallbacks.single().onCapabilitiesChanged(network, caps)
            shadowOf(Looper.getMainLooper()).idle()
            assertEquals(4, wakes)
        } finally {
            monitor.stop()
        }
        assertTrue(connectivity.networkCallbacks.isEmpty())
    }

    @Test fun linksWithoutInternetCapabilityDoNotCauseRequests() {
        val context = RuntimeEnvironment.getApplication()
        val connectivity = shadowOf(context.getSystemService(ConnectivityManager::class.java))
        var wakes = 0
        val monitor = BootstrapNetworkMonitor(context) { wakes++ }
        monitor.start()
        try {
            val network = ShadowNetwork.newInstance(45)
            connectivity.networkCallbacks.single().onCapabilitiesChanged(network, NetworkCapabilities())
            shadowOf(Looper.getMainLooper()).idle()
            assertEquals(0, wakes)
        } finally {
            monitor.stop()
        }
    }

    @Test fun failedRegistrationDoesNotPreventTheNextForegroundAttempt() {
        val context = RuntimeEnvironment.getApplication()
        val connectivity = shadowOf(context.getSystemService(ConnectivityManager::class.java)) as BootstrapConnectivityShadow
        val monitor = BootstrapNetworkMonitor(context) {}
        connectivity.rejectRegistration = true
        monitor.start()
        assertTrue(connectivity.networkCallbacks.isEmpty())
        connectivity.rejectRegistration = false
        monitor.start()
        assertEquals(1, connectivity.networkCallbacks.size)
        monitor.stop()
        assertTrue(connectivity.networkCallbacks.isEmpty())
    }

    @Test fun startWaitsForAValidatedAndUnblockedChangeOfDefaultNetwork() {
        val context = RuntimeEnvironment.getApplication()
        val connectivity = shadowOf(context.getSystemService(ConnectivityManager::class.java)) as BootstrapConnectivityShadow
        var changes = 0
        val bootstrap = BootstrapNetworkMonitor(context) {}
        val monitor = StartNetworkMonitor(context) { changes++ }
        bootstrap.start()
        monitor.start()
        try {
            val cellular = ShadowNetwork.newInstance(51)
            val wifi = ShadowNetwork.newInstance(52)
            val cellularCaps = validatedCaps(NetworkCapabilities.TRANSPORT_CELLULAR)
            val wifiCaps = validatedCaps(NetworkCapabilities.TRANSPORT_WIFI)
            val callback = checkNotNull(connectivity.defaultCallback)
            connectivity.legacyDefaultNetwork = cellular
            connectivity.setNetworkCapabilities(cellular, cellularCaps)
            callback.onAvailable(cellular)
            callback.onCapabilitiesChanged(cellular, cellularCaps)
            callback.onBlockedStatusChanged(cellular, false)
            connectivity.networkCallbacks.single().onCapabilitiesChanged(wifi, wifiCaps)
            shadowOf(Looper.getMainLooper()).idle()
            assertEquals("initial default and validated nondefault networks", 0, changes)

            connectivity.legacyDefaultNetwork = wifi
            callback.onAvailable(wifi)
            callback.onBlockedStatusChanged(wifi, true)
            val captiveWifi = validatedCaps(NetworkCapabilities.TRANSPORT_WIFI).also {
                shadowOf(it).addCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL)
            }
            connectivity.setNetworkCapabilities(wifi, captiveWifi)
            callback.onCapabilitiesChanged(wifi, captiveWifi)
            callback.onBlockedStatusChanged(wifi, false)
            shadowOf(Looper.getMainLooper()).idle()
            assertEquals("a captive default", 0, changes)

            callback.onBlockedStatusChanged(wifi, true)
            connectivity.setNetworkCapabilities(wifi, wifiCaps)
            callback.onCapabilitiesChanged(wifi, wifiCaps)
            shadowOf(Looper.getMainLooper()).idle()
            assertEquals("a validated default blocked for this application", 0, changes)

            callback.onBlockedStatusChanged(wifi, false)
            callback.onCapabilitiesChanged(wifi, wifiCaps)
            callback.onCapabilitiesChanged(cellular, cellularCaps)
            callback.onLost(cellular)
            shadowOf(Looper.getMainLooper()).idle()
            assertEquals("one confirmed default change despite duplicate and obsolete callbacks", 1, changes)
        } finally {
            bootstrap.stop()
        }
    }

    @Test fun validatedReplacementAfterLossOfDefaultAndVpnDoesNotNeedRevalidation() {
        val context = RuntimeEnvironment.getApplication()
        val connectivity = shadowOf(context.getSystemService(ConnectivityManager::class.java)) as BootstrapConnectivityShadow
        var changes = 0
        val monitor = StartNetworkMonitor(context) { changes++ }
        monitor.start()
        val cellular = ShadowNetwork.newInstance(53)
        val vpn = ShadowNetwork.newInstance(54)
        val wifi = ShadowNetwork.newInstance(55)
        val callback = checkNotNull(connectivity.defaultCallback)
        connectivity.legacyDefaultNetwork = cellular
        connectivity.setNetworkCapabilities(cellular, validatedCaps(NetworkCapabilities.TRANSPORT_CELLULAR))
        callback.onAvailable(cellular)
        callback.onCapabilitiesChanged(cellular, validatedCaps(NetworkCapabilities.TRANSPORT_CELLULAR))
        callback.onBlockedStatusChanged(cellular, false)
        shadowOf(Looper.getMainLooper()).idle()
        connectivity.legacyDefaultNetwork = vpn
        callback.onLost(cellular)
        callback.onAvailable(vpn)
        callback.onCapabilitiesChanged(vpn, validatedCaps(NetworkCapabilities.TRANSPORT_VPN))
        callback.onBlockedStatusChanged(vpn, false)
        shadowOf(Looper.getMainLooper()).idle()
        assertEquals("loss and a default VPN do not establish another physical route", 0, changes)

        connectivity.legacyDefaultNetwork = wifi
        connectivity.setNetworkCapabilities(wifi, validatedCaps(NetworkCapabilities.TRANSPORT_WIFI))
        callback.onAvailable(wifi)
        callback.onCapabilitiesChanged(wifi, validatedCaps(NetworkCapabilities.TRANSPORT_WIFI))
        callback.onBlockedStatusChanged(wifi, false)
        shadowOf(Looper.getMainLooper()).idle()
        assertEquals(1, changes)
    }

    @Test fun openingSettingsAndRecreatingTheForegroundObserverPreservesTheStartHandoff() {
        val context = RuntimeEnvironment.getApplication()
        val connectivity = shadowOf(context.getSystemService(ConnectivityManager::class.java)) as BootstrapConnectivityShadow
        var changes = 0
        val monitor = StartNetworkMonitor(context) { changes++ }
        val previousBootstrap = BootstrapNetworkMonitor(context) {}
        val cellular = ShadowNetwork.newInstance(56)
        val wifi = ShadowNetwork.newInstance(57)
        val wifiCaps = validatedCaps(NetworkCapabilities.TRANSPORT_WIFI)
        monitor.start()
        previousBootstrap.start()
        val defaultCallback = checkNotNull(connectivity.defaultCallback)
        connectivity.legacyDefaultNetwork = cellular
        connectivity.setNetworkCapabilities(cellular, validatedCaps(NetworkCapabilities.TRANSPORT_CELLULAR))
        defaultCallback.onAvailable(cellular)
        defaultCallback.onCapabilitiesChanged(cellular, validatedCaps(NetworkCapabilities.TRANSPORT_CELLULAR))
        defaultCallback.onBlockedStatusChanged(cellular, false)
        shadowOf(Looper.getMainLooper()).idle()
        assertEquals(0, changes)

        previousBootstrap.stop()
        connectivity.legacyDefaultNetwork = wifi
        connectivity.setNetworkCapabilities(wifi, wifiCaps)
        defaultCallback.onAvailable(wifi)
        defaultCallback.onCapabilitiesChanged(wifi, wifiCaps)
        defaultCallback.onBlockedStatusChanged(wifi, false)
        shadowOf(Looper.getMainLooper()).idle()
        assertEquals("the change must arrive while Settings obscures Latest", 1, changes)

        val resumedBootstrap = BootstrapNetworkMonitor(context) {}
        resumedBootstrap.start()
        try {
            monitor.start()
            defaultCallback.onCapabilitiesChanged(wifi, wifiCaps)
            shadowOf(Looper.getMainLooper()).idle()
            assertSame(defaultCallback, connectivity.defaultCallback)
            assertEquals("the same route must not be reported when Latest resumes", 1, changes)
        } finally {
            resumedBootstrap.stop()
        }
        assertSame(defaultCallback, connectivity.defaultCallback)
    }

    @Test
    @Config(sdk = [24])
    fun legacyAndroidCanSelectAValidatedDefaultWithoutANewCapabilitiesCallback() {
        val context = RuntimeEnvironment.getApplication()
        val connectivity = shadowOf(context.getSystemService(ConnectivityManager::class.java)) as BootstrapConnectivityShadow
        val cellular = ShadowNetwork.newInstance(58)
        val wifi = ShadowNetwork.newInstance(59)
        connectivity.setNetworkCapabilities(cellular, validatedCaps(NetworkCapabilities.TRANSPORT_CELLULAR))
        connectivity.setNetworkCapabilities(wifi, validatedCaps(NetworkCapabilities.TRANSPORT_WIFI))
        var changes = 0
        val monitor = StartNetworkMonitor(context) { changes++ }
        monitor.start()
        val callback = checkNotNull(connectivity.defaultCallback)
        connectivity.legacyDefaultNetwork = cellular
        callback.onAvailable(cellular)
        shadowOf(Looper.getMainLooper()).idle()
        assertEquals(0, changes)

        callback.onLost(cellular)
        callback.onAvailable(wifi)
        shadowOf(Looper.getMainLooper()).idle()
        assertEquals("a queued callback cannot supersede the effective default", 0, changes)

        callback.onLost(wifi)
        connectivity.legacyDefaultNetwork = wifi
        callback.onAvailable(wifi)
        shadowOf(Looper.getMainLooper()).idle()
        assertEquals(1, changes)
    }

    @Test fun queuedDefaultCallbackCannotPublishAnAlreadyRetiredNetwork() {
        val context = RuntimeEnvironment.getApplication()
        val connectivity = shadowOf(context.getSystemService(ConnectivityManager::class.java)) as BootstrapConnectivityShadow
        val a = ShadowNetwork.newInstance(61)
        val b = ShadowNetwork.newInstance(62)
        val aCaps = validatedCaps(NetworkCapabilities.TRANSPORT_CELLULAR)
        val bCaps = validatedCaps(NetworkCapabilities.TRANSPORT_WIFI)
        connectivity.setNetworkCapabilities(a, aCaps)
        connectivity.setNetworkCapabilities(b, bCaps)
        var changes = 0
        StartNetworkMonitor(context) { changes++ }.start()
        val callback = checkNotNull(connectivity.defaultCallback)
        connectivity.legacyDefaultNetwork = a
        callback.onAvailable(a)
        callback.onCapabilitiesChanged(a, aCaps)
        callback.onBlockedStatusChanged(a, false)
        shadowOf(Looper.getMainLooper()).idle()
        callback.onAvailable(b)
        callback.onCapabilitiesChanged(b, bCaps)
        callback.onBlockedStatusChanged(b, false)
        connectivity.legacyDefaultNetwork = a
        shadowOf(Looper.getMainLooper()).idle()
        assertEquals("retired default must not consume the handoff", 0, changes)
        val captive = ShadowNetwork.newInstance(65)
        val captiveCaps = validatedCaps(NetworkCapabilities.TRANSPORT_WIFI).also {
            shadowOf(it).addCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL)
        }
        connectivity.setNetworkCapabilities(captive, captiveCaps)
        callback.onAvailable(b)
        callback.onCapabilitiesChanged(b, bCaps)
        callback.onBlockedStatusChanged(b, false)
        connectivity.legacyDefaultNetwork = captive
        shadowOf(Looper.getMainLooper()).idle()
        assertEquals("a captive replacement must not publish the retired default", 0, changes)
        callback.onCapabilitiesChanged(b, bCaps)
        connectivity.legacyDefaultNetwork = null
        shadowOf(Looper.getMainLooper()).idle()
        assertEquals("a blocked or absent active network must not publish a handoff", 0, changes)
        connectivity.legacyDefaultNetwork = b
        callback.onAvailable(b)
        callback.onCapabilitiesChanged(b, bCaps)
        callback.onBlockedStatusChanged(b, false)
        shadowOf(Looper.getMainLooper()).idle()
        assertEquals("later real handoff remains observable", 1, changes)
    }

    @Test fun queuedValidatedCapabilitiesCannotPublishAnAlreadyCaptiveDefault() {
        val context = RuntimeEnvironment.getApplication()
        val connectivity = shadowOf(context.getSystemService(ConnectivityManager::class.java)) as BootstrapConnectivityShadow
        val a = ShadowNetwork.newInstance(63)
        val b = ShadowNetwork.newInstance(64)
        val aCaps = validatedCaps(NetworkCapabilities.TRANSPORT_CELLULAR)
        val bCaps = validatedCaps(NetworkCapabilities.TRANSPORT_WIFI)
        connectivity.setNetworkCapabilities(a, aCaps)
        connectivity.legacyDefaultNetwork = a
        var changes = 0
        StartNetworkMonitor(context) { changes++ }.start()
        val callback = checkNotNull(connectivity.defaultCallback)
        callback.onAvailable(a)
        callback.onCapabilitiesChanged(a, aCaps)
        callback.onBlockedStatusChanged(a, false)
        shadowOf(Looper.getMainLooper()).idle()
        connectivity.legacyDefaultNetwork = b
        callback.onAvailable(b)
        callback.onCapabilitiesChanged(b, bCaps)
        callback.onBlockedStatusChanged(b, false)
        val captive = validatedCaps(NetworkCapabilities.TRANSPORT_WIFI).also {
            shadowOf(it).addCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL)
        }
        connectivity.setNetworkCapabilities(b, captive)
        shadowOf(Looper.getMainLooper()).idle()
        assertEquals("retired validated capabilities must not consume the handoff", 0, changes)
        connectivity.setNetworkCapabilities(b, bCaps)
        callback.onCapabilitiesChanged(b, bCaps)
        shadowOf(Looper.getMainLooper()).idle()
        assertEquals(1, changes)
    }

    @Test fun startPoolIdentityRequiresTheStillSelectedValidatedDefault() {
        val context = RuntimeEnvironment.getApplication()
        val connectivity = shadowOf(context.getSystemService(ConnectivityManager::class.java)) as BootstrapConnectivityShadow
        val cellular = ShadowNetwork.newInstance(66)
        val wifi = ShadowNetwork.newInstance(67)
        val cellularCaps = validatedCaps(NetworkCapabilities.TRANSPORT_CELLULAR)
        val wifiCaps = validatedCaps(NetworkCapabilities.TRANSPORT_WIFI)
        connectivity.setNetworkCapabilities(cellular, cellularCaps)
        connectivity.setNetworkCapabilities(wifi, wifiCaps)
        connectivity.legacyDefaultNetwork = cellular
        var changes = 0
        var wakes = 0
        val monitor = StartNetworkMonitor(context, onUsable = { wakes++ }) { changes++ }
        monitor.start()
        val firstRoute = monitor.currentRouteIdentity()
        assertTrue("the application can tag its pool before any request", firstRoute != 0L)
        assertEquals(1, wakes)

        connectivity.legacyDefaultNetwork = wifi
        assertEquals("a queued callback cannot extend cellular pool reuse", 0L, monitor.currentRouteIdentity())
        val callback = checkNotNull(connectivity.defaultCallback)
        callback.onAvailable(wifi)
        callback.onCapabilitiesChanged(wifi, wifiCaps)
        callback.onBlockedStatusChanged(wifi, false)
        shadowOf(Looper.getMainLooper()).idle()
        val secondRoute = monitor.currentRouteIdentity()
        assertTrue(secondRoute != 0L && secondRoute != firstRoute)
        assertEquals(1, changes)

        callback.onBlockedStatusChanged(wifi, true)
        shadowOf(Looper.getMainLooper()).idle()
        assertEquals(0L, monitor.currentRouteIdentity())
        callback.onBlockedStatusChanged(wifi, false)
        shadowOf(Looper.getMainLooper()).idle()
        val unblockedRoute = monitor.currentRouteIdentity()
        assertTrue(unblockedRoute != 0L && unblockedRoute != secondRoute)
        assertEquals("revalidation must wake a preflight started while blocked", 2, wakes)
        assertEquals("revalidation must not count as a new default network", 1, changes)
    }

    @Test fun firstValidatedDefaultCanWakeAPreflightStartedWithoutRouteIdentity() {
        val context = RuntimeEnvironment.getApplication()
        val connectivity = shadowOf(context.getSystemService(ConnectivityManager::class.java)) as BootstrapConnectivityShadow
        val wifi = ShadowNetwork.newInstance(68)
        val wifiCaps = validatedCaps(NetworkCapabilities.TRANSPORT_WIFI)
        var wakes = 0
        var changes = 0
        val monitor = StartNetworkMonitor(context, onUsable = { wakes++ }) { changes++ }
        monitor.start()
        assertEquals(0L, monitor.currentRouteIdentity())

        connectivity.legacyDefaultNetwork = wifi
        connectivity.setNetworkCapabilities(wifi, wifiCaps)
        val callback = checkNotNull(connectivity.defaultCallback)
        callback.onAvailable(wifi)
        callback.onCapabilitiesChanged(wifi, wifiCaps)
        callback.onBlockedStatusChanged(wifi, false)
        shadowOf(Looper.getMainLooper()).idle()
        assertTrue(monitor.currentRouteIdentity() != 0L)
        assertEquals(1, wakes)
        assertEquals(0, changes)
    }

    private fun validatedCaps(transport: Int) = NetworkCapabilities().also {
        val capabilities = shadowOf(it)
        capabilities.addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
        capabilities.addCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
        capabilities.addTransportType(transport)
    }
}

@Implements(ConnectivityManager::class)
class BootstrapConnectivityShadow : ShadowConnectivityManager() {
    var request: NetworkRequest? = null
    var rejectRegistration = false
    var defaultCallback: ConnectivityManager.NetworkCallback? = null
    var legacyDefaultNetwork: Network? = null
    @Implementation
    override fun registerNetworkCallback(request: NetworkRequest, callback: ConnectivityManager.NetworkCallback) {
        if (rejectRegistration) throw SecurityException("test denied")
        this.request = request
        super.registerNetworkCallback(request, callback)
    }
    @Implementation
    override fun registerDefaultNetworkCallback(callback: ConnectivityManager.NetworkCallback) {
        check(defaultCallback == null)
        defaultCallback = callback
    }
    @Implementation
    override fun unregisterNetworkCallback(callback: ConnectivityManager.NetworkCallback) {
        if (callback === defaultCallback) defaultCallback = null
        else super.unregisterNetworkCallback(callback)
    }
    @Implementation
    override fun getActiveNetwork(): Network? = legacyDefaultNetwork
}
