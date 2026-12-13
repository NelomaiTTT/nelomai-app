package ru.nelomai.tunnel

import android.net.ConnectivityManager
import android.net.LinkAddress
import android.net.LinkProperties
import android.net.NetworkCapabilities
import android.net.NetworkInfo
import android.net.IpPrefix
import android.net.RouteInfo
import android.os.Looper
import java.net.InetAddress
import java.time.Duration
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowNetwork
import org.robolectric.shadows.ShadowNetworkInfo
import org.robolectric.util.ReflectionHelpers
import org.robolectric.util.ReflectionHelpers.ClassParameter.from

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34], manifest = Config.NONE)
class PhysicalNetworksCallbackTest {
    @Test fun probeHistorySurvivesServiceRecreationButNotAnInterveningHandoff() {
        val context = RuntimeEnvironment.getApplication()
        val manager = context.getSystemService(ConnectivityManager::class.java)
        val connectivity = shadowOf(manager)
        val scope = BackgroundCandidateProbeCache.Scope(
            NativeOwnerScope(1, "test", "11111111-1111-4111-8111-111111111191", "latest", "0.5.3", "0.5.3", 1, 1),
            "account", "panel", "standalone",
        )
        val calls = java.util.concurrent.atomic.AtomicInteger()
        val process = ProcessProbeCache(BackgroundCandidateProbeCache(nowMillis = { 100_000L }, probe = { item, _, _ ->
            BackgroundProbeResult(item.candidateId, calls.incrementAndGet().toDouble(), null, "1970-01-01T00:01:40Z")
        }))
        fun start(token: String): Double? = process.forService(context).measure("stray", "ipv4", "same-wifi",
            listOf(BackgroundServerCandidate(token, "stray", "A", "https://a.invalid/health", 400)), scope)
            .single().latencyMillis
        assertEquals(1.0, start("first"))
        assertEquals(1.0, start("same"))
        val callback = connectivity.networkCallbacks.single()
        try {
            val wifi = ShadowNetwork.newInstance(1)
            val mobile = ShadowNetwork.newInstance(2)
            callback.onAvailable(wifi)
            val before = start("wifi")
            callback.onAvailable(mobile)
            callback.onAvailable(wifi)
            assertNotEquals(before, start("roundtrip"))
            val properties = LinkProperties().also { it.interfaceName = "wlan0" }
            callback.onLinkPropertiesChanged(wifi, properties)
            val fresh = start("newlink")
            callback.onLinkPropertiesChanged(wifi, properties)
            assertEquals(fresh, start("duplicate"))
            callback.onLost(wifi)
            callback.onAvailable(wifi)
            val reconnected = start("reconnected")
            assertNotEquals(fresh, reconnected)
            // Unbind clears the process cache, even if the new peer's
            // layer, device, route, region and HTTPS endpoint are identical.
            process.forService(context).invalidateNetwork()
            assertNotEquals(reconnected, start("new-peer"))
            assertEquals(1, connectivity.networkCallbacks.size)
        } finally {
            manager.unregisterNetworkCallback(callback)
        }
    }

    @Test fun probeIdentityFollowsTheSelectedValidatedNetworkEvenWhenBothStayAvailable() {
        val context = RuntimeEnvironment.getApplication()
        val connectivity = shadowOf(context.getSystemService(ConnectivityManager::class.java))
        connectivity.clearAllNetworks()
        fun add(id: Int, transport: Int, type: Int): NetworkInfo {
            val network = ShadowNetwork.newInstance(id)
            val info = ShadowNetworkInfo.newInstance(NetworkInfo.DetailedState.CONNECTED, type, 0, true, true)
            connectivity.addNetwork(network, info)
            val caps = NetworkCapabilities()
            shadowOf(caps).addTransportType(transport)
            shadowOf(caps).addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            shadowOf(caps).addCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
            connectivity.setNetworkCapabilities(network, caps)
            connectivity.setLinkProperties(network, LinkProperties().also { it.interfaceName = "net$id" })
            return info
        }
        val wifi = add(1, NetworkCapabilities.TRANSPORT_WIFI, ConnectivityManager.TYPE_WIFI)
        val mobile = add(0, NetworkCapabilities.TRANSPORT_CELLULAR, ConnectivityManager.TYPE_MOBILE)
        val monitor = PhysicalNetworks(context)
        connectivity.setActiveNetworkInfo(wifi)
        val before = monitor.snapshotState()
        val batch = monitor.probeRoute(before)
        val original = monitor.probeNetworkIdentity()
        assertEquals(ShadowNetwork.newInstance(1), batch.network)
        assertNotEquals("unavailable", original)
        assertEquals(original, monitor.probeNetworkIdentity(before))
        assertEquals("unavailable", monitor.probeNetworkIdentity(before.copy(validated = false)))
        assertEquals("unavailable", monitor.probeNetworkIdentity(before.copy(captivePortal = true)))
        connectivity.setActiveNetworkInfo(mobile)
        assertEquals(before.fingerprint, monitor.snapshotState().fingerprint)
        assertNotEquals("unavailable", monitor.probeNetworkIdentity())
        assertNotEquals(original, monitor.probeNetworkIdentity())
        assertNotEquals(batch.network, monitor.probeRoute().network)
        connectivity.setActiveNetworkInfo(wifi)
        assertEquals(batch, monitor.probeRoute())
    }

    @Test fun physicalAddressObserverSeesLossOfAnUnvalidatedNetworkWithoutARouteChange() {
        val context = RuntimeEnvironment.getApplication()
        val connectivity = shadowOf(context.getSystemService(ConnectivityManager::class.java))
        connectivity.clearAllNetworks()
        fun addNetwork(id: Int, transport: Int, type: Int, address: String, validated: Boolean): android.net.Network {
            val network = ShadowNetwork.newInstance(id)
            connectivity.addNetwork(network, ShadowNetworkInfo.newInstance(
                NetworkInfo.DetailedState.CONNECTED, type, 0, true, true))
            val caps = NetworkCapabilities()
            shadowOf(caps).addTransportType(transport)
            shadowOf(caps).addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            if (validated) shadowOf(caps).addCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
            connectivity.setNetworkCapabilities(network, caps)
            val link = LinkProperties()
            val linkAddress = ReflectionHelpers.callConstructor(LinkAddress::class.java, from(String::class.java, "$address/24"))
            ReflectionHelpers.callInstanceMethod<Boolean>(link, "addLinkAddress", from(LinkAddress::class.java, linkAddress))
            connectivity.setLinkProperties(network, link)
            return network
        }
        val cell = addNetwork(253, NetworkCapabilities.TRANSPORT_CELLULAR, ConnectivityManager.TYPE_MOBILE, "10.0.2.15", false)
        val wifi = addNetwork(254, NetworkCapabilities.TRANSPORT_WIFI, ConnectivityManager.TYPE_WIFI, "10.0.2.16", true)
        val monitor = PhysicalNetworks(context, observePhysicalAddresses = true)
        val baseline = monitor.snapshotState()
        assertEquals(listOf(wifi), baseline.networks)
        assertEquals(setOf(InetAddress.getByName("10.0.2.15"), InetAddress.getByName("10.0.2.16")), baseline.localAddresses)
        val updates = mutableListOf<PhysicalNetworkState>()
        try {
            monitor.start(baseline) { updates += it }
            connectivity.removeNetwork(cell)
            connectivity.networkCallbacks.single().onLost(cell)
            shadowOf(Looper.getMainLooper()).idleFor(Duration.ofMillis(301))
            assertEquals(baseline.fingerprint, updates.single().fingerprint)
            assertEquals(setOf(InetAddress.getByName("10.0.2.16")), updates.single().localAddresses)
        } finally {
            monitor.stop()
        }
    }

    @Test fun initialSnapshotDoesNotRebindHealthyPrimaryButRealChangesStillDo() {
        val context = RuntimeEnvironment.getApplication()
        val shadow = shadowOf(context.getSystemService(ConnectivityManager::class.java))
        shadow.clearAllNetworks()
        val network = ShadowNetwork.newInstance(253)
        shadow.addNetwork(network, ShadowNetworkInfo.newInstance(
            NetworkInfo.DetailedState.CONNECTED, ConnectivityManager.TYPE_MOBILE, 0, true, true))
        val caps = NetworkCapabilities()
        shadowOf(caps).addTransportType(NetworkCapabilities.TRANSPORT_CELLULAR)
        shadowOf(caps).addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
        shadowOf(caps).addCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
        shadow.setNetworkCapabilities(network, caps)
        shadow.setLinkProperties(network, LinkProperties().also { it.interfaceName = "rmnet_data0" })
        val monitor = PhysicalNetworks(context)
        val baseline = monitor.snapshotState()
        val health = RedundantHealthMonitor()
        val working = SlotObservation(index = 0, active = true, health = BackendHealth.WARMING,
            handshakeFresh = true, consecutiveProbeSuccesses = 1)
        val updates = mutableListOf<PhysicalNetworkState>()
        fun flush() = shadowOf(Looper.getMainLooper()).idleFor(Duration.ofMillis(301))
        try {
            monitor.start(initialState = baseline) {
                updates += it
                health.onUnderlyingNetworkChanged(1_000L, it.available)
            }
            flush()
            assertEquals("initial network is already applied by the VPN owner", 0, updates.size)
            assertTrue("ready primary must not wait for a synthetic rebind", health.primaryReady(1_301L, working))
            val callback = shadow.networkCallbacks.single()
            shadowOf(caps).removeCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
            callback.onCapabilitiesChanged(network, caps)
            flush()
            assertEquals(1, updates.size)
            assertEquals(false, health.primaryReady(1_301L, working))
            assertTrue("OS validation failure must not permanently block a healthy tunnel on an available network",
                health.primaryReady(5_000L, working))
            shadowOf(caps).addCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
            callback.onCapabilitiesChanged(network, caps)
            flush()
            assertEquals(2, updates.size)
            assertEquals(false, health.primaryReady(4_999L, working))
            assertTrue(health.primaryReady(5_000L, working))
        } finally {
            monitor.stop()
        }
    }

    @Test fun networkLostBetweenSnapshotAndRegistrationIsNotSuppressed() {
        val context = RuntimeEnvironment.getApplication()
        val shadow = shadowOf(context.getSystemService(ConnectivityManager::class.java))
        shadow.clearAllNetworks()
        val monitor = PhysicalNetworks(context)
        val baseline = monitor.snapshotState().copy(validated = true, fingerprint = "previous-network")
        val updates = mutableListOf<PhysicalNetworkState>()
        try {
            monitor.start(initialState = baseline) { updates += it }
            shadowOf(Looper.getMainLooper()).idleFor(Duration.ofMillis(301))
            assertEquals(1, updates.size)
            assertEquals(false, updates.single().available)
            assertEquals(false, updates.single().validated)
        } finally {
            monitor.stop()
        }
    }

    @Test fun listenerDoesNotHoldMonitorLockWhileTunnelOwnerStopsMonitoring() {
        val context = RuntimeEnvironment.getApplication()
        val monitor = PhysicalNetworks(context)
        val stopped = CountDownLatch(1)
        var worker: Thread? = null
        monitor.start {
            worker = Thread {
                monitor.stop()
                stopped.countDown()
            }.also { it.start() }
            assertTrue("owner cleanup must not wait for callback's monitor lock",
                stopped.await(1, TimeUnit.SECONDS))
        }
        try {
            shadowOf(Looper.getMainLooper()).idleFor(Duration.ofMillis(301))
        } finally {
            worker?.join(2_000)
            monitor.stop()
        }
    }

    @Test fun repeatedMetadataDoesNotNotifyButRealLinkChangesAndRestartDo() {
        val context = RuntimeEnvironment.getApplication()
        val cm = context.getSystemService(ConnectivityManager::class.java)
        val shadow = shadowOf(cm)
        shadow.clearAllNetworks()
        val network = ShadowNetwork.newInstance(253)
        shadow.addNetwork(network, ShadowNetworkInfo.newInstance(
            NetworkInfo.DetailedState.CONNECTED, ConnectivityManager.TYPE_MOBILE, 0, true, true))
        val caps = NetworkCapabilities()
        shadowOf(caps).addTransportType(NetworkCapabilities.TRANSPORT_CELLULAR)
        shadowOf(caps).addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
        shadowOf(caps).addCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
        shadow.setNetworkCapabilities(network, caps)
        fun properties(address: String) = LinkProperties().also {
            it.interfaceName = "rmnet_data0"
            val linkAddress = ReflectionHelpers.callConstructor(LinkAddress::class.java,
                from(String::class.java, address))
            ReflectionHelpers.callInstanceMethod<Boolean>(it, "addLinkAddress",
                from(LinkAddress::class.java, linkAddress))
        }
        var link = properties("10.0.0.2/30")
        shadow.setLinkProperties(network, link)
        val monitor = PhysicalNetworks(context)
        val updates = mutableListOf<PhysicalNetworkState>()
        fun flush() = shadowOf(Looper.getMainLooper()).idleFor(Duration.ofMillis(301))
        monitor.start { updates += it }
        flush()
        assertEquals(1, updates.size)
        val callback = shadow.networkCallbacks.single()
        repeat(3) {
            shadowOf(caps).setLinkDownstreamBandwidthKbps(1000 + it)
            callback.onCapabilitiesChanged(network, caps)
            callback.onLinkPropertiesChanged(network, link)
            flush()
        }
        assertEquals("unchanged network must not reset tunnel readiness", 1, updates.size)
        // A carrier IP change on the SAME network ID must not be hidden by deduplication.
        link = properties("10.0.0.6/30")
        shadow.setLinkProperties(network, link)
        callback.onLinkPropertiesChanged(network, link)
        flush()
        assertEquals(2, updates.size)
        assertNotEquals(updates[0].fingerprint, updates[1].fingerprint)
        val destination = ReflectionHelpers.callConstructor(IpPrefix::class.java,
            from(String::class.java, "0.0.0.0/0"))
        val route = ReflectionHelpers.callConstructor(RouteInfo::class.java,
            from(IpPrefix::class.java, destination),
            from(InetAddress::class.java, InetAddress.getByName("10.0.0.5")),
            from(String::class.java, "rmnet_data0"))
        ReflectionHelpers.callInstanceMethod<Boolean>(link, "addRoute", from(RouteInfo::class.java, route))
        shadow.setLinkProperties(network, link)
        callback.onLinkPropertiesChanged(network, link)
        flush()
        assertEquals("gateway change must reach the tunnel owner", 3, updates.size)
        shadowOf(caps).removeCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
        shadow.setNetworkCapabilities(network, caps)
        callback.onCapabilitiesChanged(network, caps)
        flush()
        assertEquals(4, updates.size)
        shadow.removeNetwork(network)
        callback.onLost(network)
        flush()
        assertEquals(5, updates.size)
        assertEquals(false, updates.last().available)
        monitor.stop()
        monitor.start { updates += it }
        flush()
        assertEquals("new listener must receive current snapshot", 6, updates.size)
        monitor.stop()
    }
}
