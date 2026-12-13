package ru.nelomai.client

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkAddress
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.RouteInfo
import android.os.Build
import android.os.Handler
import android.os.Looper
import java.util.concurrent.atomic.AtomicInteger

/** The admitted Latest process can finish a Start while system Settings obscures its Activity. */
internal class StartNetworkMonitor(
    context: Context,
    trackRoute: Boolean = false,
    trackProbes: Boolean = false,
    private val onUsable: () -> Unit = {},
    private val onChanged: () -> Unit,
) {
    private val connectivity = context.applicationContext.getSystemService(ConnectivityManager::class.java)
    private val handler = Handler(Looper.getMainLooper())
    private var callback: ConnectivityManager.NetworkCallback? = null
    private var lastUsableDefault: Network? = null
    private var routeSequence = 0L
    @Volatile private var route: UsableDefault? = null
    // Older APIs cannot identify the VPN owner. Keep their strict default generation.
    private val observeProbes = trackProbes && Build.VERSION.SDK_INT >= Build.VERSION_CODES.R
    // Before Android 11 the HTTP generation also authorizes cached probes.
    // A DHCP or route change can keep the same Network handle.
    private val trackLink = trackRoute || (trackProbes && !observeProbes)
    private var physical: ProbeObserver? = null
    private var probeSequence = 0L
    @Volatile private var probeRoute: ProbeRoute? = null
    // The JNI worker can see A again while an A -> B -> A sequence is
    // waiting on the main looper. Until it drains, use a fresh connection.
    private val pending = if (trackLink) AtomicInteger() else null
    private val pendingCallbacks = pending ?: if (observeProbes) AtomicInteger() else null

    private fun post(update: () -> Unit) {
        pendingCallbacks?.incrementAndGet()
        handler.post {
            try {
                update()
                physical?.publishProbeRoute()
            } finally {
                pendingCallbacks?.decrementAndGet()
            }
        }
    }

    private data class UsableDefault(val network: Network, val sequence: Long, val link: LinkSnapshot?)
    private data class LinkSnapshot(
        val name: String?,
        val addresses: Set<LinkAddress>,
        val routes: Set<RouteInfo>,
    )

    private fun LinkProperties.snapshot(): LinkSnapshot? {
        val addresses = linkAddresses.toSet()
        if (addresses.isEmpty()) return null
        return LinkSnapshot(interfaceName, addresses, routes.toSet())
    }

    private fun link(network: Network): LinkSnapshot? = if (!trackLink) null else runCatching {
        connectivity?.getLinkProperties(network)?.snapshot()
    }.getOrNull()

    // Rust can sample before the handler has processed a queued callback.
    // A callback from the previous route cannot certify the current pool.
    fun currentRouteIdentity(): Long {
        val observed = route ?: return 0L
        val connectivity = connectivity ?: return 0L
        if (trackLink && (observed.link == null || observed.link != link(observed.network))) return 0L
        return if (readUsableDefault(connectivity) == observed.network &&
            (pending == null || pending.get() == 0) && route === observed) {
            observed.sequence
        } else 0L
    }

    private data class ProbeRoute(val network: Network, val sequence: Long, val link: LinkProperties)
    private data class PhysicalLink(
        val usable: Boolean = false,
        val unblocked: Boolean = false,
        val properties: LinkProperties? = null,
    )

    // A default callback stops reporting Wi-Fi while our VPN is selected.
    // Watch physical networks independently: even a change and return entirely
    // inside that interval must retire old measurements, including queued events.
    private inner class ProbeObserver : ConnectivityManager.NetworkCallback() {
        private val links = mutableMapOf<Network, PhysicalLink>()

        private fun update(network: Network, change: (PhysicalLink) -> PhysicalLink?) = post {
            if (physical !== this) return@post
            val before = links[network]
            val after = change(before ?: PhysicalLink())
            if (after == null || before != after) probeRoute = null
            if (after == null) links.remove(network) else links[network] = after
        }

        override fun onAvailable(network: Network) = update(network) { PhysicalLink() }
        override fun onLost(network: Network) = update(network) { null }
        override fun onCapabilitiesChanged(network: Network, capabilities: NetworkCapabilities) =
            update(network) { it.copy(usable = isUsablePhysical(capabilities)) }
        override fun onLinkPropertiesChanged(network: Network, properties: LinkProperties) =
            update(network) { it.copy(properties = properties) }
        override fun onBlockedStatusChanged(network: Network, blocked: Boolean) =
            update(network) { it.copy(unblocked = !blocked) }

        fun publishProbeRoute() {
            val network = route?.network ?: return
            if (probeRoute?.network == network) return
            val link = links[network] ?: return
            val properties = link.properties ?: return
            if (link.usable && link.unblocked && properties.linkAddresses.isNotEmpty()) {
                probeRoute = ProbeRoute(network, ++probeSequence, properties)
            }
        }
    }

    fun currentProbeRouteIdentity(): Long {
        if (!observeProbes) return currentRouteIdentity()
        val observed = probeRoute ?: return 0L
        val selected = route ?: return 0L
        val connectivity = connectivity ?: return 0L
        if (selected.network != observed.network || pendingCallbacks?.get() != 0) return 0L
        val live = runCatching { connectivity.getLinkProperties(observed.network) }.getOrNull()
        if (live != observed.link || readUsableDefault(connectivity) != observed.network) {
            // A JNI read can discover a change before Android posts the callback.
            // Retire only the sample we checked, without touching a newer observation.
            post { if (probeRoute === observed) probeRoute = null }
            return 0L
        }
        return if (pendingCallbacks.get() == 0 && route === selected && probeRoute === observed) {
            observed.sequence
        } else 0L
    }

    fun start() {
        val connectivity = connectivity ?: return
        if (callback != null) return
        val observer = object : ConnectivityManager.NetworkCallback() {
            private var currentDefault: Network? = null
            private var validatedPhysical = false
            private var unblocked = false
            private var confirmedDefault = false
            private var ownVpnCapabilities: NetworkCapabilities? = null

            override fun onAvailable(network: Network) {
                post {
                    if (callback !== this || currentDefault == network) return@post
                    if (currentDefault != null && !confirmedDefault) probeRoute = null
                    confirmedDefault = false
                    currentDefault = network
                    if (route?.network != network) route = null
                    validatedPhysical = false
                    unblocked = Build.VERSION.SDK_INT < Build.VERSION_CODES.Q
                    if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) {
                        // Android 7 can report an already validated default without
                        // capabilities in its callback. Read back the selected route
                        // on our handler and discard snapshots that raced a switch.
                        val capabilities = runCatching {
                            if (connectivity.activeNetwork != network) null
                            else connectivity.getNetworkCapabilities(network)
                                ?.takeIf { connectivity.activeNetwork == network }
                        }.getOrNull()
                        validatedPhysical = capabilities?.let(::isUsablePhysical) == true
                        publishIfChanged(network)
                    }
                }
            }

            override fun onCapabilitiesChanged(network: Network, capabilities: NetworkCapabilities) {
                val usable = isUsablePhysical(capabilities)
                post {
                    if (callback !== this || currentDefault != network) return@post
                    if (physical != null) {
                        val ownVpn = Build.VERSION.SDK_INT >= Build.VERSION_CODES.R &&
                            capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN) &&
                            capabilities.ownerUid == android.os.Process.myUid()
                        // Both physical links may stay available while the VPN
                        // switches its underlying transport and then switches back.
                        val previous = ownVpnCapabilities
                        if (ownVpn && previous != null && listOf(
                                NetworkCapabilities.TRANSPORT_WIFI,
                                NetworkCapabilities.TRANSPORT_CELLULAR,
                                NetworkCapabilities.TRANSPORT_ETHERNET,
                            ).any { previous.hasTransport(it) != capabilities.hasTransport(it) }
                        ) probeRoute = null
                        ownVpnCapabilities = if (ownVpn) capabilities else null
                        confirmedDefault = usable || ownVpn
                        // Only the app's VPN may temporarily replace the measured
                        // default. An unvalidated or different physical A -> B -> A
                        // must be noticed even if B is no longer the live default.
                        if (!ownVpn && (!usable || probeRoute?.network != network)) probeRoute = null
                    }
                    validatedPhysical = usable
                    if (!usable && route?.network == network) route = null
                    publishIfChanged(network)
                }
            }

            override fun onLinkPropertiesChanged(network: Network, properties: LinkProperties) {
                if (!trackLink && !observeProbes) return
                val changed = if (trackLink) properties.snapshot() else null
                post {
                    if (callback !== this || currentDefault != network) return@post
                    if (probeRoute?.network == network && probeRoute?.link != properties) probeRoute = null
                    if (!trackLink) return@post
                    // A -> B -> A can finish before either callback reaches the
                    // handler. Retire the first A, then validate the live route.
                    if (route?.network == network && route?.link != changed) route = null
                    publishIfChanged(network)
                }
            }

            override fun onBlockedStatusChanged(network: Network, blocked: Boolean) {
                post {
                    if (callback !== this || currentDefault != network) return@post
                    unblocked = !blocked
                    if (blocked) probeRoute = null
                    if (blocked && route?.network == network) route = null
                    publishIfChanged(network)
                }
            }

            override fun onLost(network: Network) {
                post {
                    if (callback === this && currentDefault == network) {
                        currentDefault = null
                        probeRoute = null
                        if (route?.network == network) route = null
                    }
                }
            }

            private fun publishIfChanged(network: Network) {
                if (!validatedPhysical || !unblocked) return
                // Callback delivery can lag behind another route or capability change.
                // A blocked default can make activeNetwork null, which must not
                // authorize a handoff either.
                if (readUsableDefault(connectivity) == network) publish(network)
            }
        }
        callback = observer
        try {
            // Only the app's selected default is evidence of a route change.
            // If Android selects a VPN, wait for a usable physical default;
            // the set of available underlays does not identify this app's route.
            connectivity.registerDefaultNetworkCallback(observer)
            // Start the observer before the Rust client can open a socket.
            readUsableDefault(connectivity)?.let(::publish)
        } catch (_: RuntimeException) {
            callback = null
            android.util.Log.w("NelomaiStartup", "start.default_network_observer_unavailable")
            return
        }
        if (observeProbes && Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            val listener = ProbeObserver()
            physical = listener
            try {
                connectivity.registerNetworkCallback(NetworkRequest.Builder()
                    .clearCapabilities()
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                    .build(), listener)
            } catch (_: RuntimeException) {
                physical = null
                android.util.Log.w("NelomaiStartup", "start.probe_network_observer_unavailable")
            }
        }
    }

    fun stop() {
        val previous = callback
        callback = null
        route = null
        probeRoute = null
        lastUsableDefault = null
        if (previous != null) runCatching { connectivity?.unregisterNetworkCallback(previous) }
        val listener = physical
        physical = null
        if (listener != null) runCatching { connectivity?.unregisterNetworkCallback(listener) }
    }

    private fun publish(network: Network) {
        val snapshot = link(network)
        if (route?.network == network && route?.link == snapshot) return
        route = UsableDefault(network, ++routeSequence, snapshot)
        val previous = lastUsableDefault
        lastUsableDefault = network
        if (previous != null && previous != network) onChanged()
        else onUsable()
    }

    private fun readUsableDefault(connectivity: ConnectivityManager): Network? = runCatching {
        val selected = connectivity.activeNetwork ?: return@runCatching null
        selected.takeIf {
            connectivity.getNetworkCapabilities(it)?.let(::isUsablePhysical) == true &&
                connectivity.activeNetwork == it
        }
    }.getOrNull()

    private fun isUsablePhysical(capabilities: NetworkCapabilities): Boolean =
        capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
            capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) &&
            capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) &&
            !capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL) &&
            !capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
}
