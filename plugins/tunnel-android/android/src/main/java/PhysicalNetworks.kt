package ru.nelomai.tunnel

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.os.Build
import android.os.Handler
import android.os.Looper
import java.net.Inet4Address
import java.net.InetAddress

private const val NETWORK_CHANGE_DEBOUNCE_MILLIS = 300L
private const val NETWORK_SNAPSHOT_RETRY_MILLIS = 300_000L

internal data class PhysicalLinkAddress(
    val address: InetAddress,
    val prefixLength: Int,
)

internal data class PhysicalNetworkSnapshot(
    val active: Boolean,
    val validated: Boolean,
    val wifi: Boolean,
    val cellular: Boolean,
    val ethernet: Boolean,
    val vpn: Boolean,
    val addresses: List<PhysicalLinkAddress>,
    val linkFingerprint: String = "",
    val captivePortal: Boolean = false,
)

internal data class PhysicalNetworkState(
    val localRoutes: List<Ipv4Prefix>,
    val networks: List<Network>,
    val validated: Boolean,
    val fingerprint: String,
    val captivePortal: Boolean = false,
    val localAddresses: Set<InetAddress> = emptySet(),
) {
    val available: Boolean get() = networks.isNotEmpty()
}

internal class ProcessProbeCache(private var cache: BackgroundCandidateProbeCache = BackgroundCandidateProbeCache()) {
    private var observing = false

    @Synchronized fun forService(context: Context): BackgroundCandidateProbeCache {
        if (!observing) {
            // A previous service without a continuous observer cannot pass on samples.
            cache.invalidateNetwork()
            observing = runCatching {
                val manager = context.applicationContext.getSystemService(ConnectivityManager::class.java)
                manager.registerDefaultNetworkCallback(Observer(manager))
            }.isSuccess
        }
        cache = cache.forNextService()
        return cache
    }

    // Android delivers callbacks serially. Keep one observer in the VPN
    // process across Stop/start, even between two service instances. It
    // owns neither a service nor an Activity and never schedules VPN work.
    private inner class Observer(manager: ConnectivityManager) : ConnectivityManager.NetworkCallback() {
        private var selected = manager.activeNetwork
        private var link = selected?.let(manager::getLinkProperties)

        private fun invalidate() = synchronized(this@ProcessProbeCache) { cache.invalidateNetwork() }

        override fun onAvailable(network: Network) {
            if (selected == network) return
            selected = network
            link = null
            invalidate()
        }

        override fun onLost(network: Network) {
            if (selected != network) return
            selected = null
            link = null
            invalidate()
        }

        override fun onLinkPropertiesChanged(network: Network, properties: LinkProperties) {
            if (selected != network || link == properties) return
            link = properties
            invalidate()
        }

        override fun onCapabilitiesChanged(network: Network, capabilities: NetworkCapabilities) {
            if (selected == network && !capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) {
                invalidate()
            }
        }

        override fun onBlockedStatusChanged(network: Network, blocked: Boolean) {
            if (blocked && selected == network) invalidate()
        }
    }
}

internal class PhysicalNetworks(context: Context, private val observePhysicalAddresses: Boolean = false) {
    private val connectivityManager =
        context.applicationContext.getSystemService(ConnectivityManager::class.java)
    private val handler = Handler(Looper.getMainLooper())
    private val lock = Any()

    private var callback: ConnectivityManager.NetworkCallback? = null
    private var listener: ((PhysicalNetworkState) -> Unit)? = null
    private var deliveredState: Pair<String, Set<InetAddress>>? = null
    private val refresh = Runnable {
        val (currentCallback, currentListener) = synchronized(lock) { callback to listener }
        runCatching(::snapshotState)
            .onSuccess { state ->
                val fingerprint = state.fingerprint to state.localAddresses
                val deliver = synchronized(lock) {
                    currentListener != null && callback === currentCallback &&
                        listener === currentListener &&
                        deliveredState != fingerprint
                }
                if (deliver) {
                    // The VPN owner can stop this monitor while holding its own
                    // mutation fence. Never invoke it under the monitor lock.
                    currentListener?.invoke(state)
                    synchronized(lock) {
                        if (callback === currentCallback && listener === currentListener) {
                            deliveredState = fingerprint
                        }
                    }
                }
            }
            .onFailure {
                val active = synchronized(lock) { callback != null && listener != null }
                if (active) {
                    scheduleRetry(NETWORK_SNAPSHOT_RETRY_MILLIS)
                }
            }
    }

    @Suppress("DEPRECATION")
    fun snapshot(): List<Ipv4Prefix> {
        return snapshotState().localRoutes
    }

    fun probeNetworkIdentity(snapshot: PhysicalNetworkState? = null): String =
        probeRoute(snapshot).identity

    fun probeRoute(snapshot: PhysicalNetworkState? = null): BackgroundProbeRoute {
        val selected = connectivityManager.activeNetwork ?: return BackgroundProbeRoute.Unavailable
        val state = snapshot ?: snapshotState()
        if (!state.validated || state.captivePortal || selected !in state.networks ||
            connectivityManager.activeNetwork != selected
        ) return BackgroundProbeRoute.Unavailable
        return BackgroundProbeRoute("$selected:${state.fingerprint}", selected)
    }

    @Suppress("DEPRECATION")
    fun snapshotState(): PhysicalNetworkState {
        val physical = connectivityManager.allNetworks.mapNotNull { network ->
            val capabilities = connectivityManager.getNetworkCapabilities(network)
                ?: return@mapNotNull null
            val properties = connectivityManager.getLinkProperties(network)
                ?: return@mapNotNull null
            val snapshot = snapshot(capabilities, properties)
            if (
                !snapshot.active ||
                snapshot.vpn ||
                !(snapshot.wifi || snapshot.cellular || snapshot.ethernet)
            ) {
                return@mapNotNull null
            }
            network to snapshot
        }
        val eligible = preferValidatedNetworks(physical)
        val routes = canonicalLocalCidrs(eligible.map { it.second })
        val networkIds = eligible.map { (network, snapshot) ->
            "${network}:${snapshot.linkFingerprint}"
        }
        val validated = eligible.any { it.second.validated }
        return PhysicalNetworkState(
            localRoutes = routes,
            networks = eligible.map { it.first },
            validated = validated,
            fingerprint = stateFingerprint(networkIds, routes, validated) + ":portal=" +
                eligible.any { it.second.captivePortal },
            captivePortal = eligible.any { it.second.wifi && it.second.captivePortal },
            localAddresses = if (observePhysicalAddresses) {
                physical.flatMap { it.second.addresses }.map { it.address }.toSet()
            } else emptySet(),
        )
    }

    fun start(
        initialState: PhysicalNetworkState? = null,
        listener: (PhysicalNetworkState) -> Unit,
    ) {
        synchronized(lock) {
            if (callback != null) {
                return
            }
            this.listener = listener
            // The owner has already applied this exact snapshot. A changed
            // snapshot (including one racing registration) still gets delivered.
            deliveredState = initialState?.let { it.fingerprint to it.localAddresses }
            val networkCallback = object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: Network) {
                    TunnelLog.info("network.available", mapOf("network" to network.toString()))
                    scheduleRefresh()
                }

                override fun onLost(network: Network) {
                    TunnelLog.info("network.lost", mapOf("network" to network.toString()))
                    scheduleRefresh()
                }

                override fun onCapabilitiesChanged(
                    network: Network,
                    networkCapabilities: NetworkCapabilities,
                ) = scheduleRefresh()

                override fun onLinkPropertiesChanged(
                    network: Network,
                    linkProperties: LinkProperties,
                ) = scheduleRefresh()
            }
            callback = networkCallback
            val requestBuilder = NetworkRequest.Builder()
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                requestBuilder.clearCapabilities()
            }
            requestBuilder.addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            requestBuilder.addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            val request = requestBuilder.build()
            connectivityManager.registerNetworkCallback(request, networkCallback)
        }
        scheduleRefresh()
    }

    fun scheduleRetry(delayMillis: Long) {
        handler.removeCallbacks(refresh)
        handler.postDelayed(refresh, delayMillis)
    }

    fun stop() {
        val current = synchronized(lock) {
            val value = callback
            callback = null
            listener = null
            deliveredState = null
            value
        }
        handler.removeCallbacks(refresh)
        if (current != null) {
            runCatching { connectivityManager.unregisterNetworkCallback(current) }
        }
    }

    private fun scheduleRefresh() {
        handler.removeCallbacks(refresh)
        handler.postDelayed(refresh, NETWORK_CHANGE_DEBOUNCE_MILLIS)
    }

    companion object {
        internal fun <T> preferValidatedNetworks(
            networks: List<Pair<T, PhysicalNetworkSnapshot>>,
        ): List<Pair<T, PhysicalNetworkSnapshot>> {
            val validated = networks.filter { it.second.validated }
            return validated.ifEmpty { networks }
        }

        fun canonicalCidrs(networks: List<PhysicalNetworkSnapshot>): List<Ipv4Prefix> {
            val routes = linkedMapOf<String, Ipv4Prefix>()
            networks.asSequence()
                .filter(PhysicalNetworkSnapshot::active)
                .filterNot(PhysicalNetworkSnapshot::vpn)
                .filter { it.wifi || it.cellular || it.ethernet }
                .flatMap { it.addresses.asSequence() }
                .mapNotNull(::canonicalPhysicalNetwork)
                .forEach { routes.putIfAbsent(it.canonical, it) }
            return AndroidSplitTunnel.mergeExcludedRoutes(emptyList(), routes.values.toList())
        }

        fun canonicalLocalCidrs(
            networks: List<PhysicalNetworkSnapshot>,
        ): List<Ipv4Prefix> = canonicalCidrs(
            networks.filter { it.wifi || it.ethernet },
        )

        fun fingerprint(routes: List<Ipv4Prefix>): String =
            routes.joinToString(separator = "\n", transform = Ipv4Prefix::canonical)

        fun stateFingerprint(
            networkIds: List<String>,
            routes: List<Ipv4Prefix>,
            validated: Boolean = false,
        ): String = (listOf("validated=$validated") + networkIds.sorted() +
            routes.map(Ipv4Prefix::canonical)).joinToString("\n")

        private fun snapshot(
            capabilities: NetworkCapabilities,
            properties: LinkProperties,
        ): PhysicalNetworkSnapshot =
            PhysicalNetworkSnapshot(
                active = capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET),
                validated = capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED),
                captivePortal = capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL),
                wifi = capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI),
                cellular = capabilities.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR),
                ethernet = capabilities.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET),
                vpn = capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN),
                addresses = properties.linkAddresses.map {
                    PhysicalLinkAddress(
                        address = it.address,
                        prefixLength = it.prefixLength,
                    )
                },
                // Ignore metadata-only changes (signal, private DNS status, etc.),
                // but retain rebinds after address/route changes on the SAME Network.
                linkFingerprint = (listOf(properties.interfaceName.orEmpty()) +
                    properties.linkAddresses.map { "${it.address.hostAddress}/${it.prefixLength}" }.sorted() +
                    properties.routes.map { it.toString() }.sorted()).joinToString(";"),
            )

        private fun canonicalPhysicalNetwork(value: PhysicalLinkAddress): Ipv4Prefix? {
            val address = value.address as? Inet4Address ?: return null
            if (value.prefixLength !in 1..31) {
                return null
            }
            if (
                address.isAnyLocalAddress ||
                address.isLoopbackAddress ||
                address.isMulticastAddress ||
                address.isLinkLocalAddress
            ) {
                return null
            }

            val rawAddress = address.address.fold(0) { accumulator, octet ->
                accumulator shl 8 or (octet.toInt() and 0xff)
            }
            val mask = -1 shl (32 - value.prefixLength)
            val network = rawAddress and mask
            val canonicalAddress = listOf(
                network ushr 24 and 0xff,
                network ushr 16 and 0xff,
                network ushr 8 and 0xff,
                network and 0xff,
            ).joinToString(".")
            return Ipv4Prefix(
                address = network,
                prefixLength = value.prefixLength,
                canonical = "$canonicalAddress/${value.prefixLength}",
            )
        }
    }
}
