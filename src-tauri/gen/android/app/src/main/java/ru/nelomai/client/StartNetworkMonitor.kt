package ru.nelomai.client

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.os.Build
import android.os.Handler
import android.os.Looper

/** The admitted Latest process can finish a Start while system Settings obscures its Activity. */
internal class StartNetworkMonitor(
    context: Context,
    private val onUsable: () -> Unit = {},
    private val onChanged: () -> Unit,
) {
    private val connectivity = context.applicationContext.getSystemService(ConnectivityManager::class.java)
    private val handler = Handler(Looper.getMainLooper())
    private var callback: ConnectivityManager.NetworkCallback? = null
    private var lastUsableDefault: Network? = null
    private var routeSequence = 0L
    @Volatile private var route: UsableDefault? = null

    private data class UsableDefault(val network: Network, val sequence: Long)

    // Rust can sample before the handler has processed a queued callback.
    // A callback from the previous route cannot certify the current pool.
    fun currentRouteIdentity(): Long {
        val observed = route ?: return 0L
        val connectivity = connectivity ?: return 0L
        return if (readUsableDefault(connectivity) == observed.network && route === observed) {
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

            override fun onAvailable(network: Network) {
                handler.post {
                    if (callback !== this || currentDefault == network) return@post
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
                handler.post {
                    if (callback !== this || currentDefault != network) return@post
                    validatedPhysical = usable
                    if (!usable && route?.network == network) route = null
                    publishIfChanged(network)
                }
            }

            override fun onBlockedStatusChanged(network: Network, blocked: Boolean) {
                handler.post {
                    if (callback !== this || currentDefault != network) return@post
                    unblocked = !blocked
                    if (blocked && route?.network == network) route = null
                    publishIfChanged(network)
                }
            }

            override fun onLost(network: Network) {
                handler.post {
                    if (callback === this && currentDefault == network) {
                        currentDefault = null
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
        }
    }

    private fun publish(network: Network) {
        if (route?.network == network) return
        route = UsableDefault(network, ++routeSequence)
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
