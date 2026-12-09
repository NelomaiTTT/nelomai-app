package ru.nelomai.client

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.os.Build
import android.os.Handler
import android.os.Looper

/** The admitted Latest process can finish a Start while system Settings obscures its Activity. */
internal class StartNetworkMonitor(context: Context, private val onChanged: () -> Unit) {
    private val connectivity = context.applicationContext.getSystemService(ConnectivityManager::class.java)
    private val handler = Handler(Looper.getMainLooper())
    private var callback: ConnectivityManager.NetworkCallback? = null

    fun start() {
        val connectivity = connectivity ?: return
        if (callback != null) return
        val observer = object : ConnectivityManager.NetworkCallback() {
            private var currentDefault: Network? = null
            private var lastUsableDefault: Network? = null
            private var validatedPhysical = false
            private var unblocked = false

            override fun onAvailable(network: Network) {
                handler.post {
                    if (callback !== this || currentDefault == network) return@post
                    currentDefault = network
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
                    publishIfChanged(network)
                }
            }

            override fun onBlockedStatusChanged(network: Network, blocked: Boolean) {
                handler.post {
                    if (callback !== this || currentDefault != network) return@post
                    unblocked = !blocked
                    publishIfChanged(network)
                }
            }

            override fun onLost(network: Network) {
                handler.post {
                    if (callback === this && currentDefault == network) currentDefault = null
                }
            }

            private fun publishIfChanged(network: Network) {
                if (!validatedPhysical || !unblocked) return
                // Callback delivery can lag behind another route or capability change.
                // A blocked default can make activeNetwork null, which must not
                // authorize a handoff either.
                val stillUsable = runCatching {
                    connectivity.activeNetwork == network &&
                        connectivity.getNetworkCapabilities(network)?.let(::isUsablePhysical) == true &&
                        connectivity.activeNetwork == network
                }.getOrDefault(false)
                if (!stillUsable) return
                val previous = lastUsableDefault
                lastUsableDefault = network
                if (previous != null && previous != network) onChanged()
            }
        }
        callback = observer
        try {
            // Only the app's selected default is evidence of a route change.
            // If Android selects a VPN, wait for a usable physical default;
            // the set of available underlays does not identify this app's route.
            connectivity.registerDefaultNetworkCallback(observer)
        } catch (_: RuntimeException) {
            callback = null
            android.util.Log.w("NelomaiStartup", "start.default_network_observer_unavailable")
        }
    }

    private fun isUsablePhysical(capabilities: NetworkCapabilities): Boolean =
        capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
            capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) &&
            capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) &&
            !capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL) &&
            !capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
}
