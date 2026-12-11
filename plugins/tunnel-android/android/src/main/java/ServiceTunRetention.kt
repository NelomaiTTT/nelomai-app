package ru.nelomai.tunnel

import android.os.ParcelFileDescriptor
import java.io.IOException
import ru.nelomai.runtime.v1.RuntimeVpnEstablishDeferred

/** Descriptor ownership only. Intent, recovery and readiness stay with their existing owners. */
internal class ServiceTunRetention(
    private var enabled: Boolean,
    private val beforeEstablish: () -> Unit = {},
    private val diagnostic: (KillSwitchDiagnostic) -> Unit = {},
    private val changed: () -> Unit = {},
) {
    private val gate = Any()
    private var epoch = 0L
    private var accepting = true
    private var destroyed = false
    private var usable = false
    private var armed = false
    private var startId: String? = null
    private var armedBeforeStart = false
    private var startRejected = false
    private var currentOwner: Any? = null
    private var current: ParcelFileDescriptor? = null
    private var source: (() -> ParcelFileDescriptor?)? = null
    private val owned = mutableListOf<ParcelFileDescriptor>()
    private var closeFailure: IOException? = null
    private var lastDiagnostic: KillSwitchDiagnostic? = null
    private var lastReportedState = "off"

    fun ticket(): Long = synchronized(gate) { epoch }

    fun allowStart(expectedEpoch: Long = ticket()) = synchronized(gate) {
        if (expectedEpoch != epoch) throw IOException("TUN start cancelled")
        closeFailure?.let { throw IOException("TUN cleanup unconfirmed", it) }
        if (destroyed) throw IOException("VPN owner closed")
        accepting = true
    }

    fun beginStart(id: String?) = synchronized(gate) {
        checkAccepting()
        if (id != null && startId == id) {
            if (startRejected) throw IOException("TUN start cancelled")
            return@synchronized
        }
        startId = id
        armedBeforeStart = armed
        startRejected = false
    }

    fun rejectStart(id: String, transportStopped: Boolean = false) = synchronized(gate) {
        if (startId != id || !accepting || destroyed) return@synchronized
        // A failed initial Start may have already observed a handshake. Roll back
        // only its new protection; recovery cannot disarm an earlier session.
        armed = armedBeforeStart
        startRejected = true
        if (transportStopped && !armed) release(owned.toList())
    }

    fun establish(owner: Any, establish: () -> ParcelFileDescriptor?): ParcelFileDescriptor? {
        val expected = synchronized(gate) {
            checkAccepting()
            beforeEstablish()
            epoch
        }
        // Android establishment may block. Stop fences its result without waiting for it.
        val tun = try {
            establish()
        } catch (failure: Throwable) {
            synchronized(gate) {
                if (epoch == expected && enabled) {
                    when (failure) {
                        is RuntimeVpnEstablishDeferred -> report("establish", "deferred", "owner_proof_unavailable")
                        is SecurityException -> report("establish", "failed", "tun_permission_denied")
                        else -> report("establish", "failed", "tun_establish_failed")
                    }
                }
            }
            throw failure
        } ?: run {
            synchronized(gate) {
                if (epoch == expected && enabled) report("establish", "failed", "tun_unavailable")
            }
            return null
        }
        return synchronized(gate) {
            if (epoch != expected || !accepting || destroyed) {
                owned.add(tun)
                release(listOf(tun))
                if (enabled) report("establish", "failed", "owner_changed")
                throw IOException("TUN establishment cancelled")
            }
            currentOwner = owner
            source = null
            usable = false
            if (!enabled) return@synchronized tun
            // Keep the original; transfer only a duplicate to native. If duplication
            // fails during recovery, the newly established interface still has an owner.
            owned.add(tun)
            current = tun
            currentOwner = owner
            try {
                release(owned.filter { it !== tun })
                try {
                    tun.dup().also { observeProtection("establish", reportUnchanged = true) }
                } catch (failure: Throwable) {
                    report("establish", "failed", "descriptor_duplicate_failed")
                    throw failure
                }
            } catch (failure: Throwable) {
                if (!armed) {
                    try { release(listOf(tun)) }
                    catch (cleanup: Throwable) { if (cleanup !== failure) failure.addSuppressed(cleanup) }
                }
                throw failure
            }
        }
    }

    private fun isCurrentOwner(owner: Any?, expectedEpoch: Long): Boolean =
        expectedEpoch == epoch && accepting && !destroyed && currentOwner === owner

    fun confirm(owner: Any, expectedEpoch: Long): Boolean = synchronized(gate) {
        val reason = ownershipRejection(owner, expectedEpoch) ?: descriptorRejection()
        if (reason != null && enabled) report("arm", "failed", reason)
        reason == null
    }

    private fun ownershipRejection(owner: Any, expectedEpoch: Long): String? = when {
        closeFailure != null -> "descriptor_close_failed"
        !isCurrentOwner(owner, expectedEpoch) -> "owner_changed"
        else -> null
    }

    private fun readinessRejection(owner: Any, expectedEpoch: Long): String? =
        if (startRejected && closeFailure == null) "start_cancelled" else ownershipRejection(owner, expectedEpoch)

    private fun descriptorRejection(): String? =
        "tun_unavailable".takeIf { enabled && current?.fileDescriptor?.valid() != true }

    fun ready(owner: Any, expectedEpoch: Long = ticket()): Boolean {
        val needsCopy = synchronized(gate) {
            readinessRejection(owner, expectedEpoch)?.let { reason ->
                if (enabled) report("arm", "failed", reason)
                return false
            }
            usable = true
            enabled && current?.fileDescriptor?.valid() != true
        }
        // Preference may have been enabled while this initial Start was pending.
        // Duplicate through the short backend gate without nesting descriptor locks.
        if (needsCopy) {
            try { setEnabled(true) }
            catch (_: IOException) { synchronized(gate) { usable = false }; return false }
        }
        return synchronized(gate) {
            val reason = readinessRejection(owner, expectedEpoch) ?: descriptorRejection()
            if (reason != null) {
                if (enabled) report("arm", "failed", reason)
                return@synchronized false
            }
            usable = true
            armed = enabled
            notifyProtectionChange("arm")
            true
        }
    }

    fun transportClosed(owner: Any) = synchronized(gate) {
        // An old backend must not release its replacement. Armed protection belongs
        // to the service, including after full native close or terminal recovery failure.
        if (currentOwner === owner) {
            usable = false
            if (!armed) release(owned.toList())
            notifyProtectionChange("retain", "transport_closed")
        }
    }

    fun unavailable(owner: Any) = synchronized(gate) {
        if (currentOwner === owner) {
            usable = false
            notifyProtectionChange("retain", "path_unavailable")
        }
    }

    fun state(): String = synchronized(gate) { protectionState() }

    private fun protectionState(): String =
        when {
            closeFailure != null -> "unknown"
            !armed || !enabled -> "off"
            current?.fileDescriptor?.valid() != true -> "unknown"
            usable -> "armed"
            else -> "blocked"
        }

    fun stopRequested(ticket: Long): Boolean = synchronized(gate) { !accepting && epoch == ticket && !destroyed }

    fun runIfStopRequested(ticket: Long, action: () -> Unit) = synchronized(gate) {
        if (stopRequested(ticket)) action()
    }

    fun stopped(): Boolean = synchronized(gate) { !accepting && owned.isEmpty() }

    fun enabled(): Boolean = synchronized(gate) { enabled }

    fun registerSource(owner: Any, ticket: Long, duplicate: () -> ParcelFileDescriptor?) = synchronized(gate) {
        if (epoch == ticket && accepting && !destroyed && currentOwner === owner) source = duplicate
    }

    fun setEnabled(value: Boolean, duplicateActiveTun: (() -> ParcelFileDescriptor?)? = null) {
        var duplicate: (() -> ParcelFileDescriptor?)? = null
        val expected: Pair<Long, Any?> = synchronized(gate) {
            if (!value) {
                // The caller routes blocked disable through explicit Stop first.
                if (armed && !usable) throw IOException("Blocked protection requires local Stop")
                release(owned.toList())
                enabled = false
                armed = false
                armedBeforeStart = false
                notifyProtectionChange("disable")
                return
            }
            enabled = true // Explicit enable intent survives an arming failure.
            if (!usable || armed) return
            checkAccepting()
            duplicate = duplicateActiveTun ?: source
            epoch to currentOwner
        }
        // Acquire through the backend's short descriptor gate, outside this gate.
        val copy = try {
            duplicate?.invoke()
        } catch (failure: Throwable) {
            synchronized(gate) { report("arm", "failed", "descriptor_duplicate_failed") }
            throw failure
        } ?: run {
            synchronized(gate) { report("arm", "failed", "tun_unavailable") }
            throw IOException("Active TUN unavailable")
        }
        synchronized(gate) {
            owned.add(copy)
            val rejected = when {
                !isCurrentOwner(expected.second, expected.first) -> "owner_changed"
                !enabled -> "preference_disabled"
                !usable -> "path_unavailable"
                else -> null
            }
            if (rejected != null) {
                release(listOf(copy))
                report("arm", "failed", rejected)
                throw IOException("TUN enable cancelled")
            }
            current = copy
            armed = true
            notifyProtectionChange("arm")
        }
    }

    fun hasTun(): Boolean = synchronized(gate) { owned.isNotEmpty() }

    fun runWithoutRetainedTun(action: () -> Unit) = synchronized(gate) {
        if (owned.isEmpty()) action()
    }

    fun retryStop(expectedEpoch: Long, confirm: () -> Boolean = { true }): Boolean = synchronized(gate) {
        if (epoch != expectedEpoch || accepting) return@synchronized false
        release(owned.toList())
        val confirmed = owned.isEmpty() && confirm()
        if (confirmed) observeProtection("release")
        confirmed
    }

    fun stop(permanent: Boolean = false) = synchronized(gate) {
        if (accepting) epoch++
        accepting = false
        destroyed = destroyed || permanent
        armed = false
        usable = false
        startId = null
        source = null
        try { release(owned.toList()) } finally { notifyProtectionChange("release") }
    }

    private fun checkAccepting() {
        closeFailure?.let { throw IOException("TUN cleanup unconfirmed", it) }
        if (!accepting || destroyed) throw IOException("VPN owner closed")
    }

    private fun release(descriptors: List<ParcelFileDescriptor>) {
        var failure: IOException? = null
        for (descriptor in descriptors) {
            try {
                val fd = descriptor.fileDescriptor
                descriptor.close()
                if (fd.valid()) throw IOException("TUN descriptor remained open")
                owned.remove(descriptor)
                if (current === descriptor) current = null
            } catch (error: IOException) {
                if (failure == null) failure = error else failure.addSuppressed(error)
            }
        }
        if (failure != null || owned.isEmpty()) closeFailure = failure
        failure?.let {
            report("release", "failed", "descriptor_close_failed")
            throw it
        }
    }

    private fun notifyProtectionChange(stage: String, reason: String? = null) {
        observeProtection(stage, reason)
        changed()
    }

    private fun observeProtection(stage: String, reason: String? = null, reportUnchanged: Boolean = false) {
        runCatching {
            val state = protectionState()
            if (reportUnchanged || state != lastReportedState) {
                val operation = if (stage == "arm" && lastReportedState == "blocked") "recovery" else stage
                lastReportedState = state
                if (state == "unknown") {
                    report(operation, "failed", if (closeFailure == null) "tun_unavailable" else "descriptor_close_failed")
                } else {
                    report(operation, "ok", reason)
                }
            }
        }
    }

    private fun report(stage: String, outcome: String, reason: String? = null) {
        runCatching {
            val event = KillSwitchDiagnostic(stage, outcome, protectionState(), reason)
            if (event != lastDiagnostic) {
                lastDiagnostic = event
                diagnostic(event)
            }
        }
    }
}
