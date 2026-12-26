package ru.nelomai.tunnel
import org.json.JSONObject

import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.net.Network
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.SystemClock
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.os.Process
import android.os.ResultReceiver
import android.system.OsConstants
import android.widget.Toast
import androidx.core.app.NotificationCompat
import ru.nelomai.runtime.v1.RuntimeVpnEstablishDeferred
import ru.nelomai.runtime.v1.VpnNotificationChannel
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import org.amnezia.awg.backend.GoBackend
import org.amnezia.awg.config.Config
import java.io.ByteArrayInputStream
import java.net.InetAddress
import java.nio.charset.StandardCharsets
import ru.nelomai.client.RuntimeDispatchGuard
import ru.nelomai.client.RuntimeProcessSelection
import java.security.MessageDigest
import java.time.Instant
import java.util.UUID
import java.util.concurrent.CompletableFuture
import java.util.concurrent.Executor
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

private const val IDLE_SERVICE_STOP_DELAY_MILLIS = 400L
private const val LATE_SYSTEM_STOP_RECHECK_MILLIS = 60_000L
private const val REDUNDANT_HEALTH_TICK_MILLIS = 1_000L
private const val REDUNDANT_STOP_RETRY_MILLIS = 1_000L
private const val BACKGROUND_REFRESH_WINDOW_SECONDS = 7L * 24 * 60 * 60
private const val OWNER_RESULT_MARGIN_MILLIS = 250L

// Activation and recovery share one expiry, including time queued on the credential worker.
internal fun NativeOwnerOperation.networkDeadlineNanos(): Long {
    val remaining = (expiresAtUnixMs - System.currentTimeMillis() - OWNER_RESULT_MARGIN_MILLIS)
        .coerceAtLeast(0)
    return System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(remaining)
}

/** Serializes recovery-v2 work and coalesces high-frequency health/network callbacks. */
internal class RedundantVpnWorkDispatcher(private val executor: Executor) {
    private data class NetworkUpdate(val startOperationId: String?, val apply: () -> Unit)

    private val tickQueued = AtomicBoolean(false)
    private val resumeQueued = AtomicBoolean(false)
    private val networkGate = Any()
    private var networkQueued = false
    private var pendingNetworkUpdate: NetworkUpdate? = null

    fun execute(action: () -> Unit) = executor.execute(action)

    fun networkUpdatePending(startOperationId: String): Boolean = synchronized(networkGate) {
        pendingNetworkUpdate?.startOperationId == startOperationId
    }

    fun tick(action: () -> Unit): Boolean {
        if (!tickQueued.compareAndSet(false, true)) return false
        executor.execute {
            try {
                action()
            } finally {
                tickQueued.set(false)
            }
        }
        return true
    }

    fun resume(action: () -> Unit): Boolean {
        if (!resumeQueued.compareAndSet(false, true)) return false
        executor.execute {
            try {
                action()
            } finally {
                resumeQueued.set(false)
            }
        }
        return true
    }

    fun network(available: Boolean, startOperationId: String? = null, action: (Boolean) -> Unit): Boolean {
        val schedule = synchronized(networkGate) {
            pendingNetworkUpdate = NetworkUpdate(startOperationId) { action(available) }
            if (networkQueued) false else {
                networkQueued = true
                true
            }
        }
        if (!schedule) return false
        executor.execute {
            while (true) {
                val current = synchronized(networkGate) {
                    pendingNetworkUpdate?.also { pendingNetworkUpdate = null } ?: run {
                        networkQueued = false
                        return@execute
                    }
                }
                current.apply()
            }
        }
        return true
    }
}

/** Owns one accepted redundant start until readiness or cleanup acknowledges its terminal result. */
internal class RedundantStartOperationGate {
    private val gate = Any()
    private var pending: Pending? = null

    private data class Pending(
        val operationId: String,
        val onCancelled: () -> Unit,
        var cancelled: Boolean = false,
        var lifecycleFinished: Boolean = false,
        var terminalDelivered: Boolean = false,
    )

    fun begin(operationId: String, onCancelled: () -> Unit): Boolean = synchronized(gate) {
        if (pending != null) return@synchronized false
        pending = Pending(operationId, onCancelled)
        true
    }

    fun cancel(operationId: String): Boolean = synchronized(gate) {
        val current = pending?.takeIf { it.operationId == operationId }
            ?: return@synchronized false
        current.cancelled = true
        true
    }

    fun cancelPendingAndComplete(): String? = synchronized(gate) {
        val current = pending ?: return@synchronized null
        current.cancelled = true
        completeLocked(current.operationId, current.onCancelled)
        current.operationId
    }

    fun cancelPending(): String? = synchronized(gate) {
        val current = pending ?: return@synchronized null
        current.cancelled = true
        current.operationId
    }

    fun hasPending(): Boolean = synchronized(gate) { pending != null }

    fun isCancelled(operationId: String): Boolean = synchronized(gate) {
        pending?.let { it.operationId == operationId && it.cancelled } == true
    }

    fun finish(operationId: String) = synchronized(gate) {
        val current = pending?.takeIf { it.operationId == operationId } ?: return@synchronized
        current.lifecycleFinished = true
        if (current.terminalDelivered) pending = null
    }

    fun complete(operationId: String, action: () -> Unit): Boolean = synchronized(gate) {
        completeLocked(operationId, action)
    }

    fun completeFailure(operationId: String, action: () -> Unit): Boolean = synchronized(gate) {
        val current = pending?.takeIf { it.operationId == operationId }
            ?: return@synchronized false
        completeLocked(operationId, if (current.cancelled) current.onCancelled else action)
    }

    fun completeCancelled(operationId: String): Boolean = synchronized(gate) {
        val current = pending?.takeIf { it.operationId == operationId }
            ?: return@synchronized false
        current.cancelled = true
        completeLocked(operationId, current.onCancelled)
    }

    private fun completeLocked(operationId: String, action: () -> Unit): Boolean {
        val current = pending?.takeIf { it.operationId == operationId } ?: return false
        if (current.terminalDelivered) return false
        current.terminalDelivered = true
        try {
            action()
        } finally {
            if (current.lifecycleFinished) pending = null
        }
        return true
    }
}

internal fun clearQuickPlanAfterSaveFailure(clear: () -> Boolean): Boolean =
    runCatching(clear).getOrDefault(false)

internal fun cancelPendingRedundantStartForBackgroundLogout(
    gate: RedundantStartOperationGate,
): String? = gate.cancelPendingAndComplete()

internal fun backgroundLogoutRedundantBarrierPending(
    startPending: Boolean,
    cleanupPending: Boolean,
): Boolean = startPending || cleanupPending

/** Keeps asynchronous VPN revoke cleanup alive while finalizing the framework callback once. */
internal class RedundantRevokeLifecycleGate {
    private val gate = Any()
    private var begun = false
    private var cleanupPending = false
    private var frameworkCompleted = false

    fun begin(): Boolean = synchronized(gate) {
        if (begun) return@synchronized false
        begun = true
        cleanupPending = true
        true
    }

    fun hasPendingCleanup(): Boolean = synchronized(gate) { cleanupPending }

    fun needsFrameworkCompletion(): Boolean = synchronized(gate) {
        begun && !frameworkCompleted
    }

    fun cleanupFinished() = synchronized(gate) {
        cleanupPending = false
    }

    fun completeFramework(action: () -> Unit): Boolean {
        val shouldComplete = synchronized(gate) {
            if (frameworkCompleted) false else {
                frameworkCompleted = true
                true
            }
        }
        if (shouldComplete) action()
        return shouldComplete
    }
}

internal data class RedundantRevokeResult(
    val fenced: Boolean,
    val stopped: Boolean,
)

internal data class InstalledRedundantVpnOwner(
    val owner: RedundantVpnProcessOwner,
    val startOperationId: String,
    val routeBaseline: RedundantVpnRouteBaseline? = null,
    val effectiveOptions: EffectiveAndroidTunnelOptions? = null,
    val tunNetworkFingerprint: String? = null,
)

internal class RedundantVpnOwnerSlot {
    @Volatile
    private var installed: InstalledRedundantVpnOwner? = null

    fun snapshot(): InstalledRedundantVpnOwner? = installed

    @Synchronized
    fun install(
        owner: RedundantVpnProcessOwner?,
        startOperationId: String?,
        routeBaseline: RedundantVpnRouteBaseline? = null,
    ): InstalledRedundantVpnOwner? {
        require(owner == null || !startOperationId.isNullOrBlank())
        require(owner != null || startOperationId == null)
        require(owner != null || routeBaseline == null)
        val previous = installed
        installed = owner?.let {
            InstalledRedundantVpnOwner(
                it,
                requireNotNull(startOperationId),
                routeBaseline,
            )
        }
        return previous
    }

    @Synchronized
    fun removeIf(startOperationId: String): InstalledRedundantVpnOwner? {
        val current = installed?.takeIf { it.startOperationId == startOperationId }
            ?: return null
        installed = null
        return current
    }

    @Synchronized
    fun removeIf(
        startOperationId: String,
        owner: RedundantVpnProcessOwner,
    ): InstalledRedundantVpnOwner? {
        val current = installed?.takeIf {
            it.startOperationId == startOperationId && it.owner === owner
        } ?: return null
        installed = null
        return current
    }

    @Synchronized
    fun runIfCurrent(
        startOperationId: String,
        owner: RedundantVpnProcessOwner,
        action: () -> Unit,
    ): Boolean {
        val current = installed ?: return false
        if (current.startOperationId != startOperationId || current.owner !== owner) return false
        action()
        return true
    }

    @Synchronized
    fun updateRouteBaseline(
        owner: RedundantVpnProcessOwner,
        baseline: RedundantVpnRouteBaseline?,
        options: EffectiveAndroidTunnelOptions,
        tunNetworkFingerprint: String? = null,
    ) {
        installed?.takeIf { it.owner === owner }?.let {
            installed = it.copy(routeBaseline = baseline, effectiveOptions = options,
                tunNetworkFingerprint = tunNetworkFingerprint)
        }
    }
}

internal fun installRedundantVpnOwnerSafely(
    mutationFence: RedundantOperationMutationFence,
    slot: RedundantVpnOwnerSlot,
    owner: RedundantVpnProcessOwner,
    startOperationId: String,
    routeBaseline: RedundantVpnRouteBaseline? = null,
    closeOwner: (RedundantVpnProcessOwner) -> Boolean,
    initializeAuxiliaryState: () -> Unit,
): Boolean {
    var previous: InstalledRedundantVpnOwner? = null
    var swapped = false
    val accepted = mutationFence.runSerializedIfActive(startOperationId) {
        previous = slot.install(owner, startOperationId, routeBaseline)
        swapped = true
        true
    }
    val previousClosed = if (swapped && previous?.owner !== owner) {
        previous?.owner?.let(closeOwner) ?: true
    } else {
        true
    }
    if (!previousClosed) {
        slot.removeIf(startOperationId, owner)?.owner?.let(closeOwner)
        return false
    }
    if (!accepted) {
        if (swapped) {
            slot.removeIf(startOperationId, owner)?.owner?.let(closeOwner)
        } else {
            closeOwner(owner)
        }
        return false
    }
    return try {
        val initialized = mutationFence.runSerializedIfActive(startOperationId) {
            slot.runIfCurrent(startOperationId, owner, initializeAuxiliaryState)
        }
        if (!initialized) {
            slot.removeIf(startOperationId, owner)?.owner?.let(closeOwner)
        }
        initialized
    } catch (error: Throwable) {
        slot.removeIf(startOperationId, owner)?.owner?.let(closeOwner)
        throw error
    }
}

/** Retains process owners by identity until their local native session closes successfully. */
internal class RetainedRedundantOwnerCleanup {
    private val gate = Any()
    private val retained = java.util.IdentityHashMap<RedundantVpnProcessOwner, Unit>()

    fun closeOrRetain(owner: RedundantVpnProcessOwner): Boolean {
        val shouldClose = synchronized(gate) {
            if (retained.containsKey(owner)) false else {
                retained[owner] = Unit
                true
            }
        }
        if (!shouldClose) return false
        val closed = runCatching(owner::closeLocal).getOrDefault(false)
        if (closed) synchronized(gate) { retained.remove(owner) }
        return closed
    }

    /** Retries each retained owner once and returns whether another retry remains necessary. */
    fun retry(): Boolean {
        val snapshot = synchronized(gate) { retained.keys.toList() }
        snapshot.forEach { owner ->
            if (runCatching(owner::closeLocal).getOrDefault(false)) {
                synchronized(gate) { retained.remove(owner) }
            }
        }
        return hasPending()
    }

    fun hasPending(): Boolean = synchronized(gate) { retained.isNotEmpty() }
}

private data class PendingRedundantStop(
    val startOperationId: String,
    val tombstone: RedundantCancelTombstone?,
    val owner: RedundantVpnProcessOwner?,
    val serviceGeneration: Long,
    val localClosed: Boolean,
    val allowRestart: Boolean,
    val startFailureReply: (() -> Unit)? = null,
)

private data class PendingRedundantStopAttempt(
    val pending: PendingRedundantStop,
    val tombstone: RedundantCancelTombstone,
    val result: RedundantRevokeResult,
)

private data class DeferredRedundantTotalLoss(
    val ownerServiceGeneration: Long,
    val startOperationId: String,
    val owner: RedundantConnectionCoordinator,
)

private data class DeferredRedundantReadiness(
    val operationId: String,
    val owner: RedundantVpnProcessOwner,
    val ready: Boolean,
)

private data class RedundantPhysicalNetworkUpdate(
    val identity: RedundantPhysicalNetworkCallbackIdentity,
    val options: EffectiveAndroidTunnelOptions?,
    val owner: RedundantConnectionCoordinator,
    val state: PhysicalNetworkState,
    var rebindGeneration: Long,
) {
    var rebindFingerprint: String? = null
    var rebindProgress = RedundantNetworkRebindProgress()
}

private enum class PhysicalNetworkUpdateResult { HANDLED, WAIT_FOR_BARRIER, RETRY_LATER }

internal fun runRedundantStopCleanupAttempt(
    transaction: AndroidRedundantTransaction,
    owner: RedundantVpnProcessOwner?,
    createCleanupOwner: (AndroidRedundantTransaction) -> RedundantVpnProcessOwner,
    deferStop: () -> Boolean,
    closeTemporaryOwner: (RedundantVpnProcessOwner) -> Boolean,
): RedundantRevokeResult {
    val temporary = owner == null
    val resolvedOwner = try {
        owner ?: createCleanupOwner(transaction)
    } catch (_: Throwable) {
        return RedundantRevokeResult(fenced = false, stopped = false)
    }
    return try {
        if (temporary) {
            closeTemporaryOwner(resolvedOwner)
        } else {
            runCatching(resolvedOwner::closeLocal)
        }
        val fenced = runCatching(deferStop).getOrDefault(false)
        val stopped = fenced && runCatching(resolvedOwner::revoke).getOrDefault(false)
        RedundantRevokeResult(fenced, stopped)
    } catch (_: Throwable) {
        RedundantRevokeResult(fenced = false, stopped = false)
    }
}

private data class ResolvedRedundantStopLookup(
    val operationId: String?,
    val recovery: RecoveryStoreResult<AndroidRecoveryEnvelope>?,
)

internal fun dispatchRedundantWork(
    dispatcher: RedundantVpnWorkDispatcher,
    fallbackDispatcher: RedundantVpnWorkDispatcher,
    action: () -> Unit,
    onRejected: () -> Unit,
    coalescingGate: AtomicBoolean? = null,
) {
    if (coalescingGate != null && !coalescingGate.compareAndSet(false, true)) return
    val guarded = {
        try { action() } finally { coalescingGate?.set(false) }
        Unit
    }
    try {
        dispatcher.execute(guarded)
    } catch (_: RejectedExecutionException) {
        try {
            fallbackDispatcher.execute(guarded)
        } catch (_: RejectedExecutionException) {
            coalescingGate?.set(false)
            onRejected()
        }
    }
}

/** Blocks new recovery-v2 starts while a stop request resolves durable ownership. */
internal class RedundantStopLookupBarrier {
    private val gate = Any()
    private var nextToken = 0L
    private val pending = mutableSetOf<Long>()

    fun begin(): Long = synchronized(gate) {
        nextToken += 1
        nextToken.also(pending::add)
    }

    fun complete(token: Long): Boolean = synchronized(gate) { pending.remove(token) }

    fun hasPending(): Boolean = synchronized(gate) { pending.isNotEmpty() }
}

internal fun <T : Any> dispatchWithRedundantStopLookupBarrier(
    dispatcher: RedundantVpnWorkDispatcher,
    fallbackDispatcher: RedundantVpnWorkDispatcher,
    barrier: RedundantStopLookupBarrier,
    resolveInMemory: () -> T?,
    resolveDurable: () -> T,
    postToCaller: (() -> Unit) -> Unit,
    complete: (T) -> Unit,
    onRejected: () -> Unit,
    onBegin: () -> Unit = {},
    afterComplete: () -> Unit = {},
) {
    val token = barrier.begin()
    try {
        onBegin()
    } catch (_: Throwable) {
        barrier.complete(token)
        afterComplete()
        onRejected()
        return
    }
    fun finish(action: () -> Unit) {
        try {
            action()
        } finally {
            barrier.complete(token)
            afterComplete()
        }
    }
    fun reject() {
        try {
            postToCaller { finish(onRejected) }
        } catch (_: Throwable) {
            finish(onRejected)
        }
    }
    dispatchRedundantWork(
        dispatcher = dispatcher,
        fallbackDispatcher = fallbackDispatcher,
        action = {
            val resolved = try {
                resolveInMemory() ?: resolveDurable()
            } catch (_: Throwable) {
                reject()
                return@dispatchRedundantWork
            }
            try {
                postToCaller { finish { complete(resolved) } }
            } catch (_: Throwable) {
                reject()
            }
        },
        onRejected = ::reject,
    )
}

internal class IdleStopDebouncer(
    private val delayMillis: Long,
    private val schedule: (Runnable, Long) -> Unit,
    private val cancel: (Runnable) -> Unit,
) {
    private val gate = Any()
    private var pending: Runnable? = null
    private var generation = 0L

    fun schedule(action: () -> Unit) {
        val ticket = synchronized(gate) {
            generation += 1
            generation
        }
        lateinit var task: Runnable
        task = Runnable {
            val shouldRun = synchronized(gate) {
                if (generation != ticket || pending !== task) {
                    false
                } else {
                    pending = null
                    true
                }
            }
            if (shouldRun) action()
        }
        var previous: Runnable? = null
        val shouldSchedule = synchronized(gate) {
            if (generation != ticket) {
                false
            } else {
                previous = pending
                pending = task
                true
            }
        }
        previous?.let(cancel)
        if (shouldSchedule) schedule(task, delayMillis)
    }

    fun cancel() {
        val previous = synchronized(gate) {
            generation += 1
            pending.also { pending = null }
        }
        previous?.let(cancel)
    }
}

internal class AndroidConnectionIntentAdmission {
    private val gate = Any()
    private var generation = 0L

    fun snapshot(): Long = synchronized(gate) { generation }

    fun invalidate() = synchronized(gate) {
        generation = if (generation == Long.MAX_VALUE) 0L else generation + 1L
    }

    fun isCurrent(ticket: Long): Boolean = synchronized(gate) { ticket == generation }
}

internal class AndroidConnectionIntentAttemptDispatcher(
    private val execute: (Runnable) -> Unit,
    private val persistedDelayMillis: () -> Long,
    private val scheduleAfter: (Long) -> Unit,
    private val captureAdmissionTicket: () -> Long = { 0L },
    private val attempt: (Long) -> Unit,
    private val onRejected: () -> Unit = {},
) {
    private val gate = Any()
    private var queued = false
    private var running = false
    private var wakeRequested = false
    private var rerunRequested = false
    private var queuedAdmissionTicket: Long? = null
    private var rerunAdmissionTicket: Long? = null

    fun request(wake: Boolean = false) {
        val admissionTicket = captureAdmissionTicket()
        val shouldDispatch = synchronized(gate) {
            if (wake && queued) {
                if (!running) wakeRequested = true
                false
            } else if (queued) {
                rerunRequested = true
                rerunAdmissionTicket = admissionTicket
                false
            } else {
                queued = true
                wakeRequested = wake
                queuedAdmissionTicket = admissionTicket
                true
            }
        }
        if (!shouldDispatch) return
        dispatch()
    }

    private fun dispatch() {
        try {
            execute(Runnable(::runQueuedAttempt))
        } catch (_: java.util.concurrent.RejectedExecutionException) {
            synchronized(gate) {
                queued = false
                rerunRequested = false
                queuedAdmissionTicket = null
                rerunAdmissionTicket = null
            }
            onRejected()
        } catch (error: Throwable) {
            synchronized(gate) {
                queued = false
                rerunRequested = false
                queuedAdmissionTicket = null
                rerunAdmissionTicket = null
            }
            throw error
        }
    }

    private fun runQueuedAttempt() {
        var deferredToTimer = false
        try {
            val (admissionTicket, wake) = synchronized(gate) {
                running = true
                (requireNotNull(queuedAdmissionTicket) to wakeRequested).also { wakeRequested = false }
            }
            val delayMillis = if (wake) 0L else persistedDelayMillis()
            if (delayMillis > 0) {
                scheduleAfter(delayMillis)
                deferredToTimer = true
                return
            }
            attempt(admissionTicket)
        } finally {
            val rerun = synchronized(gate) {
                running = false
                if (!deferredToTimer && rerunRequested) {
                    rerunRequested = false
                    queuedAdmissionTicket = rerunAdmissionTicket
                    rerunAdmissionTicket = null
                    true
                } else {
                    rerunRequested = false
                    queued = false
                    queuedAdmissionTicket = null
                    rerunAdmissionTicket = null
                    false
                }
            }
            if (rerun) dispatch()
        }
    }
}

internal class AndroidServiceCallbackGate {
    private val open = AtomicBoolean(true)

    fun close() {
        open.set(false)
    }

    fun isOpen(): Boolean = open.get()

    fun runIfOpen(callback: () -> Unit, onClosed: () -> Unit): Boolean {
        if (!open.get()) {
            onClosed()
            return false
        }
        callback()
        return true
    }
}

internal data class LegacyBackgroundStartServiceBoundary(
    val start: (
        onSuccess: (SessionState, Long) -> Unit,
        onError: (String) -> Unit,
    ) -> Unit,
    val runtimeState: () -> SessionState,
    val durableDesiredActive: () -> Boolean,
    val complete: (SessionState, String?, Boolean?) -> Unit,
    val status: () -> ConnectionIntentServiceStatus?,
)

/**
 * Establishes the one Android TUN before attaching either cryptographic slot.
 * A standby admission failure leaves the already admitted primary session alive.
 */
internal fun startRedundantVpnSession(
    establishTun: () -> Int?,
    backend: RedundantSessionBackend,
    primaryConfiguration: ByteArray,
    standbyConfiguration: ByteArray?,
): NativeSession? {
    val tunFd = runCatching(establishTun).getOrNull()
    if (tunFd == null || tunFd < 0) {
        primaryConfiguration.fill(0)
        standbyConfiguration?.fill(0)
        return null
    }
    val session = backend.start(tunFd, primaryConfiguration)
    if (session == null) {
        standbyConfiguration?.fill(0)
        return null
    }
    if (standbyConfiguration != null) {
        backend.startSlot(session, 1, standbyConfiguration)
    }
    return session
}

class NelomaiVpnService(
    private val runtimeHost: ru.nelomai.runtime.v1.RuntimeVpnHostV1,
    retainTunDescriptor: Boolean? = null,
) :
    GoBackend.VpnService(runtimeHost.service) {
    // Native transport keeps a short-lived source for toggling on a healthy VPN.
    private val killSwitchPreference by lazy { KillSwitchPreference(applicationContext) }
    private val localStopReceipts by lazy { LocalStopReceipts.open(applicationContext) }
    private val tunRetention = ServiceTunRetention(
        retainTunDescriptor ?: KillSwitchPreference(runtimeHost.service).enabled,
        beforeEstablish = { localStopReceipts.invalidateConfirmed() },
        diagnostic = { event -> restoreHandler.post { runCatching { event.record() } } },
    ) {
        restoreHandler.post { updateKillSwitchNotification() }
    }
    private val killSwitchNotice = KillSwitchNotice()
    private val killSwitchNoticeDue = Runnable { updateKillSwitchNotification() }
    @Volatile private var killSwitchCause: String? = null
    @Volatile private var killSwitchError: String? = null
    private var protectionAtRestart: AndroidRecoveryEnvelope? = null
    @Volatile private var legacyTunOwner: GoBackend? = null
    @Volatile private var legacyTunTicket = 0L
    private var legacyReadyHandshake = 0L
    private val localStopFallbackLock = Any()
    private var localStopFallback: java.util.concurrent.ScheduledFuture<*>? = null
    @Volatile private var localStopFallbackScope: Pair<Long, Long>? = null

    override fun establishTun(builder: VpnService.Builder, backend: GoBackend): ParcelFileDescriptor? {
        legacyTunTicket = tunRetention.ticket()
        legacyReadyHandshake = 0L
        legacyTunOwner = backend
        return tunRetention.establish(backend, builder::establish).also {
            tunRetention.registerSource(backend, legacyTunTicket, backend::duplicateTun)
        }
    }

    override fun onTunnelDown(backend: GoBackend) {
        tunRetention.transportClosed(backend)
    }

    override fun onTunnelStartFailed(backend: GoBackend) {
        tunRetention.transportClosed(backend)
    }

    private fun confirmLegacyTun(ticket: Long) {
        val owner = legacyTunOwner ?: return
        if (!tunRetention.confirm(owner, ticket)) throw TunnelOperationException("tunnel_start_cancelled")
    }

    @Synchronized internal fun onLegacyTransportReady(backend: GoBackend, handshake: Long? = null) {
        if (legacyTunOwner !== backend) return
        if (handshake != null && handshake <= legacyReadyHandshake) return
        if (!tunRetention.ready(backend, legacyTunTicket)) throw TunnelOperationException("kill_switch_enforcement_failed")
        if (handshake != null) legacyReadyHandshake = handshake
        if (killSwitchError == "protection_lost") killSwitchError = null
        killSwitchCause = null
    }

    private fun releaseProtection(permanent: Boolean = false): Boolean = try {
        val startRevision = RuntimeProcessSelection.vpnStartRevision
        if (!permanent) {
            protectionAtRestart = null
            killSwitchCause = null
            if (killSwitchError == "protection_lost") killSwitchError = null
        }
        try { tunRetention.stop(permanent) }
        finally { if (!permanent) scheduleLocalStopFallback(tunRetention.ticket(), startRevision) }
        true
    } catch (error: java.io.IOException) {
        TunnelLog.warning("service.tun_release_unconfirmed", error = error)
        false
    }

    private fun finishProtectionStop(ticket: Long, receipt: String?): Boolean = try {
        tunRetention.retryStop(ticket) {
            // Order receipt publication with creation of a replacement service.
            // If publication wins, the replacement's TUN invalidates the receipt.
            synchronized(VPN_PROCESS_SERVICE_GENERATION) {
                val currentOwner = serviceGeneration == VPN_PROCESS_SERVICE_GENERATION.get()
                if (currentOwner && receipt != null) localStopReceipts.confirm(receipt)
                currentOwner
            }
        }
    } catch (error: java.io.IOException) {
        TunnelLog.warning("service.tun_release_unconfirmed", error = error)
        false
    }

    private fun scheduleLocalStopFallback(ticket: Long, startRevision: Long, retry: Boolean = false) = synchronized(localStopFallbackLock) {
        val scope = ticket to startRevision
        if (retry && localStopFallbackScope != scope) return@synchronized
        if (!retry && localStopFallback?.isDone == false && localStopFallbackScope == scope) return@synchronized
        localStopFallback?.cancel(false)
        localStopFallbackScope = scope
        val action = { checkLocalStopFallback(ticket, startRevision) }
        localStopFallback = if (retry) TunnelRuntime.scheduleLocalStopFallback(REDUNDANT_STOP_RETRY_MILLIS, action)
            else TunnelRuntime.scheduleLocalStopFallback(action = action)
    }

    private fun checkLocalStopFallback(ticket: Long, startRevision: Long) {
        if (serviceDestroyed || serviceGeneration != VPN_PROCESS_SERVICE_GENERATION.get() ||
            startRevision != RuntimeProcessSelection.vpnStartRevision || !tunRetention.stopRequested(ticket) ||
            (localTransportClosed() && tunRetention.stopped())) return
        if (!::recoveryStore.isInitialized) {
            killSwitchError = "tunnel_stop_unconfirmed"
            recordLocalStopFailure(ticket, startRevision, "recovery_store_uninitialized")
            scheduleLocalStopFallback(ticket, startRevision, retry = true)
            return
        }
        val ownPid = Process.myPid()
        val ownVpn = runCatching {
            val manager = getSystemService(android.app.ActivityManager::class.java)
            manager.runningAppProcesses.orEmpty().any {
                it.pid == ownPid && it.uid == Process.myUid() && it.processName == packageName + ":vpn"
            }
        }.getOrDefault(false)
        var retry = false
        var failure: String? = null
        // Legacy Stop admission takes the journal before the TUN. Keep the
        // same order and the exact owner through the process boundary.
        recoveryStore.readObserved { result ->
            tunRetention.runIfStopRequested(ticket) {
                synchronized(VPN_PROCESS_SERVICE_GENERATION) {
                    if (serviceDestroyed || serviceGeneration != VPN_PROCESS_SERVICE_GENERATION.get() ||
                        startRevision != RuntimeProcessSelection.vpnStartRevision ||
                        (localTransportClosed() && tunRetention.stopped())) return@synchronized
                    val reason = localStopFailureReason(ownVpn, result)
                    if (reason != null) {
                        killSwitchError = "tunnel_stop_unconfirmed"
                        failure = reason
                        retry = !ownVpn || result is RecoveryStoreResult.Failure
                        return@synchronized
                    }
                    // Preserve durable cleanup and any queued tile Start.
                    TunnelLog.warning("service.local_stop_forced", "local_teardown_timeout")
                    Process.killProcess(ownPid)
                }
            }
        }
        failure?.let { recordLocalStopFailure(ticket, startRevision, it) }
        if (retry) scheduleLocalStopFallback(ticket, startRevision, retry = true)
    }

    private fun hasLocalStopFallback(): Boolean = localStopFallbackScope?.let { (ticket, _) ->
        tunRetention.stopRequested(ticket)
    } == true

    private fun appendKillSwitchStatus(bundle: Bundle) {
        bundle.putBoolean("kill_switch_supported", true)
        bundle.putBoolean("kill_switch_enabled", killSwitchPreference.enabled)
        bundle.putBoolean("kill_switch_disclosed", killSwitchPreference.disclosed)
        bundle.putString("kill_switch_state", tunRetention.state())
        bundle.putString("kill_switch_error", killSwitchError)
        bundle.putString("kill_switch_cause", killSwitchCause?.let {
            if (it == "captive_portal") it else "action_required"
        })
        if (Build.VERSION.SDK_INT >= 29) {
            bundle.putBoolean("kill_switch_external_lockdown", runtimeHost.service.isLockdownEnabled)
        }
    }

    private fun recordKillSwitch(stage: String, outcome: String, reason: String? = null) {
        runCatching {
            val state = tunRetention.state()
            val result = if (stage == "enable" && outcome == "ok" && state == "off") "deferred" else outcome
            KillSwitchDiagnostic(stage, result, state, reason).record()
        }
    }

    private val killSwitchRecoveryDiagnostics = KillSwitchFailureDiagnostics("recovery")
    private val killSwitchReleaseDiagnostics = KillSwitchFailureDiagnostics("release")

    private fun recordAutomaticKillSwitchRecovery(code: String?) {
        runCatching {
            killSwitchRecoveryDiagnostics.observe(
                code?.let(::killSwitchRecoveryReason), killSwitchPreference.enabled, tunRetention.state(),
            )?.record()
        }
    }

    private fun recordLocalStopFailure(ticket: Long, startRevision: Long, reason: String) {
        val scope = ticket to startRevision
        if (localStopFallbackScope != scope || serviceDestroyed ||
            serviceGeneration != VPN_PROCESS_SERVICE_GENERATION.get() ||
            startRevision != RuntimeProcessSelection.vpnStartRevision || !tunRetention.stopRequested(ticket)) return
        runCatching {
            killSwitchReleaseDiagnostics.observe(reason, tunRetention.enabled(), tunRetention.state(), scope)?.let { event ->
                restoreHandler.post { runCatching { event.record() } }
            }
        }
    }

    private fun updateKillSwitchNotification() {
        if (serviceDestroyed) return
        runCatching {
            restoreHandler.removeCallbacks(killSwitchNoticeDue)
            val state = tunRetention.state()
            val cause = killSwitchError?.takeIf { it in setOf("protection_lost", "vpn_permission_revoked") }
                ?: killSwitchCause
            val actionable = cause?.let {
                if (it in setOf("protection_lost", "vpn_permission_revoked", "captive_portal")) it else "action_required"
            }
            val now = android.os.SystemClock.elapsedRealtime()
            val event = killSwitchNotice.update(state, actionable, now)
            val manager = getSystemService(NotificationManager::class.java)
            if (state == "armed" || (state == "off" && actionable == null)) manager.cancel(22)
            if (event != null && killSwitchPreference.enabled) {
                VpnNotificationChannel.create(this)
                val content = when (event) {
                    "protection_lost" -> "Защита прервана, восстанавливаем VPN"
                    "protection_unknown" -> "Не удалось подтвердить состояние защиты"
                    "vpn_permission_revoked" -> "VPN Nelomai отключён системой, защита не действует"
                    "captive_portal" -> "Wi-Fi требует авторизации"
                    "action_required" -> "Для восстановления VPN требуется действие — откройте Nelomai"
                    else -> "Интернет заблокирован для защиты IP. Исключения работают напрямую."
                }
                val stop = PendingIntent.getService(this, 22,
                    ru.nelomai.runtime.v1.RuntimeServiceIntents.vpn(this)
                        .setAction(ACTION_CLIENT_STOP).putExtra(EXTRA_API_VERSION, TUNNEL_API_VERSION),
                    PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
                val retry = PendingIntent.getService(this, 23,
                    ru.nelomai.runtime.v1.RuntimeServiceIntents.vpn(this)
                        .setAction(ACTION_ENSURE_RUNNING).putExtra("manual_retry", true),
                    PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
                val open = packageManager.getLaunchIntentForPackage(packageName)?.let {
                    PendingIntent.getActivity(this, 24, it, PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
                }
                manager.notify(22, NotificationCompat.Builder(this, VpnNotificationChannel.ID)
                    .setSmallIcon(R.drawable.ic_vpn_notification).setContentTitle("Nelomai")
                    .setContentText(content).setStyle(NotificationCompat.BigTextStyle().bigText(content))
                    .setOnlyAlertOnce(true).setSilent(true)
                    .addAction(0, "Выключить VPN и блокировку", stop)
                    .apply { open?.let(::setContentIntent)
                        if (state == "blocked") addAction(0, "Повторить подключение", retry)
                    }
                    .build())
            }
            killSwitchNotice.remaining(now)?.let { restoreHandler.postDelayed(killSwitchNoticeDue, it) }
        }.onFailure { TunnelLog.warning("service.protection_notification_failed") }
    }

    private fun handleKillSwitchPreference(intent: Intent) {
        val receiver = intent.resultReceiver()
        if (!intent.hasExtra("enabled")) { receiver.sendError("invalid_kill_switch_preference"); return }
        val enabled = intent.getBooleanExtra("enabled", false)
        val confirmed = intent.getBooleanExtra("confirmed", false)
        val stage = if (enabled) "enable" else "disable"
        fun reply() = receiver?.send(SERVICE_RESULT_OK, Bundle().also(::appendKillSwitchStatus))
        fun apply() {
            try {
                // Save enable intent before arming, including a failed arming attempt.
                if (enabled) killSwitchPreference.save(true, confirmed)
                tunRetention.setEnabled(enabled)
                if (!enabled) try { killSwitchPreference.save(false) }
                catch (error: Throwable) {
                    // A failed commit cannot silently turn a saved enabled choice off.
                    tunRetention.setEnabled(killSwitchPreference.enabled)
                    throw error
                }
                killSwitchError = null
                recordKillSwitch(stage, "ok")
                reply()
            } catch (error: Throwable) {
                val code = when (error.message) {
                    "kill_switch_confirmation_required", "kill_switch_preference_write_failed" -> error.message!!
                    else -> "kill_switch_enforcement_failed"
                }
                killSwitchError = code
                val reason = when (code) {
                    "kill_switch_confirmation_required" -> "confirmation_required"
                    "kill_switch_preference_write_failed" -> "preference_write_failed"
                    else -> "enforcement_failed"
                }
                recordKillSwitch(stage, "failed", reason)
                if (enabled && code == "kill_switch_enforcement_failed") {
                    handleClientStop(Intent(ACTION_CLIENT_STOP).putExtra(EXTRA_API_VERSION, TUNNEL_API_VERSION)
                        .putExtra(EXTRA_RESULT_RECEIVER, object : ResultReceiver(restoreHandler) {
                            override fun onReceiveResult(resultCode: Int, resultData: Bundle?) {
                                if (resultCode != SERVICE_RESULT_OK) recordKillSwitch("release", "failed", "local_stop_unconfirmed")
                                receiver.sendError(if (resultCode == SERVICE_RESULT_OK) code else "tunnel_cleanup_failed")
                            }
                        }))
                } else receiver.sendError(code)
            }
        }
        if (!enabled && tunRetention.state() in setOf("blocked", "unknown")) {
            handleClientStop(Intent(ACTION_CLIENT_STOP).putExtra(EXTRA_API_VERSION, TUNNEL_API_VERSION)
                .putExtra(EXTRA_RESULT_RECEIVER, object : ResultReceiver(restoreHandler) {
                    override fun onReceiveResult(resultCode: Int, resultData: Bundle?) {
                        if (resultCode == SERVICE_RESULT_OK && resultData?.getString(EXTRA_STATE) == "stopped" &&
                            tunRetention.stopped()) apply()
                        else {
                            recordKillSwitch(stage, "failed", "local_stop_unconfirmed")
                            receiver.sendError(resultData?.getString(EXTRA_ERROR_CODE) ?: "tunnel_cleanup_failed")
                        }
                    }
                }))
        } else apply()
    }

    private val serviceGeneration = synchronized(VPN_PROCESS_SERVICE_GENERATION) {
        VPN_PROCESS_SERVICE_GENERATION.incrementAndGet()
    }
    private val statusSelectionDelegate = lazy {
        ru.nelomai.client.RuntimeSelectionStore(applicationContext, readOffMain = true)
    }
    private val statusEndpoint = TunnelStatusEndpoint(
        generation = serviceGeneration,
        isCurrent = { !serviceDestroyed && serviceCallbackGate.isOpen() &&
            serviceGeneration == VPN_PROCESS_SERVICE_GENERATION.get() },
        verifyRuntime = { complete ->
            statusSelectionDelegate.value.read { result ->
                val selection = result.getOrNull()
                complete(when {
                    selection == null || selection.slot != BuildConfig.RUNTIME_SLOT ||
                        selection.runtimeVersion != BuildConfig.RUNTIME_VERSION ||
                        RuntimeProcessSelection.needsExit(selection) ||
                        !RuntimeProcessSelection.mayRetainVpnOwner(selection) || !vpnAuthorityCurrent() ->
                        TunnelStatusAdmission.UNAVAILABLE
                    ru.nelomai.client.RuntimeDispatchPolicy.mayStartVpn(selection) -> TunnelStatusAdmission.RESTORE_ALLOWED
                    // Keep observing the live owner and Android Stop history while Start is fenced.
                    RuntimeProcessSelection.hasVpnOwner() &&
                        ru.nelomai.client.RuntimeDispatchPolicy.startTemporarilyBlocked(selection) ->
                        TunnelStatusAdmission.OBSERVE_ONLY
                    else -> TunnelStatusAdmission.UNAVAILABLE
                })
            }
        },
        observe = ::handleBoundClientStatus,
        decorate = ::appendKillSwitchStatus,
    )
    private val restoreHandler = Handler(Looper.getMainLooper())
    private val credentialExecutor = Executors.newSingleThreadExecutor { task ->
        Thread(task, "nelomai-background-credential").apply { isDaemon = true }
    }
    private val redundantExecutor = Executors.newSingleThreadExecutor { task ->
        Thread(task, "nelomai-redundant-control").apply { isDaemon = true }
    }
    private val redundantWork = RedundantVpnWorkDispatcher(redundantExecutor)
    private val ownedPolicyCancelled = OwnedPolicyCancellationGate()
    private val ownedPolicyInFlight = AtomicBoolean(false)
    private val redundantMutationFence = RedundantOperationMutationFence()
    private val redundantStartOperation = RedundantStartOperationGate()
    private val redundantRevokeLifecycle = RedundantRevokeLifecycleGate()
    private val idleStopDebouncer = IdleStopDebouncer(
        delayMillis = IDLE_SERVICE_STOP_DELAY_MILLIS,
        schedule = { task, delay -> restoreHandler.postDelayed(task, delay) },
        cancel = restoreHandler::removeCallbacks,
    )
    private var restoreRetryAttempt = 0
    private val logoutRetrySchedule = BackgroundLogoutRetrySchedule(RESTORE_RETRY_DELAYS_MILLIS)
    @Volatile private var logoutRetryAtMillis = 0L
    private val logoutAttemptInFlight = AtomicBoolean(false)
    private var systemStopChecked = false
    private var coldRecoveryReadPending = false
    private data class RestoredStopTarget(val generation: Long, val armedAtMillis: Long) {
        fun matches(envelope: AndroidRecoveryEnvelope): Boolean =
            envelope.intent.generation == generation &&
                (envelope.armedAtMillis == null || envelope.armedAtMillis == armedAtMillis)
    }
    private var restoredStopTarget: RestoredStopTarget? = null
    private val recheckSystemStop = object : Runnable {
        override fun run() {
            if (serviceDestroyed || serviceGeneration != VPN_PROCESS_SERVICE_GENERATION.get() || systemStopChecked) return
            restoredStopTarget?.let { target ->
                val current = (recoveryStore.read() as? RecoveryStoreResult.Success)?.value
                if (current != null && (!current.intent.desiredActive || !target.matches(current))) {
                    finishSystemStopCheck()
                    return
                }
            }
            consumeSystemStop()
            // A running service can receive the AMS record even with no launcher or tile RPC.
            if (!systemStopChecked) restoreHandler.postDelayed(this, LATE_SYSTEM_STOP_RECHECK_MILLIS)
        }
    }

    private fun finishSystemStopCheck() {
        systemStopChecked = true
        recordAutomaticKillSwitchRecovery(null)
        coldRecoveryReadPending = false
        restoredStopTarget = null
        restoreHandler.removeCallbacks(recheckSystemStop)
    }

    // A late watch advances Android's start ID even when it has no work to dispatch.
    @Volatile private var lastDeliveredStartId = 0
    @Volatile private var lastAcceptedStartId = 0
    private val shutdownStartId: Int
        get() = lastAcceptedStartId.takeIf { it != 0 } ?: lastDeliveredStartId
    private lateinit var recoveryStore: AndroidRecoveryStore
    private lateinit var redundantCancelTombstones: RedundantCancelTombstoneStore
    private val redundantVpnOwnerSlot = RedundantVpnOwnerSlot()
    private val retainedRedundantOwnerCleanup = RetainedRedundantOwnerCleanup()
    private val redundantStopLookupBarrier = RedundantStopLookupBarrier()
    private val redundantTotalLossCommands =
        RedundantTotalLossCommandLifecycle<DeferredRedundantTotalLoss>()
    private val redundantTotalLossRetry = RedundantTotalLossRetryScheduler(
        retry = ::resumeDurableWorkAfterRedundantBarrier,
        delayMillis = REDUNDANT_STOP_RETRY_MILLIS,
        scheduleAllowed = { !serviceDestroyed },
        remove = restoreHandler::removeCallbacks,
        postDelayed = { task, delay -> restoreHandler.postDelayed(task, delay) },
    )
    private val redundantVpnOwner: RedundantVpnProcessOwner?
        get() = redundantVpnOwnerSlot.snapshot()?.owner
    @Volatile private var pendingRedundantStop: PendingRedundantStop? = null
    private val redundantStopWaiters = mutableMapOf<
        String,
        MutableList<(RedundantRevokeResult) -> Unit>,
    >()
    @Volatile private var redundantCancelTombstoneUnreadable = false
    private val redundantStopRetryQueued = AtomicBoolean(false)
    private val redundantStopRetry = RedundantTotalLossRetryScheduler(
        retry = ::retryPendingRedundantStop,
        delayMillis = REDUNDANT_STOP_RETRY_MILLIS,
        scheduleAllowed = { pendingRedundantStop != null || redundantCancelTombstoneUnreadable },
        remove = restoreHandler::removeCallbacks,
        postDelayed = { task, delay -> restoreHandler.postDelayed(task, delay) },
    )
    private val retainedRedundantOwnerRetry = Runnable { retryRetainedRedundantOwners() }
    @Volatile private var serviceDestroyed = false
    @Volatile private var nativeDestroyBarrier: java.util.concurrent.Future<*>? = null
    private var redundantPhysicalNetworks: PhysicalNetworks? = null
    // The main handler keeps only the latest update while the VPN worker is busy.
    private var pendingPhysicalNetworkUpdate: RedundantPhysicalNetworkUpdate? = null
    private val unappliedPhysicalNetworkUpdate = AtomicReference<RedundantPhysicalNetworkUpdate?>()
    private var physicalNetworkUpdateRunning = false
    private val physicalNetworkRebindGeneration = AtomicLong()
    private var deferredRedundantReadiness: DeferredRedundantReadiness? = null
    // The VPN worker can see a network before its own Android callback arrives.
    private var resampledPhysicalNetworkUpdate: RedundantPhysicalNetworkUpdate? = null
    private var nextRetiredReconcileAtMillis = 0L
    // Accessed only by the serial cleanup executor; at most eight retired Stops.
    private val rejectedRetiredStopCredentials = mutableMapOf<String, BackgroundCredential>()
    private val redundantHealthTick = object : Runnable {
        override fun run() {
            if (redundantVpnOwner != null) {
                restoreHandler.postDelayed(this, REDUNDANT_HEALTH_TICK_MILLIS)
                flushRedundantRecoveryReadiness()
                if (redundantStartBlocked()) return
                val now = android.os.SystemClock.elapsedRealtime()
                if (now >= nextRetiredReconcileAtMillis) {
                    nextRetiredReconcileAtMillis = now + 60_000L
                    reconcileRetiredStops()
                }
                val generation = primaryPollGeneration.incrementAndGet()
                redundantWork.tick {
                    val installed = redundantVpnOwnerSlot.snapshot() ?: return@tick
                    val recovery = recoveryStore.read()
                    val transaction = activeRedundantTransactionForCurrentWork(
                        recovery = recovery,
                        expectedStartOperationId = installed.startOperationId,
                    )
                    val owner = installed.owner
                    runCatching {
                        if (transaction != null) {
                            owner.tick().also {
                                if (owner is RedundantConnectionCoordinator) {
                                    schedulePrimaryPoll(owner, installed.startOperationId, generation)
                                }
                            }
                        } else if (recovery is RecoveryStoreResult.Failure &&
                            owner is RedundantConnectionCoordinator && !redundantStartBlocked() &&
                            redundantVpnOwnerSlot.snapshot()?.owner === owner
                        ) {
                            owner.tickWaitingForNetworkUpdate()
                        } else Unit
                    }.onFailure {
                        TunnelLog.warning("redundant.health_tick_failed", error = it)
                    }
                }
            }
        }
    }

    // Invalidate queued polls when the handler posts the next regular tick,
    // even if the worker has not started processing that tick yet.
    private val primaryPollGeneration = AtomicLong()

    private fun schedulePrimaryPoll(owner: RedundantConnectionCoordinator, operationId: String, generation: Long) {
        val delay = owner.primaryPollDelayMs() ?: return
        fun current() = generation == primaryPollGeneration.get() &&
            !serviceDestroyed && !redundantStartBlocked() && redundantVpnOwner === owner
        restoreHandler.postDelayed({
            if (!current()) return@postDelayed
            redundantWork.execute {
                if (!current()) return@execute
                runCatching {
                    val transaction = activeRedundantTransactionForCurrentWork(recoveryStore.read(), operationId)
                    if (transaction != null && current() && owner.pollPrimaryProbe()) {
                        schedulePrimaryPoll(owner, operationId, generation)
                    }
                }.onFailure { TunnelLog.warning("redundant.health_tick_failed", error = it) }
            }
        }, delay)
    }

    private val restoreRetry = Runnable { connectionIntentLifecycle.onRetryTimer() }
    private lateinit var connectionIntentCoordinator: AndroidConnectionIntentCoordinator
    private lateinit var connectionIntentLifecycle: ConnectionIntentServiceLifecycle
    private lateinit var connectionIntentAttemptDispatcher: AndroidConnectionIntentAttemptDispatcher
    private lateinit var logoutCoordinator: AndroidLogoutCoordinator
    private lateinit var backgroundLogoutLifecycle: BackgroundLogoutServiceLifecycle
    private lateinit var redundantTotalLossLifecycle: RedundantTotalLossLifecycle
    private val connectionIntentDispatch = AndroidConnectionIntentDispatchState()
    // Fast idle-path hint only. The encrypted recovery envelope owns the Start.
    @Volatile private var pendingQuickStart: AndroidPendingQuickStart? = null
    // A refused tap can still be present on a read-only store. Retry its removal only.
    private val pendingQuickStartToClear = AtomicReference<AndroidPendingQuickStart?>()
    private val quickStartCapabilityRetry = Runnable { stopIfIdle() }
    private val quickStartWallMillis: () -> Long = System::currentTimeMillis
    @Volatile
    private var failedLocalRestartAuthority: FailedLocalRestartAuthority? = null
    private val connectionIntentAdmission = AndroidConnectionIntentAdmission()
    private val connectionIntentRuntimeFence = AndroidRuntimeStartDispatchFence()
    private val serviceCallbackGate = AndroidServiceCallbackGate()
    private val backgroundCredentialProvisionInFlight = AtomicBoolean(false)
    private val candidateProbeCache by lazy {
        synchronized(VPN_PROCESS_SERVICE_GENERATION) {
            if (serviceGeneration == VPN_PROCESS_SERVICE_GENERATION.get()) {
                processProbeCache.forService(applicationContext)
            } else BackgroundCandidateProbeCache()
        }
    }
    private val logoutRetry = Runnable { scheduleLogoutAttempt() }
    private val unreadableRecoveryRetry = Runnable { retryUnreadableRecoveryStore() }
    private var unreadableRecoveryRetryAttempt = 0
    @Volatile
    private var unreadableRecoveryRetriesExhausted = false

    override fun onTunnelDown() {
        // WG and AWG share this backend. DOWN only closes the transport: the
        // owner must finish durable cleanup and publish state before stopSelf.
        // Explicit owner stops and Android's onRevoke retain their semantics.
    }

    override fun getBuilder(): VpnService.Builder =
        runtimeHost.builder { builder ->
            with(builder) {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    val (excludedRoutes, forcedTunnelRoutes) =
                        AndroidSplitTunnel.currentVpnRoutes()
                    excludedRoutes.forEach(::excludeRoute)
                    // A later, more specific route keeps VPN DNS inside the tunnel even when
                    // a panel or local exclusion contains the resolver's parent prefix.
                    forcedTunnelRoutes.forEach(::addRoute)
                }
            }
        }

    override fun onCreate() {
        super.onCreate()
        TunnelLog.initialize(applicationContext)
        AutomaticDiagnostics.captureLegacySessionWatermark(applicationContext)
        TunnelRuntime.initialize(applicationContext)
        recoveryStore = AndroidRecoveryStores.open(applicationContext)
        val coldReadError = readColdRecovery()
        if (coldReadError != null || restoredStopTarget != null) {
            restoreHandler.postDelayed(recheckSystemStop, EXIT_RECORD_DELAY_MILLIS)
        }
        if (protectionAtRestart != null) {
            // The first command normally classifies this synchronously. A cold engine can
            // also be created without receiving that command if its broker proof expires.
            restoreHandler.post {
                if (!serviceDestroyed && protectionAtRestart != null) {
                    try {
                        readSystemStopForRecovery()
                    } catch (error: RuntimeException) {
                        recordAutomaticKillSwitchRecovery("android_stop_history_unavailable")
                        TunnelLog.warning("service.system_stop_history_unavailable", error = error)
                    }
                }
            }
        }
        redundantCancelTombstones = RedundantCancelTombstoneStore(
            AndroidRedundantCancelTombstoneBackend(applicationContext),
        )
        when (val tombstone = redundantCancelTombstones.read()) {
            is RecoveryStoreResult.Success -> tombstone.value?.let {
                pendingRedundantStop = PendingRedundantStop(
                    startOperationId = it.startOperationId,
                    tombstone = it,
                    owner = null,
                    serviceGeneration = serviceGeneration,
                    localClosed = true,
                    allowRestart = it.allowRestart,
                )
            }
            is RecoveryStoreResult.Failure -> {
                redundantCancelTombstoneUnreadable = true
                TunnelLog.warning("redundant.cancel_tombstone_read_failed", tombstone.code)
            }
        }
        connectionIntentCoordinator = AndroidConnectionIntentCoordinator(
            recoveryStore,
            diagnostics = AndroidConnectionIntentDiagnosticsObserver {
                AutomaticDiagnostics.onConnectionIntentLeaseReplacementStarted()
            },
        )
        connectionIntentLifecycle = ConnectionIntentServiceLifecycle(
            coordinator = connectionIntentCoordinator,
            logoutState = ::backgroundLogoutState,
            scheduleLogout = ::scheduleLogoutAttempt,
            scheduleRedundant = ::dispatchRedundantResume,
            schedule = ::scheduleConnectionIntentAttempt,
        )
        connectionIntentAttemptDispatcher = AndroidConnectionIntentAttemptDispatcher(
            execute = credentialExecutor::execute,
            persistedDelayMillis = {
                (connectionIntentCoordinator.status() as? RecoveryStoreResult.Success)
                    ?.value
                    ?.let {
                        connectionIntentPersistedDelayMillis(
                            it,
                            nowUnix = System.currentTimeMillis() / 1_000,
                        )
                    } ?: 0L
            },
            scheduleAfter = ::scheduleConnectionIntentTimer,
            captureAdmissionTicket = connectionIntentAdmission::snapshot,
            attempt = { admissionTicket ->
                if (!connectionIntentAdmission.isCurrent(admissionTicket) ||
                    redundantStartBlocked()
                ) {
                    return@AndroidConnectionIntentAttemptDispatcher
                }
                val step = connectionIntentCoordinator.runOnce(
                    ServiceConnectionIntentPanel(),
                    ServiceConnectionIntentRuntime(),
                    onRecovered = { episodeId ->
                        runCatching {
                            AutomaticDiagnostics.onConnectionIntentRecovered(
                                applicationContext,
                                episodeId,
                            )
                        }.onFailure { failure ->
                            TunnelLog.warning(
                                "diagnostics.connection_intent_state_failed",
                                error = failure,
                            )
                        }
                    },
                    validateNewIntent = ::validateNewIntentCapability,
                    canStart = {
                        vpnAuthorityCurrent() && connectionIntentAdmission.isCurrent(admissionTicket) &&
                            !redundantStartBlocked()
                    },
                )
                postConnectionIntentCompletion(step)
            },
            onRejected = {
                abandonServiceForRecovery()
                requestConnectionIntentServiceRecoveryIfNeeded(
                    "connection_intent_executor_rejected",
                    force = true,
                )
            },
        )
        logoutCoordinator = AndroidLogoutCoordinator(
            AndroidBackgroundCredentialStores.open(applicationContext),
            connectionIntentCoordinator,
        )
        backgroundLogoutLifecycle = BackgroundLogoutServiceLifecycle(
            logoutState = ::backgroundLogoutState,
            hasPendingRedundantBarrier = {
                backgroundLogoutRedundantBarrierPending(
                    startPending = redundantStartOperation.hasPending(),
                    cleanupPending = redundantStartBlocked(),
                )
            },
            recovery = recoveryStore::read,
            beginRedundantStop = ::beginBackgroundLogoutRedundantStop,
            runLogout = ::runBackgroundLogoutAttempt,
            canRunLogout = {
                !logoutAttemptInFlight.get() && SystemClock.elapsedRealtime() >= logoutRetryAtMillis
            },
            scheduleRetry = { scheduleNextBackgroundLogoutRetry() },
            stopIfIdle = ::stopIfIdle,
        )
        redundantTotalLossLifecycle = RedundantTotalLossLifecycle(
            currentServiceGeneration = { VPN_PROCESS_SERVICE_GENERATION.get() },
            serviceActive = { !serviceDestroyed },
            barrierPending = ::redundantStartBlocked,
            logoutState = ::backgroundLogoutState,
            recovery = recoveryStore::read,
            post = { restoreHandler.post(it) },
            retryCleanup = {
                schedulePendingRedundantStopRetry()
                scheduleRetainedRedundantOwnerRetry()
            },
            publishRestartStarting = {
                QuickTunnelController.updateState(
                    applicationContext,
                    SessionState.STARTING,
                    desiredActive = null,
                    changed = true,
                )
            },
            resume = ::dispatchDurableWorkAfterRedundantBarrier,
            scheduleLogout = ::scheduleLogoutAttempt,
            scheduleStateReadRetry = redundantTotalLossRetry::schedule,
            stopIfIdle = ::stopIfIdle,
        )
        runCatching { AutomaticDiagnostics.initialize(applicationContext) }
            .onFailure { TunnelLog.warning("diagnostics.initialize_failed", error = it) }
        activeService = this
        serviceReady.complete(Unit)
        TunnelLog.info("service.created")
    }

    private fun readColdRecovery(): String? {
        val result = recoveryStore.read()
        coldRecoveryReadPending = result is RecoveryStoreResult.Failure
        val recovered = when (result) {
            is RecoveryStoreResult.Failure -> return result.code.also(::recordAutomaticKillSwitchRecovery)
            is RecoveryStoreResult.Success -> result.value
        }
        recordAutomaticKillSwitchRecovery(null)
        pendingQuickStart = recovered.pendingQuickStart
        if (recovered.intent.desiredActive) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                restoredStopTarget = RestoredStopTarget(recovered.intent.generation,
                    QuickTunnelController.armedSince(applicationContext, recovered))
            }
            if (killSwitchPreference.enabled && recovered.intent.armedHistory) protectionAtRestart = recovered
        }
        return null
    }

    private fun readSystemStopForRecovery(): Long? {
        val lastStop = VpnTaskRemovalLiveness.lastSystemStopMillis(applicationContext)
        val before = protectionAtRestart ?: return lastStop
        val stopped = lastStop != null && QuickTunnelController.isPausedByAndroid(applicationContext, before, lastStop)
        protectionAtRestart = null
        if (!stopped && killSwitchError == null && tunRetention.state() == "off") {
            killSwitchError = "protection_lost"
            recordKillSwitch("recovery", "failed", "protection_lost")
        }
        updateKillSwitchNotification()
        return lastStop
    }

    private fun onSystemStopRecorded() {
        // The exit reason can arrive after creation, or the tile can consume it first.
        protectionAtRestart = null
        if (killSwitchError == "protection_lost") {
            killSwitchError = null
            updateKillSwitchNotification()
        }
    }

    // System Stop kills the entire app without a service callback. The first passive
    // RPC can otherwise recover the old owner before the launcher even renders.
    private fun consumeSystemStop(): String? {
        if (systemStopChecked) return null
        if (coldRecoveryReadPending) readColdRecovery()?.let { return it }
        val lastStop = try {
            readSystemStopForRecovery()
        } catch (error: RuntimeException) {
            TunnelLog.warning("service.system_stop_history_unavailable", error = error)
            return "android_stop_history_unavailable".also(::recordAutomaticKillSwitchRecovery)
        }
        if (lastStop != null) {
            val current = recoveryStore.read()
            if (current is RecoveryStoreResult.Failure) return current.code.also(::recordAutomaticKillSwitchRecovery)
            val envelope = (current as RecoveryStoreResult.Success).value
            val target = restoredStopTarget
            val queued = envelope.pendingQuickStart
            val snapshot = if (queued != null && queued.requestedAtMillis <= lastStop) {
                recoveryStore.clearPendingQuickStart(queued)
            } else current
            val before = when (snapshot) {
                is RecoveryStoreResult.Failure -> return snapshot.code.also(::recordAutomaticKillSwitchRecovery)
                is RecoveryStoreResult.Success -> snapshot.value
            }
            pendingQuickStart = before.pendingQuickStart
            if (target != null && !target.matches(before)) {
                finishSystemStopCheck()
                return null
            }
            // Classify and cancel the same snapshot. A new Start between these
            // operations must cause a generation conflict instead of being stopped.
            val paused = if (target != null && before.intent.desiredActive) {
                lastStop >= target.armedAtMillis
            } else QuickTunnelController.isPausedByAndroid(applicationContext, before, lastStop)
            if (!paused) {
                if (target == null) finishSystemStopCheck()
                return null
            }
            val liveLegacy = TunnelRuntime.state() != SessionState.STOPPED
            val stopped = when (val result = recoveryStore.cancelSystemStoppedIntent(before,
                pendingRedundantStop?.tombstone, stopLocalRuntime = liveLegacy)) {
                is RecoveryStoreResult.Failure -> return result.code.also(::recordAutomaticKillSwitchRecovery)
                is RecoveryStoreResult.Success -> result.value
            }
            if (liveLegacy || tunRetention.state() != "off") releaseProtection()
            onSystemStopRecorded()
            val projected = QuickTunnelController.updateState(applicationContext, SessionState.STOPPED,
                changed = true, expectedGeneration = stopped.intent.generation)
            VpnTaskRemovalLiveness.cancel(applicationContext)
            resumeStoppedCleanup(stopped)
            finishSystemStopCheck()
            if (!projected) return "quick_state_save_failed"
        } else if (restoredStopTarget == null) {
            finishSystemStopCheck()
        }
        return null
    }

    private fun acceptServiceStart(startId: Int) {
        lastAcceptedStartId = startId
        idleStopDebouncer.cancel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        lastDeliveredStartId = startId
        val interruptedTileStart = intent?.action == ACTION_QUICK_TOGGLE &&
            intent.getBooleanExtra(EXTRA_START_AFTER_INTERRUPTED_STOP, false) &&
            !intent.getBooleanExtra(ru.nelomai.runtime.v1.RuntimeServiceIntents.EXTRA_QUICK_STOP_ONLY, false)
        // The tile command carries its own snapshot and must only cancel that owner.
        val explicitStop = intent?.action == ACTION_CANCEL_CURRENT_CONNECTION_INTENT ||
            (intent?.action == ACTION_QUICK_TOGGLE && intent.getBooleanExtra(
                ru.nelomai.runtime.v1.RuntimeServiceIntents.EXTRA_QUICK_STOP_ONLY, false))
        if (!interruptedTileStart && !explicitStop) {
            consumeSystemStop()?.let { error ->
                if (intent == null || intent.action == ACTION_ENSURE_RUNNING) {
                    acceptServiceStart(startId)
                    scheduleUnreadableRecoveryRetry()
                    return START_STICKY
                }
                intent?.resultReceiver().sendError(error)
                TunnelLog.warning("service.system_stop_sync_failed", error)
                finishUnacceptedStartIfIdle(startId)
                return START_NOT_STICKY
            }
        }
        // A rejected observation cannot take foreground ownership from an earlier Start.
        if (intent?.action != ACTION_TASK_REMOVAL_LIVENESS) acceptServiceStart(startId)
        if (pendingRedundantStop != null || redundantCancelTombstoneUnreadable) {
            schedulePendingRedundantStopRetry()
        }
        if ((intent == null || intent.action in FOREGROUND_ACTIONS) &&
            requiresVpnStartAdmission(applicationContext, intent)
        ) {
            promoteToForeground()
        }
        if (intent == null) {
            val stickyRecovery = recoveryStore.read()
            followRestoredVpn(stickyRecovery)
            if (continueQuickStartAfterInterruptedStop(stickyRecovery) ||
                routeConnectionIntentResumeThroughRedundantGate(stickyRecovery) ||
                connectionIntentLifecycle.onStickyRestart()) {
                return START_STICKY
            }
            if (!shouldEnterLegacyVpnRecovery(stickyRecovery)) {
                // A v2 envelope (or an unreadable store) owns this restart.  Do not let
                // quick/legacy recovery reinterpret it as an idle service.
                dispatchRedundantResume(stickyRecovery)
                return START_STICKY
            }
        }
        when {
            intent?.action == ACTION_QUICK_TOGGLE -> {
                if (interruptedTileStart) {
                    val owner = ru.nelomai.client.RuntimeProcessSelection.vpnOwnerForStop()
                        ?: return START_NOT_STICKY
                    val generation = intent.getLongExtra(EXTRA_GENERATION, -1)
                    val operationId = intent.getStringExtra(EXTRA_CLIENT_OPERATION_ID)
                    val requestedAt = intent.getLongExtra(EXTRA_QUICK_START_REQUESTED_AT, 0)
                    if (generation < 0 || operationId == null || requestedAt <= 0) {
                        stopIfIdle()
                        return START_NOT_STICKY
                    }
                    val tappedOwner = intent.getStringExtra(ru.nelomai.runtime.v1.RuntimeServiceIntents.EXTRA_QUICK_START_OWNER)
                    if (tappedOwner != null && !runCatching {
                            ru.nelomai.client.RuntimeDispatchPolicy.mayRecoverLatestVpn(
                                ru.nelomai.client.RuntimeSelectionStore.decode(tappedOwner), owner)
                        }.getOrDefault(false)) {
                        stopIfIdle()
                        return START_NOT_STICKY
                    }
                    val request = AndroidPendingQuickStart(
                        requestedAt,
                        tappedOwner ?: ru.nelomai.client.RuntimeSelectionStore.encodeVpnRecoveryOwner(owner),
                        requestedAtElapsedMillis = intent.getLongExtra(EXTRA_QUICK_START_REQUESTED_AT_ELAPSED, -1L)
                            .takeIf { it >= 0L },
                    )
                    val lastStop = try {
                        readSystemStopForRecovery()
                    } catch (error: RuntimeException) {
                        recordAutomaticKillSwitchRecovery("android_stop_history_unavailable")
                        TunnelLog.warning("service.system_stop_history_unavailable", error = error)
                        if (!intent.hasExtra(EXTRA_QUICK_START_LAST_STOP)) {
                            stopIfIdle()
                            return START_NOT_STICKY
                        }
                        // The tap captured this lower bound. The queued request must
                        // still pass a fresh history check before it can start a VPN.
                        intent.getLongExtra(EXTRA_QUICK_START_LAST_STOP, 0L).takeIf { it > 0L }
                    }
                    when (val queued = recoveryStore.queueQuickStart(request, generation,
                        operationId.ifEmpty { null }, pendingRedundantStop?.tombstone, lastStop, ::wasRejectedQuickStart)) {
                        is RecoveryStoreResult.Success -> {
                            onSystemStopRecorded()
                            finishSystemStopCheck()
                            TunnelLog.info("quick_start.after_interrupted_stop_requested")
                            handleEnsureRunning(queued)
                        }
                        is RecoveryStoreResult.Failure -> {
                            TunnelLog.warning("quick_start.queue_failed", queued.code)
                            stopIfIdle()
                        }
                    }
                    return START_STICKY
                }
                if (intent.getBooleanExtra(ru.nelomai.runtime.v1.RuntimeServiceIntents.EXTRA_QUICK_STOP_ONLY, false)) {
                    val revisionKey = ru.nelomai.runtime.v1.RuntimeServiceIntents.EXTRA_TILE_CLICK_REVISION
                    if (intent.hasExtra(revisionKey)) {
                        stopFromTile(intent.getLongExtra(revisionKey, 0), intent.resultReceiver())
                        return START_STICKY
                    }
                    discardPendingQuickStart()
                }
                cancelRestoreRetry()
                performBackgroundToggle(intent.resultReceiver(),
                    stopOnly = intent.getBooleanExtra(ru.nelomai.runtime.v1.RuntimeServiceIntents.EXTRA_QUICK_STOP_ONLY, false))
            }
            intent?.action == ACTION_ENSURE_RUNNING -> {
                if (intent.getBooleanExtra("manual_retry", false)) handleManualRecovery(intent)
                else handleEnsureRunning()
            }
            intent?.action == ACTION_TASK_REMOVAL_LIVENESS -> {
                val watch = TaskRemovalVpnWatch.fromIntent(intent)
                val stoppedByAndroid = watch?.let {
                    try {
                        VpnTaskRemovalLiveness.wasStoppedByAndroid(applicationContext, it)
                    } catch (error: RuntimeException) {
                        recordAutomaticKillSwitchRecovery("android_stop_history_unavailable")
                        TunnelLog.warning("service.system_stop_history_unavailable", error = error)
                        finishUnacceptedStartIfIdle(startId)
                        return START_NOT_STICKY
                    }
                } ?: true
                val recovery = if (stoppedByAndroid) null else when (val result = QuickTunnelController.readRecovery(applicationContext)) {
                    is RecoveryStoreResult.Success -> result
                    is RecoveryStoreResult.Failure -> {
                        recordAutomaticKillSwitchRecovery(result.code)
                        TunnelLog.warning("service.task_removal_recovery_unreadable", result.code)
                        finishUnacceptedStartIfIdle(startId)
                        return START_NOT_STICKY
                    }
                }
                if (recovery == null || !recovery.value.intent.desiredActive) {
                    TunnelLog.info(
                        "service.task_removal_liveness_skipped",
                        mapOf("reason" to if (stoppedByAndroid) "android_stop" else "user_stopped"),
                    )
                    if (recovery == null) {
                        finishUnacceptedStartIfIdle(startId)
                    } else {
                        acceptServiceStart(startId)
                        if (!resumeStoppedCleanup(recovery.value)) stopIfIdle()
                    }
                } else if (VpnTaskRemovalLiveness.continueAfterRestore(applicationContext, requireNotNull(watch))) {
                    val foregroundPid = intent.getIntExtra(
                        ru.nelomai.runtime.v1.RuntimeServiceIntents.TASK_REMOVAL_FOREGROUND_PID, 0,
                    )
                    if (foregroundPid != android.os.Process.myPid()) {
                        acceptServiceStart(startId)
                        ensureRunningFromDurableState("task_removal_liveness", recovery)
                    }
                } else {
                    finishUnacceptedStartIfIdle(startId)
                }
            }
            intent?.action == ACTION_CLIENT_START -> handleClientStart(intent)
            intent?.action == ACTION_CANCEL_CLIENT_START -> handleCancelClientStart(intent)
            intent?.action == ACTION_CLIENT_STOP -> handleClientStop(intent)
            intent?.action == ACTION_CLIENT_STATUS -> handleClientStatus(intent)
            intent?.action == ACTION_KILL_SWITCH_PREFERENCE -> handleKillSwitchPreference(intent)
            intent?.action == ACTION_CLIENT_METRICS -> handleClientMetrics(intent)
            intent?.action == ACTION_CLIENT_REBIND_UDP -> handleClientRebindUdp(intent)
            intent?.action == ACTION_APPLY_OWNED_REDUNDANT_POLICY -> handleOwnedRedundantPolicy(intent)
            intent?.action == ACTION_CANCEL_OWNED_REDUNDANT_POLICY -> {
                intent.getStringExtra(EXTRA_CLIENT_OPERATION_ID)?.takeIf { it.length in 1..128 }
                    ?.let(ownedPolicyCancelled::cancel)
            }
            intent?.action == ACTION_BEGIN_CONNECTION_INTENT -> handleBeginConnectionIntent(intent)
            intent?.action == ACTION_CANCEL_CONNECTION_INTENT -> handleCancelConnectionIntent(intent)
            intent?.action == ACTION_CANCEL_CURRENT_CONNECTION_INTENT -> {
                handleCancelCurrentConnectionIntent(intent)
            }
            intent?.action == ACTION_CONNECTION_INTENT_STATUS -> handleConnectionIntentStatus(intent)
            intent?.action == ACTION_RELEASE_REDUNDANT_STANDBY -> handleReleaseRedundantStandby(intent)
            intent?.action == ACTION_BEGIN_BACKGROUND_LOGOUT -> handleBeginBackgroundLogout(intent)
            intent?.action == ACTION_CONFIGURE_BACKGROUND -> handleConfigureBackground(intent)
            intent?.action == ACTION_ROTATE_BACKGROUND -> handleRotateBackground(intent)
            intent?.action == ACTION_PROVISION_BACKGROUND -> handleProvisionBackground(intent)
            intent?.action == ACTION_RECOVER_BACKGROUND_SESSION -> {
                handleRecoverBackgroundSession(intent)
            }
            intent?.action == ACTION_BACKGROUND_STATUS -> handleBackgroundStatus(intent)
            intent?.action == ACTION_CLEAR_BACKGROUND -> handleClearBackground(intent)
            intent?.action == ACTION_CLEAR_QUICK_PLAN -> handleClearQuickPlan(intent)
            intent?.action == ACTION_UPDATE_QUICK_DNS -> handleUpdateQuickDns(intent)
            intent?.action == ACTION_PREPARE_QUICK_PLAN -> handlePrepareQuickPlan(intent)
            intent?.action == ACTION_TAKE_STATE_CHANGE -> handleTakeStateChange(intent)
            intent?.action == ACTION_ACKNOWLEDGE_STATE_CHANGE -> handleAcknowledgeStateChange(intent)
            intent == null && QuickTunnelController.desiredActive(applicationContext) -> {
                restoreDesiredTunnel("sticky_restart")
            }
            intent == null && backgroundLogoutState() != BackgroundLogoutReadState.NONE -> {
                scheduleLogoutAttempt()
            }
            intent == null -> {
                TunnelLog.info("service.idle_restart_stopped")
                finishService(startId)
                return START_NOT_STICKY
            }
        }
        return START_STICKY
    }

    private fun handleClientStart(intent: Intent) {
        val receiver = intent.resultReceiver()
        val configuration = intent.getByteArrayExtra(EXTRA_CONFIGURATION)
        val redundantBundle = intent.getBundleExtra(EXTRA_REDUNDANCY)
        var redundantConfiguration: ByteArray? = null
        val args = try {
            StartTunnelArgs().apply {
                apiVersion = intent.getIntExtra(EXTRA_API_VERSION, 0)
                clientOperationId = UUID.fromString(
                    requireNotNull(intent.getStringExtra(EXTRA_CLIENT_OPERATION_ID)),
                ).toString()
                startSource = intent.getStringExtra(EXTRA_START_SOURCE) ?: "ui"
                this.configuration = requireNotNull(configuration)
                options = requireNotNull(intent.getBundleExtra(EXTRA_OPTIONS)).toTunnelOptions()
                cacheQuickAction = intent.getBooleanExtra(EXTRA_CACHE_QUICK_ACTION, false)
                quickActionValidUntilUnix = intent.getLongExtra(
                    EXTRA_QUICK_ACTION_VALID_UNTIL,
                    Long.MIN_VALUE,
                ).takeUnless { it == Long.MIN_VALUE }
                quickConnection = intent.getBundleExtra(EXTRA_QUICK_CONNECTION)?.toQuickConnection()
                redundancy = redundantBundle?.toRedundantStart()?.also {
                    redundantConfiguration = it.standby?.configuration
                }
            }
        } catch (_: Throwable) {
            configuration?.fill(0)
            redundantConfiguration?.fill(0)
            redundantBundle?.getBundle("standby")?.getByteArray("configuration")?.fill(0)
            receiver.sendError("invalid_tunnel_request")
            stopIfIdle()
            return
        }
        if (args.apiVersion != TUNNEL_API_VERSION) {
            args.clearSensitiveConfigurations()
            receiver.sendError("unsupported_api_version")
            return
        }
        backgroundLogoutClientStartFailure(backgroundLogoutState())?.let { code ->
            args.clearSensitiveConfigurations()
            receiver.sendError(code)
            scheduleLogoutAttempt()
            return
        }
        if (redundantStartBlocked()) {
            args.clearSensitiveConfigurations()
            receiver.sendError("redundant_stop_pending")
            schedulePendingRedundantStopRetry()
            return
        }
        val localRestart = args.startSource == "local_restart"
        if (!localRestart) {
            try {
                args.options.excludeLocalNetworks = Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
                    AndroidLanModePreference(applicationContext).automatic()
            } catch (_: java.io.IOException) {
                args.clearSensitiveConfigurations()
                receiver.sendError("android_lan_mode_unavailable")
                stopIfIdle()
                return
            }
        }
        if (args.redundancy != null && !redundantStartOperation.begin(
                requireNotNull(args.clientOperationId),
                onCancelled = {
                    // The durable Stop/restart owns the intent and UI state.
                    // A late callback for the retired Start must not disarm its
                    // replacement, nor acknowledge a cancelled Start as success.
                    receiver.sendError("tunnel_start_cancelled")
                },
            )
        ) {
            args.clearSensitiveConfigurations()
            receiver.sendError("tunnel_operation_in_progress")
            stopIfIdle()
            return
        }
        if (localRestart && (args.redundancy != null || args.cacheQuickAction ||
                args.quickConnection == null || args.quickConnection?.allowAlternate != false)
        ) {
            args.clearSensitiveConfigurations()
            redundantStartOperation.completeFailure(requireNotNull(args.clientOperationId)) {}
            receiver.sendError("invalid_tunnel_request")
            return
        }
        if (localRestart && !connectionIntentCoordinator.beginLocalRestart()) {
            args.clearSensitiveConfigurations()
            receiver.sendError("tunnel_operation_in_progress")
            return
        }
        fun nativeOwnerPending() = redundantStartOperation.hasPending() ||
            redundantVpnOwnerSlot.snapshot() != null || pendingRedundantStop != null ||
            connectionIntentDispatch.hasPendingWork()
        val restartAdmission = connectionIntentAdmission.snapshot()
        val restartReleased = AtomicBoolean(false)
        fun releaseRestart() {
            if (localRestart && restartReleased.compareAndSet(false, true)) {
                connectionIntentCoordinator.completeLocalRestart()
            }
        }
        val authority = if (localRestart) localRestartAuthority(
            recoveryStore.read(), args.quickConnection?.leaseId,
            TunnelRuntime.activeLeaseId(), nativeOwnerPending(),
            failedRestart = failedLocalRestartAuthority, admissionTicket = restartAdmission,
        ) else null
        if (authority != null) {
            val leaseId = requireNotNull(args.quickConnection).leaseId
            args.options.excludeLocalNetworks = TunnelRuntime.activeLanMode(leaseId)
                ?: authority.intent.template?.options?.excludeLocalNetworks
                ?: failedLocalRestartAuthority?.automaticLan
                ?: args.options.excludeLocalNetworks
        }
        val ownerCurrent = {
            vpnAuthorityCurrent() && connectionIntentAdmission.isCurrent(restartAdmission) &&
                (!localRestart || (authority != null && !serviceDestroyed &&
                serviceCallbackGate.isOpen() &&
                serviceGeneration == VPN_PROCESS_SERVICE_GENERATION.get() &&
                !redundantStartBlocked() &&
                !nativeOwnerPending() &&
                (recoveryStore.read() as? RecoveryStoreResult.Success)?.value == authority &&
                (TunnelRuntime.activeLeaseId() == null ||
                    TunnelRuntime.activeLeaseId() == args.quickConnection?.leaseId)))
        }
        val tunTicket = tunRetention.ticket()
        fun projectStart(current: () -> Boolean, onSaved: (Long) -> Unit = {}): Boolean =
            current() && QuickTunnelController.updateState(
                applicationContext, SessionState.STARTING,
                desiredActive = if (localRestart) null else true,
                ownerCurrent = current,
                newUiStart = args.startSource == "ui" && args.redundancy == null,
                onDesiredActiveSaved = onSaved,
            )
        var nativeStartOwner: (() -> Boolean)? = null
        var nativeIntentGeneration: Long? = null
        val projectionCurrent = { ownerCurrent() && nativeStartOwner?.invoke() == true }
        val dispatched = try { dispatchLegacyClientStart(
            admit = { ownerCurrent() && (args.redundancy == null || projectStart(ownerCurrent)) },
            start = {
                tunRetention.allowStart(tunTicket)
                if (args.redundancy != null) {
                    redundantWork.execute { startRedundantClient(args, receiver, ownerCurrent) }
                } else TunnelRuntime.start(
                    applicationContext,
                    args,
                    { state, duration ->
                        try {
                            if (!projectionCurrent()) {
                                // Still on the native executor: its catch closes
                                // this rejected replacement before the error reply.
                                throw TunnelOperationException("tunnel_start_cancelled")
                            } else {
                                QuickTunnelController.updateState(
                                    applicationContext, state,
                                    desiredActive = if (localRestart) null else legacyStartCallbackDesiredActive(true, state),
                                    ownerCurrent = projectionCurrent,
                                    expectedGeneration = nativeIntentGeneration.takeUnless { localRestart },
                                )
                                if (!projectionCurrent() || (!localRestart && state == SessionState.RUNNING &&
                                    QuickTunnelController.generation(applicationContext) != nativeIntentGeneration)
                                ) throw TunnelOperationException("tunnel_start_cancelled")
                                if (state == SessionState.RUNNING) confirmLegacyTun(tunTicket)
                                if (localRestart) failedLocalRestartAuthority = null
                                releaseRestart()
                                receiver.sendOperation(state, duration)
                                if (state != SessionState.RUNNING) stopIfIdle()
                            }
                        } finally {
                            releaseRestart()
                        }
                    },
                    { code ->
                        try {
                            if (!projectionCurrent() || (localRestart && code == "tunnel_start_cancelled")) {
                                if (nativeStartOwner == null && ownerCurrent()) stopIfIdle()
                                receiver.sendError(code)
                                return@start
                            }
                            val state = TunnelRuntime.state()
                            QuickTunnelController.updateState(
                                applicationContext, state,
                                desiredActive = if (localRestart) null else legacyStartCallbackDesiredActive(true, state),
                                ownerCurrent = projectionCurrent,
                                expectedGeneration = nativeIntentGeneration.takeUnless { localRestart },
                            )
                            if (localRestart && projectionCurrent()) {
                                failedLocalRestartAuthority = FailedLocalRestartAuthority(
                                    requireNotNull(args.quickConnection).leaseId,
                                    requireNotNull(authority), restartAdmission,
                                    args.options.excludeLocalNetworks,
                                )
                            }
                            releaseRestart()
                            stopIfIdle()
                            receiver.sendError(code)
                        } finally {
                            releaseRestart()
                        }
                    },
                    keepForegroundServiceOnFailure = true,
                    ownerCurrent = ownerCurrent,
                    admitStart = { current ->
                        var admittedGeneration = authority?.intent?.generation
                        val accepted = projectStart({ ownerCurrent() && current() }) { admittedGeneration = it }
                        if (accepted) {
                            nativeStartOwner = current
                            nativeIntentGeneration = admittedGeneration
                            checkNotNull(admittedGeneration)
                        } else {
                            null
                        }
                    },
                )
            },
        ) } catch (_: Throwable) {
            releaseRestart()
            args.clearSensitiveConfigurations()
            receiver.sendError("tunnel_backend_error")
            return
        }
        if (!dispatched) {
            releaseRestart()
            args.clearSensitiveConfigurations()
            redundantStartOperation.completeFailure(requireNotNull(args.clientOperationId)) {}
            receiver.sendError("connection_start_admission_failed")
            stopIfIdle()
        }
    }

    private fun startRedundantClient(args: StartTunnelArgs, receiver: ResultReceiver?, ownerCurrent: () -> Boolean) {
        reconcileRetiredStops()
        val startedAt = System.nanoTime()
        val clientOperationId = requireNotNull(args.clientOperationId)
        val quickPlan = args.copyForQuickPlan()
        var coordinatorOwner: RedundantConnectionCoordinator? = null
        fun startCancelled(): Boolean {
            if (ownerCurrent()) return redundantStartOperation.isCancelled(clientOperationId)
            redundantStartOperation.cancel(clientOperationId)
            return true
        }
        try {
            if (args.apiVersion != TUNNEL_API_VERSION) {
                throw BackgroundConnectionException("unsupported_api_version")
            }
            awaitAcceptedStopCapacity(recoveryStore, shouldCancel = {
                serviceDestroyed || serviceGeneration != VPN_PROCESS_SERVICE_GENERATION.get() ||
                    startCancelled()
            })
            val redundancy = requireNotNull(args.redundancy)
            val credential = serviceActiveCredential(serviceCredential().deviceId)
            val transaction = redundantTransactionFromStart(
                redundancy,
                args,
                credential.deviceId,
                Build.VERSION.SDK_INT,
            )
            val physicalState = PhysicalNetworks(applicationContext).snapshotState()
            val (coordinator, native) = createRedundantCoordinator(
                transaction,
                redundancy.virtualAddressV4,
                physicalState,
                deferTunReadiness = true,
            )
            coordinatorOwner = coordinator
            val configurations = linkedMapOf(redundancy.primary.leaseId to args.configuration)
            redundancy.standby?.let { configurations[it.member.leaseId] = it.configuration }
            val probes = redundantHealthProbesFromStart(redundancy)
            val started = coordinator.start(
                transaction,
                configurations,
                probes,
                shouldCancel = ::startCancelled,
                ownerCurrent = ownerCurrent,
                onPrimaryStarted = {
                    restoreHandler.post {
                        try {
                            when (redundantPrimaryReadyDisposition(
                                recoveryStore.read(),
                                startCancelled = startCancelled(),
                            )) {
                                RedundantPrimaryReadyDisposition.RUNNING -> {
                                    redundantStartOperation.complete(clientOperationId) {
                                        if (!native.confirmTunReady()) {
                                            receiver.sendError("tunnel_start_cancelled")
                                            beginFailClosedRedundantStop(clientOperationId, coordinator)
                                            return@complete
                                        }
                                        quickPlan?.let { plan ->
                                            try {
                                                QuickTunnelPlanStore.save(
                                                    applicationContext,
                                                    plan,
                                                )
                                            } catch (error: Throwable) {
                                                TunnelLog.warning(
                                                    "quick_plan.save_failed",
                                                    error = error,
                                                )
                                                if (!clearQuickPlanAfterSaveFailure {
                                                        QuickTunnelPlanStore.clear(
                                                            applicationContext,
                                                        )
                                                    }
                                                ) {
                                                    TunnelLog.warning("quick_plan.clear_failed")
                                                }
                                            }
                                        }
                                        if (!ownerCurrent()) {
                                            receiver.sendError("tunnel_start_cancelled")
                                            return@complete
                                        }
                                        QuickTunnelController.updateState(
                                            applicationContext,
                                            SessionState.RUNNING,
                                            desiredActive = true,
                                        )
                                        if (!ownerCurrent()) {
                                            receiver.sendError("tunnel_start_cancelled")
                                        } else {
                                            receiver.sendOperation(
                                                SessionState.RUNNING,
                                                TimeUnit.NANOSECONDS.toMillis(
                                                    System.nanoTime() - startedAt,
                                                ),
                                            )
                                        }
                                    }
                                }
                                RedundantPrimaryReadyDisposition.CANCELLED -> {
                                    beginFailClosedRedundantStop(clientOperationId, coordinator)
                                }
                                RedundantPrimaryReadyDisposition.FAIL_CLOSED -> {
                                    beginFailClosedRedundantStop(clientOperationId, coordinator)
                                }
                            }
                        } finally {
                            finishRedundantStart(clientOperationId)
                        }
                    }
                },
                onPrimaryFailed = {
                    failRedundantClientStart(clientOperationId, coordinator, receiver, "redundant_start_failed")
                },
                onPrimaryCancelled = {
                    restoreHandler.post {
                        redundantStartOperation.completeCancelled(clientOperationId)
                        finishRedundantStart(clientOperationId)
                        stopIfIdle()
                    }
                },
            )
            if (!started) {
                val current = (recoveryStore.read() as? RecoveryStoreResult.Success)
                    ?.value?.redundantTransaction
                if (current?.desiredActive == false ||
                    current?.retry?.stopState?.let { it != RedundantStopState.NONE } == true
                ) {
                    redundantStartOperation.cancel(clientOperationId)
                }
                failRedundantClientStart(clientOperationId, coordinator, receiver, "redundant_start_failed")
            }
        } catch (error: Throwable) {
            val code = (error as? BackgroundConnectionException)?.code
                ?: "redundant_start_failed"
            TunnelLog.warning("redundant.start_failed", code)
            failRedundantClientStart(clientOperationId, coordinatorOwner, receiver, code)
        } finally {
            args.clearSensitiveConfigurations()
        }
    }

    private fun failRedundantClientStart(
        operationId: String,
        owner: RedundantConnectionCoordinator?,
        receiver: ResultReceiver?,
        code: String,
    ) {
        val needsStop = if (owner == null) false else when (val recovery = recoveryStore.read()) {
            is RecoveryStoreResult.Failure -> true
            is RecoveryStoreResult.Success -> recovery.value.redundantTransaction?.startOperationId == operationId
        }
        if (needsStop) {
            redundantMutationFence.cancel(operationId)
        } else if (owner != null && redundantOwnerForOperation(operationId) === owner) {
            installRedundantVpnOwner(null)
        }
        restoreHandler.post {
            val installed = redundantVpnOwnerSlot.snapshot()
            if (needsStop && (installed == null || (installed.startOperationId == operationId && installed.owner === owner))) {
                beginFailClosedRedundantStop(
                    operationId, installed?.owner, startFailureReply = { receiver.sendError(code) },
                )
            } else {
                redundantStartOperation.completeFailure(operationId) {
                    if (!needsStop) {
                        QuickTunnelController.updateState(applicationContext, SessionState.FAILED, desiredActive = true)
                    }
                    receiver.sendError(code)
                }
            }
            finishRedundantStart(operationId)
            stopIfIdle()
        }
    }

    private fun establishRedundantTun(config: Config, owner: Any): Int? = runCatching {
        tunRetention.beginStart(null)
        val builder = getBuilder().setSession("nelomai")
        config.getInterface().excludedApplications.forEach(builder::addDisallowedApplication)
        config.getInterface().includedApplications.forEach(builder::addAllowedApplication)
        config.getInterface().addresses.forEach { builder.addAddress(it.address, it.mask) }
        config.getInterface().dnsServers.forEach {
            builder.addDnsServer(requireNotNull(it.hostAddress))
        }
        config.getInterface().dnsSearchDomains.forEach(builder::addSearchDomain)
        var sawDefaultRoute = false
        config.peers.forEach { peer ->
            peer.allowedIps.forEach { address ->
                if (address.mask == 0) sawDefaultRoute = true
                builder.addRoute(address.address, address.mask)
            }
        }
        if (!(sawDefaultRoute && config.peers.size == 1)) {
            builder.allowFamily(OsConstants.AF_INET)
            builder.allowFamily(OsConstants.AF_INET6)
        }
        builder.setMtu(config.getInterface().mtu.orElse(1280))
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) builder.setMetered(false)
        builder.setBlocking(true)
        tunRetention.establish(owner, builder::establish)?.use { it.detachFd() }
    }.getOrElse { error ->
        if (error is RuntimeVpnEstablishDeferred) throw error
        null
    }

    private fun createRedundantCoordinator(
        transaction: AndroidRedundantTransaction,
        probeSourceIpv4: String,
        physicalState: PhysicalNetworkState,
        installActive: Boolean = true,
        deferTunReadiness: Boolean = false,
    ): Pair<RedundantConnectionCoordinator, ServiceRedundantConnectionNative> {
        val options = AndroidSplitTunnel.resolveOptions(
            Build.VERSION.SDK_INT,
            transaction.template.options.toTunnelOptionsArgs(),
            transaction.template.egressMode,
            privateDnsHostname = AndroidSplitTunnel.privateDnsHostname(applicationContext),
        )
        val localRoutes = if (options.excludeLocalNetworks) {
            physicalState.localRoutes
        } else {
            emptyList()
        }
        val routeBaseline = redundantVpnRouteBaseline(options, localRoutes)
        val currentOptions = AtomicReference(options)
        var establishedOptions = transaction.template.options
        var preparingOptions = establishedOptions
        var coordinatorOwner: RedundantConnectionCoordinator? = null
        val tunOwner = Any()
        val tunTicket = tunRetention.ticket()
        lateinit var native: ServiceRedundantConnectionNative
        native = ServiceRedundantConnectionNative(
            backend = RedundantNativeBackend(
                JniRedundantNativeApi(applicationContext),
                protectSocket = ::protect,
            ),
            establishTun = { config ->
                // Recovery gets its interface address only with the recovered
                // configuration. Install the DNS route chosen from that actual
                // address immediately before constructing the shared TUN.
                val effective = AndroidSplitTunnel.resolveConfigurationOptions(Build.VERSION.SDK_INT,
                    preparingOptions.toTunnelOptionsArgs(), transaction.template.egressMode, config,
                    AndroidSplitTunnel.privateDnsHostname(applicationContext))
                val physicalForTun = if (effective.excludeLocalNetworks) {
                    PhysicalNetworks(applicationContext).snapshotState()
                } else null
                val routes = physicalForTun?.localRoutes.orEmpty()
                AndroidSplitTunnel.replaceVpnRoutes(
                    AndroidSplitTunnel.mergeExcludedRoutes(effective.excludedRoutes, routes),
                    config.getInterface().dnsServers.toList(),
                    effective.dns46DotRoutes,
                )
                val tun = try {
                    establishRedundantTun(config, tunOwner)
                } catch (deferred: RuntimeVpnEstablishDeferred) {
                    // The running pair still uses its previous policy. A later
                    // reserve admission must also use that installed policy.
                    preparingOptions = establishedOptions
                    throw deferred
                }
                tun?.also {
                    establishedOptions = preparingOptions
                    redundantMutationFence.runSerializedIfActive(transaction.startOperationId) {
                        currentOptions.set(effective)
                        coordinatorOwner?.let { owner ->
                            redundantVpnOwnerSlot.updateRouteBaseline(owner,
                                redundantVpnRouteBaseline(effective, routes), effective, physicalForTun?.fingerprint)
                        }
                        true
                    }
                }
            },
            prepare = { configuration ->
                val parsed = TunnelPayload.consume(configuration) { payload ->
                    Config.parse(ByteArrayInputStream(payload))
                }
                resolveRedundantEndpoints(parsed)
                prepareOwnedRedundantConfiguration(resolvedRedundantConfiguration(parsed)
                    .toAwgQuickString().toByteArray(StandardCharsets.UTF_8), preparingOptions,
                    transaction.template.egressMode, Build.VERSION.SDK_INT, applicationContext.packageName,
                    AndroidSplitTunnel.privateDnsHostname(applicationContext))
            },
            preparePolicy = { configuration, policy ->
                preparingOptions = policy
                prepareOwnedRedundantConfiguration(configuration, policy,
                    transaction.template.egressMode, Build.VERSION.SDK_INT, applicationContext.packageName,
                    AndroidSplitTunnel.privateDnsHostname(applicationContext))
            },
            equivalentPolicy = { old, new ->
                AndroidSplitTunnel.resolveOptions(Build.VERSION.SDK_INT, old.toTunnelOptionsArgs(),
                    transaction.template.egressMode, privateDnsHostname = AndroidSplitTunnel.privateDnsHostname(applicationContext)) ==
                    AndroidSplitTunnel.resolveOptions(Build.VERSION.SDK_INT, new.toTunnelOptionsArgs(),
                        transaction.template.egressMode, privateDnsHostname = AndroidSplitTunnel.privateDnsHostname(applicationContext))
            },
            probeSourceIpv4 = probeSourceIpv4,
            initialNetworkAvailable = physicalState.available,
            prepareLiveTunToggle = true,
            monitorSinglePath = !transaction.standbyDesired,
            onTunClosed = { tunRetention.transportClosed(tunOwner) },
            onTunReady = {
                tunRetention.registerSource(tunOwner, tunTicket, native::duplicateTun)
                tunRetention.ready(tunOwner, tunTicket).also { ready -> if (ready) {
                    if (killSwitchError == "protection_lost") killSwitchError = null
                    killSwitchCause = null
                } }
            },
        )
        val ownerServiceGeneration = serviceGeneration
        val coordinator = RedundantConnectionCoordinator(
            recoveryStore,
            ServiceRedundantConnectionPanel(
                ::serviceActiveCredential,
                cleanupCredential = { serviceCredential() },
                pairTransport = BackgroundHttpApiTransport(watchProvisionNetwork = ::watchProvisionNetworkLoss),
            ),
            native,
            healthMonitor = redundantHealthMonitorForNetwork(physicalState),
            onPathUsable = { usable ->
                if (usable) native.confirmTunReady() else tunRetention.unavailable(tunOwner)
            },
            onAllSlotsStalled = {
                tunRetention.unavailable(tunOwner)
                coordinatorOwner?.let { owner ->
                    restoreHandler.post {
                        handleRedundantTotalLoss(
                            ownerServiceGeneration = ownerServiceGeneration,
                            startOperationId = transaction.startOperationId,
                            owner = owner,
                        )
                    }
                }
            },
            onReserveStateChanged = { state ->
                AutomaticDiagnostics.onRedundantStateChanged(
                    state?.wireName,
                    native.diagnosticMetrics(),
                )
                restoreHandler.post {
                    refreshConnectionNotification(if (coordinatorOwner?.policyFailed() == true) {
                        "VPN-подключение остановлено: ошибка применения настроек"
                    } else redundantNotificationContent(state))
                }
            },
            onDiagnosticEvent = { event ->
                AutomaticDiagnostics.onRedundantEvent(event, native.diagnosticMetrics())
            },
            onRecoveryReadiness = { ready ->
                coordinatorOwner?.let { owner ->
                    publishRedundantRecoveryReadiness(transaction.startOperationId, owner, ready)
                }
            },
            expectedStartOperationId = transaction.startOperationId,
            mutationFence = redundantMutationFence,
            onPrimaryReady = { deferTunReadiness || native.confirmTunReady() },
            startupNetworkUpdatePending = { coordinatorOwner?.let(::startupNetworkUpdatePending) == true },
            onRestartDataplaneStopped = ::markRedundantDataplaneStopped,
        )
        coordinatorOwner = coordinator
        if (!installActive) return coordinator to native
        val callbackIdentity = RedundantPhysicalNetworkCallbackIdentity(
            serviceGeneration = serviceGeneration,
            startOperationId = transaction.startOperationId,
            owner = coordinator,
        )
        restoreHandler.removeCallbacks(redundantHealthTick)
        val installed = installRedundantVpnOwnerSafely(
            mutationFence = redundantMutationFence,
            slot = redundantVpnOwnerSlot,
            owner = coordinator,
            startOperationId = transaction.startOperationId,
            routeBaseline = routeBaseline,
            closeOwner = ::closeOrRetainRedundantOwner,
        ) {
            AndroidSplitTunnel.replaceVpnRoutes(
                AndroidSplitTunnel.mergeExcludedRoutes(options.excludedRoutes, localRoutes),
                options.dnsServers,
                options.dns46DotRoutes,
            )
            setUnderlyingNetworks(
                physicalState.networks.toTypedArray().takeIf { it.isNotEmpty() },
            )
            redundantPhysicalNetworks?.stop()
            val monitor = PhysicalNetworks(applicationContext)
            try {
                monitor.start(initialState = physicalState) { state ->
                    applyRedundantPhysicalNetworks(
                        callbackIdentity,
                        currentOptions.get(),
                        coordinator,
                        state,
                    )
                }
                redundantPhysicalNetworks = monitor
            } catch (error: Throwable) {
                runCatching(monitor::stop)
                throw error
            }
        }
        if (!installed) {
            throw BackgroundConnectionException("redundant_start_cancelled")
        }
        restoreHandler.post(redundantHealthTick)
        return coordinator to native
    }

    private fun handleOwnedRedundantPolicy(intent: Intent) {
        val receiver = intent.resultReceiver()
        val operationId = intent.getStringExtra(EXTRA_CLIENT_OPERATION_ID)
            ?.takeIf { it.length in 1..128 } ?: run {
            receiver.sendError("invalid_tunnel_request"); return
        }
        val cancellation = ownedPolicyCancelled.begin(operationId) ?: run {
            ownedPolicyCancelled.reject(operationId)
            receiver.sendError("redundant_policy_preflight_rejected"); return
        }
        val installed = redundantVpnOwnerSlot.snapshot()
        val owner = installed?.owner as? RedundantConnectionCoordinator
        val admission = connectionIntentAdmission.snapshot()
        val deadline = intent.getLongExtra(EXTRA_POLICY_DEADLINE, 0)
        val replyOwner = runCatching {
            requireNotNull(receiver)
            OwnedPolicyReplyFence(requireNotNull(intent.getBundleExtra(EXTRA_POLICY_REPLY_OWNER)?.getBinder("owner")))
        }.getOrNull() ?: run {
            ownedPolicyCancelled.complete(cancellation)
            receiver.sendError("redundant_policy_preflight_rejected"); return
        }
        fun ownerCurrent(): Boolean = serviceCallbackGate.isOpen() && !serviceDestroyed &&
            serviceGeneration == VPN_PROCESS_SERVICE_GENERATION.get() &&
            connectionIntentAdmission.isCurrent(admission) && !redundantStartBlocked() &&
            !redundantStartOperation.hasPending() &&
            backgroundLogoutState() == BackgroundLogoutReadState.NONE &&
            owner != null && redundantVpnOwnerSlot.snapshot()?.owner === owner
        fun current(): Boolean = ownerCurrent() && replyOwner.isCurrent() &&
            !cancellation.isCancelled() && android.os.SystemClock.elapsedRealtime() < deadline
        val request = runCatching {
            require(intent.getIntExtra(EXTRA_API_VERSION, 0) == TUNNEL_API_VERSION)
            val connection = requireNotNull(intent.getBundleExtra(EXTRA_QUICK_CONNECTION)).toQuickConnection()
            require(!connection.allowAlternate)
            val scope = OwnedRedundantPolicyScope(requireNotNull(intent.getStringExtra(EXTRA_POLICY_SESSION_ID)),
                connection.leaseId, connection.layer, connection.ticConnectionMode,
                connection.routeMode, connection.egressMode, connection.allowAlternate)
            val options = normalizeAndroidTunnelOptions(Build.VERSION.SDK_INT,
                requireNotNull(intent.getBundleExtra(EXTRA_OPTIONS)).toTunnelOptions())
            scope to options
        }.getOrNull()
        if (request == null || !current() || !ownedPolicyInFlight.compareAndSet(false, true)) {
            replyOwner.close()
            ownedPolicyCancelled.complete(cancellation)
            receiver.sendError("redundant_policy_preflight_rejected"); return
        }
        if (!connectionIntentCoordinator.beginLocalRestart()) {
            replyOwner.close()
            ownedPolicyCancelled.complete(cancellation)
            ownedPolicyInFlight.set(false)
            receiver.sendError("tunnel_operation_in_progress"); return
        }
        try {
            redundantWork.execute {
                var completedOutcome: OwnedRedundantPolicyOutcome? = null
                try {
                    if (!current()) throw BackgroundConnectionException("redundant_policy_preflight_rejected")
                    var outcome = requireNotNull(owner).applyOwnedPolicy(request.first, request.second) { !current() }
                    completedOutcome = outcome
                    if (!current()) {
                        outcome = owner.failOwnedPolicy()
                    }
                    if (outcome == OwnedRedundantPolicyOutcome.FAILED && ownerCurrent()) {
                        redundantMutationFence.runSerializedIfActive(installed.startOperationId) {
                            if (!ownerCurrent()) false else QuickTunnelController.updateState(
                                applicationContext, SessionState.FAILED, desiredActive = null)
                        }
                        restoreHandler.post {
                            if (ownerCurrent()) refreshConnectionNotification(
                                "VPN-подключение остановлено: ошибка применения настроек")
                        }
                    }
                    receiver?.send(SERVICE_RESULT_OK, Bundle().apply {
                        putString(EXTRA_POLICY_OUTCOME, outcome.wireName)
                    })
                } catch (error: Throwable) {
                    if (completedOutcome != null && completedOutcome != OwnedRedundantPolicyOutcome.UNCHANGED) {
                        owner?.failOwnedPolicy()
                    }
                    runCatching {
                        receiver.sendError((error as? BackgroundConnectionException)?.code
                            ?: "redundant_policy_preflight_rejected")
                    }
                } finally {
                    replyOwner.close()
                    ownedPolicyCancelled.complete(cancellation)
                    ownedPolicyInFlight.set(false)
                    connectionIntentCoordinator.completeLocalRestart()
                    restoreHandler.post {
                        if (ownerCurrent() && owner?.isRunning() == true) {
                            val tx = owner.status()
                            if (tx != null) applyRedundantPhysicalNetworks(
                                RedundantPhysicalNetworkCallbackIdentity(serviceGeneration,
                                    tx.startOperationId, owner),
                                AndroidSplitTunnel.resolveOptions(Build.VERSION.SDK_INT,
                                    tx.template.options.toTunnelOptionsArgs(), tx.template.egressMode,
                                    privateDnsHostname = AndroidSplitTunnel.privateDnsHostname(applicationContext)),
                                owner, PhysicalNetworks(applicationContext).snapshotState())
                        }
                        dispatchRedundantPhysicalNetworkUpdate()
                    }
                }
            }
        } catch (_: Throwable) {
            replyOwner.close()
            ownedPolicyCancelled.complete(cancellation)
            ownedPolicyInFlight.set(false)
            connectionIntentCoordinator.completeLocalRestart()
            dispatchRedundantPhysicalNetworkUpdate()
            receiver.sendError("android_service_dispatch_unavailable")
        }
    }

    private fun handleRedundantTotalLoss(
        ownerServiceGeneration: Long,
        startOperationId: String,
        owner: RedundantConnectionCoordinator,
    ) {
        val command = DeferredRedundantTotalLoss(
            ownerServiceGeneration = ownerServiceGeneration,
            startOperationId = startOperationId,
            owner = owner,
        )
        val installed = redundantVpnOwnerSlot.snapshot()
        val recovery = recoveryStore.read()
        val disposition = redundantTotalLossCommandDisposition(
            ownerServiceGeneration = ownerServiceGeneration,
            currentServiceGeneration = VPN_PROCESS_SERVICE_GENERATION.get(),
            serviceDestroyed = serviceDestroyed,
            startOperationId = startOperationId,
            installedStartOperationId = installed?.startOperationId,
            installedOwnerMatches = installed?.owner === owner,
            stopPending = pendingRedundantStop != null,
            tombstoneUnreadable = redundantCancelTombstoneUnreadable,
            stopLookupPending = redundantStopLookupBarrier.hasPending(),
            logoutState = backgroundLogoutState(),
            recovery = recovery,
        )
        redundantTotalLossCommands.handle(
            command = command,
            disposition = disposition,
            barrierPendingAfterDefer = ::redundantStartBlocked,
            replayDeferred = ::resumeDurableWorkAfterRedundantBarrier,
            scheduleDeferredRetry = redundantTotalLossRetry::schedule,
            prepareRestartAndStop = { accepted ->
                val transaction = requireNotNull(
                    (recovery as RecoveryStoreResult.Success).value.redundantTransaction,
                )
                val prepared = recoveryStore.prepareRedundantTotalLoss(
                    expectedStartOperationId = accepted.startOperationId,
                    replay = redundantTotalLossRestartReplay(
                        transaction, UUID.randomUUID().toString(),
                    ),
                )
                val restartPrepared = (prepared as? RecoveryStoreResult.Success)
                    ?.value?.redundantTransaction?.retry?.totalLossRestartReplay != null
                TunnelLog.warning(
                    "redundant.session_stalled",
                    if (restartPrepared) "restart_prepared" else "restart_prepare_failed",
                )
                beginFailClosedRedundantStop(
                    startOperationId = accepted.startOperationId,
                    owner = accepted.owner,
                    allowRestart = restartPrepared,
                    restartingSession = transaction.takeIf { restartPrepared },
                )
            },
            failClosedStop = { accepted ->
                TunnelLog.warning("redundant.session_stalled", "recovery_unreadable")
                beginFailClosedRedundantStop(accepted.startOperationId, accepted.owner)
            },
        )
    }

    private fun applyRedundantPhysicalNetworks(
        identity: RedundantPhysicalNetworkCallbackIdentity,
        options: EffectiveAndroidTunnelOptions?,
        owner: RedundantConnectionCoordinator,
        state: PhysicalNetworkState,
    ) {
        if (owner.policyFailed() || !physicalNetworkOwnerCurrent(identity)) return
        killSwitchCause = "captive_portal".takeIf { state.captivePortal }
        restoreHandler.post { updateKillSwitchNotification() }
        // Preserve a loss even when its callback is replaced by an online update.
        if (!state.available) physicalNetworkRebindGeneration.incrementAndGet()
        val update = RedundantPhysicalNetworkUpdate(
            identity, options, owner, state, physicalNetworkRebindGeneration.get(),
        )
        // A tick already queued on the VPN worker must not accept old-network proof.
        unappliedPhysicalNetworkUpdate.set(update)
        pendingPhysicalNetworkUpdate = update
        dispatchRedundantPhysicalNetworkUpdate()
    }

    private fun physicalNetworkOwnerCurrent(identity: RedundantPhysicalNetworkCallbackIdentity): Boolean =
        !serviceDestroyed && serviceCallbackGate.isOpen() &&
            identity.matchesOwner(currentRedundantPhysicalNetworkCallbackState())

    internal fun startupNetworkUpdatePending(owner: RedundantConnectionCoordinator): Boolean {
        if (unappliedPhysicalNetworkUpdate.get()?.owner === owner) return true
        val installed = redundantVpnOwnerSlot.snapshot()?.takeIf { it.owner === owner } ?: return false
        return redundantWork.networkUpdatePending(installed.startOperationId)
    }

    private fun dispatchRedundantPhysicalNetworkUpdate() {
        if (physicalNetworkUpdateRunning || ownedPolicyInFlight.get() || redundantStartBlocked()) return
        val update = pendingPhysicalNetworkUpdate ?: return
        pendingPhysicalNetworkUpdate = null
        if (!physicalNetworkOwnerCurrent(update.identity) || update.owner.policyFailed()) {
            unappliedPhysicalNetworkUpdate.compareAndSet(update, null)
            return
        }

        physicalNetworkUpdateRunning = true
        runCatching {
            redundantWork.execute {
                var result = PhysicalNetworkUpdateResult.HANDLED
                try {
                    result = reconcileRedundantPhysicalNetworks(update)
                } finally {
                    if (result == PhysicalNetworkUpdateResult.HANDLED || update.rebindProgress.availabilityApplied) {
                        unappliedPhysicalNetworkUpdate.compareAndSet(update, null)
                    }
                    restoreHandler.post {
                        physicalNetworkUpdateRunning = false
                        if (result != PhysicalNetworkUpdateResult.HANDLED && pendingPhysicalNetworkUpdate == null &&
                            physicalNetworkOwnerCurrent(update.identity)
                        ) {
                            pendingPhysicalNetworkUpdate = update
                            if (result == PhysicalNetworkUpdateResult.RETRY_LATER) {
                                redundantTotalLossRetry.schedule()
                                return@post
                            }
                        }
                        dispatchRedundantPhysicalNetworkUpdate()
                    }
                }
            }
        }.onFailure {
            physicalNetworkUpdateRunning = false
            unappliedPhysicalNetworkUpdate.compareAndSet(update, null)
            TunnelLog.warning("redundant.network_change_failed", error = it)
        }
    }

    private fun reconcileRedundantPhysicalNetworks(update: RedundantPhysicalNetworkUpdate): PhysicalNetworkUpdateResult {
        val (identity, options, owner, state) = update
        if (!physicalNetworkOwnerCurrent(identity) || owner.policyFailed()) return PhysicalNetworkUpdateResult.HANDLED
        val rebindGeneration = physicalNetworkRebindGeneration.get()
        if (update.rebindGeneration != rebindGeneration) {
            update.rebindGeneration = rebindGeneration
            update.rebindFingerprint = null
            update.rebindProgress = RedundantNetworkRebindProgress()
        }

        fun shouldDefer(current: RedundantPhysicalNetworkCallbackState): Boolean =
            identity.matchesOwner(current) && !current.pendingStop &&
                (ownedPolicyInFlight.get() || !identity.isCurrent(current))

        var result = PhysicalNetworkUpdateResult.HANDLED
        fun updateAllowed(current: RedundantPhysicalNetworkCallbackState): Boolean {
            if (shouldDefer(current)) result = PhysicalNetworkUpdateResult.WAIT_FOR_BARRIER
            return result == PhysicalNetworkUpdateResult.HANDLED && identity.isCurrent(current) &&
                serviceCallbackGate.isOpen() && !serviceDestroyed
        }
        fun deferUpdate() {
            if (updateAllowed(currentRedundantPhysicalNetworkCallbackState())) {
                result = PhysicalNetworkUpdateResult.RETRY_LATER
            }
        }
        fun pauseProbesForNetworkLoss() {
            val progress = update.rebindProgress
            if (!progress.availabilityApplied) {
                progress.availabilityApplied = owner.onPhysicalNetworkUnavailable(identity.startOperationId) {
                    updateAllowed(currentRedundantPhysicalNetworkCallbackState())
                }
            }
        }
        val physicalNetworks = PhysicalNetworks(applicationContext)
        val latest = runCatching(physicalNetworks::snapshotState).getOrElse {
            // A new offline callback can pause probes even if resampling fails.
            if (!state.available && update.rebindFingerprint == null) {
                pauseProbesForNetworkLoss()
                if (update.rebindProgress.availabilityApplied) update.rebindFingerprint = state.fingerprint
            }
            deferUpdate()
            return result
        }
        var refresh = false
        var canApply = false
        val prepared = identity.applyIfCurrent(redundantMutationFence, {
            currentRedundantPhysicalNetworkCallbackState().also { canApply = updateAllowed(it) }
        }) {
            if (!canApply) return@applyIfCurrent
            val installed = redundantVpnOwnerSlot.snapshot()
            val effectiveOptions = installed?.effectiveOptions ?: options
            refresh = effectiveOptions != null &&
                redundantLocalRouteRefreshRequired(installed?.routeBaseline, effectiveOptions, latest.localRoutes)
            applyUnderlyingNetworksToVpn(latest.networks)
        }
        if (!prepared || !canApply) return result
        if (update.rebindFingerprint != latest.fingerprint) {
            val resampled = resampledPhysicalNetworkUpdate
            update.rebindProgress = if (
                state.fingerprint == latest.fingerprint && resampled != null &&
                resampled.identity == identity && resampled.rebindFingerprint == latest.fingerprint &&
                resampled.rebindGeneration == update.rebindGeneration
            ) {
                resampled.rebindProgress
            } else {
                RedundantNetworkRebindProgress()
            }
            update.rebindFingerprint = latest.fingerprint
        }
        resampledPhysicalNetworkUpdate = update.takeIf { state.fingerprint != latest.fingerprint }
        val networkProgress = update.rebindProgress
        // An offline event can only pause the current owner's network probes.
        // Publish it before route work can be deferred by either store.
        if (!latest.available) pauseProbesForNetworkLoss()
        if (!latest.available && state.available) {
            // The monitor may still remember the online fingerprint and suppress its return.
            deferUpdate()
            return result
        }
        if (!refresh) {
            if (!latest.available || networkProgress.tunRebuilt) return result
            val rebound = owner.onUnderlyingNetworkChanged(
                available = true, progress = networkProgress, onRebindDeferred = ::deferUpdate,
            ) { readable ->
                if (!readable) deferUpdate()
                readable && updateAllowed(currentRedundantPhysicalNetworkCallbackState())
            }
            if (!rebound && result == PhysicalNetworkUpdateResult.HANDLED) {
                TunnelLog.warning("redundant.network_change_failed")
            }
            return result
        }

        fun replacementAllowed(): Boolean {
            if (!updateAllowed(currentRedundantPhysicalNetworkCallbackState())) return false
            return when (backgroundLogoutState()) {
                BackgroundLogoutReadState.NONE -> true
                BackgroundLogoutReadState.PENDING -> false
                BackgroundLogoutReadState.UNREADABLE -> {
                    deferUpdate()
                    false
                }
            }
        }
        if (!replacementAllowed()) return result
        val refreshed = runCatching {
            owner.refreshLocalRoutes(
                latest.available,
                networkProgress = networkProgress,
                onDeferred = ::deferUpdate,
                shouldCancel = { !replacementAllowed() },
            )
        }.getOrDefault(false)
        if (refreshed) {
            val installed = redundantVpnOwnerSlot.snapshot()
            if (resampledPhysicalNetworkUpdate === update && installed?.owner === owner &&
                installed.tunNetworkFingerprint == latest.fingerprint &&
                runCatching(physicalNetworks::snapshotState).getOrNull()?.fingerprint == latest.fingerprint
            ) {
                networkProgress.tunRebuilt = true
            }
            runCatching { TunnelLog.info("redundant.local_routes_refreshed") }
            return PhysicalNetworkUpdateResult.HANDLED
        }
        if (result != PhysicalNetworkUpdateResult.HANDLED && !owner.policyFailed()) return result

        restoreHandler.post {
            if (!physicalNetworkOwnerCurrent(identity)) return@post
            if (!owner.policyFailed()) {
                val current = currentRedundantPhysicalNetworkCallbackState()
                if (shouldDefer(current)) {
                    if (pendingPhysicalNetworkUpdate == null) pendingPhysicalNetworkUpdate = update
                    dispatchRedundantPhysicalNetworkUpdate()
                    return@post
                }
                if (!identity.isCurrent(current)) return@post
                val installed = redundantVpnOwnerSlot.snapshot()
                val effectiveOptions = installed?.effectiveOptions ?: options ?: return@post
                val routes = runCatching(physicalNetworks::snapshotState).getOrDefault(latest).localRoutes
                if (!redundantLocalRouteRefreshRequired(
                        installed?.routeBaseline, effectiveOptions, routes,
                    )
                ) return@post
            }
            // A closed dataplane must reach recovery even during a Stop lookup.
            runCatching { TunnelLog.warning("redundant.local_routes_refresh_failed", "restart_required") }
            handleRedundantTotalLoss(identity.serviceGeneration, identity.startOperationId, owner)
        }
        return PhysicalNetworkUpdateResult.HANDLED
    }

    private fun applyPluginPhysicalNetworks(
        networks: List<Network>,
        initialProbeIdentity: String? = null,
    ) {
        legacyTunOwner?.let(tunRetention::unavailable)
        runCatching { PhysicalNetworks(applicationContext).snapshotState() }.getOrNull()?.let { physical ->
            killSwitchCause = "captive_portal".takeIf { physical.captivePortal }
        }
        restoreHandler.post { updateKillSwitchNotification() }
        val installed = redundantVpnOwnerSlot.snapshot()
        val installedStartOperationId = installed?.startOperationId
        val applyOnWorker = installed?.owner is RedundantConnectionCoordinator
        val apply = {
            val blocked = redundantStartBlocked()
            if (redundantVpnOwnerSlot.snapshot()?.startOperationId != installedStartOperationId ||
                (blocked && !applyOnWorker)
            ) {
                false
            } else {
                if (!applyOnWorker) applyUnderlyingNetworksToVpn(networks, initialProbeIdentity)
                redundantWork.network(networks.isNotEmpty(), installedStartOperationId) { latestAvailable ->
                    val recovery = recoveryStore.read()
                    if (blocked || redundantStartBlocked() || recovery is RecoveryStoreResult.Failure) {
                        deferPluginPhysicalNetworkUpdate(installedStartOperationId, networks)
                    } else if (!shouldEnterLegacyVpnRecovery(recovery)) {
                        val transaction = activeRedundantTransactionForCurrentWork(
                            recovery = recovery,
                            expectedStartOperationId = installedStartOperationId,
                        )
                        val owner = transaction?.let { redundantOwnerForOperation(it.startOperationId) }
                        if (applyOnWorker && owner != null) {
                            val applied = redundantMutationFence.runSerializedIfActive(installedStartOperationId) {
                                if (redundantStartBlocked() || redundantVpnOwnerSlot.snapshot()?.owner !== owner) {
                                    false
                                } else {
                                    applyUnderlyingNetworksToVpn(networks)
                                    true
                                }
                            }
                            if (!applied) {
                                deferPluginPhysicalNetworkUpdate(installedStartOperationId, networks)
                                return@network
                            }
                        }
                        val changed = owner?.onUnderlyingNetworkChanged(latestAvailable) == true
                        if (transaction != null) {
                            if (!latestAvailable || !changed) physicalNetworkRebindGeneration.incrementAndGet()
                            if (!changed) TunnelLog.warning("redundant.network_change_failed")
                        }
                    } else {
                        restoreHandler.post {
                            if (QuickTunnelController.desiredActive(applicationContext)) {
                                runCatching {
                                    AutomaticDiagnostics.onConnectionIntentNetworkWakeup()
                                }
                                scheduleConnectionIntentAttempt(wake = true)
                            }
                        }
                    }
                }
                true
            }
        }
        redundantMutationFence.runSerializedIfActive(installedStartOperationId, apply)
    }

    private fun applyUnderlyingNetworksToVpn(networks: List<Network>, initialProbeIdentity: String? = null) {
        candidateProbeCache.invalidateNetwork(initialProbeIdentity)
        // Android's VPN metadata update can fail independently of the socket rebind.
        runCatching { setUnderlyingNetworks(networks.toTypedArray().takeIf { it.isNotEmpty() }) }
            .onFailure { runCatching { TunnelLog.warning("vpn.underlying_networks_update_failed", error = it) } }
    }

    private fun deferPluginPhysicalNetworkUpdate(startOperationId: String?, networks: List<Network>) {
        val installed = redundantVpnOwnerSlot.snapshot()?.takeIf { it.startOperationId == startOperationId }
            ?: return
        val owner = installed.owner as? RedundantConnectionCoordinator ?: return
        val identity = RedundantPhysicalNetworkCallbackIdentity(serviceGeneration, installed.startOperationId, owner)
        // Invalidate the old probes before letting the worker run another health tick.
        val paused = owner.onPhysicalNetworkUnavailable(installed.startOperationId) { physicalNetworkOwnerCurrent(identity) }
        restoreHandler.post {
            if (!physicalNetworkOwnerCurrent(identity)) return@post
            val state = runCatching { PhysicalNetworks(applicationContext).snapshotState() }.getOrElse {
                PhysicalNetworkState(emptyList(), networks, validated = false, fingerprint = "")
            }
            // Progress from before this pause cannot resume the owner, even on the same network.
            if (paused && state.available) physicalNetworkRebindGeneration.incrementAndGet()
            applyRedundantPhysicalNetworks(identity, installed.effectiveOptions, owner, state)
        }
    }

    private fun ensureRedundantCoordinator(
        transaction: AndroidRedundantTransaction,
    ): RedundantVpnProcessOwner {
        val installed = redundantVpnOwnerSlot.snapshot()
        installed?.takeIf { it.startOperationId == transaction.startOperationId }
            ?.owner?.let { return it }
        return createRedundantCoordinator(
            transaction,
            probeSourceIpv4 = "",
            physicalState = PhysicalNetworks(applicationContext).snapshotState(),
        ).first
    }

    private fun createRedundantCleanupCoordinator(
        transaction: AndroidRedundantTransaction,
    ): RedundantVpnProcessOwner = createRedundantCoordinator(
        transaction = transaction,
        probeSourceIpv4 = "",
        physicalState = PhysicalNetworks(applicationContext).snapshotState(),
        installActive = false,
    ).first

    // Stop can commit the user intent before writing its local cleanup marker.
    // Resume only cleanup for that operation, including after a process death.
    private fun resumeInterruptedRedundantStop(envelope: AndroidRecoveryEnvelope): Boolean {
        val old = envelope.redundantTransaction ?: return false
        if (envelope.intent.desiredActive) return false
        if (pendingRedundantStop == null || pendingRedundantStop?.allowRestart == true) {
            beginFailClosedRedundantStop(
                old.startOperationId, redundantOwnerForOperation(old.startOperationId),
                retainActivePeer = true, savedStopOperationId = old.stopOperationId,
            )
        } else {
            schedulePendingRedundantStopRetry()
        }
        return true
    }

    private fun resumeStoppedCleanup(envelope: AndroidRecoveryEnvelope): Boolean {
        if (resumeInterruptedRedundantStop(envelope)) return true
        if (!hasDurableConnectionIntentWork(envelope)) return false
        scheduleConnectionIntentAttempt()
        return true
    }

    private fun dispatchRedundantResume(
        recovery: RecoveryStoreResult<AndroidRecoveryEnvelope>,
    ): Boolean {
        val envelope = (recovery as? RecoveryStoreResult.Success)?.value ?: return false
        val durableTransaction = envelope.redundantTransaction ?: return false
        if (resumeInterruptedRedundantStop(envelope)) return true
        if (durableTransaction.retry.totalLossRestartReplay != null) {
            val replayServiceGeneration = serviceGeneration
            restoreHandler.post {
                if (serviceDestroyed ||
                    replayServiceGeneration != VPN_PROCESS_SERVICE_GENERATION.get() ||
                    pendingRedundantStop != null
                ) {
                    return@post
                }
                val recoveryNow = recoveryStore.read()
                if (recoveryNow is RecoveryStoreResult.Failure) {
                    scheduleUnreadableRecoveryRetry()
                    return@post
                }
                val current = (recoveryNow as RecoveryStoreResult.Success).value.redundantTransaction?.takeIf {
                        it.startOperationId == durableTransaction.startOperationId &&
                            it.retry.totalLossRestartReplay != null
                    } ?: return@post
                beginFailClosedRedundantStop(
                    startOperationId = current.startOperationId,
                    owner = redundantOwnerForOperation(current.startOperationId),
                    allowRestart = true,
                )
            }
            return true
        }
        val transaction = activeRedundantTransactionForCurrentWork(
            recovery = recovery,
            expectedStartOperationId = durableTransaction.startOperationId,
        )
        if (transaction == null) {
            schedulePendingRedundantStopRetry()
            return true
        }
        redundantWork.resume {
            val recoveryNow = recoveryStore.read()
            if (recoveryNow is RecoveryStoreResult.Failure) {
                restoreHandler.post { scheduleUnreadableRecoveryRetry() }
                return@resume
            }
            val current = activeRedundantTransactionForCurrentWork(recoveryNow, transaction.startOperationId)
                ?: return@resume
            runCatching { ensureRedundantCoordinator(current).resume() }
                .onSuccess { resumed ->
                    if (resumed) restoreHandler.post { unreadableRecoveryRetryAttempt = 0 }
                }
                .onFailure {
                    TunnelLog.warning("redundant.resume_failed")
                    restoreHandler.post { scheduleUnreadableRecoveryRetry() }
                }
        }
        return true
    }

    private fun publishRedundantRecoveryReadiness(
        operationId: String,
        owner: RedundantVpnProcessOwner,
        ready: Boolean,
    ) {
        restoreHandler.post {
            if (redundantOwnerForOperation(operationId) !== owner) return@post
            deferredRedundantReadiness = DeferredRedundantReadiness(operationId, owner, ready)
            flushRedundantRecoveryReadiness()
        }
    }

    private fun flushRedundantRecoveryReadiness() {
        val (operationId, owner, ready) = deferredRedundantReadiness ?: return
        if (!serviceCallbackGate.isOpen() || serviceDestroyed || redundantOwnerForOperation(operationId) !== owner) {
            deferredRedundantReadiness = null
            return
        }
        if (redundantStartBlocked()) return
        val recovery = recoveryStore.read()
        if (recovery is RecoveryStoreResult.Failure) {
            if (!ready && !owner.isRunning()) {
                deferredRedundantReadiness = null
                beginFailClosedRedundantStop(operationId, owner)
            }
            return
        }
        deferredRedundantReadiness = null
        val transaction = (recovery as RecoveryStoreResult.Success).value.redundantTransaction ?: return
        if (transaction.startOperationId != operationId || !transaction.desiredActive ||
            transaction.retry.stopState != RedundantStopState.NONE
        ) return
        if (ready && owner.isRunning()) {
            QuickTunnelController.updateState(applicationContext, SessionState.RUNNING,
                desiredActive = null, changed = true)
            runCatching {
                AutomaticDiagnostics.onTunnelStarted(
                    applicationContext,
                    transaction.localActiveLeaseId,
                    "amneziawg_3",
                    ownerSessionId = transaction.sessionId,
                    deviceId = transaction.template.deviceId,
                )
            }.onFailure { TunnelLog.warning("diagnostics.session_start_failed") }
        } else if (!ready && !owner.isRunning()) {
            // A failed first handshake must not leave a tile stuck at STARTING.
            beginFailClosedRedundantStop(operationId, owner)
        }
    }

    private fun finishRedundantStart(operationId: String) {
        if (pendingRedundantStop?.startOperationId != operationId) {
            redundantStartOperation.finish(operationId)
        }
    }

    private fun beginFailClosedRedundantStop(
        startOperationId: String,
        owner: RedundantVpnProcessOwner?,
        allowRestart: Boolean = false,
        retainActivePeer: Boolean = false,
        restartingSession: AndroidRedundantTransaction? = null,
        savedStopOperationId: String? = null,
        startFailureReply: (() -> Unit)? = null,
    ): Boolean {
        val existing = pendingRedundantStop
        if (existing != null && existing.startOperationId != startOperationId) {
            TunnelLog.warning("redundant.cancel_tombstone_busy")
            schedulePendingRedundantStopRetry()
            return false
        }
        redundantMutationFence.cancel(startOperationId)
        val pending = existing?.copy(
            owner = existing.owner ?: owner,
            localClosed = if (existing.owner == null && owner != null) {
                false
            } else {
                existing.localClosed
            },
            allowRestart = existing.allowRestart && allowRestart,
            startFailureReply = existing.startFailureReply ?: startFailureReply,
        ) ?: PendingRedundantStop(
                startOperationId = startOperationId,
                tombstone = null,
                owner = owner,
                serviceGeneration = serviceGeneration,
                localClosed = owner == null,
                allowRestart = allowRestart,
                startFailureReply = startFailureReply,
        )
        pendingRedundantStop = pending
        invalidateConnectionIntentStarts()
        QuickTunnelController.updateState(
            applicationContext,
            SessionState.STOPPING,
            desiredActive = null,
            changed = true,
        )
        val tombstone = when (val result = redundantCancelTombstones.persist(
            startOperationId,
            pending.allowRestart,
            savedStopOperationId,
        )) {
            is RecoveryStoreResult.Success -> result.value
            is RecoveryStoreResult.Failure -> {
                TunnelLog.warning("redundant.cancel_tombstone_save_failed", result.code)
                null
            }
        }
        val effectiveTombstone = tombstone ?: pending.tombstone
        val durablePending = pending.copy(
            tombstone = effectiveTombstone,
            allowRestart = pending.allowRestart &&
                (effectiveTombstone?.allowRestart ?: true),
        )
        pendingRedundantStop = durablePending
        if (durablePending.tombstone != null) redundantCancelTombstoneUnreadable = false
        val durableStopFence = if (durablePending.allowRestart) {
            true
        } else {
            val stopOperationId = durablePending.tombstone?.stopOperationId
                ?: UUID.randomUUID().toString()
            when (val result = recoveryStore.cancelRedundantIntentAndDeferStop(
                stopOperationId = stopOperationId,
                expectedStartOperationId = startOperationId,
                retainActivePeer = retainActivePeer,
            )) {
                is RecoveryStoreResult.Success -> {
                    VpnTaskRemovalLiveness.cancel(applicationContext)
                    true
                }
                is RecoveryStoreResult.Failure -> {
                    TunnelLog.warning("redundant.stop_fence_failed", result.code)
                    false
                }
            }
        }
        if (!durablePending.allowRestart && (durableStopFence || effectiveTombstone?.allowRestart == false)) {
            publishRedundantStartFailureAfterStop(durablePending)
        }
        if (owner == null && durablePending.tombstone != null) {
            redundantStartOperation.completeCancelled(startOperationId)
        }
        idleStopDebouncer.cancel()
        if (owner == null || existing?.owner != null) {
            if (durablePending.localClosed && durableStopFence) {
                QuickTunnelController.updateState(applicationContext, SessionState.STOPPED,
                    desiredActive = null, changed = true)
                completeRedundantStopWaiters(startOperationId,
                    RedundantRevokeResult(fenced = true, stopped = true))
                retryPendingRedundantStop()
            } else {
                schedulePendingRedundantStopRetry()
            }
            return durablePending.tombstone != null && durableStopFence
        }
        if (durableStopFence && existing == null) {
            // Use the existing independent I/O executor, not the native cleanup
            // queue. Failure is harmless: the durable control request follows.
            runCatching { credentialExecutor.execute { owner.notifyStop() } }
        }
        dispatchRedundantWork(
            dispatcher = VPN_PROCESS_CLEANUP_WORK,
            fallbackDispatcher = redundantWork,
            onRejected = ::schedulePendingRedundantStopRetry,
            action = {
                val locallyStopped = runCatching(owner::closeDataplaneForStop).getOrDefault(false)
                if (!locallyStopped) {
                    TunnelLog.warning("redundant.local_stop_failed")
                } else if (restartingSession != null &&
                    pendingRedundantStop?.startOperationId == startOperationId
                ) {
                    runCatching { markRedundantDataplaneStopped(restartingSession) }
                        .onFailure { TunnelLog.warning("diagnostics.lifecycle_failed", error = it) }
                }
                restoreHandler.post {
                    if (locallyStopped &&
                        pendingRedundantStop?.startOperationId == startOperationId &&
                        serviceGeneration == VPN_PROCESS_SERVICE_GENERATION.get() &&
                        !serviceDestroyed &&
                        pendingRedundantStop?.tombstone != null
                    ) {
                        pendingRedundantStop = pendingRedundantStop?.copy(localClosed = true)
                        redundantStartOperation.completeCancelled(startOperationId)
                        QuickTunnelController.updateState(applicationContext, SessionState.STOPPED,
                            desiredActive = null, changed = true)
                        refreshConnectionNotification("VPN выключен; завершаем подключение")
                        completeRedundantStopWaiters(startOperationId,
                            RedundantRevokeResult(fenced = durableStopFence, stopped = true))
                    }
                    // The first control request is immediate, retries are 10s apart.
                    retryPendingRedundantStop()
                }
            },
        )
        return durablePending.tombstone != null && durableStopFence
    }

    private fun schedulePendingRedundantStopRetry() {
        redundantStopRetry.schedule()
    }

    private fun publishRedundantStartFailureAfterStop(pending: PendingRedundantStop) {
        val reply = pending.startFailureReply ?: return
        pendingRedundantStop = pending.copy(startFailureReply = null)
        redundantStartOperation.completeFailure(pending.startOperationId, reply)
    }

    private fun retryPendingRedundantStop() {
        val pending = pendingRedundantStop
        if (pending == null) {
            val lookupServiceGeneration = serviceGeneration
            executeRedundantCleanup(coalescingGate = redundantStopRetryQueued) {
                val restored = redundantCancelTombstones.read()
                restoreHandler.post {
                    handleRedundantTombstoneRead(
                        restored = restored,
                        ownerServiceGeneration = lookupServiceGeneration,
                        currentServiceGeneration = VPN_PROCESS_SERVICE_GENERATION.get(),
                        serviceDestroyed = serviceDestroyed,
                        install = { tombstone ->
                            redundantCancelTombstoneUnreadable = false
                            pendingRedundantStop = PendingRedundantStop(
                                startOperationId = tombstone.startOperationId,
                                tombstone = tombstone,
                                owner = null,
                                serviceGeneration = serviceGeneration,
                                localClosed = true,
                                allowRestart = tombstone.allowRestart,
                            )
                            schedulePendingRedundantStopRetry()
                        },
                        retry = ::schedulePendingRedundantStopRetry,
                        resumeDurableWork = {
                            redundantCancelTombstoneUnreadable = false
                            resumeDurableWorkAfterRedundantBarrier()
                        },
                        completeAfterDestroy = {
                            redundantCancelTombstoneUnreadable = false
                            scheduleIdleProcessRecycle(null)
                        },
                    )
                }
            }
            return
        }
        val requestedAt = System.nanoTime()
        TunnelLog.info("redundant.stop_cleanup_requested", mapOf(
            "start_operation_id" to pending.startOperationId,
        ))
        executeRedundantCleanup(coalescingGate = redundantStopRetryQueued) {
            val cleanupStartedAt = System.nanoTime()
            TunnelLog.info("redundant.stop_cleanup_started", mapOf(
                "start_operation_id" to pending.startOperationId,
                "thread_id" to Process.myTid(),
                "queue_ms" to TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - requestedAt),
            ))
            val tombstone = pending.tombstone ?: when (
                val persisted = redundantCancelTombstones.persist(
                    pending.startOperationId,
                    pending.allowRestart,
                    (recoveryStore.read() as? RecoveryStoreResult.Success)?.value?.redundantTransaction
                        ?.takeIf { it.startOperationId == pending.startOperationId }?.stopOperationId,
                )
            ) {
                is RecoveryStoreResult.Success -> persisted.value
                is RecoveryStoreResult.Failure -> {
                    restoreHandler.post { schedulePendingRedundantStopRetry() }
                    return@executeRedundantCleanup
                }
            }
            if (pending.startFailureReply != null && !tombstone.allowRestart) {
                // The restart barrier is durable now; a panel Stop may take much longer.
                restoreHandler.post {
                    val current = pendingRedundantStop?.takeIf {
                        it.startOperationId == pending.startOperationId &&
                            it.serviceGeneration == pending.serviceGeneration
                    } ?: return@post
                    publishRedundantStartFailureAfterStop(current.copy(tombstone = tombstone))
                }
            }
            val recovery = recoveryStore.read()
            val transaction = (recovery as? RecoveryStoreResult.Success)
                ?.value?.redundantTransaction
            val result = when {
                recovery is RecoveryStoreResult.Failure -> {
                    RedundantRevokeResult(fenced = false, stopped = false)
                }
                transaction == null -> {
                    val envelope = (recovery as RecoveryStoreResult.Success).value
                    val promotedForThisStop = envelope.intent.retry
                        .redundantTotalLossSourceStartOperationId == pending.startOperationId
                    if (!pending.allowRestart && promotedForThisStop) {
                        val cancelled = recoveryStore.cancelRedundantIntentAndDeferStop(
                            stopOperationId = tombstone.stopOperationId,
                            expectedStartOperationId = pending.startOperationId,
                        ) is RecoveryStoreResult.Success
                        RedundantRevokeResult(fenced = cancelled, stopped = cancelled)
                    } else {
                        val terminalForBarrier = if (pending.allowRestart) {
                            promotedForThisStop || !envelope.intent.desiredActive
                        } else {
                            !envelope.intent.desiredActive && envelope.leaseTransaction == null
                        }
                        RedundantRevokeResult(
                            fenced = terminalForBarrier,
                            stopped = terminalForBarrier,
                        )
                    }
                }
                transaction.startOperationId != pending.startOperationId -> {
                    runCatching { pending.owner?.closeLocal() }
                    RedundantRevokeResult(fenced = true, stopped = true)
                }
                else -> {
                    val ownerCloseStartedAt = System.nanoTime()
                    TunnelLog.info("redundant.stop_cleanup_owner_close_begin", mapOf(
                        "operation_id" to tombstone.stopOperationId,
                    ))
                    runRedundantStopCleanupAttempt(
                        transaction = transaction,
                        owner = pending.owner
                            ?: redundantOwnerForOperation(pending.startOperationId),
                        createCleanupOwner = ::createRedundantCleanupCoordinator,
                        deferStop = {
                            TunnelLog.info("redundant.stop_cleanup_owner_close_returned", mapOf(
                                "operation_id" to tombstone.stopOperationId,
                                "elapsed_ms" to TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - ownerCloseStartedAt),
                            ))
                            val fenceStartedAt = System.nanoTime()
                            val restartStillAllowed = pendingRedundantStop?.takeIf {
                                it.startOperationId == pending.startOperationId &&
                                    it.serviceGeneration == pending.serviceGeneration
                            }?.allowRestart == true
                            val durableRestartAllowed =
                                (redundantCancelTombstones.read() as? RecoveryStoreResult.Success)
                                    ?.value?.takeIf {
                                        it.startOperationId == tombstone.startOperationId &&
                                            it.stopOperationId == tombstone.stopOperationId
                                    }?.allowRestart == true
                            val restartPrepared = restartStillAllowed &&
                                durableRestartAllowed &&
                                transaction.retry.totalLossRestartReplay != null
                            val fenced = if (restartPrepared) {
                                recoveryStore.deferRedundantStop(
                                    stopOperationId = tombstone.stopOperationId,
                                    expectedStartOperationId = pending.startOperationId,
                                )
                            } else {
                                recoveryStore.cancelRedundantIntentAndDeferStop(
                                    stopOperationId = tombstone.stopOperationId,
                                    expectedStartOperationId = pending.startOperationId,
                                )
                            }
                            (fenced is RecoveryStoreResult.Success).also { success ->
                                TunnelLog.info("redundant.stop_cleanup_fenced", mapOf(
                                    "operation_id" to tombstone.stopOperationId,
                                    "success" to success,
                                    "elapsed_ms" to TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - fenceStartedAt),
                                ))
                            }
                        },
                        closeTemporaryOwner = ::closeOrRetainRedundantOwner,
                    )
                }
            }
            TunnelLog.info("redundant.stop_cleanup_returned", mapOf(
                "operation_id" to tombstone.stopOperationId,
                "fenced" to result.fenced,
                "stopped" to result.stopped,
                "elapsed_ms" to TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - cleanupStartedAt),
            ))
            val attempt = PendingRedundantStopAttempt(
                pending = pending,
                tombstone = tombstone,
                result = result,
            )
            restoreHandler.post { completePendingRedundantStopAttempt(attempt) }
        }
    }

    private fun completePendingRedundantStopAttempt(attempt: PendingRedundantStopAttempt) {
        val current = pendingRedundantStop ?: return
        if (current.startOperationId != attempt.pending.startOperationId ||
            current.serviceGeneration != attempt.pending.serviceGeneration
        ) {
            return
        }
        val durablePending = current.copy(tombstone = attempt.tombstone)
        pendingRedundantStop = durablePending
        if (!durablePending.allowRestart && (attempt.result.fenced || !attempt.tombstone.allowRestart)) {
            publishRedundantStartFailureAfterStop(durablePending)
        }
        if (shouldCompleteRedundantCancellation(
                tombstonePersisted = true,
                localClosed = current.localClosed,
                cleanupStopped = attempt.result.stopped,
            )
        ) {
            redundantStartOperation.completeCancelled(current.startOperationId)
        }
        if (!attempt.result.fenced || !attempt.result.stopped) {
            completeRedundantStopWaiters(current.startOperationId, attempt.result)
            completeFrameworkRevokeAfterCleanupAttempt()
            schedulePendingRedundantStopRetry()
            return
        }
        val recoveryAfterCleanup = recoveryStore.read()
        val completionDisposition = redundantStopCompletionDisposition(
            ownerServiceGeneration = current.serviceGeneration,
            currentServiceGeneration = VPN_PROCESS_SERVICE_GENERATION.get(),
            recovery = recoveryAfterCleanup,
        )
        if (completionDisposition == RedundantStopCompletionDisposition.RETRY) {
            schedulePendingRedundantStopRetry()
            return
        }
        val cleared = redundantCancelTombstones.clear(attempt.tombstone)
        val durableAfterClear = if (cleared) {
            RecoveryStoreResult.Success(null)
        } else {
            redundantCancelTombstones.read()
        }
        when (redundantTombstoneClearDisposition(
            cleared = cleared,
            durable = durableAfterClear,
            ownerServiceGeneration = current.serviceGeneration,
            currentServiceGeneration = VPN_PROCESS_SERVICE_GENERATION.get(),
            expected = attempt.tombstone,
        )) {
            RedundantTombstoneClearDisposition.RETRY -> {
                schedulePendingRedundantStopRetry()
                return
            }
            RedundantTombstoneClearDisposition.REPLAY_SUPERSEDING -> {
                val replacement = requireNotNull(
                    (durableAfterClear as RecoveryStoreResult.Success).value,
                )
                val replacementOwner = redundantOwnerForOperation(
                    replacement.startOperationId,
                )
                redundantStartOperation.finish(current.startOperationId)
                pendingRedundantStop = PendingRedundantStop(
                    startOperationId = replacement.startOperationId,
                    tombstone = replacement,
                    owner = replacementOwner,
                    serviceGeneration = serviceGeneration,
                    localClosed = replacementOwner == null,
                    allowRestart = replacement.allowRestart,
                )
                completeRedundantStopWaiters(current.startOperationId, attempt.result)
                completeFrameworkRevokeAfterCleanupAttempt()
                schedulePendingRedundantStopRetry()
                return
            }
            RedundantTombstoneClearDisposition.STALE -> {
                pendingRedundantStop = null
                redundantStartOperation.finish(current.startOperationId)
                detachCompletedRedundantOwner(current)
                completeRedundantStopWaiters(current.startOperationId, attempt.result)
                completeFrameworkRevokeAfterCleanupAttempt()
                completeRedundantStopServiceLifecycle(current.serviceGeneration)
                return
            }
            RedundantTombstoneClearDisposition.CONFIRMED -> Unit
        }
        pendingRedundantStop = null
        redundantStartOperation.finish(current.startOperationId)
        if (completionDisposition == RedundantStopCompletionDisposition.PUBLISH_STOPPED) {
            runCatching { AutomaticDiagnostics.onTunnelStopped(applicationContext) }
                .onFailure { TunnelLog.warning("diagnostics.lifecycle_failed", error = it) }
            installRedundantVpnOwner(null)
            QuickTunnelController.updateState(
                applicationContext,
                SessionState.STOPPED,
                desiredActive = null,
                changed = true,
            )
        } else {
            detachCompletedRedundantOwner(current)
        }
        completeRedundantStopWaiters(current.startOperationId, attempt.result)
        completeFrameworkRevokeAfterCleanupAttempt()
        completeRedundantStopServiceLifecycle(current.serviceGeneration)
    }

    private fun completeRedundantStopServiceLifecycle(ownerServiceGeneration: Long) {
        if (serviceDestroyed) {
            redundantExecutor.shutdown()
            stopIfIdle()
        } else {
            redundantTotalLossLifecycle.onCleanupAcknowledged(ownerServiceGeneration)
        }
    }

    private fun detachCompletedRedundantOwner(completed: PendingRedundantStop) {
        val removed = redundantVpnOwnerSlot.removeIf(completed.startOperationId)
        if (removed == null) {
            completed.owner?.let(::closeOrRetainRedundantOwner)
            return
        }
        restoreHandler.removeCallbacks(redundantHealthTick)
        closeOrRetainRedundantOwner(removed.owner)
        redundantPhysicalNetworks?.stop()
        redundantPhysicalNetworks = null
    }

    private fun redundantOwnerForOperation(
        startOperationId: String,
    ): RedundantVpnProcessOwner? = redundantVpnOwnerSlot.snapshot()
        ?.takeIf { it.startOperationId == startOperationId }
        ?.owner

    private fun completeFrameworkRevokeAfterCleanupAttempt() {
        if (!redundantRevokeLifecycle.hasPendingCleanup()) return
        redundantRevokeLifecycle.cleanupFinished()
        redundantRevokeLifecycle.completeFramework(::invokeFrameworkVpnRevoke)
    }

    private fun completeRedundantStopWaiters(
        startOperationId: String,
        result: RedundantRevokeResult,
    ) {
        if (result.fenced && result.stopped && !serviceDestroyed &&
            serviceGeneration == VPN_PROCESS_SERVICE_GENERATION.get()
        ) {
            runCatching {
                val transaction = (recoveryStore.read() as? RecoveryStoreResult.Success)
                    ?.value?.redundantTransaction
                if (!serviceDestroyed && serviceGeneration == VPN_PROCESS_SERVICE_GENERATION.get() &&
                    transaction?.startOperationId == startOperationId &&
                    !transaction.desiredActive && transaction.stopOperationId != null
                ) {
                    markRedundantDataplaneStopped(transaction)
                }
            }.onFailure { TunnelLog.warning("diagnostics.lifecycle_failed", error = it) }
        }
        redundantStopWaiters.remove(startOperationId)?.forEach { waiter -> waiter(result) }
    }

    private fun markRedundantDataplaneStopped(transaction: AndroidRedundantTransaction) {
        if (!serviceDestroyed && serviceGeneration == VPN_PROCESS_SERVICE_GENERATION.get()) {
            AutomaticDiagnostics.onRedundantDataplaneStopped(
                applicationContext, transaction.sessionId, transaction.template.deviceId,
            )
        }
    }

    private fun executeRedundantCleanup(
        coalescingGate: AtomicBoolean? = null,
        action: () -> Unit,
    ) {
        dispatchRedundantWork(
            dispatcher = redundantWork,
            fallbackDispatcher = VPN_PROCESS_CLEANUP_WORK,
            action = action,
            coalescingGate = coalescingGate,
            onRejected = {
                TunnelLog.warning("redundant.cleanup_dispatch_rejected")
                schedulePendingRedundantStopRetry()
            },
        )
    }

    private fun redundantStartBlocked(): Boolean = redundantCleanupBlocksNewStarts(
        pendingStop = pendingRedundantStop != null,
        tombstoneUnreadable = redundantCancelTombstoneUnreadable,
        stopLookupPending = redundantStopLookupBarrier.hasPending(),
        retainedOwnerCleanupPending = retainedRedundantOwnerCleanup.hasPending(),
    )

    private fun activeRedundantTransactionForCurrentWork(
        recovery: RecoveryStoreResult<AndroidRecoveryEnvelope>,
        expectedStartOperationId: String?,
    ): AndroidRedundantTransaction? = activeRedundantTransactionForWork(
        recovery = recovery,
        expectedStartOperationId = expectedStartOperationId,
        pendingStop = pendingRedundantStop != null,
        tombstoneUnreadable = redundantCancelTombstoneUnreadable,
        stopLookupPending = redundantStopLookupBarrier.hasPending(),
        retainedOwnerCleanupPending = retainedRedundantOwnerCleanup.hasPending(),
    )

    private fun currentRedundantPhysicalNetworkCallbackState(): RedundantPhysicalNetworkCallbackState {
        val installed = redundantVpnOwnerSlot.snapshot()
        return RedundantPhysicalNetworkCallbackState(
            serviceGeneration = VPN_PROCESS_SERVICE_GENERATION.get(),
            installedStartOperationId = installed?.startOperationId,
            installedOwner = installed?.owner,
            pendingStop = pendingRedundantStop != null,
            tombstoneUnreadable = redundantCancelTombstoneUnreadable,
            stopLookupPending = redundantStopLookupBarrier.hasPending(),
            retainedOwnerCleanupPending = retainedRedundantOwnerCleanup.hasPending(),
        )
    }

    private fun shouldApplyConnectionIntentStepNow(
        envelope: AndroidRecoveryEnvelope?,
    ): Boolean = shouldApplyConnectionIntentStep(
        pendingStop = pendingRedundantStop != null,
        tombstoneUnreadable = redundantCancelTombstoneUnreadable,
        envelope = envelope,
        stopLookupPending = redundantStopLookupBarrier.hasPending(),
        retainedOwnerCleanupPending = retainedRedundantOwnerCleanup.hasPending(),
    )

    private fun closeOrRetainRedundantOwner(owner: RedundantVpnProcessOwner): Boolean {
        if (retainedRedundantOwnerCleanup.closeOrRetain(owner)) return true
        invalidateConnectionIntentStarts()
        TunnelLog.warning("redundant.local_close_deferred")
        scheduleRetainedRedundantOwnerRetry()
        return false
    }

    private fun scheduleRetainedRedundantOwnerRetry() {
        if (!retainedRedundantOwnerCleanup.hasPending()) return
        restoreHandler.removeCallbacks(retainedRedundantOwnerRetry)
        restoreHandler.postDelayed(
            retainedRedundantOwnerRetry,
            REDUNDANT_STOP_RETRY_MILLIS,
        )
    }

    private fun retryRetainedRedundantOwners() {
        dispatchRedundantWork(
            dispatcher = redundantWork,
            fallbackDispatcher = VPN_PROCESS_CLEANUP_WORK,
            action = {
                val pending = retainedRedundantOwnerCleanup.retry()
                restoreHandler.post {
                    if (pending) {
                        scheduleRetainedRedundantOwnerRetry()
                    } else if (serviceDestroyed) {
                        scheduleIdleProcessRecycle(null)
                    } else {
                        resumeDurableWorkAfterRedundantBarrier()
                    }
                }
            },
            onRejected = ::scheduleRetainedRedundantOwnerRetry,
        )
    }

    private fun resolveRedundantStopFromMemoryOrRecovery(
        resolveInMemoryOperationId: () -> String?,
        resolveDurableOperationId: (AndroidRecoveryEnvelope) -> String? = {
            it.redundantTransaction?.startOperationId
        },
        invalidateStarts: Boolean = true,
        complete: (ResolvedRedundantStopLookup) -> Unit,
    ) {
        val lookupServiceGeneration = serviceGeneration
        dispatchWithRedundantStopLookupBarrier(
            dispatcher = redundantWork,
            fallbackDispatcher = VPN_PROCESS_CLEANUP_WORK,
            barrier = redundantStopLookupBarrier,
            resolveInMemory = {
                resolveInMemoryOperationId()?.let {
                    ResolvedRedundantStopLookup(operationId = it, recovery = null)
                }
            },
            resolveDurable = {
                val recovery = recoveryStore.read()
                ResolvedRedundantStopLookup(
                    operationId = (recovery as? RecoveryStoreResult.Success)
                        ?.value
                        ?.let(resolveDurableOperationId),
                    recovery = recovery,
                )
            },
            postToCaller = { action -> restoreHandler.post { action() } },
            complete = complete,
            onBegin = { if (invalidateStarts) invalidateConnectionIntentStarts() },
            onRejected = {
                complete(
                    ResolvedRedundantStopLookup(
                        operationId = null,
                        recovery = RecoveryStoreResult.Failure(
                            "redundant_recovery_dispatch_rejected",
                        ),
                    ),
                )
            },
            afterComplete = {
                handleRedundantBarrierRelease(
                    ownerServiceGeneration = lookupServiceGeneration,
                    currentServiceGeneration = VPN_PROCESS_SERVICE_GENERATION.get(),
                    serviceDestroyed = serviceDestroyed,
                    resumeDurableWork = ::resumeDurableWorkAfterRedundantBarrier,
                    completeAfterDestroy = { scheduleIdleProcessRecycle(null) },
                )
            },
        )
    }

    private fun resolveRedundantEndpoints(config: Config) {
        repeat(3) { attempt ->
            val unresolved = config.peers.mapNotNull { peer ->
                peer.endpoint.orElse(null)?.takeIf { it.resolved.orElse(null) == null }
            }
            if (unresolved.isEmpty()) return
            if (attempt < 2) Thread.sleep(1_000L)
        }
        throw BackgroundConnectionException("dns_resolution_failure")
    }

    private fun handleCancelClientStart(intent: Intent) {
        val clientOperationId = runCatching {
            UUID.fromString(
                requireNotNull(intent.getStringExtra(EXTRA_CLIENT_OPERATION_ID)),
            ).toString()
        }.getOrNull() ?: run {
            stopIfIdle()
            return
        }
        val pendingCancelled = redundantStartOperation.cancel(clientOperationId)
        val knownInMemory = pendingCancelled ||
            pendingRedundantStop?.startOperationId == clientOperationId ||
            redundantVpnOwnerSlot.snapshot()?.startOperationId == clientOperationId
        if (knownInMemory) {
            beginCancelledRedundantStartStop(clientOperationId)
            return
        }
        // Fence the matching legacy Start immediately. A failed redundant
        // lookup cannot make its cancellation disappear.
        TunnelRuntime.cancelClientStart(applicationContext, clientOperationId)
        resolveRedundantStopFromMemoryOrRecovery(
            resolveInMemoryOperationId = {
                clientOperationId.takeIf {
                    redundantStartOperation.cancel(clientOperationId) ||
                        pendingRedundantStop?.startOperationId == clientOperationId ||
                        redundantVpnOwnerSlot.snapshot()?.startOperationId == clientOperationId
                }
            },
            resolveDurableOperationId = { envelope ->
                envelope.redundantTransaction?.startOperationId?.takeIf {
                    it == clientOperationId
                }
            },
            invalidateStarts = false,
        ) { lookup ->
            if (lookup.operationId == clientOperationId) {
                beginCancelledRedundantStartStop(clientOperationId)
                return@resolveRedundantStopFromMemoryOrRecovery
            }
            (lookup.recovery as? RecoveryStoreResult.Failure)?.let {
                TunnelLog.warning("redundant.start_cancel_recovery_failed", it.code)
            }
        }
    }

    private fun beginCancelledRedundantStartStop(clientOperationId: String) {
        QuickTunnelController.updateState(
            applicationContext,
            SessionState.STOPPING,
            desiredActive = null,
        )
        beginFailClosedRedundantStop(
            clientOperationId,
            redundantOwnerForOperation(clientOperationId),
        )
    }

    private fun clientStopReceiver(intent: Intent): ResultReceiver? {
        val target = intent.resultReceiver() ?: return null
        val seal = intent.resultReceiver(EXTRA_STOP_SEAL_REPLY) ?: return target
        return object : ResultReceiver(null) {
            override fun onReceiveResult(resultCode: Int, resultData: Bundle?) {
                target.send(resultCode, resultData)
                if (resultCode == SERVICE_RESULT_OK && resultData?.getString(EXTRA_STATE) == SessionState.STOPPED.wireName) {
                    AutomaticDiagnostics.sealBeforeRetirement(applicationContext) { saved ->
                        seal.send(if (saved) SERVICE_RESULT_OK else SERVICE_RESULT_ERROR, null)
                    }
                }
            }
        }
    }

    private fun handleClientStop(intent: Intent) {
        val receiver = clientStopReceiver(intent)
        val apiVersion = intent.getIntExtra(EXTRA_API_VERSION, 0)
        if (apiVersion != TUNNEL_API_VERSION) {
            receiver.sendError("unsupported_api_version")
            return
        }
        if (intent.getBooleanExtra(EXTRA_LEGACY_STOP_ONLY, false)) {
            handleLegacyOnlyClientStop(apiVersion, receiver, intent.getStringExtra(EXTRA_FAILED_START_OPERATION_ID))
            return
        }
        val receipt = intent.getStringExtra(EXTRA_LOCAL_STOP_RECEIPT)
        discardPendingQuickStart()
        val pendingOperationId = redundantStartOperation.cancelPending()
        val installedOwner = redundantVpnOwnerSlot.snapshot()
        val inMemoryOperationId = inMemoryRedundantStopOperationId(
            pendingStopOperationId = pendingRedundantStop?.startOperationId,
            pendingStartOperationId = pendingOperationId,
            ownerStartOperationId = installedOwner?.startOperationId,
        )
        if (inMemoryOperationId != null) {
            beginClientRedundantStop(inMemoryOperationId, installedOwner, receiver, receipt)
            return
        }
        resolveRedundantStopFromMemoryOrRecovery(
            resolveInMemoryOperationId = {
                inMemoryRedundantStopOperationId(
                    pendingStopOperationId = pendingRedundantStop?.startOperationId,
                    pendingStartOperationId = redundantStartOperation.cancelPending(),
                    ownerStartOperationId = redundantVpnOwnerSlot.snapshot()?.startOperationId,
                )
            },
        ) { lookup ->
            val currentOwner = redundantVpnOwnerSlot.snapshot()
            if (lookup.operationId != null) {
                beginClientRedundantStop(lookup.operationId, currentOwner, receiver, receipt)
            } else if (lookup.recovery is RecoveryStoreResult.Failure) {
                receiver.sendError("redundant_stop_fence_failed")
            } else {
                beginLegacyClientStop(apiVersion, receiver, receipt = receipt)
            }
        }
    }

    private fun handleLegacyOnlyClientStop(
        apiVersion: Int,
        receiver: ResultReceiver?,
        failedStartOperationId: String? = null,
    ) {
        fun nativeOwnerPresent() = redundantStartOperation.hasPending() ||
            redundantVpnOwnerSlot.snapshot() != null || pendingRedundantStop != null ||
            connectionIntentDispatch.hasPendingWork()
        // Use the existing lookup barrier: a new Start cannot cross the durable
        // ownership read. Unlike explicit Stop, do not cancel a pending native Start.
        resolveRedundantStopFromMemoryOrRecovery(
            resolveInMemoryOperationId = { "native-owned".takeIf { nativeOwnerPresent() } },
            resolveDurableOperationId = {
                it.redundantTransaction?.startOperationId
                    ?: it.leaseTransaction?.takeIf { tx -> tx.replay.contractVersion == 2 }
                        ?.startOperationId
            },
            invalidateStarts = false,
        ) { lookup ->
            // The lookup barrier belongs to this instance. A late callback must
            // not cancel an intent installed by a recreated service; checking
            // the generation in afterComplete would already be too late.
            if (serviceDestroyed || !serviceCallbackGate.isOpen() ||
                serviceGeneration != VPN_PROCESS_SERVICE_GENERATION.get() ||
                nativeOwnerPresent() || lookup.operationId != null ||
                lookup.recovery == null || !shouldEnterLegacyVpnRecovery(lookup.recovery)
            ) {
                receiver.sendError("redundant_session_service_owned")
            } else {
                // Generic compensation preserves existing protection. Only a named
                // failed Start may roll back protection created by that attempt.
                beginLegacyClientStop(apiVersion, receiver, disarmProtection = false,
                    failedStartOperationId = failedStartOperationId)
            }
        }
    }

    private fun beginClientRedundantStop(
        redundantOperationId: String,
        installedOwner: InstalledRedundantVpnOwner?,
        receiver: ResultReceiver?,
        receipt: String?,
    ) {
        releaseProtection()
        val tunTicket = tunRetention.ticket()
        QuickTunnelController.updateState(
            applicationContext,
            SessionState.STOPPING,
            desiredActive = null,
        )
        redundantStopWaiters.getOrPut(redundantOperationId, ::mutableListOf).add { result ->
            if (!result.fenced) {
                receiver.sendError("redundant_stop_fence_failed")
            } else if (result.stopped) {
                if (finishProtectionStop(tunTicket, receipt)) receiver.sendOperation(SessionState.STOPPED, 0)
                else receiver.sendError("tunnel_cleanup_failed")
            } else {
                receiver.sendError("redundant_stop_pending")
            }
        }
        beginFailClosedRedundantStop(
            redundantOperationId,
            installedOwner?.takeIf {
                it.startOperationId == redundantOperationId
            }?.owner,
            retainActivePeer = true,
        )
    }

    private fun beginLegacyClientStop(
        apiVersion: Int,
        receiver: ResultReceiver?,
        disarmProtection: Boolean = true,
        failedStartOperationId: String? = null,
        receipt: String? = null,
    ) {
        // CLIENT_REBIND_UDP and this admission both run on the service main
        // thread. A rejected Stop must leave an active lease and its intent intact.
        if (TunnelRuntime.rebindInProgress()) {
            receiver.sendError("tunnel_operation_in_progress")
            return
        }
        val previousIntent = (recoveryStore.read() as? RecoveryStoreResult.Success)?.value?.intent
        val pendingLegacyStop = previousIntent?.takeIf { it.retry.pendingAction == "legacy_runtime_stop" }
        val stoppedIntent = pendingLegacyStop ?: when (
            val cancelled = previousIntent?.let { connectionIntentCoordinator.cancel(it.generation) }
                ?: connectionIntentCoordinator.cancelCurrent()
        ) {
            is AndroidCoordinatorResult.Accepted -> cancelled.envelope.intent
            is AndroidCoordinatorResult.Failure -> {
                receiver.sendError(cancelled.code)
                stopIfIdle()
                return
            }
        }
        fun publish(state: SessionState) {
            QuickTunnelController.updateState(applicationContext, state, expectedGeneration = stoppedIntent.generation)
        }
        publish(SessionState.STOPPING)
        if (disarmProtection) releaseProtection()
        val tunTicket = tunRetention.ticket()
        TunnelRuntime.stop(
            apiVersion,
            { state, duration ->
                if (disarmProtection && !finishProtectionStop(tunTicket, receipt.takeIf { state == SessionState.STOPPED })) {
                    receiver.sendError("tunnel_cleanup_failed")
                    return@stop
                }
                publish(state)
                receiver.sendOperation(state, duration)
                stopIfIdle()
            },
            { code ->
                publish(TunnelRuntime.state())
                receiver.sendError(code)
                stopIfIdle()
            },
            failedStartOperationId = failedStartOperationId,
            keepForegroundService = true,
            hasLocalStopFallback = disarmProtection,
        )
    }

    private fun readRecoveryOffMain(
        complete: (RecoveryStoreResult<AndroidRecoveryEnvelope>) -> Unit,
    ) {
        dispatchRedundantWork(
            dispatcher = redundantWork,
            fallbackDispatcher = VPN_PROCESS_CLEANUP_WORK,
            action = {
                val recovery = recoveryStore.read()
                restoreHandler.post { complete(recovery) }
            },
            onRejected = {
                complete(RecoveryStoreResult.Failure("redundant_recovery_dispatch_rejected"))
            },
        )
    }

    private fun handleBoundClientStatus(intent: Intent, admission: TunnelStatusAdmission) {
        // Binder polls bypass the system Stop check in onStartCommand.
        val error = consumeSystemStop()
        if (error == null) handleClientStatus(intent, allowRestore = admission == TunnelStatusAdmission.RESTORE_ALLOWED)
        else statusEndpoint.replyTo(intent.resultReceiver()).sendError(error)
    }

    private fun isStartTemporarilyBlocked(): Boolean = RuntimeProcessSelection.tileOwner()?.let {
        ru.nelomai.client.RuntimeDispatchPolicy.startTemporarilyBlocked(it)
    } == true

    private fun handleClientStatus(intent: Intent, allowRestore: Boolean = !isStartTemporarilyBlocked()) {
        val receiver = statusEndpoint.replyTo(intent.resultReceiver())
        if (intent.getIntExtra(EXTRA_API_VERSION, 0) != TUNNEL_API_VERSION) {
            receiver.sendError("unsupported_api_version")
            stopIfIdle()
            return
        }
        val recovery = when (val result = recoveryStore.read()) {
            is RecoveryStoreResult.Failure -> {
                receiver.sendError(result.code)
                return
            }
            is RecoveryStoreResult.Success -> result
        }
        val envelope = recovery.value
        val redundant = envelope.redundantTransaction
        if (redundant != null) {
            val state = if (resumeInterruptedRedundantStop(envelope) || !redundant.desiredActive ||
                redundant.retry.stopState != RedundantStopState.NONE
            ) SessionState.STOPPING else if (
                (redundantOwnerForOperation(redundant.startOperationId) as? RedundantConnectionCoordinator)
                    ?.policyFailed() == true
            ) SessionState.FAILED else if (
                redundantOwnerForOperation(redundant.startOperationId)?.isRunning() == true
            ) {
                SessionState.RUNNING
            } else {
                if (allowRestore) dispatchRedundantResume(recovery)
                SessionState.STARTING
            }
            receiver.sendOperation(state, 0)
            return
        }
        val state = TunnelRuntime.state()
        // A repeated UI Stop can clear the system Stop marker while local cleanup is still queued.
        val stopPending = !envelope.intent.desiredActive &&
            (envelope.systemStoppedFromGeneration != null || hasDurableConnectionIntentWork(envelope))
        if (stopPending &&
            (state == SessionState.STARTING || state == SessionState.RUNNING)
        ) {
            receiver.sendOperation(SessionState.STOPPING, 0)
            return
        }
        if (allowRestore && shouldRestoreDesiredTunnel(
            QuickTunnelController.desiredActive(applicationContext),
            state,
        )) {
            restoreDesiredTunnel("client_status")
            receiver.sendOperation(SessionState.STARTING, 0)
            return
        }
        receiver.sendOperation(state, 0)
        stopIfIdle()
    }

    private fun handleClientMetrics(intent: Intent) {
        val receiver = intent.resultReceiver()
        if (intent.getIntExtra(EXTRA_API_VERSION, 0) != TUNNEL_API_VERSION) {
            receiver.sendError("unsupported_api_version")
            stopIfIdle()
            return
        }
        val recovery = recoveryStore.read()
        val redundant = (recovery as? RecoveryStoreResult.Success)
            ?.value?.redundantTransaction
        if (redundant != null) {
            if (resumeInterruptedRedundantStop(recovery.value)) {
                receiver.sendError("redundant_stop_pending")
                return
            }
            val active = activeRedundantTransactionForCurrentWork(
                recovery = recovery,
                expectedStartOperationId = redundant.startOperationId,
            )
            if (active == null) {
                receiver.sendError("redundant_stop_pending")
                schedulePendingRedundantStopRetry()
                return
            }
            val includeProbeTarget = intent.getBooleanExtra(EXTRA_PROBE, false)
            redundantWork.execute {
                val current = activeRedundantTransactionForCurrentWork(
                    recovery = recoveryStore.read(),
                    expectedStartOperationId = active.startOperationId,
                )
                val owner = current?.let {
                    redundantOwnerForOperation(it.startOperationId) ?: if (isStartTemporarilyBlocked()) null
                    else ensureRedundantCoordinator(it)
                }
                val ready = owner?.let {
                    it.isRunning() || (!isStartTemporarilyBlocked() && runCatching(it::resume).getOrDefault(false))
                } == true
                val metrics = if (ready) {
                    runCatching { owner?.metrics(includeProbeTarget) }.getOrNull()
                } else {
                    null
                }
                restoreHandler.post {
                    if (metrics == null) {
                        receiver.sendError("tunnel_not_running")
                    } else {
                        receiver?.send(
                            SERVICE_RESULT_OK,
                            Bundle().apply {
                                putLong(EXTRA_RECEIVED_BYTES, metrics.receivedBytes)
                                putLong(EXTRA_SENT_BYTES, metrics.sentBytes)
                                metrics.latestHandshakeEpochMillis?.let {
                                    putLong(EXTRA_LATEST_HANDSHAKE_EPOCH_MILLIS, it)
                                }
                                putString(EXTRA_PROBE_TARGET, metrics.probeTarget)
                            },
                        )
                    }
                    stopIfIdle()
                }
            }
            return
        }
        if (recovery is RecoveryStoreResult.Failure) {
            receiver.sendError(recovery.code)
            stopIfIdle()
            return
        }
        TunnelRuntime.metrics(
            TUNNEL_API_VERSION,
            intent.getBooleanExtra(EXTRA_PROBE, false),
            { received, sent, latestHandshakeEpochMillis, target ->
                receiver?.send(
                    SERVICE_RESULT_OK,
                    Bundle().apply {
                        putLong(EXTRA_RECEIVED_BYTES, received)
                        putLong(EXTRA_SENT_BYTES, sent)
                        latestHandshakeEpochMillis?.let {
                            putLong(EXTRA_LATEST_HANDSHAKE_EPOCH_MILLIS, it)
                        }
                        putString(EXTRA_PROBE_TARGET, target)
                    },
                )
                stopIfIdle()
            },
            { code ->
                receiver.sendError(code)
                stopIfIdle()
            },
        )
    }

    private fun handleClientRebindUdp(intent: Intent) {
        val receiver = intent.resultReceiver()
        val recovery = recoveryStore.read()
        if (!shouldEnterLegacyVpnRecovery(recovery)) {
            if (intent.getIntExtra(EXTRA_API_VERSION, 0) != TUNNEL_API_VERSION) {
                receiver.sendError("unsupported_api_version")
                return
            }
            val transaction = (recovery as? RecoveryStoreResult.Success)
                ?.value?.redundantTransaction
            if (transaction != null && activeRedundantTransactionForCurrentWork(
                    recovery = recovery,
                    expectedStartOperationId = transaction.startOperationId,
                ) == null
            ) {
                receiver.sendError("redundant_stop_pending")
                schedulePendingRedundantStopRetry()
                return
            }
            redundantWork.execute {
                val current = transaction?.let {
                    activeRedundantTransactionForCurrentWork(
                        recovery = recoveryStore.read(),
                        expectedStartOperationId = it.startOperationId,
                    )
                }
                val owner = current?.let {
                    redundantOwnerForOperation(it.startOperationId)
                        ?: ensureRedundantCoordinator(it)
                }
                // A manual rebind is not evidence of connectivity. Do not resume
                // probes on a missing physical network (or a failed snapshot).
                val available = runCatching {
                    PhysicalNetworks(applicationContext).snapshotState().available
                }.getOrDefault(false)
                val rebound = owner?.onUnderlyingNetworkChanged(available = available) == true
                if (current != null && (!available || !rebound)) physicalNetworkRebindGeneration.incrementAndGet()
                restoreHandler.post {
                    if (rebound) receiver.sendOperation(SessionState.RUNNING, 0)
                    else receiver.sendError("redundant_rebind_failed")
                }
            }
            return
        }
        TunnelRuntime.rebindUdp(
            applicationContext,
            intent.getIntExtra(EXTRA_API_VERSION, 0),
            { state, duration -> receiver.sendOperation(state, duration) },
            { code -> receiver.sendError(code) },
        )
    }

    private fun handleBeginConnectionIntent(intent: Intent) {
        val receiver = intent.resultReceiver()
        if (redundantStartBlocked()) {
            receiver.sendError("redundant_stop_pending")
            schedulePendingRedundantStopRetry()
            return
        }
        val template = try {
            if (intent.getIntExtra(EXTRA_API_VERSION, 0) != TUNNEL_API_VERSION) {
                throw BackgroundConnectionException("unsupported_api_version")
            }
            AndroidIntentTemplate(
                deviceId = canonicalUuid(intent.getStringExtra(EXTRA_DEVICE_ID)),
                accountScope = canonicalUuid(intent.getStringExtra(EXTRA_ACCOUNT_SCOPE)),
                layer = requireWireChoice(intent.getStringExtra(EXTRA_LAYER), setOf("tic", "stray")),
                ticConnectionMode = requireWireChoice(
                    intent.getStringExtra(EXTRA_TIC_CONNECTION_MODE),
                    setOf("personal", "dynamic"),
                ),
                routeMode = requireWireChoice(
                    intent.getStringExtra(EXTRA_ROUTE_MODE),
                    setOf("standalone", "via_tak"),
                ),
                egressMode = requireWireChoice(
                    intent.getStringExtra(EXTRA_EGRESS_MODE),
                    setOf("ipv4", "prefer_ipv6"),
                ),
                allowAlternate = intent.getBooleanExtra(EXTRA_ALLOW_ALTERNATE, false),
                syncBindingPreferences = intent.getBooleanExtra(
                    EXTRA_SYNC_BINDING_PREFERENCES,
                    false,
                ),
                options = normalizeAndroidTunnelOptions(
                    Build.VERSION.SDK_INT,
                    intent.getBundleExtra(EXTRA_OPTIONS)?.toTunnelOptions()
                        ?: TunnelOptionsArgs(),
                ),
            )
        } catch (error: BackgroundConnectionException) {
            receiver.sendError(error.code)
            stopIfIdle()
            return
        } catch (_: Throwable) {
            receiver.sendError("invalid_connection_intent")
            stopIfIdle()
            return
        }
        val current = when (val result = connectionIntentCoordinator.status()) {
            is RecoveryStoreResult.Success -> result.value
            is RecoveryStoreResult.Failure -> {
                receiver.sendError(result.code)
                stopIfIdle()
                return
            }
        }
        val ticket = connectionIntentDispatch.start(current.intent.generation)
        val admissionTicket = connectionIntentAdmission.snapshot()
        dispatchSerializedConnectionIntentMutation(credentialExecutor) {
            when (val accepted = executeDispatchedConnectionIntent(
                connectionIntentDispatch,
                ticket,
            ) { beginExplicitConnectionIntent(template, ticket, admissionTicket) }) {
                is AndroidCoordinatorResult.Accepted -> {
                    if (!vpnAuthorityCurrent()) {
                        receiver.sendError("tunnel_start_cancelled")
                        return@dispatchSerializedConnectionIntentMutation
                    }
                    QuickTunnelController.updateState(
                        applicationContext,
                        SessionState.STARTING,
                        desiredActive = null,
                    )
                    receiver?.send(
                        SERVICE_RESULT_OK,
                        connectionIntentServiceStatus(accepted.envelope).toBundle(),
                    )
                    scheduleConnectionIntentAttempt()
                }
                is AndroidCoordinatorResult.Failure -> {
                    receiver.sendError(accepted.code)
                    stopIfIdle()
                }
            }
        }
    }

    private fun handleCancelConnectionIntent(intent: Intent) {
        val receiver = intent.resultReceiver()
        val generation = intent.getLongExtra(EXTRA_GENERATION, -1)
        if (generation < 0) {
            receiver.sendError("invalid_connection_intent")
            stopIfIdle()
            return
        }
        handleConnectionIntentCancellation(intent) {
            connectionIntentCoordinator.cancel(generation)
        }
    }

    private fun handleCancelCurrentConnectionIntent(intent: Intent) {
        handleConnectionIntentCancellation(intent) {
            if (TunnelRuntime.state() == SessionState.STOPPED) {
                connectionIntentCoordinator.cancelCurrent()
            } else {
                // Complete the accepted Stop locally even if the caller loses
                // its broker channel before issuing a follow-up CLIENT_STOP.
                connectionIntentCoordinator.cancelCurrentForQuickToggle()
            }
        }
    }

    private fun handleConnectionIntentCancellation(
        intent: Intent,
        cancel: () -> AndroidCoordinatorResult,
    ) {
        val receiver = intent.resultReceiver()
        val scoped = intent.action == ACTION_CANCEL_CONNECTION_INTENT
        if (!scoped) connectionIntentAdmission.invalidate()
        when (val cancelled = cancelDispatchedConnectionIntent(connectionIntentDispatch) {
            cancel()
        }) {
            is AndroidCoordinatorResult.Accepted -> {
                if (scoped) {
                    connectionIntentAdmission.invalidate()
                    (runtimeHost as? ru.nelomai.runtime.v1.RuntimeVpnAuthorityV1)?.invalidateQueuedVpnStarts()
                }
                connectionIntentRuntimeFence.cancelActive()
                val protectionReleased = intent.action != ACTION_CANCEL_CURRENT_CONNECTION_INTENT ||
                    cancelled.envelope.intent.desiredActive || releaseProtection()
                val redundant = cancelled.envelope.redundantTransaction
                if (redundant != null) {
                    redundantStartOperation.cancel(redundant.startOperationId)
                    routeCancelledRedundantIntentStop(intent.action, redundant) { operationId, retain ->
                        beginFailClosedRedundantStop(
                            operationId,
                            redundantOwnerForOperation(operationId),
                            retainActivePeer = retain,
                        )
                    }
                }
                runCatching {
                    AutomaticDiagnostics.onConnectionIntentCancelled(
                        applicationContext,
                        cancelled.envelope.intent.diagnosticsEpisodeId,
                    )
                }.onFailure {
                    TunnelLog.warning(
                        "diagnostics.connection_intent_state_failed",
                        error = it,
                    )
                }
                cancelRestoreRetry()
                QuickTunnelController.updateState(
                    applicationContext,
                    SessionState.STOPPING,
                    desiredActive = null,
                )
                if (!protectionReleased) receiver.sendError("tunnel_cleanup_failed") else receiver?.send(
                    SERVICE_RESULT_OK,
                    connectionIntentServiceStatus(cancelled.envelope).toBundle(),
                )
                if (redundant == null) scheduleConnectionIntentAttempt()
            }
            is AndroidCoordinatorResult.Failure -> receiver.sendError(cancelled.code)
        }
    }

    private fun handleConnectionIntentStatus(intent: Intent) {
        // Publish only from the :vpn authoritative reader, under its store lock.
        // UI-side SharedPreferences readers may still hold an older snapshot.
        val projection = IdleConnectionIntentProjection.open(applicationContext)
        when (val result = AndroidRecoveryStores.open(applicationContext).readObserved(projection::observe)) {
            is RecoveryStoreResult.Success -> {
                intent.resultReceiver()?.send(
                    SERVICE_RESULT_OK,
                    connectionIntentServiceStatus(
                        result.value,
                        redundantVpnOwner?.reserveState()?.wireName
                            ?: result.value.redundantTransaction?.standbyDesired
                                ?.takeIf { it }
                                ?.let { RedundantReserveState.WARMING.wireName },
                        localClosedStartOperationId = pendingRedundantStop
                            ?.takeIf { it.localClosed && it.serviceGeneration == serviceGeneration }
                            ?.startOperationId,
                        runtimeLeaseId = TunnelRuntime.activeLeaseId(),
                    ).toBundle(),
                )
            }
            is RecoveryStoreResult.Failure -> {
                intent.resultReceiver().sendError(result.code)
            }
        }
        stopIfIdle()
    }

    private fun handleReleaseRedundantStandby(intent: Intent) {
        val receiver = intent.resultReceiver()
        val preference = if (intent.hasExtra(EXTRA_RESERVE_PREFERENCE)) {
            intent.getBooleanExtra(EXTRA_RESERVE_PREFERENCE, false)
        } else null
        // Keep all v2 quick-plan writes in the VPN process, alongside plan publication.
        if (preference != null && !runCatching {
                QuickTunnelPlanStore.updateReservePreference(applicationContext, preference)
            }.getOrDefault(false)
        ) {
            receiver.sendError("quick_plan_write_failed")
            stopIfIdle()
            return
        }
        val recovery = recoveryStore.read()
        val envelope = (recovery as? RecoveryStoreResult.Success)?.value
        val transaction = envelope?.redundantTransaction
        if (transaction == null || preference == true) {
            if (envelope == null) receiver.sendError("redundant_recovery_unavailable")
            else receiver?.send(
                SERVICE_RESULT_OK,
                connectionIntentServiceStatus(envelope).toBundle(),
            )
            stopIfIdle()
            return
        }
        if (activeRedundantTransactionForCurrentWork(
                recovery = recovery,
                expectedStartOperationId = transaction.startOperationId,
            ) == null
        ) {
            receiver.sendError("redundant_stop_pending")
            schedulePendingRedundantStopRetry()
            return
        }
        redundantWork.execute {
            val currentTransaction = activeRedundantTransactionForCurrentWork(
                recovery = recoveryStore.read(),
                expectedStartOperationId = transaction.startOperationId,
            )
            val owner = currentTransaction?.let {
                redundantOwnerForOperation(it.startOperationId)
                    ?: ensureRedundantCoordinator(it)
            }
            val released = owner != null &&
                runCatching(owner::releaseStandby).getOrDefault(false)
            val current = (recoveryStore.read() as? RecoveryStoreResult.Success)?.value
            restoreHandler.post {
                if (!released || current == null) {
                    receiver.sendError("redundant_standby_release_failed")
                } else {
                    receiver?.send(
                        SERVICE_RESULT_OK,
                        connectionIntentServiceStatus(
                            current,
                            owner?.reserveState()?.wireName,
                        ).toBundle(),
                    )
                }
            }
        }
    }

    private fun handleBeginBackgroundLogout(intent: Intent) {
        val credentialStore = AndroidBackgroundCredentialStores.open(applicationContext)
        when (val fenced = credentialStore.fenceOwnerLogout(intent.getLongExtra(EXTRA_OWNER_CANCEL_EPOCH, -1))) {
            is CredentialStoreResult.Failure -> { intent.resultReceiver().sendError(fenced.code); return }
            is CredentialStoreResult.Success -> Unit
        }
        candidateProbeCache.invalidateNetwork()
        discardPendingQuickStart()
        (runtimeHost as? ru.nelomai.runtime.v1.RuntimeVpnAuthorityV1)?.retireVpnAuthority()
        connectionIntentAdmission.invalidate()
        when (val result = beginDispatchedLogout(connectionIntentDispatch) {
            logoutCoordinator.begin(stopLocalRuntime = TunnelRuntime.state() != SessionState.STOPPED)
        }) {
            is AndroidLogoutResult.Accepted -> {
                cancelPendingRedundantStartForBackgroundLogout(redundantStartOperation)
                connectionIntentRuntimeFence.cancelActive()
                val protectionReleased = releaseProtection()
                if (!protectionReleased) intent.resultReceiver().sendError("tunnel_cleanup_failed") else intent.resultReceiver()?.send(
                    SERVICE_RESULT_OK,
                    Bundle().apply {
                        putString(
                            EXTRA_LOGOUT_OWNERSHIP,
                            BackgroundLogoutOwnership.NATIVE.wireName,
                        )
                    },
                )
                scheduleLogoutAttempt()
            }
            is AndroidLogoutResult.NotOwned -> {
                connectionIntentRuntimeFence.cancelActive()
                val protectionReleased = releaseProtection()
                if (!protectionReleased) intent.resultReceiver().sendError("tunnel_cleanup_failed") else intent.resultReceiver()?.send(
                    SERVICE_RESULT_OK,
                    Bundle().apply {
                        putString(
                            EXTRA_LOGOUT_OWNERSHIP,
                            BackgroundLogoutOwnership.NOT_OWNED.wireName,
                        )
                    },
                )
                val durableConnectionWork = result.envelope.leaseTransaction != null ||
                    result.envelope.intent.retry.pendingAction != null
                if (durableConnectionWork) scheduleConnectionIntentAttempt() else stopIfIdle()
            }
            is AndroidLogoutResult.Failure -> {
                intent.resultReceiver().sendError(result.code)
                stopIfIdle()
            }
        }
    }

    private fun handleConfigureBackground(intent: Intent) {
        val receiver = intent.resultReceiver()
        try {
            val apiVersion = intent.getIntExtra(EXTRA_API_VERSION, 0)
            val expiresAtUnix = intent.getLongExtra(EXTRA_EXPIRES_AT_UNIX, 0)
            if (apiVersion != TUNNEL_API_VERSION || expiresAtUnix <= 0) {
                throw IllegalArgumentException("invalid background credential")
            }
            val store = AndroidBackgroundCredentialStores.open(applicationContext)
            val current = when (val result = store.read()) {
                is CredentialStoreResult.Success -> result.value
                is CredentialStoreResult.Failure -> {
                    receiver.sendError(result.code)
                    return
                }
            }
            val configured = store.configure(
                expectedRevision = intent.getLongExtra(EXTRA_CREDENTIAL_REVISION, -1),
                provision = BackgroundCredentialProvision(
                    deviceId = requireNotNull(intent.getStringExtra(EXTRA_DEVICE_ID)),
                    panelBase = requireNotNull(intent.getStringExtra(EXTRA_PANEL_BASE)),
                    token = requireNotNull(intent.getStringExtra(EXTRA_TOKEN)),
                    expiresAtUnix = expiresAtUnix,
                    installSecret = requireNotNull(
                        intent.getStringExtra(EXTRA_INSTALL_SECRET),
                    ),
                    installGeneration = current.generationForProvision(),
                    capability = BackgroundCapabilitySnapshot(
                        revision = intent.getLongExtra(EXTRA_CAPABILITY_REVISION, -1),
                        enabled = intent.getBooleanExtra(EXTRA_CAPABILITY_ENABLED, false),
                        dns46Dot = intent.getStringExtra("dns46_dot_json")?.let { Dns46DotMetadata.fromJson(JSONObject(it)) },
                        expiresAtUnix = Instant.parse(
                            requireNotNull(intent.getStringExtra(EXTRA_CAPABILITY_EXPIRES_AT)),
                        ).epochSecond,
                    ),
                ),
            )
            if (configured is CredentialStoreResult.Failure) {
                receiver.sendError(configured.code)
                return
            }
            runCatching { AutomaticDiagnostics.credentialUpdated(applicationContext) }
                .onFailure { TunnelLog.warning("diagnostics.credential_update_failed", error = it) }
            receiver.sendSuccess()
        } catch (_: Throwable) {
            receiver.sendError("invalid_background_credential")
        } finally {
            stopIfIdle()
        }
    }

    private fun handleBackgroundStatus(intent: Intent) {
        val envelope = when (
            val result = AndroidBackgroundCredentialStores.open(applicationContext).read()
        ) {
            is CredentialStoreResult.Success -> result.value
            is CredentialStoreResult.Failure -> {
                intent.resultReceiver().sendError(result.code)
                stopIfIdle()
                return
            }
        }
        val credential = envelope.active
        val logoutPending = envelope.logoutState?.phase == BackgroundLogoutPhase.PENDING
        intent.resultReceiver()?.send(
            SERVICE_RESULT_OK,
            Bundle().apply {
                putBoolean(EXTRA_CONFIGURED, hasRecoverableBackgroundCredential(envelope))
                putLong(EXTRA_CREDENTIAL_REVISION, envelope.revision)
                putBoolean(EXTRA_LOGOUT_PENDING, logoutPending)
                putBoolean(
                    EXTRA_MUTATION_READY,
                    envelope.installSecret != null && envelope.capability != null,
                )
                putBoolean(
                    EXTRA_MUTATION_PENDING,
                    envelope.pending != null || envelope.reservation != null,
                )
                putLong(EXTRA_CAPABILITY_REVISION, envelope.capability?.revision ?: 0L)
                putBoolean(EXTRA_CAPABILITY_ENABLED, envelope.capability?.enabled == true)
                putLong(
                    EXTRA_CAPABILITY_EXPIRES_AT,
                    envelope.capability?.expiresAtUnix ?: Long.MIN_VALUE,
                )
                credential?.let {
                    putString(EXTRA_DEVICE_ID, it.deviceId)
                    putLong(EXTRA_EXPIRES_AT_UNIX, it.expiresAtUnix)
                }
            },
        )
        if (logoutPending) {
            promoteToForeground()
            resumeDurableWorkAfterRedundantBarrier()
        } else {
            stopIfIdle()
        }
    }

    private fun handleRotateBackground(intent: Intent) {
        val receiver = intent.resultReceiver()
        val expectedRevision = intent.getLongExtra(EXTRA_CREDENTIAL_REVISION, -1)
        submitCredentialTask {
            try {
                rotateBackgroundCredential(expectedRevision)
                receiver.sendSuccess()
            } catch (error: BackgroundConnectionException) {
                receiver.sendError(error.code)
            } catch (error: CredentialRotationFailure) {
                receiver.sendError(error.code)
            } catch (_: Throwable) {
                receiver.sendError("background_credential_rotation_failed")
            } finally {
                stopIfIdle()
            }
        }
    }

    private fun handleProvisionBackground(intent: Intent) {
        val receiver = intent.resultReceiver()
        val ownerOperation = try {
            NativeOwnerOperation.fromJson(JSONObject(requireNotNull(intent.getStringExtra(EXTRA_OWNER_OPERATION))))
        } catch (_: Throwable) { receiver.sendError("background_owner_scope_mismatch"); return }
        val networkDeadline = ownerOperation.networkDeadlineNanos()
        val request = try {
            require(intent.getIntExtra(EXTRA_API_VERSION, 0) == TUNNEL_API_VERSION)
            val store = AndroidBackgroundCredentialStores.open(applicationContext)
            val current = store.read().credentialOrThrow()
            BackgroundUiProvisionRequest(
                expectedRevision = intent.getLongExtra(EXTRA_CREDENTIAL_REVISION, -1),
                deviceId = requireNotNull(intent.getStringExtra(EXTRA_DEVICE_ID)),
                panelBase = requireNotNull(intent.getStringExtra(EXTRA_PANEL_BASE)),
                accessToken = requireNotNull(intent.getStringExtra(EXTRA_ACCESS_TOKEN)),
                installSecret = requireNotNull(intent.getStringExtra(EXTRA_INSTALL_SECRET)),
                installGeneration = current.generationForProvision(),
                capability = BackgroundCapabilitySnapshot(
                    revision = intent.getLongExtra(EXTRA_CAPABILITY_REVISION, -1),
                    enabled = intent.getBooleanExtra(EXTRA_CAPABILITY_ENABLED, false),
                    dns46Dot = intent.getStringExtra("dns46_dot_json")?.let { Dns46DotMetadata.fromJson(JSONObject(it)) },
                    expiresAtUnix = Instant.parse(
                        requireNotNull(intent.getStringExtra(EXTRA_CAPABILITY_EXPIRES_AT)),
                    ).epochSecond,
                ),
                ownerScope = ownerOperation.scope,
            )
        } catch (error: CredentialRotationFailure) {
            receiver.sendError(error.code)
            stopIfIdle()
            return
        } catch (_: Throwable) {
            receiver.sendError("invalid_background_credential")
            stopIfIdle()
            return
        }
        backgroundCredentialProvisionInFlight.set(true)
        submitCredentialTask {
            var provisioned = false
            try {
                val store = AndroidBackgroundCredentialStores.open(applicationContext)
                val begun = store.beginProvisionOperation(request, ownerOperation).credentialOrThrow()
                require(ownerOperation.scope.deviceId == request.deviceId)
                store.withOwnerOperation(ownerOperation) {
                    val operations = BackgroundOperationClient(BackgroundHttpApiTransport(
                        ownerProvisionDeadlineNanos = networkDeadline,
                        checkProvisionOwner = {
                            val ownerState = store.read()
                            if (ownerState is CredentialStoreResult.Failure) throw BackgroundConnectionException(ownerState.code)
                        },
                        watchProvisionNetwork = ::watchProvisionNetworkLoss,
                    ))
                    provisionOwnedBackgroundCredential(
                        store,
                        request.copy(expectedRevision = begun.revision),
                        requireNotNull(intent.getStringExtra(EXTRA_OWNER_PROVISION_MODE)),
                        System.currentTimeMillis() / 1_000,
                        provision = { scopedRequest ->
                            provisionBackgroundCredential(
                                store = store,
                                request = scopedRequest,
                                nowUnix = System.currentTimeMillis() / 1_000,
                                operationIds = { UUID.randomUUID().toString() to UUID.randomUUID().toString() },
                                prepare = operations::prepareTokenWithBearer,
                                activate = operations::activateToken,
                            )
                        },
                        rotate = { revision ->
                            try { rotateBackgroundCredential(revision, operations, provisionRead) } catch (error: CredentialRotationFailure) {
                                throw BackgroundConnectionException(error.code)
                            }
                        },
                        legacy = operations::legacyTokenWithBearer,
                    )
                    store.read().credentialOrThrow()
                }
                provisioned = true
                runCatching { AutomaticDiagnostics.credentialUpdated(applicationContext) }
                    .onFailure {
                        TunnelLog.warning("diagnostics.credential_update_failed", error = it)
                    }
                receiver.sendSuccess()
            } catch (error: BackgroundConnectionException) {
                receiver.sendError(error.code)
            } catch (error: CredentialRotationFailure) {
                TunnelLog.warning("background.provision_failed", error.code)
                receiver.sendError(error.code)
            } catch (_: Throwable) {
                receiver.sendError("background_credential_provision_failed")
            } finally {
                backgroundCredentialProvisionInFlight.set(false)
                if (provisioned) connectionIntentCoordinator.credentialProvisioningCompleted()
                resumeDurableWorkAfterRedundantBarrier()
                stopIfIdle()
            }
        }
    }

    private fun watchProvisionNetworkLoss(onLost: (Set<InetAddress>) -> Unit): AutoCloseable {
        val monitor = PhysicalNetworks(applicationContext, observePhysicalAddresses = true)
        runCatching {
            val initial = monitor.snapshotState()
            var observedAddresses = initial.localAddresses
            monitor.start(initial) { current ->
                observedAddresses = observedAddresses + current.localAddresses
                // Android's validation can lag a usable route to the panel.
                if (current.available) onLost(observedAddresses - current.localAddresses)
            }
        }.onFailure { monitor.stop() }
        return AutoCloseable { monitor.stop() }
    }

    private fun rotateBackgroundCredential(
        expectedRevision: Long,
        operations: BackgroundOperationClient = BackgroundConnectionClient.operations,
        freshRead: ProvisionCapabilityRead? = null,
    ) {
        val store = AndroidBackgroundCredentialStores.open(applicationContext)
        var envelope = store.read().credentialOrThrow()
        if (envelope.revision != expectedRevision) {
            throw CredentialRotationFailure("background_credential_revision_conflict")
        }
        if (envelope.logoutState != null) {
            throw CredentialRotationFailure("background_credential_logout_pending")
        }
        var credential = envelope.active
            ?: throw CredentialRotationFailure("background_credential_active_absent")
        val installSecret = envelope.installSecret
            ?: throw CredentialRotationFailure("background_credential_unavailable")
        val nowUnix = System.currentTimeMillis() / 1_000

        if (envelope.pending == null && envelope.reservation == null) {
            val capability = refreshBackgroundCapability(envelope.capability, nowUnix) {
                operations.capabilities(credential)
            }
            envelope = store.updateCapability(envelope.revision, capability).credentialOrThrow()
            synchronizeRedundantCapability(requireNotNull(envelope.capability))
            if (!capability.enabled || capability.expiresAtUnix <= nowUnix) return
            if (credential.expiresAtUnix > nowUnix + BACKGROUND_REFRESH_WINDOW_SECONDS) {
                if (envelope.capability == capability) freshRead?.remember(envelope)
                return
            }
        }

        val preparedState = prepareBackgroundTokenDurably(
            store = store,
            envelope = envelope,
            credential = credential,
            installSecret = installSecret,
            nowUnix = nowUnix,
            operationIds = { UUID.randomUUID().toString() to UUID.randomUUID().toString() },
            prepare = operations::prepareToken,
        )
        envelope = preparedState.envelope
        val pending = preparedState.pending

        credential = stagedBackgroundCredential(envelope, pending)
        val activation = try {
            operations.activateToken(credential, pending, installSecret)
        } catch (error: BackgroundConnectionException) {
            if (error.code == "activation_not_applied") {
                store.discardNotApplied(
                    envelope.revision,
                    pending.activationOperationId,
                ).credentialOrThrow()
            }
            throw error
        }
        store.promotePending(
            expectedRevision = envelope.revision,
            activationOperationId = pending.activationOperationId,
            activeExpiresAtUnix = activation.activeExpiresAtUnix,
        ).credentialOrThrow()
    }

    private fun synchronizeRedundantCapability(capability: BackgroundCapabilitySnapshot) {
        val recovery = recoveryStore.read()
        val transaction = activeRedundantTransactionForCurrentWork(
            recovery = recovery,
            expectedStartOperationId = null,
        )
        if (!redundantCapabilityRequiresStandbyRelease(capability, transaction)) return
        redundantWork.execute {
            val current = activeRedundantTransactionForCurrentWork(
                recovery = recoveryStore.read(),
                expectedStartOperationId = requireNotNull(transaction).startOperationId,
            )
            val released = runCatching {
                requireNotNull(current)
                (redundantOwnerForOperation(current.startOperationId)
                    ?: ensureRedundantCoordinator(current))
                    .releaseStandby()
            }.onFailure {
                TunnelLog.warning("redundant.capability_release_failed", error = it)
            }.getOrDefault(false)
            if (!released) TunnelLog.warning("redundant.capability_release_pending")
        }
    }

    private fun handleRecoverBackgroundSession(intent: Intent) {
        val receiver = intent.resultReceiver()
        val installSecret = intent.getStringExtra(EXTRA_INSTALL_SECRET) ?: run {
            receiver.sendError("invalid_background_recovery")
            stopIfIdle()
            return
        }
        submitCredentialTask {
            var activated = false
            try {
                val store = AndroidBackgroundCredentialStores.open(applicationContext)
                val ownerOperation = NativeOwnerOperation.fromJson(JSONObject(requireNotNull(intent.getStringExtra(EXTRA_OWNER_OPERATION))))
                admitBackgroundRecovery(store, ownerOperation)
                val operations = if (ownerOperation.scope.slot == "latest") {
                    BackgroundOperationClient(BackgroundHttpApiTransport(
                        ownerProvisionDeadlineNanos = ownerOperation.networkDeadlineNanos(),
                    ))
                } else BackgroundConnectionClient.operations
                val recovered = store.withOwnerOperation(ownerOperation) {
                    val credential = backgroundCredentialForSessionRecovery(store) { envelope ->
                        provisionBackgroundCredential(
                            store = store,
                            request = BackgroundUiProvisionRequest(
                                expectedRevision = envelope.revision,
                                deviceId = requireNotNull(envelope.deviceId),
                                panelBase = requireNotNull(envelope.panelBase),
                                accessToken = "pending-activation-replay",
                                installSecret = installSecret,
                                installGeneration = requireNotNull(envelope.installGeneration),
                                capability = envelope.capability
                                    ?: BackgroundCapabilitySnapshot(0, false, 1),
                                ownerScope = ownerOperation.scope,
                            ),
                            nowUnix = System.currentTimeMillis() / 1_000,
                            operationIds = { error("pending activation must not mint operation IDs") },
                            prepare = { _, _, _, _ ->
                                error("pending activation must not prepare another token")
                            },
                            activate = operations::activateToken,
                        ).also { activated = true }
                    }
                    val result = operations.recoverSession(
                        credential,
                        installSecret,
                    )
                    store.read().credentialOrThrow()
                    result
                }
                receiver?.send(
                    SERVICE_RESULT_OK,
                    Bundle().apply {
                        putString(EXTRA_AUTH_RESPONSE, recovered.responseJson)
                    },
                )
            } catch (error: BackgroundConnectionException) {
                receiver.sendError(error.code)
            } catch (error: CredentialRotationFailure) {
                receiver.sendError(error.code)
            } catch (_: Throwable) {
                receiver.sendError("invalid_background_recovery")
            } finally {
                // A cold recovery can finish a lost activation before any UI
                // provision. Wake this device's queue after replying to the owner.
                if (activated) {
                    runCatching { AutomaticDiagnostics.credentialUpdated(applicationContext) }
                        .onFailure { TunnelLog.warning("diagnostics.credential_update_failed", error = it) }
                }
                stopIfIdle()
            }
        }
    }

    private fun handleClearBackground(intent: Intent) {
        candidateProbeCache.invalidateNetwork()
        discardPendingQuickStart()
        if (TunnelRuntime.clearBackgroundCredential(applicationContext)) {
            intent.resultReceiver().sendSuccess()
        } else {
            intent.resultReceiver().sendError("background_storage_unavailable")
        }
        stopIfIdle()
    }

    private fun handleClearQuickPlan(intent: Intent) {
        // A delayed Logout command must not wipe a plan saved after recovery.
        if (SystemClock.elapsedRealtime() >= intent.getLongExtra(EXTRA_QUICK_CLEAR_DEADLINE, Long.MAX_VALUE)) {
            intent.resultReceiver().sendError("tunnel_service_timeout")
            stopIfIdle()
            return
        }
        val epoch = intent.getStringExtra(EXTRA_QUICK_PLAN_EPOCH)
        val planCleared = if (epoch == null) {
            TunnelRuntime.clearQuickPlan(applicationContext)
        } else {
            val cleared = runCatching { QuickTunnelPlanStore.clearPrevious(applicationContext, epoch) }
            if (cleared.getOrNull() == false) {
                intent.resultReceiver().sendError("runtime_start_cancelled")
                stopIfIdle()
                return
            }
            cleared.getOrDefault(false)
        }
        // app_unbind_peer clears this plan in the VPN process after the
        // panel accepts unbind. A new peer can have the same endpoints.
        candidateProbeCache.invalidateNetwork()
        val stateCleared = QuickTunnelController.clearStateChange(applicationContext)
        if (planCleared && stateCleared) {
            intent.resultReceiver().sendSuccess()
        } else {
            intent.resultReceiver().sendError("quick_state_persist_failed")
        }
        stopIfIdle()
    }

    private fun handleUpdateQuickDns(intent: Intent) {
        val dnsServers = intent.getStringArrayListExtra(EXTRA_DNS_SERVERS) ?: arrayListOf()
        val updated = runCatching {
            TunnelRuntime.updateQuickDns(applicationContext, dnsServers)
        }.getOrDefault(false)
        if (updated) {
            intent.resultReceiver().sendSuccess()
        } else {
            intent.resultReceiver().sendError("quick_state_persist_failed")
        }
        stopIfIdle()
    }

    private fun handlePrepareQuickPlan(intent: Intent) {
        val result = runCatching {
            check(intent.getIntExtra(EXTRA_API_VERSION, 0) == TUNNEL_API_VERSION)
            val deviceId = canonicalUuid(intent.getStringExtra(EXTRA_DEVICE_ID))
            val credential = BackgroundCredentialStore.load(applicationContext)
            check(credential != null && credential.deviceId == deviceId) { "background_owner_scope_mismatch" }
            val connection = requireNotNull(intent.getBundleExtra(EXTRA_QUICK_CONNECTION)).toQuickConnection()
            require(connection.leaseId.isEmpty())
            require(connection.layer in setOf("tic", "stray"))
            require(connection.ticConnectionMode in setOf("personal", "dynamic"))
            require(connection.routeMode in setOf("standalone", "via_tak"))
            require(connection.egressMode in setOf("ipv4", "prefer_ipv6"))
            connection.reserveEnabled = if (intent.hasExtra(EXTRA_RESERVE_PREFERENCE) &&
                (connection.layer == "stray" || connection.ticConnectionMode == "dynamic")) {
                intent.getBooleanExtra(EXTRA_RESERVE_PREFERENCE, false)
            } else null
            val options = normalizeAndroidTunnelOptions(Build.VERSION.SDK_INT,
                requireNotNull(intent.getBundleExtra(EXTRA_OPTIONS)).toTunnelOptions()).toTunnelOptionsArgs()
            check(QuickTunnelPlanStore.prepareForNextStart(
                applicationContext, QuickTunnelTemplate(options, connection),
                intent.getStringExtra(EXTRA_QUICK_PLAN_EPOCH).orEmpty(),
            ))
        }
        if (result.isSuccess) intent.resultReceiver().sendSuccess()
        else intent.resultReceiver().sendError("quick_plan_preparation_failed")
        stopIfIdle()
    }

    private fun handleTakeStateChange(intent: Intent) {
        val revision = QuickTunnelController.takeStateChangeRevision(applicationContext)
        intent.resultReceiver()?.send(
            SERVICE_RESULT_OK,
            Bundle().apply {
                putBoolean(EXTRA_CHANGED, revision > 0L)
                putLong(EXTRA_STATE_CHANGE_REVISION, revision)
            },
        )
        stopIfIdle()
    }

    private fun handleAcknowledgeStateChange(intent: Intent) {
        val result = QuickTunnelController.acknowledgeStateChange(
            applicationContext,
            intent.getLongExtra(EXTRA_STATE_CHANGE_REVISION, 0L),
        )
        if (result.saved) {
            intent.resultReceiver()?.send(
                SERVICE_RESULT_OK,
                Bundle().apply {
                    putLong(EXTRA_STATE_CHANGE_REVISION, result.pendingRevision)
                },
            )
        } else {
            intent.resultReceiver().sendError("quick_state_persist_failed")
        }
        stopIfIdle()
    }

    override fun onRevoke() {
        killSwitchError = "vpn_permission_revoked"
        runCatching {
            if (killSwitchPreference.enabled) recordKillSwitch("permission", "failed", "vpn_permission_revoked")
        }
        releaseProtection(permanent = true)
        updateKillSwitchNotification()
        discardPendingQuickStart()
        statusEndpoint.close()
        TunnelLog.warning("service.vpn_revoked")
        idleStopDebouncer.cancel()
        runCatching { AutomaticDiagnostics.onTunnelStopped(applicationContext) }
            .onFailure { TunnelLog.warning("diagnostics.lifecycle_failed", error = it) }
        val pendingStartOperationId = redundantStartOperation.cancelPending()
        val installedOwner = redundantVpnOwnerSlot.snapshot()
        val inMemoryOperationId = inMemoryRedundantStopOperationId(
            pendingStopOperationId = pendingRedundantStop?.startOperationId,
            pendingStartOperationId = pendingStartOperationId,
            ownerStartOperationId = installedOwner?.startOperationId,
        )
        if (!redundantRevokeLifecycle.begin()) return
        if (inMemoryOperationId != null) {
            beginRedundantRevoke(inMemoryOperationId, installedOwner)
            return
        }
        resolveRedundantStopFromMemoryOrRecovery(
            resolveInMemoryOperationId = {
                inMemoryRedundantStopOperationId(
                    pendingStopOperationId = pendingRedundantStop?.startOperationId,
                    pendingStartOperationId = redundantStartOperation.cancelPending()
                        ?: pendingStartOperationId,
                    ownerStartOperationId = redundantVpnOwnerSlot.snapshot()?.startOperationId,
                )
            },
        ) { lookup ->
            val currentOwner = redundantVpnOwnerSlot.snapshot()
            if (lookup.operationId != null) {
                beginRedundantRevoke(lookup.operationId, currentOwner)
            } else {
                routeLegacyOrUnreadableVpnRevoke(
                    lookup.recovery
                        ?: RecoveryStoreResult.Failure("redundant_recovery_read_failed"),
                )
            }
        }
    }

    private fun beginRedundantRevoke(
        redundantStopOperationId: String,
        installedOwner: InstalledRedundantVpnOwner?,
    ) {
        beginFailClosedRedundantStop(
            redundantStopOperationId,
            installedOwner?.takeIf {
                it.startOperationId == redundantStopOperationId
            }?.owner,
        )
        retryPendingRedundantStop()
        QuickTunnelController.updateState(
            applicationContext,
            SessionState.STOPPING,
            desiredActive = null,
            changed = true,
        )
    }

    private fun routeLegacyOrUnreadableVpnRevoke(
        recovery: RecoveryStoreResult<AndroidRecoveryEnvelope>,
    ) {
        redundantRevokeLifecycle.cleanupFinished()
        val routed = routeVpnProcessRevoke(recovery, redundantVpnOwner) {
            val disposition = routeAndroidVpnRevoke(
                dispatch = connectionIntentDispatch,
                coordinator = connectionIntentCoordinator,
                runtimeFence = connectionIntentRuntimeFence,
                updateStopping = {
                    QuickTunnelController.updateState(
                        applicationContext,
                        SessionState.STOPPING,
                        desiredActive = null,
                        changed = true,
                    )
                },
                resumePendingWork = ::ensureConnectionIntentRunningAfterRedundantBarrier,
                stopLocalRuntime = TunnelRuntime.state() != SessionState.STOPPED,
            )
            (disposition.cancelled as? AndroidCoordinatorResult.Failure)?.let {
                TunnelLog.warning("service.vpn_revoke_cancel_failed", it.code)
            }
            applyAndroidVpnRevokeLifecycle(disposition) {
                redundantRevokeLifecycle.completeFramework(::invokeFrameworkVpnRevoke)
            }
        }
        if (!routed) {
            TunnelLog.warning("service.vpn_revoke_v2_owner_unavailable")
            redundantRevokeLifecycle.completeFramework(::invokeFrameworkVpnRevoke)
        }
    }

    private fun vpnAuthorityCurrent(): Boolean =
        (runtimeHost as? ru.nelomai.runtime.v1.RuntimeVpnAuthorityV1)?.vpnAuthorityCurrent() != false

    internal fun localTransportClosed(): Boolean {
        // GoBackend may still be in awgTurnOff or an earlier awgTurnOn may own
        // the detached fd before publishing its handle.
        if (serviceDestroyed) {
            if (nativeDestroyBarrier?.isDone != true) return false
        } else if (TunnelRuntime.state() != SessionState.STOPPED) return false
        if (retainedRedundantOwnerCleanup.hasPending()) return false
        val installed = redundantVpnOwnerSlot.snapshot() ?: return true
        return pendingRedundantStop?.let { it.startOperationId == installed.startOperationId && it.localClosed } == true
    }

    /** Installed by the native/panel adapter in this dedicated :vpn process. */
    internal fun installRedundantVpnOwner(
        owner: RedundantVpnProcessOwner?,
        startOperationId: String? = null,
    ) {
        restoreHandler.removeCallbacks(redundantHealthTick)
        val previous = redundantVpnOwnerSlot.install(owner, startOperationId)?.owner
        if (previous !== owner) previous?.let(::closeOrRetainRedundantOwner)
        if (owner == null) {
            redundantPhysicalNetworks?.stop()
            redundantPhysicalNetworks = null
        }
        if (owner != null) restoreHandler.post(redundantHealthTick)
    }

    private fun invokeFrameworkVpnRevoke() {
        super.onRevoke()
    }

    override fun onTaskRemoved(rootIntent: Intent?) {
        TunnelLog.info("service.ui_task_removed")
        runCatching {
            VpnTaskRemovalLiveness.schedule(applicationContext) {
                shouldScheduleTaskRemovalLiveness(QuickTunnelController.desiredActiveSnapshot(applicationContext),
                    TunnelRuntime.state(), redundantVpnOwnerSlot.snapshot() != null || redundantStartOperation.hasPending())
            }
        }.onFailure { error ->
            TunnelLog.warning("service.task_removal_liveness_schedule_failed", error = error)
        }
        runCatching { AutomaticDiagnostics.onUiTaskRemoved(applicationContext) }
            .onFailure { TunnelLog.warning("diagnostics.memory_snapshot_failed", error = it) }
        super.onTaskRemoved(rootIntent)
    }

    override fun onDestroy() {
        restoreHandler.removeCallbacks(recheckSystemStop)
        restoreHandler.removeCallbacks(killSwitchNoticeDue)
        synchronized(localStopFallbackLock) {
            localStopFallbackScope = null
            localStopFallback?.cancel(false)
            localStopFallback = null
        }
        releaseProtection(permanent = true)
        statusEndpoint.close()
        if (statusSelectionDelegate.isInitialized()) statusSelectionDelegate.value.close()
        serviceDestroyed = true
        if (activeService === this) activeService = null
        serviceCallbackGate.close()
        val pendingStartOperationId = redundantStartOperation.cancelPending()
        val installedOwner = redundantVpnOwnerSlot.snapshot()
        val redundantStopOperationId = pendingRedundantStop?.startOperationId
            ?: pendingStartOperationId
            ?: installedOwner?.startOperationId
        redundantStopOperationId?.let { operationId ->
            beginFailClosedRedundantStop(
                operationId,
                installedOwner?.takeIf { it.startOperationId == operationId }?.owner,
            )
        }
        idleStopDebouncer.cancel()
        cancelRestoreRetry()
        restoreHandler.removeCallbacks(logoutRetry)
        restoreHandler.removeCallbacks(quickStartCapabilityRetry)
        cancelUnreadableRecoveryRetry()
        redundantTotalLossRetry.cancel()
        restoreHandler.removeCallbacks(redundantHealthTick)
        val revokePending = redundantRevokeLifecycle.hasPendingCleanup()
        if (redundantRevokeLifecycle.needsFrameworkCompletion()) {
            redundantRevokeLifecycle.completeFramework(::invokeFrameworkVpnRevoke)
        }
        if (!revokePending && pendingRedundantStop == null &&
            !redundantStopLookupBarrier.hasPending()
        ) {
            installRedundantVpnOwner(null)
        }
        requestConnectionIntentServiceRecoveryIfNeeded("destroy")
        credentialExecutor.shutdownNow()
        when {
            pendingRedundantStop != null -> Unit
            revokePending -> redundantExecutor.shutdown()
            redundantStopLookupBarrier.hasPending() -> redundantExecutor.shutdown()
            retainedRedundantOwnerCleanup.hasPending() -> redundantExecutor.shutdown()
            else -> redundantExecutor.shutdownNow()
        }
        runCatching { AutomaticDiagnostics.onTunnelStopped(applicationContext) }
            .onFailure { TunnelLog.warning("diagnostics.lifecycle_failed", error = it) }
        TunnelRuntime.serviceDestroyed()
        AndroidSplitTunnel.clear()
        TunnelLog.info("service.destroyed")
        val idleMemory = runCatching {
            automaticDiagnosticsCurrentProcessMemory(applicationContext)
        }.getOrNull()
        super.onDestroy()
        TunnelRuntime.releaseBackend()
        nativeDestroyBarrier = TunnelRuntime.nativeOperationsBarrier()
        serviceReady = CompletableFuture()
        scheduleIdleProcessRecycle(idleMemory)
    }

    private fun scheduleIdleProcessRecycle(memory: AutomaticDiagnosticsProcessMemory?) {
        if (tunRetention.hasTun()) return
        if (redundantStartBlocked()) return
        if (!shouldRecycleIdleVpnProcess(
                TunnelRuntime.state(),
                QuickTunnelController.desiredActive(applicationContext),
                RuntimeDispatchGuard.hasPending(),
            )
        ) {
            return
        }
        if (hasPendingOrUnknownRecoveryWork()) {
            return
        }
        TunnelLog.info(
            "service.process_recycle_scheduled",
            mapOf(
                "rss_bytes" to memory?.residentBytes,
                "pss_bytes" to memory?.proportionalBytes,
            ),
        )
        val processId = Process.myPid()
        var attempts = 0
        var dispatchRevision = RuntimeDispatchGuard.completedRevision()
        lateinit var recycle: Runnable
        recycle = Runnable {
            if (tunRetention.hasTun() || serviceGeneration != VPN_PROCESS_SERVICE_GENERATION.get() ||
                activeService != null ||
                TunnelRuntime.state() != SessionState.STOPPED ||
                QuickTunnelController.desiredActive(applicationContext)
            ) {
                return@Runnable
            }
            // The tile can finish dispatch before Android delivers CREATE_SERVICE.
            // Require one quiet interval before recycling, even on a retry.
            val pending = RuntimeDispatchGuard.hasPending()
            val completed = RuntimeDispatchGuard.completedRevision()
            val dispatchBusy = pending || completed != dispatchRevision
            dispatchRevision = completed
            if (!dispatchBusy && hasPendingOrUnknownRecoveryWork()) return@Runnable
            if (dispatchBusy || (attempts < 6 && AutomaticDiagnostics.hasActiveUpload())) {
                if (!dispatchBusy) attempts += 1
                restoreHandler.postDelayed(recycle, IDLE_PROCESS_RECYCLE_DELAY_MILLIS)
                return@Runnable
            }
            TunnelLog.info("service.process_recycled")
            Process.killProcess(processId)
        }
        restoreHandler.postDelayed(recycle, IDLE_PROCESS_RECYCLE_DELAY_MILLIS)
    }

    private fun stopFromTile(revision: Long, receiver: ResultReceiver?) {
        val stopped = connectionIntentCoordinator.cancelCurrentForQuickToggle(revision, pendingRedundantStop?.tombstone)
        if (stopped !is AndroidCoordinatorResult.Accepted) {
            receiver.sendError((stopped as AndroidCoordinatorResult.Failure).code)
            stopIfIdle()
            return
        }
        pendingQuickStart = null
        cancelRestoreRetry()
        val transaction = stopped.envelope.redundantTransaction
        if (transaction != null) {
            performRedundantQuickStop(transaction.startOperationId, receiver, transaction.stopOperationId)
        } else {
            connectionIntentAdmission.invalidate()
            connectionIntentDispatch.invalidate()
            finishQuickStop(stopped, receiver)
        }
    }

    private fun performBackgroundToggle(receiver: ResultReceiver? = null, stopOnly: Boolean = false) {
        // Seal any legacy projection first; the actual desired/generation pair below
        // comes from one encrypted recovery-envelope read.
        QuickTunnelController.desiredActive(applicationContext)
        val pendingStartOperationId = redundantStartOperation.cancelPending()
        val installedOwner = redundantVpnOwnerSlot.snapshot()
        inMemoryRedundantStopOperationId(
            pendingStopOperationId = pendingRedundantStop?.startOperationId,
            pendingStartOperationId = pendingStartOperationId,
            ownerStartOperationId = installedOwner?.startOperationId,
        )?.let { operationId ->
            performRedundantQuickStop(operationId, receiver)
            return
        }
        if (redundantStartBlocked()) {
            receiver.sendError("redundant_stop_pending")
            schedulePendingRedundantStopRetry()
            return
        }
        var deferredStart: RecoveryStoreResult<AndroidQuickToggleDispatch>? = null
        dispatchWithRedundantStopLookupBarrier(
            dispatcher = redundantWork,
            fallbackDispatcher = VPN_PROCESS_CLEANUP_WORK,
            barrier = redundantStopLookupBarrier,
            resolveInMemory = {
                inMemoryRedundantStopOperationId(
                    pendingStopOperationId = pendingRedundantStop?.startOperationId,
                    pendingStartOperationId = redundantStartOperation.cancelPending(),
                    ownerStartOperationId = redundantVpnOwnerSlot.snapshot()?.startOperationId,
                )?.let { operationId ->
                    RecoveryStoreResult.Success(
                        AndroidQuickToggleDispatch.RedundantStop(operationId),
                    )
                }
            },
            resolveDurable = {
                connectionIntentCoordinator.quickToggle(connectionIntentDispatch, stopOnly)
            },
            postToCaller = { action -> restoreHandler.post { action() } },
            complete = { result ->
                if (result is RecoveryStoreResult.Success &&
                    result.value is AndroidQuickToggleDispatch.Start
                ) {
                    deferredStart = result
                } else {
                    applyBackgroundToggleResult(result, receiver)
                }
            },
            onBegin = ::invalidateConnectionIntentStarts,
            onRejected = {
                receiver.sendError("redundant_recovery_dispatch_rejected")
            },
            afterComplete = {
                deferredStart?.let { applyBackgroundToggleResult(it, receiver) }
                resumeDurableWorkAfterRedundantBarrier()
            },
        )
    }

    private fun applyBackgroundToggleResult(
        result: RecoveryStoreResult<AndroidQuickToggleDispatch>,
        receiver: ResultReceiver?,
        queuedRequest: AndroidPendingQuickStart? = null,
    ) {
        val quickDispatch = when (result) {
            is RecoveryStoreResult.Success -> result.value
            is RecoveryStoreResult.Failure -> {
                redundantVpnOwnerSlot.snapshot()?.startOperationId?.let { operationId ->
                    performRedundantQuickStop(operationId, receiver)
                    return
                }
                receiver.sendError(result.code)
                stopIfIdle()
                return
            }
        }
        when (val dispatch = quickDispatch) {
            is AndroidQuickToggleDispatch.Start -> {
                val admissionTicket = connectionIntentAdmission.snapshot()
                connectionIntentDispatch.dispatchStartMutation(
                    credentialExecutor,
                    dispatch.ticket,
                    onComplete = { restoreHandler.post { stopIfIdle() } },
                ) {
                    if (!connectionIntentAdmission.isCurrent(admissionTicket) ||
                        redundantStartBlocked()
                    ) {
                        receiver.sendError("redundant_stop_pending")
                        schedulePendingRedundantStopRetry()
                        return@dispatchStartMutation
                    }
                    val credential = BackgroundCredentialStore.load(applicationContext)
                    val quick = QuickTunnelPlanStore.loadTemplate(applicationContext)
                    val quickTemplate = try {
                        if (credential == null) {
                            null
                        } else {
                            quick?.let {
                                quickConnectionIntentTemplate(
                                    deviceId = credential.deviceId,
                                    quick = it,
                                    androidApiLevel = Build.VERSION.SDK_INT,
                                )
                            }
                        }
                    } catch (_: Throwable) {
                        null
                    }
                    val retryingCapabilities = queuedRequest?.capabilityRetryAtElapsedMillis ==
                        AndroidPendingQuickStart.CAPABILITY_RETRY_CLAIMED
                    when (val accepted = executeDispatchedQuickStart(
                        dispatch = connectionIntentDispatch,
                        start = dispatch,
                        selectPolicy = {
                            if (retryingCapabilities) {
                                AndroidQuickStartPolicy.RECOVERY
                            } else if (quickTemplate == null) {
                                AndroidQuickStartPolicy.LEGACY
                            } else if (queuedRequest != null && quickTemplate.reserveEnabled != null) {
                                // This explicit v2 plan cannot run on the legacy path.
                                // beginExplicitConnectionIntent validates live capability before commit.
                                AndroidQuickStartPolicy.RECOVERY
                            } else {
                                selectQuickStartPolicy(
                                    store = AndroidBackgroundCredentialStores.open(
                                        applicationContext,
                                    ),
                                    template = quickTemplate,
                                    nowUnix = Instant.now().epochSecond,
                                    provisionInFlight = backgroundCredentialProvisionInFlight.get(),
                                    fetch = BackgroundConnectionClient::capabilities,
                                )
                            }
                        },
                        recoveryStart = {
                            if (quickTemplate == null || (retryingCapabilities && quickTemplate.reserveEnabled == null)) {
                                AndroidCoordinatorResult.Failure("connection_intent_invalid")
                            } else {
                                beginExplicitConnectionIntent(
                                    quickTemplate,
                                    dispatch.ticket,
                                    admissionTicket,
                                    expectedQuickStart = queuedRequest,
                                    fromQuickToggle = true,
                                )
                            }
                        },
                        legacyStart = {
                            if (!connectionIntentAdmission.isCurrent(admissionTicket) ||
                                redundantStartBlocked()
                            ) {
                                throw BackgroundConnectionException(
                                    "connection_intent_generation_conflict",
                                )
                            }
                            performLegacyBackgroundStart(receiver, queuedRequest = queuedRequest, ownerCurrent = {
                                vpnAuthorityCurrent() && connectionIntentAdmission.isCurrent(admissionTicket)
                            })
                        },
                    )) {
                        is AndroidQuickStartExecution.RecoveryAccepted -> {
                            if (!vpnAuthorityCurrent()) {
                                receiver.sendError("tunnel_start_cancelled")
                                return@dispatchStartMutation
                            }
                            QuickTunnelController.updateState(
                                applicationContext,
                                SessionState.STARTING,
                                desiredActive = null,
                            )
                            receiver?.send(
                                SERVICE_RESULT_OK,
                                connectionIntentServiceStatus(accepted.envelope).toBundle(),
                            )
                            scheduleConnectionIntentAttempt()
                        }
                        AndroidQuickStartExecution.LegacyStarted -> Unit
                        is AndroidQuickStartExecution.Failure -> {
                            if (!serviceCallbackGate.isOpen()) return@dispatchStartMutation
                            if (queuedRequest != null && quickTemplate?.reserveEnabled != null &&
                                queuedRequest.capabilityRetryAtElapsedMillis == null &&
                                accepted.code == "background_transport_unavailable" &&
                                recoveryStore.advanceQuickStartCapabilityRetry(
                                    queuedRequest, android.os.SystemClock.elapsedRealtime(), QUICK_START_RETRY_DELAY_MILLIS,
                                ) is RecoveryStoreResult.Success
                            ) {
                                TunnelLog.warning("quick_start.capability_retry_scheduled", accepted.code)
                                return@dispatchStartMutation
                            }
                            if (queuedRequest != null && !discardPendingQuickStart(queuedRequest, matchRetryState = true)) {
                                receiver.sendError("recovery_record_write_failed")
                                return@dispatchStartMutation
                            }
                            TunnelLog.warning("quick_start.dispatch_failed", accepted.code)
                            receiver.sendError(accepted.code)
                            if (queuedRequest != null || accepted.code == "connection_intent_generation_conflict") {
                                // A queued tap failed before it armed an intent. Its exact
                                // journal entry has been handled. Finish on the main looper
                                // where stopIfIdle observes any newer accepted tap.
                                TunnelPlugin.refreshQuickTile(applicationContext)
                            } else {
                                completeBackgroundAction(
                                    TunnelRuntime.state(),
                                    accepted.code,
                                    false,
                                    false,
                                )
                            }
                        }
                    }
                }
            }
            is AndroidQuickToggleDispatch.RedundantStop -> {
                performRedundantQuickStop(dispatch.startOperationId, receiver)
            }
            AndroidQuickToggleDispatch.Stop -> {
                connectionIntentAdmission.invalidate()
                when (val cancelled = cancelDispatchedConnectionIntent(connectionIntentDispatch) {
                    connectionIntentCoordinator.cancelCurrentForQuickToggle()
                }) {
                    is AndroidCoordinatorResult.Accepted -> finishQuickStop(cancelled, receiver)
                    is AndroidCoordinatorResult.Failure -> {
                        receiver.sendError(cancelled.code)
                        completeBackgroundAction(
                            TunnelRuntime.state(),
                            cancelled.code,
                            false,
                            false,
                        )
                    }
                }
            }
        }
    }

    private fun finishQuickStop(cancelled: AndroidCoordinatorResult.Accepted, receiver: ResultReceiver?) {
        connectionIntentRuntimeFence.cancelActive()
        val protectionReleased = releaseProtection()
        QuickTunnelController.updateState(applicationContext, SessionState.STOPPING, desiredActive = null)
        if (!protectionReleased) receiver.sendError("tunnel_cleanup_failed")
        else receiver?.send(SERVICE_RESULT_OK, connectionIntentServiceStatus(cancelled.envelope).toBundle())
        scheduleConnectionIntentAttempt()
    }

    private fun performRedundantQuickStop(
        startOperationId: String,
        receiver: ResultReceiver?,
        stopOperationId: String? = null,
    ) {
        invalidateConnectionIntentStarts()
        redundantStartOperation.cancel(startOperationId)
        val protectionReleased = releaseProtection()
        val tombstonePersisted = beginFailClosedRedundantStop(
            startOperationId,
            redundantOwnerForOperation(startOperationId),
            retainActivePeer = true,
            savedStopOperationId = stopOperationId,
        )
        if (!shouldAcknowledgeRedundantQuickStop(tombstonePersisted)) {
            receiver.sendError("redundant_stop_pending")
            return
        }
        if (!protectionReleased) {
            receiver.sendError("tunnel_cleanup_failed")
            return
        }
        readRecoveryOffMain { recovery ->
            when (recovery) {
                is RecoveryStoreResult.Success -> receiver?.send(
                    SERVICE_RESULT_OK,
                    redundantStoppingConnectionIntentStatus(recovery.value).toBundle(),
                )
                is RecoveryStoreResult.Failure -> receiver.sendError("redundant_stop_pending")
            }
        }
    }

    internal fun performLegacyBackgroundStart(
        receiver: ResultReceiver?,
        boundary: LegacyBackgroundStartServiceBoundary? = null,
        queuedRequest: AndroidPendingQuickStart? = null,
        ownerCurrent: () -> Boolean = ::vpnAuthorityCurrent,
    ) {
        val tunTicket = tunRetention.ticket()
        tunRetention.allowStart(tunTicket)
        val operation = boundary ?: LegacyBackgroundStartServiceBoundary(
            start = { onSuccess, onError ->
                TunnelRuntime.backgroundStart(applicationContext, onSuccess, onError, queuedRequest, ownerCurrent)
            },
            runtimeState = TunnelRuntime::state,
            durableDesiredActive = {
                QuickTunnelController.desiredActive(applicationContext)
            },
            complete = { state, errorCode, desiredActive ->
                completeBackgroundAction(
                    state,
                    errorCode,
                    restoring = false,
                    starting = true,
                    desiredActive = desiredActive,
                )
            },
            status = {
                (connectionIntentCoordinator.status() as? RecoveryStoreResult.Success)
                    ?.value
                    ?.let(::connectionIntentServiceStatus)
            },
        )
        operation.start(
            { state, _ ->
                if (!ownerCurrent()) throw TunnelOperationException("tunnel_start_cancelled")
                if (state == SessionState.RUNNING) confirmLegacyTun(tunTicket)
                // Start already armed its durable intent. Completion updates
                // the display, without replaying a stale desiredActive value.
                operation.complete(state, null, null)
                val status = operation.status()
                if (!ownerCurrent()) throw TunnelOperationException("tunnel_start_cancelled")
                if (status == null) {
                    receiver.sendError("recovery_record_read_failed")
                } else {
                    receiver?.send(
                        SERVICE_RESULT_OK,
                        status.toBundle(),
                    )
                }
            },
            { code ->
                if (!ownerCurrent()) {
                    receiver.sendError(code)
                    return@start
                }
                // Legacy can reject before it arms durable desiredActive (for
                // example when there is no plan). Finish only this accepted tap.
                if (queuedRequest != null && !discardPendingQuickStart(queuedRequest)) {
                    receiver.sendError("recovery_record_write_failed")
                    return@start
                }
                receiver.sendError(code)
                val state = operation.runtimeState()
                operation.complete(
                    state,
                    code,
                    legacyStartCallbackDesiredActive(
                        operation.durableDesiredActive(),
                        state,
                    ),
                )
            },
        )
    }

    private fun restoreDesiredTunnel(source: String) {
        val state = TunnelRuntime.state()
        if (!shouldRestoreDesiredTunnel(
            QuickTunnelController.desiredActive(applicationContext),
            state,
        )) {
            return
        }
        promoteToForeground()
        TunnelLog.info("service.restore_requested", mapOf("source" to source))
        scheduleConnectionIntentAttempt()
    }

    private fun ensureRunningFromDurableState(source: String, recovery: RecoveryStoreResult.Success<AndroidRecoveryEnvelope>) {
        if (routeConnectionIntentResumeThroughRedundantGate(recovery) || connectionIntentLifecycle.onEnsureRunning()) return
        if (!shouldEnterLegacyVpnRecovery(recovery)) {
            dispatchRedundantResume(recovery)
        } else {
            restoreDesiredTunnel(source)
        }
    }

    private fun handleManualRecovery(intent: Intent) {
        fun reportFailure(reason: String) {
            recordKillSwitch("recovery", "failed", reason)
            intent.resultReceiver().sendError("connection_intent_not_active")
        }
        val envelope = when (val recovery = recoveryStore.read()) {
            is RecoveryStoreResult.Success -> recovery.value
            is RecoveryStoreResult.Failure -> {
                reportFailure(killSwitchRecoveryReason(recovery.code))
                return
            }
        }
        if (!envelope.intent.desiredActive) {
            reportFailure("connection_intent_not_active")
            return
        }
        if (!tunRetention.hasTun()) {
            reportFailure("tun_unavailable")
            return
        }
        if (envelope.isTerminalConnectionIntent()) {
            val template = envelope.intent.template ?: run {
                reportFailure("recovery_template_missing")
                return
            }
            // Reuse explicit Start validation and serialization; never clear auth errors
            // or fabricate a successful prerequisite check merely because Retry was tapped.
            handleBeginConnectionIntent(Intent(ACTION_BEGIN_CONNECTION_INTENT)
                .putExtra(EXTRA_API_VERSION, TUNNEL_API_VERSION)
                .putExtra(EXTRA_DEVICE_ID, template.deviceId).putExtra(EXTRA_ACCOUNT_SCOPE, template.accountScope)
                .putExtra(EXTRA_LAYER, template.layer).putExtra(EXTRA_TIC_CONNECTION_MODE, template.ticConnectionMode)
                .putExtra(EXTRA_ROUTE_MODE, template.routeMode).putExtra(EXTRA_EGRESS_MODE, template.egressMode)
                .putExtra(EXTRA_ALLOW_ALTERNATE, template.allowAlternate)
                .putExtra(EXTRA_OPTIONS, template.options.toTunnelOptionsArgs().toBundle())
                .putExtra(EXTRA_RESULT_RECEIVER, intent.resultReceiver()))
            return
        }
        val physical = runCatching { PhysicalNetworks(applicationContext).snapshotState() }.getOrNull()
        if (physical != null) applyPluginPhysicalNetworks(physical.networks)
        if (envelope.redundantTransaction == null) scheduleConnectionIntentAttempt(wake = true)
        else if (redundantVpnOwnerSlot.snapshot() == null) dispatchRedundantResume(RecoveryStoreResult.Success(envelope))
        intent.resultReceiver().sendSuccess()
    }

    private fun handleEnsureRunning() {
        unreadableRecoveryRetriesExhausted = false
        handleEnsureRunning(recoveryStore.read())
    }

    private fun handleEnsureRunning(
        recovery: RecoveryStoreResult<AndroidRecoveryEnvelope>,
    ) {
        when (recovery) {
            is RecoveryStoreResult.Failure -> recordAutomaticKillSwitchRecovery(recovery.code)
            is RecoveryStoreResult.Success -> {
                recordAutomaticKillSwitchRecovery(null)
                unreadableRecoveryRetriesExhausted = false
                reconcileRetiredStops()
            }
        }
        if (continueQuickStartAfterInterruptedStop(recovery)) return
        routeAndroidEnsureRunning(
            recovery = recovery,
            route = {
                if (recovery is RecoveryStoreResult.Failure) {
                    false
                } else {
                    if (!ensureConnectionIntentRunningAfterRedundantBarrier()) {
                        if (!shouldEnterLegacyVpnRecovery(recovery)) {
                            dispatchRedundantResume(recovery)
                        } else {
                            restoreDesiredTunnel("ensure_running")
                        }
                    }
                    true
                }
            },
            hasPendingWork = {
                redundantStartBlocked() || connectionIntentLifecycle.hasPendingWork()
            },
            desiredActive = {
                (recovery as? RecoveryStoreResult.Success)?.value?.let {
                    it.redundantTransaction?.desiredActive ?: it.intent.desiredActive
                }
            },
            retryUnreadableStore = ::scheduleUnreadableRecoveryRetry,
            stopIfIdle = {
                cancelUnreadableRecoveryRetry()
                stopIfIdle()
            },
        )
    }

    private fun wasRejectedQuickStart(request: AndroidPendingQuickStart): Boolean =
        request.isSameTap(pendingQuickStartToClear.get()) || QuickTunnelController.wasRejectedTap(applicationContext, request)

    private fun discardPendingQuickStart(
        request: AndroidPendingQuickStart? = pendingQuickStart,
        matchRetryState: Boolean = false,
    ): Boolean {
        if (request == null) return true
        return when (val saved = recoveryStore.clearPendingQuickStart(request, matchRetryState)) {
            // The main looper refreshes the hint from the journal on completion.
            // This worker's snapshot could already predate a new explicit tap.
            is RecoveryStoreResult.Success -> true
            is RecoveryStoreResult.Failure -> {
                TunnelLog.warning("quick_start.clear_failed", saved.code)
                pendingQuickStartToClear.set(request)
                val recorded = QuickTunnelController.rememberRejectedTap(applicationContext, request)
                if (!recorded) {
                    TunnelLog.warning("quick_start.rejection_save_failed")
                }
                restoreHandler.post {
                    if (serviceCallbackGate.isOpen() && pendingQuickStartToClear.get() == request) {
                        scheduleUnreadableRecoveryRetry()
                    }
                }
                recorded
            }
        }
    }

    private fun continueQuickStartAfterInterruptedStop(recovery: RecoveryStoreResult<AndroidRecoveryEnvelope>): Boolean {
        val envelope = (recovery as? RecoveryStoreResult.Success)?.value ?: return false
        val request = envelope.pendingQuickStart
        pendingQuickStart = request
        if (request == null) return false
        if (request.isSameTap(pendingQuickStartToClear.get())) return true
        if (QuickTunnelController.wasRejectedTap(applicationContext, request)) {
            discardPendingQuickStart(request)
            return pendingQuickStartToClear.get() == request
        }
        val checkedAtElapsed = android.os.SystemClock.elapsedRealtime()
        val checkedAtWall = quickStartWallMillis()
        if (request.stopHistoryClockRewound(checkedAtWall, checkedAtElapsed) ||
            request.dispatchExpired(checkedAtElapsed)) {
            discardPendingQuickStart(request)
            return pendingQuickStartToClear.get() == request
        }
        val owner = ru.nelomai.client.RuntimeProcessSelection.vpnOwnerForStop()
        val expected = runCatching { ru.nelomai.client.RuntimeSelectionStore.decode(request.runtime) }.getOrNull()
        if (!vpnAuthorityCurrent() || owner == null || expected == null ||
            !ru.nelomai.client.RuntimeDispatchPolicy.mayRecoverLatestVpn(expected, owner) ||
            VpnService.prepare(applicationContext) != null) {
            discardPendingQuickStart()
            return false
        }
        val systemStopped = try {
            VpnTaskRemovalLiveness.systemStoppedSince(applicationContext, request.requestedAtMillis)
        } catch (error: RuntimeException) {
            recordAutomaticKillSwitchRecovery("android_stop_history_unavailable")
            TunnelLog.warning("service.system_stop_history_unavailable", error = error)
            if (!unreadableRecoveryRetriesExhausted) scheduleUnreadableRecoveryRetry()
            return true
        }
        if (systemStopped) {
            discardPendingQuickStart()
            return false
        }
        when (backgroundLogoutState()) {
            BackgroundLogoutReadState.PENDING -> {
                discardPendingQuickStart()
                return false
            }
            BackgroundLogoutReadState.UNREADABLE -> {
                if (!unreadableRecoveryRetriesExhausted) scheduleUnreadableRecoveryRetry()
                return true
            }
            BackgroundLogoutReadState.NONE -> Unit
        }
        unreadableRecoveryRetryAttempt = 0
        if (redundantStartBlocked()) return false
        if (resumeInterruptedRedundantStop(envelope)) return true
        if (hasDurableConnectionIntentWork(envelope)) return false
        if (connectionIntentDispatch.hasPendingWork()) return true
        val nowElapsed = android.os.SystemClock.elapsedRealtime()
        val retryAt = request.capabilityRetryAtElapsedMillis
        val dispatchedRequest = when {
            // Start the capability budget only after Stop/history is ready.
            retryAt == null -> request.copy(dispatchDeadlineElapsedMillis = nowElapsed + QUICK_START_DISPATCH_TIMEOUT_MILLIS)
            retryAt == AndroidPendingQuickStart.CAPABILITY_RETRY_CLAIMED -> {
                discardPendingQuickStart(request, matchRetryState = true)
                return request.isSameTap(pendingQuickStartToClear.get())
            }
            retryAt > nowElapsed -> {
                restoreHandler.removeCallbacks(quickStartCapabilityRetry)
                restoreHandler.postDelayed(quickStartCapabilityRetry, retryAt - nowElapsed)
                return true
            }
            else -> {
                val claimed = recoveryStore.advanceQuickStartCapabilityRetry(request, nowElapsed, QUICK_START_RETRY_DELAY_MILLIS)
                if (claimed !is RecoveryStoreResult.Success) {
                    if (!unreadableRecoveryRetriesExhausted) scheduleUnreadableRecoveryRetry()
                    return true
                }
                checkNotNull(claimed.value.pendingQuickStart)
            }
        }
        TunnelLog.info("quick_start.after_interrupted_stop_ready")
        val ticket = connectionIntentDispatch.start(envelope.intent.generation)
        applyBackgroundToggleResult(RecoveryStoreResult.Success(AndroidQuickToggleDispatch.Start(ticket)), null, dispatchedRequest)
        return true
    }

    private fun scheduleUnreadableRecoveryRetry() {
        if (!serviceCallbackGate.isOpen()) {
            requestConnectionIntentServiceRecoveryIfNeeded(
                "unreadable_recovery_store",
                force = true,
            )
            return
        }
        restoreHandler.removeCallbacks(unreadableRecoveryRetry)
        val attempt = if (pendingQuickStart != null) {
            unreadableRecoveryRetryAttempt.coerceAtMost(RESTORE_RETRY_DELAYS_MILLIS.lastIndex)
        } else unreadableRecoveryRetryAttempt
        val delay = unreadableRecoveryRetryDelay(attempt, RESTORE_RETRY_DELAYS_MILLIS) ?: run {
            unreadableRecoveryRetryAttempt = 0
            unreadableRecoveryRetriesExhausted = true
            TunnelLog.warning("service.recovery_store_unavailable")
            stopIfIdle()
            return
        }
        unreadableRecoveryRetryAttempt = attempt + 1
        restoreHandler.postDelayed(unreadableRecoveryRetry, delay)
    }

    private fun followRestoredVpn(recovery: RecoveryStoreResult<AndroidRecoveryEnvelope>) {
        if (recovery !is RecoveryStoreResult.Success || !recovery.value.intent.desiredActive || !vpnAuthorityCurrent()) return
        runCatching { VpnTaskRemovalLiveness.followStickyRestart(applicationContext) }
            .onFailure { TunnelLog.warning("service.task_removal_liveness_schedule_failed", error = it) }
    }

    private fun retryUnreadableRecoveryStore() {
        if (!serviceCallbackGate.isOpen()) return
        if (!systemStopChecked && consumeSystemStop() != null) {
            scheduleUnreadableRecoveryRetry()
            return
        }
        val rejected = pendingQuickStartToClear.get()
        val recovery = if (rejected == null) recoveryStore.read() else recoveryStore.clearPendingQuickStart(rejected)
        if (rejected != null && recovery is RecoveryStoreResult.Success) {
            pendingQuickStartToClear.compareAndSet(rejected, null)
            pendingQuickStart = recovery.value.pendingQuickStart
        }
        if (recovery is RecoveryStoreResult.Failure ||
            (recovery is RecoveryStoreResult.Success && recovery.value.pendingQuickStart != null &&
                backgroundLogoutState() == BackgroundLogoutReadState.UNREADABLE)
        ) {
            if (recovery is RecoveryStoreResult.Failure) recordAutomaticKillSwitchRecovery(recovery.code)
            scheduleUnreadableRecoveryRetry()
        } else {
            val envelope = (recovery as? RecoveryStoreResult.Success)?.value
            if (envelope?.pendingQuickStart == null && envelope?.redundantTransaction == null) {
                unreadableRecoveryRetryAttempt = 0
            }
            followRestoredVpn(recovery)
            handleEnsureRunning(recovery)
        }
    }

    private fun scheduleConnectionIntentAttempt(delayMillis: Long = 0L) = scheduleConnectionIntentAttempt(delayMillis, false)

    private fun scheduleConnectionIntentAttempt(delayMillis: Long = 0L, wake: Boolean) {
        if (!serviceCallbackGate.isOpen()) {
            requestConnectionIntentServiceRecoveryIfNeeded("stale_attempt", force = true)
            return
        }
        restoreHandler.removeCallbacks(restoreRetry)
        val envelope = (connectionIntentCoordinator.status() as? RecoveryStoreResult.Success)?.value
        if (!shouldApplyConnectionIntentStepNow(envelope)) {
            return
        }
        if (envelope?.isTerminalConnectionIntent() == true) {
            return
        }
        if (delayMillis > 0) {
            scheduleConnectionIntentTimer(delayMillis)
            return
        }
        connectionIntentAttemptDispatcher.request(wake = wake)
    }

    private fun invalidateConnectionIntentStarts() {
        failedLocalRestartAuthority = null
        connectionIntentAdmission.invalidate()
        connectionIntentDispatch.invalidate()
        connectionIntentRuntimeFence.cancelActive()
        cancelRestoreRetry()
    }

    private fun resumeDurableWorkAfterRedundantBarrier() {
        dispatchDeferredRedundantTotalLossAndDurableWork(
            dispatch = { action ->
                restoreHandler.post {
                    redundantTotalLossRetry.cancel()
                    action()
                }
            },
            dispatchAllowed = { !serviceDestroyed },
            lifecycle = redundantTotalLossCommands,
            reprocess = { command ->
                handleRedundantTotalLoss(
                    ownerServiceGeneration = command.ownerServiceGeneration,
                    startOperationId = command.startOperationId,
                    owner = command.owner,
                )
            },
            resumeDurableWork = {
                flushRedundantRecoveryReadiness()
                dispatchRedundantPhysicalNetworkUpdate()
                redundantTotalLossLifecycle.onCleanupAcknowledged(serviceGeneration)
            },
        )
    }

    private fun routeConnectionIntentResumeThroughRedundantGate(
        recovery: RecoveryStoreResult<AndroidRecoveryEnvelope> = recoveryStore.read(),
    ): Boolean {
        if (recovery is RecoveryStoreResult.Failure) {
            // No cleanup was observed. Re-read for recovery instead of handing
            // this wakeup to the completion callback of an unrelated Stop.
            recordAutomaticKillSwitchRecovery(recovery.code)
            scheduleUnreadableRecoveryRetry()
            return true
        }
        recordAutomaticKillSwitchRecovery(null)
        if (!shouldRouteConnectionIntentResumeThroughRedundantGate(
                barrierPending = redundantStartBlocked(),
                recovery = recovery,
            )
        ) {
            return false
        }
        resumeDurableWorkAfterRedundantBarrier()
        return true
    }

    private fun ensureConnectionIntentRunningAfterRedundantBarrier(): Boolean =
        routeConnectionIntentResumeThroughRedundantGate() ||
            connectionIntentLifecycle.onEnsureRunning()

    private fun reconcileRetiredStops() {
        if ((recoveryStore.read() as? RecoveryStoreResult.Success)?.value?.acceptedStops.isNullOrEmpty()) return
        // The existing process cleanup executor is independent of foreground Start/native owner work.
        VPN_PROCESS_CLEANUP_WORK.tick {
            reconcileAcceptedStops(recoveryStore, currentCredential = {
                (AndroidBackgroundCredentialStores.open(applicationContext).read()
                    as? CredentialStoreResult.Success)?.value?.active
            }, rejectedCredentials = rejectedRetiredStopCredentials) { old ->
                BackgroundConnectionClient.reconcile(old.credential, old.operationId,
                    "redundant_stop", 2, old.requestFingerprint, false)
            }
        }
    }

    private fun dispatchDurableWorkAfterRedundantBarrier() {
        reconcileRetiredStops()
        if (!redundantStartBlocked() && connectionIntentLifecycle.onEnsureRunning()) return
        stopIfIdle()
    }

    private fun handleDataPlaneStall(leaseId: String): Boolean {
        if (!vpnAuthorityCurrent() || !serviceCallbackGate.isOpen() || redundantStartBlocked() ||
            backgroundLogoutState() != BackgroundLogoutReadState.NONE
        ) return false
        return routeDataPlaneStall(
            connectionIntentCoordinator.status(),
            legacyRecovery = { generation ->
                TunnelRuntime.restartLegacyDataPlane(leaseId) {
                    vpnAuthorityCurrent() && serviceCallbackGate.isOpen() && !redundantStartBlocked() &&
                        backgroundLogoutState() == BackgroundLogoutReadState.NONE &&
                        routeDataPlaneStall(
                            connectionIntentCoordinator.status(),
                            legacyRecovery = { it == generation },
                            intentRecovery = { false },
                        )
                }
            },
            intentRecovery = { handleIntentDataPlaneStall(leaseId) },
        )
    }

    private fun handleIntentDataPlaneStall(leaseId: String): Boolean {
        return when (val result = connectionIntentCoordinator.dataPlaneStalled(leaseId)) {
            is AndroidCoordinatorResult.Accepted -> {
                QuickTunnelController.updateState(
                    applicationContext,
                    SessionState.STOPPING,
                    desiredActive = null,
                    changed = true,
                )
                scheduleConnectionIntentAttempt()
                TunnelPlugin.refreshQuickTile(applicationContext)
                true
            }
            is AndroidCoordinatorResult.Failure -> {
                TunnelLog.warning("tunnel.data_plane_stall_handoff_failed", result.code)
                false
            }
        }
    }

    private fun scheduleConnectionIntentTimer(delayMillis: Long) {
        if (!serviceCallbackGate.isOpen()) {
            requestConnectionIntentServiceRecoveryIfNeeded("stale_timer", force = true)
            return
        }
        restoreHandler.removeCallbacks(restoreRetry)
        restoreHandler.postDelayed(restoreRetry, delayMillis.coerceAtLeast(1))
    }

    private fun submitCredentialTask(task: () -> Unit): Boolean = try {
        credentialExecutor.execute(task)
        true
    } catch (_: java.util.concurrent.RejectedExecutionException) {
        abandonServiceForRecovery()
        requestConnectionIntentServiceRecoveryIfNeeded(
            "credential_executor_rejected",
            force = true,
        )
        false
    }

    private fun scheduleLogoutAttempt(delayMillis: Long = 0L) {
        if (routeDestroyedServiceIdle(
                serviceDestroyed = serviceDestroyed,
                recycle = { scheduleIdleProcessRecycle(null) },
            )
        ) return
        if (!serviceCallbackGate.isOpen()) {
            requestConnectionIntentServiceRecoveryIfNeeded("stale_logout", force = true)
            return
        }
        restoreHandler.removeCallbacks(logoutRetry)
        if (delayMillis > 0 && logoutRetryAtMillis <= SystemClock.elapsedRealtime()) {
            logoutRetryAtMillis = SystemClock.elapsedRealtime() + delayMillis
        }
        val remaining = logoutRetryAtMillis - SystemClock.elapsedRealtime()
        if (remaining > 0) {
            restoreHandler.postDelayed(logoutRetry, remaining)
            return
        }
        backgroundLogoutLifecycle.resumeOrStopIfIdle()
    }

    private fun beginBackgroundLogoutRedundantStop(
        transaction: AndroidRedundantTransaction,
    ) {
        redundantStartOperation.cancel(transaction.startOperationId)
        QuickTunnelController.updateState(
            applicationContext,
            SessionState.STOPPING,
            desiredActive = null,
            changed = true,
        )
        beginFailClosedRedundantStop(
            transaction.startOperationId,
            redundantOwnerForOperation(transaction.startOperationId),
        )
    }

    private fun runBackgroundLogoutAttempt() {
        val attemptServiceGeneration = serviceGeneration
        if (serviceDestroyed) {
            scheduleIdleProcessRecycle(null)
            return
        }
        if (!logoutAttemptInFlight.compareAndSet(false, true)) return
        if (!submitCredentialTask {
            val step = try {
                logoutCoordinator.runOnce(
                    ServiceConnectionIntentPanel(),
                    ServiceConnectionIntentRuntime(),
                    activate = BackgroundConnectionClient::activateToken,
                    finalize = BackgroundConnectionClient::finalizeLogout,
                )
            } catch (_: Throwable) {
                AndroidLogoutStep.RETRY
            }
            postServiceCallback {
                logoutAttemptInFlight.set(false)
                handleBackgroundLogoutAttemptCompletion(
                    ownerServiceGeneration = attemptServiceGeneration,
                    currentServiceGeneration = VPN_PROCESS_SERVICE_GENERATION.get(),
                    serviceDestroyed = serviceDestroyed,
                    step = step,
                    scheduleRetry = { scheduleNextBackgroundLogoutRetry() },
                    scheduleReissued = { scheduleNextBackgroundLogoutRetry(reissued = true) },
                    complete = {
                        logoutRetrySchedule.reset()
                        logoutRetryAtMillis = 0L
                        stopIfIdle()
                    },
                    completeAfterDestroy = { scheduleIdleProcessRecycle(null) },
                )
            }
        }) logoutAttemptInFlight.set(false)
    }

    private fun scheduleNextBackgroundLogoutRetry(reissued: Boolean = false) {
        if (logoutRetryAtMillis > SystemClock.elapsedRealtime()) {
            scheduleLogoutAttempt()
            return
        }
        scheduleLogoutAttempt(logoutRetrySchedule.nextDelay(reissued))
    }

    private fun backgroundLogoutState(): BackgroundLogoutReadState = when (
        val result = AndroidBackgroundCredentialStores.open(applicationContext).read()
    ) {
        is CredentialStoreResult.Success -> if (
            result.value.logoutState?.phase == BackgroundLogoutPhase.PENDING
        ) BackgroundLogoutReadState.PENDING else BackgroundLogoutReadState.NONE
        is CredentialStoreResult.Failure -> BackgroundLogoutReadState.UNREADABLE
    }

    private fun completeConnectionIntentStep(step: AndroidCoordinatorStep) {
        val envelope = (connectionIntentCoordinator.status() as? RecoveryStoreResult.Success)?.value
        if (envelope?.redundantTransaction != null) {
            // A background v2 allocation has durably transferred ownership. The existing
            // recovery path also covers a process death between this write and this callback.
            handleEnsureRunning()
            return
        }
        if (!shouldApplyConnectionIntentStepNow(envelope)) {
            if (pendingRedundantStop != null || redundantCancelTombstoneUnreadable) {
                schedulePendingRedundantStopRetry()
            }
            return
        }
        when (step) {
            AndroidCoordinatorStep.ACTIVE -> {
                cancelRestoreRetry()
                refreshConnectionNotification("VPN-подключение активно")
                QuickTunnelController.updateState(
                    applicationContext,
                    SessionState.RUNNING,
                    desiredActive = null,
                    changed = true,
                )
            }
            AndroidCoordinatorStep.IDLE -> {
                cancelRestoreRetry()
                QuickTunnelController.updateState(
                    applicationContext,
                    SessionState.STOPPED,
                    desiredActive = null,
                    changed = true,
                )
                stopIfIdle()
            }
            AndroidCoordinatorStep.RETRY -> {
                val initialTerminalPending =
                    envelope?.intent?.retry?.terminalDiagnosticPending == true
                if (initialTerminalPending) {
                    val initialTerminalEnvelope = requireNotNull(envelope)
                    val handoffStarted = initialTerminalEnvelope.intent.retry.lastErrorCode?.let {
                        errorCode ->
                        runCatching {
                            AutomaticDiagnostics.onConnectionIntentTerminalFailure(
                                applicationContext,
                                initialTerminalEnvelope.intent.diagnosticsEpisodeId,
                                errorCode,
                            ) { outcome ->
                                postServiceCallback {
                                    routeInitialTerminalDiagnosticHandoff(
                                        outcome,
                                        acknowledge = {
                                            connectionIntentCoordinator
                                                .acknowledgeInitialTerminalDiagnostic(
                                                    initialTerminalEnvelope.intent.generation,
                                                    initialTerminalEnvelope.intent
                                                        .diagnosticsEpisodeId,
                                                )
                                        },
                                        continueRecovery = ::scheduleRestoreRetry,
                                    )
                                }
                            }
                            true
                        }.onFailure {
                            TunnelLog.warning(
                                "diagnostics.connection_intent_state_failed",
                                error = it,
                            )
                        }.getOrDefault(false)
                    } == true
                    QuickTunnelController.updateState(
                        applicationContext,
                        SessionState.STOPPED,
                        desiredActive = null,
                        changed = true,
                    )
                    if (!handoffStarted) scheduleRestoreRetry()
                    return
                } else envelope?.intent?.retry?.let { retry ->
                    val errorCode = retry.lastErrorCode
                    val nextRetryAtUnix = retry.nextRetryAtUnix
                    if (errorCode != null && nextRetryAtUnix != null) {
                        val notify = runCatching {
                            AutomaticDiagnostics.onConnectionIntentRetryScheduled(
                                applicationContext,
                                envelope.intent.diagnosticsEpisodeId,
                                errorCode,
                                retry.attempt,
                                nextRetryAtUnix,
                                retry.scheduledDelaySeconds,
                            )
                        }.onFailure {
                            TunnelLog.warning(
                                "diagnostics.connection_intent_state_failed",
                                error = it,
                            )
                        }.getOrDefault(false)
                        if (notify) {
                            refreshConnectionNotification(
                                connectionIntentRetryNotificationContent(),
                            )
                        }
                    }
                }
                scheduleRestoreRetry()
            }
            AndroidCoordinatorStep.CLEANUP_REQUIRED,
            AndroidCoordinatorStep.BUSY,
            -> scheduleRestoreRetry()
            AndroidCoordinatorStep.TERMINAL -> {
                killSwitchCause = envelope?.intent?.retry?.lastErrorCode
                updateKillSwitchNotification()
                envelope?.intent?.retry?.lastErrorCode?.let { errorCode ->
                    runCatching {
                        AutomaticDiagnostics.onConnectionIntentTerminalFailure(
                            applicationContext,
                            envelope.intent.diagnosticsEpisodeId,
                            errorCode,
                        )
                    }.onFailure {
                        TunnelLog.warning(
                            "diagnostics.connection_intent_state_failed",
                            error = it,
                        )
                    }
                }
                cancelRestoreRetry()
                refreshConnectionNotification(
                    "Автовосстановление остановлено — откройте Nelomai и нажмите «Повторить»",
                )
                QuickTunnelController.updateState(
                    applicationContext,
                    TunnelRuntime.state(),
                    desiredActive = null,
                    changed = true,
                )
            }
        }
        TunnelPlugin.refreshQuickTile(applicationContext)
    }

    private fun postConnectionIntentCompletion(step: AndroidCoordinatorStep) {
        if (!serviceCallbackGate.isOpen()) {
            handleStaleConnectionIntentCompletion(step)
            return
        }
        val posted = restoreHandler.post {
            serviceCallbackGate.runIfOpen(
                callback = { completeConnectionIntentStep(step) },
                onClosed = { handleStaleConnectionIntentCompletion(step) },
            )
        }
        if (!posted) handleStaleConnectionIntentCompletion(step)
    }

    private fun postServiceCallback(callback: () -> Unit) {
        if (!serviceCallbackGate.isOpen()) {
            requestConnectionIntentServiceRecoveryIfNeeded("stale_callback", force = true)
            return
        }
        val posted = restoreHandler.post {
            serviceCallbackGate.runIfOpen(
                callback = callback,
                onClosed = {
                    requestConnectionIntentServiceRecoveryIfNeeded(
                        "stale_callback",
                        force = true,
                    )
                },
            )
        }
        if (!posted) {
            requestConnectionIntentServiceRecoveryIfNeeded("callback_post_failed", force = true)
        }
    }

    private fun handleStaleConnectionIntentCompletion(step: AndroidCoordinatorStep) {
        val envelope = (connectionIntentCoordinator.status() as? RecoveryStoreResult.Success)?.value
        when (staleConnectionIntentAction(step, envelope)) {
            AndroidStaleConnectionIntentAction.RESUME ->
                requestConnectionIntentServiceRecoveryIfNeeded("stale_completion", force = true)
            AndroidStaleConnectionIntentAction.PUBLISH_STOPPED -> {
                QuickTunnelController.updateState(
                    applicationContext,
                    SessionState.STOPPED,
                    desiredActive = null,
                    changed = true,
                )
                TunnelPlugin.refreshQuickTile(applicationContext)
            }
            AndroidStaleConnectionIntentAction.IGNORE -> Unit
        }
    }

    private fun requestConnectionIntentServiceRecoveryIfNeeded(
        reason: String,
        force: Boolean = false,
    ) {
        val currentOwner = activeService
        val hasPendingWork = runCatching { connectionIntentLifecycle.hasPendingWork() }
            .getOrDefault(false)
        val recovery = recoveryStore.read()
        val queuedStart = (recovery as? RecoveryStoreResult.Success)?.value?.pendingQuickStart != null
        if (!shouldRequestConnectionIntentServiceRecovery(
                currentOwner = currentOwner,
                owner = this,
                ownerOpen = serviceCallbackGate.isOpen(),
                force = force,
                hasPendingWork = hasPendingWork || queuedStart,
                recoveryUnreadable = recovery is RecoveryStoreResult.Failure,
                unreadableRetriesExhausted = unreadableRecoveryRetriesExhausted,
                knownPendingWork = queuedStart || runCatching {
                    connectionIntentLifecycle.hasKnownPendingWork()
                }.getOrDefault(false),
            )
        ) return
        TunnelLog.info("service.recovery_owner_requested", mapOf("reason" to reason))
        runCatching {
            val intent = ru.nelomai.runtime.v1.RuntimeServiceIntents.vpn(applicationContext)
                .setAction(ACTION_ENSURE_RUNNING)
            if (requiresVpnStartAdmission(applicationContext, intent)) {
                ContextCompat.startForegroundService(
                    applicationContext,
                    ru.nelomai.runtime.v1.RuntimeServiceIntents.foreground(intent),
                )
            } else {
                applicationContext.startService(intent)
            }
        }.onFailure { error ->
            TunnelLog.warning("service.recovery_owner_request_failed", error = error)
        }
    }

    private fun abandonServiceForRecovery() {
        statusEndpoint.close()
        serviceCallbackGate.close()
        if (activeService === this) activeService = null
    }

    private fun hasPendingOrUnknownRecoveryWork(): Boolean = runCatching {
        recoveryStore.read() is RecoveryStoreResult.Failure ||
            connectionIntentLifecycle.hasPendingWork()
    }.getOrDefault(true)
    private inner class ServiceConnectionIntentPanel : AndroidConnectionIntentPanel {
        override fun reconcile(
            transaction: AndroidLeaseTransaction,
            cancelIfAbsent: Boolean,
        ): BackgroundReconcileResult {
            val stalledLeaseId = transaction.leaseId.takeIf {
                transaction.cleanupFailureCode == "tunnel_data_plane_stalled"
            }
            return BackgroundConnectionClient.reconcile(
                serviceCredential(),
                stalledLeaseId?.let { requireNotNull(transaction.stopOperationId) }
                    ?: transaction.startOperationId,
                if (stalledLeaseId != null) "stalled_stop"
                else if (transaction.replay.contractVersion == 2) "redundant_start" else "start",
                transaction.replay.contractVersion,
                stalledLeaseId?.let(::androidStalledStopFingerprint)
                    ?: transaction.replay.requestFingerprint,
                cancelIfAbsent,
            )
        }

        override fun start(
            template: AndroidIntentTemplate,
            transaction: AndroidLeaseTransaction,
            alreadyIssued: Boolean,
            cancellation: CompletableFuture<Unit>,
        ): BackgroundStartResult {
            val credential = serviceActiveCredential(template.deviceId)
            val envelope = (AndroidBackgroundCredentialStores.open(applicationContext).read() as? CredentialStoreResult.Success)?.value
            val capability = envelope?.capability
            val prepared = if (capability != null) template.copy(options = template.options.copy(
                dns46DotHostname = capability.dns46Dot?.hostname,
                dns46DotEndpointIpv4s = capability.dns46Dot?.endpointIpv4s ?: emptyList(),
                dns46DotExpiresAtUnix = capability.expiresAtUnix,
            )) else template
            return BackgroundOperationClient(BackgroundHttpApiTransport(cancellation)).startExact(
                credential, prepared, transaction, alreadyIssued, candidateProbeCache,
                probeOwner = envelope?.takeIf { it.active == credential && it.logoutState == null }?.ownerScope,
                cancellation = cancellation,
                planEpoch = runCatching { QuickPlanEpoch(applicationContext).current() }.getOrNull(),
            ) {
                runCatching { PhysicalNetworks(applicationContext).probeRoute() }
                    .getOrDefault(BackgroundProbeRoute.Unavailable)
            }
        }

        override fun syncBindingPreferences(template: AndroidIntentTemplate) {
            BackgroundConnectionClient.syncBindingPreferences(
                serviceActiveCredential(template.deviceId),
                template,
            )
        }

        override fun stop(leaseId: String, operationId: String, failureCode: String?) {
            BackgroundConnectionClient.stop(
                serviceCredential(),
                leaseId,
                operationId,
                failureCode,
            )
        }
    }

    private inner class ServiceConnectionIntentRuntime : AndroidConnectionIntentRuntime {
        private val boundary = ServiceConnectionIntentRuntimeBoundary(
            startTransport = { result, operationId, onSuccess, onError ->
                TunnelRuntime.start(
                    applicationContext,
                    StartTunnelArgs().apply {
                        apiVersion = TUNNEL_API_VERSION
                        clientOperationId = operationId
                        startSource = "connection_intent"
                        quickPlanRevision = result.quickPlanRevision
                        configuration = result.configuration
                        options = result.options
                        cacheQuickAction = true
                        quickConnection = result.connection
                    },
                    { state, _ -> onSuccess(state == SessionState.RUNNING) },
                    onError,
                    keepForegroundServiceOnFailure = true,
                    ownerCurrent = ::vpnAuthorityCurrent,
                )
            },
            cancelStartTransport = { operationId ->
                TunnelRuntime.cancelClientStart(applicationContext, operationId)
            },
            startFence = connectionIntentRuntimeFence,
            stopTransport = { onSuccess, onError ->
                TunnelRuntime.stop(
                    TUNNEL_API_VERSION,
                    { state, _ -> onSuccess(state == SessionState.STOPPED) },
                    onError,
                    keepForegroundService = true,
                    hasLocalStopFallback = hasLocalStopFallback(),
                )
            },
            running = { TunnelRuntime.state() == SessionState.RUNNING },
        )

        override fun start(
            result: BackgroundStartResult,
            operationId: String,
            isCurrent: () -> Boolean,
        ): Boolean {
            val ticket = tunRetention.ticket()
            if (!isCurrent()) return false
            tunRetention.allowStart(ticket)
            val started = boundary.start(result, operationId, isCurrent)
            if (started && isCurrent()) confirmLegacyTun(ticket)
            return started
        }

        override fun startRedundant(
            result: BackgroundStartResult,
            transaction: AndroidRedundantTransaction,
            isCurrent: () -> Boolean,
        ) {
            val tunTicket = tunRetention.ticket()
            if (!isCurrent()) return
            val transport = result.redundantTransport ?: return
            // The intent worker wipes its response on return. The existing v2
            // worker owns this short-lived copy, serialized with resume/tick/Stop.
            val prepared = RedundantRecoveryResponse(
                transport.session,
                transport.configurations.mapValues { it.value.copyOf() },
                transport.healthProbes,
                transport.virtualAddressV4,
            )
            try {
                redundantWork.execute {
                    try {
                        if (serviceDestroyed || !serviceCallbackGate.isOpen() ||
                            serviceGeneration != VPN_PROCESS_SERVICE_GENERATION.get() ||
                            !isCurrent() || activeRedundantTransactionForCurrentWork(
                                recoveryStore.read(), transaction.startOperationId,
                            ) != transaction || redundantVpnOwnerSlot.snapshot() != null
                        ) return@execute
                        tunRetention.allowStart(tunTicket)
                        val (coordinator, _) = createRedundantCoordinator(
                            transaction, transport.virtualAddressV4,
                            PhysicalNetworks(applicationContext).snapshotState(),
                        )
                        if (isCurrent()) coordinator.startPrepared(transaction, prepared)
                    } catch (error: Throwable) {
                        TunnelLog.warning("redundant.prepared_start_failed", error = error)
                    } finally {
                        prepared.configurations.values.forEach { it.fill(0) }
                    }
                }
            } catch (error: Throwable) {
                prepared.configurations.values.forEach { it.fill(0) }
                throw error
            }
        }

        override fun stop(): Boolean = boundary.stop()

        override fun stopIfAdmitted(admit: (() -> Unit) -> Boolean): Boolean? =
            boundary.stopIfAdmitted(admit)

        override fun isRunning(): Boolean = boundary.isRunning()
    }

    private fun serviceCredential(): BackgroundCredential {
        val envelope = when (val result = AndroidBackgroundCredentialStores.open(
            applicationContext,
        ).read()) {
            is CredentialStoreResult.Success -> result.value
            is CredentialStoreResult.Failure -> throw BackgroundConnectionException(result.code)
        }
        return envelope.active ?: envelope.cleanupCredential
            ?: throw BackgroundConnectionException("invalid_background_token")
    }

    private fun serviceActiveCredential(deviceId: String): BackgroundCredential {
        val threadId = Process.myTid()
        TunnelLog.info("background.active_credential_read", mapOf("phase" to "begin", "thread_id" to threadId))
        val startedAt = System.nanoTime()
        var success = false
        try {
            val envelope = when (val result = AndroidBackgroundCredentialStores.open(
                applicationContext,
            ).read()) {
                is CredentialStoreResult.Success -> result.value
                is CredentialStoreResult.Failure -> throw BackgroundConnectionException(result.code)
            }
            val credential = envelope.active
                ?: throw BackgroundConnectionException("invalid_background_token")
            if (credential.deviceId != deviceId) {
                throw BackgroundConnectionException("background_credential_device_mismatch")
            }
            success = true
            return credential
        } finally {
            TunnelLog.info("background.active_credential_read", mapOf(
                "phase" to "returned",
                "thread_id" to threadId,
                "success" to success,
                "elapsed_ms" to TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - startedAt),
            ))
        }
    }

    private fun beginExplicitConnectionIntent(
        template: AndroidIntentTemplate,
        ticket: AndroidConnectionIntentDispatchTicket,
        admissionTicket: Long,
        fromQuickToggle: Boolean = false,
        expectedQuickStart: AndroidPendingQuickStart? = null,
    ): AndroidCoordinatorResult = beginObservedConnectionIntent(
        coordinator = connectionIntentCoordinator,
        template = template,
        validateNewIntent = ::validateNewIntentCapability,
        automaticLan = {
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
                AndroidLanModePreference(applicationContext).automatic()
        },
        expectedGeneration = ticket.expectedGeneration,
        expectedQuickStart = expectedQuickStart,
        fromQuickToggle = fromQuickToggle,
        canCommitNewIntent = {
            vpnAuthorityCurrent() && connectionIntentDispatch.isCurrent(ticket) &&
                connectionIntentAdmission.isCurrent(admissionTicket) &&
                !redundantStartBlocked()
        },
        ownerCurrent = ::vpnAuthorityCurrent,
        onStarted = { diagnosticsEpisodeId ->
            runCatching {
                AutomaticDiagnostics.onConnectionIntentStarted(
                    applicationContext,
                    diagnosticsEpisodeId,
                )
            }.onFailure {
                TunnelLog.warning(
                    "diagnostics.connection_intent_state_failed",
                    error = it,
                )
            }
        },
    )

    private fun validateNewIntentCapability(template: AndroidIntentTemplate) {
        val credentialStore = AndroidBackgroundCredentialStores.open(applicationContext)
        refreshAndValidateNewIntentCapability(
            store = credentialStore,
            template = template,
            nowUnix = Instant.now().epochSecond,
            provisionInFlight = backgroundCredentialProvisionInFlight.get(),
            provisionRead = provisionRead,
            fetch = BackgroundConnectionClient::capabilities,
        )
    }

    private fun canonicalUuid(value: String?): String {
        val parsed = UUID.fromString(requireNotNull(value)).toString()
        if (parsed != value) throw BackgroundConnectionException("invalid_connection_intent")
        return parsed
    }

    private fun requireWireChoice(value: String?, allowed: Set<String>): String =
        requireNotNull(value).also {
            if (it !in allowed) throw BackgroundConnectionException("invalid_connection_intent")
        }

    internal fun retiredStartRejected(startId: Int) {
        lastDeliveredStartId = maxOf(lastDeliveredStartId, startId)
        if (!vpnAuthorityCurrent()) {
            lastAcceptedStartId = lastDeliveredStartId
            if (localTransportClosed()) stopIfIdle()
        }
    }

    private fun stopIfIdle() {
        if (tunRetention.hasTun()) return
        if (routeDestroyedServiceIdle(
                serviceDestroyed = serviceDestroyed,
                recycle = { scheduleIdleProcessRecycle(null) },
            )
        ) return
        if (!serviceCallbackGate.isOpen()) return
        if (redundantStartBlocked() ||
            redundantRevokeLifecycle.hasPendingCleanup()
        ) return
        if (backgroundLogoutLifecycle.onIdleCheck()) return
        if (pendingQuickStart != null) {
            if (Looper.myLooper() != mainLooper) {
                restoreHandler.post { stopIfIdle() }
                return
            }
            if (continueQuickStartAfterInterruptedStop(recoveryStore.read())) return
        }
        val startId = shutdownStartId
        applyAndroidVpnServiceIdleLifecycle(
            debouncer = idleStopDebouncer,
            shouldStop = {
                if (tunRetention.hasTun() || backgroundLogoutLifecycle.onIdleCheck()) {
                    false
                } else {
                    shouldStopVpnService(
                        TunnelRuntime.state(),
                        QuickTunnelController.desiredActive(applicationContext),
                        pendingLogout = false,
                        durableConnectionWork = connectionIntentLifecycle
                            .hasPendingConnectionWork(),
                        pendingConnectionStart = connectionIntentDispatch.hasPendingWork(),
                    )
                }
            },
            stop = {
                if (QuickTunnelController.desiredActiveSnapshot(applicationContext) == false) {
                    VpnTaskRemovalLiveness.cancel(applicationContext)
                }
                finishService(startId)
            },
        )
    }

    private fun finishUnacceptedStartIfIdle(startId: Int) {
        if (lastAcceptedStartId == 0 && localTransportClosed() && !redundantStartBlocked() &&
            !redundantStartOperation.hasPending() && !connectionIntentDispatch.hasPendingWork()
        ) finishService(startId)
    }

    private fun finishService(startId: Int = shutdownStartId) {
        val finish = Runnable {
            if (tunRetention.hasTun()) return@Runnable
            if (startId <= 0 || startId != shutdownStartId) return@Runnable
            // AMS may already have accepted a new foreground start that has not
            // reached onStartCommand (or is waiting for runtime selection).
            // Unconditional stopSelf would kill it before startForeground and
            // Android would crash this process. Let AMS fence the handled ID.
            if (systemServiceHost.stopSelfResult(lastDeliveredStartId)) {
                ServiceCompat.stopForeground(systemServiceHost, ServiceCompat.STOP_FOREGROUND_REMOVE)
            }
        }
        // Keep foreground removal serialized with command delivery/promotion.
        if (Looper.myLooper() == mainLooper) finish.run() else restoreHandler.post(finish)
    }

    private fun completeBackgroundAction(
        state: SessionState,
        errorCode: String?,
        restoring: Boolean,
        starting: Boolean,
        desiredActive: Boolean? = state == SessionState.RUNNING,
    ) {
        if (errorCode == "tunnel_operation_in_progress") {
            TunnelLog.info("quick_toggle.duplicate_ignored")
            TunnelPlugin.refreshQuickTile(applicationContext)
            return
        }
        if (shouldQueueBackgroundStartFailureDiagnostics(starting, errorCode)) {
            checkNotNull(errorCode)
            TunnelLog.warning(
                "background_start.failed",
                errorCode,
            )
            var stopServiceAfterDiagnostics = false
            completeBackgroundFailureWithDiagnostics(
                queueDiagnostics = { onComplete ->
                    queueBackgroundStartFailureDiagnostics(errorCode, onComplete)
                },
                finishUserAction = {
                    stopServiceAfterDiagnostics = finishBackgroundAction(
                        state,
                        errorCode,
                        restoring,
                        deferErrorServiceStop = true,
                        desiredActive = desiredActive,
                    )
                },
                finishDeferredServiceStop = {
                    if (stopServiceAfterDiagnostics) restoreHandler.post {
                        if (activeService === this) stopIfIdle()
                    }
                },
                onDiagnosticsQueueFailure = { failure ->
                    TunnelLog.warning(
                        "diagnostics.start_failure_report_queue_failed",
                        error = failure,
                    )
                },
            )
            return
        }
        finishBackgroundAction(
            state,
            errorCode,
            restoring,
            desiredActive = desiredActive,
        )
    }

    private fun finishBackgroundAction(
        state: SessionState,
        errorCode: String?,
        restoring: Boolean,
        deferErrorServiceStop: Boolean = false,
        desiredActive: Boolean? = state == SessionState.RUNNING,
    ): Boolean {
        val retryRestore = errorCode != null && restoring && shouldRetryServiceRestore(errorCode)
        if (retryRestore) {
            QuickTunnelController.updateState(
                applicationContext,
                SessionState.STOPPED,
                desiredActive = true,
                changed = true,
            )
            TunnelLog.warning("service.restore_deferred", errorCode)
            scheduleRestoreRetry()
            TunnelPlugin.refreshQuickTile(applicationContext)
            return false
        }
        cancelRestoreRetry()
        QuickTunnelController.updateState(
            applicationContext,
            state,
            desiredActive = desiredActive,
            changed = true,
        )
        TunnelPlugin.refreshQuickTile(applicationContext)
        var deferredServiceStop = false
        errorCode?.let { code ->
            TunnelLog.warning("quick_toggle.failed", code)
            if (state != SessionState.RUNNING) {
                if (deferErrorServiceStop) {
                    deferredServiceStop = true
                } else {
                    stopForegroundService()
                }
            }
            android.os.Handler(mainLooper).post {
                Toast.makeText(applicationContext, quickActionError(code), Toast.LENGTH_LONG).show()
            }
        }
        return deferredServiceStop
    }

    private fun queueBackgroundStartFailureDiagnostics(
        errorCode: String,
        onComplete: () -> Unit,
    ) {
        val deviceId = BackgroundCredentialStore.load(applicationContext)?.deviceId
        if (deviceId == null) {
            TunnelLog.warning(
                "diagnostics.start_failure_report_queue_skipped",
                "background_credential_unavailable",
            )
            onComplete()
            return
        }
        AutomaticDiagnostics.onConnectionStartFailed(
            applicationContext,
            deviceId,
            errorCode,
        ) { onComplete() }
    }

    private fun scheduleRestoreRetry() {
        if (!serviceCallbackGate.isOpen()) {
            requestConnectionIntentServiceRecoveryIfNeeded("stale_restore_retry", force = true)
            return
        }
        restoreHandler.removeCallbacks(restoreRetry)
        val envelope = (connectionIntentCoordinator.status() as? RecoveryStoreResult.Success)
            ?.value
        val delay = if (envelope?.intent?.retry?.nextRetryAtUnix != null) {
            connectionIntentPersistedDelayMillis(
                envelope,
                nowUnix = System.currentTimeMillis() / 1_000,
            )
        } else {
            RESTORE_RETRY_DELAYS_MILLIS[
                restoreRetryAttempt.coerceAtMost(RESTORE_RETRY_DELAYS_MILLIS.lastIndex)
            ]
        }
        restoreRetryAttempt += 1
        restoreHandler.postDelayed(restoreRetry, delay.coerceAtLeast(1))
    }

    private fun cancelRestoreRetry() {
        restoreHandler.removeCallbacks(restoreRetry)
        restoreRetryAttempt = 0
    }

    private fun cancelUnreadableRecoveryRetry() {
        restoreHandler.removeCallbacks(unreadableRecoveryRetry)
        unreadableRecoveryRetryAttempt = 0
    }

    companion object {
        private val provisionRead = ProvisionCapabilityRead { SystemClock.elapsedRealtime() }

        @Volatile
        private var serviceReady = CompletableFuture<Unit>()

        @Volatile
        private var activeService: NelomaiVpnService? = null

        private const val NOTIFICATION_ID = 21
        internal const val ACTION_QUICK_TOGGLE = ru.nelomai.runtime.v1.RuntimeServiceIntents.QUICK_TOGGLE
        internal const val ACTION_ENSURE_RUNNING = "ru.nelomai.tunnel.ENSURE_RUNNING"
        internal const val EXTRA_START_AFTER_INTERRUPTED_STOP = "start_after_interrupted_stop"
        private const val EXTRA_QUICK_START_LAST_STOP = "quick_start_last_stop"
        private const val EXTRA_QUICK_START_REQUESTED_AT = "quick_start_requested_at"
        private const val EXTRA_QUICK_START_REQUESTED_AT_ELAPSED = "quick_start_requested_at_elapsed"
        internal const val ACTION_TASK_REMOVAL_LIVENESS =
            "ru.nelomai.tunnel.TASK_REMOVAL_LIVENESS"
        internal const val ACTION_CLIENT_START = "ru.nelomai.tunnel.CLIENT_START"
        internal const val ACTION_CANCEL_CLIENT_START =
            "ru.nelomai.tunnel.CANCEL_CLIENT_START"
        internal const val ACTION_CLIENT_STOP = ru.nelomai.runtime.v1.RuntimeServiceIntents.CLIENT_STOP
        internal const val ACTION_CLIENT_STATUS = "ru.nelomai.tunnel.CLIENT_STATUS"
        internal const val ACTION_CLIENT_METRICS = "ru.nelomai.tunnel.CLIENT_METRICS"
        internal const val ACTION_CLIENT_REBIND_UDP = "ru.nelomai.tunnel.CLIENT_REBIND_UDP"
        internal const val ACTION_APPLY_OWNED_REDUNDANT_POLICY = "ru.nelomai.tunnel.APPLY_OWNED_REDUNDANT_POLICY"
        internal const val ACTION_CANCEL_OWNED_REDUNDANT_POLICY = "ru.nelomai.tunnel.CANCEL_OWNED_REDUNDANT_POLICY"
        internal const val ACTION_BEGIN_CONNECTION_INTENT =
            "ru.nelomai.tunnel.BEGIN_CONNECTION_INTENT"
        internal const val ACTION_CANCEL_CONNECTION_INTENT =
            "ru.nelomai.tunnel.CANCEL_CONNECTION_INTENT"
        internal const val ACTION_CANCEL_CURRENT_CONNECTION_INTENT =
            "ru.nelomai.tunnel.CANCEL_CURRENT_CONNECTION_INTENT"
        internal const val ACTION_KILL_SWITCH_PREFERENCE = "ru.nelomai.tunnel.KILL_SWITCH_PREFERENCE"
        internal const val ACTION_CONNECTION_INTENT_STATUS =
            "ru.nelomai.tunnel.CONNECTION_INTENT_STATUS"
        internal const val ACTION_RELEASE_REDUNDANT_STANDBY =
            "ru.nelomai.tunnel.RELEASE_REDUNDANT_STANDBY"
        internal const val ACTION_BEGIN_BACKGROUND_LOGOUT =
            "ru.nelomai.tunnel.BEGIN_BACKGROUND_LOGOUT"
        internal const val ACTION_CONFIGURE_BACKGROUND = "ru.nelomai.tunnel.CONFIGURE_BACKGROUND"
        internal const val ACTION_ROTATE_BACKGROUND = "ru.nelomai.tunnel.ROTATE_BACKGROUND"
        internal const val ACTION_PROVISION_BACKGROUND = "ru.nelomai.tunnel.PROVISION_BACKGROUND"
        internal const val ACTION_RECOVER_BACKGROUND_SESSION =
            "ru.nelomai.tunnel.RECOVER_BACKGROUND_SESSION"
        internal const val ACTION_BACKGROUND_STATUS = "ru.nelomai.tunnel.BACKGROUND_STATUS"
        internal const val ACTION_CLEAR_BACKGROUND = "ru.nelomai.tunnel.CLEAR_BACKGROUND"
        internal const val ACTION_CLEAR_QUICK_PLAN = "ru.nelomai.tunnel.CLEAR_QUICK_PLAN"
        internal const val ACTION_UPDATE_QUICK_DNS = "ru.nelomai.tunnel.UPDATE_QUICK_DNS"
        internal const val ACTION_PREPARE_QUICK_PLAN = "ru.nelomai.tunnel.PREPARE_QUICK_PLAN"
        internal const val ACTION_TAKE_STATE_CHANGE = "ru.nelomai.tunnel.TAKE_STATE_CHANGE"
        internal const val ACTION_ACKNOWLEDGE_STATE_CHANGE =
            "ru.nelomai.tunnel.ACKNOWLEDGE_STATE_CHANGE"
        private val FOREGROUND_ACTIONS = setOf(
            ACTION_QUICK_TOGGLE,
            ACTION_ENSURE_RUNNING,
            ACTION_TASK_REMOVAL_LIVENESS,
            ACTION_CLIENT_START,
            ACTION_BEGIN_CONNECTION_INTENT,
            ACTION_BEGIN_BACKGROUND_LOGOUT,
        )
        private val RESTORE_RETRY_DELAYS_MILLIS = longArrayOf(
            2_000L,
            5_000L,
            15_000L,
            30_000L,
            60_000L,
            300_000L,
        )
        private const val QUICK_START_RETRY_DELAY_MILLIS = 2_000L
        private const val QUICK_START_DISPATCH_TIMEOUT_MILLIS = 90_000L
        private const val IDLE_PROCESS_RECYCLE_DELAY_MILLIS = 10_000L
        private val VPN_PROCESS_SERVICE_GENERATION =
            java.util.concurrent.atomic.AtomicLong(0)
        private val processProbeCache = ProcessProbeCache()
        private val VPN_PROCESS_CLEANUP_EXECUTOR = Executors.newSingleThreadExecutor { task ->
            Thread(task, "nelomai-vpn-process-cleanup").apply { isDaemon = true }
        }
        private val VPN_PROCESS_CLEANUP_WORK =
            RedundantVpnWorkDispatcher(VPN_PROCESS_CLEANUP_EXECUTOR)

        fun ensureStarted(context: Context): CompletableFuture<Unit> {
            if (activeService != null) {
                return CompletableFuture.completedFuture(Unit)
            }
            ContextCompat.startForegroundService(
                context,
                ru.nelomai.runtime.v1.RuntimeServiceIntents.foreground(
                    ru.nelomai.runtime.v1.RuntimeServiceIntents.vpn(context).setAction(ACTION_ENSURE_RUNNING)),
            )
            return serviceReady
        }

        fun requestToggle(context: Context) {
            val interruptedState = QuickTunnelController.stateInterruptedByAndroid(context)
            val envelope = (AndroidRecoveryStores.open(context).read() as? RecoveryStoreResult.Success)?.value
            val offWithCleanup = envelope != null && !envelope.intent.desiredActive &&
                (envelope.redundantTransaction != null || hasDurableConnectionIntentWork(envelope)) &&
                QuickTunnelController.state(context) == SessionState.STOPPED.wireName
            val intent = if (offWithCleanup || interruptedState != null) {
                scopedTileStart(context, checkNotNull(envelope) { "quick_start_scope_unavailable" })
            } else ru.nelomai.runtime.v1.RuntimeServiceIntents.vpn(context).setAction(ACTION_QUICK_TOGGLE)
            dispatchTileCommand(context, intent)
        }

        internal fun prepareTileStart(context: Context, owner: String): Runnable? {
            val envelope = (AndroidRecoveryStores.open(context).read() as? RecoveryStoreResult.Success)?.value ?: return null
            if (envelope.intent.desiredActive && !QuickTunnelController.isPausedByAndroid(context)) return null
            val intent = scopedTileStart(context, envelope)
                .putExtra(ru.nelomai.runtime.v1.RuntimeServiceIntents.EXTRA_QUICK_START_OWNER, owner)
            return Runnable { dispatchTileCommand(context, intent) }
        }

        private fun scopedTileStart(context: Context, envelope: AndroidRecoveryEnvelope): Intent =
            ru.nelomai.runtime.v1.RuntimeServiceIntents.vpn(context).setAction(ACTION_QUICK_TOGGLE)
                .putExtra(EXTRA_START_AFTER_INTERRUPTED_STOP, true)
                .putExtra(EXTRA_GENERATION, envelope.intent.generation)
                .putExtra(EXTRA_CLIENT_OPERATION_ID, envelope.quickStartScopeOperationId.orEmpty())
                .putExtra(EXTRA_QUICK_START_LAST_STOP, VpnTaskRemovalLiveness.lastSystemStopMillis(context) ?: 0L)
                .putExtra(EXTRA_QUICK_START_REQUESTED_AT, System.currentTimeMillis())
                .putExtra(EXTRA_QUICK_START_REQUESTED_AT_ELAPSED, android.os.SystemClock.elapsedRealtime())

        private fun dispatchTileCommand(context: Context, intent: Intent) {
            if (requiresVpnStartAdmission(context, intent)) {
                ContextCompat.startForegroundService(
                    context,
                    ru.nelomai.runtime.v1.RuntimeServiceIntents.foreground(intent),
                )
            } else {
                context.startService(intent)
            }
        }

        fun stopForegroundService() {
            activeService?.finishService()
        }

        internal fun legacyStartBeginning(operationId: String?) {
            activeService?.tunRetention?.beginStart(operationId)
        }

        internal fun retainsProtection(): Boolean = activeService?.tunRetention?.hasTun() == true

        internal fun runWithoutRetainedTun(action: () -> Unit) {
            val service = activeService ?: return
            service.tunRetention.runWithoutRetainedTun {
                if (activeService === service) action()
            }
        }

        internal fun legacyTransportUnavailable() {
            activeService?.let { service -> service.legacyTunOwner?.let(service.tunRetention::unavailable) }
        }

        internal fun legacyTransportStopped() {
            activeService?.let { service ->
                service.legacyTunOwner?.let { service.tunRetention.transportClosed(it) }
            }
        }

        internal fun legacyStartRejected(operationId: String, transportStopped: Boolean = false) {
            activeService?.tunRetention?.rejectStart(operationId, transportStopped)
        }

        internal fun legacyTransportReady(backend: GoBackend, handshake: Long? = null) {
            activeService?.onLegacyTransportReady(backend, handshake)
        }

        internal fun stopForegroundServiceIfIdle() {
            val service = activeService ?: return
            service.restoreHandler.post {
                if (activeService === service) service.stopIfIdle()
            }
        }

        /** Null means unreadable/changing ownership or a Stop whose completion still owns diagnostics. */
        internal fun redundantDiagnosticsSessionRunning(sessionId: String, deviceId: String?): Boolean? {
            val service = activeService ?: return false
            if (service.serviceDestroyed || !service.serviceCallbackGate.isOpen() ||
                service.serviceGeneration != VPN_PROCESS_SERVICE_GENERATION.get()
            ) return false
            val installed = service.redundantVpnOwnerSlot.snapshot() ?: return false
            val recovery = service.recoveryStore.read()
            val current = service.redundantVpnOwnerSlot.snapshot()
            // Route metadata replaces the record without replacing the VPN owner.
            // An actual handoff invalidates this observation; it does not prove Stop.
            if (activeService !== service ||
                service.serviceGeneration != VPN_PROCESS_SERVICE_GENERATION.get() ||
                current?.owner !== installed.owner ||
                current.startOperationId != installed.startOperationId
            ) return null
            if (service.serviceDestroyed || !service.serviceCallbackGate.isOpen()) return false
            if (recovery is RecoveryStoreResult.Failure) return null
            val durable = (recovery as RecoveryStoreResult.Success).value.redundantTransaction
            if (durable != null && (durable.startOperationId != installed.startOperationId ||
                durable.sessionId != sessionId || durable.template.deviceId != deviceId)
            ) return false
            // A cleanup barrier can block work without establishing that the
            // dataplane stopped. Wait for the matching closure to be recorded.
            if (service.redundantStartBlocked() ||
                (durable?.desiredActive == false && durable.stopOperationId != null)
            ) return null
            return durable?.desiredActive == true && durable.retry.stopState == RedundantStopState.NONE &&
                installed.owner.isRunning()
        }

        fun reportDataPlaneStall(leaseId: String): Boolean =
            activeService?.handleDataPlaneStall(leaseId) == true

        fun resumeConnectionIntentRecovery() {
            activeService?.scheduleConnectionIntentAttempt()
        }

        fun setPhysicalNetworks(networks: List<Network>, initialProbeIdentity: String? = null) {
            activeService?.applyPluginPhysicalNetworks(networks, initialProbeIdentity)
        }

        private fun quickActionError(code: String): String = when (code) {
            "vpn_permission_required" -> "Откройте Nelomai и разрешите VPN-подключение"
            "quick_action_plan_unavailable" -> "Откройте Nelomai, чтобы подготовить подключение"
            "invalid_background_token", "missing_background_token" ->
                "Откройте Nelomai и войдите в аккаунт снова"
            "tunnel_operation_in_progress" -> "Дождитесь завершения текущего действия"
            "background_transport_unavailable" -> "Не удалось связаться с панелью"
            "quick_state_persist_failed" -> "Не удалось сохранить команду подключения"
            else -> "Не удалось изменить состояние подключения"
        }
    }

    private fun promoteToForeground() {
        VpnNotificationChannel.create(this)
        ServiceCompat.startForeground(
            systemServiceHost,
            NOTIFICATION_ID,
            connectionNotification(),
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                android.content.pm.ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED
            } else {
                0
            },
        )
    }

    private fun connectionNotification(
        content: String = "VPN-подключение активно",
    ): android.app.Notification {
        val launchIntent = packageManager.getLaunchIntentForPackage(packageName)
        val pendingIntent = launchIntent?.let {
            PendingIntent.getActivity(
                this,
                0,
                it,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )
        }
        return NotificationCompat.Builder(this, VpnNotificationChannel.ID)
            .setSmallIcon(R.drawable.ic_vpn_notification)
            .setContentTitle("Nelomai")
            .setContentText(content)
            .setOngoing(true)
            .setSilent(true)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .apply { pendingIntent?.let(::setContentIntent) }
            .build()
    }

    private fun refreshConnectionNotification(content: String) {
        getSystemService(NotificationManager::class.java).notify(
            NOTIFICATION_ID,
            connectionNotification(content),
        )
    }
}

private class CredentialRotationFailure(val code: String) : RuntimeException(code)

internal sealed class AndroidCoordinatorResult {
    data class Accepted(val envelope: AndroidRecoveryEnvelope) : AndroidCoordinatorResult()
    data class Failure(val code: String) : AndroidCoordinatorResult()
}

internal data class AndroidConnectionIntentDispatchTicket(
    val epoch: Long,
    val expectedGeneration: Long,
)

internal sealed class AndroidQuickToggleDispatch {
    data class Start(
        val ticket: AndroidConnectionIntentDispatchTicket,
        val recoveryOwned: Boolean = false,
    ) :
        AndroidQuickToggleDispatch()

    object Stop : AndroidQuickToggleDispatch()

    data class RedundantStop(val startOperationId: String) : AndroidQuickToggleDispatch()
}

internal class AndroidConnectionIntentDispatchState {
    private val gate = Any()
    private var epoch = 0L
    private var pendingStart = false
    private var pendingMutations = 0

    fun hasPendingWork(): Boolean = synchronized(gate) { pendingStart || pendingMutations > 0 }

    fun dispatchStartMutation(
        executor: Executor,
        ticket: AndroidConnectionIntentDispatchTicket,
        onComplete: () -> Unit,
        mutation: () -> Unit,
    ) {
        synchronized(gate) { pendingMutations++ }
        val finished = AtomicBoolean(false)
        val finish = {
            if (finished.compareAndSet(false, true)) {
                synchronized(gate) {
                    complete(ticket)
                    pendingMutations--
                }
                onComplete()
            }
        }
        try {
            executor.execute {
                try {
                    mutation()
                } finally {
                    finish()
                }
            }
        } catch (error: Throwable) {
            finish()
            throw error
        }
    }

    fun start(expectedGeneration: Long): AndroidConnectionIntentDispatchTicket =
        synchronized(gate) {
            epoch = epoch.checkedIncrementDispatchEpoch()
            pendingStart = true
            AndroidConnectionIntentDispatchTicket(epoch, expectedGeneration)
        }

    fun toggle(
        expectedGeneration: Long,
        durableDesiredActive: Boolean,
        recoveryOwned: Boolean = false,
    ): AndroidQuickToggleDispatch = synchronized(gate) {
        toggleLocked(expectedGeneration, durableDesiredActive, recoveryOwned, null)
    }

    fun toggleFromSnapshot(
        stopOnly: Boolean = false,
        snapshot: () -> RecoveryStoreResult<AndroidRecoveryEnvelope>,
    ): RecoveryStoreResult<AndroidQuickToggleDispatch> = synchronized(gate) {
        when (val result = snapshot()) {
            is RecoveryStoreResult.Success -> RecoveryStoreResult.Success(
                toggleLocked(
                    expectedGeneration = result.value.intent.generation,
                    durableDesiredActive = stopOnly || result.value.intent.desiredActive,
                    recoveryOwned = result.value.leaseTransaction != null,
                    redundantStartOperationId = result.value.redundantTransaction
                        ?.startOperationId,
                ),
            )
            is RecoveryStoreResult.Failure -> result
        }
    }

    private fun toggleLocked(
        expectedGeneration: Long,
        durableDesiredActive: Boolean,
        recoveryOwned: Boolean,
        redundantStartOperationId: String?,
    ): AndroidQuickToggleDispatch {
        if (pendingStart || durableDesiredActive || redundantStartOperationId != null) {
            epoch = epoch.checkedIncrementDispatchEpoch()
            pendingStart = false
            return redundantStartOperationId?.let(AndroidQuickToggleDispatch::RedundantStop)
                ?: AndroidQuickToggleDispatch.Stop
        } else {
            epoch = epoch.checkedIncrementDispatchEpoch()
            pendingStart = true
            return AndroidQuickToggleDispatch.Start(
                AndroidConnectionIntentDispatchTicket(epoch, expectedGeneration),
                recoveryOwned,
            )
        }
    }

    fun invalidate() = synchronized(gate) {
        epoch = epoch.checkedIncrementDispatchEpoch()
        pendingStart = false
    }

    fun isCurrent(ticket: AndroidConnectionIntentDispatchTicket): Boolean =
        synchronized(gate) { pendingStart && ticket.epoch == epoch }

    fun complete(ticket: AndroidConnectionIntentDispatchTicket): Boolean = synchronized(gate) {
        if (!pendingStart || ticket.epoch != epoch) {
            false
        } else {
            pendingStart = false
            true
        }
    }

    fun runLegacyIfCurrent(
        ticket: AndroidConnectionIntentDispatchTicket,
        start: () -> Unit,
    ): Boolean = synchronized(gate) {
        if (!pendingStart || ticket.epoch != epoch) {
            false
        } else {
            try {
                start()
            } finally {
                pendingStart = false
            }
            true
        }
    }

    private fun Long.checkedIncrementDispatchEpoch(): Long =
        if (this == Long.MAX_VALUE) 1L else this + 1L
}

internal fun beginObservedConnectionIntent(
    coordinator: AndroidConnectionIntentCoordinator,
    template: AndroidIntentTemplate,
    validateNewIntent: (AndroidIntentTemplate) -> Unit = {},
    expectedGeneration: Long? = null,
    canCommitNewIntent: () -> Boolean = { true },
    ownerCurrent: () -> Boolean = { true },
    automaticLan: (() -> Boolean)? = null,
    fromQuickToggle: Boolean = false,
    expectedQuickStart: AndroidPendingQuickStart? = null,
    onStarted: (Long) -> Unit,
): AndroidCoordinatorResult = (if (expectedGeneration == null) {
    coordinator.begin(template, validateNewIntent)
} else {
    coordinator.beginDispatched(
        template = template,
        expectedGeneration = expectedGeneration,
        canCommitNewIntent = canCommitNewIntent,
        ownerCurrent = ownerCurrent,
        validateNewIntent = validateNewIntent,
        automaticLan = automaticLan,
        expectedQuickStart = expectedQuickStart,
        fromQuickToggle = fromQuickToggle,
    )
}).also { result ->
    if (result is AndroidCoordinatorResult.Accepted) {
        onStarted(result.envelope.intent.diagnosticsEpisodeId)
    }
}

internal fun executeDispatchedConnectionIntent(
    dispatch: AndroidConnectionIntentDispatchState,
    ticket: AndroidConnectionIntentDispatchTicket,
    begin: () -> AndroidCoordinatorResult,
): AndroidCoordinatorResult {
    if (!dispatch.isCurrent(ticket)) {
        return AndroidCoordinatorResult.Failure("connection_intent_generation_conflict")
    }
    val result = begin()
    return if (dispatch.complete(ticket)) {
        result
    } else {
        AndroidCoordinatorResult.Failure("connection_intent_generation_conflict")
    }
}

internal enum class AndroidQuickStartPolicy {
    RECOVERY,
    LEGACY,
}

internal sealed class AndroidQuickStartExecution {
    data class RecoveryAccepted(val envelope: AndroidRecoveryEnvelope) :
        AndroidQuickStartExecution()

    object LegacyStarted : AndroidQuickStartExecution()
    data class Failure(val code: String) : AndroidQuickStartExecution()
}

internal fun executeDispatchedQuickStart(
    dispatch: AndroidConnectionIntentDispatchState,
    start: AndroidQuickToggleDispatch.Start,
    selectPolicy: () -> AndroidQuickStartPolicy,
    recoveryStart: () -> AndroidCoordinatorResult,
    legacyStart: () -> Unit,
): AndroidQuickStartExecution {
    if (!dispatch.isCurrent(start.ticket)) {
        return AndroidQuickStartExecution.Failure("connection_intent_generation_conflict")
    }
    val policy = if (start.recoveryOwned) {
        AndroidQuickStartPolicy.RECOVERY
    } else {
        try {
            selectPolicy()
        } catch (error: BackgroundConnectionException) {
            return if (dispatch.complete(start.ticket)) {
                AndroidQuickStartExecution.Failure(error.code)
            } else {
                AndroidQuickStartExecution.Failure("connection_intent_generation_conflict")
            }
        } catch (_: Throwable) {
            return if (dispatch.complete(start.ticket)) {
                AndroidQuickStartExecution.Failure("connection_recovery_failed")
            } else {
                AndroidQuickStartExecution.Failure("connection_intent_generation_conflict")
            }
        }
    }
    return when (policy) {
        AndroidQuickStartPolicy.RECOVERY -> when (
            val result = executeDispatchedConnectionIntent(
                dispatch,
                start.ticket,
                recoveryStart,
            )
        ) {
            is AndroidCoordinatorResult.Accepted ->
                AndroidQuickStartExecution.RecoveryAccepted(result.envelope)
            is AndroidCoordinatorResult.Failure -> AndroidQuickStartExecution.Failure(result.code)
        }
        AndroidQuickStartPolicy.LEGACY -> {
            var failure: AndroidQuickStartExecution.Failure? = null
            val dispatched = dispatch.runLegacyIfCurrent(start.ticket) {
                try {
                    legacyStart()
                } catch (error: BackgroundConnectionException) {
                    failure = AndroidQuickStartExecution.Failure(error.code)
                } catch (_: Throwable) {
                    failure = AndroidQuickStartExecution.Failure("legacy_background_start_failed")
                }
            }
            if (!dispatched) {
                AndroidQuickStartExecution.Failure("connection_intent_generation_conflict")
            } else {
                failure ?: AndroidQuickStartExecution.LegacyStarted
            }
        }
    }
}

internal fun cancelDispatchedConnectionIntent(
    dispatch: AndroidConnectionIntentDispatchState,
    cancel: () -> AndroidCoordinatorResult,
): AndroidCoordinatorResult {
    dispatch.invalidate()
    return cancel()
}

internal fun routeCancelledRedundantIntentStop(
    action: String?,
    transaction: AndroidRedundantTransaction,
    stop: (operationId: String, retainActivePeer: Boolean) -> Unit,
) {
    // Only the explicit UI Stop requests retention. Generation cancellation,
    // failed starts and fail-closed cleanup retain their cold-release policy.
    // The recovery store still gates capability/role safety and freezes retries.
    stop(transaction.startOperationId,
        action == NelomaiVpnService.ACTION_CANCEL_CURRENT_CONNECTION_INTENT)
}

internal data class AndroidVpnRevokeDisposition(
    val cancelled: AndroidCoordinatorResult,
    val keepForeground: Boolean,
)

internal fun routeAndroidVpnRevoke(
    dispatch: AndroidConnectionIntentDispatchState,
    coordinator: AndroidConnectionIntentCoordinator,
    runtimeFence: AndroidRuntimeStartDispatchFence,
    updateStopping: () -> Unit,
    resumePendingWork: () -> Boolean,
    stopLocalRuntime: Boolean = false,
): AndroidVpnRevokeDisposition {
    val cancelled = cancelDispatchedConnectionIntent(dispatch) {
        if (stopLocalRuntime) coordinator.cancelCurrentForQuickToggle() else coordinator.cancelCurrent()
    }
    runtimeFence.cancelActive()
    updateStopping()
    val keepForeground = cancelled is AndroidCoordinatorResult.Accepted &&
        runCatching(resumePendingWork).getOrDefault(false)
    return AndroidVpnRevokeDisposition(cancelled, keepForeground)
}

internal fun applyAndroidVpnRevokeLifecycle(
    disposition: AndroidVpnRevokeDisposition,
    invokeFrameworkVpnRevoke: () -> Unit,
) {
    // VpnService.onRevoke() calls stopSelf(). A durable cancellation must keep
    // this service and its executor alive until coordinator cleanup reaches
    // IDLE; stopIfIdle owns the eventual foreground/service teardown.
    if (!disposition.keepForeground) invokeFrameworkVpnRevoke()
}

internal fun applyAndroidVpnServiceIdleLifecycle(
    debouncer: IdleStopDebouncer,
    shouldStop: () -> Boolean,
    stop: () -> Unit,
) {
    if (shouldStop()) {
        debouncer.schedule {
            if (shouldStop()) stop()
        }
    } else {
        debouncer.cancel()
    }
}

internal fun beginDispatchedLogout(
    dispatch: AndroidConnectionIntentDispatchState,
    begin: () -> AndroidLogoutResult,
): AndroidLogoutResult {
    dispatch.invalidate()
    return begin()
}

// A foreground provision has just read /background/capabilities with the
// active credential. Hand that one observation to admission in this VPN
// process only. Do not copy the token or persist a second capability cache.
internal class ProvisionCapabilityRead(private val elapsedMillis: () -> Long) {
    private class Observation(envelope: BackgroundCredentialEnvelope, val at: Long) {
        val device = envelope.deviceId
        val owner = envelope.ownerScope
        val generation = envelope.installGeneration
        val revision = envelope.revision
        val capability = envelope.capability
    }

    private var last: Observation? = null

    @Synchronized fun remember(envelope: BackgroundCredentialEnvelope) {
        last = Observation(envelope, elapsedMillis())
    }

    @Synchronized fun consume(
        current: BackgroundCredentialEnvelope,
        nowUnix: Long,
    ): BackgroundCapabilitySnapshot? {
        val read = last ?: return null
        last = null
        return read.capability?.takeIf {
            elapsedMillis() - read.at in 0L until 3_000L &&
                current.revision == read.revision && current.deviceId == read.device &&
                current.ownerScope == read.owner && current.installGeneration == read.generation &&
                current.pending == null && current.reservation == null && !current.requiresFreshProvision &&
                current.active?.expiresAtUnix?.let { expiry -> expiry > nowUnix } == true &&
                it == current.capability && it.enabled && it.expiresAtUnix > nowUnix
        }
    }
}

internal fun refreshAndValidateNewIntentCapability(
    store: BackgroundCredentialStore,
    template: AndroidIntentTemplate,
    nowUnix: Long,
    provisionInFlight: Boolean = false,
    provisionRead: ProvisionCapabilityRead? = null,
    fetch: (BackgroundCredential) -> BackgroundCapabilitySnapshot,
) {
    if (selectQuickStartPolicy(store, template, nowUnix, provisionInFlight, provisionRead, fetch) ==
        AndroidQuickStartPolicy.LEGACY
    ) {
        throw BackgroundConnectionException("background_credential_capability_unavailable")
    }
}

internal fun redundantCapabilityRequiresStandbyRelease(
    capability: BackgroundCapabilitySnapshot,
    transaction: AndroidRedundantTransaction?,
): Boolean = !capability.reserveEnabled && transaction?.standbyDesired == true

internal fun selectQuickStartPolicy(
    store: BackgroundCredentialStore,
    template: AndroidIntentTemplate,
    nowUnix: Long,
    provisionInFlight: Boolean = false,
    provisionRead: ProvisionCapabilityRead? = null,
    fetch: (BackgroundCredential) -> BackgroundCapabilitySnapshot,
): AndroidQuickStartPolicy {
    val before = when (val result = store.read()) {
        is CredentialStoreResult.Success -> result.value
        is CredentialStoreResult.Failure -> throw BackgroundConnectionException(result.code)
    }
    if (before.logoutState != null) {
        throw BackgroundConnectionException("background_credential_capability_unavailable")
    }
    val credential = before.active ?: if (
        provisionInFlight || before.pending != null || before.reservation != null
    ) {
        throw BackgroundConnectionException("background_credential_provision_pending")
    } else {
        if (template.reserveEnabled != null) {
            throw BackgroundConnectionException("background_credential_capability_unavailable")
        }
        return AndroidQuickStartPolicy.LEGACY
    }
    val refreshed = provisionRead?.takeUnless { provisionInFlight }?.consume(before, nowUnix)
        ?: refreshBackgroundCapability(before.capability, nowUnix) { fetch(credential) }
    val effective = conservativeBackgroundCapability(before.capability, refreshed)
    val after = when (val result = store.updateCapability(before.revision, effective)) {
        is CredentialStoreResult.Success -> result.value
        is CredentialStoreResult.Failure -> throw BackgroundConnectionException(result.code)
    }
    val active = after.active
        ?: throw BackgroundConnectionException("background_credential_capability_unavailable")
    val capability = after.capability
    if (after.logoutState != null || active.deviceId != template.deviceId || capability == null) {
        throw BackgroundConnectionException("background_credential_capability_unavailable")
    }
    return if (capability.enabled && capability.expiresAtUnix > nowUnix) {
        AndroidQuickStartPolicy.RECOVERY
    } else {
        if (template.reserveEnabled != null) {
            throw BackgroundConnectionException("background_credential_capability_unavailable")
        }
        AndroidQuickStartPolicy.LEGACY
    }
}

internal enum class AndroidCoordinatorStep {
    IDLE,
    ACTIVE,
    RETRY,
    CLEANUP_REQUIRED,
    TERMINAL,
    BUSY,
}

internal sealed class AndroidLogoutResult {
    data class Accepted(val envelope: BackgroundCredentialEnvelope) : AndroidLogoutResult()
    data class NotOwned(val envelope: AndroidRecoveryEnvelope) : AndroidLogoutResult()
    data class Failure(val code: String) : AndroidLogoutResult()
}

internal enum class AndroidLogoutStep {
    COMPLETE,
    RETRY,
    REISSUED,
}

internal class BackgroundLogoutRetrySchedule(private val delays: LongArray) {
    private var backoffAttempt = 0
    private var fastReissues = 0

    fun nextDelay(reissued: Boolean): Long {
        // An older installation can encounter several occupied receipt generations.
        // Only a durably saved replacement is eligible for a short retry.
        if (reissued && fastReissues < 16) {
            fastReissues++
            return 250L
        }
        val delay = delays[backoffAttempt]
        backoffAttempt = (backoffAttempt + 1).coerceAtMost(delays.lastIndex)
        return delay
    }

    fun reset() {
        backoffAttempt = 0
        fastReissues = 0
    }
}

internal class AndroidLogoutCoordinator(
    private val credentialStore: BackgroundCredentialStore,
    private val connectionCoordinator: AndroidConnectionIntentCoordinator,
    private val operationId: () -> String = { UUID.randomUUID().toString() },
) {
    fun begin(stopLocalRuntime: Boolean = false): AndroidLogoutResult {
        val credentialBegin = when (val result = credentialStore.beginLogoutCurrent(
            operationId(),
        )) {
            is CredentialStoreResult.Success -> result.value
            is CredentialStoreResult.Failure -> return AndroidLogoutResult.Failure(result.code)
        }
        val nativeOwned = credentialBegin is BackgroundLogoutBegin.Owned
        val cancelled = if (stopLocalRuntime) {
            connectionCoordinator.cancelCurrentForQuickToggle()
        } else {
            connectionCoordinator.cancelCurrent()
        }
        return when (cancelled) {
            is AndroidCoordinatorResult.Failure -> if (nativeOwned) {
                AndroidLogoutResult.Accepted(credentialBegin.envelope)
            } else {
                AndroidLogoutResult.Failure(cancelled.code)
            }
            is AndroidCoordinatorResult.Accepted -> if (nativeOwned) {
                AndroidLogoutResult.Accepted(credentialBegin.envelope)
            } else {
                AndroidLogoutResult.NotOwned(cancelled.envelope)
            }
        }
    }

    fun runOnce(
        panel: AndroidConnectionIntentPanel,
        runtime: AndroidConnectionIntentRuntime,
        activate: (
            BackgroundCredential,
            BackgroundPendingToken,
            String,
        ) -> BackgroundActivationResult,
        finalize: (
            BackgroundCredential,
            String,
            Long,
            String,
            String,
        ) -> BackgroundLogoutFinalizeResult,
    ): AndroidLogoutStep {
        val beforeCleanup = when (val result = credentialStore.read()) {
            is CredentialStoreResult.Success -> result.value
            is CredentialStoreResult.Failure -> return AndroidLogoutStep.RETRY
        }
        val logout = beforeCleanup.logoutState ?: return AndroidLogoutStep.COMPLETE
        if (logout.phase == BackgroundLogoutPhase.FINALIZED) return AndroidLogoutStep.COMPLETE
        beforeCleanup.pending?.let { pending ->
            val installSecret = beforeCleanup.installSecret ?: return AndroidLogoutStep.RETRY
            val credential = try {
                stagedBackgroundCredential(beforeCleanup, pending)
            } catch (_: Throwable) {
                return AndroidLogoutStep.RETRY
            }
            val activeExpiresAtUnix = try {
                val activation = activate(credential, pending, installSecret)
                if (activation.tokenGeneration != pending.tokenGeneration) {
                    return AndroidLogoutStep.RETRY
                }
                activation.activeExpiresAtUnix
            } catch (error: BackgroundConnectionException) {
                if (error.code != "activation_not_applied") {
                    return AndroidLogoutStep.RETRY
                }
                null
            } catch (_: Throwable) {
                return AndroidLogoutStep.RETRY
            }
            when (credentialStore.resolveLogoutPendingActivation(
                beforeCleanup.revision,
                logout.operationId,
                pending.activationOperationId,
                activeExpiresAtUnix,
            )) {
                is CredentialStoreResult.Success -> Unit
                is CredentialStoreResult.Failure -> return AndroidLogoutStep.RETRY
            }
        }
        val connectionEnvelope = when (val result = connectionCoordinator.status()) {
            is RecoveryStoreResult.Success -> result.value
            is RecoveryStoreResult.Failure -> return AndroidLogoutStep.RETRY
        }
        if (connectionEnvelope.redundantTransaction != null) {
            return AndroidLogoutStep.RETRY
        }
        if (connectionEnvelope.intent.desiredActive) {
            when (connectionCoordinator.cancel(connectionEnvelope.intent.generation)) {
                is AndroidCoordinatorResult.Failure -> return AndroidLogoutStep.RETRY
                is AndroidCoordinatorResult.Accepted -> Unit
            }
        }
        when (connectionCoordinator.runOnce(panel, runtime)) {
            AndroidCoordinatorStep.IDLE -> Unit
            else -> return AndroidLogoutStep.RETRY
        }
        when (val result = connectionCoordinator.status()) {
            is RecoveryStoreResult.Failure -> return AndroidLogoutStep.RETRY
            is RecoveryStoreResult.Success -> if (result.value.redundantTransaction != null) {
                return AndroidLogoutStep.RETRY
            }
        }
        val envelope = when (val result = credentialStore.read()) {
            is CredentialStoreResult.Success -> result.value
            is CredentialStoreResult.Failure -> return AndroidLogoutStep.RETRY
        }
        val cleanupCredential = envelope.cleanupCredential
        if (cleanupCredential == null) {
            return when (credentialStore.finalizeLogout(envelope.revision, logout.operationId)) {
                is CredentialStoreResult.Success -> AndroidLogoutStep.COMPLETE
                is CredentialStoreResult.Failure -> AndroidLogoutStep.RETRY
            }
        }
        val deviceId = envelope.deviceId ?: return AndroidLogoutStep.RETRY
        val installSecret = envelope.installSecret ?: return AndroidLogoutStep.RETRY
        // Reissue/write failures can leave a newer tuple in SharedPreferences'
        // cache. Never send it until this exact marker has a successful commit.
        if (credentialStore.persistPendingLogout(envelope.revision, logout.operationId)
            is CredentialStoreResult.Failure) return AndroidLogoutStep.RETRY
        val accepted = try {
            finalize(
                cleanupCredential,
                deviceId,
                logout.installGeneration,
                logout.operationId,
                installSecret,
            )
        } catch (error: BackgroundConnectionException) {
            if (error.code == "operation_id_conflict") {
                val replacement = credentialStore.reissueRejectedLogout(
                    envelope.revision, logout.operationId, operationId(), error.logoutGenerationFloor,
                )
                if (replacement is CredentialStoreResult.Success) {
                    return AndroidLogoutStep.REISSUED
                }
            }
            return AndroidLogoutStep.RETRY
        } catch (_: Throwable) {
            return AndroidLogoutStep.RETRY
        }
        if (accepted.code != "device_revoked_cleanup_accepted" &&
            !(accepted.code == "background_logout_superseded" && accepted.cleanupJobs == 0)) {
            return AndroidLogoutStep.RETRY
        }
        return when (credentialStore.finalizeLogout(envelope.revision, logout.operationId)) {
            is CredentialStoreResult.Success -> AndroidLogoutStep.COMPLETE
            is CredentialStoreResult.Failure -> AndroidLogoutStep.RETRY
        }
    }
}

internal interface AndroidConnectionIntentPanel {
    fun reconcile(
        transaction: AndroidLeaseTransaction,
        cancelIfAbsent: Boolean,
    ): BackgroundReconcileResult

    fun start(
        template: AndroidIntentTemplate,
        transaction: AndroidLeaseTransaction,
        alreadyIssued: Boolean,
        cancellation: CompletableFuture<Unit>,
    ): BackgroundStartResult

    fun syncBindingPreferences(template: AndroidIntentTemplate)

    fun stop(leaseId: String, operationId: String, failureCode: String? = null)
}

internal interface AndroidConnectionIntentRuntime {
    fun start(
        result: BackgroundStartResult,
        operationId: String,
        isCurrent: () -> Boolean,
    ): Boolean
    fun startRedundant(
        result: BackgroundStartResult,
        transaction: AndroidRedundantTransaction,
        isCurrent: () -> Boolean,
    ) {}
    fun stop(): Boolean
    fun stopIfAdmitted(admit: (() -> Unit) -> Boolean): Boolean? {
        var stopped = false
        return if (admit { stopped = stop() }) stopped else null
    }
    fun isRunning(): Boolean
}

internal class AndroidRuntimeStartDispatchFence {
    private val gate = Any()
    private var activeOperationId: String? = null
    private var activeCancellation: (() -> Unit)? = null

    fun dispatchIfCurrent(
        operationId: String,
        isCurrent: () -> Boolean,
        dispatch: () -> Unit,
        cancel: () -> Unit,
    ): Boolean = synchronized(gate) {
        if (!isCurrent()) return@synchronized false
        activeOperationId = operationId
        activeCancellation = cancel
        dispatch()
        true
    }

    fun cancelActive() {
        val cancellation = synchronized(gate) { activeCancellation }
        cancellation?.invoke()
    }

    fun complete(operationId: String) = synchronized(gate) {
        if (activeOperationId == operationId) {
            activeOperationId = null
            activeCancellation = null
        }
    }
}

internal sealed class AndroidRuntimeStartFenceResult {
    object STARTED : AndroidRuntimeStartFenceResult()
    data class FAILED(val errorCode: String) : AndroidRuntimeStartFenceResult()
    object CANCELLED_BEFORE_START : AndroidRuntimeStartFenceResult()
    object CANCELLED_AFTER_START : AndroidRuntimeStartFenceResult()
}

internal fun startRuntimeWithConnectionIntentFence(
    expectedGeneration: Long,
    operationId: String,
    current: () -> AndroidRecoveryEnvelope,
    result: BackgroundStartResult,
    runtime: AndroidConnectionIntentRuntime,
    canStart: () -> Boolean = { true },
): AndroidRuntimeStartFenceResult {
    var dispatched = false
    val started = runtime.start(
        result = result,
        operationId = operationId,
        isCurrent = {
            val before = current()
            (canStart() && before.intent.desiredActive &&
                before.intent.generation == expectedGeneration).also {
                dispatched = it
            }
        },
    )
    if (!dispatched) {
        result.configuration.fill(0)
        return AndroidRuntimeStartFenceResult.CANCELLED_BEFORE_START
    }
    if (!started) return AndroidRuntimeStartFenceResult.FAILED("tunnel_backend_error")
    val after = current()
    return if (!canStart() || !after.intent.desiredActive ||
        after.intent.generation != expectedGeneration
    ) {
        AndroidRuntimeStartFenceResult.CANCELLED_AFTER_START
    } else {
        AndroidRuntimeStartFenceResult.STARTED
    }
}

internal class ServiceConnectionIntentRuntimeBoundary(
    private val startTransport: (
        BackgroundStartResult,
        String,
        (Boolean) -> Unit,
        (String) -> Unit,
    ) -> Unit,
    private val cancelStartTransport: (String) -> Unit = {},
    private val startFence: AndroidRuntimeStartDispatchFence = AndroidRuntimeStartDispatchFence(),
    private val stopTransport: ((Boolean) -> Unit, (String) -> Unit) -> Unit,
    private val running: () -> Boolean,
    private val timeoutMillis: Long = 45_000L,
) : AndroidConnectionIntentRuntime {
    private data class Completion(
        val succeeded: Boolean,
        val errorCode: String? = null,
    )

    override fun start(
        result: BackgroundStartResult,
        operationId: String,
        isCurrent: () -> Boolean,
    ): Boolean {
        val completed = CompletableFuture<Completion>()
        val dispatched = startFence.dispatchIfCurrent(
            operationId = operationId,
            isCurrent = isCurrent,
            dispatch = {
                startTransport(
                    result,
                    operationId,
                    { succeeded -> completed.complete(Completion(succeeded)) },
                    { code -> completed.complete(Completion(false, code)) },
                )
            },
            cancel = { cancelStartTransport(operationId) },
        )
        if (!dispatched) return false
        return try {
            val completion = await(completed)
            completion.errorCode?.let { throw BackgroundConnectionException(stableCode(it)) }
            completion.succeeded
        } finally {
            startFence.complete(operationId)
        }
    }

    override fun stop(): Boolean = stopIfAdmitted { dispatch ->
        dispatch()
        true
    } == true

    override fun stopIfAdmitted(admit: (() -> Unit) -> Boolean): Boolean? {
        val completed = CompletableFuture<Completion>()
        val dispatched = admit {
            stopTransport(
                { succeeded -> completed.complete(Completion(succeeded)) },
                { code -> completed.complete(Completion(false, code)) },
            )
        }
        return if (dispatched) await(completed).succeeded else null
    }

    override fun isRunning(): Boolean = running()

    private fun await(completed: CompletableFuture<Completion>): Completion = try {
        completed.get(timeoutMillis, TimeUnit.MILLISECONDS)
    } catch (_: Throwable) {
        Completion(false, "tunnel_service_timeout")
    }

    private fun stableCode(code: String): String = try {
        code.also(AndroidRecoveryEnvelopeCodec::validateSafeValue)
    } catch (_: Throwable) {
        "tunnel_backend_error"
    }
}

internal data class ConnectionIntentServiceStatus(
    val generation: Long,
    val desiredActive: Boolean,
    val status: String,
    val leasePhase: String?,
    val nextRetryAtUnix: Long?,
    val lastErrorCode: String?,
    val reserveState: String? = null,
    val redundantSessionOwned: Boolean = false,
    val localStopPendingCleanup: Boolean = false,
    val probeLeaseSha256: String? = null,
)

internal enum class AndroidStaleConnectionIntentAction {
    RESUME,
    PUBLISH_STOPPED,
    IGNORE,
}

internal enum class AndroidEnsureRunningDisposition {
    STOP_IDLE,
    RETRY_UNREADABLE_STORE,
    KEEP_RUNNING,
}

internal fun unreadableRecoveryRetryDelay(attempt: Int, delays: LongArray): Long? =
    delays.getOrNull(attempt.coerceAtLeast(0))

internal fun routeAndroidEnsureRunning(
    recovery: RecoveryStoreResult<AndroidRecoveryEnvelope>,
    route: () -> Boolean,
    hasPendingWork: () -> Boolean,
    desiredActive: () -> Boolean?,
    retryUnreadableStore: () -> Unit,
    stopIfIdle: () -> Unit,
): AndroidEnsureRunningDisposition {
    val routed = route()
    val disposition = when {
        recovery is RecoveryStoreResult.Failure ->
            AndroidEnsureRunningDisposition.RETRY_UNREADABLE_STORE
        !routed || hasPendingWork() || desiredActive() == true ->
            AndroidEnsureRunningDisposition.KEEP_RUNNING
        else -> AndroidEnsureRunningDisposition.STOP_IDLE
    }
    when (disposition) {
        AndroidEnsureRunningDisposition.STOP_IDLE -> stopIfIdle()
        AndroidEnsureRunningDisposition.RETRY_UNREADABLE_STORE -> retryUnreadableStore()
        AndroidEnsureRunningDisposition.KEEP_RUNNING -> Unit
    }
    return disposition
}

internal fun shouldRequestConnectionIntentServiceRecovery(
    currentOwner: Any?,
    owner: Any,
    ownerOpen: Boolean,
    force: Boolean,
    hasPendingWork: Boolean,
    recoveryUnreadable: Boolean = false,
    unreadableRetriesExhausted: Boolean = false,
    knownPendingWork: Boolean = hasPendingWork,
): Boolean {
    if (currentOwner != null && currentOwner !== owner) return false
    if (currentOwner === owner && ownerOpen) return false
    // Exhaustion ends this unknown-state recovery episode, including late callbacks.
    // Known pending work must still be handed off if storage becomes readable again.
    if (recoveryUnreadable && unreadableRetriesExhausted && !knownPendingWork) return false
    if (!force && !hasPendingWork && !recoveryUnreadable) return false
    return true
}

internal fun hasDurableConnectionIntentWork(envelope: AndroidRecoveryEnvelope): Boolean =
    (envelope.leaseTransaction != null ||
        envelope.intent.retry.pendingAction == "legacy_runtime_stop") &&
        !envelope.isTerminalConnectionIntent()

internal fun hasDurableVpnServiceWork(envelope: AndroidRecoveryEnvelope): Boolean =
    envelope.redundantTransaction != null || hasDurableConnectionIntentWork(envelope)
internal fun staleConnectionIntentAction(
    step: AndroidCoordinatorStep,
    envelope: AndroidRecoveryEnvelope?,
): AndroidStaleConnectionIntentAction = when {
    envelope == null -> AndroidStaleConnectionIntentAction.RESUME
    hasDurableVpnServiceWork(envelope) -> AndroidStaleConnectionIntentAction.RESUME
    step == AndroidCoordinatorStep.IDLE && !envelope.intent.desiredActive ->
        AndroidStaleConnectionIntentAction.PUBLISH_STOPPED
    else -> AndroidStaleConnectionIntentAction.IGNORE
}

internal enum class BackgroundLogoutReadState {
    NONE,
    PENDING,
    UNREADABLE,
}

internal fun backgroundLogoutClientStartFailure(state: BackgroundLogoutReadState): String? =
    when (state) {
        BackgroundLogoutReadState.NONE -> null
        BackgroundLogoutReadState.PENDING -> "background_credential_logout_pending"
        BackgroundLogoutReadState.UNREADABLE -> "background_credential_unavailable"
    }

internal class BackgroundLogoutServiceLifecycle(
    private val logoutState: () -> BackgroundLogoutReadState,
    private val hasPendingRedundantBarrier: () -> Boolean = { false },
    private val recovery: () -> RecoveryStoreResult<AndroidRecoveryEnvelope>,
    private val beginRedundantStop: (AndroidRedundantTransaction) -> Unit,
    private val runLogout: () -> Unit,
    private val canRunLogout: () -> Boolean = { true },
    private val scheduleRetry: () -> Unit,
    private val stopIfIdle: () -> Unit,
) {
    fun resume(): Boolean = resume(logoutState())

    fun resumeOrStopIfIdle() {
        if (!resume()) stopIfIdle()
    }

    fun onIdleCheck(): Boolean {
        val state = logoutState()
        if (state == BackgroundLogoutReadState.NONE) return false
        resume(state)
        return true
    }

    private fun resume(state: BackgroundLogoutReadState): Boolean {
        when (state) {
            BackgroundLogoutReadState.NONE -> return false
            BackgroundLogoutReadState.UNREADABLE -> {
                scheduleRetry()
                return true
            }
            BackgroundLogoutReadState.PENDING -> Unit
        }
        if (hasPendingRedundantBarrier()) {
            scheduleRetry()
            return true
        }
        when (val current = recovery()) {
            is RecoveryStoreResult.Failure -> scheduleRetry()
            is RecoveryStoreResult.Success -> current.value.redundantTransaction?.let {
                beginRedundantStop(it)
            } ?: if (canRunLogout()) runLogout() else Unit
        }
        return true
    }

    fun onRedundantStopCompleted() {
        if (!resume()) stopIfIdle()
    }
}
internal class ConnectionIntentServiceLifecycle(
    private val coordinator: AndroidConnectionIntentCoordinator,
    private val logoutState: () -> BackgroundLogoutReadState = {
        BackgroundLogoutReadState.NONE
    },
    private val scheduleLogout: () -> Unit = {},
    private val scheduleRedundant: (
        RecoveryStoreResult<AndroidRecoveryEnvelope>,
    ) -> Boolean = { false },
    private val schedule: () -> Unit,
) {
    fun onRetryTimer() {
        resumeDurableWork()
    }

    fun onStickyRestart(): Boolean = resumeDurableWork()

    fun onEnsureRunning(): Boolean = resumeDurableWork()

    fun hasPendingWork(): Boolean =
        logoutState() != BackgroundLogoutReadState.NONE || hasDurableWork()

    fun hasKnownPendingWork(): Boolean =
        logoutState() == BackgroundLogoutReadState.PENDING || hasDurableWork()

    fun hasPendingConnectionWork(): Boolean = hasDurableWork()

    private fun resumeDurableWork(): Boolean {
        if (logoutState() != BackgroundLogoutReadState.NONE) {
            scheduleLogout()
            return true
        }
        val recovery = coordinator.status()
        if ((recovery as? RecoveryStoreResult.Success)
                ?.value?.redundantTransaction != null
        ) {
            return scheduleRedundant(recovery)
        }
        val durable = hasDurableConnectionWork(recovery)
        if (durable) schedule()
        return durable
    }

    private fun hasDurableWork(): Boolean =
        (coordinator.status() as? RecoveryStoreResult.Success)
            ?.value?.let(::hasDurableVpnServiceWork) == true

    private fun hasDurableConnectionWork(
        recovery: RecoveryStoreResult<AndroidRecoveryEnvelope>,
    ): Boolean = (recovery as? RecoveryStoreResult.Success)
        ?.value?.let(::hasDurableConnectionIntentWork) == true
}

internal fun shouldStopVpnService(
    state: SessionState,
    desiredActive: Boolean,
    pendingLogout: Boolean,
    durableConnectionWork: Boolean,
    pendingConnectionStart: Boolean = false,
): Boolean = state != SessionState.RUNNING && !desiredActive && !pendingLogout &&
    !durableConnectionWork && !pendingConnectionStart

internal fun routeDestroyedServiceIdle(
    serviceDestroyed: Boolean,
    recycle: () -> Unit,
): Boolean {
    if (serviceDestroyed) recycle()
    return serviceDestroyed
}

internal fun handleBackgroundLogoutAttemptCompletion(
    ownerServiceGeneration: Long,
    currentServiceGeneration: Long,
    serviceDestroyed: Boolean,
    step: AndroidLogoutStep,
    scheduleRetry: () -> Unit,
    scheduleReissued: () -> Unit,
    complete: () -> Unit,
    completeAfterDestroy: () -> Unit,
) {
    if (ownerServiceGeneration != currentServiceGeneration) return
    if (serviceDestroyed) {
        completeAfterDestroy()
        return
    }
    when (step) {
        AndroidLogoutStep.COMPLETE -> complete()
        AndroidLogoutStep.RETRY -> scheduleRetry()
        AndroidLogoutStep.REISSUED -> scheduleReissued()
    }
}

internal fun legacyStartCallbackDesiredActive(
    durableDesiredActive: Boolean,
    state: SessionState,
): Boolean? = false.takeIf {
    durableDesiredActive && state !in setOf(SessionState.RUNNING, SessionState.STARTING)
}

private fun AndroidRecoveryEnvelope.isTerminalConnectionIntent(): Boolean =
    intent.desiredActive && intent.armedHistory && intent.retry.lastErrorCode != null &&
        intent.retry.nextRetryAtUnix == null &&
        intent.retry.pendingAction != "terminal_after_cleanup"

internal fun interface AndroidConnectionIntentDiagnosticsObserver {
    fun leaseReplacementStarted()
}

internal fun connectionIntentServiceStatus(
    envelope: AndroidRecoveryEnvelope,
    reserveState: String? = null,
    localClosedStartOperationId: String? = null,
    runtimeLeaseId: String? = null,
): ConnectionIntentServiceStatus {
    // The UI must not fall back to a per-lease stop while the service owns
    // cleanup of a whole redundant session (which has no v1 leaseTransaction).
    if (envelope.redundantTransaction != null && !envelope.intent.desiredActive) {
        return redundantStoppingConnectionIntentStatus(envelope).copy(
            status = if (envelope.pendingQuickStart != null) "recovering" else "stopping",
            localStopPendingCleanup = localClosedStartOperationId != null &&
                !envelope.redundantTransaction.desiredActive &&
                localClosedStartOperationId == envelope.redundantTransaction.startOperationId,
        )
    }
    val transaction = envelope.leaseTransaction
    val status = when {
        envelope.pendingQuickStart != null -> "recovering"
        !envelope.intent.desiredActive && transaction != null -> "stopping"
        transaction?.phase == LeasePhase.CLEANUP_PENDING ||
            transaction?.phase == LeasePhase.STALE_CLEANUP -> "stopping"
        envelope.intent.desiredActive && envelope.intent.retry.lastErrorCode != null &&
            envelope.intent.retry.nextRetryAtUnix == null -> "blocked_terminal"
        envelope.intent.desiredActive &&
            (envelope.intent.retry.nextRetryAtUnix != null ||
                envelope.intent.retry.pendingAction != null) -> "recovering"
        envelope.intent.desiredActive &&
            transaction?.phase != LeasePhase.ACTIVE_CHECKPOINT -> "recovering"
        else -> "none"
    }
    // The local member can differ from the last role reported by the panel.
    // Never use a pending operation, a standby or a stale saved lease.
    val pair = envelope.redundantTransaction
    val activeLease = when {
        envelope.pendingQuickStart != null -> null
        pair != null -> pair.localActiveLeaseId?.takeIf {
            pair.desiredActive && pair.stopOperationId == null && pair.retry.pendingNativeActiveLeaseId == null
        }
        transaction != null -> runtimeLeaseId?.takeIf {
            envelope.intent.desiredActive && transaction.phase == LeasePhase.ACTIVE_CHECKPOINT &&
                !transaction.localStopPending && transaction.leaseId == it
        }
        else -> runtimeLeaseId
    }
    return ConnectionIntentServiceStatus(
        generation = envelope.intent.generation,
        desiredActive = envelope.intent.desiredActive,
        status = status,
        leasePhase = transaction?.phase?.wireName,
        nextRetryAtUnix = envelope.intent.retry.nextRetryAtUnix,
        lastErrorCode = envelope.intent.retry.lastErrorCode,
        reserveState = reserveState,
        redundantSessionOwned = envelope.redundantTransaction != null ||
            transaction?.replay?.contractVersion == 2,
        probeLeaseSha256 = activeLease?.takeIf(String::isNotBlank)?.let {
            MessageDigest.getInstance("SHA-256").digest(it.toByteArray(Charsets.UTF_8))
                .joinToString("") { byte -> (byte.toInt() and 0xff).toString(16).padStart(2, '0') }
        },
    )
}

internal fun redundantStoppingConnectionIntentStatus(
    envelope: AndroidRecoveryEnvelope,
): ConnectionIntentServiceStatus = ConnectionIntentServiceStatus(
    generation = envelope.intent.generation,
    desiredActive = false,
    status = "stopping",
    leasePhase = LeasePhase.CLEANUP_PENDING.wireName,
    nextRetryAtUnix = null,
    lastErrorCode = null,
    redundantSessionOwned = true,
)

internal fun redundantNotificationContent(state: RedundantReserveState?): String = when (state) {
    RedundantReserveState.WARMING -> "Резерв запускается"
    RedundantReserveState.READY -> "Резерв готов"
    RedundantReserveState.UNAVAILABLE -> "Резерв временно недоступен"
    RedundantReserveState.FAILOVER -> "Подключено через резервный сервер"
    null -> "VPN-подключение активно"
}

internal fun connectionIntentRetryNotificationContent(): String =
    "Проверяем стабильность подключения; при необходимости повторим попытку автоматически"

internal fun connectionIntentPersistedDelayMillis(
    envelope: AndroidRecoveryEnvelope,
    nowUnix: Long,
): Long = envelope.intent.retry.nextRetryAtUnix
    ?.let { retryAt ->
        (retryAt - nowUnix)
            .coerceAtLeast(0)
            .coerceAtMost(900)
            .times(1_000)
    }
    ?: 0L

internal fun routeInitialTerminalDiagnosticHandoff(
    outcome: AutomaticDiagnosticsConnectionIntentReportOutcome,
    acknowledge: () -> Unit,
    continueRecovery: () -> Unit,
) {
    try {
        if (outcome.allowsTerminalHandoff) acknowledge()
    } finally {
        continueRecovery()
    }
}

internal fun quickConnectionIntentTemplate(
    deviceId: String,
    quick: QuickTunnelTemplate,
    androidApiLevel: Int,
): AndroidIntentTemplate {
    val selected = quick.connection
    return AndroidIntentTemplate(
        deviceId = deviceId,
        accountScope = deviceId,
        layer = selected.layer,
        ticConnectionMode = selected.ticConnectionMode,
        routeMode = selected.routeMode,
        egressMode = selected.egressMode,
        allowAlternate = selected.allowAlternate,
        options = normalizeAndroidTunnelOptions(androidApiLevel, quick.options),
        reserveEnabled = selected.reserveEnabled,
        quickPlanRevision = quick.planRevision,
    )
}

internal class AndroidConnectionIntentCoordinator(
    private val store: AndroidRecoveryStore,
    private val operationId: () -> String = { UUID.randomUUID().toString() },
    private val errorPolicy: ConnectionIntentErrorPolicy = ConnectionIntentErrorPolicy(),
    private val nowUnix: () -> Long = { System.currentTimeMillis() / 1_000 },
    private val diagnostics: AndroidConnectionIntentDiagnosticsObserver =
        AndroidConnectionIntentDiagnosticsObserver {},
) {
    // Never persist this proof: a restored journal may already have reached the panel.
    private val freshQuickStart = AtomicReference<AndroidStartReplay?>()
    private val operationGate = AtomicBoolean(false)
    private data class PendingStartRequest(
        val operationId: String,
        val cancellation: CompletableFuture<Unit> = CompletableFuture(),
    )
    private val pendingStartRequest = AtomicReference<PendingStartRequest?>()

    // Serialize local replacement with replay/cleanup, without disarming the
    // intent. Explicit cancellation still advances the durable generation.
    fun beginLocalRestart(): Boolean = operationGate.compareAndSet(false, true)
    fun completeLocalRestart() { operationGate.set(false) }

    fun begin(
        template: AndroidIntentTemplate,
        validateNewIntent: (AndroidIntentTemplate) -> Unit = {},
    ): AndroidCoordinatorResult = beginInternal(
        template = template,
        validateNewIntent = validateNewIntent,
        expectedGeneration = null,
        canCommitNewIntent = { true },
        ownerCurrent = { true },
    )

    fun beginDispatched(
        template: AndroidIntentTemplate,
        expectedGeneration: Long,
        canCommitNewIntent: () -> Boolean,
        ownerCurrent: () -> Boolean = { true },
        validateNewIntent: (AndroidIntentTemplate) -> Unit = {},
        automaticLan: (() -> Boolean)? = null,
        fromQuickToggle: Boolean = false,
        expectedQuickStart: AndroidPendingQuickStart? = null,
    ): AndroidCoordinatorResult = beginInternal(
        template,
        validateNewIntent,
        expectedGeneration,
        canCommitNewIntent,
        ownerCurrent,
        automaticLan,
        fromQuickToggle,
        expectedQuickStart,
    )

    private fun beginInternal(
        template: AndroidIntentTemplate,
        validateNewIntent: (AndroidIntentTemplate) -> Unit,
        expectedGeneration: Long?,
        canCommitNewIntent: () -> Boolean,
        ownerCurrent: () -> Boolean,
        automaticLan: (() -> Boolean)? = null,
        fromQuickToggle: Boolean = false,
        expectedQuickStart: AndroidPendingQuickStart? = null,
    ): AndroidCoordinatorResult {
        if (!canCommitNewIntent()) {
            return AndroidCoordinatorResult.Failure("connection_intent_generation_conflict")
        }
        val current = when (val result = store.read()) {
            is RecoveryStoreResult.Success -> result.value
            is RecoveryStoreResult.Failure -> return AndroidCoordinatorResult.Failure(result.code)
        }
        if (expectedQuickStart != null && !expectedQuickStart.matchesJournalEntry(current.pendingQuickStart)) {
            return AndroidCoordinatorResult.Failure("connection_intent_generation_conflict")
        }
        if (current.redundantTransaction != null) {
            return AndroidCoordinatorResult.Failure("connection_recovery_v2_owned")
        }
        if (expectedGeneration != null && current.intent.generation != expectedGeneration) {
            return AndroidCoordinatorResult.Failure("connection_intent_generation_conflict")
        }
        val existing = current.intent.template
        val retryTemplate = if (automaticLan != null && existing != null) {
            template.copy(options = template.options.copy(excludeLocalNetworks = existing.options.excludeLocalNetworks))
        } else template
        if (current.intent.desiredActive && existing == retryTemplate &&
            !current.isTerminalConnectionIntent()
        ) {
            return AndroidCoordinatorResult.Accepted(current)
        }
        if (current.leaseTransaction != null && !current.isTerminalConnectionIntent()) {
            return AndroidCoordinatorResult.Failure("connection_cleanup_pending")
        }
        val newTemplate = if (automaticLan != null) {
            val excluded = try { automaticLan() } catch (_: java.io.IOException) {
                return AndroidCoordinatorResult.Failure("android_lan_mode_unavailable")
            }
            template.copy(options = template.options.copy(excludeLocalNetworks = excluded))
        } else template
        try {
            validateNewIntent(newTemplate)
        } catch (error: BackgroundConnectionException) {
            return AndroidCoordinatorResult.Failure(error.code)
        } catch (_: Throwable) {
            return AndroidCoordinatorResult.Failure("connection_recovery_failed")
        }
        if (!canCommitNewIntent()) {
            return AndroidCoordinatorResult.Failure("connection_intent_generation_conflict")
        }
        val validatedCurrent = when (val result = store.read()) {
            is RecoveryStoreResult.Success -> result.value
            is RecoveryStoreResult.Failure -> return AndroidCoordinatorResult.Failure(result.code)
        }
        if (validatedCurrent.intent.generation != current.intent.generation) {
            return AndroidCoordinatorResult.Failure("connection_intent_generation_conflict")
        }
        val measured = requiresMeasuredCandidateSelection(
            newTemplate.layer,
            newTemplate.ticConnectionMode,
            newTemplate.allowAlternate,
        )
        val replay = AndroidStartReplay(
            startOperationId = operationId(),
            contractVersion = if (newTemplate.reserveEnabled == null) 1 else 2,
            requestFingerprint = androidConnectionIntentFingerprint(
                newTemplate, measured, newTemplate.reserveEnabled,
            ),
        )
        // Publish before the journal becomes observable to a concurrent runOnce.
        // Losing a marker can only cause an extra reconcile.
        if (fromQuickToggle && replay.contractVersion == 2) freshQuickStart.set(replay)
        val saved = if (current.isTerminalConnectionIntent()) {
            store.restartTerminal(current.intent.generation, newTemplate, replay, operationId(), expectedQuickStart, ownerCurrent)
        } else {
            store.beginStart(current.intent.generation, newTemplate, replay, expectedQuickStart, ownerCurrent)
        }
        return when (saved) {
            is RecoveryStoreResult.Success -> {
                if (ownerCurrent()) AndroidCoordinatorResult.Accepted(saved.value) else {
                    cancel(saved.value.intent.generation)
                    AndroidCoordinatorResult.Failure("tunnel_start_cancelled")
                }
            }
            is RecoveryStoreResult.Failure -> AndroidCoordinatorResult.Failure(saved.code)
        }
    }

    fun cancel(): AndroidCoordinatorResult {
        return cancelCurrent()
    }

    fun cancelCurrent(): AndroidCoordinatorResult {
        return when (val result = store.cancelCurrentIntent()) {
            is RecoveryStoreResult.Success -> {
                cancelPendingStartRequest(result.value)
                AndroidCoordinatorResult.Accepted(result.value)
            }
            is RecoveryStoreResult.Failure -> AndroidCoordinatorResult.Failure(result.code)
        }
    }

    fun cancelCurrentForQuickToggle(tileRevision: Long? = null, pendingStop: RedundantCancelTombstone? = null): AndroidCoordinatorResult {
        return when (val result = store.cancelCurrentIntentForQuickToggle(tileRevision, pendingStop)) {
            is RecoveryStoreResult.Success -> {
                cancelPendingStartRequest(result.value)
                AndroidCoordinatorResult.Accepted(result.value)
            }
            is RecoveryStoreResult.Failure -> AndroidCoordinatorResult.Failure(result.code)
        }
    }

    fun cancel(expectedGeneration: Long): AndroidCoordinatorResult {
        return when (val result = store.setDesiredActive(expectedGeneration, false)) {
            is RecoveryStoreResult.Success -> {
                cancelPendingStartRequest(result.value)
                AndroidCoordinatorResult.Accepted(result.value)
            }
            is RecoveryStoreResult.Failure -> AndroidCoordinatorResult.Failure(result.code)
        }
    }

    private fun cancelPendingStartRequest(envelope: AndroidRecoveryEnvelope) {
        val transaction = envelope.leaseTransaction ?: return
        if (envelope.intent.desiredActive) return
        // Cancel both initial allocation and replay of an already issued lease.
        // Signal only after durable cancellation, independent of any cleanup queue.
        pendingStartRequest.get()?.takeIf {
            it.operationId == transaction.startOperationId
        }?.cancellation?.complete(Unit)
    }

    fun dataPlaneStalled(leaseId: String): AndroidCoordinatorResult {
        val current = when (val result = store.read()) {
            is RecoveryStoreResult.Success -> result.value
            is RecoveryStoreResult.Failure -> return AndroidCoordinatorResult.Failure(result.code)
        }
        val template = current.intent.template
            ?: return AndroidCoordinatorResult.Failure("connection_intent_invalid")
        val dynamicPoolBacked = requiresMeasuredCandidateSelection(
            template.layer,
            template.ticConnectionMode,
            template.allowAlternate,
        )
        val alreadyScheduled = current.leaseTransaction?.let { transaction ->
            transaction.phase == LeasePhase.CLEANUP_PENDING &&
                transaction.leaseId == leaseId &&
                current.intent.retry.pendingAction == "new_operation_after_cleanup" &&
                current.intent.retry.lastErrorCode == "tunnel_data_plane_stalled"
        } == true
        return when (val result = store.scheduleStalledRecovery(
            expectedGeneration = current.intent.generation,
            leaseId = leaseId,
            stopOperationId = current.leaseTransaction?.stopOperationId ?: operationId(),
            dynamicPoolBacked = dynamicPoolBacked,
            nowUnix = nowUnix(),
        )) {
            is RecoveryStoreResult.Success -> {
                if (!alreadyScheduled) diagnostics.leaseReplacementStarted()
                AndroidCoordinatorResult.Accepted(result.value)
            }
            is RecoveryStoreResult.Failure -> AndroidCoordinatorResult.Failure(result.code)
        }
    }

    fun status(): RecoveryStoreResult<AndroidRecoveryEnvelope> = store.read()

    fun credentialProvisioningCompleted(): AndroidCoordinatorResult {
        val current = when (val result = store.read()) {
            is RecoveryStoreResult.Success -> result.value
            is RecoveryStoreResult.Failure -> return AndroidCoordinatorResult.Failure(result.code)
        }
        return when (val result = store.clearCredentialProvisioningBarrier(
            current.intent.generation,
        )) {
            is RecoveryStoreResult.Success -> AndroidCoordinatorResult.Accepted(result.value)
            is RecoveryStoreResult.Failure -> AndroidCoordinatorResult.Failure(result.code)
        }
    }

    fun acknowledgeInitialTerminalDiagnostic(): RecoveryStoreResult<AndroidRecoveryEnvelope> {
        val current = when (val result = store.read()) {
            is RecoveryStoreResult.Success -> result.value
            is RecoveryStoreResult.Failure -> return result
        }
        return store.acknowledgeInitialTerminalDiagnostic(
            current.intent.generation,
            current.intent.diagnosticsEpisodeId,
        )
    }

    fun acknowledgeInitialTerminalDiagnostic(
        expectedGeneration: Long,
    ): RecoveryStoreResult<AndroidRecoveryEnvelope> =
        store.acknowledgeInitialTerminalDiagnostic(expectedGeneration)

    fun acknowledgeInitialTerminalDiagnostic(
        expectedGeneration: Long,
        expectedDiagnosticsEpisodeId: Long,
    ): RecoveryStoreResult<AndroidRecoveryEnvelope> =
        store.acknowledgeInitialTerminalDiagnostic(
            expectedGeneration,
            expectedDiagnosticsEpisodeId,
        )

    fun quickToggle(
        dispatch: AndroidConnectionIntentDispatchState,
        stopOnly: Boolean = false,
    ): RecoveryStoreResult<AndroidQuickToggleDispatch> =
        dispatch.toggleFromSnapshot(stopOnly, store::read)

    fun runOnce(
        panel: AndroidConnectionIntentPanel,
        runtime: AndroidConnectionIntentRuntime,
        canStart: () -> Boolean = { true },
        validateNewIntent: (AndroidIntentTemplate) -> Unit = {},
    ): AndroidCoordinatorStep = runOnce(
        panel,
        runtime,
        validateNewIntent,
        onRecovered = {},
        canStart = canStart,
    )

    fun runOnce(
        panel: AndroidConnectionIntentPanel,
        runtime: AndroidConnectionIntentRuntime,
        @Suppress("UNUSED_PARAMETER")
        validateNewIntent: (AndroidIntentTemplate) -> Unit,
        onRecovered: (Long) -> Unit,
        canStart: () -> Boolean = { true },
    ): AndroidCoordinatorStep {
        if (!operationGate.compareAndSet(false, true)) return AndroidCoordinatorStep.BUSY
        return try {
            var envelope = store.read().coordinatorEnvelopeOrNull()
                ?: return AndroidCoordinatorStep.TERMINAL
            if (envelope.intent.retry.pendingAction == "legacy_runtime_stop") {
                return stopLegacyRuntime(envelope, runtime)
            }
            if (envelope.isTerminalConnectionIntent()) return AndroidCoordinatorStep.TERMINAL
            if (envelope.intent.retry.terminalDiagnosticPending) {
                return AndroidCoordinatorStep.RETRY
            }
            var transaction = envelope.leaseTransaction ?: return AndroidCoordinatorStep.IDLE
            if (envelope.intent.desiredActive &&
                transaction.phase !in setOf(LeasePhase.CLEANUP_PENDING, LeasePhase.STALE_CLEANUP) &&
                !canStart()
            ) {
                return AndroidCoordinatorStep.BUSY
            }
            resumePendingAction(
                envelope,
                transaction,
                panel,
                runtime,
                canStart,
            )?.let { return it }
            envelope = store.read().coordinatorEnvelopeOrNull()
                ?: return AndroidCoordinatorStep.TERMINAL
            transaction = envelope.leaseTransaction ?: return AndroidCoordinatorStep.IDLE
            if (transaction.replay.contractVersion == 2) {
                return runPendingRedundantStart(envelope, transaction, panel, runtime, canStart)
            }
            when (transaction.phase) {
                LeasePhase.START_PENDING -> runPendingStart(
                    envelope,
                    transaction,
                    panel,
                    runtime,
                    onRecovered,
                    canStart,
                )
                LeasePhase.LEASE_ACQUIRED -> {
                    if (!envelope.intent.desiredActive) {
                        requireCleanup(envelope, transaction)
                        cleanup(panel, runtime)
                    } else {
                        exactReplayAndStart(
                            envelope,
                            transaction,
                            panel,
                            runtime,
                            leaseAlreadyStored = true,
                            onRecovered = onRecovered,
                            canStart = canStart,
                        )
                    }
                }
                LeasePhase.ACTIVE_CHECKPOINT -> {
                    if (!envelope.intent.desiredActive) {
                        requireCleanup(envelope, transaction)
                        cleanup(panel, runtime)
                    } else if (runtime.isRunning()) {
                        AndroidCoordinatorStep.ACTIVE
                    } else {
                        exactReplayAndStart(
                            envelope,
                            transaction,
                            panel,
                            runtime,
                            leaseAlreadyStored = true,
                            onRecovered = onRecovered,
                            canStart = canStart,
                        )
                    }
                }
                LeasePhase.CLEANUP_PENDING, LeasePhase.STALE_CLEANUP -> cleanup(panel, runtime)
            }
        } catch (error: BackgroundConnectionException) {
            recordFailureDecision(error.code, error.retryAfterHeader)
        } catch (_: Throwable) {
            recordTerminalFailure("connection_recovery_failed")
        } finally {
            operationGate.set(false)
        }
    }

    private fun stopLegacyRuntime(
        envelope: AndroidRecoveryEnvelope,
        runtime: AndroidConnectionIntentRuntime,
    ): AndroidCoordinatorStep {
        val generation = envelope.intent.generation
        fun retry(code: String) = recordDirectRetry(
            code, expectedGeneration = generation, pendingAction = "legacy_runtime_stop",
        )
        return try {
            val stopped = runtime.stopIfAdmitted { dispatch ->
                when (val admitted = store.dispatchLegacyRuntimeStop(generation, dispatch)) {
                    is RecoveryStoreResult.Failure -> throw BackgroundConnectionException(admitted.code)
                    is RecoveryStoreResult.Success -> admitted.value
                }
            }
            when (stopped) {
                null -> AndroidCoordinatorStep.BUSY
                false -> retry("legacy_runtime_stop_pending")
                true -> when (store.completeLegacyRuntimeStop(generation)) {
                    is RecoveryStoreResult.Success -> AndroidCoordinatorStep.IDLE
                    is RecoveryStoreResult.Failure -> AndroidCoordinatorStep.RETRY
                }
            }
        } catch (error: BackgroundConnectionException) {
            retry(error.code)
        } catch (_: Throwable) {
            retry("legacy_runtime_stop_failed")
        }
    }

    private fun recordFailureDecision(
        code: String,
        retryAfterHeader: String? = null,
    ): AndroidCoordinatorStep {
        val envelope = store.read().coordinatorEnvelopeOrNull()
            ?: return AndroidCoordinatorStep.TERMINAL
        if (!envelope.intent.desiredActive) {
            return continueDisarmed(envelope, code)
        }
        if (code == "background_credential_provision_pending") {
            return recordDirectRetry(code)
        }
        val retry = envelope.intent.retry
        val decision = errorPolicy.classify(
            code,
            serviceRecoveryUsed = retry.serviceRecoveryUsed,
            profileRetryUsed = retry.profileRetryUsed,
            reconcileOnceUsed = retry.reconcileOnceUsed,
        )
        val profileCode = code in setOf(
            "amneziawg_profile_mismatch",
            "awg3_profile_apply_failed",
            "awg3_profile_transform_mismatch",
        )
        if (decision == ConnectionIntentDecision.TERMINAL) {
            return recordTerminalFailure(code)
        }
        val delay = if (decision == ConnectionIntentDecision.RETRY_AFTER) {
            errorPolicy.retryAfterSeconds(retryAfterHeader)
        } else {
            RETRY_DELAYS_SECONDS[retry.attempt.coerceAtMost(RETRY_DELAYS_SECONDS.lastIndex)]
        }
        val retryAt = nowUnix().saturatingAdd(delay)
        if (decision == ConnectionIntentDecision.RETRY_ONCE && profileCode) {
            val transaction = envelope.leaseTransaction
                ?: return AndroidCoordinatorStep.TERMINAL
            val leaseId = transaction.leaseId ?: run {
                recordTerminalFailure("connection_cleanup_lease_unavailable")
                return AndroidCoordinatorStep.TERMINAL
            }
            diagnostics.leaseReplacementStarted()
            return when (store.scheduleProfileRetryAfterCleanup(
                expectedGeneration = envelope.intent.generation,
                leaseId = leaseId,
                stopOperationId = operationId(),
                errorCode = code,
                nextRetryAtUnix = retryAt,
                scheduledDelaySeconds = delay,
            )) {
                is RecoveryStoreResult.Success -> AndroidCoordinatorStep.RETRY
                is RecoveryStoreResult.Failure -> AndroidCoordinatorStep.TERMINAL
            }
        }
        if (decision == ConnectionIntentDecision.RETRY_NEW_OPERATION) {
            diagnostics.leaseReplacementStarted()
            val transaction = envelope.leaseTransaction
                ?: return AndroidCoordinatorStep.TERMINAL
            if (transaction.phase in setOf(LeasePhase.CLEANUP_PENDING, LeasePhase.STALE_CLEANUP)) {
                store.recordFailure(
                    expectedGeneration = envelope.intent.generation,
                    errorCode = code,
                    nextRetryAtUnix = retryAt,
                    scheduledDelaySeconds = delay,
                    pendingAction = "new_operation_after_cleanup",
                )
                return AndroidCoordinatorStep.RETRY
            }
            store.replaceStartOperation(
                envelope.intent.generation,
                transaction.replay.copy(startOperationId = operationId()),
                code,
                retryAt,
                delay,
            )
            return AndroidCoordinatorStep.RETRY
        }
        store.recordFailure(
            expectedGeneration = envelope.intent.generation,
            errorCode = code,
            nextRetryAtUnix = retryAt,
            scheduledDelaySeconds = delay,
            serviceRecoveryUsed = retry.serviceRecoveryUsed ||
                (decision == ConnectionIntentDecision.RETRY_ONCE && code == "service_unavailable"),
            profileRetryUsed = retry.profileRetryUsed ||
                (decision == ConnectionIntentDecision.RETRY_ONCE && profileCode),
            reconcileOnceUsed = retry.reconcileOnceUsed ||
                decision == ConnectionIntentDecision.RECONCILE_ONCE,
            pendingAction = when (decision) {
                ConnectionIntentDecision.RECONCILE_THEN_RETRY,
                ConnectionIntentDecision.RECONCILE_ONCE,
                -> "reconcile"
                ConnectionIntentDecision.LOCAL_RESTART -> "local_restart"
                else -> retry.pendingAction
            },
        )
        return AndroidCoordinatorStep.RETRY
    }

    private fun resumePendingAction(
        envelope: AndroidRecoveryEnvelope,
        transaction: AndroidLeaseTransaction,
        panel: AndroidConnectionIntentPanel,
        runtime: AndroidConnectionIntentRuntime,
        canStart: () -> Boolean,
    ): AndroidCoordinatorStep? {
        if (!envelope.intent.desiredActive &&
            envelope.intent.retry.pendingAction !in setOf(
                "initial_terminal_after_cleanup",
                "terminal_after_cleanup",
            )
        ) {
            store.clearPendingRetryAction(envelope.intent.generation)
                .coordinatorEnvelopeOrThrow()
            return null
        }
        return when (envelope.intent.retry.pendingAction) {
        "validate_capability",
        "redundant_total_loss_restart",
        -> {
            // Older versions allocated the operation before capability validation. This marker
            // therefore belongs to an already-durable operation and must resume service-owned.
            store.clearPendingRetryAction(envelope.intent.generation)
                .coordinatorEnvelopeOrThrow()
            null
        }
        "local_restart" -> {
            if (runtime.isRunning() && !runtime.stop()) {
                recordDirectRetry("local_restart_pending")
            } else {
                store.clearPendingRetryAction(envelope.intent.generation)
                    .coordinatorEnvelopeOrThrow()
                null
            }
        }
        "reconcile" -> {
            if (envelope.intent.desiredActive && !canStart()) {
                return AndroidCoordinatorStep.BUSY
            }
            val reconciled = panel.reconcile(
                transaction,
                cancelIfAbsent = !envelope.intent.desiredActive,
            )
            if (transaction.cleanupFailureCode == "tunnel_data_plane_stalled") {
                return resumeStalledStopReconcile(envelope, transaction, reconciled)
            }
            when (reconciled.state) {
                "applying", "compensating" ->
                    recordDirectRetry("operation_reconcile_pending")
                "terminal", "cancelled" -> closeAuthoritativePendingStartAndRetry(
                    envelope,
                    transaction,
                    "operation_reconcile_${reconciled.state}",
                )
                "not_found", "pending", "applied" -> {
                    if (reconciled.state == "applied" && transaction.leaseId != null &&
                        reconciled.leaseId != null && reconciled.leaseId != transaction.leaseId
                    ) {
                        recordTerminalFailure("request_fingerprint_mismatch")
                    } else {
                        store.clearPendingRetryAction(envelope.intent.generation)
                            .coordinatorEnvelopeOrThrow()
                        null
                    }
                }
                else -> {
                    recordTerminalFailure("invalid_background_response")
                }
            }
        }
        "new_operation_after_cleanup" -> null
        "terminal_after_cleanup" -> null
        "initial_terminal_after_cleanup" -> null
        null -> null
        else -> {
            recordTerminalFailure("connection_intent_invalid")
        }
        }
    }

    private fun resumeStalledStopReconcile(
        envelope: AndroidRecoveryEnvelope,
        transaction: AndroidLeaseTransaction,
        reconciled: BackgroundReconcileResult,
    ): AndroidCoordinatorStep {
        val expectedLeaseId = requireNotNull(transaction.leaseId)
        if (reconciled.leaseId?.let { it != expectedLeaseId } == true ||
            (reconciled.leaseId == null && reconciled.leaseStatus != null)
        ) {
            return recordTerminalFailure("invalid_background_response")
        }
        return when (reconciled.state) {
            "pending", "applying", "compensating" ->
                recordDirectRetry("operation_reconcile_pending")
            "not_found" -> {
                if (reconciled.leaseId != null || reconciled.leaseStatus != null) {
                    recordTerminalFailure("invalid_background_response")
                } else {
                    recordDirectRetry(
                        "connection_stalled_stop_replay_pending",
                        pendingAction = "new_operation_after_cleanup",
                    )
                }
            }
            "applied", "terminal", "cancelled" -> {
                if (reconciled.leaseId == expectedLeaseId &&
                    reconciled.leaseStatus in setOf("released", "failed")
                ) {
                    store.completeCleanupAndRestart(
                        envelope.intent.generation,
                        transaction.replay.copy(startOperationId = operationId()),
                    ).coordinatorEnvelopeOrThrow()
                    recordDirectRetry("connection_restart_pending")
                } else {
                    recordBlockedStalledRecovery(envelope)
                }
            }
            else -> recordTerminalFailure("invalid_background_response")
        }
    }

    private fun recordBlockedStalledRecovery(
        envelope: AndroidRecoveryEnvelope,
    ): AndroidCoordinatorStep = when (store.recordFailure(
        expectedGeneration = envelope.intent.generation,
        errorCode = "connection_stall_not_recyclable",
        nextRetryAtUnix = null,
        pendingAction = null,
    )) {
        is RecoveryStoreResult.Success -> AndroidCoordinatorStep.TERMINAL
        is RecoveryStoreResult.Failure -> AndroidCoordinatorStep.TERMINAL
    }

    private fun recordTerminalFailure(code: String): AndroidCoordinatorStep {
        val envelope = store.read().coordinatorEnvelopeOrNull()
            ?: return AndroidCoordinatorStep.TERMINAL
        val transaction = envelope.leaseTransaction
        val leaseId = transaction?.leaseId
        if (leaseId != null) {
            val scheduled = if (envelope.intent.armedHistory) {
                store.scheduleTerminalAfterCleanup(
                    expectedGeneration = envelope.intent.generation,
                    leaseId = leaseId,
                    stopOperationId = transaction.stopOperationId ?: operationId(),
                    errorCode = code,
                )
            } else {
                store.scheduleInitialTerminalAfterCleanup(
                    expectedGeneration = envelope.intent.generation,
                    leaseId = leaseId,
                    stopOperationId = transaction.stopOperationId ?: operationId(),
                    errorCode = code,
                )
            }
            return when (scheduled) {
                is RecoveryStoreResult.Success -> if (envelope.intent.armedHistory) {
                    AndroidCoordinatorStep.RETRY
                } else {
                    AndroidCoordinatorStep.RETRY
                }
                is RecoveryStoreResult.Failure -> AndroidCoordinatorStep.TERMINAL
            }
        }
        if (!envelope.intent.armedHistory) {
            return when (store.scheduleInitialTerminalReconcile(
                envelope.intent.generation,
                code,
            )) {
                is RecoveryStoreResult.Success -> AndroidCoordinatorStep.RETRY
                is RecoveryStoreResult.Failure -> AndroidCoordinatorStep.TERMINAL
            }
        }
        store.recordFailure(envelope.intent.generation, code, null)
        return AndroidCoordinatorStep.TERMINAL
    }

    private fun continueDisarmed(
        envelope: AndroidRecoveryEnvelope,
        code: String,
    ): AndroidCoordinatorStep {
        val transaction = envelope.leaseTransaction ?: return AndroidCoordinatorStep.IDLE
        transaction.leaseId?.let { leaseId ->
            when (store.requireCleanup(
                envelope.intent.generation,
                leaseId,
                transaction.stopOperationId ?: operationId(),
            )) {
                is RecoveryStoreResult.Success -> Unit
                is RecoveryStoreResult.Failure -> return AndroidCoordinatorStep.TERMINAL
            }
        }
        return recordDirectRetry(code)
    }

    private fun recordDirectRetry(
        code: String,
        pendingAction: String? = null,
        expectedGeneration: Long? = null,
    ): AndroidCoordinatorStep {
        val envelope = store.read().coordinatorEnvelopeOrNull()
            ?: return AndroidCoordinatorStep.TERMINAL
        if (expectedGeneration != null && envelope.intent.generation != expectedGeneration) {
            return AndroidCoordinatorStep.BUSY
        }
        val retry = envelope.intent.retry
        // A successful reply saying cleanup is still running is progress, not
        // a transport failure. Keep polling it promptly; actual failures retain
        // the normal backoff and the durable journal still fences every Start.
        val delay = if (!envelope.intent.desiredActive && code in setOf(
                "operation_reconcile_pending", "connection_cleanup_reconcile_pending",
            )) 2L else RETRY_DELAYS_SECONDS[
            retry.attempt.coerceAtMost(RETRY_DELAYS_SECONDS.lastIndex)
        ]
        val result = store.recordFailure(
            expectedGeneration = envelope.intent.generation,
            errorCode = code,
            nextRetryAtUnix = nowUnix().saturatingAdd(delay),
            scheduledDelaySeconds = delay,
            pendingAction = pendingAction ?: retry.pendingAction,
        )
        return if (result is RecoveryStoreResult.Success) {
            AndroidCoordinatorStep.RETRY
        } else if (expectedGeneration != null && result is RecoveryStoreResult.Failure &&
            result.code == "connection_intent_generation_conflict"
        ) {
            AndroidCoordinatorStep.BUSY
        } else {
            AndroidCoordinatorStep.TERMINAL
        }
    }

    private fun recordTerminalCleanupRetry(): AndroidCoordinatorStep {
        val envelope = store.read().coordinatorEnvelopeOrNull()
            ?: return AndroidCoordinatorStep.TERMINAL
        val retry = envelope.intent.retry
        val delay = RETRY_DELAYS_SECONDS[
            retry.attempt.coerceAtMost(RETRY_DELAYS_SECONDS.lastIndex)
        ]
        val result = store.recordTerminalCleanupRetry(
            expectedGeneration = envelope.intent.generation,
            nextRetryAtUnix = nowUnix().saturatingAdd(delay),
            scheduledDelaySeconds = delay,
        )
        return if (result is RecoveryStoreResult.Success) {
            AndroidCoordinatorStep.RETRY
        } else {
            AndroidCoordinatorStep.TERMINAL
        }
    }

    private fun Long.saturatingAdd(other: Long): Long =
        if (this > Long.MAX_VALUE - other) Long.MAX_VALUE else this + other

    private companion object {
        val RETRY_DELAYS_SECONDS = longArrayOf(2, 5, 15, 30, 60, 300)
    }

    private fun requestStart(
        panel: AndroidConnectionIntentPanel,
        template: AndroidIntentTemplate,
        transaction: AndroidLeaseTransaction,
        alreadyIssued: Boolean,
        canStart: () -> Boolean,
    ): BackgroundStartResult? {
        val pending = PendingStartRequest(transaction.startOperationId)
        pendingStartRequest.set(pending)
        return try {
            // Publish before checking the durable intent, so cancellation cannot
            // fall between admission and registration of the HTTP connection.
            val current = store.read().coordinatorEnvelopeOrThrow()
            if (!current.intent.desiredActive || current.intent.generation != transaction.generation || !canStart()) {
                return null
            }
            val result = panel.start(template, transaction, alreadyIssued, pending.cancellation)
            if (pending.cancellation.isDone) {
                // The queued coordinator attempt will read the current owner and
                // reconcile cleanup. A late HTTP task must not mutate a new intent.
                result.clearSensitiveConfigurations()
                null
            } else result
        } catch (error: Throwable) {
            if (pending.cancellation.isDone) null else throw error
        } finally {
            pendingStartRequest.compareAndSet(pending, null)
        }
    }

    private fun runPendingRedundantStart(
        envelope: AndroidRecoveryEnvelope,
        transaction: AndroidLeaseTransaction,
        panel: AndroidConnectionIntentPanel,
        runtime: AndroidConnectionIntentRuntime,
        canStart: () -> Boolean,
    ): AndroidCoordinatorStep {
        require(transaction.leaseId == null)
        if (!envelope.intent.desiredActive) return cleanup(panel, runtime)
        val fresh = freshQuickStart.getAndSet(null)
        val state = if (fresh == transaction.replay && transaction.phase == LeasePhase.START_PENDING) {
            "not_found"
        } else {
            panel.reconcile(transaction, cancelIfAbsent = false).state
        }
        fun stillDesired(): Boolean {
            val current = store.read().coordinatorEnvelopeOrThrow()
            return current.intent.desiredActive && current.intent.generation == transaction.generation
        }
        if (!stillDesired()) return cleanup(panel, runtime)
        if (!canStart()) return AndroidCoordinatorStep.BUSY
        when (state) {
            "applying", "compensating" ->
                return recordDirectRetry("operation_reconcile_pending")
            "terminal", "cancelled" -> return closeAuthoritativePendingStartAndRetry(
                envelope, transaction, "operation_reconcile_${state}",
            )
            // PENDING is a deferred operation awaiting exact client replay.
            // Merely polling it cannot advance allocation on the panel.
            "not_found", "pending", "applied" -> Unit
            else -> return recordTerminalFailure("invalid_background_response")
        }
        val template = requireNotNull(envelope.intent.template)
        if (state == "not_found" && template.syncBindingPreferences) {
            panel.syncBindingPreferences(template)
            if (!stillDesired()) return cleanup(panel, runtime)
            if (!canStart()) return AndroidCoordinatorStep.BUSY
        }
        val result = requestStart(panel, template, transaction, alreadyIssued = state == "applied",
            canStart = canStart) ?: return AndroidCoordinatorStep.BUSY
        try {
            if (!stillDesired()) return cleanup(panel, runtime)
            if (!canStart()) return AndroidCoordinatorStep.BUSY
            val redundant = result.redundantTransaction
                ?: throw BackgroundConnectionException("invalid_background_response")
            store.promotePendingRedundant(transaction, redundant).coordinatorEnvelopeOrThrow()
            runtime.startRedundant(result, redundant) { stillDesired() && canStart() }
            // Without this in-memory response (e.g. after process death), the
            // service resumes the same durable v2 owner by exact replay.
            return AndroidCoordinatorStep.BUSY
        } finally {
            result.clearSensitiveConfigurations()
        }
    }

    private fun runPendingStart(
        envelope: AndroidRecoveryEnvelope,
        transaction: AndroidLeaseTransaction,
        panel: AndroidConnectionIntentPanel,
        runtime: AndroidConnectionIntentRuntime,
        onRecovered: (Long) -> Unit,
        canStart: () -> Boolean,
    ): AndroidCoordinatorStep {
        val cancelIfAbsent = !envelope.intent.desiredActive
        if (!cancelIfAbsent && !canStart()) return AndroidCoordinatorStep.BUSY
        val reconciled = panel.reconcile(transaction, cancelIfAbsent)
        val live = store.read().coordinatorEnvelopeOrThrow()
        if (!cancelIfAbsent && (live.intent.generation != envelope.intent.generation ||
                !live.intent.desiredActive)
        ) {
            return continueAfterReconcileFence(live, reconciled, panel, runtime)
        }
        if (!cancelIfAbsent && !canStart()) {
            if (reconciled.state == "applied") {
                val leaseId = reconciled.leaseId
                    ?: throw BackgroundConnectionException("invalid_background_response")
                store.requireCleanup(
                    live.intent.generation,
                    leaseId,
                    transaction.stopOperationId ?: operationId(),
                    restartIfDesired = true,
                ).coordinatorEnvelopeOrThrow()
                return cleanup(panel, runtime)
            }
            return AndroidCoordinatorStep.BUSY
        }
        if (cancelIfAbsent) {
            return when (reconciled.state) {
                "not_found", "terminal", "cancelled" -> {
                    val completed = store.completeCancelledStart(envelope.intent.generation)
                    when (completed) {
                        is RecoveryStoreResult.Success -> AndroidCoordinatorStep.IDLE
                        is RecoveryStoreResult.Failure -> if (
                            completed.code == "connection_intent_generation_conflict"
                        ) {
                            AndroidCoordinatorStep.BUSY
                        } else {
                            recordDirectRetry(completed.code, expectedGeneration = envelope.intent.generation)
                        }
                    }
                }
                "applied" -> {
                    val leaseId = reconciled.leaseId
                        ?: throw BackgroundConnectionException("invalid_background_response")
                    val current = store.read().coordinatorEnvelopeOrThrow()
                    store.requireCleanup(current.intent.generation, leaseId, operationId())
                        .coordinatorEnvelopeOrThrow()
                    cleanup(panel, runtime)
                }
                "pending", "applying", "compensating" ->
                    recordDirectRetry("operation_reconcile_pending")
                else -> recordDirectRetry("invalid_background_response")
            }
        }
        return when (reconciled.state) {
            "not_found", "pending", "applied" -> exactReplayAndStart(
                envelope,
                transaction,
                panel,
                runtime,
                leaseAlreadyStored = false,
                alreadyIssued = reconciled.state == "applied",
                syncBeforeStart = reconciled.state == "not_found",
                onRecovered = onRecovered,
                canStart = canStart,
            )
            "applying", "compensating" ->
                recordDirectRetry("operation_reconcile_pending")
            "terminal", "cancelled" -> closeAuthoritativePendingStartAndRetry(
                envelope,
                transaction,
                "operation_reconcile_${reconciled.state}",
            )
            else -> {
                recordTerminalFailure("invalid_background_response")
            }
        }
    }

    private fun continueAfterReconcileFence(
        live: AndroidRecoveryEnvelope,
        staleResult: BackgroundReconcileResult,
        panel: AndroidConnectionIntentPanel,
        runtime: AndroidConnectionIntentRuntime,
    ): AndroidCoordinatorStep {
        val transaction = live.leaseTransaction ?: return AndroidCoordinatorStep.IDLE
        if (staleResult.state == "applied") {
            val leaseId = staleResult.leaseId
                ?: throw BackgroundConnectionException("invalid_background_response")
            store.requireCleanup(
                live.intent.generation,
                leaseId,
                transaction.stopOperationId ?: operationId(),
            ).coordinatorEnvelopeOrThrow()
            return cleanup(panel, runtime)
        }
        val cancelled = panel.reconcile(transaction, cancelIfAbsent = true)
        return when (cancelled.state) {
            "not_found", "terminal", "cancelled" -> {
                if (!live.intent.desiredActive && transaction.phase == LeasePhase.START_PENDING &&
                    transaction.leaseId == null
                ) {
                    store.completeCancelledStart(live.intent.generation)
                        .coordinatorEnvelopeOrThrow()
                    AndroidCoordinatorStep.IDLE
                } else {
                    recordDirectRetry("operation_reconcile_cancel_pending")
                }
            }
            "applied" -> {
                val leaseId = cancelled.leaseId
                    ?: throw BackgroundConnectionException("invalid_background_response")
                store.requireCleanup(
                    live.intent.generation,
                    leaseId,
                    transaction.stopOperationId ?: operationId(),
                ).coordinatorEnvelopeOrThrow()
                cleanup(panel, runtime)
            }
            "pending", "applying", "compensating" ->
                recordDirectRetry("operation_reconcile_pending")
            else -> recordDirectRetry("invalid_background_response")
        }
    }

    private fun closeAuthoritativePendingStartAndRetry(
        envelope: AndroidRecoveryEnvelope,
        transaction: AndroidLeaseTransaction,
        code: String,
    ): AndroidCoordinatorStep {
        if (!envelope.intent.desiredActive || transaction.phase != LeasePhase.START_PENDING ||
            transaction.leaseId != null
        ) {
            if (!envelope.intent.desiredActive && transaction.phase == LeasePhase.START_PENDING &&
                transaction.leaseId == null
            ) {
                store.completeCancelledStart(envelope.intent.generation)
                    .coordinatorEnvelopeOrNull()
                return AndroidCoordinatorStep.IDLE
            }
            return recordTerminalFailure(code)
        }
        val retry = envelope.intent.retry
        val delay = RETRY_DELAYS_SECONDS[
            retry.attempt.coerceAtMost(RETRY_DELAYS_SECONDS.lastIndex)
        ]
        return when (store.closeAuthoritativeStartAndRestart(
            expectedGeneration = envelope.intent.generation,
            replay = transaction.replay.copy(startOperationId = operationId()),
            errorCode = code,
            nextRetryAtUnix = nowUnix().saturatingAdd(delay),
            scheduledDelaySeconds = delay,
        )) {
            is RecoveryStoreResult.Success -> AndroidCoordinatorStep.RETRY
            is RecoveryStoreResult.Failure -> AndroidCoordinatorStep.TERMINAL
        }
    }

    private fun exactReplayAndStart(
        envelope: AndroidRecoveryEnvelope,
        transaction: AndroidLeaseTransaction,
        panel: AndroidConnectionIntentPanel,
        runtime: AndroidConnectionIntentRuntime,
        leaseAlreadyStored: Boolean,
        alreadyIssued: Boolean = leaseAlreadyStored,
        syncBeforeStart: Boolean = false,
        onRecovered: (Long) -> Unit,
        canStart: () -> Boolean,
    ): AndroidCoordinatorStep {
        val template = envelope.intent.template
            ?: throw BackgroundConnectionException("connection_intent_invalid")
        if (!canStart()) return AndroidCoordinatorStep.BUSY
        if (syncBeforeStart && template.syncBindingPreferences) {
            panel.syncBindingPreferences(template)
            val ready = store.read().coordinatorEnvelopeOrThrow()
            if (!ready.intent.desiredActive || ready.intent.generation != transaction.generation) {
                if (!ready.intent.desiredActive &&
                    ready.leaseTransaction?.phase == LeasePhase.START_PENDING &&
                    ready.leaseTransaction.leaseId == null
                ) {
                    store.completeCancelledStart(ready.intent.generation)
                        .coordinatorEnvelopeOrThrow()
                    return AndroidCoordinatorStep.IDLE
                }
                return AndroidCoordinatorStep.RETRY
            }
            if (!canStart()) return AndroidCoordinatorStep.BUSY
        }
        if (!canStart()) return AndroidCoordinatorStep.BUSY
        val result = requestStart(panel, template, transaction, alreadyIssued, canStart)
            ?: return AndroidCoordinatorStep.BUSY
        val leaseId = result.connection.leaseId
        val live = store.read().coordinatorEnvelopeOrThrow()
        val startStillAdmitted = canStart()
        if (!startStillAdmitted || !live.intent.desiredActive ||
            live.intent.generation != transaction.generation
        ) {
            result.configuration.fill(0)
            store.requireCleanup(
                live.intent.generation,
                leaseId,
                operationId(),
                restartIfDesired = !startStillAdmitted &&
                    live.intent.generation == transaction.generation,
            )
                .coordinatorEnvelopeOrThrow()
            return AndroidCoordinatorStep.CLEANUP_REQUIRED
        }
        if (!leaseAlreadyStored) {
            store.recordLease(transaction.generation, leaseId).coordinatorEnvelopeOrThrow()
        } else if (transaction.leaseId != leaseId) {
            result.configuration.fill(0)
            throw BackgroundConnectionException("request_fingerprint_mismatch")
        }
        val runtimeStart = try {
            startRuntimeWithConnectionIntentFence(
                expectedGeneration = transaction.generation,
                operationId = transaction.startOperationId,
                current = { store.read().coordinatorEnvelopeOrThrow() },
                result = result,
                runtime = runtime,
                canStart = canStart,
            )
        } catch (error: BackgroundConnectionException) {
            if (error.code == "tunnel_handshake_timeout") {
                val acquired = store.read().coordinatorEnvelopeOrThrow()
                store.requireCleanup(acquired.intent.generation, leaseId, operationId())
                    .coordinatorEnvelopeOrThrow()
            } else if (error.code == "tunnel_start_cancelled") {
                val acquired = store.read().coordinatorEnvelopeOrThrow()
                val restartAfterCleanup = !canStart() &&
                    acquired.intent.generation == transaction.generation
                if (!acquired.intent.desiredActive || restartAfterCleanup) {
                    store.requireCleanup(
                        acquired.intent.generation,
                        leaseId,
                        operationId(),
                        restartIfDesired = restartAfterCleanup,
                    )
                        .coordinatorEnvelopeOrThrow()
                    return cleanup(panel, runtime)
                }
            }
            throw error
        }
        when (runtimeStart) {
            AndroidRuntimeStartFenceResult.CANCELLED_BEFORE_START -> {
                val cancelled = store.read().coordinatorEnvelopeOrThrow()
                store.requireCleanup(
                    cancelled.intent.generation,
                    leaseId,
                    operationId(),
                    restartIfDesired = !canStart() &&
                        cancelled.intent.generation == transaction.generation,
                )
                    .coordinatorEnvelopeOrThrow()
                return AndroidCoordinatorStep.CLEANUP_REQUIRED
            }
            AndroidRuntimeStartFenceResult.CANCELLED_AFTER_START -> {
                val acquired = store.read().coordinatorEnvelopeOrThrow()
                store.requireCleanup(
                    acquired.intent.generation,
                    leaseId,
                    operationId(),
                    restartIfDesired = !canStart() &&
                        acquired.intent.generation == transaction.generation,
                )
                    .coordinatorEnvelopeOrThrow()
                return cleanup(panel, runtime)
            }
            is AndroidRuntimeStartFenceResult.FAILED -> {
                throw BackgroundConnectionException(runtimeStart.errorCode)
            }
            AndroidRuntimeStartFenceResult.STARTED -> Unit
        }
        runCatching { onRecovered(envelope.intent.diagnosticsEpisodeId) }
        return when (val activated = store.activateCheckpoint(transaction.generation)) {
            is RecoveryStoreResult.Success -> AndroidCoordinatorStep.ACTIVE
            is RecoveryStoreResult.Failure -> {
                val liveAfterStart = store.read().coordinatorEnvelopeOrThrow()
                if (activated.code != "connection_intent_generation_conflict" ||
                    liveAfterStart.intent.desiredActive
                ) {
                    throw BackgroundConnectionException(activated.code)
                }
                store.requireCleanup(liveAfterStart.intent.generation, leaseId, operationId())
                    .coordinatorEnvelopeOrThrow()
                cleanup(panel, runtime)
            }
        }
    }

    private fun requireCleanup(
        envelope: AndroidRecoveryEnvelope,
        transaction: AndroidLeaseTransaction,
    ) {
        val leaseId = transaction.leaseId
            ?: throw BackgroundConnectionException("connection_cleanup_lease_unavailable")
        store.requireCleanup(envelope.intent.generation, leaseId, operationId())
            .coordinatorEnvelopeOrThrow()
    }

    private fun cleanup(
        panel: AndroidConnectionIntentPanel,
        runtime: AndroidConnectionIntentRuntime,
    ): AndroidCoordinatorStep {
        var envelope = store.read().coordinatorEnvelopeOrThrow()
        var transaction = envelope.leaseTransaction ?: return AndroidCoordinatorStep.IDLE
        if (transaction.leaseId == null) {
            val reconciled = panel.reconcile(transaction, cancelIfAbsent = true)
            return when (reconciled.state) {
                "not_found", "terminal", "cancelled" -> {
                    if (envelope.intent.desiredActive &&
                        envelope.intent.retry.pendingAction == "new_operation_after_cleanup"
                    ) {
                        store.completeCleanupAndRestart(
                            envelope.intent.generation,
                            transaction.replay.copy(startOperationId = operationId()),
                        ).coordinatorEnvelopeOrThrow()
                        return recordDirectRetry("connection_restart_pending")
                    } else if (envelope.intent.retry.pendingAction == "terminal_after_cleanup") {
                        store.completeCleanupAsTerminal(envelope.intent.generation)
                            .coordinatorEnvelopeOrThrow()
                        AndroidCoordinatorStep.TERMINAL
                    } else if (envelope.intent.retry.pendingAction ==
                        "initial_terminal_after_cleanup"
                    ) {
                        val completed = store.completeInitialTerminalCleanup(envelope.intent.generation)
                        // A delayed cancellation must never route its failure to a newer Start.
                        return when (completed) {
                            is RecoveryStoreResult.Success -> AndroidCoordinatorStep.IDLE
                            is RecoveryStoreResult.Failure -> if (
                                completed.code == "connection_intent_generation_conflict"
                            ) {
                                AndroidCoordinatorStep.BUSY
                            } else {
                                recordDirectRetry(completed.code, expectedGeneration = envelope.intent.generation)
                            }
                        }
                    } else if (transaction.phase == LeasePhase.START_PENDING) {
                        store.completeCancelledStart(envelope.intent.generation)
                    } else {
                        store.completeCleanup(envelope.intent.generation)
                    }.coordinatorEnvelopeOrThrow()
                    AndroidCoordinatorStep.IDLE
                }
                "applied" -> {
                    if (transaction.replay.contractVersion == 2) {
                        // Reconcile cancels the whole session on the panel. Never turn its
                        // primary lease into a v1 stop while the standby may still exist.
                        return recordDirectRetry("operation_reconcile_pending")
                    }
                    val leaseId = reconciled.leaseId
                        ?: throw BackgroundConnectionException("invalid_background_response")
                    store.requireCleanup(envelope.intent.generation, leaseId, operationId())
                        .coordinatorEnvelopeOrThrow()
                    cleanup(panel, runtime)
                }
                "pending", "applying", "compensating" ->
                    recordDirectRetry("connection_cleanup_reconcile_pending")
                else -> recordDirectRetry("invalid_background_response")
            }
        }
        if (transaction.stopOperationId == null) {
            store.requireCleanup(
                envelope.intent.generation,
                requireNotNull(transaction.leaseId),
                operationId(),
            ).coordinatorEnvelopeOrThrow()
            envelope = store.read().coordinatorEnvelopeOrThrow()
            transaction = requireNotNull(envelope.leaseTransaction)
        }
        if (!transaction.localStopPending) {
            store.requireCleanup(
                envelope.intent.generation,
                requireNotNull(transaction.leaseId),
                requireNotNull(transaction.stopOperationId),
            ).coordinatorEnvelopeOrThrow()
            envelope = store.read().coordinatorEnvelopeOrThrow()
            transaction = requireNotNull(envelope.leaseTransaction)
        }
        val terminalAfterCleanup =
            envelope.intent.retry.pendingAction == "terminal_after_cleanup"
        if (!runtime.stop()) {
            return if (terminalAfterCleanup) {
                recordTerminalCleanupRetry()
            } else {
                recordDirectRetry("connection_cleanup_local_stop_pending")
            }
        }
        try {
            panel.stop(
                requireNotNull(transaction.leaseId),
                requireNotNull(transaction.stopOperationId),
                transaction.cleanupFailureCode,
            )
        } catch (error: Throwable) {
            if (terminalAfterCleanup) return recordTerminalCleanupRetry()
            throw error
        }
        return if (envelope.intent.desiredActive &&
            envelope.intent.retry.pendingAction == "new_operation_after_cleanup"
        ) {
            store.completeCleanupAndRestart(
                envelope.intent.generation,
                transaction.replay.copy(startOperationId = operationId()),
            ).coordinatorEnvelopeOrThrow()
            recordDirectRetry("connection_restart_pending")
        } else if (envelope.intent.retry.pendingAction == "terminal_after_cleanup") {
            store.completeCleanupAsTerminal(envelope.intent.generation)
                .coordinatorEnvelopeOrThrow()
            AndroidCoordinatorStep.TERMINAL
        } else if (envelope.intent.retry.pendingAction == "initial_terminal_after_cleanup") {
            store.completeInitialTerminalCleanup(envelope.intent.generation)
                .coordinatorEnvelopeOrThrow()
            AndroidCoordinatorStep.IDLE
        } else {
            store.completeCleanup(envelope.intent.generation).coordinatorEnvelopeOrThrow()
            AndroidCoordinatorStep.IDLE
        }
    }
}

private fun RecoveryStoreResult<AndroidRecoveryEnvelope>.coordinatorEnvelopeOrNull():
    AndroidRecoveryEnvelope? = when (this) {
    is RecoveryStoreResult.Success -> value
    is RecoveryStoreResult.Failure -> null
}

private fun RecoveryStoreResult<AndroidRecoveryEnvelope>.coordinatorEnvelopeOrThrow():
    AndroidRecoveryEnvelope = when (this) {
    is RecoveryStoreResult.Success -> value
    is RecoveryStoreResult.Failure -> throw BackgroundConnectionException(code)
}

internal fun androidConnectionIntentFingerprint(
    template: AndroidIntentTemplate,
    requireMeasuredSelection: Boolean,
    reserveEnabled: Boolean? = null,
): String {
    val canonical = buildString {
        append("{\"egress_mode\":\"")
        append(template.egressMode)
        append("\",\"kind\":\"")
        append(if (reserveEnabled == null) "start" else "redundant_start")
        append("\",\"layer\":\"")
        append(template.layer)
        append('"')
        if (reserveEnabled != null) append(",\"redundancy_contract_version\":1")
        append(",\"require_measured_selection\":")
        append(requireMeasuredSelection)
        if (reserveEnabled != null) {
            append(",\"reserve_enabled\":")
            append(reserveEnabled)
        }
        append(",\"route_mode\":\"")
        append(template.routeMode)
        append("\",\"tic_connection_mode\":\"")
        append(template.ticConnectionMode)
        append("\"}")
    }
    return MessageDigest.getInstance("SHA-256")
        .digest(canonical.toByteArray(Charsets.UTF_8))
        .joinToString("") { byte -> "%02x".format(byte.toInt() and 0xff) }
}

internal fun androidStalledStopFingerprint(leaseId: String): String {
    AndroidRecoveryEnvelopeCodec.validateSafeValue(leaseId)
    val canonical = buildString {
        append("{\"failure_code\":\"tunnel_data_plane_stalled\",")
        append("\"kind\":\"stalled_stop\",")
        append("\"lease_id\":\"")
        append(leaseId)
        append("\"}")
    }
    return MessageDigest.getInstance("SHA-256")
        .digest(canonical.toByteArray(Charsets.UTF_8))
        .joinToString("") { byte -> "%02x".format(byte.toInt() and 0xff) }
}

private fun CredentialStoreResult<BackgroundCredentialEnvelope>.credentialOrThrow():
    BackgroundCredentialEnvelope = when (this) {
    is CredentialStoreResult.Success -> value
    is CredentialStoreResult.Failure -> throw CredentialRotationFailure(code)
}

internal fun shouldQueueBackgroundStartFailureDiagnostics(
    starting: Boolean,
    errorCode: String?,
): Boolean = starting && errorCode != null && errorCode != "tunnel_operation_in_progress"

internal fun dispatchSerializedConnectionIntentMutation(
    executor: Executor,
    mutation: () -> Unit,
) {
    executor.execute(mutation)
}

internal fun completeBackgroundFailureWithDiagnostics(
    queueDiagnostics: (() -> Unit) -> Unit,
    finishUserAction: () -> Unit,
    finishDeferredServiceStop: () -> Unit,
    onDiagnosticsQueueFailure: (Throwable) -> Unit = {},
) {
    finishUserAction()
    val pendingServiceStop = AtomicBoolean(true)
    val finishServiceStopOnce = {
        if (pendingServiceStop.compareAndSet(true, false)) {
            finishDeferredServiceStop()
        }
    }
    try {
        queueDiagnostics(finishServiceStopOnce)
    } catch (error: Throwable) {
        runCatching { onDiagnosticsQueueFailure(error) }
        finishServiceStopOnce()
    }
}

private fun ResultReceiver?.sendOperation(state: SessionState, durationMillis: Long) {
    this?.send(
        SERVICE_RESULT_OK,
        Bundle().apply {
            putString(EXTRA_STATE, state.wireName)
            putLong(EXTRA_DURATION_MILLIS, durationMillis)
        },
    )
}

private fun ResultReceiver?.sendError(code: String) {
    this?.send(
        SERVICE_RESULT_ERROR,
        Bundle().apply { putString(EXTRA_ERROR_CODE, code) },
    )
}

private fun ResultReceiver?.sendSuccess() {
    this?.send(SERVICE_RESULT_OK, Bundle.EMPTY)
}

internal fun shouldRestoreDesiredTunnel(
    desiredActive: Boolean,
    state: SessionState,
): Boolean = desiredActive && state !in setOf(SessionState.RUNNING, SessionState.STARTING)

internal fun shouldScheduleTaskRemovalLiveness(
    desiredActive: Boolean?,
    state: SessionState,
    hasRedundantOwner: Boolean = false,
): Boolean = when (desiredActive) {
    // The ordinary backend can be idle while the Hot Standby owner is active.
    true -> true
    false -> false
    null -> hasRedundantOwner || state == SessionState.RUNNING || state == SessionState.STARTING
}

internal fun shouldRetryServiceRestore(code: String): Boolean = code in setOf(
    "background_transport_unavailable",
    "background_panel_error",
    "connection_unavailable",
    "connection_release_failed",
    "candidate_unavailable",
    "split_tunnel_policy_unavailable",
)
