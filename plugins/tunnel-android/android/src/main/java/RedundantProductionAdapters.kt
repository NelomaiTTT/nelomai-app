package ru.nelomai.tunnel

import org.amnezia.awg.config.Config
import android.os.ParcelFileDescriptor
import org.json.JSONObject
import ru.nelomai.runtime.v1.RuntimeVpnEstablishDeferred
import java.util.UUID
import java.util.concurrent.TimeUnit

internal fun RedundantHealthProbeArgs?.toBackgroundProbe(): BackgroundRedundantHealthProbe {
    val value = requireNotNull(this) { "missing_redundant_health_probe" }
    return validatedRedundantHealthProbe(
        kind = value.kind,
        targetIpv4 = value.targetIpv4,
        queryName = value.queryName,
        timeoutMs = value.timeoutMs,
    )
}

internal fun validatedRedundantHealthProbe(
    kind: String,
    targetIpv4: String,
    queryName: String,
    timeoutMs: Long,
): BackgroundRedundantHealthProbe {
    require(kind == "dns_a")
    require(timeoutMs in 1_000L..8_000L)
    require(canonicalRedundantIpv4(targetIpv4))
    require(canonicalRedundantDnsName(queryName))
    return BackgroundRedundantHealthProbe(
        kind = kind,
        targetIpv4 = targetIpv4,
        queryName = queryName,
        timeoutMs = timeoutMs,
    )
}

internal fun redundantHealthProbesFromStart(
    redundancy: RedundantStartArgs,
): Map<String, BackgroundRedundantHealthProbe> {
    require(redundancy.state in setOf("disabled", "degraded", "warming", "ready"))
    if (redundancy.state == "disabled") {
        require(!redundancy.standbyDesired)
        require(redundancy.standby == null)
        require(redundancy.primary.healthProbe == null)
    } else {
        require(redundancy.primary.healthProbe != null)
    }
    require(redundancy.standbyDesired || redundancy.standby == null)
    return linkedMapOf<String, BackgroundRedundantHealthProbe>().apply {
        redundancy.primary.healthProbe?.let {
            put(redundancy.primary.leaseId, it.toBackgroundProbe())
        }
        redundancy.standby?.let {
            put(it.member.leaseId, it.member.healthProbe.toBackgroundProbe())
        }
    }
}

internal fun redundantTransactionFromStart(
    redundancy: RedundantStartArgs,
    args: StartTunnelArgs,
    deviceId: String,
    androidApiLevel: Int,
): AndroidRedundantTransaction {
    val quick = requireNotNull(args.quickConnection) { "missing_redundant_connection" }
    val primaryLeaseId = UUID.fromString(redundancy.primary.leaseId).toString()
    require(quick.leaseId == primaryLeaseId)
    val standbyLeaseId = redundancy.standby?.member?.leaseId?.let {
        UUID.fromString(it).toString()
    }
    require(primaryLeaseId != standbyLeaseId)
    val primarySlot = RedundantSlot.fromWireName(redundancy.primary.slot)
    val standbySlot = redundancy.standby?.member?.slot?.let(RedundantSlot::fromWireName)
    require(standbySlot == null || standbySlot != primarySlot)
    val slotA = when (RedundantSlot.A) {
        primarySlot -> primaryLeaseId
        standbySlot -> standbyLeaseId
        else -> null
    }
    val slotB = when (RedundantSlot.B) {
        primarySlot -> primaryLeaseId
        standbySlot -> standbyLeaseId
        else -> null
    }
    val current = setOfNotNullCompat(slotA, slotB)
    val canonicalActive = UUID.fromString(redundancy.activeLeaseId).toString()
    val localActive = UUID.fromString(redundancy.localActiveLeaseId).toString()
    require(canonicalActive in current && localActive in current)
    require(redundancy.roleGeneration >= 0 && redundancy.membershipGeneration >= 0)
    require(redundancy.requestFingerprint.matches(Regex("^[0-9a-f]{64}$")))
    require(redundancy.virtualAddressV4.endsWith("/32") &&
        canonicalRedundantIpv4(redundancy.virtualAddressV4.removeSuffix("/32")))
    redundantHealthProbesFromStart(redundancy)
    return AndroidRedundantTransaction(
        warmStopSupported = redundancy.warmStopV1,
        asyncStopSupported = redundancy.asyncStopV1,
        desiredActive = true,
        template = AndroidIntentTemplate(
            deviceId = UUID.fromString(deviceId).toString(),
            accountScope = UUID.fromString(deviceId).toString(),
            layer = quick.layer,
            ticConnectionMode = quick.ticConnectionMode,
            routeMode = quick.routeMode,
            egressMode = quick.egressMode,
            allowAlternate = quick.allowAlternate,
            options = normalizeAndroidTunnelOptions(androidApiLevel, args.options),
        ),
        sessionId = UUID.fromString(redundancy.sessionId).toString(),
        slotALeaseId = slotA,
        slotBLeaseId = slotB,
        localActiveLeaseId = localActive,
        standbyDesired = redundancy.standbyDesired,
        roleGeneration = redundancy.roleGeneration,
        membershipGeneration = redundancy.membershipGeneration,
        startOperationId = UUID.fromString(redundancy.operationId).toString(),
        startRequestFingerprint = redundancy.requestFingerprint,
        startReserveEnabled = redundancy.reserveEnabled,
    )
}

private fun setOfNotNullCompat(first: String?, second: String?): Set<String> =
    listOfNotNull(first, second).toSet()

internal fun canonicalRedundantIpv4(value: String): Boolean {
    val octets = value.split('.')
    return octets.size == 4 && octets.all { octet ->
        octet.isNotEmpty() && octet.length <= 3 &&
            (octet == "0" || !octet.startsWith('0')) &&
            octet.all(Char::isDigit) && octet.toIntOrNull() in 0..255
    }
}

private fun canonicalRedundantDnsName(value: String): Boolean =
    value.length in 1..253 && value == value.lowercase() && !value.endsWith('.') &&
        value.split('.').all { label ->
            label.length in 1..63 && label.first() != '-' && label.last() != '-' &&
                label.all { it in 'a'..'z' || it in '0'..'9' || it == '-' }
        }

internal data class PreparedRedundantConfiguration(
    val config: Config,
    val userspace: ByteArray,
    val baseConfiguration: ByteArray? = null,
)

// Disabled redundancy has no panel-issued slot probe. Check the same path
// using the effective VPN resolver (including DNS46), never the system DNS.
// The native backend sends this DNS request inside the selected encrypted slot.
// A matching reply proves a round trip, independent of domain filtering
// or the returned records. A silent name must not strand a working tunnel.
private fun Config.singlePathProbes(): List<BackgroundRedundantHealthProbe> {
    val resolvers = getInterface().getDnsServers().filterIsInstance<java.net.Inet4Address>()
        .mapNotNull { it.hostAddress }
    // Rotate both name and resolver on the first failure. On a second pass
    // cover the other name on each resolver without extra concurrent probes.
    return listOf(0, 1).flatMap { pass ->
        resolvers.mapIndexed { index, resolver ->
            val name = if ((index + pass) % 2 == 0) "nelomai.ru" else "nelomai.top"
            validatedRedundantHealthProbe("dns_a", resolver, name, 4_000L)
        }
    }
}

/** Fixed-slot adapter over the sole dispatcher/native session. */
internal class ServiceRedundantConnectionNative(
    private val backend: RedundantSessionBackend,
    private val establishTun: (Config) -> Int?,
    private val prepare: (ByteArray) -> PreparedRedundantConfiguration,
    probeSourceIpv4: String,
    initialNetworkAvailable: Boolean = true,
    private val epochNowMs: () -> Long = System::currentTimeMillis,
    private val elapsedNowMs: () -> Long = {
        TimeUnit.NANOSECONDS.toMillis(System.nanoTime())
    },
    private val preparePolicy: ((ByteArray, AndroidTunnelOptions) -> PreparedRedundantConfiguration)? = null,
    private val equivalentPolicy: ((AndroidTunnelOptions, AndroidTunnelOptions) -> Boolean)? = null,
    private val closeTunFd: (Int) -> Unit = { ParcelFileDescriptor.adoptFd(it).close() },
    private val onTunClosed: () -> Unit = {},
    private val onTunReady: () -> Boolean = { true },
    private val prepareLiveTunToggle: Boolean = false,
    private val monitorSinglePath: Boolean = false,
) : RedundantConnectionNative {
    private data class SlotRuntime(
        val leaseId: String,
        val slot: RedundantSlot,
        val panelProbe: BackgroundRedundantHealthProbe?,
        val probes: List<BackgroundRedundantHealthProbe>,
        val probeTarget: String?,
        val configuration: ByteArray,
        var startedAtElapsedMs: Long,
        var probeToken: Long? = null,
        var pendingProbeResult: NativeProbeStatus? = null,
        var probeDeadlineElapsedMs: Long? = null,
        var lastProbeAtElapsedMs: Long = Long.MIN_VALUE,
        var lastProbeFinishedAtElapsedMs: Long = Long.MIN_VALUE,
        var lastCompletedProbeStartedAtMs: Long = Long.MIN_VALUE,
        var urgentProbe: Boolean = false,
        var consecutiveProbeSuccesses: Int = 0,
        var probeFailed: Boolean = false,
        var hardFailure: Boolean = false,
        var previousTxPackets: Long = 0,
        var previousRxPackets: Long = 0,
        var probeBaselineTxPackets: Long? = null,
        var probeBaselineSendErrors: Long? = null,
        var probeBaselineRxPackets: Long? = null,
        var urgentStartedAtElapsedMs: Long? = null,
        var urgentDeadlineElapsedMs: Long? = null,
        var urgentRxPacketsAtStart: Long? = null,
        var urgentCorroboratedFailures: Int = 0,
        var urgentEvidence: Boolean = false,
        var invalidMetricsSnapshots: Int = 0,
    ) {
        var probeIndex = 0
        val probe get() = probes.getOrNull(probeIndex)
        val requiredProbeRetries = if (panelProbe == null && probe != null) {
            // The first failed round trip precedes the corroborating retries.
            // Auto DNS can have four resolvers and two names per resolver.
            maxOf(SINGLE_PATH_PROBE_RETRIES, probes.size - 1)
        } else FAILOVER_PROBE_RETRIES
    }

    private data class NativeSlotHealthMetrics(
        val admitted: Boolean,
        val closed: Boolean,
        val latestHandshakeUnixMs: Long,
        val txPackets: Long,
        val sendErrors: Long,
        val rxPackets: Long,
    )

    private val gate = Any()
    private var session: NativeSession? = null
    // Never hold this gate across JNI, DNS or configuration work.
    private val tunReadinessGate = Any()
    private var tunReadyForConfirmation = false
    private var transportTunCopy: ParcelFileDescriptor? = null
    @Volatile private var closedForStop = false
    private val slots = mutableMapOf<RedundantSlot, SlotRuntime>()
    private var activeSlot: RedundantSlot? = null
    private var networkAvailable = initialNetworkAvailable
    private var probeSourceIpv4 = probeSourceIpv4
    private var standbyCheckStartedAtMs: Long? = null
    private var standbyCheckFirstProbeAtMs: Long? = null
    private val transportDiagnostics = RedundantTransportDiagnostics()

    fun confirmTunReady(): Boolean = synchronized(tunReadinessGate) {
        !closedForStop && tunReadyForConfirmation && onTunReady()
    }

    fun duplicateTun(): ParcelFileDescriptor? = synchronized(tunReadinessGate) {
        if (closedForStop || !tunReadyForConfirmation) null else transportTunCopy?.dup()
    }

    private fun captureTransportTun(fd: Int) = synchronized(tunReadinessGate) {
        if (prepareLiveTunToggle) {
            check(transportTunCopy == null) { "Previous transport TUN still owned" }
            transportTunCopy = ParcelFileDescriptor.fromFd(fd)
        }
    }

    private fun closeTransportTun() = synchronized(tunReadinessGate) {
        transportTunCopy?.let { copy ->
            val descriptor = copy.fileDescriptor
            copy.close()
            check(!descriptor.valid()) { "Transport TUN close unconfirmed" }
            transportTunCopy = null
        }
    }

    private fun publishTunReadiness(available: Boolean) = synchronized(tunReadinessGate) {
        val previous = tunReadyForConfirmation
        tunReadyForConfirmation = available
        previous
    }

    private fun recordTransportLocked(phase: String) {
        val nativeSession = session ?: return
        transportDiagnostics.record(
            phase,
            runCatching { backend.metrics(nativeSession) }.getOrNull(),
            elapsedNowMs(),
            force = true,
        )
    }

    override fun start(
        leaseId: String,
        slot: RedundantSlot,
        configuration: ByteArray,
        healthProbe: BackgroundRedundantHealthProbe?,
    ): Boolean {
        synchronized(gate) {
            if (closedForStop || slots[slot]?.leaseId == leaseId) {
                configuration.fill(0)
                return !closedForStop
            }
        }
        val retained = configuration.copyOf()
        // DNS/configuration preparation owns no native state. Stop must not wait for it.
        val prepared = try {
            prepare(configuration)
        } catch (_: Throwable) {
            retained.fill(0)
            configuration.fill(0)
            return false
        }
        try {
            return synchronized(gate) {
                if (closedForStop) return@synchronized false
                val existing = slots[slot]
                if (existing?.leaseId == leaseId) return@synchronized true
                val probes = if (healthProbe == null && monitorSinglePath) {
                    prepared.config.singlePathProbes().ifEmpty { return@synchronized false }
                } else listOfNotNull(healthProbe)
                val hadSession = session != null
                val nativeSession = session ?: run {
                    val tunFd = establishTun(prepared.config) ?: return@synchronized false
                    if (closedForStop) {
                        runCatching { closeTunFd(tunFd) }
                        return@synchronized false
                    }
                    try { captureTransportTun(tunFd) }
                    catch (error: Throwable) { closeTunFd(tunFd); throw error }
                    backend.start(tunFd, slot.index, prepared.userspace)?.also { session = it; publishTunReadiness(true) }
                        ?: return@synchronized false
                }
                existing?.let {
                    recordTransportLocked("before_slot_replace")
                    if (!backend.stopSlot(nativeSession, slot.index)) return@synchronized false
                    existing.configuration.fill(0)
                    slots.remove(slot)
                }
                if (hadSession && !backend.startSlot(nativeSession, slot.index, prepared.userspace)) {
                    return@synchronized false
                }
                val probeTarget = prepared.config.peers.firstOrNull()
                    ?.endpoint?.orElse(null)?.host
                slots[slot] = SlotRuntime(
                    leaseId,
                    slot,
                    healthProbe,
                    probes,
                    probeTarget,
                    (prepared.baseConfiguration ?: retained).copyOf(),
                    elapsedNowMs(),
                )
                transportDiagnostics.begin(elapsedNowMs())
                recordTransportLocked("started")
                true
            }
        } finally {
            configuration.fill(0)
            prepared.userspace.fill(0)
            prepared.baseConfiguration?.fill(0)
            retained.fill(0)
            synchronized(gate) { if (session == null) { closeTransportTun(); onTunClosed() } }
        }
    }

    override fun hasHealthProbe(leaseId: String): Boolean = synchronized(gate) {
        slots.values.any { it.leaseId == leaseId && it.probe != null }
    }

    override fun activate(leaseId: String): Boolean = synchronized(gate) {
        val nativeSession = session ?: return@synchronized false
        val runtime = slots.values.singleOrNull { it.leaseId == leaseId }
            ?: return@synchronized false
        backend.switchActive(nativeSession, runtime.slot.index).also { switched ->
            if (switched) {
                if (activeSlot != runtime.slot) clearStandbyCheckLocked()
                activeSlot = runtime.slot
                runtime.probeDeadlineElapsedMs = runtime.probeDeadlineElapsedMs?.let {
                    minOf(it, saturatingAdd(runtime.lastProbeAtElapsedMs, ACTIVE_PROBE_TIMEOUT_MILLIS))
                }
            }
        }
    }

    override fun stopSlot(leaseId: String): Boolean = synchronized(gate) {
        val nativeSession = session ?: return@synchronized false
        val runtime = slots.values.singleOrNull { it.leaseId == leaseId }
            ?: return@synchronized true
        recordTransportLocked("before_slot_stop")
        backend.stopSlot(nativeSession, runtime.slot.index).also { stopped ->
            if (stopped) {
                runtime.configuration.fill(0)
                slots.remove(runtime.slot)
            }
        }
    }

    override fun stop(): Boolean = synchronized(gate) {
        publishTunReadiness(false)
        val nativeSession = session
        if (nativeSession != null) {
            recordTransportLocked("before_stop")
            backend.close(nativeSession)
        }
        slots.values.forEach { it.configuration.fill(0) }
        slots.clear()
        session = null
        activeSlot = null
        clearStandbyCheckLocked()
        closeTransportTun()
        onTunClosed()
        true
    }

    override fun replacePolicy(
        options: AndroidTunnelOptions,
        keepTunOnEarlyCancellation: Boolean,
        shouldCancel: () -> Boolean,
    ): RedundantPolicyReplacement = synchronized(gate) {
        val policyPrepare = preparePolicy ?: return@synchronized RedundantPolicyReplacement.FAILED
        val active = activeSlot ?: return@synchronized RedundantPolicyReplacement.FAILED
        if (closedForStop || slots[active] == null) return@synchronized RedundantPolicyReplacement.FAILED
        val earlyCancellation = if (keepTunOnEarlyCancellation) {
            RedundantPolicyReplacement.DEFERRED
        } else {
            RedundantPolicyReplacement.FAILED
        }
        if (shouldCancel()) return@synchronized earlyCancellation
        // These copies live only during replacement and permit a coordinator rollback
        // even if admission fails after the old shared TUN has closed.
        val members = slots.values.sortedBy { if (it.slot == active) 0 else 1 }
        val prepared = mutableListOf<Pair<SlotRuntime, PreparedRedundantConfiguration>>()
        var replacementEstablished = false
        var previousTunReadiness: Boolean? = null
        var pendingTunFd: Int? = null
        try {
            for (member in members) {
                if (closedForStop) return@synchronized RedundantPolicyReplacement.FAILED
                if (shouldCancel()) return@synchronized earlyCancellation
                val bytes = member.configuration.copyOf()
                try { prepared += member to policyPrepare(bytes, options) }
                finally { bytes.fill(0) }
            }
            if (closedForStop) return@synchronized RedundantPolicyReplacement.FAILED
            if (shouldCancel()) return@synchronized earlyCancellation
            // Android can transfer routing to the replacement without dropping the VPN
            // if the old TUN is still open when establish() runs.
            previousTunReadiness = publishTunReadiness(false)
            val fd = try {
                establishTun(prepared.first().second.config)
            } catch (_: RuntimeVpnEstablishDeferred) {
                return@synchronized RedundantPolicyReplacement.DEFERRED
            } ?: return@synchronized RedundantPolicyReplacement.FAILED
            pendingTunFd = fd
            replacementEstablished = true
            if (closedForStop || shouldCancel()) return@synchronized RedundantPolicyReplacement.FAILED
            session?.let(backend::close)
            session = null
            closeTransportTun()
            members.forEach { cancelProbeLocked(it) }
            clearStandbyCheckLocked()
            if (closedForStop || shouldCancel()) return@synchronized RedundantPolicyReplacement.FAILED
            captureTransportTun(fd)
            pendingTunFd = null // The backend owns the descriptor even if start fails.
            val newSession = backend.start(fd, active.index, prepared.first().second.userspace)
                ?: return@synchronized RedundantPolicyReplacement.FAILED
            session = newSession
            for ((member, config) in prepared.drop(1)) {
                if (closedForStop || shouldCancel() ||
                    !backend.startSlot(newSession, member.slot.index, config.userspace)
                ) return@synchronized RedundantPolicyReplacement.FAILED
            }
            if (closedForStop || shouldCancel() || !backend.switchActive(newSession, active.index)) {
                return@synchronized RedundantPolicyReplacement.FAILED
            }
            prepared.forEach { (member, config) ->
                slots[member.slot] = SlotRuntime(member.leaseId, member.slot, member.panelProbe,
                    if (member.panelProbe == null && monitorSinglePath) {
                        config.config.singlePathProbes().ifEmpty { return@synchronized RedundantPolicyReplacement.FAILED }
                    } else member.probes,
                    member.probeTarget, member.configuration.copyOf(), elapsedNowMs())
                member.configuration.fill(0)
            }
            transportDiagnostics.begin(elapsedNowMs())
            publishTunReadiness(true)
            RedundantPolicyReplacement.APPLIED
        } catch (_: Throwable) {
            RedundantPolicyReplacement.FAILED
        } finally {
            pendingTunFd?.let { runCatching { closeTunFd(it) } }
            prepared.forEach { (_, config) ->
                config.userspace.fill(0)
                config.baseConfiguration?.fill(0)
            }
            if (closedForStop || ((replacementEstablished || !keepTunOnEarlyCancellation) && shouldCancel())) {
                closeForStop()
            } else if (replacementEstablished && session == null) {
                closeTransportTun()
                onTunClosed()
            } else if (!replacementEstablished) {
                previousTunReadiness?.let(::publishTunReadiness)
            }
        }
    }

    override fun policiesEquivalent(old: AndroidTunnelOptions, new: AndroidTunnelOptions): Boolean =
        equivalentPolicy?.invoke(old, new) ?: super.policiesEquivalent(old, new)

    override fun closeForStop(): Boolean {
        closedForStop = true
        return synchronized(gate) { stop() }
    }

    override fun isUsable(leaseId: String): Boolean = synchronized(gate) {
        session != null && slots.values.any { it.leaseId == leaseId }
    }

    override fun setNetworkAvailable(available: Boolean) = synchronized(gate) {
        networkAvailable = available
        if (!available) clearStandbyCheckLocked()
        if (!available) slots.values.forEach { runtime ->
            cancelProbeLocked(runtime)
            clearUrgentFailureLocked(runtime)
            runtime.probeFailed = false
        }
    }

    override fun setProbeSourceIpv4(sourceIpv4: String) = synchronized(gate) {
        probeSourceIpv4 = sourceIpv4
    }

    override fun rebind(leaseId: String): Boolean = synchronized(gate) {
        val nativeSession = session ?: return@synchronized false
        val runtime = slots.values.singleOrNull { it.leaseId == leaseId }
            ?: return@synchronized false
        recordTransportLocked("before_rebind")
        backend.rebind(nativeSession, runtime.slot.index).also { rebound ->
            transportDiagnostics.begin(elapsedNowMs())
            recordTransportLocked(if (rebound) "rebind_succeeded" else "rebind_failed")
            if (rebound) {
                runtime.startedAtElapsedMs = elapsedNowMs()
                runtime.consecutiveProbeSuccesses = 0
                runtime.probeFailed = false
                runtime.hardFailure = false
                runtime.probeToken = null
                runtime.pendingProbeResult = null
                runtime.probeDeadlineElapsedMs = null
                runtime.lastProbeAtElapsedMs = Long.MIN_VALUE
                runtime.lastProbeFinishedAtElapsedMs = Long.MIN_VALUE
                runtime.lastCompletedProbeStartedAtMs = Long.MIN_VALUE
                if (runtime.slot == activeSlot) clearStandbyCheckLocked()
                runtime.probeBaselineTxPackets = null
                runtime.probeBaselineSendErrors = null
                runtime.probeBaselineRxPackets = null
                clearUrgentFailureLocked(runtime)
            }
            if (!rebound && networkAvailable) runtime.hardFailure = true
        }
    }

    override fun metrics(includeProbeTarget: Boolean): RedundantVpnMetrics? = synchronized(gate) {
        val nativeSession = session ?: return@synchronized null
        val payload = runCatching { backend.metrics(nativeSession)?.let(::JSONObject) }.getOrNull()
            ?: return@synchronized null
        val array = payload.optJSONArray("slots") ?: return@synchronized null
        val dispatcher = payload.optJSONObject("dispatcher")
        val sent = dispatcher?.optLong("OutboundBytes", 0L)?.coerceAtLeast(0L) ?: 0L
        val received = dispatcher?.optLong("InboundBytes", 0L)?.coerceAtLeast(0L) ?: 0L
        var latestHandshake: Long? = null
        for (index in 0 until array.length()) {
            val value = array.optJSONObject(index) ?: continue
            value.optLong("latest_handshake_at_unix_ms", 0L).takeIf { it > 0L }?.let {
                latestHandshake = maxOf(latestHandshake ?: 0L, it)
            }
        }
        RedundantVpnMetrics(
            receivedBytes = received,
            sentBytes = sent,
            latestHandshakeEpochMillis = latestHandshake,
            probeTarget = activeSlot?.let(slots::get)?.probeTarget.takeIf { includeProbeTarget },
        )
    }

    override fun diagnosticMetrics(): String? = synchronized(gate) {
        val nativeSession = session ?: return@synchronized null
        runCatching { backend.metrics(nativeSession) }.getOrNull()
    }

    private fun startupSlot(leaseId: String): SlotRuntime? =
        slots[activeSlot]?.takeIf {
            !closedForStop && networkAvailable && it.leaseId == leaseId && !it.hardFailure && it.probe != null
        }

    override fun primaryProbeDeadline(leaseId: String): Long? = synchronized(gate) {
        val runtime = startupSlot(leaseId) ?: return@synchronized null
        runtime.probeDeadlineElapsedMs ?: runtime.lastProbeAtElapsedMs
            .takeIf { runtime.probeFailed && it != Long.MIN_VALUE }
            ?.let { saturatingAdd(it, ACTIVE_PROBE_INTERVAL_MILLIS) }
    }

    override fun pollPrimaryProbe(leaseId: String): SlotObservation? = synchronized(gate) {
        val nativeSession = session ?: return@synchronized null
        val runtime = startupSlot(leaseId) ?: return@synchronized null
        val deadline = primaryProbeDeadline(leaseId) ?: return@synchronized null
        // JNI consumes terminal results. Retain them until the normal tick or
        // this poll has both a valid metrics snapshot and a matching lease.
        val result = runtime.pendingProbeResult ?: runtime.probeToken?.let { token ->
            backend.probeStatus(nativeSession, token).also {
                if (it != NativeProbeStatus.PENDING) runtime.pendingProbeResult = it
            }
        }
        if (result != NativeProbeStatus.SUCCEEDED && elapsedNowMs() < deadline) return@synchronized null
        val metrics = parseHealthMetricsLocked(backend.metrics(nativeSession)) ?: return@synchronized null
        val active = metrics.getValue(runtime.slot.index)
        val epochNow = epochNowMs()
        val elapsedNow = elapsedNowMs()
        if (!active.admitted || active.closed) return@synchronized null
        if (result != NativeProbeStatus.SUCCEEDED) {
            advanceProbeLocked(nativeSession, runtime, elapsedNow,
                active.txPackets, active.rxPackets, active.sendErrors, polledStatus = result)
            return@synchronized null
        }
        if (!handshakeFresh(active, epochNow)) return@synchronized null
        finishProbe(runtime, elapsedNow, succeeded = true, active.txPackets, active.rxPackets, active.sendErrors)
        observationsLocked(listOf(runtime), metrics, epochNow, elapsedNow, initialReadiness = true,
            initialWarmup = true, committedStandbyLeaseId = null).single()
    }

    override fun healthObservations(
        initialReadiness: Boolean,
        committedStandbyLeaseId: String?,
        freshStart: Boolean,
        startupStandbyRetryDeadlineMs: Long?,
    ): List<SlotObservation> = synchronized(gate) {
        val nativeSession = session ?: return@synchronized emptyList()
        val epochNow = epochNowMs()
        val elapsedNow = elapsedNowMs()
        val initialWarmup = initialReadiness && freshStart
        val rawMetrics = runCatching { backend.metrics(nativeSession) }.getOrNull()
        transportDiagnostics.record("sample", rawMetrics, elapsedNow)
        val metricsBySlot = parseHealthMetricsLocked(rawMetrics)
            ?: return@synchronized invalidHealthObservationsLocked()
        slots.values.forEach { it.invalidMetricsSnapshots = 0 }
        // Process the active slot first regardless of A/B ordering so the reserve
        // sees suspicion in the same tick, including after a previous failover.
        val active = slots[activeSlot]
        val activeMetrics = active?.let { metricsBySlot.getValue(it.slot.index) }
        if (active != null && activeMetrics != null) {
            advanceProbeLocked(nativeSession, active, elapsedNow,
                activeMetrics.txPackets, activeMetrics.rxPackets, activeMetrics.sendErrors)
        }
        val activeHardFailure = active != null && activeMetrics != null &&
            (active.hardFailure || activeMetrics.closed || !activeMetrics.admitted)
        // DNS failure alone can coexist with working traffic. Only a data-plane
        // suspicion spends the bounded reserve-check budget; otherwise keep the
        // ordinary reserve probes running and allow a later loss its own episode.
        val activeSuspected = activeHardFailure ||
            (active?.probeFailed == true && active.urgentEvidence)
        // A new Start may fall back before its first handshake without outbound
        // corroboration. It still needs a fresh reserve check after commit; a
        // successful socket rebind is not proof that the primary now works.
        val initialColdFallback = initialReadiness && freshStart &&
            active?.probeFailed == true && activeMetrics != null &&
            !handshakeFresh(activeMetrics, epochNow)
        // Warmup and control-plane commit precede the short initial failover check.
        val canStartStandbyCheck = !initialReadiness || slots.values.any {
            it.slot != activeSlot && it.leaseId == committedStandbyLeaseId &&
                (standbyCheckStartedAtMs != null ||
                    slotReady(it, metricsBySlot.getValue(it.slot.index), epochNow, elapsedNow, initialWarmup))
        }
        // Only a journaled startup switch can reopen a check, within its original deadline.
        val startupSwitchNeedsProof = initialReadiness &&
            startupStandbyRetryDeadlineMs != null && elapsedNow < startupStandbyRetryDeadlineMs
        if (networkAvailable && active != null &&
            (activeSuspected || initialColdFallback || startupSwitchNeedsProof) && canStartStandbyCheck
        ) {
            if (standbyCheckStartedAtMs == null ||
                (startupSwitchNeedsProof && standbyCheckExpired(elapsedNow))
            ) {
                standbyCheckStartedAtMs = elapsedNow
                standbyCheckFirstProbeAtMs = saturatingAdd(
                    active.lastProbeAtElapsedMs.takeIf { it != Long.MIN_VALUE } ?: elapsedNow,
                    STANDBY_PROBE_OFFSET_MILLIS,
                )
            }
        } else clearStandbyCheckLocked()
        val activeConfirmed = activeHardFailure || (active?.urgentEvidence == true &&
            active.urgentCorroboratedFailures >= active.requiredProbeRetries)
        // An established session can retry a failed reserve probe in the same check window.
        val retryFailedStandbyProbe = !initialReadiness
        slots.values.filter { it.slot != activeSlot }.forEach { runtime ->
            val metrics = metricsBySlot.getValue(runtime.slot.index)
            advanceProbeLocked(nativeSession, runtime, elapsedNow,
                metrics.txPackets, metrics.rxPackets, metrics.sendErrors,
                holdCompletedStandby = activeConfirmed || initialColdFallback || startupSwitchNeedsProof,
                retryFailedStandbyProbe = retryFailedStandbyProbe,
                initialWarmup = initialWarmup)
        }
        observationsLocked(slots.values, metricsBySlot, epochNow, elapsedNow,
            initialReadiness, initialWarmup, committedStandbyLeaseId)
    }

    private fun observationsLocked(
        members: Collection<SlotRuntime>,
        metricsBySlot: Map<Int, NativeSlotHealthMetrics>,
        epochNow: Long,
        elapsedNow: Long,
        initialReadiness: Boolean,
        initialWarmup: Boolean,
        committedStandbyLeaseId: String?,
    ): List<SlotObservation> =
        members.sortedBy { it.slot.index }.map { runtime ->
            val nativeMetrics = requireNotNull(metricsBySlot[runtime.slot.index])
            val txPackets = nativeMetrics.txPackets
            val rxPackets = nativeMetrics.rxPackets
            runtime.previousTxPackets = txPackets
            runtime.previousRxPackets = rxPackets
            val handshakeFresh = handshakeFresh(nativeMetrics, epochNow)
            val admitted = nativeMetrics.admitted
            val closed = nativeMetrics.closed
            val ready = slotReady(runtime, nativeMetrics, epochNow, elapsedNow, initialWarmup)
            SlotObservation(
                index = runtime.slot.index,
                active = runtime.slot == activeSlot,
                health = when {
                    closed || !admitted || runtime.hardFailure -> BackendHealth.UNHEALTHY
                    ready -> BackendHealth.READY
                    runtime.probeFailed -> BackendHealth.SUSPECT
                    else -> BackendHealth.WARMING
                },
                hardFailure = closed || !admitted || runtime.hardFailure,
                probeFailed = runtime.probeFailed,
                independentFailureSignal = runtime.urgentEvidence,
                softFailureStartedAtMs = runtime.urgentStartedAtElapsedMs,
                corroboratedProbeFailures = runtime.urgentCorroboratedFailures,
                requiredProbeRetries = runtime.requiredProbeRetries,
                handshakeFresh = handshakeFresh,
                consecutiveProbeSuccesses = runtime.consecutiveProbeSuccesses,
                stableSinceMs = runtime.startedAtElapsedMs,
                // Do not let a commit completed after this snapshot use pre-commit
                // evidence. The next tick starts the confirmed member's fresh check.
                standbyProbeState = if (initialReadiness && runtime.slot != activeSlot &&
                    runtime.leaseId != committedStandbyLeaseId
                ) StandbyProbeState.PENDING else standbyProbeStateLocked(runtime, elapsedNow, !initialReadiness),
                successfulProbeValidThroughElapsedMs = if (runtime.consecutiveProbeSuccesses > 0) {
                    probeResultValidThroughElapsedMs(runtime, elapsedNow)
                } else null,
                standbyCheckDeadlineElapsedMs = if (runtime.slot != activeSlot) standbyCheckDeadline() else null,
                rebindFailureRetryable = runtime.hardFailure && admitted && !closed,
            )
        }

    private fun handshakeFresh(metrics: NativeSlotHealthMetrics, epochNow: Long): Boolean =
        metrics.latestHandshakeUnixMs > 0L && epochNow >= metrics.latestHandshakeUnixMs &&
            epochNow - metrics.latestHandshakeUnixMs <= HANDSHAKE_FRESH_MILLIS

    private fun slotReady(
        runtime: SlotRuntime,
        metrics: NativeSlotHealthMetrics,
        epochNow: Long,
        elapsedNow: Long,
        initialWarmup: Boolean = false,
    ): Boolean = !runtime.hardFailure && metrics.admitted && !metrics.closed &&
        handshakeFresh(metrics, epochNow) &&
        runtime.consecutiveProbeSuccesses >= READY_PROBE_SUCCESSES &&
        elapsedNow >= runtime.startedAtElapsedMs &&
        // Initial fallback needs the same proof before carrying any user traffic;
        // the background reserve dwell must not postpone a fresh connection.
        (initialWarmup || elapsedNow - runtime.startedAtElapsedMs >= READY_STABILITY_MILLIS)

    private fun parseHealthMetricsLocked(payload: String?): Map<Int, NativeSlotHealthMetrics>? {
        val root = payload?.let { runCatching { JSONObject(it) }.getOrNull() } ?: return null
        val array = root.optJSONArray("slots") ?: return null
        if (array.length() != slots.size) return null
        val result = linkedMapOf<Int, NativeSlotHealthMetrics>()
        for (position in 0 until array.length()) {
            val value = array.optJSONObject(position) ?: return null
            val slot = value.exactNonNegativeLong("slot")?.toInt() ?: return null
            if (slot !in 0..1 || result.containsKey(slot) ||
                slots.keys.none { it.index == slot }
            ) return null
            val admitted = value.opt("admitted") as? Boolean ?: return null
            val closed = value.opt("closed") as? Boolean ?: return null
            val latestHandshake = value.exactNonNegativeLong("latest_handshake_at_unix_ms")
                ?: return null
            val telemetry = value.optJSONObject("telemetry") ?: return null
            val txPackets = telemetry.exactNonNegativeLong("udp_send_packets") ?: return null
            val sendErrors = telemetry.exactNonNegativeLong("udp_send_errors") ?: return null
            // Handshakes, keepalives and junk can arrive on a broken return path.
            // Only decrypted IP packets prove inbound data-plane progress.
            val rxPackets = telemetry.exactNonNegativeLong("tun_write_packets") ?: return null
            result[slot] = NativeSlotHealthMetrics(
                admitted = admitted,
                closed = closed,
                latestHandshakeUnixMs = latestHandshake,
                txPackets = txPackets,
                sendErrors = sendErrors,
                rxPackets = rxPackets,
            )
        }
        return result
    }

    private fun invalidHealthObservationsLocked(): List<SlotObservation> =
        slots.values.sortedBy { it.slot.index }.map { runtime ->
            runtime.invalidMetricsSnapshots =
                (runtime.invalidMetricsSnapshots + 1).coerceAtMost(INVALID_METRICS_FAILURE_BUDGET)
            val failedClosed = runtime.invalidMetricsSnapshots >= INVALID_METRICS_FAILURE_BUDGET
            SlotObservation(
                index = runtime.slot.index,
                active = runtime.slot == activeSlot,
                health = when {
                    failedClosed || runtime.hardFailure -> BackendHealth.UNHEALTHY
                    runtime.probeFailed -> BackendHealth.SUSPECT
                    else -> BackendHealth.WARMING
                },
                hardFailure = failedClosed || runtime.hardFailure,
                probeFailed = runtime.probeFailed,
                independentFailureSignal = runtime.urgentEvidence,
                softFailureStartedAtMs = runtime.urgentStartedAtElapsedMs,
                corroboratedProbeFailures = runtime.urgentCorroboratedFailures,
                requiredProbeRetries = runtime.requiredProbeRetries,
                consecutiveProbeSuccesses = runtime.consecutiveProbeSuccesses,
                stableSinceMs = runtime.startedAtElapsedMs,
                standbyProbeState = StandbyProbeState.FAILED,
            )
        }

    private fun JSONObject.exactNonNegativeLong(name: String): Long? {
        val number = opt(name) as? Number ?: return null
        if (number is Float || number is Double) return null
        val value = number.toLong()
        if (value < 0L || number.toDouble().isNaN() || number.toDouble() != value.toDouble()) {
            return null
        }
        return value
    }

    private fun advanceProbeLocked(
        nativeSession: NativeSession,
        runtime: SlotRuntime,
        elapsedNow: Long,
        currentTxPackets: Long,
        currentRxPackets: Long,
        currentSendErrors: Long,
        holdCompletedStandby: Boolean = false,
        retryFailedStandbyProbe: Boolean = false,
        initialWarmup: Boolean = false,
        polledStatus: NativeProbeStatus? = null,
    ) {
        if (!networkAvailable) return
        val checkStarted = standbyCheckStartedAtMs.takeIf { runtime.slot != activeSlot }
        if (checkStarted != null && standbyCheckExpired(elapsedNow)) {
            cancelProbeLocked(runtime)
            return
        }
        if (checkStarted != null && runtime.lastProbeAtElapsedMs < checkStarted) {
            // An old in-flight response is not evidence for this failure episode.
            cancelProbeLocked(runtime)
            clearUrgentFailureLocked(runtime)
        }
        val urgentRxPacketsAtStart = runtime.urgentRxPacketsAtStart
        // Decrypted traffic clears suspicion, but only the probe can prove DNS.
        // Its own reply may advance RX before JNI publishes the result.
        if (checkStarted == null && runtime.urgentEvidence && urgentRxPacketsAtStart != null &&
            currentRxPackets > urgentRxPacketsAtStart
        ) {
            clearUrgentFailureLocked(runtime)
            runtime.probeFailed = false
            if (runtime.probeToken == null) {
                runtime.lastProbeFinishedAtElapsedMs = elapsedNow
                return
            }
        }
        val urgentDeadline = runtime.urgentDeadlineElapsedMs
        if (urgentDeadline != null && elapsedNow >= urgentDeadline) {
            cancelProbeLocked(runtime)
            if (runtime.urgentCorroboratedFailures < runtime.requiredProbeRetries) {
                clearUrgentFailureLocked(runtime)
                runtime.probeFailed = false
            }
            return
        }
        val token = runtime.probeToken
        if (token != null) {
            when (polledStatus ?: runtime.pendingProbeResult ?: backend.probeStatus(nativeSession, token)) {
                NativeProbeStatus.PENDING -> if (
                    elapsedNow >= (runtime.probeDeadlineElapsedMs ?: Long.MAX_VALUE)
                ) {
                    backend.cancelProbe(nativeSession, token)
                    finishProbe(
                        runtime,
                        elapsedNow,
                        succeeded = false,
                        currentTxPackets = currentTxPackets,
                        currentRxPackets = currentRxPackets,
                        currentSendErrors = currentSendErrors,
                    )
                }
                NativeProbeStatus.SUCCEEDED -> finishProbe(
                    runtime,
                    elapsedNow,
                    succeeded = true,
                    currentTxPackets = currentTxPackets,
                    currentRxPackets = currentRxPackets,
                    currentSendErrors = currentSendErrors,
                )
                NativeProbeStatus.FAILED, NativeProbeStatus.UNKNOWN ->
                    finishProbe(
                        runtime,
                        elapsedNow,
                        succeeded = false,
                        currentTxPackets = currentTxPackets,
                        currentRxPackets = currentRxPackets,
                        currentSendErrors = currentSendErrors,
                    )
            }
            if (runtime.probeToken != null) return
        }
        if (checkStarted != null && holdCompletedStandby &&
            (!retryFailedStandbyProbe || !runtime.probeFailed) &&
            runtime.lastCompletedProbeStartedAtMs >= checkStarted &&
            recentProbeResult(runtime, elapsedNow)
        ) return
        val urgent = runtime.urgentEvidence
        val interval = if (runtime.slot == activeSlot || checkStarted != null || initialWarmup) {
            ACTIVE_PROBE_INTERVAL_MILLIS
        } else if (urgent) {
            0L
        } else if (runtime.consecutiveProbeSuccesses >= READY_PROBE_SUCCESSES) {
            READY_PROBE_INTERVAL_MILLIS
        } else {
            WARMUP_PROBE_INTERVAL_MILLIS
        }
        val intervalBase = if (runtime.slot == activeSlot || checkStarted != null || initialWarmup) {
            runtime.lastProbeAtElapsedMs
        } else runtime.lastProbeFinishedAtElapsedMs
        if (checkStarted != null && runtime.lastProbeAtElapsedMs < checkStarted) {
            if (elapsedNow < requireNotNull(standbyCheckFirstProbeAtMs)) return
        } else if (intervalBase != Long.MIN_VALUE && elapsedNow >= intervalBase &&
            elapsedNow - intervalBase < interval) return
        val probe = runtime.probe ?: return
        runtime.probeBaselineTxPackets = currentTxPackets
        runtime.probeBaselineSendErrors = currentSendErrors
        runtime.probeBaselineRxPackets = currentRxPackets
        runtime.urgentProbe = urgent
        runtime.lastProbeAtElapsedMs = elapsedNow
        val opaque = backend.startProbe(
            nativeSession,
            runtime.slot.index,
            NativeDnsProbeTemplate(
                sourceIpv4 = probeSourceIpv4,
                targetIpv4 = probe.targetIpv4,
                queryName = probe.queryName,
            ),
        ) ?: run {
            finishProbe(
                runtime,
                elapsedNow,
                succeeded = false,
                currentTxPackets = currentTxPackets,
                currentRxPackets = currentRxPackets,
                currentSendErrors = currentSendErrors,
            )
            return
        }
        runtime.probeToken = opaque
        val timeoutMs = if (urgent) {
            minOf(probe.timeoutMs, URGENT_PROBE_TIMEOUT_MILLIS)
        } else if (runtime.slot == activeSlot || checkStarted != null) {
            minOf(probe.timeoutMs, ACTIVE_PROBE_TIMEOUT_MILLIS)
        } else {
            probe.timeoutMs
        }
        runtime.probeDeadlineElapsedMs = saturatingAdd(elapsedNow, timeoutMs)
    }

    private fun finishProbe(
        runtime: SlotRuntime,
        elapsedNow: Long,
        succeeded: Boolean,
        currentTxPackets: Long,
        currentRxPackets: Long,
        currentSendErrors: Long,
    ) {
        val wasUrgent = runtime.urgentProbe
        val baselineTx = runtime.probeBaselineTxPackets
        val baselineErrors = runtime.probeBaselineSendErrors
        val baselineRx = runtime.probeBaselineRxPackets
        // Local send failures cannot advance the successful-packet counter.
        // They corroborate this probe only when new and without inbound progress.
        val sendAttemptWithoutReceive = baselineTx != null && baselineErrors != null &&
            baselineRx != null && currentRxPackets <= baselineRx &&
            (currentTxPackets > baselineTx || currentSendErrors > baselineErrors)
        runtime.probeToken = null
        runtime.pendingProbeResult = null
        runtime.probeDeadlineElapsedMs = null
        runtime.lastProbeFinishedAtElapsedMs = elapsedNow
        runtime.lastCompletedProbeStartedAtMs = runtime.lastProbeAtElapsedMs
        runtime.urgentProbe = false
        // Retry the next configured resolver on the same slot and deadline.
        // Keep a working resolver until it fails. Panel probes have one target.
        if (!succeeded && runtime.probes.size > 1) {
            runtime.probeIndex = (runtime.probeIndex + 1) % runtime.probes.size
        }
        runtime.probeFailed = !succeeded
        runtime.consecutiveProbeSuccesses = if (succeeded) {
            (runtime.consecutiveProbeSuccesses + 1).coerceAtMost(READY_PROBE_SUCCESSES)
        } else {
            0
        }
        if (succeeded) {
            clearUrgentFailureLocked(runtime)
        } else if (wasUrgent) {
            if (sendAttemptWithoutReceive) {
                runtime.urgentCorroboratedFailures =
                    (runtime.urgentCorroboratedFailures + 1).coerceAtMost(runtime.requiredProbeRetries)
            } else {
                clearUrgentFailureLocked(runtime)
            }
        } else if (sendAttemptWithoutReceive) {
            runtime.urgentStartedAtElapsedMs = elapsedNow
            runtime.urgentDeadlineElapsedMs = saturatingAdd(
                elapsedNow,
                URGENT_SEQUENCE_DEADLINE_MILLIS * runtime.requiredProbeRetries / FAILOVER_PROBE_RETRIES,
            )
            runtime.urgentRxPacketsAtStart = currentRxPackets
            runtime.urgentCorroboratedFailures = 0
            runtime.urgentEvidence = true
        } else {
            clearUrgentFailureLocked(runtime)
        }
    }

    private fun cancelProbeLocked(runtime: SlotRuntime) {
        val nativeSession = session ?: return
        runtime.probeToken?.let { backend.cancelProbe(nativeSession, it) }
        runtime.probeToken = null
        runtime.pendingProbeResult = null
        runtime.probeDeadlineElapsedMs = null
        runtime.urgentProbe = false
        runtime.probeBaselineTxPackets = null
        runtime.probeBaselineSendErrors = null
        runtime.probeBaselineRxPackets = null
    }

    private fun clearStandbyCheckLocked() {
        standbyCheckStartedAtMs = null
        standbyCheckFirstProbeAtMs = null
    }

    private fun standbyProbeStateLocked(
        runtime: SlotRuntime,
        elapsedNow: Long,
        retryFailedStandbyProbe: Boolean,
    ): StandbyProbeState {
        val since = standbyCheckStartedAtMs?.takeIf { runtime.slot != activeSlot }
            ?: return StandbyProbeState.NOT_REQUIRED
        if (standbyCheckExpired(elapsedNow)) return StandbyProbeState.FAILED
        if (runtime.probe == null || runtime.hardFailure) return StandbyProbeState.FAILED
        if (runtime.probeToken != null) return StandbyProbeState.PENDING
        if (runtime.lastCompletedProbeStartedAtMs >= since && runtime.probeFailed) {
            return if (retryFailedStandbyProbe) StandbyProbeState.PENDING else StandbyProbeState.FAILED
        }
        return if (runtime.lastCompletedProbeStartedAtMs >= since &&
            runtime.consecutiveProbeSuccesses > 0 && recentProbeResult(runtime, elapsedNow)
        ) StandbyProbeState.SUCCEEDED else StandbyProbeState.PENDING
    }

    private fun recentProbeResult(runtime: SlotRuntime, elapsedNow: Long): Boolean =
        probeResultValidThroughElapsedMs(runtime, elapsedNow)?.let { elapsedNow <= it } == true

    private fun probeResultValidThroughElapsedMs(runtime: SlotRuntime, elapsedNow: Long): Long? {
        val startedAt = runtime.lastCompletedProbeStartedAtMs
        if (startedAt == Long.MIN_VALUE || startedAt > elapsedNow) return null
        // Native reports success when polled, so allow one health tick to observe it.
        return saturatingAdd(startedAt, ACTIVE_PROBE_TIMEOUT_MILLIS + PROBE_RESULT_POLL_GRACE_MILLIS)
    }

    private fun standbyCheckDeadline(): Long? =
        standbyCheckStartedAtMs?.let { saturatingAdd(it, STANDBY_CHECK_BUDGET_MILLIS) }

    private fun standbyCheckExpired(elapsedNow: Long): Boolean =
        standbyCheckDeadline()?.let { elapsedNow >= it } == true

    private fun clearUrgentFailureLocked(runtime: SlotRuntime) {
        runtime.urgentStartedAtElapsedMs = null
        runtime.urgentDeadlineElapsedMs = null
        runtime.urgentRxPacketsAtStart = null
        runtime.urgentCorroboratedFailures = 0
        runtime.urgentEvidence = false
        runtime.urgentProbe = false
    }

    private fun saturatingAdd(value: Long, increment: Long): Long =
        if (increment > Long.MAX_VALUE - value) Long.MAX_VALUE else value + increment

    private fun saturatingAddPositive(value: Long, increment: Long): Long =
        if (increment <= 0L) value else saturatingAdd(value, increment)

    private val RedundantSlot.index: Int get() = if (this == RedundantSlot.A) 0 else 1

    private companion object {
        const val READY_PROBE_SUCCESSES = 3
        const val READY_STABILITY_MILLIS = 15_000L
        const val WARMUP_PROBE_INTERVAL_MILLIS = 5_000L
        const val READY_PROBE_INTERVAL_MILLIS = 15_000L
        const val ACTIVE_PROBE_INTERVAL_MILLIS = 2_000L
        const val ACTIVE_PROBE_TIMEOUT_MILLIS = 2_000L
        const val STANDBY_PROBE_OFFSET_MILLIS = 1_000L
        const val PROBE_RESULT_POLL_GRACE_MILLIS = 1_000L
        const val STANDBY_CHECK_BUDGET_MILLIS = 8_000L
        const val URGENT_PROBE_TIMEOUT_MILLIS = 2_000L
        const val URGENT_SEQUENCE_DEADLINE_MILLIS = 8_000L
        const val INVALID_METRICS_FAILURE_BUDGET = 3
        const val HANDSHAKE_FRESH_MILLIS = 180_000L
    }
}

/** Authenticated recovery-v2 control-plane adapter owned by the VPN process. */
internal class ServiceRedundantConnectionPanel(
    private val credential: (String) -> BackgroundCredential,
    private val recoverTransport: (
        BackgroundCredential,
        AndroidRedundantTransaction,
    ) -> BackgroundRedundantRecoveryTransport = BackgroundConnectionClient::recoverRedundant,
    private val stopTransport: (
        BackgroundCredential,
        AndroidRedundantTransaction,
        String,
    ) -> org.json.JSONObject = BackgroundConnectionClient::stopRedundant,
    private val cleanupCredential: (String) -> BackgroundCredential = credential,
    private val pairTransport: BackgroundApiTransport = BackgroundHttpApiTransport(),
) : RedundantConnectionPanel {
    override fun recover(transaction: AndroidRedundantTransaction): RedundantRecoveryResponse {
        val transport = recoverTransport(
            credential(transaction.template.deviceId),
            transaction,
        )
        return RedundantRecoveryResponse(
            session = transport.session,
            configurations = transport.configurations,
            healthProbes = transport.healthProbes,
            virtualAddressV4 = transport.virtualAddressV4,
        )
    }

    override fun reportRole(
        transaction: AndroidRedundantTransaction,
        reason: String,
    ): RedundantRoleResponse = BackgroundConnectionClient.reportRedundantRole(
        credential(transaction.template.deviceId),
        transaction,
        reason,
        panel = pairTransport,
    )

    override fun releaseStandby(
        transaction: AndroidRedundantTransaction,
        inactiveLeaseId: String?,
    ): BackgroundRedundantSession = BackgroundConnectionClient.releaseRedundantStandby(
        credential(transaction.template.deviceId),
        transaction,
        inactiveLeaseId,
    )

    override fun acquireStandby(
        transaction: AndroidRedundantTransaction,
        operationId: String,
        replaceLeaseId: String?,
    ): BackgroundRedundantCandidate = BackgroundConnectionClient.acquireRedundantStandby(
        credential(transaction.template.deviceId),
        transaction,
        operationId,
        replaceLeaseId = replaceLeaseId,
        panel = pairTransport,
    )

    override fun commitCandidate(
        transaction: AndroidRedundantTransaction,
        candidateLeaseId: String,
    ): BackgroundRedundantSession = BackgroundConnectionClient.commitRedundantCandidate(
        credential(transaction.template.deviceId),
        transaction,
        candidateLeaseId,
        panel = pairTransport,
    )

    override fun stop(transaction: AndroidRedundantTransaction): Boolean =
        stopOutcome(transaction) is RedundantStopOutcome.Completed

    override fun stopOutcome(transaction: AndroidRedundantTransaction): RedundantStopOutcome {
        val leaseId = transaction.localActiveLeaseId ?: transaction.slotALeaseId ?: transaction.slotBLeaseId
            ?: return RedundantStopOutcome.Pending
        return runCatching {
            val auth = cleanupCredential(transaction.template.deviceId)
            require(auth.deviceId == transaction.template.deviceId)
            val reply = stopTransport(auth, transaction, leaseId)
            val accepted = reply.optJSONObject("stop_acceptance")
            if (accepted != null) {
                require(transaction.asyncStopSupported && transaction.backgroundCleanupOnStop)
                val acceptance = parseStopAcceptance(accepted)
                require(acceptance.operationId == transaction.stopOperationId &&
                    acceptance.sessionId == transaction.sessionId && acceptance.leaseId == leaseId)
                RedundantStopOutcome.Accepted(acceptance, auth)
            } else {
                val connection = reply.getJSONObject("connection")
                val completed = connection.getString("lease_id") == leaseId &&
                    (connection.getString("status") in setOf("released", "failed") ||
                        (transaction.retainActivePeerOnStop && connection.getString("status") == "warm")) &&
                    connection.has("session_id") && connection.isNull("session_id")
                if (completed) RedundantStopOutcome.Completed else RedundantStopOutcome.Pending
            }
        }.getOrDefault(RedundantStopOutcome.Pending)
    }
}
