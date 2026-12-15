package ru.nelomai.tunnel

internal enum class BackendHealth {
    WARMING,
    READY,
    SUSPECT,
    UNHEALTHY,
    RECOVERING,
}

internal enum class StandbyProbeState { NOT_REQUIRED, PENDING, SUCCEEDED, FAILED }

// A failed path is blocked at once. Replacing the sole session, unlike
// switching to a warm peer, needs a second pair of corroborated retries.
internal const val FAILOVER_PROBE_RETRIES = 2
internal const val SINGLE_PATH_PROBE_RETRIES = 4

internal data class SlotObservation(
    val index: Int,
    val active: Boolean,
    val health: BackendHealth,
    val hardFailure: Boolean = false,
    val probeFailed: Boolean = false,
    val independentFailureSignal: Boolean = false,
    val softFailureStartedAtMs: Long? = null,
    val corroboratedProbeFailures: Int = 0,
    val handshakeFresh: Boolean = false,
    val consecutiveProbeSuccesses: Int = 0,
    val stableSinceMs: Long? = null,
    val standbyProbeState: StandbyProbeState = StandbyProbeState.NOT_REQUIRED,
    val successfulProbeValidThroughElapsedMs: Long? = null,
    val standbyCheckDeadlineElapsedMs: Long? = null,
    val rebindFailureRetryable: Boolean = false,
    val requiredProbeRetries: Int = FAILOVER_PROBE_RETRIES,
) {
    fun hasFreshSuccessfulProbe(nowMs: Long): Boolean =
        successfulProbeValidThroughElapsedMs?.let { nowMs <= it } == true
}

internal data class FailoverDecision(
    val switchTo: Int?,
    val sessionStalled: Boolean,
)

internal fun redundantHealthMonitorForNetwork(state: PhysicalNetworkState) =
    RedundantHealthMonitor(initialNetworkAvailable = state.available)

/**
 * Deterministic, session-scoped health state machine. Inputs are bounded native observations;
 * Clock sources and networking side effects stay outside this class so failover is testable;
 * every time value consumed here belongs to one monotonic elapsed-time domain.
 */
internal class RedundantHealthMonitor(
    private val softFailureConfirmationMs: Long = DEFAULT_SOFT_FAILURE_CONFIRMATION_MS,
    private val rebindStabilizationMs: Long = DEFAULT_REBIND_STABILIZATION_MS,
    // Android's VALIDATED bit describes its own connectivity check, not this VPN.
    // Readiness is established by our handshake and tunneled probes below.
    initialNetworkAvailable: Boolean = true,
) {
    var networkAvailable = initialNetworkAvailable
        private set
    private var suppressFailoverUntilMs = Long.MIN_VALUE
    private var sessionStalledEmitted = false

    init {
        require(softFailureConfirmationMs in 0..MAX_SOFT_FAILURE_CONFIRMATION_MS)
        require(rebindStabilizationMs >= 0)
    }

    fun onUnderlyingNetworkChanged(nowMs: Long, available: Boolean) {
        networkAvailable = available
        suppressFailoverUntilMs = if (available) {
            saturatingAdd(nowMs, rebindStabilizationMs)
        } else {
            Long.MAX_VALUE
        }
    }

    fun evaluateHealth(nowMs: Long, slots: List<SlotObservation>): FailoverDecision {
        if (sessionStalledEmitted || !networkAvailable || nowMs < suppressFailoverUntilMs) {
            return NONE
        }
        if (slots.size !in 1..MAX_SLOT_COUNT || slots.any { it.index !in 0..1 } ||
            slots.distinctBy(SlotObservation::index).size != slots.size
        ) {
            return NONE
        }
        val bounded = slots
        val active = bounded.singleOrNull(SlotObservation::active) ?: return NONE
        if (!failed(nowMs, active)) return NONE

        val candidate = bounded
            .asSequence()
            .filterNot(SlotObservation::active)
            .filter { usableCandidate(nowMs, it) }
            .sortedWith(compareBy<SlotObservation> { classify(nowMs, it) != BackendHealth.READY }
                .thenBy(SlotObservation::index))
            .firstOrNull()
        if (candidate != null) {
            return FailoverDecision(switchTo = candidate.index, sessionStalled = false)
        }
        if (bounded.any { !it.active && !it.hardFailure &&
                it.health != BackendHealth.UNHEALTHY &&
                it.standbyProbeState == StandbyProbeState.PENDING
            }) return NONE
        sessionStalledEmitted = true
        return FailoverDecision(switchTo = null, sessionStalled = true)
    }

    fun health(nowMs: Long, observation: SlotObservation): BackendHealth =
        classify(nowMs, observation)

    fun networkReady(nowMs: Long): Boolean =
        networkAvailable && nowMs >= suppressFailoverUntilMs

    fun ready(nowMs: Long, observation: SlotObservation): Boolean =
        networkReady(nowMs) &&
            classify(nowMs, observation) == BackendHealth.READY

    /** Initial primary needs proven traffic, not the reserve's stability window. */
    fun primaryReady(nowMs: Long, observation: SlotObservation): Boolean =
        networkReady(nowMs) &&
            !observation.hardFailure && observation.health != BackendHealth.UNHEALTHY &&
            !observation.probeFailed && observation.handshakeFresh &&
            observation.consecutiveProbeSuccesses >= 1

    fun failed(nowMs: Long, observation: SlotObservation): Boolean =
        networkReady(nowMs) &&
            (classify(nowMs, observation) == BackendHealth.UNHEALTHY ||
                softFailureConfirmed(nowMs, observation))

    private fun softFailureConfirmed(nowMs: Long, active: SlotObservation): Boolean {
        val startedAt = active.softFailureStartedAtMs
        if (!active.probeFailed || !active.independentFailureSignal ||
            active.corroboratedProbeFailures < active.requiredProbeRetries ||
            startedAt == null
        ) return false
        // Standby replacement also requires a minimum dwell time.
        return nowMs >= startedAt &&
            (active.active || nowMs - startedAt >= softFailureConfirmationMs)
    }

    private fun classify(nowMs: Long, slot: SlotObservation): BackendHealth {
        if (slot.hardFailure) return BackendHealth.UNHEALTHY
        if (slot.health == BackendHealth.UNHEALTHY) return BackendHealth.UNHEALTHY
        if (slot.probeFailed && slot.independentFailureSignal) return BackendHealth.SUSPECT
        val stableSince = slot.stableSinceMs
        if (slot.handshakeFresh && slot.consecutiveProbeSuccesses >= READY_PROBE_SUCCESSES &&
            stableSince != null && nowMs >= stableSince && nowMs - stableSince >= READY_STABILITY_MS
        ) {
            return BackendHealth.READY
        }
        return slot.health
    }

    fun usableCandidate(nowMs: Long, slot: SlotObservation): Boolean =
        (slot.standbyProbeState == StandbyProbeState.NOT_REQUIRED ||
            slot.standbyProbeState == StandbyProbeState.SUCCEEDED) &&
        when (classify(nowMs, slot)) {
            BackendHealth.READY -> true
            BackendHealth.WARMING, BackendHealth.RECOVERING ->
                slot.handshakeFresh && slot.consecutiveProbeSuccesses >= 1
            BackendHealth.SUSPECT, BackendHealth.UNHEALTHY -> false
        }

    private fun saturatingAdd(value: Long, increment: Long): Long =
        if (increment > Long.MAX_VALUE - value) Long.MAX_VALUE else value + increment

    private companion object {
        const val MAX_SLOT_COUNT = 2
        const val MAX_SOFT_FAILURE_CONFIRMATION_MS = 8_000L
        const val DEFAULT_SOFT_FAILURE_CONFIRMATION_MS = 5_000L
        const val DEFAULT_REBIND_STABILIZATION_MS = 4_000L
        const val READY_STABILITY_MS = 15_000L
        const val READY_PROBE_SUCCESSES = 3
        val NONE = FailoverDecision(switchTo = null, sessionStalled = false)
    }
}
