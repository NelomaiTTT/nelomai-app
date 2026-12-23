package ru.nelomai.tunnel

import java.util.concurrent.CompletableFuture
import android.content.Context
import java.io.EOFException
import java.io.IOException
import java.io.InterruptedIOException
import java.net.URI
import java.net.Inet4Address
import java.net.InetAddress
import java.net.Proxy
import java.net.ProtocolException
import java.net.Socket
import java.net.SocketException
import java.net.SocketTimeoutException
import java.nio.charset.StandardCharsets
import java.time.Instant
import java.util.concurrent.CancellationException
import java.util.concurrent.ExecutionException
import java.util.concurrent.Executors
import java.util.concurrent.Future
import java.util.concurrent.FutureTask
import java.util.concurrent.ScheduledThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import java.util.Locale
import java.util.UUID
import javax.net.SocketFactory
import javax.net.ssl.HttpsURLConnection
import okhttp3.Call
import okhttp3.Connection
import okhttp3.ConnectionPool
import okhttp3.EventListener
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Request
import okhttp3.RequestBody
import ru.nelomai.runtime.v1.PanelDns
import ru.nelomai.runtime.v1.PanelDirectIpRoute
import okio.BufferedSink
import org.json.JSONArray
import org.json.JSONObject

internal const val BACKGROUND_CONNECT_TIMEOUT_MILLIS = 10_000
internal const val BACKGROUND_READ_TIMEOUT_MILLIS = 20_000
private const val BACKGROUND_MAX_RESPONSE_BYTES = 1024 * 1024
internal const val BACKGROUND_MAX_CANDIDATES = 20

internal data class BackgroundStartResult(
    val configuration: ByteArray,
    val connection: QuickConnectionArgs,
    val options: TunnelOptionsArgs,
    val redundantTransaction: AndroidRedundantTransaction? = null,
    val redundantTransport: BackgroundRedundantRecoveryTransport? = null,
    val quickPlanRevision: String? = null,
) {
    fun clearSensitiveConfigurations() {
        configuration.fill(0)
        redundantTransport?.configurations?.values?.forEach { it.fill(0) }
    }
}

internal data class BackgroundSessionRecoveryResult(
    val responseJson: String,
) {
    override fun toString(): String =
        "BackgroundSessionRecoveryResult(response=<redacted>)"
    companion object {
        fun fromPayload(payload: JSONObject): BackgroundSessionRecoveryResult {
            require(payload.getString("access_token").isNotBlank())
            require(payload.getString("refresh_token").isNotBlank())
            require(payload.getString("token_type") == "Bearer")
            require(payload.getLong("access_expires_in") > 0 && payload.getLong("refresh_expires_in") > 0)
            val device = payload.getJSONObject("device")
            require(device.getString("id").isNotBlank())
            require(device.getString("container_version").isNotBlank())
            require(device.getString("runtime_version").isNotBlank())
            require(device.getString("runtime_slot") in listOf("stable", "latest"))
            require(device.getLong("runtime_contract_version") > 0 && device.getLong("session_generation") > 0)
            return BackgroundSessionRecoveryResult(payload.toString())
        }
    }
}

internal fun backgroundAuthorizationHeaders(credential: BackgroundCredential, authorization: BackgroundAuthorization): Map<String, String> {
    val headers = mutableMapOf("Authorization" to "${authorization.wireName} ${credential.token}")
    if (authorization == BackgroundAuthorization.BEARER) {
        val scope = credential.ownerScope ?: throw BackgroundConnectionException("background_owner_scope_mismatch")
        if (scope.deviceId != credential.deviceId) throw BackgroundConnectionException("background_owner_scope_mismatch")
        headers.putAll(scope.identityHeaders())
    }
    return headers
}

internal open class BackgroundConnectionException(
    val code: String,
    val retryAfterHeader: String? = null,
    val logoutGenerationFloor: Long? = null,
) : RuntimeException(code)

private class BackgroundCapabilityReadUnavailable(cause: BackgroundConnectionException) :
    BackgroundConnectionException(cause.code) {
    init { initCause(cause) }
}

internal enum class BackgroundAuthorization(val wireName: String) {
    DEVICE("Device"),
    BEARER("Bearer"),
}

internal interface BackgroundApiTransport {
    fun execute(
        credential: BackgroundCredential,
        method: String,
        endpoint: String,
        payload: JSONObject? = null,
        authorization: BackgroundAuthorization = BackgroundAuthorization.DEVICE,
    ): JSONObject
}

internal data class BackgroundServerCandidate(
    val candidateId: String,
    val layer: String,
    val regionLabel: String,
    val probeUrl: String,
    val expiresAtUnix: Long,
)

internal data class BackgroundProbeResult(
    val candidateId: String,
    val latencyMillis: Double?,
    val failureCode: String?,
    val measuredAt: String,
)

internal fun requiresMeasuredCandidateSelection(
    layer: String,
    ticConnectionMode: String,
    allowAlternate: Boolean = true,
): Boolean = allowAlternate && (layer != "tic" || ticConnectionMode != "personal")

internal data class BackgroundProbeRoute(val identity: String, val network: android.net.Network? = null) {
    companion object {
        val Unavailable = BackgroundProbeRoute("unavailable")
    }
}

internal class BackgroundCandidateProbeCache(
    private val nowMillis: () -> Long = System::currentTimeMillis,
    private val deadlineMillis: Int = BACKGROUND_PROBE_TIMEOUT_MILLIS,
    private val probe: ((BackgroundServerCandidate, Int, CompletableFuture<Unit>) -> BackgroundProbeResult)? = null,
) {
    data class Scope(
        val owner: NativeOwnerScope,
        val account: String,
        val panel: String,
        val routeMode: String,
        val planEpoch: String = "",
    )

    private data class CacheEntry(
        val layer: String,
        val egressMode: String,
        val networkIdentity: String,
        val scope: Scope?,
        val candidates: List<BackgroundServerCandidate>,
        val measuredAtMillis: Long,
        val validUntilMillis: Long,
        val results: List<BackgroundProbeResult>,
    ) {
        fun forCandidates(fresh: List<BackgroundServerCandidate>, now: Long): List<BackgroundProbeResult?>? {
            if (now !in measuredAtMillis until validUntilMillis || candidates.size != fresh.size) return null
            if (candidates == fresh) return results.map { it.takeIf { it.latencyMillis != null && it.failureCode == null } }
            // The panel issues new tokens on every GET. Reuse only successful
            // measurements of the same endpoints, with their original timestamps.
            if (scope == null) return null
            val remaining = candidates.indices.associateBy { candidates[it].probeUrl to candidates[it].regionLabel }
                .toMutableMap()
            if (remaining.size != candidates.size) return null
            return fresh.map { candidate ->
                val index = remaining.remove(candidate.probeUrl to candidate.regionLabel) ?: return null
                if (candidate.layer != layer || candidates[index].layer != layer ||
                    candidate.expiresAtUnix <= now / 1_000) return null
                results[index].takeIf { it.latencyMillis != null && it.failureCode == null }
                    ?.copy(candidateId = candidate.candidateId)
            }
        }
    }

    private val gate = Any()
    private var cached: CacheEntry? = null
    private var generation = 0L
    @Volatile var networkEpoch = 0L
        private set

    // Transfer only a completed, scoped batch within this VPN process.
    // Late callbacks and writes by the retired service retain their own gate.
    fun forNextService(): BackgroundCandidateProbeCache {
        val next = BackgroundCandidateProbeCache(nowMillis, deadlineMillis, probe)
        val entry = synchronized(gate) { cached } ?: return next
        if (entry.scope != null && nowMillis() in entry.measuredAtMillis until entry.validUntilMillis) {
            next.cached = entry.copy(
                candidates = entry.candidates.map { it.copy(candidateId = "") },
                results = entry.results.map { it.copy(candidateId = "") },
            )
        }
        return next
    }

    fun measure(
        layer: String,
        egressMode: String,
        networkIdentity: String,
        candidates: List<BackgroundServerCandidate>,
        scope: Scope? = null,
        network: android.net.Network? = null,
        cancellation: CompletableFuture<Unit>? = null,
        networkCurrent: () -> Boolean = { true },
    ): List<BackgroundProbeResult> {
        cancellation.checkProbeCancellation()
        if (candidates.size > BACKGROUND_MAX_CANDIDATES) {
            throw BackgroundConnectionException("invalid_background_response")
        }
        val now = nowMillis()
        var cacheable = networkIdentity.isNotBlank() && networkIdentity != "unavailable"
        val previous = synchronized(gate) { cached }
        var partial: List<BackgroundProbeResult?>? = null
        if (cacheable && previous != null && previous.scope == scope &&
            previous.layer == layer && previous.egressMode == egressMode &&
            previous.networkIdentity == networkIdentity
        ) {
            previous.forCandidates(candidates, now)?.let { hit ->
                // Android's live network read can race a callback. Keep it outside the lock.
                if (networkCurrent() && synchronized(gate) { cached === previous }) {
                    if (hit.all { it != null }) return hit.filterNotNull()
                    // Retry failed endpoints so a recovered reserve can participate.
                    if (previous.validUntilMillis - now > deadlineMillis + 1_000L) partial = hit
                } else {
                    cacheable = false
                }
            }
        }
        val batch = synchronized(gate) {
            if (cached !== previous) partial = null
            cached = null
            ++generation
        }
        if (candidates.isEmpty()) return emptyList()
        // The wire limit bounds the pool. A slow endpoint must never occupy
        // the slot needed to try another candidate.
        val executor = Executors.newFixedThreadPool(candidates.size) { task ->
            Thread(task, "nelomai-background-probe").apply { isDaemon = true }
        }
        val deadlines = ScheduledThreadPoolExecutor(1) { task ->
            Thread(task, "nelomai-probe-deadlines").apply { isDaemon = true }
        }.apply {
            // Drop pending timers on interruption without interrupting an active disconnect.
            setExecuteExistingDelayedTasksAfterShutdownPolicy(false)
        }
        val measuredAt = Instant.ofEpochMilli(nowMillis()).toString()
        val requests = ArrayList<Future<BackgroundProbeResult>>(candidates.size)
        var onStop: CompletableFuture<*>? = null
        val results = try {
            candidates.forEachIndexed { index, candidate ->
                cancellation.checkProbeCancellation()
                partial?.get(index)?.let {
                    requests.add(CompletableFuture.completedFuture(it))
                    return@forEachIndexed
                }
                val closeRequest = CompletableFuture<Unit>()
                val request = object : FutureTask<BackgroundProbeResult>({
                    probe?.invoke(candidate, deadlineMillis, closeRequest)
                        ?: probeBackgroundCandidate(candidate, deadlineMillis, closeRequest, network)
                }) {
                    override fun done() {
                        // A blocking disconnect must not hold up the next timeout or the caller.
                        if (isCancelled) CompletableFuture.runAsync { closeRequest.complete(Unit) }
                    }

                    override fun run() {
                        if (isCancelled) return
                        // Bound the entire request, including DNS, connect and read,
                        // from the moment this worker runs, independent of its peers.
                        val alarm = try {
                            deadlines.schedule({ cancel(true) }, deadlineMillis.toLong(), TimeUnit.MILLISECONDS)
                        } catch (error: RuntimeException) {
                            // The caller can be interrupted while this worker is starting.
                            setException(error)
                            return
                        }
                        try {
                            super.run()
                        } finally {
                            alarm.cancel(false)
                        }
                    }
                }
                requests.add(request)
                executor.execute(request)
            }
            // Register only once the list is stable. A Stop during dispatch
            // is observed immediately even if the future is already completed.
            onStop = cancellation?.whenComplete { _, _ -> requests.forEach { it.cancel(true) } }
            // A stalled timer must not turn a single batch into N sequential waits.
            val guard = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(deadlineMillis + 1_000L)
            requests.mapIndexed { index, future ->
                try {
                    future.get(guard - System.nanoTime(), TimeUnit.NANOSECONDS)
                } catch (_: TimeoutException) {
                    future.cancel(true)
                    BackgroundProbeResult(candidates[index].candidateId, null, "timeout", measuredAt)
                } catch (_: CancellationException) {
                    BackgroundProbeResult(candidates[index].candidateId, null, "timeout", measuredAt)
                } catch (_: ExecutionException) {
                    BackgroundProbeResult(candidates[index].candidateId, null, "network_error", measuredAt)
                }
            }
        } finally {
            onStop?.cancel(false)
            requests.forEach { it.cancel(true) }
            executor.shutdownNow()
            deadlines.shutdown()
        }
        cancellation.checkProbeCancellation()
        val earliestCandidateExpiry = candidates.minOf { it.expiresAtUnix }
            .coerceAtMost(Long.MAX_VALUE / 1_000)
            .times(1_000)
        val reused = previous?.takeIf { partial != null }
        val validUntil = minOf(
            reused?.validUntilMillis ?: now.saturatingAdd(BACKGROUND_PROBE_CACHE_MILLIS),
            earliestCandidateExpiry,
        )
        // A temporary outage must not poison the next retry on the same network.
        if (cacheable && results.any { it.latencyMillis != null && it.failureCode == null } && networkCurrent()) {
            synchronized(gate) {
                cancellation.checkProbeCancellation()
                if (generation != batch) return results
                cached = CacheEntry(layer, egressMode, networkIdentity, scope, candidates.toList(),
                    reused?.measuredAtMillis ?: now, validUntil, results)
            }
        }
        return results
    }

    // TunnelRuntime announces the same initial physical links both before and
    // after bringing the backend up. Live changes never carry this exemption.
    fun invalidateNetwork(initialIdentity: String? = null) = synchronized(gate) {
        if (initialIdentity != null && cached?.networkIdentity == initialIdentity) return@synchronized
        generation++
        networkEpoch++
        cached = null
    }
}

private fun CompletableFuture<Unit>?.checkProbeCancellation() {
    if (this?.isDone == true) throw BackgroundConnectionException("tunnel_start_cancelled")
}

private const val BACKGROUND_PROBE_TIMEOUT_MILLIS = 3_000
private const val BACKGROUND_PROBE_CACHE_MILLIS = 5L * 60 * 1_000

private fun Long.saturatingAdd(other: Long): Long =
    if (this > Long.MAX_VALUE - other) Long.MAX_VALUE else this + other

private fun probeBackgroundCandidate(
    candidate: BackgroundServerCandidate,
    timeoutMillis: Int,
    closeRequest: CompletableFuture<Unit>,
    network: android.net.Network?,
): BackgroundProbeResult {
    val measuredAtMillis = System.currentTimeMillis()
    val startedAt = System.nanoTime()
    val connection = try {
        val url = URI(candidate.probeUrl)
        require(url.scheme.equals("https", ignoreCase = true))
        // Pin DNS and sockets to the observed default for this batch. The
        // default can move A -> B -> A while both networks remain available.
        val target = url.toURL()
        (if (network != null) network.openConnection(target) else target.openConnection()) as HttpsURLConnection
    } catch (_: IOException) {
        return BackgroundProbeResult(candidate.candidateId, null, "network_error",
            Instant.ofEpochMilli(measuredAtMillis).toString())
    } catch (_: Throwable) {
        return BackgroundProbeResult(
            candidate.candidateId,
            null,
            "invalid_url",
            Instant.ofEpochMilli(measuredAtMillis).toString(),
        )
    }
    // Interrupting a worker alone does not wake Android's blocking TLS reads.
    val interruptRead = closeRequest.thenRun { connection.disconnect() }
    return try {
        connection.requestMethod = "GET"
        connection.instanceFollowRedirects = false
        connection.connectTimeout = timeoutMillis
        connection.readTimeout = timeoutMillis
        connection.setRequestProperty("Accept", "application/json")
        if (Thread.currentThread().isInterrupted || closeRequest.isDone) throw SocketTimeoutException()
        val status = connection.responseCode
        if (status in 200..299) {
            BackgroundProbeResult(
                candidate.candidateId,
                (System.nanoTime() - startedAt) / 1_000_000.0,
                null,
                Instant.ofEpochMilli(measuredAtMillis).toString(),
            )
        } else {
            BackgroundProbeResult(
                candidate.candidateId,
                null,
                "http_error",
                Instant.ofEpochMilli(measuredAtMillis).toString(),
            )
        }
    } catch (error: java.net.SocketTimeoutException) {
        BackgroundProbeResult(
            candidate.candidateId,
            null,
            "timeout",
            Instant.ofEpochMilli(measuredAtMillis).toString(),
        )
    } catch (_: Throwable) {
        BackgroundProbeResult(
            candidate.candidateId,
            null,
            "network_error",
            Instant.ofEpochMilli(measuredAtMillis).toString(),
        )
    } finally {
        // Cancellation can race with opening the socket, so always close it here as well.
        interruptRead.cancel(false)
        connection.disconnect()
    }
}

internal data class BackgroundActivationResult(
    val tokenGeneration: Long,
    val activeExpiresAtUnix: Long,
)

internal data class BackgroundReconcileResult(
    val state: String,
    val cancelRequested: Boolean,
    val leaseId: String?,
    val leaseStatus: String?,
    val retryCount: Int,
    val nextAttemptAtUnix: Long?,
    val stopAcceptance: StopAcceptance? = null,
)

internal fun parseStopAcceptance(value: JSONObject): StopAcceptance {
    require(value.get("accepted") == true && value.get("cleanup_pending") is Boolean)
    return StopAcceptance(value.getString("operation_id"), value.getString("session_id"),
        value.getString("lease_id"), value.getBoolean("cleanup_pending")).also {
        listOf(it.operationId, it.sessionId, it.leaseId).forEach { id ->
            require(java.util.UUID.fromString(id).toString() == id)
        }
    }
}

// Runs on the Start worker, before acquiring an owner or coordinator/store lock.
// The independent cleanup worker supplies receipts; only confirmed removal opens capacity.
internal fun awaitAcceptedStopCapacity(
    store: AndroidRecoveryStore,
    shouldCancel: () -> Boolean,
    timeoutMillis: Long = 5_000L,
) {
    val startedAt = System.nanoTime()
    val timeoutNanos = TimeUnit.MILLISECONDS.toNanos(timeoutMillis)
    while (true) {
        if (shouldCancel() || Thread.currentThread().isInterrupted) {
            throw BackgroundConnectionException("tunnel_start_cancelled")
        }
        val snapshot = when (val result = store.read()) {
            is RecoveryStoreResult.Success -> result.value
            is RecoveryStoreResult.Failure -> throw BackgroundConnectionException(result.code)
        }
        if (snapshot.acceptedStops.size < MAX_ACCEPTED_STOP_CLEANUPS) return
        val remaining = timeoutNanos - (System.nanoTime() - startedAt)
        if (remaining <= 0) throw BackgroundConnectionException("accepted_stop_capacity_exceeded")
        try {
            Thread.sleep(TimeUnit.NANOSECONDS.toMillis(remaining).coerceIn(1L, 100L))
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            throw BackgroundConnectionException("tunnel_start_cancelled")
        }
    }
}

// Retired callbacks can only remove their own immutable record, never mutate the live intent.
internal fun acceptedStopReconcileCredential(
    saved: BackgroundCredential,
    current: BackgroundCredential?,
): BackgroundCredential = current?.takeIf {
    it.deviceId == saved.deviceId && it.panelBase == saved.panelBase
} ?: saved

internal fun reconcileAcceptedStops(
    store: AndroidRecoveryStore,
    currentCredential: () -> BackgroundCredential? = { null },
    rejectedCredentials: MutableMap<String, BackgroundCredential> = mutableMapOf(),
    reconcile: (AcceptedStopCleanup) -> BackgroundReconcileResult,
) {
    val snapshot = (store.read() as? RecoveryStoreResult.Success)?.value ?: return
    rejectedCredentials.keys.retainAll(snapshot.acceptedStops.map { it.operationId }.toSet())
    snapshot.acceptedStops.forEach { entry ->
        runCatching {
            val credential = acceptedStopReconcileCredential(entry.credential, currentCredential())
            if (rejectedCredentials[entry.operationId] == credential) return@runCatching
            val reply = try {
                reconcile(entry.copy(credential = credential))
            } catch (error: BackgroundConnectionException) {
                if (error.code in setOf("invalid_background_token", "stale_background_runtime", "background_token_expired")) {
                    // A rejected secret cannot become valid through polling. Keep
                    // the exact durable Stop and resume after credential renewal.
                    rejectedCredentials[entry.operationId] = credential
                    TunnelLog.warning("background.accepted_stop_auth_rejected", error.code)
                }
                throw error
            }
            val acceptance = reply.stopAcceptance ?: return@runCatching
            // Released/failed leases project an applied Stop as terminal.
            // The exact final receipt, not the lease status alone, is proof.
            if (reply.state in setOf("applied", "terminal") && !acceptance.cleanupPending &&
                acceptance.operationId == entry.operationId && acceptance.sessionId == entry.sessionId &&
                acceptance.leaseId == entry.leaseId
            ) {
                store.completeAcceptedCleanup(entry)
                rejectedCredentials.remove(entry.operationId)
            }
        }
    }
}

internal data class BackgroundLogoutFinalizeResult(
    val code: String,
    val cleanupJobs: Int,
)

internal data class BackgroundUiProvisionRequest(
    val expectedRevision: Long,
    val deviceId: String,
    val panelBase: String,
    val accessToken: String,
    val installSecret: String,
    val installGeneration: Long,
    val capability: BackgroundCapabilitySnapshot,
    val ownerScope: NativeOwnerScope? = null,
) {
    override fun toString(): String =
        "BackgroundUiProvisionRequest(expectedRevision=$expectedRevision, deviceId=$deviceId, panelBase=$panelBase, accessToken=<redacted>, installSecret=<redacted>, installGeneration=$installGeneration, capability=$capability)"
}

internal fun provisionBackgroundCredential(
    store: BackgroundCredentialStore,
    request: BackgroundUiProvisionRequest,
    nowUnix: Long,
    operationIds: () -> Pair<String, String>,
    prepare: (BackgroundCredential, String, String, String) -> BackgroundPendingToken,
    activate: (
        BackgroundCredential,
        BackgroundPendingToken,
        String,
    ) -> BackgroundActivationResult,
): BackgroundCredentialEnvelope {
    var envelope = store.read().provisionEnvelopeOrThrow()
    if (envelope.revision != request.expectedRevision) {
        throw BackgroundConnectionException("background_credential_revision_conflict")
    }
    if (envelope.logoutState?.phase == BackgroundLogoutPhase.PENDING) {
        throw BackgroundConnectionException("background_credential_logout_pending")
    }
    val effectiveCapability = conservativeBackgroundCapability(
        envelope.capability,
        request.capability,
    )
    if (envelope.reservation == null && envelope.pending == null &&
        (!effectiveCapability.enabled || effectiveCapability.expiresAtUnix <= nowUnix)
    ) {
        if (envelope.deviceId != request.deviceId || envelope.panelBase != request.panelBase ||
            envelope.installSecret != request.installSecret ||
            envelope.installGeneration != request.installGeneration
        ) {
            throw BackgroundConnectionException("background_credential_mutation_conflict")
        }
        return store.updateCapability(
            envelope.revision,
            effectiveCapability,
        ).provisionEnvelopeOrThrow()
    }
    if (envelope.reservation != null || envelope.pending != null) {
        if (envelope.deviceId != request.deviceId || envelope.panelBase != request.panelBase ||
            envelope.installSecret != request.installSecret ||
            envelope.installGeneration != request.installGeneration
        ) {
            throw BackgroundConnectionException("background_credential_mutation_conflict")
        }
        val storedCapability = envelope.capability
        val resumedCapability = conservativeBackgroundCapability(
            storedCapability,
            request.capability,
        )
        if (envelope.pending == null) {
            if (!resumedCapability.enabled || resumedCapability.expiresAtUnix <= nowUnix) {
                store.cancelUncommittedReservation(
                    envelope.revision,
                    resumedCapability,
                ).provisionEnvelopeOrThrow()
                throw BackgroundConnectionException("background_credential_capability_unavailable")
            }
        }
        if (resumedCapability != storedCapability) {
            envelope = store.updateCapability(
                envelope.revision,
                resumedCapability,
            ).provisionEnvelopeOrThrow()
        }
    } else {
        val (prepareOperationId, activationOperationId) = operationIds()
        envelope = store.reserveProvision(
            expectedRevision = envelope.revision,
            provision = BackgroundCredentialProvisionReservation(
                deviceId = request.deviceId,
                panelBase = request.panelBase,
                installSecret = request.installSecret,
                installGeneration = request.installGeneration,
                capability = request.capability,
            ),
            mutationId = prepareOperationId,
            activationOperationId = activationOperationId,
            expiresAtUnix = nowUnix + 10L * 60,
            nowUnix = nowUnix,
        ).provisionEnvelopeOrThrow()
    }

    val preparedState = prepareBackgroundTokenDurably(
        store = store,
        envelope = envelope,
        credential = BackgroundCredential(
            request.deviceId,
            request.panelBase,
            request.accessToken,
            Long.MAX_VALUE,
            request.ownerScope,
        ),
        installSecret = request.installSecret,
        nowUnix = nowUnix,
        operationIds = operationIds,
        prepare = prepare,
    )
    envelope = preparedState.envelope
    val pendingToken = preparedState.pending
    val activationCredential = stagedBackgroundCredential(envelope, pendingToken)
    val activation = try {
        activate(activationCredential, pendingToken, request.installSecret)
    } catch (error: BackgroundConnectionException) {
        if (error.code == "activation_not_applied") {
            store.discardNotApplied(
                envelope.revision,
                pendingToken.activationOperationId,
            ).provisionEnvelopeOrThrow()
        }
        throw error
    }
    return store.promotePending(
        envelope.revision,
        pendingToken.activationOperationId,
        activation.activeExpiresAtUnix,
    ).provisionEnvelopeOrThrow()
}

/** Actual owner service mode dispatcher; pending transactions always win. */
internal fun provisionOwnedBackgroundCredential(
    store: BackgroundCredentialStore,
    request: BackgroundUiProvisionRequest,
    mode: String,
    nowUnix: Long,
    provision: (BackgroundUiProvisionRequest) -> BackgroundCredentialEnvelope,
    rotate: (Long) -> Unit,
    legacy: (BackgroundCredential) -> BackgroundCredential,
): BackgroundCredentialEnvelope {
    var current = store.read().provisionEnvelopeOrThrow()
    val scope = requireNotNull(current.ownerScope)
    require(scope == request.ownerScope && scope.deviceId == request.deviceId)
    if (current.requiresFreshProvision && (current.pending != null || current.reservation != null)) {
        // Settle the predecessor's operation without treating its APPLIED reply
        // as a current-session token. The durable flag survives a crash here.
        try {
            provision(request.copy(expectedRevision = current.revision))
        } catch (error: BackgroundConnectionException) {
            current = store.read().provisionEnvelopeOrThrow()
            if (error.code != "background_credential_capability_unavailable" || current.pending != null ||
                current.reservation != null) throw error
        }
        current = store.read().provisionEnvelopeOrThrow()
    }
    var selected = if (current.pending != null || current.reservation != null) "two_phase" else mode
    if (current.requiresFreshProvision || (selected in setOf("noop", "rotate") &&
        (current.active?.expiresAtUnix?.let { it <= nowUnix } != false || current.installSecret == null))) {
        // The status reply predates admission. Legacy adoption (or expiry while
        // waiting) requires fresh bearer provisioning, not a stale noop/rotate.
        // Use the same revision/expiry rules as provisioning: an older enabled
        // snapshot must not override a newer disable and turn issuance into a noop.
        val capability = conservativeBackgroundCapability(current.capability, request.capability)
        selected = if (capability.enabled && capability.expiresAtUnix > nowUnix) "two_phase" else "legacy"
    }
    if (selected == "noop") {
        val capability = conservativeBackgroundCapability(current.capability, request.capability)
        return if (capability == current.capability) current
        else store.updateCapability(current.revision, capability).provisionEnvelopeOrThrow()
    }
    if (selected == "rotate") {
        try {
            rotate(current.revision)
            return store.read().provisionEnvelopeOrThrow()
        } catch (error: BackgroundConnectionException) {
            // A failed read does not invalidate the current token. A failed
            // token mutation still needs the durable operation-ID replay below.
            if (error is BackgroundCapabilityReadUnavailable || error.code == "background_owner_cancelled") throw error
            selected = "two_phase"
        }
    }
    if (selected == "two_phase") {
        try {
            current = store.read().provisionEnvelopeOrThrow()
            return provision(request.copy(expectedRevision = current.revision))
        } catch (error: BackgroundConnectionException) {
            current = store.read().provisionEnvelopeOrThrow()
            if (error.code != "background_credential_capability_unavailable" || current.pending != null ||
                current.reservation != null || current.capability?.let { it.enabled &&
                    it.expiresAtUnix > nowUnix } == true) throw error
            selected = "legacy"
        }
    }
    require(selected == "legacy")
    current = store.read().provisionEnvelopeOrThrow()
    if (current.pending != null || current.reservation != null) throw BackgroundConnectionException("background_credential_mutation_in_progress")
    val credential = legacy(BackgroundCredential(request.deviceId, request.panelBase, request.accessToken, Long.MAX_VALUE, request.ownerScope))
    require(credential.deviceId == request.deviceId && credential.panelBase == request.panelBase)
    return store.configure(current.revision, BackgroundCredentialProvision(request.deviceId, request.panelBase,
        credential.token, credential.expiresAtUnix, request.installSecret, request.installGeneration, request.capability)).provisionEnvelopeOrThrow()
}

internal data class PreparedBackgroundCredentialState(
    val envelope: BackgroundCredentialEnvelope,
    val pending: BackgroundPendingToken,
)

internal fun backgroundCredentialForSessionRecovery(
    store: BackgroundCredentialStore,
    replayPending: (BackgroundCredentialEnvelope) -> BackgroundCredentialEnvelope,
): BackgroundCredential {
    var envelope = store.read().provisionEnvelopeOrThrow()
    var authoritativeDiscard: BackgroundConnectionException? = null
    if (envelope.pending != null) {
        envelope = try {
            replayPending(envelope)
        } catch (error: BackgroundConnectionException) {
            if (error.code != "activation_not_applied") throw error
            authoritativeDiscard = error
            store.read().provisionEnvelopeOrThrow()
        }
    }
    return envelope.active ?: throw authoritativeDiscard
        ?: BackgroundConnectionException("background_recovery_unavailable")
}

internal fun stagedBackgroundCredential(
    envelope: BackgroundCredentialEnvelope,
    pending: BackgroundPendingToken,
): BackgroundCredential = BackgroundCredential(
    deviceId = envelope.deviceId
        ?: throw BackgroundConnectionException("background_credential_unavailable"),
    panelBase = envelope.panelBase
        ?: throw BackgroundConnectionException("background_credential_unavailable"),
    token = pending.token,
    expiresAtUnix = pending.stagedExpiresAtUnix,
)

internal fun prepareBackgroundTokenDurably(
    store: BackgroundCredentialStore,
    envelope: BackgroundCredentialEnvelope,
    credential: BackgroundCredential,
    installSecret: String,
    nowUnix: Long,
    operationIds: () -> Pair<String, String>,
    prepare: (BackgroundCredential, String, String, String) -> BackgroundPendingToken,
): PreparedBackgroundCredentialState {
    var current = envelope
    current.pending?.let { return PreparedBackgroundCredentialState(current, it) }
    val capability = current.capability
    if (capability == null || !capability.enabled || capability.expiresAtUnix <= nowUnix) {
        throw BackgroundConnectionException("background_credential_capability_unavailable")
    }
    var reservation = current.reservation
    if (reservation == null || reservation.expiresAtUnix <= nowUnix) {
        val (prepareOperationId, activationOperationId) = operationIds()
        current = store.reserveMutation(
            current.revision,
            prepareOperationId,
            credential.deviceId,
            nowUnix + 10L * 60,
            nowUnix,
            activationOperationId,
        ).provisionEnvelopeOrThrow()
        reservation = requireNotNull(current.reservation)
    }
    val prepared = try {
        prepare(
            credential,
            reservation.mutationId,
            reservation.activationOperationId,
            installSecret,
        )
    } catch (error: BackgroundConnectionException) {
        if (error.code != "operation_id_conflict") throw error
        val (prepareOperationId, activationOperationId) = operationIds()
        current = store.replaceUncommittedReservation(
            current.revision,
            reservation.mutationId,
            prepareOperationId,
            activationOperationId,
            nowUnix + 10L * 60,
            nowUnix,
        ).provisionEnvelopeOrThrow()
        reservation = requireNotNull(current.reservation)
        prepare(
            credential,
            reservation.mutationId,
            reservation.activationOperationId,
            installSecret,
        )
    }
    current = store.savePendingToken(
        current.revision,
        reservation.mutationId,
        prepared,
        nowUnix,
    ).provisionEnvelopeOrThrow()
    return PreparedBackgroundCredentialState(current, prepared)
}

private fun CredentialStoreResult<BackgroundCredentialEnvelope>.provisionEnvelopeOrThrow():
    BackgroundCredentialEnvelope = when (this) {
    is CredentialStoreResult.Success -> value
    is CredentialStoreResult.Failure -> throw BackgroundConnectionException(code)
}

internal class BackgroundOperationClient(
    private val transport: BackgroundApiTransport,
) {
    fun recoverSession(
        credential: BackgroundCredential,
        installSecret: String,
    ): BackgroundSessionRecoveryResult {
        val payload = transport.execute(
            credential,
            "POST",
            "background/auth/recover",
            backgroundRecoveryPayload(installSecret),
        )
        return BackgroundSessionRecoveryResult.fromPayload(payload)
    }

    fun capabilities(credential: BackgroundCredential): BackgroundCapabilitySnapshot {
        val payload = try {
            transport.execute(credential, "GET", "background/capabilities")
        } catch (error: BackgroundConnectionException) {
            if (error.code == "background_transport_unavailable") throw BackgroundCapabilityReadUnavailable(error)
            throw error
        }
        return parseResponse {
            BackgroundCapabilitySnapshot(
                revision = payload.getLong("revision").also { require(it > 0) },
                enabled = payload.getBoolean("connection_intent_recovery_v1"),
                expiresAtUnix = parseTimestamp(payload.getString("expires_at")),
                reserveEnabled = payload.optBoolean("android_hot_standby_v1", false),
                dns46Dot = payload.optJSONObject("dns46_dot")?.let(Dns46DotMetadata::fromJson),
            )
        }
    }

    fun legacyTokenWithBearer(credential: BackgroundCredential): BackgroundCredential {
        val payload = transport.execute(credential, "POST", "background/token", null, BackgroundAuthorization.BEARER)
        val token = payload.getString("token")
        val expiresIn = payload.getLong("expires_in")
        require(token.isNotBlank() && expiresIn > 0)
        return credential.copy(token = token, expiresAtUnix = Math.addExact(System.currentTimeMillis() / 1_000, expiresIn), ownerScope = null)
    }

    fun startExact(
        credential: BackgroundCredential,
        template: AndroidIntentTemplate,
        transaction: AndroidLeaseTransaction,
        alreadyIssued: Boolean,
        probeCache: BackgroundCandidateProbeCache,
        probeOwner: NativeOwnerScope? = null,
        cancellation: CompletableFuture<Unit>? = null,
        planEpoch: String? = "",
        probeRoute: () -> BackgroundProbeRoute,
    ): BackgroundStartResult {
        cancellation.checkProbeCancellation()
        val measured = requiresMeasuredCandidateSelection(
            template.layer,
            template.ticConnectionMode,
            template.allowAlternate,
        )
        val request = if (measured && !alreadyIssued) {
            val candidates = serverCandidates(credential, template.layer, template.egressMode)
            val scope = if (planEpoch == null) null else probeOwner
                ?.takeIf { it.deviceId == credential.deviceId && it.deviceId == template.deviceId }
                ?.let { BackgroundCandidateProbeCache.Scope(it, template.accountScope, credential.panelBase, template.routeMode, planEpoch) }
            fun measuredRequest(): JSONObject? {
                val epoch = probeCache.networkEpoch
                val route = probeRoute()
                fun current() = probeRoute().identity == route.identity && epoch == probeCache.networkEpoch
                val probes = probeCache.measure(
                    template.layer,
                    template.egressMode,
                    route.identity,
                    candidates,
                    scope,
                    network = route.network,
                    cancellation = cancellation,
                    networkCurrent = ::current,
                )
                cancellation.checkProbeCancellation()
                if (!current()) return null
                return backgroundExactStartPayload(template, transaction, probes)
                    .takeIf { epoch == probeCache.networkEpoch }
            }
            // Only repeat read-only measurements before the first POST.
            // A callback can observe A -> B -> A between identical snapshots.
            measuredRequest() ?: measuredRequest() ?: throw BackgroundConnectionException("server_probes_unavailable")
        } else {
            backgroundExactStartPayload(template, transaction, emptyList())
        }
        cancellation.checkProbeCancellation()
        val payload = transport.execute(credential, "POST", "background/connections/start", request)
        return backgroundExactStartResult(payload, template, transaction)
    }

    fun serverCandidates(
        credential: BackgroundCredential,
        layer: String,
        egressMode: String,
    ): List<BackgroundServerCandidate> {
        require(layer in setOf("tic", "stray"))
        require(egressMode in setOf("ipv4", "prefer_ipv6"))
        val payload = transport.execute(
            credential,
            "GET",
            "background/server-candidates?layer=$layer&egress_mode=$egressMode",
        )
        return parseResponse {
            val candidates = payload.getJSONArray("candidates")
            require(candidates.length() <= BACKGROUND_MAX_CANDIDATES)
            (0 until candidates.length()).map { index ->
                val item = candidates.getJSONObject(index)
                val probeUrl = item.getString("probe_url")
                require(URI(probeUrl).scheme.equals("https", ignoreCase = true))
                BackgroundServerCandidate(
                    candidateId = item.getString("candidate_id").also(::requireWireValue),
                    layer = item.getString("layer").also {
                        require(it in setOf("tic", "stray"))
                    },
                    regionLabel = item.getString("region_label").also(::requireWireValue),
                    probeUrl = probeUrl,
                    expiresAtUnix = parseTimestamp(item.getString("expires_at")),
                )
            }
        }
    }

    fun reconcile(
        credential: BackgroundCredential,
        operationId: String,
        kind: String,
        contractVersion: Int,
        requestFingerprint: String,
        cancelIfAbsent: Boolean,
    ): BackgroundReconcileResult {
        requireUuid(operationId)
        require(kind in setOf("start", "redundant_start", "redundant_stop", "stalled_stop"))
        require(contractVersion in 1..32)
        require(requestFingerprint.matches(Regex("[0-9a-f]{64}")))
        val payload = transport.execute(
            credential,
            "POST",
            "background/operations/reconcile",
            JSONObject().apply {
                put("operation_id", operationId)
                put("kind", kind)
                put("contract_version", contractVersion)
                put("request_fingerprint", requestFingerprint)
                put("cancel_if_absent", cancelIfAbsent)
            },
        )
        return parseResponse {
            val state = payload.getString("state").also {
                require(it in setOf(
                    "not_found", "pending", "applying", "compensating",
                    "applied", "terminal", "cancelled",
                ))
            }
            BackgroundReconcileResult(
                state = state,
                cancelRequested = payload.getBoolean("cancel_requested"),
                leaseId = payload.optionalString("lease_id")?.also(::requireWireValue),
                leaseStatus = payload.optionalString("lease_status")?.also(::requireWireValue),
                retryCount = payload.optInt("retry_count", 0).also { require(it >= 0) },
                nextAttemptAtUnix = payload.optionalString("next_attempt_at")?.let(::parseTimestamp),
                stopAcceptance = payload.optJSONObject("stop_acceptance")?.let(::parseStopAcceptance),
            )
        }
    }

    fun stop(
        credential: BackgroundCredential,
        leaseId: String,
        operationId: String,
        failureCode: String? = null,
    ) {
        requireUuid(operationId)
        requireWireValue(leaseId)
        require(failureCode in setOf(null, "tunnel_data_plane_stalled"))
        transport.execute(
            credential,
            "POST",
            "background/connections/stop",
            JSONObject().apply {
                put("operation_id", operationId)
                put("lease_id", leaseId)
                failureCode?.let { put("failure_code", it) }
            },
        )
    }

    fun prepareToken(
        credential: BackgroundCredential,
        prepareOperationId: String,
        activationOperationId: String,
        installSecret: String,
    ): BackgroundPendingToken = prepareToken(
        credential,
        prepareOperationId,
        activationOperationId,
        installSecret,
        BackgroundAuthorization.DEVICE,
    )

    fun prepareTokenWithBearer(
        credential: BackgroundCredential,
        prepareOperationId: String,
        activationOperationId: String,
        installSecret: String,
    ): BackgroundPendingToken = prepareToken(
        credential,
        prepareOperationId,
        activationOperationId,
        installSecret,
        BackgroundAuthorization.BEARER,
    )

    private fun prepareToken(
        credential: BackgroundCredential,
        prepareOperationId: String,
        activationOperationId: String,
        installSecret: String,
        authorization: BackgroundAuthorization,
    ): BackgroundPendingToken {
        requireUuid(prepareOperationId)
        requireUuid(activationOperationId)
        requireSecret(installSecret)
        val payload = transport.execute(
            credential,
            "POST",
            "background/token/prepare",
            JSONObject().apply {
                put("prepare_operation_id", prepareOperationId)
                put("activation_operation_id", activationOperationId)
                put("install_secret", installSecret)
            },
            authorization,
        )
        return parseResponse {
            require(payload.getString("prepare_operation_id") == prepareOperationId)
            require(payload.getString("activation_operation_id") == activationOperationId)
            BackgroundPendingToken(
                token = payload.getString("token").also(::requireSecret),
                stagedExpiresAtUnix = parseTimestamp(payload.getString("staged_expires_at")),
                tokenGeneration = payload.getLong("token_generation").also { require(it > 0) },
                prepareOperationId = prepareOperationId,
                activationOperationId = activationOperationId,
                contractVersion = 1,
            )
        }
    }

    fun activateToken(
        credential: BackgroundCredential,
        pending: BackgroundPendingToken,
        installSecret: String,
    ): BackgroundActivationResult {
        requireUuid(pending.activationOperationId)
        requireSecret(pending.token)
        requireSecret(installSecret)
        val payload = transport.execute(
            credential,
            "POST",
            "background/token/activate",
            JSONObject().apply {
                put("activation_operation_id", pending.activationOperationId)
                put("token", pending.token)
                put("install_secret", installSecret)
            },
        )
        return parseResponse {
            val generation = payload.getLong("token_generation").also {
                require(it == pending.tokenGeneration)
            }
            BackgroundActivationResult(
                generation,
                parseTimestamp(payload.getString("active_expires_at")),
            )
        }
    }

    fun finalizeLogout(
        credential: BackgroundCredential,
        deviceId: String,
        installGeneration: Long,
        operationId: String,
        installSecret: String,
    ): BackgroundLogoutFinalizeResult {
        val normalizedDeviceId = UUID.fromString(deviceId).toString()
        require(installGeneration > 0)
        requireUuid(operationId)
        requireSecret(installSecret)
        val payload = transport.execute(
            credential,
            "POST",
            "background/auth/logout-finalize",
            JSONObject().apply {
                put("device_id", normalizedDeviceId)
                put("install_generation", installGeneration)
                put("operation_id", operationId)
                put("install_secret", installSecret)
            },
        )
        return parseResponse {
            val code = payload.getString("code")
            require(code == "device_revoked_cleanup_accepted" || code == "background_logout_superseded")
            BackgroundLogoutFinalizeResult(
                code,
                payload.getInt("cleanup_jobs").also {
                    require(it >= 0 && (code != "background_logout_superseded" || it == 0))
                },
            )
        }
    }

    private fun parseTimestamp(value: String): Long = Instant.parse(value).epochSecond

    private fun requireUuid(value: String) {
        require(UUID.fromString(value).toString() == value.lowercase(Locale.ROOT))
    }

    private fun requireWireValue(value: String) {
        require(value.isNotBlank() && value.length <= 2048 && !value.contains('\u0000'))
    }

    private fun requireSecret(value: String) {
        require(value.isNotBlank() && value.length <= 4096 && !value.contains('\u0000'))
    }

    private inline fun <T> parseResponse(block: () -> T): T = try {
        block()
    } catch (error: BackgroundConnectionException) {
        throw error
    } catch (_: Throwable) {
        throw BackgroundConnectionException("invalid_background_response")
    }
}

private class BackgroundRequestState(val ownerDeadlineNanos: Long?) {
    @Volatile var tracked = false
    @Volatile var httpStarted = false
    @Volatile var physicalNetworkLost = false
        private set
    var observeSocketAddress = false
    @Volatile private var socket: Socket? = null
    @Volatile private var lostAddresses: Set<InetAddress> = emptySet()

    fun trackSocket(socket: Socket) {
        this.socket = socket
    }

    fun onConnectionAcquired(call: Call, connection: Connection) {
        trackSocket(connection.socket())
        cancelIfSocketLost(call)
    }

    fun onPhysicalAddressesLost(call: Call, addresses: Set<InetAddress>) {
        lostAddresses = addresses
        cancelIfSocketLost(call)
    }

    fun cancelIfSocketLost(call: Call) {
        val address = socket?.takeIf { it.isBound }?.localAddress ?: return
        if (address in lostAddresses) {
            physicalNetworkLost = true
            call.cancel()
        }
    }
}

// connectionAcquired is delivered after TLS. Capture the ordinary socket as
// soon as OkHttp creates it so a lost network can also interrupt the handshake.
private class ProvisionSocketFactory(
    private val delegate: SocketFactory,
    private val state: BackgroundRequestState,
) : SocketFactory() {
    override fun createSocket(): Socket = delegate.createSocket().also(state::trackSocket)
    override fun createSocket(host: String, port: Int): Socket = delegate.createSocket(host, port).also(state::trackSocket)
    override fun createSocket(host: InetAddress, port: Int): Socket = delegate.createSocket(host, port).also(state::trackSocket)
    override fun createSocket(host: String, port: Int, local: InetAddress, localPort: Int): Socket =
        delegate.createSocket(host, port, local, localPort).also(state::trackSocket)
    override fun createSocket(host: InetAddress, port: Int, local: InetAddress, localPort: Int): Socket =
        delegate.createSocket(host, port, local, localPort).also(state::trackSocket)
}

// Synchronous requests on the existing credential worker, with no idle sockets across network changes.
internal val backgroundHttpClient = OkHttpClient.Builder()
    .dns(object : okhttp3.Dns { override fun lookup(hostname: String) = PanelDns.Default.lookup(hostname) })
    .connectTimeout(BACKGROUND_CONNECT_TIMEOUT_MILLIS.toLong(), TimeUnit.MILLISECONDS)
    .readTimeout(BACKGROUND_READ_TIMEOUT_MILLIS.toLong(), TimeUnit.MILLISECONDS)
    .writeTimeout(BACKGROUND_READ_TIMEOUT_MILLIS.toLong(), TimeUnit.MILLISECONDS)
    .followRedirects(false)
    .followSslRedirects(false)
    .protocols(listOf(Protocol.HTTP_1_1))
    .connectionPool(ConnectionPool(0, 1, TimeUnit.MINUTES))
    .eventListenerFactory {
        object : EventListener() {
            override fun callStart(call: Call) {
                call.request().tag(BackgroundRequestState::class.java)?.tracked = true
            }
            override fun requestHeadersStart(call: Call) {
                call.request().tag(BackgroundRequestState::class.java)?.httpStarted = true
            }
            override fun secureConnectStart(call: Call) {
                call.request().tag(BackgroundRequestState::class.java)?.cancelIfSocketLost(call)
            }
            override fun connectionAcquired(call: Call, connection: Connection) {
                call.request().tag(BackgroundRequestState::class.java)?.onConnectionAcquired(call, connection)
            }
        }
    }
    .build()

internal fun newBackgroundPanelCall(request: Request, client: OkHttpClient = backgroundHttpClient): Call {
    val state = request.tag(BackgroundRequestState::class.java)
    val deadline = state?.ownerDeadlineNanos
    val selected = when {
        request.tag(PanelDirectIpRoute::class.java) != null -> {
            require(request.url.isHttps && request.url.port == 443 && request.url.username.isEmpty() && request.url.password.isEmpty())
            client.newBuilder().proxy(Proxy.NO_PROXY).dns(object : okhttp3.Dns {
                override fun lookup(hostname: String) = PanelDns.Default.directAddresses(hostname)
            }).build()
        }
        deadline != null -> client.newBuilder().dns(object : okhttp3.Dns {
            override fun lookup(hostname: String) = PanelDns.Default.lookup(hostname, deadline - System.nanoTime())
        }).build()
        else -> client
    }
    return if (state?.observeSocketAddress == true) {
        selected.newBuilder().socketFactory(ProvisionSocketFactory(selected.socketFactory, state)).build().newCall(request)
    } else selected.newCall(request)
}

internal class BackgroundHttpApiTransport(
    private val cancellation: CompletableFuture<Unit>? = null,
    private val ownerProvisionDeadlineNanos: Long? = null,
    private val checkProvisionOwner: () -> Unit = {},
    private val watchProvisionNetwork: ((onLost: (Set<InetAddress>) -> Unit) -> AutoCloseable)? = null,
    private val newCall: (Request) -> Call = { newBackgroundPanelCall(it) },
) : BackgroundApiTransport {
    override fun execute(
        credential: BackgroundCredential,
        method: String,
        endpoint: String,
        payload: JSONObject?,
        authorization: BackgroundAuthorization,
    ): JSONObject {
        // Keep Stop's client-side wait separate from the panel's cleanup time.
        // Finishing the local write does not prove peer receipt.
        val startedAt = if (endpoint == "background/connections/stop") System.nanoTime() else null
        val stopOperationId = if (startedAt != null) runCatching {
            UUID.fromString(payload?.optString("operation_id")).toString()
        }.getOrNull() else null
        var phase = "prepare"
        var responseStatus: Int? = null
        fun recordPhase(next: String, error: Throwable? = null) {
            val began = startedAt ?: return
            TunnelLog.info("background.stop_http", buildMap {
                put("phase", next)
                put("operation_id", stopOperationId)
                put("thread_id", android.os.Process.myTid())
                put("elapsed_ms", TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - began))
                put("status", responseStatus)
                if (error != null) {
                    put("failed_phase", phase)
                    put("error_type", error.javaClass.simpleName)
                }
            })
            phase = next
        }
        recordPhase("prepare")
        if (cancellation?.isDone == true) throw BackgroundConnectionException("tunnel_start_cancelled")
        val url = URI(credential.panelBase).resolve("/api/client/v1/$endpoint")
        if (url.scheme != "https") throw BackgroundConnectionException("background_transport_unavailable")
        val encoded = payload?.toString()?.toByteArray(StandardCharsets.UTF_8)
        var cancelCall: CompletableFuture<Void>? = null
        val attempt = BackgroundRequestState(ownerProvisionDeadlineNanos)
        var dispatched = false
        return try {
            val began = System.nanoTime()
            val budget = minOf(
                TimeUnit.MILLISECONDS.toNanos((BACKGROUND_CONNECT_TIMEOUT_MILLIS + BACKGROUND_READ_TIMEOUT_MILLIS).toLong()),
                ownerProvisionDeadlineNanos?.minus(began) ?: Long.MAX_VALUE,
            )
            fun remainingBudget() = budget - (System.nanoTime() - began)
            val requestBody = if (encoded != null || method in setOf("POST", "PUT", "PATCH")) {
                object : RequestBody() {
                    override fun contentType() = if (encoded != null) "application/json".toMediaType() else null
                    override fun contentLength() = encoded?.size?.toLong() ?: 0L
                    // Allow connection fallback, but never let OkHttp replay a sent operation.
                    override fun isOneShot() = true
                    override fun writeTo(sink: BufferedSink) {
                        attempt.httpStarted = true
                        if (encoded != null) {
                            sink.write(encoded)
                            sink.flush()
                            recordPhase("request_body_written")
                        }
                        phase = "response_headers"
                    }
                }
            } else null
            val request = Request.Builder().url(url.toString()).method(method, requestBody)
                .header("Accept", "application/json")
            backgroundAuthorizationHeaders(credential, authorization).forEach { (name, value) ->
                request.header(name, value)
            }
            if (encoded != null) recordPhase("request_body") else phase = "response_headers"
            fun readResponse(response: okhttp3.Response): JSONObject {
                val status = response.code
                responseStatus = status
                recordPhase("response_headers")
                phase = "response_body"
                val stream = response.body?.byteStream()
                val body = stream?.use { input ->
                    val buffer = ByteArray(8 * 1024)
                    val output = java.io.ByteArrayOutputStream()
                    try {
                        while (true) {
                            val count = input.read(buffer)
                            if (count < 0) break
                            if (output.size() + count > BACKGROUND_MAX_RESPONSE_BYTES) {
                                throw BackgroundConnectionException("background_response_too_large")
                            }
                            output.write(buffer, 0, count)
                        }
                        val responseBytes = output.toByteArray()
                        try {
                            responseBytes.toString(StandardCharsets.UTF_8)
                        } finally {
                            responseBytes.fill(0)
                        }
                    } finally {
                        buffer.fill(0)
                    }
                }.orEmpty()
                if (cancellation?.isDone == true) throw BackgroundConnectionException("tunnel_start_cancelled")
                val json = runCatching { JSONObject(body) }.getOrNull()
                if (status !in 200..299) {
                    throw backgroundPanelException(
                        endpoint = endpoint.substringBefore('?'),
                        status = status,
                        panelCode = json?.optString("code")?.takeIf(String::isNotBlank),
                        retryAfterHeader = response.header("Retry-After"),
                        logoutGenerationFloor = json?.opt("logout_generation_floor"),
                    )
                }
                return (json ?: throw BackgroundConnectionException("invalid_background_response"))
                    .also { recordPhase("complete") }
            }

            fun executePrepared(): JSONObject {
                var prepared = request.tag(BackgroundRequestState::class.java, attempt).build()
                var backupStage = 0
                var canRetryRead = ownerProvisionDeadlineNanos != null && method == "GET" && endpoint == "background/capabilities"
                while (true) {
                    if (cancellation?.isDone == true || Thread.currentThread().isInterrupted) throw BackgroundConnectionException("tunnel_start_cancelled")
                    if (remainingBudget() <= 0) throw SocketTimeoutException("panel request deadline")
                    val state = requireNotNull(prepared.tag(BackgroundRequestState::class.java))
                    // Pair POSTs have their own durable coordinator. Interrupt
                    // the lost socket, but never replay the write in the HTTP layer.
                    val pairRequest = method == "POST" && when (endpoint) {
                        "background/connections/role",
                        "background/connections/standby/acquire",
                        "background/connections/standby/commit" -> true
                        else -> false
                    }
                    state.observeSocketAddress = (canRetryRead || pairRequest) && watchProvisionNetwork != null
                    responseStatus = null
                    val call = newCall(prepared)
                    cancelCall?.cancel(false)
                    cancelCall = cancellation?.thenRun { call.cancel() }
                    val networkWatch = if (state.observeSocketAddress) {
                        watchProvisionNetwork?.invoke { addresses -> state.onPhysicalAddressesLost(call, addresses) }
                    } else null
                    try {
                        val remaining = remainingBudget()
                        if (remaining <= 0) throw SocketTimeoutException("panel request deadline")
                        call.timeout().timeout(remaining, TimeUnit.NANOSECONDS)
                        dispatched = true
                        val result = call.execute().use(::readResponse)
                        if (ownerProvisionDeadlineNanos != null && remainingBudget() <= 0) {
                            throw SocketTimeoutException("panel request deadline")
                        }
                        return result
                    } catch (error: IOException) {
                        if (cancellation?.isDone == true || Thread.currentThread().isInterrupted || remainingBudget() <= 0) throw error
                        if (pairRequest && state.physicalNetworkLost) throw error
                        val interruptedRead = error is InterruptedIOException || error is EOFException ||
                            error is SocketException || error.cause is EOFException ||
                            (error is ProtocolException && phase == "response_body")
                        val successOrNoHeaders = responseStatus?.let { it in 200..299 } != false
                        if (canRetryRead && successOrNoHeaders && (state.physicalNetworkLost || (state.httpStarted && interruptedRead))) {
                            checkProvisionOwner()
                            canRetryRead = false
                            prepared = prepared.newBuilder().tag(BackgroundRequestState::class.java, BackgroundRequestState(ownerProvisionDeadlineNanos)).build()
                            TunnelLog.info("background.capabilities_retry", mapOf(
                                "network_lost" to state.physicalNetworkLost, "error_type" to error.javaClass.simpleName,
                            ))
                            continue
                        }
                        val tlsFailure = error is javax.net.ssl.SSLHandshakeException || error is javax.net.ssl.SSLPeerUnverifiedException
                        val knownConnectFailure = error is java.net.UnknownHostException ||
                            error is java.net.ConnectException || error is java.net.NoRouteToHostException || tlsFailure
                        val origin = prepared.url
                        val alternate = when (origin.host) { "nelomai.ru" -> "nelomai.top"; "nelomai.top" -> "nelomai.ru"; else -> null }
                        if (backupStage >= 3 || (backupStage == 2 && !tlsFailure) || state.httpStarted || (!state.tracked && !knownConnectFailure) ||
                            alternate == null || origin.scheme != "https" || origin.port != 443 ||
                            origin.username.isNotEmpty() || origin.password.isNotEmpty()) throw error
                        prepared = prepared.newBuilder().apply {
                            if (canRetryRead) tag(BackgroundRequestState::class.java, BackgroundRequestState(ownerProvisionDeadlineNanos))
                            when (backupStage) {
                                0 -> url(origin.newBuilder().host(alternate).build()).removeHeader("Host")
                                1 -> tag(PanelDirectIpRoute::class.java, PanelDirectIpRoute)
                                // Same IP, other approved TLS identity; no retry after HTTP starts.
                                else -> url(origin.newBuilder().host(alternate).build()).removeHeader("Host")
                            }
                        }.build()
                        backupStage++
                    } finally {
                        networkWatch?.close()
                    }
                }
            }
            executePrepared()
        } catch (error: BackgroundConnectionException) {
            recordPhase("failed", error)
            throw error
        } catch (error: Throwable) {
            recordPhase("failed", error)
            throw BackgroundConnectionException(
                when {
                    cancellation?.isDone == true -> "tunnel_start_cancelled"
                    // Legacy issuance has no operation ID. A lost reply can
                    // follow a committed rotation, so Start must not replay it.
                    endpoint == "background/token" && method == "POST" && dispatched &&
                        (attempt.httpStarted || responseStatus != null || !attempt.tracked) ->
                        "background_credential_outcome_unknown"
                    else -> "background_transport_unavailable"
                },
            )
        } finally {
            cancelCall?.cancel(false)
            encoded?.fill(0)
        }
    }
}

private fun JSONObject.optionalString(name: String): String? =
    if (has(name) && !isNull(name)) getString(name) else null

/** Task 6's session view. It contains identifiers only, never member configuration. */
internal data class BackgroundRedundantSession(
    val sessionId: String,
    val state: String,
    val activeLeaseId: String?,
    val slotALeaseId: String?,
    val slotBLeaseId: String?,
    val standbyDesired: Boolean,
    val roleGeneration: Long,
    val membershipGeneration: Long,
    val reason: String?,
) {
    fun containsCurrentLease(leaseId: String?): Boolean = leaseId != null &&
        leaseId in setOf(slotALeaseId, slotBLeaseId)
}

internal data class RedundantRoleResponse(
    val action: String,
    val localActiveLeaseId: String,
    val session: BackgroundRedundantSession,
)

internal data class BackgroundRedundantRecoveryTransport(
    val session: BackgroundRedundantSession,
    val configurations: Map<String, ByteArray>,
    val healthProbes: Map<String, BackgroundRedundantHealthProbe>,
    val virtualAddressV4: String,
)

internal data class BackgroundRedundantCandidate(
    val session: BackgroundRedundantSession,
    val candidateLeaseId: String,
    val candidateSlot: RedundantSlot,
    val connection: QuickConnectionArgs,
    val configuration: ByteArray,
    val healthProbe: BackgroundRedundantHealthProbe,
)

internal data class BackgroundRedundantHealthProbe(
    val kind: String,
    val targetIpv4: String,
    val queryName: String,
    val timeoutMs: Long,
)

internal object BackgroundConnectionClient {
    private val transport: BackgroundApiTransport = BackgroundHttpApiTransport()
    val operations = BackgroundOperationClient(transport)
    fun start(
        context: Context,
        credential: BackgroundCredential,
        template: QuickTunnelTemplate,
    ): BackgroundStartResult {
        val previousLeaseId = template.connection.leaseId
        return try {
            startWithOperation(
                credential,
                template,
                previousLeaseId.ifBlank { UUID.randomUUID().toString() },
                context,
            )
        } catch (error: BackgroundConnectionException) {
            if (!shouldRetryBackgroundStart(
                    previousLeaseId,
                    template.connection.allowAlternate,
                    error.code,
                )
            ) {
                throw error
            }
            startWithOperation(
                credential,
                template,
                UUID.randomUUID().toString(),
                context,
            )
        }
    }

    private fun startWithOperation(
        credential: BackgroundCredential,
        template: QuickTunnelTemplate,
        operationId: String,
        context: Context,
    ): BackgroundStartResult {
        val request = backgroundStartPayload(template, operationId)
        val payload = execute(credential, "background/connections/start", request)
        val connection = payload.getJSONObject("connection").toQuickConnection()
        connection.allowAlternate = template.connection.allowAlternate
        val options = payload.optJSONObject("split_tunnel")
            ?.toTunnelOptions(context, template.options)
            ?: template.options
        val configuration = payload.getString("configuration").toByteArray(StandardCharsets.UTF_8)
        if (configuration.isEmpty() || configuration.size > BACKGROUND_MAX_RESPONSE_BYTES) {
            configuration.fill(0)
            throw BackgroundConnectionException("invalid_background_configuration")
        }
        return BackgroundStartResult(configuration, connection, options)
    }

    fun stop(
        credential: BackgroundCredential,
        leaseId: String,
        operationId: String,
        failureCode: String? = null,
    ) = operations.stop(credential, leaseId, operationId, failureCode)

    fun reportRedundantRole(
        credential: BackgroundCredential,
        transaction: AndroidRedundantTransaction,
        reason: String,
        observedAt: String? = null,
        panel: BackgroundApiTransport = transport,
    ): RedundantRoleResponse = redundantRoleFromJson(panel.execute(
        credential, "POST",
        "background/connections/role",
        backgroundRedundantRolePayload(transaction, reason, observedAt),
    ))

    fun recoverRedundant(
        credential: BackgroundCredential,
        transaction: AndroidRedundantTransaction,
    ): BackgroundRedundantRecoveryTransport {
        val connection = QuickConnectionArgs().apply {
            leaseId = ""
            layer = transaction.template.layer
            ticConnectionMode = transaction.template.ticConnectionMode
            routeMode = transaction.template.routeMode
            egressMode = transaction.template.egressMode
            allowAlternate = transaction.template.allowAlternate
        }
        val payload = execute(
            credential,
            "background/connections/start",
            backgroundRedundantStartPayload(
                QuickTunnelTemplate(
                    options = transaction.template.options.toTunnelOptionsArgs(),
                    connection = connection,
                ),
                transaction,
            ),
        )
        return redundantRecoveryTransportFromJson(payload, transaction)
    }

    fun releaseRedundantStandby(
        credential: BackgroundCredential,
        transaction: AndroidRedundantTransaction,
        inactiveLeaseId: String?,
    ): BackgroundRedundantSession = redundantSessionFromJson(execute(
        credential,
        "background/connections/standby/release",
        backgroundRedundantStandbyReleasePayload(transaction, inactiveLeaseId),
    ).getJSONObject("session"))

    fun acquireRedundantStandby(
        credential: BackgroundCredential,
        transaction: AndroidRedundantTransaction,
        operationId: String,
        probes: List<BackgroundProbeResult> = emptyList(),
        replaceLeaseId: String? = null,
        panel: BackgroundApiTransport = transport,
    ): BackgroundRedundantCandidate = redundantCandidateFromJson(panel.execute(
        credential, "POST",
        "background/connections/standby/acquire",
        backgroundRedundantStandbyAcquirePayload(transaction, operationId, probes, replaceLeaseId),
    ))

    fun commitRedundantCandidate(
        credential: BackgroundCredential,
        transaction: AndroidRedundantTransaction,
        candidateLeaseId: String,
        panel: BackgroundApiTransport = transport,
    ): BackgroundRedundantSession = redundantSessionFromJson(panel.execute(
        credential, "POST",
        "background/connections/standby/commit",
        backgroundRedundantCandidateCommitPayload(transaction, candidateLeaseId),
    ).getJSONObject("session"))

    fun stopRedundant(
        credential: BackgroundCredential,
        transaction: AndroidRedundantTransaction,
        leaseId: String,
    ): JSONObject = execute(
        credential,
        "background/connections/stop",
        backgroundRedundantStopPayload(transaction, leaseId),
    )

    fun uploadDiagnostics(
        credential: BackgroundCredential,
        payload: JSONObject,
    ): JSONObject = execute(credential, "background/diagnostics", payload)

    fun capabilities(credential: BackgroundCredential): BackgroundCapabilitySnapshot =
        operations.capabilities(credential)

    fun syncBindingPreferences(
        credential: BackgroundCredential,
        template: AndroidIntentTemplate,
    ) {
        val response = execute(
            credential,
            "background/device/sync-binding",
            backgroundBindingPreferencesPayload(template),
        )
        validateBackgroundBindingSyncResponse(response)
    }

    fun serverCandidates(
        credential: BackgroundCredential,
        layer: String,
        egressMode: String,
    ): List<BackgroundServerCandidate> = operations.serverCandidates(
        credential,
        layer,
        egressMode,
    )

    fun reconcile(
        credential: BackgroundCredential,
        operationId: String,
        kind: String,
        contractVersion: Int,
        requestFingerprint: String,
        cancelIfAbsent: Boolean,
    ): BackgroundReconcileResult = operations.reconcile(
        credential,
        operationId,
        kind,
        contractVersion,
        requestFingerprint,
        cancelIfAbsent,
    )

    fun activateToken(
        credential: BackgroundCredential,
        pending: BackgroundPendingToken,
        installSecret: String,
    ): BackgroundActivationResult = operations.activateToken(
        credential,
        pending,
        installSecret,
    )

    fun finalizeLogout(
        credential: BackgroundCredential,
        deviceId: String,
        installGeneration: Long,
        operationId: String,
        installSecret: String,
    ): BackgroundLogoutFinalizeResult = operations.finalizeLogout(
        credential,
        deviceId,
        installGeneration,
        operationId,
        installSecret,
    )

    private fun execute(
        credential: BackgroundCredential,
        endpoint: String,
        payload: JSONObject,
    ): JSONObject = transport.execute(credential, "POST", endpoint, payload)
}

internal fun backgroundPanelErrorCode(
    endpoint: String,
    status: Int,
    panelCode: String?,
): String = when {
    endpoint == "background/auth/recover" && status == 404 ->
        "background_recovery_unsupported"
    endpoint == "background/capabilities" && status == 404 ->
        "recovery_contract_unsupported"
    !panelCode.isNullOrBlank() -> panelCode
    status in 500..599 -> "http_5xx"
    else -> "background_panel_error"
}

internal fun backgroundPanelException(
    endpoint: String,
    status: Int,
    panelCode: String?,
    retryAfterHeader: String?,
    logoutGenerationFloor: Any? = null,
): BackgroundConnectionException {
    val floor = if (endpoint == "background/auth/logout-finalize" &&
        status == 409 && panelCode == "operation_id_conflict"
    ) {
        when (logoutGenerationFloor) {
            is Int -> logoutGenerationFloor.toLong()
            is Long -> logoutGenerationFloor
            else -> null
        }?.takeIf { it in 1 until Int.MAX_VALUE.toLong() }
    } else null
    return BackgroundConnectionException(backgroundPanelErrorCode(endpoint, status, panelCode), retryAfterHeader, floor)
}

internal fun refreshBackgroundCapability(
    current: BackgroundCapabilitySnapshot?,
    nowUnix: Long,
    fetch: () -> BackgroundCapabilitySnapshot,
): BackgroundCapabilitySnapshot = try {
    fetch()
} catch (error: BackgroundConnectionException) {
    if (error.code != "recovery_contract_unsupported") throw error
    BackgroundCapabilitySnapshot(
        revision = current?.revision ?: 0,
        enabled = false,
        expiresAtUnix = nowUnix,
    )
}

internal fun backgroundRecoveryPayload(installSecret: String): JSONObject = JSONObject().apply {
    put("install_secret", installSecret)
}

internal fun backgroundBindingPreferencesPayload(
    template: AndroidIntentTemplate,
): JSONObject = JSONObject().apply {
    put("preferred_layer", template.layer)
    put("tic_connection_mode", template.ticConnectionMode)
    put("route_mode", template.routeMode)
    put("egress_mode", template.egressMode)
}

internal fun backgroundRedundantRolePayload(
    transaction: AndroidRedundantTransaction,
    reason: String,
    observedAt: String? = null,
): JSONObject = JSONObject().apply {
    put("session_id", transaction.sessionId)
    put("active_lease_id", requireNotNull(transaction.localActiveLeaseId))
    put("expected_role_generation", transaction.roleGeneration)
    put("expected_membership_generation", transaction.membershipGeneration)
    put("reason", reason)
    observedAt?.let { put("observed_at", it) }
}

internal fun backgroundRedundantStandbyReleasePayload(
    transaction: AndroidRedundantTransaction,
    inactiveLeaseId: String?,
): JSONObject = JSONObject().apply {
    put("session_id", transaction.sessionId)
    inactiveLeaseId?.let { put("inactive_lease_id", it) }
    put("expected_role_generation", transaction.roleGeneration)
    put("expected_membership_generation", transaction.membershipGeneration)
}

internal fun backgroundRedundantStandbyAcquirePayload(
    transaction: AndroidRedundantTransaction,
    operationId: String,
    probes: List<BackgroundProbeResult>,
    replaceLeaseId: String? = null,
): JSONObject {
    require(probes.size <= BACKGROUND_MAX_CANDIDATES)
    return JSONObject().apply {
        put("operation_id", operationId)
        put("session_id", transaction.sessionId)
        put("expected_role_generation", transaction.roleGeneration)
        put("expected_membership_generation", transaction.membershipGeneration)
        replaceLeaseId?.let { put("replace_lease_id", it) }
        put("probes", probesToJson(probes))
    }
}

internal fun backgroundRedundantCandidateCommitPayload(
    transaction: AndroidRedundantTransaction,
    candidateLeaseId: String,
): JSONObject = JSONObject().apply {
    put("session_id", transaction.sessionId)
    put("candidate_lease_id", candidateLeaseId)
    put("expected_active_lease_id", requireNotNull(transaction.localActiveLeaseId))
    put("expected_role_generation", transaction.roleGeneration)
    put("expected_membership_generation", transaction.membershipGeneration)
}

internal fun backgroundRedundantStopPayload(
    transaction: AndroidRedundantTransaction,
    leaseId: String,
): JSONObject = JSONObject().apply {
    if (transaction.retainActivePeerOnStop) put("retain_active_peer", true)
    if (transaction.backgroundCleanupOnStop) put("background_cleanup", true)
    put("operation_id", requireNotNull(transaction.stopOperationId))
    put("lease_id", leaseId)
    put("recovery_contract_version", 2)
    put("session_id", transaction.sessionId)
}

internal fun backgroundRedundantStopFingerprint(transaction: AndroidRedundantTransaction, leaseId: String): String {
    // Sorted compact JSON agrees with the server's immutable operation signature.
    val fields = sortedMapOf<String, Any>("kind" to "redundant_stop", "lease_id" to leaseId,
        "operation_id" to requireNotNull(transaction.stopOperationId), "session_id" to transaction.sessionId)
    if (transaction.backgroundCleanupOnStop) fields["background_cleanup"] = true
    if (transaction.retainActivePeerOnStop) fields["retain_active_peer"] = true
    val wire = fields.entries.joinToString(prefix = "{", postfix = "}", separator = ",") {
        JSONObject.quote(it.key) + ":" + if (it.value is String) JSONObject.quote(it.value as String) else it.value.toString()
    }
    return java.security.MessageDigest.getInstance("SHA-256").digest(wire.toByteArray(Charsets.UTF_8))
        .joinToString("") { "%02x".format(it.toInt() and 255) }
}

private fun probesToJson(probes: List<BackgroundProbeResult>) = JSONArray().apply {
    probes.forEach { probe -> put(JSONObject().apply {
        put("candidate_id", probe.candidateId)
        probe.latencyMillis?.let { put("latency_ms", it) }
        probe.failureCode?.let { put("failure_code", it) }
        put("measured_at", probe.measuredAt)
    }) }
}

internal fun redundantSessionFromJson(payload: JSONObject): BackgroundRedundantSession =
    BackgroundRedundantSession(
        sessionId = UUID.fromString(payload.getString("session_id")).toString(),
        state = payload.getString("state").also {
            require(it in setOf("allocating", "connected", "degraded", "stopping", "stopped", "failed"))
        },
        activeLeaseId = payload.optionalString("active_lease_id"),
        slotALeaseId = payload.optionalString("slot_a_lease_id"),
        slotBLeaseId = payload.optionalString("slot_b_lease_id"),
        standbyDesired = payload.getBoolean("standby_desired"),
        roleGeneration = payload.getLong("role_generation").also { require(it >= 0) },
        membershipGeneration = payload.getLong("membership_generation").also { require(it >= 0) },
        reason = payload.optionalString("reason"),
    )

internal fun redundantRoleFromJson(payload: JSONObject): RedundantRoleResponse = RedundantRoleResponse(
    action = payload.getString("action").also { require(it in setOf("accepted", "acknowledged", "rebase")) },
    localActiveLeaseId = payload.getString("local_active_lease_id"),
    session = redundantSessionFromJson(payload.getJSONObject("session")),
)

internal fun redundantHealthProbeFromJson(payload: JSONObject): BackgroundRedundantHealthProbe =
    validatedRedundantHealthProbe(
        kind = payload.getString("kind"),
        targetIpv4 = payload.getString("target_ipv4"),
        queryName = payload.getString("query_name"),
        timeoutMs = payload.getLong("timeout_ms"),
    )

internal fun redundantRecoveryTransportFromJson(
    payload: JSONObject,
    transaction: AndroidRedundantTransaction,
): BackgroundRedundantRecoveryTransport {
    val primaryConfiguration = payload.getString("configuration")
        .toByteArray(StandardCharsets.UTF_8)
    var standbyConfiguration: ByteArray? = null
    try {
        require(primaryConfiguration.isNotEmpty() &&
            primaryConfiguration.size <= BACKGROUND_MAX_RESPONSE_BYTES)
        val primaryLeaseId = payload.getJSONObject("connection").getString("lease_id")
        val redundancy = payload.getJSONObject("redundancy")
        val redundancyState = redundancy.getString("state").also {
            require(it in setOf("disabled", "degraded", "warming", "ready"))
        }
        require(redundancy.getString("session_id") == transaction.sessionId)
        val standbyDesired = redundancy.getBoolean("standby_desired")
        val standby = redundancy.optJSONObject("standby")
        val primaryProbe = payload.optJSONObject("health_probe")
            ?.let(::redundantHealthProbeFromJson)
        if (redundancyState == "disabled") {
            require(!standbyDesired)
            require(standby == null)
            require(primaryProbe == null)
        } else {
            require(primaryProbe != null)
        }
        require(standbyDesired || standby == null)
        val standbyLeaseId = standby?.getJSONObject("connection")?.getString("lease_id")
        standbyConfiguration = standby?.getString("configuration")
            ?.toByteArray(StandardCharsets.UTF_8)
        if (standbyConfiguration != null) {
            require(standbyConfiguration.isNotEmpty() &&
                standbyConfiguration.size <= BACKGROUND_MAX_RESPONSE_BYTES)
        }
        val returnedLeases = listOfNotNull(primaryLeaseId, standbyLeaseId).toSet()
        val allowedLeases = listOfNotNull(
            transaction.slotALeaseId,
            transaction.slotBLeaseId,
            transaction.candidateLeaseId,
        ).toSet()
        require(returnedLeases.isNotEmpty() && returnedLeases.all { it in allowedLeases })
        fun recoveredSlot(slot: RedundantSlot): String? {
            val current = when (slot) {
                RedundantSlot.A -> transaction.slotALeaseId
                RedundantSlot.B -> transaction.slotBLeaseId
            }
            val candidate = transaction.candidateLeaseId.takeIf { transaction.candidateSlot == slot }
            return candidate?.takeIf { it in returnedLeases }
                ?: current?.takeIf { it in returnedLeases }
        }
        val session = BackgroundRedundantSession(
            sessionId = transaction.sessionId,
            state = redundancyState,
            activeLeaseId = primaryLeaseId,
            slotALeaseId = recoveredSlot(RedundantSlot.A),
            slotBLeaseId = recoveredSlot(RedundantSlot.B),
            standbyDesired = standbyDesired,
            roleGeneration = redundancy.getLong("role_generation"),
            membershipGeneration = redundancy.getLong("membership_generation"),
            reason = redundancy.optionalString("reason"),
        )
        require(session.containsCurrentLease(primaryLeaseId))
        val configurations = linkedMapOf(primaryLeaseId to primaryConfiguration)
        val healthProbes = linkedMapOf<String, BackgroundRedundantHealthProbe>()
        primaryProbe?.let { healthProbes[primaryLeaseId] = it }
        if (standby != null && standbyLeaseId != null && standbyConfiguration != null) {
            configurations[standbyLeaseId] = standbyConfiguration
            healthProbes[standbyLeaseId] = redundantHealthProbeFromJson(
                standby.getJSONObject("health_probe"),
            )
        }
        return BackgroundRedundantRecoveryTransport(
            session,
            configurations,
            healthProbes,
            redundancy.getString("virtual_address_v4"),
        )
    } catch (error: Throwable) {
        primaryConfiguration.fill(0)
        standbyConfiguration?.fill(0)
        throw error
    }
}

internal fun redundantCandidateFromJson(payload: JSONObject): BackgroundRedundantCandidate {
    val configuration = payload.getString("configuration").toByteArray(StandardCharsets.UTF_8)
    try {
        require(configuration.isNotEmpty() && configuration.size <= BACKGROUND_MAX_RESPONSE_BYTES)
        return BackgroundRedundantCandidate(
            session = redundantSessionFromJson(payload.getJSONObject("session")),
            candidateLeaseId = payload.getString("candidate_lease_id"),
            candidateSlot = RedundantSlot.fromWireName(payload.getString("candidate_slot")),
            connection = payload.getJSONObject("connection").toQuickConnection(),
            configuration = configuration,
            healthProbe = redundantHealthProbeFromJson(payload.getJSONObject("health_probe")),
        )
    } catch (error: Throwable) {
        configuration.fill(0)
        throw error
    }
}

internal fun validateBackgroundBindingSyncResponse(response: JSONObject) {
    if (!response.optBoolean("ok", false) || response.has("configuration")) {
        throw BackgroundConnectionException("invalid_background_response")
    }
}

internal fun backgroundExactStartResult(
    payload: JSONObject,
    template: AndroidIntentTemplate,
    transaction: AndroidLeaseTransaction,
): BackgroundStartResult {
    if (transaction.replay.contractVersion == 2) {
        try {
            val selected = payload.getJSONObject("connection").toQuickConnection().also {
                it.allowAlternate = template.allowAlternate
                it.reserveEnabled = requireNotNull(template.reserveEnabled)
            }
            val view = payload.getJSONObject("redundancy")
            val primary = UUID.fromString(selected.leaseId).toString()
            require(primary == selected.leaseId)
            val standby = view.optJSONObject("standby")?.getJSONObject("connection")
                ?.getString("lease_id")?.also { require(UUID.fromString(it).toString() == it) }
            require(standby != primary)
            val address = view.getString("virtual_address_v4")
            require(address.endsWith("/32") && canonicalRedundantIpv4(address.removeSuffix("/32")))
            val redundant = AndroidRedundantTransaction(
                asyncStopSupported = if (view.has("async_stop_v1")) {
                    (view.get("async_stop_v1").also { require(it is Boolean) }) as Boolean
                } else false,
                warmStopSupported = view.optBoolean("warm_stop_v1", false),
                desiredActive = true,
                template = template,
                sessionId = view.getString("session_id").also {
                    require(UUID.fromString(it).toString() == it)
                },
                slotALeaseId = primary,
                slotBLeaseId = standby,
                localActiveLeaseId = primary,
                standbyDesired = view.getBoolean("standby_desired"),
                roleGeneration = view.getLong("role_generation").also { require(it >= 0) },
                membershipGeneration = view.getLong("membership_generation").also { require(it >= 0) },
                startOperationId = transaction.startOperationId,
                startRequestFingerprint = transaction.replay.requestFingerprint,
                startReserveEnabled = requireNotNull(template.reserveEnabled),
            )
            require(redundant.startReserveEnabled || !redundant.standbyDesired)
            // Reuse the same validation as recovery, including disabled sessions and probes.
            // Persist only ownership metadata; the first transport stays in memory
            // until the durable owner accepts it. Recovery still replays after death.
            val options = template.options.toTunnelOptionsArgs()
            val transport = redundantRecoveryTransportFromJson(payload, redundant)
            return BackgroundStartResult(
                byteArrayOf(), selected, options, redundant, transport, template.quickPlanRevision,
            )
        } catch (_: Throwable) {
            throw BackgroundConnectionException("invalid_background_response")
        }
    }
    val selected = payload.getJSONObject("connection").toQuickConnection().also {
        it.allowAlternate = template.allowAlternate
    }
    val configuration = payload.getString("configuration").toByteArray(StandardCharsets.UTF_8)
    if (configuration.isEmpty() || configuration.size > BACKGROUND_MAX_RESPONSE_BYTES) {
        configuration.fill(0)
        throw BackgroundConnectionException("invalid_background_configuration")
    }
    return BackgroundStartResult(configuration, selected, template.options.toTunnelOptionsArgs(),
        quickPlanRevision = template.quickPlanRevision)
}

internal fun backgroundExactStartPayload(
    template: AndroidIntentTemplate,
    transaction: AndroidLeaseTransaction,
    probes: List<BackgroundProbeResult>,
): JSONObject {
    if (requiresMeasuredCandidateSelection(template.layer, template.ticConnectionMode, template.allowAlternate) &&
        probes.isNotEmpty() && probes.size <= BACKGROUND_MAX_CANDIDATES &&
        probes.all { it.latencyMillis == null && it.failureCode in setOf("timeout", "network_error", "http_error") }
    ) {
        throw BackgroundConnectionException("server_probes_unavailable")
    }
    return backgroundStartPayload(
    QuickTunnelTemplate(template.options.toTunnelOptionsArgs(), QuickConnectionArgs().apply {
        leaseId = ""
        layer = template.layer
        ticConnectionMode = template.ticConnectionMode
        routeMode = template.routeMode
        egressMode = template.egressMode
        allowAlternate = template.allowAlternate
    }),
    transaction.startOperationId,
    probes,
    transaction.replay.contractVersion,
    transaction.replay.requestFingerprint,
    requiresMeasuredCandidateSelection(template.layer, template.ticConnectionMode, template.allowAlternate),
    redundancyContractVersion = if (transaction.replay.contractVersion == 2) 1 else null,
    reserveEnabled = if (transaction.replay.contractVersion == 2) {
        requireNotNull(template.reserveEnabled)
    } else null,
)
}

internal fun backgroundStartPayload(
    template: QuickTunnelTemplate,
    operationId: String,
    probes: List<BackgroundProbeResult> = emptyList(),
    contractVersion: Int? = null,
    requestFingerprint: String? = null,
    requireMeasuredSelection: Boolean = true,
    redundancyContractVersion: Int? = null,
    reserveEnabled: Boolean? = null,
): JSONObject {
    if (probes.size > BACKGROUND_MAX_CANDIDATES) {
        throw BackgroundConnectionException("invalid_background_response")
    }
    return JSONObject().apply {
        put("operation_id", operationId)
        put("layer", template.connection.layer)
        put("tic_connection_mode", template.connection.ticConnectionMode)
        put("route_mode", template.connection.routeMode)
        put("egress_mode", template.connection.egressMode)
        put("probes", JSONArray().apply {
            probes.forEach { probe ->
                put(JSONObject().apply {
                    put("candidate_id", probe.candidateId)
                    probe.latencyMillis?.let { put("latency_ms", it) }
                    probe.failureCode?.let { put("failure_code", it) }
                    put("measured_at", probe.measuredAt)
                })
            }
        })
        put("allow_alternate", template.connection.allowAlternate)
        if (contractVersion != null && requestFingerprint != null) {
            put("require_measured_selection", requireMeasuredSelection)
            put("recovery_contract_version", contractVersion)
            put("request_fingerprint", requestFingerprint)
        }
        if (redundancyContractVersion != null && reserveEnabled != null) {
            require(contractVersion == 2)
            require(redundancyContractVersion == 1)
            put("redundancy_contract_version", redundancyContractVersion)
            put("reserve_enabled", reserveEnabled)
        }
    }
}

internal fun backgroundRedundantStartPayload(
    template: QuickTunnelTemplate,
    transaction: AndroidRedundantTransaction,
    probes: List<BackgroundProbeResult> = emptyList(),
): JSONObject = backgroundStartPayload(
    template = template,
    operationId = transaction.startOperationId,
    probes = probes,
    contractVersion = 2,
    requestFingerprint = transaction.startRequestFingerprint,
    // UI v2 starts use measured selection independently of allowAlternate. Fresh
    // background templates retain their own predicate in the durable request signature.
    requireMeasuredSelection = if (transaction.template.reserveEnabled != null) {
        requiresMeasuredCandidateSelection(template.connection.layer,
            template.connection.ticConnectionMode, template.connection.allowAlternate)
    } else {
        template.connection.layer != "tic" || template.connection.ticConnectionMode == "dynamic"
    },
    redundancyContractVersion = 1,
    reserveEnabled = transaction.startReserveEnabled,
)

private fun JSONObject.toTunnelOptions(
    context: Context,
    fallback: TunnelOptionsArgs,
): TunnelOptionsArgs = backgroundTunnelOptions(
    this,
    InstalledApplications.query(context).mapTo(hashSetOf(), InstalledApplication::packageId),
    fallback,
) { domain ->
    InetAddress.getAllByName(domain)
        .filterIsInstance<Inet4Address>()
        .map { "${it.hostAddress}/32" }
}

internal fun backgroundTunnelOptions(
    payload: JSONObject,
    installed: Set<String>,
    fallback: TunnelOptionsArgs,
    resolveDomain: (String) -> List<String>,
): TunnelOptionsArgs {
    with(payload) {
        if (!optBoolean("enabled", false)) {
            return TunnelOptionsArgs().apply {
                dnsServers = ArrayList(fallback.dnsServers)
                dns46DotHostname = fallback.dns46DotHostname
                dns46DotEndpointIpv4s = ArrayList(fallback.dns46DotEndpointIpv4s)
                dns46DotExpiresAtUnix = fallback.dns46DotExpiresAtUnix
            }
        }

        val packageIndex = InstalledPackageIndex(installed)
        val mandatory = stringList("mandatory_excluded_packages")
            .mapNotNullTo(linkedSetOf(), packageIndex::resolve)
        val selected = stringList("selected_packages")
            .mapNotNullTo(linkedSetOf(), packageIndex::resolve)
        val mode = optString("mode", "exclude_selected")
        val excluded = if (mode == "exclude_selected") {
            (mandatory + selected).toCollection(arrayListOf())
        } else {
            arrayListOf()
        }
        val included = if (mode == "include_selected") {
            selected.filterTo(arrayListOf()) { it !in mandatory }
        } else {
            arrayListOf()
        }
        if (mode == "include_selected" && included.isEmpty()) {
            throw BackgroundConnectionException("empty_include_selection")
        }

        val routes = linkedSetOf<String>()
        routes.addAll(stringList("excluded_ipv4_cidrs"))
        var domainResolutionFailed = false
        val rules = optJSONArray("address_rules") ?: JSONArray()
        for (index in 0 until rules.length()) {
            val rule = rules.optJSONObject(index) ?: continue
            when (rule.optString("kind")) {
                "ipv4" -> routes.add("${rule.optString("value")}/32")
                "domain" -> {
                    val domain = rule.optString("value").trim()
                    val addresses = runCatching { resolveDomain(domain) }
                        .getOrNull()
                    if (addresses.isNullOrEmpty()) {
                        domainResolutionFailed = true
                    } else {
                        routes.addAll(addresses)
                    }
                }
            }
        }
        if (domainResolutionFailed) {
            routes.addAll(fallback.splitTunnelRoutes)
        }

        return TunnelOptionsArgs().apply {
            splitActive = true
            policyHash = optString("policy_hash").takeIf(String::isNotBlank)
            applicationMode = mode
            excludedPackages = excluded
            includedPackages = included
            splitTunnelRoutes = ArrayList(routes)
            excludeLocalNetworks = optBoolean("exclude_local_networks", true)
            dnsServers = ArrayList(fallback.dnsServers)
            dns46DotHostname = fallback.dns46DotHostname
            dns46DotEndpointIpv4s = ArrayList(fallback.dns46DotEndpointIpv4s)
            dns46DotExpiresAtUnix = fallback.dns46DotExpiresAtUnix
        }
    }
}

private class InstalledPackageIndex(installed: Set<String>) {
    private val exact = installed.associateByTo(hashMapOf()) { it }
    private val folded = hashMapOf<String, String?>()

    init {
        for (packageId in installed) {
            val key = packageId.lowercase(Locale.ROOT)
            if (folded.containsKey(key)) folded[key] = null
            else folded[key] = packageId
        }
    }

    fun resolve(packageId: String): String? =
        exact[packageId] ?: folded[packageId.lowercase(Locale.ROOT)]
}

private fun JSONObject.stringList(key: String): List<String> {
    val values = optJSONArray(key) ?: return emptyList()
    return (0 until values.length()).mapNotNull { index ->
        values.optString(index).trim().takeIf(String::isNotEmpty)
    }
}

internal fun shouldRetryBackgroundStart(
    previousLeaseId: String,
    allowAlternate: Boolean,
    errorCode: String,
): Boolean = previousLeaseId.isNotBlank() && (
    errorCode == "connection_no_longer_active" ||
        errorCode == "operation_id_conflict" ||
        (allowAlternate && errorCode in setOf(
            "saved_connection_unavailable",
            "saved_stray_unavailable",
        ))
    )

private fun JSONObject.toQuickConnection(): QuickConnectionArgs = QuickConnectionArgs().apply {
    leaseId = getString("lease_id")
    layer = getString("layer")
    ticConnectionMode = getString("tic_connection_mode")
    routeMode = getString("route_mode")
    egressMode = optString("egress_mode", "ipv4")
    allowAlternate = false
}
