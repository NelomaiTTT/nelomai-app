package ru.nelomai.tunnel

import java.util.UUID
import org.json.JSONObject
import org.json.JSONArray

internal const val ANDROID_RECOVERY_FORMAT = 3
internal const val MAX_ACCEPTED_STOP_CLEANUPS = 8
private const val ANDROID_RECOVERY_LEGACY_FORMAT = 1

internal interface EncryptedRecordBackend {
    fun read(): ByteArray?
    fun write(plaintext: ByteArray): Boolean
}

internal class EncryptedRecordCorruptException(
    cause: Throwable? = null,
) : RuntimeException("encrypted_record_corrupt", cause)

internal fun interface BootIdentityProvider {
    fun bootCount(): Long?
}

internal sealed class RecoveryStoreResult<out T> {
    data class Success<T>(val value: T) : RecoveryStoreResult<T>()
    data class Failure(val code: String) : RecoveryStoreResult<Nothing>()
}

internal data class AndroidIntentTemplate(
    val deviceId: String,
    val accountScope: String,
    val layer: String,
    val ticConnectionMode: String,
    val routeMode: String,
    val egressMode: String,
    val allowAlternate: Boolean,
    val syncBindingPreferences: Boolean = false,
    val options: AndroidTunnelOptions = AndroidTunnelOptions(),
    val reserveEnabled: Boolean? = null,
    // Local future-plan concurrency metadata; excluded from the panel fingerprint.
    val quickPlanRevision: String? = null,
)

internal data class AndroidTunnelOptions(
    val splitActive: Boolean = false,
    val policyHash: String? = null,
    val applicationMode: String? = null,
    val excludedPackages: List<String> = emptyList(),
    val includedPackages: List<String> = emptyList(),
    val splitTunnelRoutes: List<String> = emptyList(),
    val excludeLocalNetworks: Boolean = false,
    val dnsServers: List<String> = emptyList(),
    val dns46DotHostname: String? = null,
    val dns46DotEndpointIpv4s: List<String> = emptyList(),
    val dns46DotExpiresAtUnix: Long = 0,
) {
    fun toTunnelOptionsArgs() = TunnelOptionsArgs().also { args ->
        args.splitActive = splitActive
        args.policyHash = policyHash
        args.applicationMode = applicationMode
        args.excludedPackages = ArrayList(excludedPackages)
        args.includedPackages = ArrayList(includedPackages)
        args.splitTunnelRoutes = ArrayList(splitTunnelRoutes)
        args.excludeLocalNetworks = excludeLocalNetworks
        args.dnsServers = ArrayList(dnsServers)
        args.dns46DotHostname = dns46DotHostname
        args.dns46DotEndpointIpv4s = ArrayList(dns46DotEndpointIpv4s)
        args.dns46DotExpiresAtUnix = dns46DotExpiresAtUnix
    }
}

internal fun normalizeAndroidTunnelOptions(
    androidApiLevel: Int,
    args: TunnelOptionsArgs,
): AndroidTunnelOptions {
    args.policyHash?.let(AndroidRecoveryEnvelopeCodec::validateSafeValue)
    require(args.applicationMode in setOf(null, "exclude_selected", "include_selected"))
    val effective = AndroidSplitTunnel.resolveOptions(androidApiLevel, args)
    return AndroidTunnelOptions(
        splitActive = effective.splitSupported,
        policyHash = args.policyHash,
        applicationMode = args.applicationMode,
        excludedPackages = effective.excludedPackages,
        includedPackages = effective.includedPackages,
        splitTunnelRoutes = effective.excludedRoutes.map { it.canonical },
        excludeLocalNetworks = effective.excludeLocalNetworks,
        dnsServers = effective.dnsServers.mapNotNull { it.hostAddress },
        dns46DotHostname = args.dns46DotHostname,
        dns46DotEndpointIpv4s = args.dns46DotEndpointIpv4s.toList(),
        dns46DotExpiresAtUnix = args.dns46DotExpiresAtUnix,
    )
}

internal data class AndroidRetryState(
    val attempt: Int = 0,
    val nextRetryAtUnix: Long? = null,
    val scheduledDelaySeconds: Long? = null,
    val lastErrorCode: String? = null,
    val slowRecoveryNotified: Boolean = false,
    val serviceRecoveryUsed: Boolean = false,
    val profileRetryUsed: Boolean = false,
    val reconcileOnceUsed: Boolean = false,
    val terminalDiagnosticPending: Boolean = false,
    val pendingAction: String? = null,
    val redundantTotalLossSourceStartOperationId: String? = null,
)

internal data class AndroidConnectionIntent(
    val generation: Long,
    val diagnosticsEpisodeId: Long = generation,
    val bootCount: Long,
    val desiredActive: Boolean,
    val armedHistory: Boolean = false,
    val template: AndroidIntentTemplate?,
    val retry: AndroidRetryState,
) {
    companion object {
        fun empty(bootCount: Long) = AndroidConnectionIntent(
            generation = 0,
            bootCount = bootCount,
            desiredActive = false,
            armedHistory = false,
            template = null,
            retry = AndroidRetryState(),
        )
    }
}

internal enum class LeasePhase(val wireName: String) {
    START_PENDING("start_pending"),
    LEASE_ACQUIRED("lease_acquired"),
    ACTIVE_CHECKPOINT("active_checkpoint"),
    CLEANUP_PENDING("cleanup_pending"),
    STALE_CLEANUP("stale_cleanup"),
    ;

    companion object {
        fun fromWireName(value: String): LeasePhase = values().firstOrNull {
            it.wireName == value
        } ?: throw IllegalArgumentException("invalid_lease_phase")
    }
}

internal data class AndroidStartReplay(
    val startOperationId: String,
    val contractVersion: Int,
    val requestFingerprint: String,
)

internal data class AndroidLeaseTransaction(
    val generation: Long,
    val bootCount: Long,
    val phase: LeasePhase,
    val leaseId: String?,
    val stopOperationId: String?,
    val replay: AndroidStartReplay,
    val localStopPending: Boolean = false,
    val cleanupFailureCode: String? = null,
) {
    val startOperationId: String
        get() = replay.startOperationId
}

internal enum class RedundantSlot(val wireName: String) {
    A("A"),
    B("B"),
    ;

    companion object {
        fun fromWireName(value: String): RedundantSlot = values().firstOrNull {
            it.wireName == value
        } ?: throw IllegalArgumentException("invalid_redundant_slot")
    }
}

internal enum class RedundantStopState(val wireName: String) {
    NONE("none"),
    PENDING("pending"),
    ACKNOWLEDGED("acknowledged"),
    ;

    companion object {
        fun fromWireName(value: String): RedundantStopState = values().firstOrNull {
            it.wireName == value
        } ?: throw IllegalArgumentException("invalid_redundant_stop_state")
    }
}

internal data class AndroidRedundantRetryState(
    val attempt: Int = 0,
    val nextRetryAtUnix: Long? = null,
    val lastErrorCode: String? = null,
    val sessionStalledRecorded: Boolean = false,
    val stopState: RedundantStopState = RedundantStopState.NONE,
    val roleObservationPending: Boolean = false,
    val pendingRoleLeaseId: String? = null,
    val pendingRoleReason: String? = null,
    val acquirePending: Boolean = false,
    val acquireOperationId: String? = null,
    val acquireReplaceLeaseId: String? = null,
    val standbyReleasePending: Boolean = false,
    val pendingNativeSourceLeaseId: String? = null,
    val pendingNativeActiveLeaseId: String? = null,
    val pendingNativeActiveSlot: RedundantSlot? = null,
    val pendingNativeMembershipGeneration: Long? = null,
    val pendingNativeSwitchReason: String? = null,
    val pendingNativeSwitchAttempt: Int = 0,
    val pendingNativeRequiresProbe: Boolean = false,
    val totalLossRestartReplay: AndroidStartReplay? = null,
    val totalLossIntentGeneration: Long? = null,
    val totalLossSourceStartOperationId: String? = null,
)

internal fun AndroidRedundantRetryState.clearPendingNativeSwitch(): AndroidRedundantRetryState = copy(
    pendingNativeSourceLeaseId = null,
    pendingNativeActiveLeaseId = null,
    pendingNativeActiveSlot = null,
    pendingNativeMembershipGeneration = null,
    pendingNativeSwitchReason = null,
    pendingNativeSwitchAttempt = 0,
    pendingNativeRequiresProbe = false,
)

/** Safe recovery-v2 control state. Configurations and private keys remain ephemeral. */
internal data class AndroidRedundantTransaction(
    val desiredActive: Boolean,
    val template: AndroidIntentTemplate,
    val sessionId: String,
    val slotALeaseId: String?,
    val slotBLeaseId: String?,
    val localActiveLeaseId: String?,
    val standbyDesired: Boolean,
    val roleGeneration: Long,
    val membershipGeneration: Long,
    val startOperationId: String,
    val startRequestFingerprint: String,
    val startReserveEnabled: Boolean = true,
    val stopOperationId: String? = null,
    val candidateLeaseId: String? = null,
    val candidateSlot: RedundantSlot? = null,
    val retry: AndroidRedundantRetryState = AndroidRedundantRetryState(),
    val asyncStopSupported: Boolean = false,
    val backgroundCleanupOnStop: Boolean = false,
    val warmStopSupported: Boolean = false,
    val retainActivePeerOnStop: Boolean = false,
) {
    fun containsCurrentLease(leaseId: String?): Boolean = leaseId != null &&
        leaseId in setOf(slotALeaseId, slotBLeaseId)
}

internal data class StopAcceptance(
    val operationId: String,
    val sessionId: String,
    val leaseId: String,
    val cleanupPending: Boolean,
)

internal data class AcceptedStopCleanup(
    val operationId: String,
    val sessionId: String,
    val leaseId: String,
    val startOperationId: String,
    val intentGeneration: Long,
    val accountScope: String,
    val requestFingerprint: String,
    val acceptedAtUnix: Long,
    val credential: BackgroundCredential,
)

internal data class AndroidPendingQuickStart(
    val requestedAtMillis: Long,
    val runtime: String,
    val capabilityRetryAtElapsedMillis: Long? = null,
    val requestedAtElapsedMillis: Long? = null,
    val dispatchDeadlineElapsedMillis: Long? = null,
) {
    fun isSameTap(other: AndroidPendingQuickStart?): Boolean =
        other != null && other.requestedAtMillis == requestedAtMillis && other.runtime == runtime

    // The first capability check carries an in-memory deadline. Only a scheduled
    // retry needs to persist it so that a recreated process cannot extend it.
    fun matchesJournalEntry(pending: AndroidPendingQuickStart?): Boolean =
        this == pending || (pending?.dispatchDeadlineElapsedMillis == null &&
            copy(dispatchDeadlineElapsedMillis = null) == pending)

    fun dispatchExpired(elapsedMillis: Long): Boolean =
        dispatchDeadlineElapsedMillis?.let { elapsedMillis >= it } == true

    fun stopHistoryClockRewound(nowMillis: Long, nowElapsedMillis: Long): Boolean {
        val wallAge = nowMillis - requestedAtMillis
        // Wall samples enclose the elapsed samples. Allow the millisecond rounding
        // error, then fail closed if exit history can no longer order a later Stop.
        return wallAge < 0L || requestedAtElapsedMillis?.let { nowElapsedMillis - it > wallAge + 1L } == true
    }

    companion object {
        // A claimed retry must not be sent again by a recreated service.
        const val CAPABILITY_RETRY_CLAIMED = 0L
    }
}

internal data class AndroidRecoveryEnvelope(
    val formatVersion: Int,
    val intent: AndroidConnectionIntent,
    val leaseTransaction: AndroidLeaseTransaction?,
    val redundantTransaction: AndroidRedundantTransaction? = null,
    val acceptedStops: List<AcceptedStopCleanup> = emptyList(),
    val pendingQuickStart: AndroidPendingQuickStart? = null,
    val lastCompletedStartOperationId: String? = null,
    val systemStoppedFromGeneration: Long? = null,
    val armedAtMillis: Long? = null,
) {
    // Direct Hot Standby sessions may share a generation. Keep their identity
    // across cleanup so an Off-tile tap can arrive after the slot is empty.
    val quickStartScopeOperationId: String?
        get() = redundantTransaction?.startOperationId ?: leaseTransaction?.startOperationId ?: lastCompletedStartOperationId

    companion object {
        fun empty(bootCount: Long) = AndroidRecoveryEnvelope(
            formatVersion = ANDROID_RECOVERY_FORMAT,
            intent = AndroidConnectionIntent.empty(bootCount),
            leaseTransaction = null,
            redundantTransaction = null,
        )
    }
}

internal object AndroidRecoveryEnvelopeCodec {
    fun encode(envelope: AndroidRecoveryEnvelope): ByteArray {
        validateEnvelope(envelope)
        val intent = JSONObject().apply {
            put("generation", envelope.intent.generation)
            put("diagnosticsEpisodeId", envelope.intent.diagnosticsEpisodeId)
            put("bootCount", envelope.intent.bootCount)
            put("desiredActive", envelope.intent.desiredActive)
            put("armedHistory", envelope.intent.armedHistory)
            put("retry", retryToJson(envelope.intent.retry))
            envelope.intent.template?.let { put("template", templateToJson(it)) }
        }
        val payload = JSONObject().apply {
            put("formatVersion", envelope.formatVersion)
            put("intent", intent)
            envelope.lastCompletedStartOperationId?.let { put("lastCompletedStartOperationId", it) }
            envelope.armedAtMillis?.let { put("armedAtMillis", it) }
            envelope.systemStoppedFromGeneration?.let { put("systemStoppedFromGeneration", it) }
            envelope.pendingQuickStart?.let { start ->
                put("pendingQuickStart", JSONObject().apply {
                    put("requestedAtMillis", start.requestedAtMillis)
                    put("runtime", start.runtime)
                    start.capabilityRetryAtElapsedMillis?.let { put("capabilityRetryAtElapsedMillis", it) }
                    start.requestedAtElapsedMillis?.let { put("requestedAtElapsedMillis", it) }
                    start.dispatchDeadlineElapsedMillis?.let { put("dispatchDeadlineElapsedMillis", it) }
                })
            }
            envelope.leaseTransaction?.let { put("leaseTransaction", leaseToJson(it)) }
            envelope.redundantTransaction?.let { put("redundantTransaction", redundantToJson(it)) }
            if (envelope.acceptedStops.isNotEmpty()) put("acceptedStops", JSONArray().apply {
                envelope.acceptedStops.forEach { add -> put(acceptedToJson(add)) }
            })
        }
        return payload.toString().toByteArray(Charsets.UTF_8)
    }

    fun decode(plaintext: ByteArray): AndroidRecoveryEnvelope {
        val payload = JSONObject(plaintext.toString(Charsets.UTF_8))
        val formatVersion = payload.getInt("formatVersion")
        require(formatVersion in setOf(ANDROID_RECOVERY_LEGACY_FORMAT, 2, ANDROID_RECOVERY_FORMAT)) {
            "unsupported_recovery_format"
        }
        val intentPayload = payload.getJSONObject("intent")
        val generation = intentPayload.getLong("generation").also { require(it >= 0) }
        val intent = AndroidConnectionIntent(
            generation = generation,
            diagnosticsEpisodeId = intentPayload.optLong("diagnosticsEpisodeId", generation)
                .also { require(it >= 0) },
            bootCount = intentPayload.getLong("bootCount").also { require(it >= 0) },
            desiredActive = intentPayload.getBoolean("desiredActive"),
            armedHistory = intentPayload.optBoolean("armedHistory", false),
            template = intentPayload.optionalObject("template")?.let(::templateFromJson),
            retry = retryFromJson(intentPayload.getJSONObject("retry")),
        )
        val transaction = payload.optionalObject("leaseTransaction")?.let(::leaseFromJson)
        val redundantTransaction = payload.optionalObject("redundantTransaction")?.let(::redundantFromJson)
        val migratedIntent = if (formatVersion == ANDROID_RECOVERY_LEGACY_FORMAT &&
            (transaction?.phase == LeasePhase.ACTIVE_CHECKPOINT ||
                intent.retry.pendingAction == "terminal_after_cleanup")
        ) {
            intent.copy(armedHistory = true)
        } else {
            intent
        }
        return AndroidRecoveryEnvelope(
            formatVersion = ANDROID_RECOVERY_FORMAT,
            intent = migratedIntent,
            leaseTransaction = transaction,
            redundantTransaction = redundantTransaction,
            lastCompletedStartOperationId = payload.optionalString("lastCompletedStartOperationId"),
            armedAtMillis = payload.optionalLong("armedAtMillis"),
            systemStoppedFromGeneration = payload.optionalLong("systemStoppedFromGeneration"),
            pendingQuickStart = payload.optionalObject("pendingQuickStart")?.let {
                AndroidPendingQuickStart(
                    it.getLong("requestedAtMillis"),
                    it.getString("runtime"),
                    it.optionalLong("capabilityRetryAtElapsedMillis"),
                    it.optionalLong("requestedAtElapsedMillis"),
                    it.optionalLong("dispatchDeadlineElapsedMillis"),
                )
            },
            acceptedStops = payload.optJSONArray("acceptedStops")?.let { entries ->
                require(entries.length() <= 8) { "accepted_stop_capacity_exceeded" }
                (0 until entries.length()).map { acceptedFromJson(entries.getJSONObject(it)) }
            } ?: emptyList(),
        ).also(::validateEnvelope)
    }

    private fun templateToJson(template: AndroidIntentTemplate) = JSONObject().apply {
        put("deviceId", template.deviceId)
        put("accountScope", template.accountScope)
        put("layer", template.layer)
        put("ticConnectionMode", template.ticConnectionMode)
        put("routeMode", template.routeMode)
        put("egressMode", template.egressMode)
        put("allowAlternate", template.allowAlternate)
        put("syncBindingPreferences", template.syncBindingPreferences)
        template.reserveEnabled?.let { put("reserveEnabled", it) }
        template.quickPlanRevision?.let { put("quickPlanRevision", it) }
        put("options", optionsToJson(template.options))
    }

    private fun templateFromJson(payload: JSONObject) = AndroidIntentTemplate(
        deviceId = UUID.fromString(payload.getString("deviceId")).toString(),
        accountScope = payload.getString("accountScope").also { requireSafeValue(it) },
        layer = payload.getString("layer").also { require(it in setOf("tic", "stray")) },
        ticConnectionMode = payload.getString("ticConnectionMode").also {
            require(it in setOf("personal", "dynamic"))
        },
        routeMode = payload.getString("routeMode").also {
            require(it in setOf("standalone", "via_tak"))
        },
        egressMode = payload.getString("egressMode").also {
            require(it in setOf("ipv4", "prefer_ipv6"))
        },
        allowAlternate = payload.getBoolean("allowAlternate"),
        syncBindingPreferences = payload.optBoolean("syncBindingPreferences", false),
        reserveEnabled = if (payload.has("reserveEnabled") && !payload.isNull("reserveEnabled")) {
            payload.getBoolean("reserveEnabled")
        } else null,
        options = payload.optionalObject("options")?.let(::optionsFromJson) ?: AndroidTunnelOptions(),
        quickPlanRevision = payload.optString("quickPlanRevision").takeIf(String::isNotEmpty)
            ?.also { requireSafeValue(it) },
    )

    private fun optionsToJson(options: AndroidTunnelOptions) = JSONObject().apply {
        put("splitActive", options.splitActive)
        options.policyHash?.let { put("policyHash", it) }
        options.applicationMode?.let { put("applicationMode", it) }
        put("excludedPackages", org.json.JSONArray(options.excludedPackages))
        put("includedPackages", org.json.JSONArray(options.includedPackages))
        put("splitTunnelRoutes", org.json.JSONArray(options.splitTunnelRoutes))
        put("excludeLocalNetworks", options.excludeLocalNetworks)
        put("dnsServers", org.json.JSONArray(options.dnsServers))
        options.dns46DotHostname?.let { put("dns46DotHostname", it) }
        if (options.dns46DotEndpointIpv4s.isNotEmpty()) put("dns46DotEndpointIpv4s", org.json.JSONArray(options.dns46DotEndpointIpv4s))
        if (options.dns46DotExpiresAtUnix > 0) put("dns46DotExpiresAtUnix", options.dns46DotExpiresAtUnix)
    }

    private fun optionsFromJson(payload: JSONObject) = AndroidTunnelOptions(
        splitActive = payload.optBoolean("splitActive", false),
        policyHash = payload.optionalString("policyHash"),
        applicationMode = payload.optionalString("applicationMode"),
        excludedPackages = payload.stringList("excludedPackages"),
        includedPackages = payload.stringList("includedPackages"),
        splitTunnelRoutes = payload.stringList("splitTunnelRoutes"),
        excludeLocalNetworks = payload.optBoolean("excludeLocalNetworks", false),
        dnsServers = payload.stringList("dnsServers"),
        dns46DotHostname = payload.optionalString("dns46DotHostname"),
        dns46DotEndpointIpv4s = payload.stringList("dns46DotEndpointIpv4s"),
        dns46DotExpiresAtUnix = payload.optLong("dns46DotExpiresAtUnix", 0),
    )

    private fun retryToJson(retry: AndroidRetryState) = JSONObject().apply {
        put("attempt", retry.attempt)
        retry.nextRetryAtUnix?.let { put("nextRetryAtUnix", it) }
        retry.scheduledDelaySeconds?.let { put("scheduledDelaySeconds", it) }
        retry.lastErrorCode?.let { put("lastErrorCode", it) }
        put("slowRecoveryNotified", retry.slowRecoveryNotified)
        put("serviceRecoveryUsed", retry.serviceRecoveryUsed)
        put("profileRetryUsed", retry.profileRetryUsed)
        put("reconcileOnceUsed", retry.reconcileOnceUsed)
        put("terminalDiagnosticPending", retry.terminalDiagnosticPending)
        retry.pendingAction?.let { put("pendingAction", it) }
        retry.redundantTotalLossSourceStartOperationId?.let {
            put("redundantTotalLossSourceStartOperationId", it)
        }
    }

    private fun retryFromJson(payload: JSONObject) = AndroidRetryState(
        attempt = payload.getInt("attempt").also { require(it >= 0) },
        nextRetryAtUnix = payload.optionalLong("nextRetryAtUnix"),
        scheduledDelaySeconds = payload.optionalLong("scheduledDelaySeconds"),
        lastErrorCode = payload.optionalString("lastErrorCode")?.also(::requireSafeValue),
        slowRecoveryNotified = payload.getBoolean("slowRecoveryNotified"),
        serviceRecoveryUsed = payload.optBoolean("serviceRecoveryUsed", false),
        profileRetryUsed = payload.optBoolean("profileRetryUsed", false),
        reconcileOnceUsed = payload.optBoolean("reconcileOnceUsed", false),
        terminalDiagnosticPending = payload.optBoolean("terminalDiagnosticPending", false),
        pendingAction = payload.optionalString("pendingAction")?.also {
            require(it in setOf(
                "reconcile",
                "local_restart",
                "validate_capability",
                "legacy_runtime_stop",
                "new_operation_after_cleanup",
                "terminal_after_cleanup",
                "initial_terminal_report_pending",
                "initial_terminal_after_cleanup",
                "redundant_total_loss_restart",
            ))
        },
        redundantTotalLossSourceStartOperationId = payload.optionalString(
            "redundantTotalLossSourceStartOperationId",
        )?.also(::requireSafeValue),
    )

    private fun leaseToJson(transaction: AndroidLeaseTransaction) = JSONObject().apply {
        put("generation", transaction.generation)
        put("bootCount", transaction.bootCount)
        put("phase", transaction.phase.wireName)
        transaction.leaseId?.let { put("leaseId", it) }
        transaction.stopOperationId?.let { put("stopOperationId", it) }
        put("localStopPending", transaction.localStopPending)
        transaction.cleanupFailureCode?.let { put("cleanupFailureCode", it) }
        put("replay", JSONObject().apply {
            put("startOperationId", transaction.replay.startOperationId)
            put("contractVersion", transaction.replay.contractVersion)
            put("requestFingerprint", transaction.replay.requestFingerprint)
        })
    }

    private fun leaseFromJson(payload: JSONObject): AndroidLeaseTransaction {
        val replay = payload.getJSONObject("replay")
        return AndroidLeaseTransaction(
            generation = payload.getLong("generation").also { require(it > 0) },
            bootCount = payload.getLong("bootCount").also { require(it >= 0) },
            phase = LeasePhase.fromWireName(payload.getString("phase")),
            leaseId = payload.optionalString("leaseId")?.also(::requireSafeValue),
            stopOperationId = payload.optionalString("stopOperationId")?.also(::requireSafeValue),
            localStopPending = payload.optBoolean("localStopPending", false),
            cleanupFailureCode = payload.optionalString("cleanupFailureCode")?.also {
                require(it == "tunnel_data_plane_stalled")
            },
            replay = AndroidStartReplay(
                startOperationId = replay.getString("startOperationId").also(::requireSafeValue),
                contractVersion = replay.getInt("contractVersion").also { require(it > 0) },
                requestFingerprint = replay.getString("requestFingerprint").also(::requireSafeValue),
            ),
        )
    }

    private fun redundantToJson(transaction: AndroidRedundantTransaction) = JSONObject().apply {
        put("asyncStopSupported", transaction.asyncStopSupported)
        put("backgroundCleanupOnStop", transaction.backgroundCleanupOnStop)
        put("warmStopSupported", transaction.warmStopSupported)
        put("retainActivePeerOnStop", transaction.retainActivePeerOnStop)
        put("desiredActive", transaction.desiredActive)
        put("template", templateToJson(transaction.template))
        put("sessionId", transaction.sessionId)
        transaction.slotALeaseId?.let { put("slotALeaseId", it) }
        transaction.slotBLeaseId?.let { put("slotBLeaseId", it) }
        transaction.localActiveLeaseId?.let { put("localActiveLeaseId", it) }
        put("standbyDesired", transaction.standbyDesired)
        put("roleGeneration", transaction.roleGeneration)
        put("membershipGeneration", transaction.membershipGeneration)
        put("startOperationId", transaction.startOperationId)
        put("startRequestFingerprint", transaction.startRequestFingerprint)
        put("startReserveEnabled", transaction.startReserveEnabled)
        transaction.stopOperationId?.let { put("stopOperationId", it) }
        transaction.candidateLeaseId?.let { put("candidateLeaseId", it) }
        transaction.candidateSlot?.let { put("candidateSlot", it.wireName) }
        put("retry", JSONObject().apply {
            put("attempt", transaction.retry.attempt)
            transaction.retry.nextRetryAtUnix?.let { put("nextRetryAtUnix", it) }
            transaction.retry.lastErrorCode?.let { put("lastErrorCode", it) }
            put("sessionStalledRecorded", transaction.retry.sessionStalledRecorded)
            put("stopState", transaction.retry.stopState.wireName)
            put("roleObservationPending", transaction.retry.roleObservationPending)
            transaction.retry.pendingRoleLeaseId?.let { put("pendingRoleLeaseId", it) }
            transaction.retry.pendingRoleReason?.let { put("pendingRoleReason", it) }
            put("acquirePending", transaction.retry.acquirePending)
            put("standbyReleasePending", transaction.retry.standbyReleasePending)
            transaction.retry.acquireOperationId?.let { put("acquireOperationId", it) }
            if (transaction.retry.acquirePending) {
                put("acquireReplaceLeaseId", transaction.retry.acquireReplaceLeaseId ?: JSONObject.NULL)
            } else {
                transaction.retry.acquireReplaceLeaseId?.let { put("acquireReplaceLeaseId", it) }
            }
            transaction.retry.pendingNativeSourceLeaseId?.let {
                put("pendingNativeSourceLeaseId", it)
            }
            transaction.retry.pendingNativeActiveLeaseId?.let {
                put("pendingNativeActiveLeaseId", it)
            }
            transaction.retry.pendingNativeActiveSlot?.let {
                put("pendingNativeActiveSlot", it.wireName)
            }
            transaction.retry.pendingNativeMembershipGeneration?.let {
                put("pendingNativeMembershipGeneration", it)
            }
            transaction.retry.pendingNativeSwitchReason?.let {
                put("pendingNativeSwitchReason", it)
            }
            put("pendingNativeSwitchAttempt", transaction.retry.pendingNativeSwitchAttempt)
            if (transaction.retry.pendingNativeRequiresProbe) put("pendingNativeRequiresProbe", true)
            transaction.retry.totalLossRestartReplay?.let { replay ->
                put("totalLossRestartReplay", JSONObject().apply {
                    put("startOperationId", replay.startOperationId)
                    put("contractVersion", replay.contractVersion)
                    put("requestFingerprint", replay.requestFingerprint)
                })
            }
            transaction.retry.totalLossIntentGeneration?.let {
                put("totalLossIntentGeneration", it)
            }
            transaction.retry.totalLossSourceStartOperationId?.let {
                put("totalLossSourceStartOperationId", it)
            }
        })
    }

    private fun redundantFromJson(payload: JSONObject): AndroidRedundantTransaction {
        val retry = payload.getJSONObject("retry")
        val totalLossRestartReplay = retry.optJSONObject("totalLossRestartReplay")?.let {
            AndroidStartReplay(
                startOperationId = it.getString("startOperationId"),
                contractVersion = it.getInt("contractVersion"),
                requestFingerprint = it.getString("requestFingerprint"),
            )
        }
        return AndroidRedundantTransaction(
            asyncStopSupported = payload.optBoolean("asyncStopSupported", false),
            backgroundCleanupOnStop = payload.optBoolean("backgroundCleanupOnStop", false),
            warmStopSupported = payload.optBoolean("warmStopSupported", false),
            retainActivePeerOnStop = payload.optBoolean("retainActivePeerOnStop", false),
            desiredActive = payload.getBoolean("desiredActive"),
            template = templateFromJson(payload.getJSONObject("template")),
            sessionId = UUID.fromString(payload.getString("sessionId")).toString(),
            slotALeaseId = payload.optionalString("slotALeaseId"),
            slotBLeaseId = payload.optionalString("slotBLeaseId"),
            localActiveLeaseId = payload.optionalString("localActiveLeaseId"),
            standbyDesired = payload.getBoolean("standbyDesired"),
            roleGeneration = payload.getLong("roleGeneration"),
            membershipGeneration = payload.getLong("membershipGeneration"),
            startOperationId = payload.getString("startOperationId"),
            startRequestFingerprint = payload.getString("startRequestFingerprint"),
            startReserveEnabled = payload.optBoolean("startReserveEnabled", true),
            stopOperationId = payload.optionalString("stopOperationId"),
            candidateLeaseId = payload.optionalString("candidateLeaseId"),
            candidateSlot = payload.optionalString("candidateSlot")?.let(RedundantSlot::fromWireName),
            retry = AndroidRedundantRetryState(
                attempt = retry.getInt("attempt"),
                nextRetryAtUnix = retry.optionalLong("nextRetryAtUnix"),
                lastErrorCode = retry.optionalString("lastErrorCode"),
                // Older builds wrote this marker before the service callback and
                // wrote the replay without updating it. Replay presence is the
                // only durable acknowledgement; normalize both legacy shapes.
                sessionStalledRecorded = totalLossRestartReplay != null,
                stopState = retry.optionalString("stopState")?.let(RedundantStopState::fromWireName)
                    ?: if (retry.optBoolean("stopQueued", false)) RedundantStopState.PENDING
                    else RedundantStopState.NONE,
                roleObservationPending = retry.optBoolean("roleObservationPending", false),
                pendingRoleLeaseId = retry.optionalString("pendingRoleLeaseId"),
                pendingRoleReason = retry.optionalString("pendingRoleReason"),
                acquirePending = retry.optBoolean("acquirePending", false),
                acquireOperationId = retry.optionalString("acquireOperationId"),
                acquireReplaceLeaseId = retry.optionalString("acquireReplaceLeaseId"),
                // Legacy disabled checkpoints did not distinguish pending release from its ACK.
                // Replay once when upgrading; new checkpoints persist the distinction.
                standbyReleasePending = retry.optBoolean(
                    "standbyReleasePending", !payload.getBoolean("standbyDesired"),
                ),
                pendingNativeSourceLeaseId = retry.optionalString("pendingNativeSourceLeaseId"),
                pendingNativeActiveLeaseId = retry.optionalString("pendingNativeActiveLeaseId"),
                pendingNativeActiveSlot = retry.optionalString("pendingNativeActiveSlot")
                    ?.let(RedundantSlot::fromWireName),
                pendingNativeMembershipGeneration = retry.optionalLong(
                    "pendingNativeMembershipGeneration",
                ),
                pendingNativeSwitchReason = retry.optionalString("pendingNativeSwitchReason"),
                pendingNativeSwitchAttempt = retry.optInt("pendingNativeSwitchAttempt", 0),
                pendingNativeRequiresProbe = retry.optBoolean("pendingNativeRequiresProbe", false),
                totalLossRestartReplay = totalLossRestartReplay,
                totalLossIntentGeneration = retry.optionalLong("totalLossIntentGeneration"),
                totalLossSourceStartOperationId = retry.optionalString(
                    "totalLossSourceStartOperationId",
                ),
            ),
        )
    }

    fun validateSafeValue(value: String) {
        require(value.isNotBlank() && value.length <= 512 && !value.contains('\u0000'))
    }

    private fun acceptedToJson(value: AcceptedStopCleanup) = JSONObject().apply {
        put("operationId", value.operationId); put("sessionId", value.sessionId)
        put("leaseId", value.leaseId); put("startOperationId", value.startOperationId)
        put("intentGeneration", value.intentGeneration); put("accountScope", value.accountScope)
        put("requestFingerprint", value.requestFingerprint); put("acceptedAtUnix", value.acceptedAtUnix)
        put("credential", JSONObject().apply {
            put("deviceId", value.credential.deviceId); put("panelBase", value.credential.panelBase)
            put("token", value.credential.token); put("expiresAtUnix", value.credential.expiresAtUnix)
            value.credential.ownerScope?.let { put("ownerScope", it.toJson()) }
        })
    }

    private fun acceptedFromJson(value: JSONObject): AcceptedStopCleanup {
        val auth = value.getJSONObject("credential")
        return AcceptedStopCleanup(value.getString("operationId"), value.getString("sessionId"),
            value.getString("leaseId"), value.getString("startOperationId"), value.getLong("intentGeneration"),
            value.getString("accountScope"), value.getString("requestFingerprint"), value.getLong("acceptedAtUnix"),
            BackgroundCredential(auth.getString("deviceId"), auth.getString("panelBase"), auth.getString("token"),
                auth.getLong("expiresAtUnix"), auth.optJSONObject("ownerScope")?.let(NativeOwnerScope::fromJson)))
    }

    private fun validateEnvelope(envelope: AndroidRecoveryEnvelope) {
        envelope.lastCompletedStartOperationId?.let(::validateSafeValue)
        envelope.systemStoppedFromGeneration?.let { require(it >= 0) }
        envelope.armedAtMillis?.let { require(it > 0) }
        envelope.pendingQuickStart?.let {
            require(it.requestedAtMillis > 0 && it.runtime.length in 1..4096)
            require((it.capabilityRetryAtElapsedMillis ?: 0L) >= 0L)
            require((it.requestedAtElapsedMillis ?: 0L) >= 0L)
            require((it.dispatchDeadlineElapsedMillis ?: 1L) > 0L)
        }

        require(envelope.formatVersion == ANDROID_RECOVERY_FORMAT)
        require(envelope.acceptedStops.size <= MAX_ACCEPTED_STOP_CLEANUPS)
        require(envelope.acceptedStops.map { it.operationId to it.sessionId }.distinct().size == envelope.acceptedStops.size)
        envelope.acceptedStops.forEach { entry ->
            listOf(entry.operationId, entry.sessionId, entry.leaseId, entry.startOperationId,
                entry.accountScope, entry.credential.deviceId, entry.credential.panelBase,
                entry.credential.token).forEach(::validateSafeValue)
            require(entry.intentGeneration >= 0 && entry.acceptedAtUnix >= 0)
            require(entry.requestFingerprint.matches(Regex("[0-9a-f]{64}")))
        }
        require(envelope.intent.generation >= 0 && envelope.intent.bootCount >= 0)
        require(envelope.intent.diagnosticsEpisodeId >= 0)
        require(envelope.intent.retry.attempt >= 0)
        require(
            envelope.intent.retry.nextRetryAtUnix == null ||
                envelope.intent.retry.nextRetryAtUnix >= 0,
        )
        require(
            envelope.intent.retry.scheduledDelaySeconds == null ||
                envelope.intent.retry.scheduledDelaySeconds >= 0,
        )
        envelope.intent.retry.lastErrorCode?.let(::validateSafeValue)
        require(
            envelope.intent.retry.pendingAction in setOf(
                null,
                "reconcile",
                "local_restart",
                "validate_capability",
                "legacy_runtime_stop",
                "new_operation_after_cleanup",
                "terminal_after_cleanup",
                "initial_terminal_report_pending",
                "initial_terminal_after_cleanup",
                "redundant_total_loss_restart",
            ),
        )
        require((envelope.intent.retry.pendingAction == "redundant_total_loss_restart") ==
            (envelope.intent.retry.redundantTotalLossSourceStartOperationId != null))
        envelope.intent.retry.redundantTotalLossSourceStartOperationId?.let(::validateSafeValue)
        require(
            envelope.intent.retry.terminalDiagnosticPending ==
                (envelope.intent.retry.pendingAction == "initial_terminal_report_pending"),
        )
        envelope.intent.template?.let { template ->
            require(UUID.fromString(template.deviceId).toString() == template.deviceId)
            validateSafeValue(template.accountScope)
            require(template.layer in setOf("tic", "stray"))
            require(template.ticConnectionMode in setOf("personal", "dynamic"))
            require(template.routeMode in setOf("standalone", "via_tak"))
            require(template.egressMode in setOf("ipv4", "prefer_ipv6"))
            validateOptions(template.options)
        }
        envelope.leaseTransaction?.let { transaction ->
            require(transaction.generation > 0)
            require(transaction.generation == envelope.intent.generation)
            require(transaction.bootCount >= 0)
            if (transaction.phase != LeasePhase.STALE_CLEANUP) {
                require(transaction.bootCount == envelope.intent.bootCount)
            }
            validateSafeValue(transaction.replay.startOperationId)
            require(transaction.replay.contractVersion > 0)
            validateSafeValue(transaction.replay.requestFingerprint)
            transaction.leaseId?.let(::validateSafeValue)
            transaction.stopOperationId?.let(::validateSafeValue)
            require(transaction.cleanupFailureCode in setOf(null, "tunnel_data_plane_stalled"))
            if (transaction.cleanupFailureCode != null) {
                require(
                    transaction.phase in setOf(
                        LeasePhase.CLEANUP_PENDING,
                        LeasePhase.STALE_CLEANUP,
                    ),
                )
            }
            if (transaction.localStopPending) {
                require(transaction.phase in setOf(LeasePhase.CLEANUP_PENDING, LeasePhase.STALE_CLEANUP))
            }
            when (transaction.phase) {
                LeasePhase.START_PENDING -> {
                    require(transaction.leaseId == null)
                    require(transaction.stopOperationId == null)
                }
                LeasePhase.LEASE_ACQUIRED, LeasePhase.ACTIVE_CHECKPOINT -> {
                    require(transaction.leaseId != null)
                    require(transaction.stopOperationId == null)
                }
                LeasePhase.CLEANUP_PENDING -> {
                    require(transaction.leaseId != null)
                    require(transaction.stopOperationId != null)
                }
                LeasePhase.STALE_CLEANUP -> Unit
            }
        }
        envelope.redundantTransaction?.let { transaction ->
            require(envelope.leaseTransaction == null)
            require(UUID.fromString(transaction.sessionId).toString() == transaction.sessionId)
            require(transaction.roleGeneration >= 0 && transaction.membershipGeneration >= 0)
            require(transaction.retry.attempt >= 0)
            require(transaction.retry.nextRetryAtUnix == null || transaction.retry.nextRetryAtUnix >= 0)
            transaction.template.let { template ->
                require(UUID.fromString(template.deviceId).toString() == template.deviceId)
                validateSafeValue(template.accountScope)
                validateOptions(template.options)
            }
            listOfNotNull(
                transaction.slotALeaseId,
                transaction.slotBLeaseId,
                transaction.localActiveLeaseId,
                transaction.startOperationId,
                transaction.startRequestFingerprint,
                transaction.stopOperationId,
                transaction.candidateLeaseId,
                transaction.retry.lastErrorCode,
                transaction.retry.pendingNativeSourceLeaseId,
                transaction.retry.pendingNativeActiveLeaseId,
                transaction.retry.pendingNativeSwitchReason,
                transaction.retry.totalLossRestartReplay?.startOperationId,
                transaction.retry.totalLossRestartReplay?.requestFingerprint,
                transaction.retry.totalLossSourceStartOperationId,
            ).forEach(::validateSafeValue)
            require(transaction.localActiveLeaseId == null ||
                transaction.containsCurrentLease(transaction.localActiveLeaseId))
            require((transaction.candidateLeaseId == null) == (transaction.candidateSlot == null))
            if (transaction.retry.stopState != RedundantStopState.NONE) {
                require(!transaction.desiredActive)
                require(!transaction.stopOperationId.isNullOrBlank())
            }
            require(transaction.retry.roleObservationPending ==
                (transaction.retry.pendingRoleLeaseId != null && transaction.retry.pendingRoleReason != null))
            if (transaction.retry.roleObservationPending) {
                require(transaction.containsCurrentLease(transaction.retry.pendingRoleLeaseId))
            }
            require(transaction.retry.acquirePending == (transaction.retry.acquireOperationId != null))
            require(transaction.retry.acquirePending || transaction.retry.acquireReplaceLeaseId == null)
            transaction.retry.acquireOperationId?.let(::validateSafeValue)
            transaction.retry.acquireReplaceLeaseId?.let(::validateSafeValue)
            transaction.retry.acquireReplaceLeaseId?.let { replaceLeaseId ->
                require(transaction.containsCurrentLease(replaceLeaseId))
                require(replaceLeaseId != transaction.localActiveLeaseId)
            }
            val pendingNativeFields = listOf(
                transaction.retry.pendingNativeSourceLeaseId,
                transaction.retry.pendingNativeActiveLeaseId,
                transaction.retry.pendingNativeActiveSlot,
                transaction.retry.pendingNativeMembershipGeneration,
                transaction.retry.pendingNativeSwitchReason,
            )
            require(pendingNativeFields.all { it == null } || pendingNativeFields.all { it != null })
            require(transaction.retry.pendingNativeSwitchAttempt >= 0)
            transaction.retry.pendingNativeActiveLeaseId?.let { target ->
                val source = requireNotNull(transaction.retry.pendingNativeSourceLeaseId)
                val slot = requireNotNull(transaction.retry.pendingNativeActiveSlot)
                require(transaction.desiredActive)
                require(transaction.retry.stopState == RedundantStopState.NONE)
                require(transaction.localActiveLeaseId == source)
                require(source != target)
                require(transaction.containsCurrentLease(source))
                require(transaction.containsCurrentLease(target))
                require(transaction.retry.pendingNativeMembershipGeneration ==
                    transaction.membershipGeneration)
                require((slot == RedundantSlot.A && transaction.slotALeaseId == target) ||
                    (slot == RedundantSlot.B && transaction.slotBLeaseId == target))
            }
            if (transaction.retry.pendingNativeActiveLeaseId == null) {
                require(transaction.retry.pendingNativeSwitchAttempt == 0)
                require(!transaction.retry.pendingNativeRequiresProbe)
            }
            val totalLossFields = listOf(
                transaction.retry.totalLossRestartReplay,
                transaction.retry.totalLossIntentGeneration,
                transaction.retry.totalLossSourceStartOperationId,
            )
            require(totalLossFields.all { it == null } || totalLossFields.all { it != null })
            require(transaction.retry.sessionStalledRecorded ==
                (transaction.retry.totalLossRestartReplay != null))
            transaction.retry.totalLossRestartReplay?.let { replay ->
                require(replay.contractVersion > 0)
                require(replay.startOperationId != transaction.startOperationId)
                require(transaction.retry.totalLossIntentGeneration == envelope.intent.generation)
                require(transaction.retry.totalLossSourceStartOperationId ==
                    transaction.startOperationId)
                require(envelope.intent.desiredActive)
            }
        }
        if (envelope.intent.retry.pendingAction == "redundant_total_loss_restart") {
            val transaction = requireNotNull(envelope.leaseTransaction)
            require(envelope.redundantTransaction == null)
            require(envelope.intent.desiredActive)
            require(transaction.phase == LeasePhase.START_PENDING)
            require(transaction.leaseId == null && transaction.stopOperationId == null)
            require(transaction.startOperationId !=
                envelope.intent.retry.redundantTotalLossSourceStartOperationId)
        }
        if (envelope.intent.retry.pendingAction == "terminal_after_cleanup") {
            val transaction = requireNotNull(envelope.leaseTransaction)
            require(envelope.intent.desiredActive)
            require(envelope.intent.armedHistory)
            require(envelope.intent.retry.lastErrorCode != null)
            require(transaction.phase in setOf(LeasePhase.CLEANUP_PENDING, LeasePhase.STALE_CLEANUP))
            require(!transaction.leaseId.isNullOrBlank())
            require(!transaction.stopOperationId.isNullOrBlank())
        }
        if (envelope.intent.retry.pendingAction == "initial_terminal_after_cleanup") {
            val transaction = requireNotNull(envelope.leaseTransaction)
            require(!envelope.intent.desiredActive)
            require(!envelope.intent.armedHistory)
            require(envelope.intent.retry.lastErrorCode != null)
            require(!envelope.intent.retry.terminalDiagnosticPending)
            require(
                (transaction.phase == LeasePhase.START_PENDING &&
                    transaction.leaseId == null && transaction.stopOperationId == null) ||
                    (transaction.phase in setOf(
                        LeasePhase.CLEANUP_PENDING,
                        LeasePhase.STALE_CLEANUP,
                    ) && !transaction.leaseId.isNullOrBlank() &&
                        !transaction.stopOperationId.isNullOrBlank()),
            )
        }
        if (envelope.intent.retry.pendingAction == "initial_terminal_report_pending") {
            val transaction = requireNotNull(envelope.leaseTransaction)
            require(!envelope.intent.desiredActive)
            require(!envelope.intent.armedHistory)
            require(envelope.intent.retry.lastErrorCode != null)
            require(envelope.intent.retry.terminalDiagnosticPending)
            require(
                (transaction.phase == LeasePhase.START_PENDING &&
                    transaction.leaseId == null && transaction.stopOperationId == null) ||
                    (transaction.phase in setOf(
                        LeasePhase.CLEANUP_PENDING,
                        LeasePhase.STALE_CLEANUP,
                    ) && !transaction.leaseId.isNullOrBlank() &&
                        !transaction.stopOperationId.isNullOrBlank()),
            )
        }
    }

    private fun requireSafeValue(value: String) = validateSafeValue(value)

    private fun validateOptions(options: AndroidTunnelOptions) {
        options.policyHash?.let(::validateSafeValue)
        require(options.applicationMode in setOf(null, "exclude_selected", "include_selected"))
        require(options.excludedPackages.size <= 512)
        require(options.includedPackages.size <= 512)
        require(options.splitTunnelRoutes.size <= 16_384)
        require(options.dnsServers.size <= 4)
        (options.excludedPackages + options.includedPackages + options.splitTunnelRoutes +
            options.dnsServers).forEach(::validateSafeValue)
    }

    private fun JSONObject.optionalObject(name: String): JSONObject? =
        if (has(name) && !isNull(name)) getJSONObject(name) else null

    private fun JSONObject.optionalString(name: String): String? =
        if (has(name) && !isNull(name)) getString(name) else null

    private fun JSONObject.optionalLong(name: String): Long? =
        if (has(name) && !isNull(name)) getLong(name) else null

    private fun JSONObject.stringList(name: String): List<String> {
        val values = optJSONArray(name) ?: return emptyList()
        return List(values.length()) { index -> values.getString(index) }
    }
}

internal class AndroidRecoveryStore(
    private val backend: EncryptedRecordBackend,
    private val bootIdentity: BootIdentityProvider,
    private val elapsedMillis: () -> Long = android.os.SystemClock::elapsedRealtime,
    private val nowMillis: () -> Long = System::currentTimeMillis,
) {
    private val gate = Any()

    fun read(): RecoveryStoreResult<AndroidRecoveryEnvelope> = synchronized(gate) {
        readLocked()
    }

    fun readObserved(
        observe: (RecoveryStoreResult<AndroidRecoveryEnvelope>) -> Unit,
    ): RecoveryStoreResult<AndroidRecoveryEnvelope> = synchronized(gate) {
        readLocked().also(observe)
    }

    /** Persists only recovery-v2 control state; callers must never pass configuration bytes. */
    fun updateRedundant(
        expectedStartOperationId: String? = null,
        expectedEnvelope: AndroidRecoveryEnvelope? = null,
        synchronizeIntentOptions: Boolean = false,
        update: (AndroidRedundantTransaction) -> AndroidRedundantTransaction,
    ): RecoveryStoreResult<AndroidRecoveryEnvelope> = synchronized(gate) {
        val currentResult = readLocked()
        if (currentResult is RecoveryStoreResult.Failure) return@synchronized currentResult
        val current = (currentResult as RecoveryStoreResult.Success).value
        if (expectedEnvelope != null && current != expectedEnvelope) {
            return@synchronized RecoveryStoreResult.Failure("redundant_recovery_generation_conflict")
        }
        val transaction = current.redundantTransaction
            ?: return@synchronized RecoveryStoreResult.Failure("redundant_recovery_not_found")
        if (expectedStartOperationId != null &&
            transaction.startOperationId != expectedStartOperationId
        ) {
            return@synchronized RecoveryStoreResult.Failure(
                "redundant_recovery_generation_conflict",
            )
        }
        try {
            val updated = update(transaction)
            persist(current.copy(
                redundantTransaction = updated,
                intent = if (synchronizeIntentOptions) current.intent.copy(
                    template = current.intent.template?.copy(options = updated.template.options),
                ) else current.intent,
            ))
        } catch (_: Throwable) {
            RecoveryStoreResult.Failure("redundant_recovery_invalid")
        }
    }

    /** Keep the confirmed running checkpoint across process death, scoped to this Start. */
    fun recordRedundantCheckpoint(startOperationId: String): RecoveryStoreResult<AndroidRecoveryEnvelope> = synchronized(gate) {
        val result = readLocked()
        if (result !is RecoveryStoreResult.Success) return@synchronized result
        val current = result.value
        val active = current.redundantTransaction
        if (active?.startOperationId != startOperationId || !active.desiredActive ||
            active.retry.stopState != RedundantStopState.NONE
        ) return@synchronized generationConflict()
        // Older v2 records have an active redundant transaction and no shared desired intent.
        // Their existing recovery does not arm a new intent.
        if (!current.intent.desiredActive || current.intent.armedHistory) return@synchronized result
        persist(current.copy(intent = current.intent.copy(armedHistory = true)))
    }

    /** Transfer a fresh v2 allocation to the existing session owner in one durable write. */
    fun promotePendingRedundant(
        pending: AndroidLeaseTransaction,
        transaction: AndroidRedundantTransaction,
    ): RecoveryStoreResult<AndroidRecoveryEnvelope> = synchronized(gate) {
        val result = readLocked()
        if (result is RecoveryStoreResult.Failure) return@synchronized result
        val current = (result as RecoveryStoreResult.Success).value
        // The service refreshes server-issued DoT metadata before replay. It is
        // not user intent; all other template fields must still match exactly.
        val refreshedTemplate = current.intent.template?.let { template ->
            template.copy(options = template.options.copy(
                dns46DotHostname = transaction.template.options.dns46DotHostname,
                dns46DotEndpointIpv4s = transaction.template.options.dns46DotEndpointIpv4s,
                dns46DotExpiresAtUnix = transaction.template.options.dns46DotExpiresAtUnix,
            ))
        }
        if (!current.intent.desiredActive || current.intent.generation != pending.generation ||
            current.leaseTransaction != pending || current.redundantTransaction != null ||
            pending.phase != LeasePhase.START_PENDING || pending.leaseId != null ||
            pending.replay.contractVersion != 2 || !transaction.desiredActive ||
            refreshedTemplate != transaction.template ||
            transaction.startOperationId != pending.startOperationId ||
            transaction.startRequestFingerprint != pending.replay.requestFingerprint ||
            transaction.template.reserveEnabled != transaction.startReserveEnabled
        ) return@synchronized RecoveryStoreResult.Failure("connection_intent_generation_conflict")
        persist(current.copy(
            intent = current.intent.copy(template = transaction.template, retry = AndroidRetryState()),
            leaseTransaction = null,
            redundantTransaction = transaction,
        ))
    }

    fun beginRedundant(
        transaction: AndroidRedundantTransaction,
        ownerCurrent: () -> Boolean = { true },
    ): RecoveryStoreResult<AndroidRecoveryEnvelope> = synchronized(gate) {
        val currentResult = readLocked()
        if (currentResult is RecoveryStoreResult.Failure) return@synchronized currentResult
        val current = (currentResult as RecoveryStoreResult.Success).value
        if (current.acceptedStops.size >= MAX_ACCEPTED_STOP_CLEANUPS) return@synchronized RecoveryStoreResult.Failure("accepted_stop_capacity_exceeded")
        if (current.leaseTransaction != null || current.redundantTransaction != null) {
            return@synchronized RecoveryStoreResult.Failure("connection_cleanup_pending")
        }
        if (!ownerCurrent()) return@synchronized generationConflict()
        try {
            persist(current.copy(
                intent = current.intent.copy(
                    desiredActive = transaction.desiredActive,
                    template = transaction.template,
                    retry = AndroidRetryState(),
                ),
                // A new group owns this Start only once its transaction is accepted.
                armedAtMillis = if (transaction.desiredActive) nowMillis() else null,
                pendingQuickStart = null,
                systemStoppedFromGeneration = null,
                redundantTransaction = transaction,
            ), newStart = transaction.desiredActive)
        } catch (_: Throwable) {
            RecoveryStoreResult.Failure("redundant_recovery_invalid")
        }
    }

    fun detachAcceptedStop(
        expectedStartOperationId: String,
        acceptance: StopAcceptance,
        credential: BackgroundCredential,
        nativeClosed: Boolean,
    ): RecoveryStoreResult<AndroidRecoveryEnvelope> = synchronized(gate) {
        val read = readLocked()
        if (read is RecoveryStoreResult.Failure) return@synchronized read
        val current = (read as RecoveryStoreResult.Success).value
        val transaction = current.redundantTransaction
            ?: return@synchronized RecoveryStoreResult.Failure("redundant_recovery_not_found")
        if (!nativeClosed || transaction.desiredActive ||
            (current.intent.desiredActive && !hasExactTotalLossRestart(current, transaction)) ||
            !transaction.asyncStopSupported || !transaction.backgroundCleanupOnStop ||
            transaction.startOperationId != expectedStartOperationId ||
            transaction.stopOperationId != acceptance.operationId || transaction.sessionId != acceptance.sessionId ||
            acceptance.leaseId != (transaction.localActiveLeaseId ?: transaction.slotALeaseId ?: transaction.slotBLeaseId) ||
            credential.deviceId != transaction.template.deviceId || current.acceptedStops.size >= MAX_ACCEPTED_STOP_CLEANUPS
        ) return@synchronized RecoveryStoreResult.Failure("stop_acceptance_scope_conflict")
        val pending = AcceptedStopCleanup(acceptance.operationId, acceptance.sessionId, acceptance.leaseId,
            transaction.startOperationId, current.intent.generation, transaction.template.accountScope,
            backgroundRedundantStopFingerprint(transaction, acceptance.leaseId), System.currentTimeMillis() / 1000, credential)
        finishRedundantStop(
            current.copy(acceptedStops = current.acceptedStops +
                if (acceptance.cleanupPending) listOf(pending) else emptyList()),
            transaction,
        )
    }

    fun completeAcceptedCleanup(expected: AcceptedStopCleanup): RecoveryStoreResult<AndroidRecoveryEnvelope> = synchronized(gate) {
        val read = readLocked()
        if (read is RecoveryStoreResult.Failure) return@synchronized read
        val current = (read as RecoveryStoreResult.Success).value
        persist(current.copy(acceptedStops = current.acceptedStops.filterNot { it == expected }))
    }

    fun completeRedundantStop(
        stopOperationId: String,
        expectedStartOperationId: String? = null,
    ): RecoveryStoreResult<AndroidRecoveryEnvelope> = synchronized(gate) {
        val currentResult = readLocked()
        if (currentResult is RecoveryStoreResult.Failure) return@synchronized currentResult
        val current = (currentResult as RecoveryStoreResult.Success).value
        val transaction = current.redundantTransaction
            ?: return@synchronized RecoveryStoreResult.Success(current)
        if ((expectedStartOperationId != null &&
                transaction.startOperationId != expectedStartOperationId) ||
            transaction.desiredActive || transaction.stopOperationId != stopOperationId ||
            transaction.retry.stopState != RedundantStopState.ACKNOWLEDGED
        ) {
            return@synchronized RecoveryStoreResult.Failure("redundant_stop_not_acknowledged")
        }
        finishRedundantStop(current, transaction)
    }

    private fun hasExactTotalLossRestart(
        current: AndroidRecoveryEnvelope,
        transaction: AndroidRedundantTransaction,
    ): Boolean = transaction.retry.totalLossRestartReplay != null && current.intent.desiredActive &&
        transaction.retry.totalLossIntentGeneration == current.intent.generation &&
        transaction.retry.totalLossSourceStartOperationId == transaction.startOperationId

    // Both completion paths retire the old owner and promote its exact prepared
    // restart in the same durable write; cancellation is read under the store gate.
    private fun finishRedundantStop(
        current: AndroidRecoveryEnvelope,
        transaction: AndroidRedundantTransaction,
    ): RecoveryStoreResult<AndroidRecoveryEnvelope> {
        val replay = transaction.retry.totalLossRestartReplay
        if (!hasExactTotalLossRestart(current, transaction)) {
            return persist(
                clearDisarmedEpisode(current).copy(redundantTransaction = null),
            )
        }
        val nextGeneration = current.intent.generation.checkedIncrement()
            ?: return RecoveryStoreResult.Failure(
                "connection_intent_generation_exhausted",
            )
        val nextDiagnosticsEpisodeId = nextAndroidDiagnosticsEpisodeId(
            current.intent.diagnosticsEpisodeId,
            nextGeneration,
        ) ?: return RecoveryStoreResult.Failure(
            "connection_diagnostics_episode_exhausted",
        )
        // Dispatch waits for completed cleanup or a durable async Stop acceptance.
        // Rebuild old v1 prepared replays too, without changing their operation ID.
        val restartReplay = redundantTotalLossRestartReplay(
            transaction, requireNotNull(replay).startOperationId,
        )
        return persist(current.copy(
            intent = current.intent.copy(
                generation = nextGeneration,
                diagnosticsEpisodeId = nextDiagnosticsEpisodeId,
                desiredActive = true,
                armedHistory = false,
                template = transaction.template.copy(reserveEnabled = transaction.standbyDesired),
                retry = AndroidRetryState(
                    pendingAction = "redundant_total_loss_restart",
                    redundantTotalLossSourceStartOperationId = transaction.startOperationId,
                ),
            ),
            leaseTransaction = AndroidLeaseTransaction(
                generation = nextGeneration,
                bootCount = current.intent.bootCount,
                phase = LeasePhase.START_PENDING,
                leaseId = null,
                stopOperationId = null,
                replay = normalizeReplay(restartReplay),
            ),
            redundantTransaction = null,
        ), newStart = true)
    }

    fun prepareRedundantTotalLoss(
        expectedStartOperationId: String,
        replay: AndroidStartReplay,
    ): RecoveryStoreResult<AndroidRecoveryEnvelope> = synchronized(gate) {
        val currentResult = readLocked()
        if (currentResult is RecoveryStoreResult.Failure) return@synchronized currentResult
        val current = (currentResult as RecoveryStoreResult.Success).value
        val transaction = current.redundantTransaction
            ?: return@synchronized RecoveryStoreResult.Failure("redundant_recovery_not_found")
        if (transaction.startOperationId != expectedStartOperationId) {
            return@synchronized RecoveryStoreResult.Failure(
                "redundant_recovery_generation_conflict",
            )
        }
        if (!current.intent.desiredActive || !transaction.desiredActive ||
            transaction.retry.stopState != RedundantStopState.NONE
        ) {
            return@synchronized RecoveryStoreResult.Failure("redundant_stop_pending")
        }
        if (transaction.retry.totalLossRestartReplay != null) {
            return@synchronized RecoveryStoreResult.Success(current)
        }
        val normalized = try {
            normalizeReplay(replay)
        } catch (_: Throwable) {
            return@synchronized RecoveryStoreResult.Failure("connection_intent_invalid")
        }
        if (normalized.startOperationId == transaction.startOperationId) {
            return@synchronized RecoveryStoreResult.Failure("connection_intent_invalid")
        }
        persist(current.copy(redundantTransaction = transaction.copy(
            retry = transaction.retry.copy(
                sessionStalledRecorded = true,
                totalLossRestartReplay = normalized,
                totalLossIntentGeneration = current.intent.generation,
                totalLossSourceStartOperationId = transaction.startOperationId,
            ),
        )))
    }

    fun deferRedundantStop(
        stopOperationId: String,
        expectedStartOperationId: String? = null,
    ): RecoveryStoreResult<AndroidRecoveryEnvelope> = updateRedundant(
        expectedStartOperationId,
    ) { transaction ->
        transaction.copy(
            desiredActive = false,
            stopOperationId = transaction.stopOperationId ?: stopOperationId.also(
                AndroidRecoveryEnvelopeCodec::validateSafeValue,
            ),
            backgroundCleanupOnStop = if (transaction.stopOperationId == null) {
                transaction.asyncStopSupported && transaction.retry.totalLossRestartReplay != null
            } else transaction.backgroundCleanupOnStop,
            retry = transaction.retry.clearPendingNativeSwitch().copy(
                stopState = RedundantStopState.PENDING,
            ),
        )
    }

    fun cancelRedundantIntentAndDeferStop(
        stopOperationId: String,
        expectedStartOperationId: String,
        retainActivePeer: Boolean = false,
    ): RecoveryStoreResult<AndroidRecoveryEnvelope> = synchronized(gate) {
        val currentResult = readLocked()
        if (currentResult is RecoveryStoreResult.Failure) return@synchronized currentResult
        val current = (currentResult as RecoveryStoreResult.Success).value
        val transaction = current.redundantTransaction
        if (transaction == null) {
            return@synchronized if (current.intent.desiredActive &&
                current.intent.retry.pendingAction == "redundant_total_loss_restart" &&
                current.intent.retry.redundantTotalLossSourceStartOperationId ==
                expectedStartOperationId
            ) {
                persist(clearDisarmedEpisode(current))
            } else {
                RecoveryStoreResult.Failure("redundant_recovery_not_found")
            }
        }
        if (transaction.startOperationId != expectedStartOperationId) {
            return@synchronized RecoveryStoreResult.Failure(
                "redundant_recovery_generation_conflict",
            )
        }
        fenceRedundantStop(current, transaction, stopOperationId, retainActivePeer)
    }

    // A user Start can arrive after local close but before the old Stop has been
    // acknowledged. Record the tap and disarm the old owner in the same write.
    fun queueQuickStart(
        request: AndroidPendingQuickStart,
        expectedGeneration: Long,
        expectedOperationId: String?,
        pendingStop: RedundantCancelTombstone?,
        lastSystemStopMillis: Long? = null,
        wasRejected: (AndroidPendingQuickStart) -> Boolean = { false },
    ): RecoveryStoreResult<AndroidRecoveryEnvelope> = synchronized(gate) {
        val result = readLocked()
        if (result is RecoveryStoreResult.Failure) return@synchronized result
        val current = (result as RecoveryStoreResult.Success).value
        val systemCancelledOriginal = !current.intent.desiredActive &&
            current.systemStoppedFromGeneration == expectedGeneration &&
            current.intent.generation - 1 == expectedGeneration
        if ((current.intent.generation != expectedGeneration && !systemCancelledOriginal) ||
            current.quickStartScopeOperationId != expectedOperationId
        ) return@synchronized generationConflict()
        if (lastSystemStopMillis != null && request.requestedAtMillis <= lastSystemStopMillis) {
            return@synchronized generationConflict()
        }
        val pending = current.pendingQuickStart
        if (pending != null && (lastSystemStopMillis == null || pending.requestedAtMillis > lastSystemStopMillis) &&
            !(request.requestedAtMillis > pending.requestedAtMillis && wasRejected(pending))) {
            return@synchronized result
        }
        disarmForSystemStop(current.copy(pendingQuickStart = request), pendingStop)
    }

    fun cancelSystemStoppedIntent(
        expected: AndroidRecoveryEnvelope,
        pendingStop: RedundantCancelTombstone? = null,
        stopLocalRuntime: Boolean = false,
    ): RecoveryStoreResult<AndroidRecoveryEnvelope> = synchronized(gate) {
        val result = readLocked()
        if (result is RecoveryStoreResult.Failure) return@synchronized result
        val current = (result as RecoveryStoreResult.Success).value
        if (current != expected) return@synchronized generationConflict()
        if (!current.intent.desiredActive) return@synchronized result
        disarmForSystemStop(current, pendingStop, stopLocalRuntime)
    }

    private fun disarmForSystemStop(
        current: AndroidRecoveryEnvelope,
        pendingStop: RedundantCancelTombstone?,
        stopLocalRuntime: Boolean = false,
    ): RecoveryStoreResult<AndroidRecoveryEnvelope> {
        val transaction = current.redundantTransaction
        return when {
            transaction != null && (current.intent.desiredActive || transaction.desiredActive ||
                transaction.retry.stopState == RedundantStopState.NONE) -> fenceRedundantStop(current, transaction,
                pendingStop?.takeIf { it.startOperationId == transaction.startOperationId }?.stopOperationId
                    ?: UUID.randomUUID().toString(), retainActivePeer = true)
            current.intent.desiredActive -> setDesiredActiveLocked(current, false,
                leaseLessRuntimeStop = stopLocalRuntime && current.leaseTransaction == null, systemStop = true)
            else -> persist(current)
        }
    }

    fun clearPendingQuickStart(
        expected: AndroidPendingQuickStart? = null,
        matchRetryState: Boolean = false,
    ): RecoveryStoreResult<AndroidRecoveryEnvelope> = synchronized(gate) {
        val result = readLocked()
        if (result is RecoveryStoreResult.Failure) return@synchronized result
        val current = (result as RecoveryStoreResult.Success).value
        val pending = current.pendingQuickStart
        if (pending == null || (expected != null && !expected.isSameTap(pending))) return@synchronized result
        if (matchRetryState && expected?.matchesJournalEntry(pending) != true) return@synchronized result
        persist(current.copy(pendingQuickStart = null))
    }

    fun advanceQuickStartCapabilityRetry(
        expected: AndroidPendingQuickStart,
        nowElapsedMillis: Long,
        delayMillis: Long,
    ): RecoveryStoreResult<AndroidRecoveryEnvelope> = synchronized(gate) {
        val result = readLocked()
        if (result is RecoveryStoreResult.Failure) return@synchronized result
        val current = (result as RecoveryStoreResult.Success).value
        if (!expected.matchesJournalEntry(current.pendingQuickStart) || expected.dispatchDeadlineElapsedMillis == null ||
            expected.dispatchExpired(nowElapsedMillis)) {
            return@synchronized generationConflict()
        }
        val retryAt = expected.capabilityRetryAtElapsedMillis
        val next = when {
            retryAt == null && !expected.dispatchExpired(nowElapsedMillis + delayMillis) ->
                nowElapsedMillis + delayMillis
            retryAt != null && retryAt in 1L..nowElapsedMillis -> AndroidPendingQuickStart.CAPABILITY_RETRY_CLAIMED
            else -> return@synchronized generationConflict()
        }
        persist(current.copy(pendingQuickStart = expected.copy(capabilityRetryAtElapsedMillis = next)))
    }

    private fun permitsQuickStart(current: AndroidRecoveryEnvelope, expected: AndroidPendingQuickStart): Boolean =
        expected.matchesJournalEntry(current.pendingQuickStart) && expected.dispatchDeadlineElapsedMillis != null &&
            !expected.dispatchExpired(elapsedMillis()) &&
            (expected.capabilityRetryAtElapsedMillis == null ||
                expected.capabilityRetryAtElapsedMillis == AndroidPendingQuickStart.CAPABILITY_RETRY_CLAIMED)

    private fun fenceRedundantStop(
        current: AndroidRecoveryEnvelope,
        transaction: AndroidRedundantTransaction,
        stopOperationId: String,
        retainActivePeer: Boolean,
    ): RecoveryStoreResult<AndroidRecoveryEnvelope> {
        val normalizedStopOperationId = transaction.stopOperationId
            ?: stopOperationId.also(AndroidRecoveryEnvelopeCodec::validateSafeValue)
        // Native readiness may already be visible while its role HTTP is still pending.
        // Keep that proof for ordered delivery before Stop, never an unsettled switch.
        val pendingReadiness = transaction.retry.roleObservationPending &&
            transaction.retry.pendingRoleReason == "primary_ready" &&
            transaction.retry.pendingRoleLeaseId == transaction.localActiveLeaseId &&
            transaction.retry.pendingNativeActiveLeaseId == null
        return persist(current.copy(
            intent = current.intent.copy(desiredActive = false),
            redundantTransaction = transaction.copy(
                desiredActive = false,
                stopOperationId = normalizedStopOperationId,
                backgroundCleanupOnStop = if (transaction.stopOperationId == null) {
                    retainActivePeer && transaction.asyncStopSupported
                } else transaction.backgroundCleanupOnStop,
                retainActivePeerOnStop = if (transaction.stopOperationId == null) {
                    retainActivePeer && transaction.warmStopSupported &&
                        transaction.retry.pendingNativeActiveLeaseId == null
                } else transaction.retainActivePeerOnStop,
                candidateLeaseId = null,
                candidateSlot = null,
                retry = transaction.retry.clearPendingNativeSwitch().copy(
                    stopState = RedundantStopState.PENDING,
                    roleObservationPending = pendingReadiness,
                    pendingRoleLeaseId = transaction.retry.pendingRoleLeaseId.takeIf { pendingReadiness },
                    pendingRoleReason = transaction.retry.pendingRoleReason.takeIf { pendingReadiness },
                    acquirePending = false,
                    acquireOperationId = null,
                    acquireReplaceLeaseId = null,
                    standbyReleasePending = false,
                    sessionStalledRecorded = false,
                    totalLossRestartReplay = null,
                    totalLossIntentGeneration = null,
                    totalLossSourceStartOperationId = null,
                ),
            ),
        ))
    }

    fun beginStart(
        expectedGeneration: Long,
        template: AndroidIntentTemplate,
        replay: AndroidStartReplay,
        expectedQuickStart: AndroidPendingQuickStart? = null,
        ownerCurrent: () -> Boolean = { true },
    ): RecoveryStoreResult<AndroidRecoveryEnvelope> = synchronized(gate) {
        val currentResult = readLocked()
        if (currentResult is RecoveryStoreResult.Failure) return@synchronized currentResult
        val current = (currentResult as RecoveryStoreResult.Success).value
        if (current.acceptedStops.size >= MAX_ACCEPTED_STOP_CLEANUPS) return@synchronized RecoveryStoreResult.Failure("accepted_stop_capacity_exceeded")
        if (current.redundantTransaction != null) {
            return@synchronized RecoveryStoreResult.Failure("connection_recovery_v2_owned")
        }
        if (current.intent.generation != expectedGeneration) return@synchronized generationConflict()
        if (expectedQuickStart != null &&
            !permitsQuickStart(current, expectedQuickStart)) {
            return@synchronized generationConflict()
        }
        if (current.leaseTransaction != null) {
            return@synchronized RecoveryStoreResult.Failure("connection_cleanup_pending")
        }
        val nextGeneration = expectedGeneration.checkedIncrement()
            ?: return@synchronized RecoveryStoreResult.Failure(
                "connection_intent_generation_exhausted",
            )
        val nextDiagnosticsEpisodeId = nextAndroidDiagnosticsEpisodeId(
            current.intent.diagnosticsEpisodeId,
            nextGeneration,
        ) ?: return@synchronized RecoveryStoreResult.Failure(
            "connection_diagnostics_episode_exhausted",
        )
        val bootCount = bootIdentity.bootCount()
            ?: return@synchronized RecoveryStoreResult.Failure("boot_identity_unavailable")
        val next = try {
            AndroidRecoveryEnvelope(
                formatVersion = ANDROID_RECOVERY_FORMAT,
                intent = AndroidConnectionIntent(
                    generation = nextGeneration,
                    diagnosticsEpisodeId = nextDiagnosticsEpisodeId,
                    bootCount = bootCount,
                    desiredActive = true,
                    armedHistory = false,
                    template = normalizeTemplate(template),
                    retry = AndroidRetryState(),
                ),
                acceptedStops = current.acceptedStops,
                leaseTransaction = AndroidLeaseTransaction(
                    generation = nextGeneration,
                    bootCount = bootCount,
                    phase = LeasePhase.START_PENDING,
                    leaseId = null,
                    stopOperationId = null,
                    replay = normalizeReplay(replay),
                    localStopPending = false,
                ),
            )
        } catch (_: Throwable) {
            return@synchronized RecoveryStoreResult.Failure("connection_intent_invalid")
        }
        if (!ownerCurrent()) return@synchronized generationConflict()
        persist(next, newStart = true)
    }

    fun setDesiredActive(
        expectedGeneration: Long,
        desiredActive: Boolean,
        expectedQuickStart: AndroidPendingQuickStart? = null,
        ownerCurrent: () -> Boolean = { true },
        newUiStart: Boolean = false,
    ): RecoveryStoreResult<AndroidRecoveryEnvelope> = synchronized(gate) {
        val currentResult = readLocked()
        if (currentResult is RecoveryStoreResult.Failure) return@synchronized currentResult
        val current = (currentResult as RecoveryStoreResult.Success).value
        if (current.intent.generation != expectedGeneration) return@synchronized generationConflict()
        if (expectedQuickStart != null &&
            !permitsQuickStart(current, expectedQuickStart)) {
            return@synchronized generationConflict()
        }
        if (!ownerCurrent()) return@synchronized generationConflict()
        val next = current.copy(pendingQuickStart = null)
        // A replacement admitted by the UI can reuse the lease generation. Its
        // start time must still distinguish it from the previous Android Stop.
        if (newUiStart && desiredActive && current.intent.desiredActive) {
            persist(next.copy(armedAtMillis = nowMillis()), newStart = true)
        } else setDesiredActiveLocked(next, desiredActive)
    }

    fun cancelCurrentIntent(): RecoveryStoreResult<AndroidRecoveryEnvelope> = synchronized(gate) {
        val currentResult = readLocked()
        if (currentResult is RecoveryStoreResult.Failure) return@synchronized currentResult
        setDesiredActiveLocked(
            (currentResult as RecoveryStoreResult.Success).value.copy(pendingQuickStart = null),
            desiredActive = false,
        )
    }

    fun cancelCurrentIntentForQuickToggle(
        tileRevision: Long? = null,
        pendingStop: RedundantCancelTombstone? = null,
    ): RecoveryStoreResult<AndroidRecoveryEnvelope> =
        synchronized(gate) {
            // Start publishes its revision under this same lock after the record is durable.
            if (tileRevision != null && tileRevision != ru.nelomai.client.RuntimeProcessSelection.vpnStartRevision)
                return@synchronized generationConflict()
            val currentResult = readLocked()
            if (currentResult is RecoveryStoreResult.Failure) return@synchronized currentResult
            val current = (currentResult as RecoveryStoreResult.Success).value.copy(pendingQuickStart = null)
            val transaction = current.redundantTransaction
            if (tileRevision != null && transaction != null) {
                val stopId = transaction.stopOperationId ?: pendingStop?.takeIf {
                    it.startOperationId == transaction.startOperationId
                }?.stopOperationId ?: UUID.randomUUID().toString()
                return@synchronized fenceRedundantStop(current, transaction, stopId, retainActivePeer = true)
            }
            setDesiredActiveLocked(
                current,
                desiredActive = false,
                leaseLessRuntimeStop = current.leaseTransaction == null,
            )
        }

    private fun setDesiredActiveLocked(
        current: AndroidRecoveryEnvelope,
        desiredActive: Boolean,
        leaseLessRuntimeStop: Boolean = false,
        systemStop: Boolean = false,
    ): RecoveryStoreResult<AndroidRecoveryEnvelope> {
        val expectedGeneration = current.intent.generation
        if (current.intent.desiredActive == desiredActive && desiredActive) {
            return RecoveryStoreResult.Success(current)
        }
        if (desiredActive && current.leaseTransaction != null) {
            return RecoveryStoreResult.Failure("connection_cleanup_pending")
        }
        val nextGeneration = expectedGeneration.checkedIncrement()
            ?: if (!desiredActive) {
                expectedGeneration
            } else {
                return RecoveryStoreResult.Failure(
                    "connection_intent_generation_exhausted",
                )
            }
        return persist(
            current.copy(
                systemStoppedFromGeneration = expectedGeneration.takeIf { systemStop },
                intent = current.intent.copy(
                    generation = nextGeneration,
                    desiredActive = desiredActive,
                    retry = AndroidRetryState(
                        pendingAction = "legacy_runtime_stop".takeIf {
                            !desiredActive && (leaseLessRuntimeStop ||
                                current.intent.retry.pendingAction == "legacy_runtime_stop")
                        },
                    ),
                ),
                leaseTransaction = current.leaseTransaction?.copy(
                    generation = nextGeneration,
                    phase = if (expectedGeneration == Long.MAX_VALUE) {
                        LeasePhase.STALE_CLEANUP
                    } else {
                        current.leaseTransaction.phase
                    },
                    cleanupFailureCode = if (desiredActive) {
                        current.leaseTransaction.cleanupFailureCode
                    } else {
                        null
                    },
                ),
                // User Stop also retires a prepared internal restart. Otherwise
                // its old generation/desiredActive invariant rejects cancellation.
                redundantTransaction = current.redundantTransaction?.let { transaction ->
                    if (desiredActive) transaction else transaction.copy(retry = transaction.retry.copy(
                        sessionStalledRecorded = false,
                        totalLossRestartReplay = null,
                        totalLossIntentGeneration = null,
                        totalLossSourceStartOperationId = null,
                    ))
                },
            ),
            newStart = desiredActive,
        )
    }

    fun dispatchLegacyRuntimeStop(
        expectedGeneration: Long,
        dispatch: () -> Unit,
    ): RecoveryStoreResult<Boolean> = synchronized(gate) {
        when (val result = readLocked()) {
            is RecoveryStoreResult.Failure -> result
            is RecoveryStoreResult.Success -> {
                val current = result.value
                val matches = current.intent.generation == expectedGeneration &&
                    !current.intent.desiredActive && current.leaseTransaction == null &&
                    current.intent.retry.pendingAction == "legacy_runtime_stop"
                // Reserve the native operation before any new intent can commit.
                // The caller waits for native completion outside the store gate.
                if (matches) dispatch()
                RecoveryStoreResult.Success(matches)
            }
        }
    }

    fun completeLegacyRuntimeStop(
        expectedGeneration: Long,
    ): RecoveryStoreResult<AndroidRecoveryEnvelope> = synchronized(gate) {
        val currentResult = readLocked()
        if (currentResult is RecoveryStoreResult.Failure) return@synchronized currentResult
        val current = (currentResult as RecoveryStoreResult.Success).value
        if (current.intent.generation != expectedGeneration) return@synchronized generationConflict()
        if (current.intent.desiredActive || current.leaseTransaction != null ||
            current.intent.retry.pendingAction != "legacy_runtime_stop"
        ) {
            return@synchronized RecoveryStoreResult.Failure(
                "legacy_runtime_stop_not_pending",
            )
        }
        persist(clearDisarmedEpisode(current))
    }

    fun restartTerminal(
        expectedGeneration: Long,
        template: AndroidIntentTemplate,
        replay: AndroidStartReplay,
        stopOperationId: String,
        expectedQuickStart: AndroidPendingQuickStart? = null,
        ownerCurrent: () -> Boolean = { true },
    ): RecoveryStoreResult<AndroidRecoveryEnvelope> = synchronized(gate) {
        val currentResult = readLocked()
        if (currentResult is RecoveryStoreResult.Failure) return@synchronized currentResult
        val current = (currentResult as RecoveryStoreResult.Success).value
        if (current.redundantTransaction != null) {
            return@synchronized RecoveryStoreResult.Failure("connection_recovery_v2_owned")
        }
        if (current.intent.generation != expectedGeneration) return@synchronized generationConflict()
        if (expectedQuickStart != null &&
            !permitsQuickStart(current, expectedQuickStart)) {
            return@synchronized generationConflict()
        }
        if (!current.intent.desiredActive || current.intent.retry.lastErrorCode == null ||
            current.intent.retry.nextRetryAtUnix != null
        ) {
            return@synchronized RecoveryStoreResult.Failure("connection_intent_not_terminal")
        }
        val nextGeneration = expectedGeneration.checkedIncrement()
            ?: return@synchronized RecoveryStoreResult.Failure(
                "connection_intent_generation_exhausted",
            )
        val nextDiagnosticsEpisodeId = nextAndroidDiagnosticsEpisodeId(
            current.intent.diagnosticsEpisodeId,
            nextGeneration,
        ) ?: return@synchronized RecoveryStoreResult.Failure(
            "connection_diagnostics_episode_exhausted",
        )
        val normalizedTemplate = try {
            normalizeTemplate(template)
        } catch (_: Throwable) {
            return@synchronized RecoveryStoreResult.Failure("connection_intent_invalid")
        }
        val nextTransaction = current.leaseTransaction?.let { transaction ->
            val hasLease = transaction.leaseId != null
            transaction.copy(
                generation = nextGeneration,
                phase = if (hasLease) LeasePhase.CLEANUP_PENDING else LeasePhase.STALE_CLEANUP,
                stopOperationId = if (hasLease) {
                    transaction.stopOperationId ?: stopOperationId.also(
                        AndroidRecoveryEnvelopeCodec::validateSafeValue,
                    )
                } else {
                    transaction.stopOperationId
                },
                localStopPending = hasLease,
            )
        } ?: AndroidLeaseTransaction(
            generation = nextGeneration,
            bootCount = current.intent.bootCount,
            phase = LeasePhase.START_PENDING,
            leaseId = null,
            stopOperationId = null,
            replay = normalizeReplay(replay),
            localStopPending = false,
        )
        if (!ownerCurrent()) return@synchronized generationConflict()
        persist(
            current.copy(
                pendingQuickStart = if (expectedQuickStart == null) current.pendingQuickStart else null,
                intent = current.intent.copy(
                    generation = nextGeneration,
                    diagnosticsEpisodeId = nextDiagnosticsEpisodeId,
                    armedHistory = current.intent.armedHistory,
                    template = normalizedTemplate,
                    retry = AndroidRetryState(
                        pendingAction = current.leaseTransaction?.let {
                            "new_operation_after_cleanup"
                        },
                    ),
                ),
                leaseTransaction = nextTransaction,
            ),
            newStart = true,
        )
    }

    fun recordLease(
        expectedGeneration: Long,
        leaseId: String,
    ): RecoveryStoreResult<AndroidRecoveryEnvelope> = synchronized(gate) {
        mutateTransaction(expectedGeneration) { current, transaction ->
            require(transaction.phase == LeasePhase.START_PENDING)
            current.copy(
                leaseTransaction = transaction.copy(
                    phase = LeasePhase.LEASE_ACQUIRED,
                    leaseId = leaseId.also(AndroidRecoveryEnvelopeCodec::validateSafeValue),
                ),
            )
        }
    }

    fun activateCheckpoint(
        expectedGeneration: Long,
    ): RecoveryStoreResult<AndroidRecoveryEnvelope> = synchronized(gate) {
        mutateTransaction(expectedGeneration) { current, transaction ->
            require(transaction.phase in setOf(
                LeasePhase.LEASE_ACQUIRED,
                LeasePhase.ACTIVE_CHECKPOINT,
            ))
            require(!transaction.leaseId.isNullOrBlank())
            val nextDiagnosticsEpisodeId = requireNotNull(
                nextAndroidDiagnosticsEpisodeId(
                    current.intent.diagnosticsEpisodeId,
                    current.intent.generation,
                ),
            )
            current.copy(
                intent = current.intent.copy(
                    diagnosticsEpisodeId = nextDiagnosticsEpisodeId,
                    armedHistory = true,
                    retry = AndroidRetryState(),
                ),
                leaseTransaction = transaction.copy(phase = LeasePhase.ACTIVE_CHECKPOINT),
            )
        }
    }

    fun recordFailure(
        expectedGeneration: Long,
        errorCode: String,
        nextRetryAtUnix: Long?,
        scheduledDelaySeconds: Long? = null,
        serviceRecoveryUsed: Boolean? = null,
        profileRetryUsed: Boolean? = null,
        reconcileOnceUsed: Boolean? = null,
        pendingAction: String? = null,
    ): RecoveryStoreResult<AndroidRecoveryEnvelope> = synchronized(gate) {
        val currentResult = readLocked()
        if (currentResult is RecoveryStoreResult.Failure) return@synchronized currentResult
        val current = (currentResult as RecoveryStoreResult.Success).value
        if (current.intent.generation != expectedGeneration) return@synchronized generationConflict()
        val safeCode = try {
            errorCode.also(AndroidRecoveryEnvelopeCodec::validateSafeValue)
        } catch (_: Throwable) {
            return@synchronized RecoveryStoreResult.Failure("connection_intent_invalid")
        }
        persist(current.copy(intent = current.intent.copy(
            retry = current.intent.retry.copy(
                attempt = current.intent.retry.attempt.saturatingIncrement(),
                nextRetryAtUnix = nextRetryAtUnix,
                scheduledDelaySeconds = scheduledDelaySeconds,
                lastErrorCode = safeCode,
                serviceRecoveryUsed = serviceRecoveryUsed
                    ?: current.intent.retry.serviceRecoveryUsed,
                profileRetryUsed = profileRetryUsed
                    ?: current.intent.retry.profileRetryUsed,
                reconcileOnceUsed = reconcileOnceUsed
                    ?: current.intent.retry.reconcileOnceUsed,
                pendingAction = pendingAction,
                redundantTotalLossSourceStartOperationId =
                    current.intent.retry.redundantTotalLossSourceStartOperationId
                        .takeIf { pendingAction == "redundant_total_loss_restart" },
            ),
        )))
    }

    fun recordTerminalCleanupRetry(
        expectedGeneration: Long,
        nextRetryAtUnix: Long,
        scheduledDelaySeconds: Long,
    ): RecoveryStoreResult<AndroidRecoveryEnvelope> = synchronized(gate) {
        val currentResult = readLocked()
        if (currentResult is RecoveryStoreResult.Failure) return@synchronized currentResult
        val current = (currentResult as RecoveryStoreResult.Success).value
        if (current.intent.generation != expectedGeneration) return@synchronized generationConflict()
        val transaction = current.leaseTransaction
            ?: return@synchronized RecoveryStoreResult.Failure("connection_cleanup_not_pending")
        if (!current.intent.desiredActive || current.intent.retry.lastErrorCode == null ||
            current.intent.retry.pendingAction != "terminal_after_cleanup" ||
            transaction.phase !in setOf(LeasePhase.CLEANUP_PENDING, LeasePhase.STALE_CLEANUP)
        ) {
            return@synchronized RecoveryStoreResult.Failure("connection_cleanup_not_pending")
        }
        persist(current.copy(intent = current.intent.copy(
            retry = current.intent.retry.copy(
                attempt = current.intent.retry.attempt.saturatingIncrement(),
                nextRetryAtUnix = nextRetryAtUnix,
                scheduledDelaySeconds = scheduledDelaySeconds,
            ),
        )))
    }

    fun clearPendingRetryAction(
        expectedGeneration: Long,
    ): RecoveryStoreResult<AndroidRecoveryEnvelope> = synchronized(gate) {
        val currentResult = readLocked()
        if (currentResult is RecoveryStoreResult.Failure) return@synchronized currentResult
        val current = (currentResult as RecoveryStoreResult.Success).value
        if (current.intent.generation != expectedGeneration) return@synchronized generationConflict()
        persist(current.copy(intent = current.intent.copy(
            retry = current.intent.retry.copy(
                pendingAction = null,
                redundantTotalLossSourceStartOperationId = null,
            ),
        )))
    }

    fun clearCredentialProvisioningBarrier(
        expectedGeneration: Long,
    ): RecoveryStoreResult<AndroidRecoveryEnvelope> = synchronized(gate) {
        val currentResult = readLocked()
        if (currentResult is RecoveryStoreResult.Failure) return@synchronized currentResult
        val current = (currentResult as RecoveryStoreResult.Success).value
        if (current.intent.generation != expectedGeneration) return@synchronized generationConflict()
        if (current.intent.retry.lastErrorCode != "background_credential_provision_pending") {
            return@synchronized RecoveryStoreResult.Success(current)
        }
        persist(current.copy(intent = current.intent.copy(
            retry = current.intent.retry.copy(
                attempt = 0,
                nextRetryAtUnix = null,
                scheduledDelaySeconds = null,
                lastErrorCode = null,
            ),
        )))
    }

    fun replaceStartOperation(
        expectedGeneration: Long,
        replay: AndroidStartReplay,
        errorCode: String,
        nextRetryAtUnix: Long,
        scheduledDelaySeconds: Long,
    ): RecoveryStoreResult<AndroidRecoveryEnvelope> = synchronized(gate) {
        val currentResult = readLocked()
        if (currentResult is RecoveryStoreResult.Failure) return@synchronized currentResult
        val current = (currentResult as RecoveryStoreResult.Success).value
        if (current.intent.generation != expectedGeneration) return@synchronized generationConflict()
        val transaction = current.leaseTransaction
            ?: return@synchronized RecoveryStoreResult.Failure("connection_transaction_unavailable")
        val normalized = try {
            normalizeReplay(replay)
        } catch (_: Throwable) {
            return@synchronized RecoveryStoreResult.Failure("connection_intent_invalid")
        }
        persist(current.copy(
            intent = current.intent.copy(retry = current.intent.retry.copy(
                attempt = current.intent.retry.attempt.saturatingIncrement(),
                nextRetryAtUnix = nextRetryAtUnix,
                scheduledDelaySeconds = scheduledDelaySeconds,
                lastErrorCode = errorCode.also(AndroidRecoveryEnvelopeCodec::validateSafeValue),
                pendingAction = "validate_capability",
                redundantTotalLossSourceStartOperationId = null,
            )),
            leaseTransaction = transaction.copy(
                phase = LeasePhase.START_PENDING,
                leaseId = null,
                stopOperationId = null,
                replay = normalized,
                localStopPending = false,
            ),
        ), newStart = current.intent.desiredActive && normalized.startOperationId != transaction.startOperationId)
    }

    fun closeAuthoritativeStartAndRestart(
        expectedGeneration: Long,
        replay: AndroidStartReplay,
        errorCode: String,
        nextRetryAtUnix: Long,
        scheduledDelaySeconds: Long,
    ): RecoveryStoreResult<AndroidRecoveryEnvelope> = synchronized(gate) {
        val currentResult = readLocked()
        if (currentResult is RecoveryStoreResult.Failure) return@synchronized currentResult
        val current = (currentResult as RecoveryStoreResult.Success).value
        if (current.intent.generation != expectedGeneration) return@synchronized generationConflict()
        val transaction = current.leaseTransaction
            ?: return@synchronized RecoveryStoreResult.Failure("connection_transaction_unavailable")
        if (!current.intent.desiredActive || transaction.phase != LeasePhase.START_PENDING ||
            transaction.leaseId != null
        ) {
            return@synchronized RecoveryStoreResult.Failure("connection_start_not_pending")
        }
        val normalized = try {
            normalizeReplay(replay)
        } catch (_: Throwable) {
            return@synchronized RecoveryStoreResult.Failure("connection_intent_invalid")
        }
        persist(current.copy(
            intent = current.intent.copy(retry = current.intent.retry.copy(
                attempt = current.intent.retry.attempt.saturatingIncrement(),
                nextRetryAtUnix = nextRetryAtUnix,
                scheduledDelaySeconds = scheduledDelaySeconds,
                lastErrorCode = errorCode.also(AndroidRecoveryEnvelopeCodec::validateSafeValue),
                pendingAction = "validate_capability",
                redundantTotalLossSourceStartOperationId = null,
            )),
            leaseTransaction = transaction.copy(
                replay = normalized,
                localStopPending = false,
            ),
        ), newStart = current.intent.desiredActive && normalized.startOperationId != transaction.startOperationId)
    }

    fun scheduleProfileRetryAfterCleanup(
        expectedGeneration: Long,
        leaseId: String,
        stopOperationId: String,
        errorCode: String,
        nextRetryAtUnix: Long,
        scheduledDelaySeconds: Long,
    ): RecoveryStoreResult<AndroidRecoveryEnvelope> = synchronized(gate) {
        val currentResult = readLocked()
        if (currentResult is RecoveryStoreResult.Failure) return@synchronized currentResult
        val current = (currentResult as RecoveryStoreResult.Success).value
        if (current.intent.generation != expectedGeneration) return@synchronized generationConflict()
        val transaction = current.leaseTransaction
            ?: return@synchronized RecoveryStoreResult.Failure("connection_transaction_unavailable")
        val normalizedLeaseId = try {
            leaseId.also(AndroidRecoveryEnvelopeCodec::validateSafeValue)
        } catch (_: Throwable) {
            return@synchronized RecoveryStoreResult.Failure("connection_intent_invalid")
        }
        if (!current.intent.desiredActive || transaction.leaseId != normalizedLeaseId ||
            transaction.phase !in setOf(LeasePhase.LEASE_ACQUIRED, LeasePhase.ACTIVE_CHECKPOINT)
        ) {
            return@synchronized RecoveryStoreResult.Failure("connection_cleanup_not_pending")
        }
        persist(current.copy(
            intent = current.intent.copy(retry = current.intent.retry.copy(
                attempt = current.intent.retry.attempt.saturatingIncrement(),
                nextRetryAtUnix = nextRetryAtUnix,
                scheduledDelaySeconds = scheduledDelaySeconds,
                lastErrorCode = errorCode.also(AndroidRecoveryEnvelopeCodec::validateSafeValue),
                profileRetryUsed = true,
                pendingAction = "new_operation_after_cleanup",
            )),
            leaseTransaction = transaction.copy(
                phase = LeasePhase.CLEANUP_PENDING,
                stopOperationId = stopOperationId.also(
                    AndroidRecoveryEnvelopeCodec::validateSafeValue,
                ),
                localStopPending = true,
            ),
        ))
    }

    fun scheduleStalledRecovery(
        expectedGeneration: Long,
        leaseId: String,
        stopOperationId: String,
        dynamicPoolBacked: Boolean,
        nowUnix: Long,
    ): RecoveryStoreResult<AndroidRecoveryEnvelope> = synchronized(gate) {
        val currentResult = readLocked()
        if (currentResult is RecoveryStoreResult.Failure) return@synchronized currentResult
        val current = (currentResult as RecoveryStoreResult.Success).value
        if (current.intent.generation != expectedGeneration) return@synchronized generationConflict()
        val transaction = current.leaseTransaction
            ?: return@synchronized RecoveryStoreResult.Failure("connection_transaction_unavailable")
        if (transaction.phase == LeasePhase.CLEANUP_PENDING &&
            transaction.leaseId == leaseId &&
            current.intent.retry.pendingAction == "new_operation_after_cleanup" &&
            current.intent.retry.lastErrorCode == "tunnel_data_plane_stalled"
        ) {
            return@synchronized RecoveryStoreResult.Success(current)
        }
        if (!current.intent.desiredActive || !current.intent.armedHistory ||
            transaction.phase != LeasePhase.ACTIVE_CHECKPOINT || transaction.leaseId != leaseId
        ) {
            return@synchronized RecoveryStoreResult.Failure("connection_stall_not_active")
        }
        val safeLease = try {
            leaseId.also(AndroidRecoveryEnvelopeCodec::validateSafeValue)
        } catch (_: Throwable) {
            return@synchronized RecoveryStoreResult.Failure("connection_intent_invalid")
        }
        val safeStop = try {
            stopOperationId.also(AndroidRecoveryEnvelopeCodec::validateSafeValue)
        } catch (_: Throwable) {
            return@synchronized RecoveryStoreResult.Failure("connection_intent_invalid")
        }
        val nextEpisodeId = nextAndroidDiagnosticsEpisodeId(
            current.intent.diagnosticsEpisodeId,
            current.intent.generation,
        ) ?: return@synchronized RecoveryStoreResult.Failure(
            "connection_diagnostics_episode_exhausted",
        )
        persist(current.copy(
            intent = current.intent.copy(
                diagnosticsEpisodeId = nextEpisodeId,
                retry = AndroidRetryState(
                    nextRetryAtUnix = nowUnix.coerceAtLeast(0),
                    scheduledDelaySeconds = 0,
                    lastErrorCode = "tunnel_data_plane_stalled",
                    pendingAction = "new_operation_after_cleanup",
                ),
            ),
            leaseTransaction = transaction.copy(
                phase = LeasePhase.CLEANUP_PENDING,
                leaseId = safeLease,
                stopOperationId = safeStop,
                localStopPending = true,
                cleanupFailureCode = if (dynamicPoolBacked) {
                    "tunnel_data_plane_stalled"
                } else {
                    null
                },
            ),
        ))
    }

    fun scheduleTerminalAfterCleanup(
        expectedGeneration: Long,
        leaseId: String,
        stopOperationId: String,
        errorCode: String,
    ): RecoveryStoreResult<AndroidRecoveryEnvelope> = synchronized(gate) {
        val currentResult = readLocked()
        if (currentResult is RecoveryStoreResult.Failure) return@synchronized currentResult
        val current = (currentResult as RecoveryStoreResult.Success).value
        if (current.intent.generation != expectedGeneration) return@synchronized generationConflict()
        val transaction = current.leaseTransaction
            ?: return@synchronized RecoveryStoreResult.Failure("connection_transaction_unavailable")
        val normalizedLeaseId = try {
            leaseId.also(AndroidRecoveryEnvelopeCodec::validateSafeValue)
        } catch (_: Throwable) {
            return@synchronized RecoveryStoreResult.Failure("connection_intent_invalid")
        }
        if (!current.intent.desiredActive || !current.intent.armedHistory ||
            transaction.leaseId != normalizedLeaseId ||
            transaction.phase !in setOf(
                LeasePhase.LEASE_ACQUIRED,
                LeasePhase.ACTIVE_CHECKPOINT,
                LeasePhase.CLEANUP_PENDING,
                LeasePhase.STALE_CLEANUP,
            )
        ) {
            return@synchronized RecoveryStoreResult.Failure("connection_cleanup_not_pending")
        }
        persist(current.copy(
            intent = current.intent.copy(retry = current.intent.retry.copy(
                attempt = current.intent.retry.attempt.saturatingIncrement(),
                nextRetryAtUnix = null,
                scheduledDelaySeconds = null,
                lastErrorCode = errorCode.also(AndroidRecoveryEnvelopeCodec::validateSafeValue),
                pendingAction = "terminal_after_cleanup",
            )),
            leaseTransaction = transaction.copy(
                phase = LeasePhase.CLEANUP_PENDING,
                stopOperationId = transaction.stopOperationId ?: stopOperationId.also(
                    AndroidRecoveryEnvelopeCodec::validateSafeValue,
                ),
                localStopPending = true,
            ),
        ))
    }

    fun scheduleInitialTerminalAfterCleanup(
        expectedGeneration: Long,
        leaseId: String,
        stopOperationId: String,
        errorCode: String,
    ): RecoveryStoreResult<AndroidRecoveryEnvelope> = synchronized(gate) {
        val currentResult = readLocked()
        if (currentResult is RecoveryStoreResult.Failure) return@synchronized currentResult
        val current = (currentResult as RecoveryStoreResult.Success).value
        if (current.intent.generation != expectedGeneration) return@synchronized generationConflict()
        val transaction = current.leaseTransaction
            ?: return@synchronized RecoveryStoreResult.Failure("connection_transaction_unavailable")
        val normalizedLeaseId = try {
            leaseId.also(AndroidRecoveryEnvelopeCodec::validateSafeValue)
        } catch (_: Throwable) {
            return@synchronized RecoveryStoreResult.Failure("connection_intent_invalid")
        }
        if (!current.intent.desiredActive || current.intent.armedHistory ||
            transaction.leaseId != normalizedLeaseId ||
            transaction.phase !in setOf(
                LeasePhase.LEASE_ACQUIRED,
                LeasePhase.CLEANUP_PENDING,
                LeasePhase.STALE_CLEANUP,
            )
        ) {
            return@synchronized RecoveryStoreResult.Failure("connection_cleanup_not_pending")
        }
        persist(current.copy(
            intent = current.intent.copy(
                desiredActive = false,
                retry = current.intent.retry.copy(
                    attempt = current.intent.retry.attempt.saturatingIncrement(),
                    nextRetryAtUnix = null,
                    scheduledDelaySeconds = null,
                    lastErrorCode = errorCode.also(
                        AndroidRecoveryEnvelopeCodec::validateSafeValue,
                    ),
                    terminalDiagnosticPending = true,
                    pendingAction = "initial_terminal_report_pending",
                    redundantTotalLossSourceStartOperationId = null,
                ),
            ),
            leaseTransaction = transaction.copy(
                phase = LeasePhase.CLEANUP_PENDING,
                stopOperationId = transaction.stopOperationId ?: stopOperationId.also(
                    AndroidRecoveryEnvelopeCodec::validateSafeValue,
                ),
                localStopPending = true,
            ),
        ))
    }

    fun scheduleInitialTerminalReconcile(
        expectedGeneration: Long,
        errorCode: String,
    ): RecoveryStoreResult<AndroidRecoveryEnvelope> = synchronized(gate) {
        val currentResult = readLocked()
        if (currentResult is RecoveryStoreResult.Failure) return@synchronized currentResult
        val current = (currentResult as RecoveryStoreResult.Success).value
        if (current.intent.generation != expectedGeneration) return@synchronized generationConflict()
        val transaction = current.leaseTransaction
            ?: return@synchronized RecoveryStoreResult.Failure("connection_transaction_unavailable")
        if (!current.intent.desiredActive || current.intent.armedHistory ||
            transaction.phase != LeasePhase.START_PENDING || transaction.leaseId != null
        ) {
            return@synchronized RecoveryStoreResult.Failure("connection_start_not_pending")
        }
        val safeCode = try {
            errorCode.also(AndroidRecoveryEnvelopeCodec::validateSafeValue)
        } catch (_: Throwable) {
            return@synchronized RecoveryStoreResult.Failure("connection_intent_invalid")
        }
        val nextGeneration = expectedGeneration.checkedIncrement()
            ?: return@synchronized RecoveryStoreResult.Failure(
                "connection_intent_generation_exhausted",
            )
        persist(current.copy(
            intent = current.intent.copy(
                generation = nextGeneration,
                desiredActive = false,
                retry = current.intent.retry.copy(
                    attempt = current.intent.retry.attempt.saturatingIncrement(),
                    nextRetryAtUnix = null,
                    scheduledDelaySeconds = null,
                    lastErrorCode = safeCode,
                    terminalDiagnosticPending = true,
                    pendingAction = "initial_terminal_report_pending",
                    redundantTotalLossSourceStartOperationId = null,
                ),
            ),
            leaseTransaction = transaction.copy(generation = nextGeneration),
        ))
    }

    fun acknowledgeInitialTerminalDiagnostic(
        expectedGeneration: Long,
        expectedDiagnosticsEpisodeId: Long? = null,
    ): RecoveryStoreResult<AndroidRecoveryEnvelope> = synchronized(gate) {
        val currentResult = readLocked()
        if (currentResult is RecoveryStoreResult.Failure) return@synchronized currentResult
        val current = (currentResult as RecoveryStoreResult.Success).value
        if (current.intent.generation != expectedGeneration) return@synchronized generationConflict()
        if (expectedDiagnosticsEpisodeId != null &&
            current.intent.diagnosticsEpisodeId != expectedDiagnosticsEpisodeId
        ) {
            return@synchronized generationConflict()
        }
        if (current.intent.desiredActive || current.intent.armedHistory ||
            current.intent.retry.lastErrorCode == null ||
            !current.intent.retry.terminalDiagnosticPending ||
            current.intent.retry.pendingAction != "initial_terminal_report_pending"
        ) {
            return@synchronized RecoveryStoreResult.Failure("connection_terminal_not_pending")
        }
        persist(current.copy(intent = current.intent.copy(retry = current.intent.retry.copy(
            terminalDiagnosticPending = false,
            pendingAction = "initial_terminal_after_cleanup",
        ))))
    }

    fun requireCleanup(
        expectedGeneration: Long,
        leaseId: String,
        stopOperationId: String,
        restartIfDesired: Boolean = false,
    ): RecoveryStoreResult<AndroidRecoveryEnvelope> = synchronized(gate) {
        mutateTransaction(expectedGeneration) { current, transaction ->
            val normalizedLease = leaseId.also(AndroidRecoveryEnvelopeCodec::validateSafeValue)
            val existingLease = transaction.leaseId
            require(existingLease == null || existingLease == normalizedLease)
            current.copy(
                intent = if (restartIfDesired && current.intent.desiredActive) {
                    current.intent.copy(retry = current.intent.retry.copy(
                        pendingAction = "new_operation_after_cleanup",
                    ))
                } else {
                    current.intent
                },
                leaseTransaction = transaction.copy(
                    bootCount = current.intent.bootCount,
                    phase = LeasePhase.CLEANUP_PENDING,
                    leaseId = normalizedLease,
                    stopOperationId = transaction.stopOperationId ?: stopOperationId.also(
                        AndroidRecoveryEnvelopeCodec::validateSafeValue,
                    ),
                    localStopPending = true,
                ),
            )
        }
    }

    fun completeCleanup(
        expectedGeneration: Long,
    ): RecoveryStoreResult<AndroidRecoveryEnvelope> = synchronized(gate) {
        val currentResult = readLocked()
        if (currentResult is RecoveryStoreResult.Failure) return@synchronized currentResult
        val current = (currentResult as RecoveryStoreResult.Success).value
        if (current.intent.generation != expectedGeneration) return@synchronized generationConflict()
        val transaction = current.leaseTransaction
            ?: return@synchronized RecoveryStoreResult.Success(current)
        if (transaction.phase !in setOf(LeasePhase.CLEANUP_PENDING, LeasePhase.STALE_CLEANUP)) {
            return@synchronized RecoveryStoreResult.Failure("connection_cleanup_not_pending")
        }
        persist(if (current.intent.desiredActive) {
            current.copy(leaseTransaction = null)
        } else {
            clearDisarmedEpisode(current)
        })
    }

    fun completeCleanupAsTerminal(
        expectedGeneration: Long,
    ): RecoveryStoreResult<AndroidRecoveryEnvelope> = synchronized(gate) {
        val currentResult = readLocked()
        if (currentResult is RecoveryStoreResult.Failure) return@synchronized currentResult
        val current = (currentResult as RecoveryStoreResult.Success).value
        if (current.intent.generation != expectedGeneration) return@synchronized generationConflict()
        val transaction = current.leaseTransaction
            ?: return@synchronized RecoveryStoreResult.Failure("connection_cleanup_not_pending")
        if (!current.intent.desiredActive || current.intent.retry.lastErrorCode == null ||
            current.intent.retry.pendingAction != "terminal_after_cleanup" ||
            transaction.phase !in setOf(LeasePhase.CLEANUP_PENDING, LeasePhase.STALE_CLEANUP)
        ) {
            return@synchronized RecoveryStoreResult.Failure("connection_cleanup_not_pending")
        }
        persist(current.copy(
            intent = current.intent.copy(retry = current.intent.retry.copy(
                nextRetryAtUnix = null,
                scheduledDelaySeconds = null,
                pendingAction = null,
            )),
            leaseTransaction = null,
        ))
    }

    fun completeInitialTerminalCleanup(
        expectedGeneration: Long,
    ): RecoveryStoreResult<AndroidRecoveryEnvelope> = synchronized(gate) {
        val currentResult = readLocked()
        if (currentResult is RecoveryStoreResult.Failure) return@synchronized currentResult
        val current = (currentResult as RecoveryStoreResult.Success).value
        if (current.intent.generation != expectedGeneration) return@synchronized generationConflict()
        val transaction = current.leaseTransaction
            ?: return@synchronized RecoveryStoreResult.Failure("connection_cleanup_not_pending")
        // An initial failure before lease acquisition still owns a START_PENDING
        // operation. The coordinator confirms its cancellation before this call.
        val cancellablePhase = transaction.phase in setOf(LeasePhase.CLEANUP_PENDING, LeasePhase.STALE_CLEANUP) ||
            (transaction.phase == LeasePhase.START_PENDING && transaction.leaseId == null)
        if (current.intent.desiredActive || current.intent.armedHistory ||
            current.intent.retry.pendingAction != "initial_terminal_after_cleanup" ||
            !cancellablePhase
        ) {
            return@synchronized RecoveryStoreResult.Failure("connection_cleanup_not_pending")
        }
        persist(clearDisarmedEpisode(current))
    }

    fun completeCleanupAndRestart(
        expectedGeneration: Long,
        replay: AndroidStartReplay,
    ): RecoveryStoreResult<AndroidRecoveryEnvelope> = synchronized(gate) {
        val currentResult = readLocked()
        if (currentResult is RecoveryStoreResult.Failure) return@synchronized currentResult
        val current = (currentResult as RecoveryStoreResult.Success).value
        if (current.intent.generation != expectedGeneration) return@synchronized generationConflict()
        val transaction = current.leaseTransaction
            ?: return@synchronized RecoveryStoreResult.Failure("connection_cleanup_not_pending")
        if (!current.intent.desiredActive ||
            transaction.phase !in setOf(LeasePhase.CLEANUP_PENDING, LeasePhase.STALE_CLEANUP)
        ) {
            return@synchronized RecoveryStoreResult.Failure("connection_cleanup_not_pending")
        }
        val normalized = try {
            normalizeReplay(replay)
        } catch (_: Throwable) {
            return@synchronized RecoveryStoreResult.Failure("connection_intent_invalid")
        }
        persist(current.copy(
            intent = current.intent.copy(
                retry = current.intent.retry.copy(pendingAction = "validate_capability"),
            ),
            leaseTransaction = AndroidLeaseTransaction(
                generation = current.intent.generation,
                bootCount = current.intent.bootCount,
                phase = LeasePhase.START_PENDING,
                leaseId = null,
                stopOperationId = null,
                replay = normalized,
                localStopPending = false,
            ),
        ), newStart = current.intent.desiredActive && normalized.startOperationId != transaction.startOperationId)
    }

    fun completeCancelledStart(
        expectedGeneration: Long,
    ): RecoveryStoreResult<AndroidRecoveryEnvelope> = synchronized(gate) {
        val currentResult = readLocked()
        if (currentResult is RecoveryStoreResult.Failure) return@synchronized currentResult
        val current = (currentResult as RecoveryStoreResult.Success).value
        if (current.intent.generation != expectedGeneration) return@synchronized generationConflict()
        val transaction = current.leaseTransaction
            ?: return@synchronized RecoveryStoreResult.Success(current)
        if (transaction.phase != LeasePhase.START_PENDING || transaction.leaseId != null) {
            return@synchronized RecoveryStoreResult.Failure("connection_start_not_pending")
        }
        if (current.intent.desiredActive) {
            return@synchronized RecoveryStoreResult.Failure("connection_intent_still_active")
        }
        persist(clearDisarmedEpisode(current))
    }

    private fun clearDisarmedEpisode(current: AndroidRecoveryEnvelope) = current.copy(
        lastCompletedStartOperationId = current.quickStartScopeOperationId,
        intent = current.intent.copy(
            desiredActive = false,
            armedHistory = false,
            template = null,
            retry = AndroidRetryState(),
        ),
        leaseTransaction = null,
    )

    private fun mutateTransaction(
        expectedGeneration: Long,
        mutation: (AndroidRecoveryEnvelope, AndroidLeaseTransaction) -> AndroidRecoveryEnvelope,
    ): RecoveryStoreResult<AndroidRecoveryEnvelope> {
        val currentResult = readLocked()
        if (currentResult is RecoveryStoreResult.Failure) return currentResult
        val current = (currentResult as RecoveryStoreResult.Success).value
        if (current.intent.generation != expectedGeneration) return generationConflict()
        val transaction = current.leaseTransaction
            ?: return RecoveryStoreResult.Failure("connection_transaction_unavailable")
        if (transaction.generation != expectedGeneration) return generationConflict()
        val next = try {
            mutation(current, transaction)
        } catch (_: Throwable) {
            return RecoveryStoreResult.Failure("connection_transaction_invalid")
        }
        return persist(next)
    }

    private fun readLocked(): RecoveryStoreResult<AndroidRecoveryEnvelope> {
        val plaintext = try {
            backend.read()
        } catch (_: EncryptedRecordCorruptException) {
            // A damaged encrypted record may still contain unfinished accepted cleanup.
            // Preserve it and deny admission; replacing it would silently evict that work.
            return RecoveryStoreResult.Failure("recovery_record_corrupt")
        } catch (_: Throwable) {
            return RecoveryStoreResult.Failure("recovery_record_read_failed")
        }
        val bootCount = bootIdentity.bootCount()
        if (plaintext == null) {
            return if (bootCount == null) {
                RecoveryStoreResult.Failure("boot_identity_unavailable")
            } else {
                RecoveryStoreResult.Success(AndroidRecoveryEnvelope.empty(bootCount))
            }
        }
        val current = try {
            AndroidRecoveryEnvelopeCodec.decode(plaintext)
        } catch (_: Throwable) {
            return RecoveryStoreResult.Failure("recovery_record_corrupt")
        } finally {
            plaintext.fill(0)
        }
        if (bootCount == null) {
            val failClosed = staleAfterBootChange(current, current.intent.bootCount)
            return persistFailClosed(failClosed, "boot_identity_unavailable")
        }
        val liveTransactionBootMismatch = current.leaseTransaction?.let {
            it.phase != LeasePhase.STALE_CLEANUP && it.bootCount != bootCount
        } == true
        if (current.intent.bootCount != bootCount || liveTransactionBootMismatch
        ) {
            return persist(staleAfterBootChange(current, bootCount))
        }
        return RecoveryStoreResult.Success(current)
    }

    private fun persist(
        envelope: AndroidRecoveryEnvelope,
        newStart: Boolean = false,
    ): RecoveryStoreResult<AndroidRecoveryEnvelope> {
        // Record the start in the same commit as desiredActive. Android can kill
        // the process before a tile projection or a foreground status is written.
        val saved = when {
            !envelope.intent.desiredActive && envelope.armedAtMillis != null -> envelope.copy(armedAtMillis = null)
            newStart && envelope.armedAtMillis == null -> envelope.copy(armedAtMillis = nowMillis())
            else -> envelope
        }
        val plaintext = try {
            AndroidRecoveryEnvelopeCodec.encode(saved)
        } catch (_: Throwable) {
            // Reject an invalid transition without killing the VPN executor or
            // replacing the last valid recovery record with an empty one.
            return RecoveryStoreResult.Failure(
                if (envelope.redundantTransaction != null) "redundant_recovery_invalid"
                else "connection_intent_invalid",
            )
        }
        return try {
            if (backend.write(plaintext)) {
                if (newStart) ru.nelomai.client.RuntimeProcessSelection.recordVpnStart()
                RecoveryStoreResult.Success(saved)
            } else {
                RecoveryStoreResult.Failure("recovery_record_write_failed")
            }
        } catch (_: Throwable) {
            RecoveryStoreResult.Failure("recovery_record_write_failed")
        } finally {
            plaintext.fill(0)
        }
    }

    private fun persistFailClosed(
        envelope: AndroidRecoveryEnvelope,
        failureCode: String,
    ): RecoveryStoreResult.Failure = when (persist(envelope)) {
        is RecoveryStoreResult.Success -> RecoveryStoreResult.Failure(failureCode)
        is RecoveryStoreResult.Failure -> RecoveryStoreResult.Failure("recovery_record_write_failed")
    }

    private fun staleAfterBootChange(
        current: AndroidRecoveryEnvelope,
        bootCount: Long,
    ): AndroidRecoveryEnvelope {
        val nextGeneration = current.intent.generation.checkedIncrement()
            ?: current.intent.generation
        return current.copy(
            pendingQuickStart = null,
            intent = current.intent.copy(
                generation = nextGeneration,
                bootCount = bootCount,
                desiredActive = false,
                retry = AndroidRetryState(),
            ),
            leaseTransaction = current.leaseTransaction?.copy(
                generation = nextGeneration,
                phase = LeasePhase.STALE_CLEANUP,
            ),
            // Disarm recovery work with the intent, retaining the exact session
            // and any existing Stop acknowledgement for the cleanup owner.
            redundantTransaction = current.redundantTransaction?.let { transaction ->
                transaction.copy(
                    desiredActive = false,
                    candidateLeaseId = null,
                    candidateSlot = null,
                    retry = transaction.retry.clearPendingNativeSwitch().copy(
                        roleObservationPending = false,
                        pendingRoleLeaseId = null,
                        pendingRoleReason = null,
                        acquirePending = false,
                        acquireOperationId = null,
                        acquireReplaceLeaseId = null,
                        standbyReleasePending = false,
                        sessionStalledRecorded = false,
                        totalLossRestartReplay = null,
                        totalLossIntentGeneration = null,
                        totalLossSourceStartOperationId = null,
                    ),
                )
            },
        )
    }

    private fun normalizeTemplate(template: AndroidIntentTemplate): AndroidIntentTemplate {
        val normalized = template.copy(
            deviceId = UUID.fromString(template.deviceId).toString(),
            accountScope = template.accountScope.also(
                AndroidRecoveryEnvelopeCodec::validateSafeValue,
            ),
        )
        require(normalized.layer in setOf("tic", "stray"))
        require(normalized.ticConnectionMode in setOf("personal", "dynamic"))
        require(normalized.routeMode in setOf("standalone", "via_tak"))
        require(normalized.egressMode in setOf("ipv4", "prefer_ipv6"))
        return normalized
    }

    private fun normalizeReplay(replay: AndroidStartReplay): AndroidStartReplay {
        AndroidRecoveryEnvelopeCodec.validateSafeValue(replay.startOperationId)
        AndroidRecoveryEnvelopeCodec.validateSafeValue(replay.requestFingerprint)
        require(replay.contractVersion > 0)
        return replay
    }

    private fun generationConflict() =
        RecoveryStoreResult.Failure("connection_intent_generation_conflict")

    private fun Long.checkedIncrement(): Long? = if (this == Long.MAX_VALUE) null else this + 1
    private fun Int.saturatingIncrement(): Int = if (this == Int.MAX_VALUE) this else this + 1

}

internal fun nextAndroidDiagnosticsEpisodeId(
    currentDiagnosticsEpisodeId: Long,
    nextRecoveryGeneration: Long,
): Long? {
    require(currentDiagnosticsEpisodeId >= 0)
    require(nextRecoveryGeneration >= 0)
    val incremented = if (currentDiagnosticsEpisodeId == Long.MAX_VALUE) {
        return null
    } else {
        currentDiagnosticsEpisodeId + 1
    }
    return maxOf(incremented, nextRecoveryGeneration)
}
