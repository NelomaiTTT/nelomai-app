package ru.nelomai.tunnel

import android.app.ActivityManager
import android.app.ApplicationExitInfo
import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.ComponentName
import android.content.Context
import android.os.Build
import android.os.Debug
import android.os.Process
import android.os.SystemClock
import android.system.Os
import android.system.OsConstants
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.InputStream
import java.io.RandomAccessFile
import java.nio.charset.StandardCharsets
import java.time.Instant
import java.util.UUID
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.zip.GZIPInputStream
import java.util.zip.GZIPOutputStream
import org.json.JSONArray
import org.json.JSONObject

private const val AUTOMATIC_DIAGNOSTICS_PREFERENCES = "nelomai-automatic-diagnostics"
private const val AUTOMATIC_DIAGNOSTICS_DIRECTORY = "diagnostics/automatic"
private const val PENDING_DIRECTORY = "pending"
private const val SENT_DIRECTORY = "sent"
private const val START_FAILURE_DIRECTORY = "start-failures"
private const val REPORT_SUFFIX = ".json.gz"
private const val START_FAILURE_REQUEST_SUFFIX = ".json"
private const val MEMORY_TIMELINE_FILE = "memory-timeline.jsonl"
private const val CHECKPOINT_INTERVAL_SECONDS = 6 * 60 * 60L
private val MEMORY_SAMPLE_DELAYS_SECONDS = automaticDiagnosticsMemorySampleDelaysSeconds().toLongArray()
private const val MEMORY_GROWTH_POLL_SECONDS = 30L
private const val MEMORY_GROWTH_THRESHOLD_BYTES = 64L * 1024L * 1024L
private const val MAX_MEMORY_TIMELINE_SAMPLES = 32
private const val MAX_MEMORY_TIMELINE_FILE_BYTES = 128 * 1024L
private const val MAX_START_FAILURE_MEMORY_SNAPSHOT_BYTES =
    MAX_MEMORY_TIMELINE_FILE_BYTES + 2
private const val MAX_START_FAILURE_REQUEST_BYTES = MAX_MEMORY_TIMELINE_FILE_BYTES + 8 * 1024L
private const val NETWORK_MEMORY_SAMPLE_COOLDOWN_SECONDS = 60L
private const val UI_REMOVED_SETTLE_SECONDS = 5L
private const val START_FAILURE_WINDOW_SECONDS = 15 * 60L
private const val START_FAILURE_COOLDOWN_SECONDS = 15 * 60L
private const val SUCCESS_UPLOAD_SPACING_SECONDS = 65L
private const val MAX_SENT_REPORTS = 3
private const val MAX_APPLICATION_LOG_BYTES = 320 * 1024
private const val MAX_STARTUP_LOG_BYTES = 16 * 1024
private const val MAX_HELPER_LOG_BYTES = 64 * 1024
private const val MAX_NETWORK_INCIDENT_LOG_BYTES = 48 * 1024
private const val MAX_REPORT_BYTES = 512 * 1024
private const val MAX_LOGCAT_BYTES = 2 * 1024 * 1024
// A single UTF-8 byte can require six JSON bytes (for example, \u0001).
private const val MAX_PENDING_REPORT_BYTES = MAX_REPORT_BYTES + 6 * MAX_LOGCAT_BYTES
private const val TUNNEL_START_MEMORY_GROWTH_THRESHOLD_BYTES = 256L * 1024L * 1024L
private const val TUNNEL_START_MEMORY_ABSOLUTE_THRESHOLD_BYTES = 300L * 1024L * 1024L
private const val TUNNEL_START_MEMORY_TOP_MAPPINGS = 12
private const val AUTOMATIC_DIAGNOSTICS_JOB_ID = 0x4e444941
private val RETRY_DELAYS_SECONDS = longArrayOf(5 * 60L, 30 * 60L, 2 * 60 * 60L, 6 * 60 * 60L)

internal fun automaticDiagnosticsInterruptedSessionEnd(
    startedAt: Long,
    lastLiveAt: Long?,
    observedAt: Long,
): Long {
    val safeObservedAt = maxOf(startedAt, observedAt)
    return (lastLiveAt ?: startedAt).coerceIn(startedAt, safeObservedAt)
}

internal data class AutomaticDiagnosticsStoppedSessionSeal(
    val trigger: String,
    val endedAt: Long,
)

internal fun automaticDiagnosticsStoppedSessionSeal(
    pending: Boolean,
    pendingTrigger: String?,
    pendingEndedAt: Long?,
    startedAt: Long,
    lastLiveAt: Long?,
    observedAt: Long,
): AutomaticDiagnosticsStoppedSessionSeal {
    if (!pending) {
        return AutomaticDiagnosticsStoppedSessionSeal(
            trigger = "tunnel_interrupted",
            endedAt = automaticDiagnosticsInterruptedSessionEnd(
                startedAt,
                lastLiveAt,
                observedAt,
            ),
        )
    }
    val trigger = pendingTrigger
        ?.takeIf { it == "tunnel_stopped" || it == "tunnel_interrupted" }
        ?: "tunnel_stopped"
    return AutomaticDiagnosticsStoppedSessionSeal(
        trigger = trigger,
        endedAt = (pendingEndedAt ?: lastLiveAt ?: startedAt)
            .coerceIn(startedAt, maxOf(startedAt, observedAt)),
    )
}

internal fun automaticDiagnosticsSessionTriggerAllowed(trigger: String): Boolean = trigger in setOf(
    "tunnel_stopped",
    "tunnel_interrupted",
    "six_hour_checkpoint",
)

internal fun automaticDiagnosticsIncludeCurrentProcessMemory(trigger: String): Boolean =
    trigger != "tunnel_interrupted"

private fun automaticDiagnosticsExitReason(reason: Int): String = when (reason) {
    ApplicationExitInfo.REASON_EXIT_SELF -> "exit_self"
    ApplicationExitInfo.REASON_SIGNALED -> "signaled"
    ApplicationExitInfo.REASON_LOW_MEMORY -> "low_memory"
    ApplicationExitInfo.REASON_CRASH -> "crash"
    ApplicationExitInfo.REASON_CRASH_NATIVE -> "native_crash"
    ApplicationExitInfo.REASON_ANR -> "anr"
    ApplicationExitInfo.REASON_INITIALIZATION_FAILURE -> "initialization_failure"
    ApplicationExitInfo.REASON_PERMISSION_CHANGE -> "permission_change"
    ApplicationExitInfo.REASON_EXCESSIVE_RESOURCE_USAGE -> "excessive_resource_usage"
    ApplicationExitInfo.REASON_USER_REQUESTED -> "user_requested"
    ApplicationExitInfo.REASON_USER_STOPPED -> "user_stopped"
    ApplicationExitInfo.REASON_DEPENDENCY_DIED -> "dependency_died"
    ApplicationExitInfo.REASON_OTHER -> "other"
    ApplicationExitInfo.REASON_FREEZER -> "freezer"
    ApplicationExitInfo.REASON_PACKAGE_STATE_CHANGE -> "package_state_change"
    ApplicationExitInfo.REASON_PACKAGE_UPDATED -> "package_updated"
    else -> "unknown"
}

internal fun automaticDiagnosticsReportResourceComponents(
    trigger: String,
    processes: JSONArray,
): JSONArray = if (automaticDiagnosticsIncludeCurrentProcessMemory(trigger)) {
    automaticDiagnosticsResourceComponents(processes)
} else {
    JSONArray()
}

internal fun automaticDiagnosticsLatestLogTimestamp(
    value: String,
    startedAt: Long,
    observedAt: Long,
): Long? = value.lineSequence().mapNotNull { line ->
    runCatching {
        val payload = JSONObject(line)
        if (payload.has("timestamp_unix")) {
            payload.getLong("timestamp_unix")
        } else {
            Instant.parse(payload.getString("timestamp")).epochSecond
        }
    }.getOrNull()?.takeIf { it in startedAt..observedAt }
}.maxOrNull()

private const val KEY_SESSION_ID = "session_id"
private const val KEY_SESSION_OWNER_ID = "session_owner_id"
private const val KEY_SESSION_SEQUENCE = "session_sequence"
private const val KEY_INTERVAL_STARTED_AT = "interval_started_at"
private const val KEY_SESSION_RUNNING = "session_running"
private const val KEY_SESSION_DEVICE_ID = "session_device_id"
private const val KEY_SESSION_LEASE_ID = "session_lease_id"
private const val KEY_SESSION_LAST_LIVE_AT = "session_last_live_at"
private const val KEY_SESSION_PROCESS_ID = "session_process_id"
private const val KEY_STOPPED_SESSION_PENDING = "stopped_session_pending"
private const val KEY_STOPPED_SESSION_TRIGGER = "stopped_session_trigger"
private const val KEY_STOPPED_SESSION_ENDED_AT = "stopped_session_ended_at"
private const val KEY_STOPPED_SESSION_IDENTITY = "stopped_session_identity"
private const val KEY_PENDING_SEAL = "pending_seal"
private const val KEY_RETRY_ATTEMPT = "retry_attempt"
private const val KEY_NEXT_UPLOAD_AT = "next_upload_at"
private const val KEY_LAST_ATTEMPTED_REPORT = "last_attempted_report"
// Keep the existing preference key name for on-device compatibility.
private const val KEY_CONNECTION_INTENT_EPISODE_ID = "connection_intent_generation"
private const val KEY_CONNECTION_INTENT_REPORT_QUEUED = "connection_intent_report_queued"
private const val KEY_CONNECTION_INTENT_NOTIFICATION_SENT = "connection_intent_notification_sent"
private const val KEY_CONNECTION_INTENT_TERMINAL_OBSERVED = "connection_intent_terminal_observed"
private const val KEY_CONNECTION_INTENT_EPISODE_REVISION = "connection_intent_episode_revision"
private const val UNSCOPED_REPORT = "unscoped"
private const val CONNECTION_START_FAILURE_TRIGGER = "connection_start_failed"
private const val CONNECTION_INTENT_SLOW_TRIGGER = "connection_intent_slow_recovery"
private const val CONNECTION_INTENT_TERMINAL_TRIGGER = "connection_intent_terminal_failure"

private fun Long.saturatingIncrement(): Long = if (this == Long.MAX_VALUE) this else this + 1

internal fun automaticDiagnosticsIdentity(
    containerVersion: String,
    before: NativeOwnerScope?,
    after: NativeOwnerScope?,
): JSONObject = JSONObject().put("container_version", containerVersion).apply {
    if (before != null && before == after && before.containerVersion == containerVersion &&
        before.runtimeVersion.length <= 64 && before.runtimeContractVersion <= Int.MAX_VALUE
    ) {
        put("runtime_version", before.runtimeVersion)
        put("runtime_slot", before.slot)
        put("runtime_contract_version", before.runtimeContractVersion)
    }
}

private fun diagnosticOwnerScope(context: Context): NativeOwnerScope? = runCatching {
    val result = AndroidBackgroundCredentialStores.open(context).read()
    val envelope = (result as? CredentialStoreResult.Success)?.value ?: return@runCatching null
    envelope.ownerScope?.takeIf { scope ->
        envelope.logoutState == null && !envelope.requiresFreshProvision &&
            envelope.ownerCancelEpoch?.let { it >= scope.authEpoch } != true &&
            // Credential.ownerScope is attached for dispatch, not serialized in the token.
            // The protected envelope owns the persisted scope and fresh-provision fence.
            envelope.active?.deviceId == scope.deviceId &&
            scope.slot == AndroidRuntimeNamespace.slot && scope.runtimeVersion == AndroidRuntimeNamespace.version
    }
}.getOrNull()

private fun captureDiagnosticIdentity(context: Context): JSONObject {
    val before = diagnosticOwnerScope(context)
    val container = appVersion(context)
    return automaticDiagnosticsIdentity(container, before, diagnosticOwnerScope(context))
}

private fun JSONObject.putDiagnosticIdentity(context: Context, identity: JSONObject?) {
    // Copy only public report fields; owner family, auth epoch and generation stay private.
    val container = identity?.optString("container_version")?.takeIf(String::isNotBlank)
    // Legacy markers have no captured provenance; retain only the required app_version fallback.
    put("app_version", container ?: appVersion(context))
    container?.let { put("container_version", it) }
    for (field in listOf("runtime_version", "runtime_slot", "runtime_contract_version")) {
        identity?.opt(field)?.takeIf { it != JSONObject.NULL }?.let { put(field, it) }
    }
}

internal data class AutomaticDiagnosticsConnectionIntentActions(
    val queueReport: Boolean = false,
    val notifyUser: Boolean = false,
)

internal enum class AutomaticDiagnosticsConnectionIntentReportOutcome {
    QUEUED_THIS_EPISODE,
    ALREADY_DURABLE_THIS_EPISODE,
    SUPPRESSED_BY_POLICY,
    STORAGE_FAILED,
    ;

    val ownsEpisodeReport: Boolean
        get() = this in setOf(QUEUED_THIS_EPISODE, ALREADY_DURABLE_THIS_EPISODE)

    val allowsTerminalHandoff: Boolean
        get() = this != STORAGE_FAILED
}

private data class PendingConnectionIntentDiagnostics(
    val actions: AutomaticDiagnosticsConnectionIntentActions,
    val episodeRevision: Long,
)

internal class AutomaticDiagnosticsConnectionIntentEpisode(
    reportQueued: Boolean = false,
    notificationSent: Boolean = false,
    terminalObserved: Boolean = false,
) {
    var reportQueued = reportQueued
        private set
    var notificationSent = notificationSent
        private set
    var terminalObserved = terminalObserved
        private set

    fun observeRetry(delaySeconds: Long): AutomaticDiagnosticsConnectionIntentActions {
        if (terminalObserved) return AutomaticDiagnosticsConnectionIntentActions()
        if (delaySeconds < 300) return AutomaticDiagnosticsConnectionIntentActions()
        return AutomaticDiagnosticsConnectionIntentActions(
            queueReport = !reportQueued,
            notifyUser = !notificationSent,
        ).also {
            reportQueued = true
            notificationSent = true
        }
    }

    fun observeTerminal(): AutomaticDiagnosticsConnectionIntentActions {
        if (terminalObserved) {
            return AutomaticDiagnosticsConnectionIntentActions(queueReport = !reportQueued)
        }
        terminalObserved = true
        return AutomaticDiagnosticsConnectionIntentActions(queueReport = !reportQueued).also {
            reportQueued = true
        }
    }

    fun reset() {
        reportQueued = false
        notificationSent = false
        terminalObserved = false
    }
}

// Preserve only audited machine codes, never a backend message, URL or token.
internal fun automaticDiagnosticsStartFailureCode(errorCode: String): String = when (errorCode) {
    "temporarily_unavailable", "android_service_status_unavailable",
    "invalid_probe_results", "quick_action_plan_unavailable", "server_probes_unavailable",
    "transport_error", "android_service_dispatch_unavailable", "tunnel_start_timeout", "invalid_access_token",
    "tunnel_handshake_timeout", "background_transport_unavailable", "connection_start_failed", "connection_cleanup_pending",
    -> errorCode
    else -> automaticDiagnosticsConnectionIntentReasonClass(errorCode)
}

internal fun automaticDiagnosticsConnectionIntentReasonClass(errorCode: String): String =
    when (errorCode) {
        "network",
        "panel",
        "local_service",
        "tunnel",
        "profile",
        "authorization",
        "compatibility",
        "local_state",
        "invariant",
        "other",
        -> errorCode
        "transport_error",
        "temporarily_unavailable",
        "background_transport_unavailable",
        "server_probes_unavailable",
        "android_service_dispatch_unavailable",
        "endpoint_route_lost",
        "endpoint_route_unavailable",
        "physical_network_monitor_unavailable",
        "physical_egress_unavailable",
        "local_networks_unavailable",
        -> "network"
        "connection_unavailable",
        "candidate_unavailable",
        "configuration_fetch_failed",
        "connection_no_longer_active",
        "connection_already_active",
        "connection_release_failed",
        "probe_results_required",
        "invalid_probe_results",
        "saved_connection_unavailable",
        "connection_stall_verification_unavailable",
        "connection_stall_recycle_rate_limited",
        -> "panel"
        "service_timeout",
        "android_service_status_unavailable",
        "tunnel_service_timeout",
        "service_stopping",
        "service_unavailable",
        "udp_rebind_failed",
        "udp_rebind_timeout",
        -> "local_service"
        "tunnel_start_timeout", "tunnel_handshake_timeout", "tunnel_data_plane_stalled" -> "tunnel"
        "amneziawg_profile_mismatch",
        "awg3_profile_apply_failed",
        "awg3_profile_transform_mismatch",
        -> "profile"
        "signed_out",
        "access_expired",
        "background_credential_unavailable",
        "invalid_access_token",
        "invalid_background_token",
        "missing_background_token",
        -> "authorization"
        "update_required",
        "service_outdated",
        "unsupported_protocol",
        "missing_service_version",
        "recovery_contract_unavailable",
        -> "compatibility"
        "storage_unavailable", "clock_unavailable", "quick_state_persist_failed", "quick_action_plan_unavailable" -> "local_state"
        "operation_id_conflict",
        "request_fingerprint_mismatch",
        "invalid_background_response",
        "connection_intent_invalid",
        -> "invariant"
        else -> "other"
    }

internal fun automaticDiagnosticsConnectionIntentEvent(
    kind: String,
    errorCode: String? = null,
    attempt: Int? = null,
    delaySeconds: Long? = null,
): JSONObject {
    val safeKind = kind.takeIf {
        it in setOf(
            "started",
            "retry_scheduled",
            "network_wakeup",
            "lease_replacement_started",
            "recovered",
            "cancelled",
            "terminal_failure",
            "slow_recovery_notified",
        )
    } ?: "terminal_failure"
    return JSONObject().apply {
        put("event", "connection.intent.$safeKind")
        errorCode?.let {
            put("reason_class", automaticDiagnosticsConnectionIntentReasonClass(it))
            put("code", automaticDiagnosticsStartFailureCode(it))
        }
        attempt?.takeIf { it >= 0 }?.let { put("attempt", it) }
        delaySeconds?.takeIf { it >= 0 }?.let { put("delay_seconds", it) }
    }
}

internal fun automaticDiagnosticsSafeConnectionIntentLog(value: String): String {
    val allowedEvents = setOf(
        "connection.intent.started",
        "connection.intent.retry_scheduled",
        "connection.intent.network_wakeup",
        "connection.intent.lease_replacement_started",
        "connection.intent.recovered",
        "connection.intent.cancelled",
        "connection.intent.terminal_failure",
        "connection.intent.slow_recovery_notified",
    )
    val lines = value.lineSequence().mapNotNull { line ->
        val source = runCatching { JSONObject(line) }.getOrNull() ?: return@mapNotNull null
        if (source.optString("event") == KillSwitchDiagnostic.EVENT) {
            return@mapNotNull KillSwitchDiagnostic.sanitized(source)?.toString()
        }
        if (source.optString("event") == "service.local_stop_forced") {
            if (source.optString("code") != "local_teardown_timeout") return@mapNotNull null
            return@mapNotNull JSONObject().apply {
                put("event", "service.local_stop_forced")
                put("code", "local_teardown_timeout")
                runCatching { Instant.parse(source.optString("timestamp")).toString() }
                    .getOrNull()?.let { put("timestamp", it) }
            }.toString()
        }
        val event = source.optString("event").takeIf(allowedEvents::contains)
            ?: return@mapNotNull null
        JSONObject().apply {
            source.optString("timestamp").takeIf(String::isNotBlank)?.let {
                put("timestamp", it.take(40))
            }
            put("event", event)
            if (source.has("code")) {
                put("code", automaticDiagnosticsStartFailureCode(source.optString("code")))
            }
            if (source.has("reason_class")) {
                put(
                    "reason_class",
                    automaticDiagnosticsConnectionIntentReasonClass(
                        source.optString("reason_class"),
                    ),
                )
            }
            source.optInt("attempt", -1).takeIf { it >= 0 }?.let { put("attempt", it) }
            source.optLong("delay_seconds", -1).takeIf { it >= 0 }?.let {
                put("delay_seconds", it)
            }
        }.toString()
    }.toList()
    return if (lines.isEmpty()) "" else lines.joinToString("\n", postfix = "\n")
}

internal fun automaticDiagnosticsRedundantSnapshot(
    state: String?,
    nativeMetrics: String?,
    transitionCount: Long,
    failoverCount: Long,
    recoveryCount: Long,
    replacementCount: Long,
): JSONObject {
    val source = nativeMetrics?.let { runCatching { JSONObject(it) }.getOrNull() }
    val slots = source?.optJSONArray("slots")
    val safeSlots = JSONArray()
    if (slots != null) {
        for (index in 0 until minOf(slots.length(), 2)) {
            val slot = slots.optJSONObject(index) ?: continue
            safeSlots.put(JSONObject().apply {
                put("slot", slot.optInt("slot", index).coerceIn(0, 1))
                put("admitted", slot.optBoolean("admitted", false))
                put(
                    "latest_handshake_at_unix_ms",
                    slot.optLong("latest_handshake_at_unix_ms", 0L).coerceAtLeast(0L),
                )
                val telemetry = slot.optJSONObject("telemetry")
                put("telemetry", JSONObject().apply {
                    REDUNDANT_TELEMETRY_COUNTERS.forEach { key ->
                        telemetry?.takeIf { it.has(key) }?.let {
                            put(key, it.optLong(key, 0L).coerceAtLeast(0L))
                        }
                    }
                })
            })
        }
    }
    val dispatcher = source?.optJSONObject("dispatcher")
    return JSONObject().apply {
        put("state", state.takeIf { it in REDUNDANT_DIAGNOSTIC_STATES } ?: "disabled")
        put("state_transition_count", transitionCount.coerceAtLeast(0L))
        put("failover_count", failoverCount.coerceAtLeast(0L))
        put("recovery_count", recoveryCount.coerceAtLeast(0L))
        put("replacement_count", replacementCount.coerceAtLeast(0L))
        put("backend_device_count", safeSlots.length())
        put("dispatcher", JSONObject().apply {
            REDUNDANT_DISPATCHER_COUNTERS.forEach { (sourceKey, outputKey) ->
                dispatcher?.takeIf { it.has(sourceKey) }?.let {
                    put(outputKey, it.optLong(sourceKey, 0L).coerceAtLeast(0L))
                }
            }
        })
        put("slots", safeSlots)
    }
}

private val REDUNDANT_DIAGNOSTIC_STATES = setOf(
    "warming",
    "ready",
    "unavailable",
    "failover",
)
private val REDUNDANT_DISPATCHER_COUNTERS = listOf(
    "OutboundPackets" to "outbound_packets",
    "OutboundDropped" to "outbound_dropped",
    "InboundPackets" to "inbound_packets",
    "InactiveInboundDrops" to "inactive_inbound_drops",
    "ProbePacketsInjected" to "probe_packets_injected",
    "ProbeRepliesConsumed" to "probe_replies_consumed",
    "ProbeInjectionDropped" to "probe_injection_dropped",
    "ActiveSwitches" to "active_switches",
    "SlotCloses" to "slot_closes",
    "outbound_packets" to "outbound_packets",
    "dropped_inactive_packets" to "inactive_inbound_drops",
)
private val REDUNDANT_TELEMETRY_COUNTERS = setOf(
    "tun_read_packets",
    "tun_read_bytes",
    "tun_read_errors",
    "tun_write_packets",
    "tun_write_bytes",
    "tun_write_errors",
    "udp_send_calls",
    "udp_send_packets",
    "udp_send_bytes",
    "udp_send_errors",
    "udp_receive_calls",
    "udp_receive_packets",
    "udp_receive_bytes",
    "udp_receive_errors",
    "last_tun_read_at_unix_ms",
    "last_tun_write_at_unix_ms",
    "last_udp_send_at_unix_ms",
    "last_udp_receive_at_unix_ms",
    "last_udp_send_errno",
    "last_udp_receive_errno",
    "go_heap_alloc_bytes",
    "go_heap_sys_bytes",
    "go_heap_idle_bytes",
    "go_heap_inuse_bytes",
    "go_heap_released_bytes",
    "go_stack_inuse_bytes",
    "go_gc_cycles",
    "go_memory_limit_bytes",
    "go_device_starts",
    "go_device_start_failures",
    "go_device_closes",
    "go_devices_starting",
    "go_active_devices",
    "go_goroutines",
)

internal data class RedundantDiagnosticCounts(
    val stateTransitionCount: Long = 0,
    val failoverCount: Long = 0,
    val recoveryCount: Long = 0,
    val replacementCount: Long = 0,
)

internal class RedundantDiagnosticsAccumulator {
    var state: String? = null
        private set
    var counts = RedundantDiagnosticCounts()
        private set

    fun observeState(next: String?): RedundantDiagnosticCounts {
        if (next != state) {
            state = next
            counts = counts.copy(
                stateTransitionCount = counts.stateTransitionCount.saturatingAdd(1),
            )
        }
        return counts
    }

    fun observeEvent(event: RedundantDiagnosticEvent): RedundantDiagnosticCounts {
        counts = when (event) {
            RedundantDiagnosticEvent.FAILOVER -> counts.copy(
                failoverCount = counts.failoverCount.saturatingAdd(1),
            )
            RedundantDiagnosticEvent.RECOVERY -> counts.copy(
                recoveryCount = counts.recoveryCount.saturatingAdd(1),
            )
            RedundantDiagnosticEvent.REPLACEMENT -> counts.copy(
                replacementCount = counts.replacementCount.saturatingAdd(1),
            )
        }
        return counts
    }
}

private data class PendingSeal(
    val reportId: String,
    val trigger: String,
    val sessionId: String,
    val deviceId: String?,
    val sequence: Int,
    val startedAt: Long,
    val endedAt: Long,
    val tunnelRunning: Boolean,
    val connectionLeaseId: String?,
    val runtimeIdentity: String? = null,
) {
    fun toJson(): String = JSONObject().apply {
        put("report_id", reportId)
        put("trigger", trigger)
        put("session_id", sessionId)
        put("device_id", deviceId ?: JSONObject.NULL)
        put("sequence", sequence)
        put("started_at", startedAt)
        put("ended_at", endedAt)
        put("tunnel_running", tunnelRunning)
        put("connection_lease_id", connectionLeaseId ?: JSONObject.NULL)
        runtimeIdentity?.let { put("runtime_identity", JSONObject(it)) }
    }.toString()
}

internal object AutomaticDiagnostics {
    private val gate = Any()
    private val memoryTimelineGate = Any()
    private val redundantGate = Any()
    @Volatile private var redundantSnapshot: String? = null
    private val redundantAccumulator = RedundantDiagnosticsAccumulator()
    private val uploadQueued = AtomicBoolean(false)
    private val systemJobRunning = AtomicBoolean(false)
    private val immediateUploadPending = AtomicBoolean(false)
    private val uploadScheduleGeneration = AtomicLong(0)
    private val executor = Executors.newSingleThreadScheduledExecutor { task ->
        Thread(task, "nelomai-automatic-diagnostics").apply { isDaemon = true }
    }

    fun onRedundantStateChanged(state: String?, nativeMetrics: String?) {
        synchronized(redundantGate) {
            val counts = redundantAccumulator.observeState(state)
            updateRedundantSnapshotLocked(state, nativeMetrics, counts)
        }
    }

    fun onRedundantEvent(event: RedundantDiagnosticEvent, nativeMetrics: String?) {
        synchronized(redundantGate) {
            val counts = redundantAccumulator.observeEvent(event)
            updateRedundantSnapshotLocked(redundantAccumulator.state, nativeMetrics, counts)
        }
    }

    private fun updateRedundantSnapshotLocked(
        state: String?,
        nativeMetrics: String?,
        counts: RedundantDiagnosticCounts,
    ) {
        redundantSnapshot = automaticDiagnosticsRedundantSnapshot(
            state,
            nativeMetrics,
            counts.stateTransitionCount,
            counts.failoverCount,
            counts.recoveryCount,
            counts.replacementCount,
        ).toString()
    }

    private fun redundantSnapshotForReport(): JSONObject? =
        redundantSnapshot?.let { runCatching { JSONObject(it) }.getOrNull() }
    private val memoryDetailExecutor = Executors.newSingleThreadScheduledExecutor { task ->
        Thread(task, "nelomai-memory-diagnostics").apply { isDaemon = true }
    }
    private val startFailureExecutor = Executors.newSingleThreadExecutor { task ->
        Thread(task, "nelomai-start-failure-diagnostics").apply { isDaemon = true }
    }
    private var checkpointFuture: ScheduledFuture<*>? = null
    private var uploadFuture: ScheduledFuture<*>? = null
    private val memorySampleFutures = mutableListOf<ScheduledFuture<*>>()
    private var memoryGrowthFuture: ScheduledFuture<*>? = null
    private val memoryGrowthTracker = AutomaticDiagnosticsMemoryGrowthTracker(
        MEMORY_GROWTH_THRESHOLD_BYTES,
    )
    private val sessionMemoryDetailGate = AutomaticDiagnosticsSessionMemoryDetailGate(
        MEMORY_GROWTH_THRESHOLD_BYTES,
    )
    private val memoryCaptureGeneration = AutomaticDiagnosticsMemoryCaptureGeneration()
    private var lastNetworkMemorySampleAt = 0L
    private var sessionTransport: String? = null
    // Guarded by gate. Native cleanup may already have cleared the Stop
    // marker before Common asks this process to retire.
    private var lastStoppedReport: File? = null

    fun hasActiveUpload(): Boolean =
        uploadQueued.get() || systemJobRunning.get() || immediateUploadPending.get()

    fun scheduleOptionalMemoryCapture(
        captureGeneration: Long,
        delayMillis: Long,
        capture: () -> Unit,
    ) {
        memoryDetailExecutor.schedule(
            {
                if (!memoryCaptureGeneration.isCurrent(captureGeneration)) {
                    return@schedule
                }
                containTunnelStartMemoryDiagnosticsFailure(capture)
                    ?.let { failure ->
                        TunnelLog.warning("diagnostics.memory_mappings_failed", error = failure)
                    }
            },
            delayMillis.coerceAtLeast(0),
            TimeUnit.MILLISECONDS,
        )
    }

    fun onTunnelStartAttempt(context: Context): Long {
        val generation = memoryCaptureGeneration.begin()
        containTunnelStartMemoryDiagnosticsFailure {
            synchronized(memoryTimelineGate) {
                clearMemoryTimeline(context.applicationContext)
            }
        }?.let { failure ->
            runCatching {
                TunnelLog.warning("diagnostics.memory_timeline_reset_failed", error = failure)
            }
        }
        return generation
    }

    fun recordMemoryMappingSample(
        context: Context,
        captureGeneration: Long,
        sample: JSONObject,
    ) = synchronized(memoryTimelineGate) {
        if (memoryCaptureGeneration.isCurrent(captureGeneration)) {
            appendMemoryTimelineSample(context.applicationContext, sample)
        }
    }

    fun initialize(context: Context) {
        val applicationContext = context.applicationContext
        synchronized(gate) {
            ensureDirectories(applicationContext)
            val preferences = preferences(applicationContext)
            if (preferences.getBoolean(KEY_SESSION_RUNNING, false)) {
                val stoppedSession = stoppedSessionSeal(preferences)
                if (!preferences.getBoolean(KEY_STOPPED_SESSION_PENDING, false)) {
                    markStoppedSessionPending(
                        applicationContext,
                        stoppedSession.trigger,
                        stoppedSession.endedAt,
                    )
                }
                if (!sealCurrentInterval(
                        applicationContext,
                        stoppedSession.trigger,
                        tunnelRunning = false,
                        endedAtUnix = stoppedSession.endedAt,
                        captureRuntimeIdentity = false,
                    )
                ) {
                    scheduleRetry(applicationContext, "automatic_diagnostics_report_queue_failed")
                }
            }
            pruneSent(applicationContext)
            scheduleUploadLocked(applicationContext, requestedDelaySeconds = 0)
        }
    }

    fun onTunnelStarted(
        context: Context,
        connectionLeaseId: String?,
        transport: String,
        ownerSessionId: String? = null,
        deviceId: String? = BackgroundCredentialStore.load(context.applicationContext)?.deviceId,
    ) {
        val applicationContext = context.applicationContext
        synchronized(gate) {
            val preferences = preferences(applicationContext)
            // Slot promotion and readiness retries belong to the same VPN session.
            if (ownerSessionId != null && preferences.getBoolean(KEY_SESSION_RUNNING, false) &&
                preferences.getString(KEY_SESSION_OWNER_ID, null) == ownerSessionId &&
                preferences.getString(KEY_SESSION_DEVICE_ID, null) == deviceId &&
                preferences.getInt(KEY_SESSION_PROCESS_ID, 0) == Process.myPid() &&
                !preferences.getBoolean(KEY_STOPPED_SESSION_PENDING, false)
            ) {
                if (checkpointFuture == null || checkpointFuture?.isDone == true) {
                    val due = preferences.getLong(KEY_INTERVAL_STARTED_AT, nowUnix()) + CHECKPOINT_INTERVAL_SECONDS
                    scheduleCheckpointLocked(applicationContext, (due - nowUnix()).coerceAtLeast(0))
                }
                scheduleUploadLocked(applicationContext, requestedDelaySeconds = 0)
                return
            }
            if (preferences.getBoolean(KEY_SESSION_RUNNING, false)) {
                val stoppedSession = stoppedSessionSeal(preferences)
                if (!preferences.getBoolean(KEY_STOPPED_SESSION_PENDING, false)) {
                    markStoppedSessionPending(
                        applicationContext,
                        stoppedSession.trigger,
                        stoppedSession.endedAt,
                    )
                }
                check(
                    sealCurrentInterval(
                        applicationContext,
                        stoppedSession.trigger,
                        tunnelRunning = false,
                        endedAtUnix = stoppedSession.endedAt,
                        captureRuntimeIdentity = false,
                    ),
                ) { "automatic_diagnostics_previous_session_not_saved" }
            }
            val now = nowUnix()
            memoryGrowthTracker.reset()
            sessionMemoryDetailGate.reset(processRssBytes(Process.myPid()))
            sessionTransport = transport.take(32)
            check(
                preferences.edit()
                    .putString(KEY_SESSION_ID, UUID.randomUUID().toString())
                    .putString(KEY_SESSION_OWNER_ID, ownerSessionId)
                    .putInt(KEY_SESSION_SEQUENCE, 0)
                    .putLong(KEY_INTERVAL_STARTED_AT, now)
                    .putBoolean(KEY_SESSION_RUNNING, true)
                    .putString(KEY_SESSION_DEVICE_ID, deviceId)
                    .putString(KEY_SESSION_LEASE_ID, connectionLeaseId)
                    .putLong(KEY_SESSION_LAST_LIVE_AT, now)
                    .putInt(KEY_SESSION_PROCESS_ID, Process.myPid())
                    .remove(KEY_STOPPED_SESSION_PENDING)
                    .remove(KEY_STOPPED_SESSION_TRIGGER)
                    .remove(KEY_STOPPED_SESSION_ENDED_AT)
                    .remove(KEY_STOPPED_SESSION_IDENTITY)
                    .remove(KEY_PENDING_SEAL)
                    .commit(),
            ) { "automatic_diagnostics_session_write_failed" }
            TunnelLog.info("diagnostics.session_started")
            recordMemorySnapshot(applicationContext, "tunnel_started")
            scheduleMemorySeriesLocked(applicationContext)
            scheduleMemoryGrowthWatchLocked(applicationContext)
            scheduleCheckpointLocked(applicationContext, CHECKPOINT_INTERVAL_SECONDS)
            scheduleUploadLocked(applicationContext, requestedDelaySeconds = 0)
        }
    }

    fun onRedundantDataplaneStopped(context: Context, ownerSessionId: String, deviceId: String) {
        synchronized(gate) {
            val preferences = preferences(context)
            if (!preferences.getBoolean(KEY_SESSION_RUNNING, false) ||
                preferences.getString(KEY_SESSION_OWNER_ID, null) != ownerSessionId ||
                preferences.getString(KEY_SESSION_DEVICE_ID, null) != deviceId ||
                preferences.getBoolean(KEY_STOPPED_SESSION_PENDING, false)
            ) return
            // The updater may terminate this process as soon as Stop is acknowledged.
            // Persist only the end marker here; report construction/upload can resume later.
            markStoppedSessionPending(context, "tunnel_stopped", nowUnix(), captureRuntimeIdentity = true)
        }
    }

    fun sealBeforeRetirement(context: Context, complete: (Boolean) -> Unit) {
        // Keep disk access and the diagnostics lock off the service looper.
        // On failure the original marker is retried by scheduled recovery.
        val until = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(STOP_SEAL_WAIT_MS)
        runCatching {
            startFailureExecutor.execute {
                val saved = runCatching {
                    val report = synchronized(gate) {
                        if (!sealPendingStop(context)) return@runCatching false
                        lastStoppedReport
                    } ?: return@runCatching true
                    val savedReport = prepareLogcat(context, report, uploading = false, until = until)
                    !report.isFile || !savedReport.isNull("logcat_log")
                }.getOrDefault(false)
                runCatching { complete(saved) }
            }
        }.onFailure { runCatching { complete(false) } }
    }

    private fun sealPendingStop(context: Context): Boolean = synchronized(gate) {
        val preferences = preferences(context)
        if (!preferences.getBoolean(KEY_SESSION_RUNNING, false) ||
            !preferences.getBoolean(KEY_STOPPED_SESSION_PENDING, false)
        ) return@synchronized true
        val stopped = stoppedSessionSeal(preferences)
        sealCurrentInterval(
            context, stopped.trigger, tunnelRunning = false,
            endedAtUnix = stopped.endedAt, captureRuntimeIdentity = false,
        )
    }

    fun onTunnelStopped(context: Context) {
        val applicationContext = context.applicationContext
        synchronized(gate) {
            memoryCaptureGeneration.invalidate()
            sessionTransport = null
            checkpointFuture?.cancel(false)
            checkpointFuture = null
            cancelMemorySeriesLocked()
            cancelMemoryGrowthWatchLocked()
            recordMemorySnapshot(applicationContext, "tunnel_stopping")
            val preferences = preferences(applicationContext)
            if (preferences.getBoolean(KEY_SESSION_RUNNING, false)) {
                val endedAt = if (preferences.getBoolean(KEY_STOPPED_SESSION_PENDING, false)) {
                    stoppedSessionSeal(preferences).endedAt
                } else nowUnix()
                markStoppedSessionPending(applicationContext, "tunnel_stopped", endedAt, captureRuntimeIdentity = true)
                if (!sealCurrentInterval(
                        applicationContext,
                        "tunnel_stopped",
                        tunnelRunning = false,
                        endedAtUnix = endedAt,
                    )
                ) {
                    scheduleRetry(applicationContext, "automatic_diagnostics_report_queue_failed")
                    return
                }
            }
            scheduleUploadLocked(applicationContext, requestedDelaySeconds = 0)
        }
    }

    fun onDataPlaneObserved(context: Context) {
        val applicationContext = context.applicationContext
        synchronized(gate) {
            val preferences = preferences(applicationContext)
            if (preferences.getBoolean(KEY_SESSION_RUNNING, false)) {
                val saved = preferences.edit()
                    .putLong(KEY_SESSION_LAST_LIVE_AT, nowUnix())
                    .commit()
                if (!saved) {
                    TunnelLog.warning(
                        "diagnostics.last_live_write_failed",
                        "shared_preferences_commit_failed",
                    )
                }
            }
        }
    }

    fun captureLegacySessionWatermark(context: Context) {
        val applicationContext = context.applicationContext
        synchronized(gate) {
            val preferences = preferences(applicationContext)
            if (!preferences.getBoolean(KEY_SESSION_RUNNING, false) ||
                preferences.contains(KEY_SESSION_LAST_LIVE_AT) ||
                preferences.getBoolean(KEY_STOPPED_SESSION_PENDING, false) &&
                preferences.contains(KEY_STOPPED_SESSION_ENDED_AT)
            ) return
            val observedAt = nowUnix()
            val startedAt = preferences.getLong(KEY_INTERVAL_STARTED_AT, 0)
                .takeIf { it > 0 }
                ?: return
            val diagnostics = File(applicationContext.applicationInfo.dataDir, "diagnostics")
            val log = readTail(
                File(diagnostics, "android-tunnel.previous.jsonl"),
                MAX_HELPER_LOG_BYTES / 2,
            ) + readTail(
                File(diagnostics, "android-tunnel.jsonl"),
                MAX_HELPER_LOG_BYTES,
            )
            val recoveredAt = automaticDiagnosticsLatestLogTimestamp(
                log,
                startedAt,
                observedAt,
            ) ?: return
            val saved = preferences.edit()
                .putLong(KEY_SESSION_LAST_LIVE_AT, recoveredAt)
                .commit()
            if (saved) {
                TunnelLog.info(
                    "diagnostics.legacy_last_live_recovered",
                    mapOf("last_live_at_unix" to recoveredAt),
                )
            } else {
                TunnelLog.warning(
                    "diagnostics.last_live_write_failed",
                    "shared_preferences_commit_failed",
                )
            }
        }
    }

    fun onUiTaskRemoved(context: Context) {
        val applicationContext = context.applicationContext
        executor.execute { recordMemorySnapshot(applicationContext, "ui_task_removed") }
        executor.schedule(
            { recordMemorySnapshot(applicationContext, "ui_task_removed_settled") },
            UI_REMOVED_SETTLE_SECONDS,
            TimeUnit.SECONDS,
        )
    }

    fun onPhysicalNetworkChanged(context: Context) {
        val applicationContext = context.applicationContext
        synchronized(gate) {
            val now = nowUnix()
            if (now - lastNetworkMemorySampleAt < NETWORK_MEMORY_SAMPLE_COOLDOWN_SECONDS) return
            lastNetworkMemorySampleAt = now
            executor.execute { recordMemorySnapshot(applicationContext, "physical_network_changed") }
        }
    }

    fun onConnectionStartFailed(
        context: Context,
        deviceId: String,
        errorCode: String,
        onComplete: (Throwable?) -> Unit,
    ) {
        val applicationContext = context.applicationContext
        val capturedMemorySamples = runCatching {
            snapshotMemoryTimeline(applicationContext)
        }.onFailure { error ->
            TunnelLog.warning("diagnostics.memory_timeline_snapshot_failed", error = error)
        }.getOrElse { emptyList() }
        startFailureExecutor.execute {
            val failure = runCatching {
                synchronized(gate) {
                    queueConnectionStartFailure(
                        applicationContext,
                        deviceId,
                        errorCode,
                        capturedMemorySamples,
                    )
                }
            }
            failure.exceptionOrNull()?.let { error ->
                TunnelLog.warning(
                    "diagnostics.start_failure_report_queue_failed",
                    error = error,
                )
            }
            onComplete(failure.exceptionOrNull())
        }
    }

    fun onConnectionIntentStarted(context: Context, episodeId: Long) {
        val applicationContext = context.applicationContext
        synchronized(gate) {
            val preferences = preferences(applicationContext)
            check(
                preferences.edit()
                    .putLong(KEY_CONNECTION_INTENT_EPISODE_ID, episodeId)
                    .putLong(
                        KEY_CONNECTION_INTENT_EPISODE_REVISION,
                        preferences.getLong(KEY_CONNECTION_INTENT_EPISODE_REVISION, 0)
                            .saturatingIncrement(),
                    )
                    .putBoolean(KEY_CONNECTION_INTENT_REPORT_QUEUED, false)
                    .putBoolean(KEY_CONNECTION_INTENT_NOTIFICATION_SENT, false)
                    .putBoolean(KEY_CONNECTION_INTENT_TERMINAL_OBSERVED, false)
                    .commit(),
            ) { "automatic_diagnostics_connection_intent_write_failed" }
            logConnectionIntentEvent(automaticDiagnosticsConnectionIntentEvent("started"))
        }
    }

    fun onConnectionIntentRetryScheduled(
        context: Context,
        episodeId: Long,
        errorCode: String,
        attempt: Int,
        nextRetryAtUnix: Long,
        scheduledDelaySeconds: Long?,
    ): Boolean {
        val applicationContext = context.applicationContext
        val pending = synchronized(gate) {
            val preferences = preferences(applicationContext)
            ensureConnectionIntentEpisode(preferences, episodeId)
            val now = nowUnix()
            val delaySeconds = scheduledDelaySeconds
                ?: (nextRetryAtUnix - now).coerceAtLeast(0)
            logConnectionIntentEvent(
                automaticDiagnosticsConnectionIntentEvent(
                    kind = "retry_scheduled",
                    errorCode = errorCode,
                    attempt = attempt,
                    delaySeconds = delaySeconds,
                ),
            )
            val episode = AutomaticDiagnosticsConnectionIntentEpisode(
                reportQueued = preferences.getBoolean(
                    KEY_CONNECTION_INTENT_REPORT_QUEUED,
                    false,
                ),
                notificationSent = preferences.getBoolean(
                    KEY_CONNECTION_INTENT_NOTIFICATION_SENT,
                    false,
                ),
                terminalObserved = preferences.getBoolean(
                    KEY_CONNECTION_INTENT_TERMINAL_OBSERVED,
                    false,
                ),
            )
            val observed = episode.observeRetry(delaySeconds)
            val durableReportQueued = if (observed.queueReport) false else episode.reportQueued
            check(
                preferences.edit()
                    .putBoolean(KEY_CONNECTION_INTENT_REPORT_QUEUED, durableReportQueued)
                    .putBoolean(
                        KEY_CONNECTION_INTENT_NOTIFICATION_SENT,
                        episode.notificationSent,
                    )
                    .commit(),
            ) { "automatic_diagnostics_connection_intent_write_failed" }
            if (observed.notifyUser) {
                logConnectionIntentEvent(
                    automaticDiagnosticsConnectionIntentEvent(
                        kind = "slow_recovery_notified",
                        errorCode = errorCode,
                    ),
                )
            }
            PendingConnectionIntentDiagnostics(
                actions = observed,
                episodeRevision = preferences.getLong(
                    KEY_CONNECTION_INTENT_EPISODE_REVISION,
                    0,
                ),
            )
        }
        if (pending.actions.queueReport) {
            queueConnectionIntentReport(
                applicationContext,
                errorCode,
                CONNECTION_INTENT_SLOW_TRIGGER,
                episodeId,
                pending.episodeRevision,
            )
        }
        return pending.actions.notifyUser
    }

    fun onConnectionIntentTerminalFailure(
        context: Context,
        episodeId: Long,
        errorCode: String,
        onOutcome: (AutomaticDiagnosticsConnectionIntentReportOutcome) -> Unit = {},
    ) {
        val applicationContext = context.applicationContext
        val pending = synchronized(gate) {
            val preferences = preferences(applicationContext)
            ensureConnectionIntentEpisode(preferences, episodeId)
            val terminalObserved = preferences.getBoolean(
                KEY_CONNECTION_INTENT_TERMINAL_OBSERVED,
                false,
            )
            if (!terminalObserved) {
                logConnectionIntentEvent(
                    automaticDiagnosticsConnectionIntentEvent(
                        kind = "terminal_failure",
                        errorCode = errorCode,
                    ),
                )
            }
            val episode = AutomaticDiagnosticsConnectionIntentEpisode(
                reportQueued = preferences.getBoolean(
                    KEY_CONNECTION_INTENT_REPORT_QUEUED,
                    false,
                ),
                notificationSent = preferences.getBoolean(
                    KEY_CONNECTION_INTENT_NOTIFICATION_SENT,
                    false,
                ),
                terminalObserved = terminalObserved,
            )
            val observed = episode.observeTerminal()
            val durableReportQueued = if (observed.queueReport) false else episode.reportQueued
            check(
                preferences.edit()
                    .putBoolean(KEY_CONNECTION_INTENT_REPORT_QUEUED, durableReportQueued)
                    .putBoolean(
                        KEY_CONNECTION_INTENT_TERMINAL_OBSERVED,
                        episode.terminalObserved,
                    )
                    .commit(),
            ) { "automatic_diagnostics_connection_intent_write_failed" }
            PendingConnectionIntentDiagnostics(
                actions = observed,
                episodeRevision = preferences.getLong(
                    KEY_CONNECTION_INTENT_EPISODE_REVISION,
                    0,
                ),
            )
        }
        if (pending.actions.queueReport) {
            queueConnectionIntentReport(
                applicationContext,
                errorCode,
                CONNECTION_INTENT_TERMINAL_TRIGGER,
                episodeId,
                pending.episodeRevision,
                onOutcome,
            )
        } else {
            onOutcome(
                AutomaticDiagnosticsConnectionIntentReportOutcome
                    .ALREADY_DURABLE_THIS_EPISODE,
            )
        }
    }

    fun onConnectionIntentRecovered(context: Context, episodeId: Long) {
        synchronized(gate) {
            val preferences = preferences(context.applicationContext)
            ensureConnectionIntentEpisode(preferences, episodeId)
            check(
                preferences.edit()
                    .putLong(
                        KEY_CONNECTION_INTENT_EPISODE_REVISION,
                        preferences.getLong(KEY_CONNECTION_INTENT_EPISODE_REVISION, 0)
                            .saturatingIncrement(),
                    )
                    .putBoolean(KEY_CONNECTION_INTENT_REPORT_QUEUED, false)
                    .putBoolean(KEY_CONNECTION_INTENT_NOTIFICATION_SENT, false)
                    .putBoolean(KEY_CONNECTION_INTENT_TERMINAL_OBSERVED, false)
                    .commit(),
            ) { "automatic_diagnostics_connection_intent_write_failed" }
            logConnectionIntentEvent(automaticDiagnosticsConnectionIntentEvent("recovered"))
        }
    }

    fun onConnectionIntentCancelled(context: Context, episodeId: Long) {
        synchronized(gate) {
            val preferences = preferences(context.applicationContext)
            ensureConnectionIntentEpisode(preferences, episodeId)
            logConnectionIntentEvent(automaticDiagnosticsConnectionIntentEvent("cancelled"))
        }
    }

    fun onConnectionIntentNetworkWakeup() {
        synchronized(gate) {
            logConnectionIntentEvent(
                automaticDiagnosticsConnectionIntentEvent("network_wakeup"),
            )
        }
    }

    fun onConnectionIntentLeaseReplacementStarted() {
        synchronized(gate) {
            logConnectionIntentEvent(
                automaticDiagnosticsConnectionIntentEvent("lease_replacement_started"),
            )
        }
    }

    private fun ensureConnectionIntentEpisode(
        preferences: android.content.SharedPreferences,
        episodeId: Long,
    ) {
        if (preferences.getLong(KEY_CONNECTION_INTENT_EPISODE_ID, Long.MIN_VALUE) == episodeId) {
            return
        }
        check(
            preferences.edit()
                .putLong(KEY_CONNECTION_INTENT_EPISODE_ID, episodeId)
                .putLong(
                    KEY_CONNECTION_INTENT_EPISODE_REVISION,
                    preferences.getLong(KEY_CONNECTION_INTENT_EPISODE_REVISION, 0)
                        .saturatingIncrement(),
                )
                .putBoolean(KEY_CONNECTION_INTENT_REPORT_QUEUED, false)
                .putBoolean(KEY_CONNECTION_INTENT_NOTIFICATION_SENT, false)
                .putBoolean(KEY_CONNECTION_INTENT_TERMINAL_OBSERVED, false)
                .commit(),
        ) { "automatic_diagnostics_connection_intent_write_failed" }
    }

    private fun queueConnectionIntentReport(
        context: Context,
        errorCode: String,
        trigger: String,
        episodeId: Long,
        episodeRevision: Long,
        onOutcome: (AutomaticDiagnosticsConnectionIntentReportOutcome) -> Unit = {},
    ) {
        val deviceId = BackgroundCredentialStore.load(context)?.deviceId
        if (deviceId == null) {
            TunnelLog.warning(
                "diagnostics.start_failure_report_queue_skipped",
                "background_credential_unavailable",
            )
            onOutcome(
                AutomaticDiagnosticsConnectionIntentReportOutcome.SUPPRESSED_BY_POLICY,
            )
            return
        }
        startFailureExecutor.execute {
            var outcome = runCatching {
                synchronized(gate) {
                    requireNotNull(queueConnectionStartFailure(
                        context = context,
                        deviceId = deviceId,
                        errorCode = errorCode,
                        capturedMemorySamples = null,
                        trigger = trigger,
                        diagnosticsEpisodeId = episodeId,
                    ))
                }
            }.getOrElse {
                TunnelLog.warning(
                    "diagnostics.start_failure_report_queue_failed",
                    error = it,
                )
                AutomaticDiagnosticsConnectionIntentReportOutcome.STORAGE_FAILED
            }
            if (outcome.ownsEpisodeReport && !runCatching {
                synchronized(gate) {
                    val preferences = preferences(context)
                    if (preferences.getLong(
                            KEY_CONNECTION_INTENT_EPISODE_ID,
                            Long.MIN_VALUE,
                        ) == episodeId && preferences.getLong(
                            KEY_CONNECTION_INTENT_EPISODE_REVISION,
                            0,
                        ) == episodeRevision
                    ) {
                        check(
                            preferences.edit()
                                .putBoolean(KEY_CONNECTION_INTENT_REPORT_QUEUED, true)
                                .commit(),
                        ) { "automatic_diagnostics_connection_intent_write_failed" }
                    }
                }
            }.onFailure {
                TunnelLog.warning(
                    "diagnostics.start_failure_report_queue_failed",
                    error = it,
                )
            }.isSuccess) {
                outcome = AutomaticDiagnosticsConnectionIntentReportOutcome.STORAGE_FAILED
            }
            onOutcome(outcome)
        }
    }

    private fun logConnectionIntentEvent(payload: JSONObject) {
        val event = payload.getString("event")
        val details = buildMap<String, Any?> {
            payload.optString("code").takeIf(String::isNotEmpty)?.let { put("code", automaticDiagnosticsStartFailureCode(it)) }
            payload.optString("reason_class").takeIf(String::isNotEmpty)?.let {
                put("reason_class", it)
            }
            if (payload.has("attempt")) put("attempt", payload.getInt("attempt"))
            if (payload.has("delay_seconds")) {
                put("delay_seconds", payload.getLong("delay_seconds"))
            }
        }
        TunnelLog.info(event, details)
    }

    fun credentialUpdated(context: Context) {
        synchronized(gate) {
            preferences(context).edit()
                .putInt(KEY_RETRY_ATTEMPT, 0)
                .putLong(KEY_NEXT_UPLOAD_AT, 0)
                .apply()
            scheduleUploadLocked(context.applicationContext, requestedDelaySeconds = 0)
        }
    }

    fun runScheduledUpload(context: Context, onComplete: () -> Unit) {
        val applicationContext = context.applicationContext
        TunnelLog.initialize(applicationContext)
        synchronized(gate) {
            ensureDirectories(applicationContext)
            val preferences = preferences(applicationContext)
            if (preferences.getBoolean(KEY_SESSION_RUNNING, false) &&
                !preferences.getBoolean(KEY_STOPPED_SESSION_PENDING, false) &&
                diagnosticSessionRunning(applicationContext) == false
            ) {
                val stoppedSession = stoppedSessionSeal(preferences)
                markStoppedSessionPending(
                    applicationContext,
                    stoppedSession.trigger,
                    stoppedSession.endedAt,
                )
            }
        }
        if (!systemJobRunning.compareAndSet(false, true)) {
            onComplete()
            return
        }
        executor.execute {
            var performed = false
            try {
                performed = processNext(applicationContext)
            } finally {
                systemJobRunning.set(false)
                try {
                    onComplete()
                } finally {
                    synchronized(gate) {
                        if (performed) {
                            scheduleSystemUploadFromPersistedState(applicationContext)
                        } else {
                            scheduleSystemUpload(applicationContext, 60)
                        }
                    }
                }
            }
        }
    }

    private fun diagnosticSessionRunning(context: Context): Boolean? {
        val preferences = preferences(context)
        val ownerSessionId = preferences.getString(KEY_SESSION_OWNER_ID, null)
            ?: return TunnelRuntime.state() == SessionState.RUNNING
        return NelomaiVpnService.redundantDiagnosticsSessionRunning(
            ownerSessionId, preferences.getString(KEY_SESSION_DEVICE_ID, null),
        )
    }

    private fun checkpoint(context: Context) {
        synchronized(gate) {
            if (!preferences(context).getBoolean(KEY_SESSION_RUNNING, false) ||
                preferences(context).getBoolean(KEY_STOPPED_SESSION_PENDING, false)
            ) return
            if (sealCurrentInterval(context, "six_hour_checkpoint", tunnelRunning = true)) {
                scheduleMemorySeriesLocked(context)
                scheduleCheckpointLocked(context, CHECKPOINT_INTERVAL_SECONDS)
                scheduleUploadLocked(context, requestedDelaySeconds = 0)
            } else {
                scheduleCheckpointLocked(context, RETRY_DELAYS_SECONDS.first())
            }
        }
    }

    private fun stoppedSessionSeal(
        preferences: android.content.SharedPreferences,
    ): AutomaticDiagnosticsStoppedSessionSeal {
        val observedAt = nowUnix()
        val startedAt = preferences.getLong(KEY_INTERVAL_STARTED_AT, observedAt)
        val lastLiveAt = preferences.getLong(KEY_SESSION_LAST_LIVE_AT, 0)
            .takeIf { it > 0 }
        return automaticDiagnosticsStoppedSessionSeal(
            pending = preferences.getBoolean(KEY_STOPPED_SESSION_PENDING, false),
            pendingTrigger = preferences.getString(KEY_STOPPED_SESSION_TRIGGER, null),
            pendingEndedAt = preferences.getLong(KEY_STOPPED_SESSION_ENDED_AT, 0)
                .takeIf { it > 0 },
            startedAt = startedAt,
            lastLiveAt = lastLiveAt,
            observedAt = observedAt,
        )
    }

    private fun sealCurrentInterval(
        context: Context,
        trigger: String,
        tunnelRunning: Boolean,
        endedAtUnix: Long? = null,
        captureRuntimeIdentity: Boolean = true,
    ): Boolean {
        val preferences = preferences(context)
        val sessionId = preferences.getString(KEY_SESSION_ID, null) ?: return false
        val startedAt = preferences.getLong(KEY_INTERVAL_STARTED_AT, 0).takeIf { it > 0 }
            ?: return false
        val sequence = preferences.getInt(KEY_SESSION_SEQUENCE, 0) + 1
        return try {
            var seal = loadPendingSeal(preferences)
                ?.takeIf { it.sessionId == sessionId && it.sequence == sequence }
            if (seal == null) {
                preferences.edit().remove(KEY_PENDING_SEAL).commit()
                seal = PendingSeal(
                    reportId = UUID.randomUUID().toString(),
                    trigger = trigger,
                    sessionId = sessionId,
                    deviceId = preferences.getString(KEY_SESSION_DEVICE_ID, null),
                    sequence = sequence,
                    startedAt = startedAt,
                    endedAt = (endedAtUnix ?: nowUnix()).coerceAtLeast(startedAt),
                    tunnelRunning = tunnelRunning,
                    connectionLeaseId = preferences.getString(KEY_SESSION_LEASE_ID, null),
                    runtimeIdentity = when {
                        !tunnelRunning && preferences.getBoolean(KEY_STOPPED_SESSION_PENDING, false) ->
                            preferences.getString(KEY_STOPPED_SESSION_IDENTITY, null)
                        !captureRuntimeIdentity || trigger == "tunnel_interrupted" -> null
                        else -> captureDiagnosticIdentity(context).toString()
                    },
                )
                val markerSaved = preferences.edit()
                    .putString(KEY_PENDING_SEAL, seal.toJson())
                    .commit()
                scheduleSystemUpload(context, 0)
                check(markerSaved) { "automatic_diagnostics_seal_write_failed" }
                TunnelLog.info(
                    "diagnostics.report_queued",
                    mapOf(
                        "report_id" to seal.reportId,
                        "trigger" to seal.trigger,
                        "session_id" to seal.sessionId,
                        "sequence" to seal.sequence,
                    ),
                )
            }
            val finalFile = pendingReportFile(context, seal)
            if (!finalFile.isFile) {
                val payload = buildReport(
                    context,
                    seal.reportId,
                    seal.trigger,
                    seal.sessionId,
                    seal.sequence,
                    seal.startedAt,
                    seal.endedAt,
                    seal.tunnelRunning,
                    seal.connectionLeaseId,
                    seal.runtimeIdentity?.let(::JSONObject),
                )
                writePendingReport(finalFile, payload)
            }
            if (seal.trigger == "tunnel_stopped" && !seal.tunnelRunning) {
                lastStoppedReport = finalFile
                // A later Stop may replace lastStoppedReport while uploads
                // are in backoff. Preserve this exact report off the Stop path.
                val until = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(STOP_SEAL_WAIT_MS)
                runCatching {
                    startFailureExecutor.execute {
                        runCatching {
                            if (finalFile.isFile) prepareLogcat(context, finalFile, uploading = false, until = until)
                        }
                    }
                }
            }
            val editor = preferences.edit()
                .putInt(KEY_SESSION_SEQUENCE, seal.sequence)
                .remove(KEY_PENDING_SEAL)
            if (seal.tunnelRunning) {
                editor.putLong(KEY_INTERVAL_STARTED_AT, seal.endedAt)
            } else {
                editor.remove(KEY_SESSION_ID)
                    .remove(KEY_SESSION_OWNER_ID)
                    .remove(KEY_SESSION_SEQUENCE)
                    .remove(KEY_INTERVAL_STARTED_AT)
                    .remove(KEY_SESSION_DEVICE_ID)
                    .remove(KEY_SESSION_LEASE_ID)
                    .remove(KEY_SESSION_LAST_LIVE_AT)
                    .remove(KEY_SESSION_PROCESS_ID)
                    .remove(KEY_STOPPED_SESSION_PENDING)
                    .remove(KEY_STOPPED_SESSION_TRIGGER)
                    .remove(KEY_STOPPED_SESSION_ENDED_AT)
                    .remove(KEY_STOPPED_SESSION_IDENTITY)
                    .putBoolean(KEY_SESSION_RUNNING, false)
            }
            check(editor.commit()) { "automatic_diagnostics_session_write_failed" }
            if (seal.tunnelRunning) {
                retainMemoryTimelineAfter(context, seal.endedAt)
            } else {
                clearMemoryTimeline(context)
            }
            memoryGrowthTracker.reset()
            if (seal.tunnelRunning && tunnelRunning) {
                recordMemorySnapshot(context, "checkpoint_started")
            }
            if (
                (seal.trigger != trigger || seal.tunnelRunning != tunnelRunning) &&
                preferences.getBoolean(KEY_SESSION_RUNNING, false)
            ) {
                sealCurrentInterval(context, trigger, tunnelRunning, endedAtUnix, captureRuntimeIdentity)
            } else {
                true
            }
        } catch (error: Throwable) {
            TunnelLog.warning("diagnostics.report_queue_failed", error = error)
            false
        }
    }

    private fun buildReport(
        context: Context,
        reportId: String,
        trigger: String,
        sessionId: String,
        sequence: Int,
        startedAt: Long,
        endedAt: Long,
        tunnelRunning: Boolean,
        connectionLeaseId: String?,
        runtimeIdentity: JSONObject?,
    ): JSONObject {
        val processes = if (automaticDiagnosticsIncludeCurrentProcessMemory(trigger)) {
            androidProcessMemory(context).also {
                logMemorySnapshot(context.packageName, it, "report_$trigger")
            }
        } else {
            JSONArray()
        }
        val finalMemorySample = processes
            .takeIf { automaticDiagnosticsIncludeCurrentProcessMemory(trigger) }
            ?.let {
                automaticDiagnosticsMemorySample(
                    it,
                    "report_$trigger",
                    endedAt,
                )
            }
        val memorySamples = memoryTimelineForReport(
            context,
            startedAt,
            endedAt,
            finalMemorySample,
        )
        // The actual exit may follow lastLiveAt, which seals this interval.
        // Append it after interval filtering and reserve its bounded log space.
        val previousExit = if (trigger == "tunnel_interrupted") {
            previousVpnProcessExit(context, startedAt)
        } else null
        val exitLog = previousExit?.let { it.toString() + "\n" }.orEmpty()
        return JSONObject().apply {
            put("report_id", reportId)
            put("trigger", trigger)
            put("tunnel_session_id", sessionId)
            put("sequence", sequence)
            put("interval_started_at_unix", startedAt)
            put("interval_ended_at_unix", endedAt)
            put("tunnel_running", tunnelRunning)
            connectionLeaseId?.let { put("connection_lease_id", it) }
            put("generated_at_unix", endedAt)
            putDiagnosticIdentity(context, runtimeIdentity)
            put("platform_version", Build.VERSION.RELEASE.takeIf(String::isNotBlank))
            put("architecture", Build.SUPPORTED_ABIS.firstOrNull()?.take(32) ?: "unknown")
            put(
                "application_log",
                applicationLog(context, startedAt, endedAt),
            )
            put(
                "helper_log",
                intervalLog(
                    context,
                    "android-tunnel",
                    MAX_HELPER_LOG_BYTES - exitLog.toByteArray(StandardCharsets.UTF_8).size,
                    startedAt,
                    endedAt,
                ) + exitLog,
            )
            val networkIncidents = intervalLog(
                context,
                "android-network-incidents",
                MAX_NETWORK_INCIDENT_LOG_BYTES,
                startedAt,
                endedAt,
            )
            if (networkIncidents.isNotBlank()) {
                put("network_incidents", networkIncidents)
            }
            put(
                "resource_usage",
                JSONObject().apply {
                    put("measurement_mode", "session_delta")
                    put("session_duration_ms", (endedAt - startedAt).coerceAtLeast(0).times(1000))
                    put(
                        "components",
                        automaticDiagnosticsReportResourceComponents(trigger, processes),
                    )
                    put("memory_samples", memorySamples)
                },
            )
            redundantSnapshotForReport()?.let { put("redundant_runtime", it) }
        }.also {
            previousExit?.let { exit ->
                // Keep the same observation available to manual diagnostics too.
                TunnelLog.info("tunnel.previous_process_exit", exit.keys().asSequence()
                    .filter { it != "timestamp" && it != "level" && it != "event" }
                    .associateWith { exit.get(it) })
            }
        }
    }

    private fun previousVpnProcessExit(context: Context, startedAt: Long): JSONObject {
        val event = JSONObject()
            .put("timestamp", Instant.now().toString())
            .put("level", "info")
            .put("event", "tunnel.previous_process_exit")
            .put("source", "application_exit_info")
            .put("process", "vpn")
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) {
            return event.put("availability", "unsupported")
        }
        return runCatching {
            val pid = preferences(context).getInt(KEY_SESSION_PROCESS_ID, 0)
            if (pid <= 0) return@runCatching event.put("availability", "pid_unavailable")
            event.put("pid", pid)
            val observedAt = System.currentTimeMillis()
            val exit = context.getSystemService(ActivityManager::class.java)
                .getHistoricalProcessExitReasons(context.packageName, pid, 1)
                .firstOrNull {
                    it.pid == pid && it.processName == "${context.packageName}:vpn" &&
                        it.timestamp > 0 && it.timestamp / 1000L >= startedAt &&
                        it.timestamp <= observedAt
                }
                ?: return@runCatching event.put("availability", "not_found")
            event.put("availability", "available")
                .put("exit_timestamp_unix_ms", exit.timestamp)
                .put("exit_reason", automaticDiagnosticsExitReason(exit.reason))
                .put("exit_reason_code", exit.reason)
                .put("exit_status", exit.status)
                .put("importance", exit.importance)
                // SIGKILL alone does not distinguish low memory from other kills.
                .put("low_memory_kill_report_supported", runCatching {
                    ActivityManager.isLowMemoryKillReportSupported()
                }.getOrNull() ?: JSONObject.NULL)
        }.getOrElse { error ->
            event.put("availability", "query_failed")
                .put("error_type", error.javaClass.simpleName.take(64))
        }
    }

    private fun queueConnectionStartFailure(
        context: Context,
        deviceId: String,
        errorCode: String,
        capturedMemorySamples: List<JSONObject>?,
        trigger: String = CONNECTION_START_FAILURE_TRIGGER,
        diagnosticsEpisodeId: Long? = null,
    ): AutomaticDiagnosticsConnectionIntentReportOutcome? {
        ensureDirectories(context)
        val reasonClass = automaticDiagnosticsConnectionIntentReasonClass(errorCode)
        val safeCode = automaticDiagnosticsStartFailureCode(errorCode)
        TunnelLog.warning("diagnostics.connection_start_failed", safeCode)
        val now = nowUnix()
        var queuedRequest: StartFailureRequest? = null
        var pendingExists = false
        var connectionIntentOutcome: AutomaticDiagnosticsConnectionIntentReportOutcome? = null
        withStartFailureLock(context) {
            val requestFile = startFailureRequestFile(context, deviceId)
            val existing = readStartFailureRequestOrQuarantine(context, requestFile, deviceId)
            pendingExists = existing?.sent == false
            val shouldQueue = diagnosticsEpisodeId?.let { episodeId ->
                automaticDiagnosticsConnectionIntentQueuePolicy(
                    existing = existing,
                    diagnosticsEpisodeId = episodeId,
                    now = now,
                    cooldownSeconds = START_FAILURE_COOLDOWN_SECONDS,
                ).also { connectionIntentOutcome = it } ==
                    AutomaticDiagnosticsConnectionIntentReportOutcome.QUEUED_THIS_EPISODE
            } ?: automaticDiagnosticsShouldQueueStartFailure(
                    pendingExists = pendingExists,
                    lastQueuedAt = existing?.queuedAt ?: 0,
                    now = now,
                    cooldownSeconds = START_FAILURE_COOLDOWN_SECONDS,
                )
            if (shouldQueue) {
                queuedRequest = StartFailureRequest(
                    reportId = UUID.randomUUID().toString(),
                    deviceId = deviceId,
                    errorCode = safeCode,
                    queuedAt = now,
                    sent = false,
                    trigger = trigger,
                    memorySamplesJson = automaticDiagnosticsEncodeMemorySamples(
                        capturedMemorySamples.orEmpty(),
                    ),
                    diagnosticsEpisodeId = diagnosticsEpisodeId,
                    runtimeIdentity = captureDiagnosticIdentity(context).toString(),
                ).also {
                    writeStartFailureRequest(requestFile, it)
                }
            }
        }
        if (queuedRequest != null || pendingExists) {
            // Repair or establish the OS job after the request marker is durable.
            runCatching { scheduleSystemUpload(context, delaySeconds = 0) }
                .onFailure {
                    TunnelLog.warning(
                        "diagnostics.start_failure_report_schedule_failed",
                        error = it,
                    )
                }
        }
        if (queuedRequest == null) {
            TunnelLog.info(
                "diagnostics.start_failure_report_deduplicated",
                mapOf("reason_class" to reasonClass, "pending" to pendingExists),
            )
        } else {
            TunnelLog.info(
                "diagnostics.start_failure_report_queued",
                mapOf("report_id" to queuedRequest?.reportId, "reason_class" to reasonClass),
            )
        }
        if (diagnosticsEpisodeId == null) {
            try {
                materializeStartFailureRequest(context, deviceId)
            } finally {
                scheduleSystemUpload(context, delaySeconds = 0)
            }
            return null
        }
        runCatching {
            materializeStartFailureRequest(
                context,
                deviceId,
            )
        }.onFailure {
            TunnelLog.warning(
                "diagnostics.start_failure_report_queue_failed",
                error = it,
            )
        }
        runCatching { scheduleSystemUpload(context, delaySeconds = 0) }
            .onFailure {
                TunnelLog.warning(
                    "diagnostics.start_failure_report_schedule_failed",
                    error = it,
                )
            }
        return connectionIntentOutcome
    }

    private fun materializeStartFailureRequest(
        context: Context,
        requestedDeviceId: String? = null,
    ) {
        val deviceId = requestedDeviceId
            ?: BackgroundCredentialStore.load(context)?.deviceId
            ?: return
        withStartFailureLock(context) {
            val requestFile = startFailureRequestFile(context, deviceId)
            val request = readStartFailureRequestOrQuarantine(context, requestFile, deviceId)
                ?.takeUnless { it.sent }
                ?: return@withStartFailureLock
            val pendingReport = File(pendingDirectory(context), request.reportName)
            if (pendingReport.isFile) return@withStartFailureLock
            if (File(sentDirectory(context), request.reportName).isFile) {
                writeStartFailureRequest(
                    requestFile,
                    request.copy(sent = true, memorySamplesJson = null),
                )
                return@withStartFailureLock
            }
            TunnelLog.info(
                "diagnostics.start_failure_report_materialized",
                mapOf("report_id" to request.reportId, "code" to request.errorCode),
            )
            writePendingReport(
                pendingReport,
                buildStartFailureReport(
                    context,
                    request.reportId,
                    request.queuedAt,
                    request.errorCode,
                    request.memorySamplesJson?.let(::automaticDiagnosticsDecodeMemorySamples),
                    request.trigger,
                    request.runtimeIdentity?.let(::JSONObject),
                ),
            )
        }
    }

    private fun buildStartFailureReport(
        context: Context,
        reportId: String,
        endedAt: Long,
        errorCode: String,
        capturedMemorySamples: List<JSONObject>?,
        trigger: String,
        runtimeIdentity: JSONObject?,
    ): JSONObject {
        val startedAt = (endedAt - START_FAILURE_WINDOW_SECONDS).coerceAtLeast(0)
        if (trigger != CONNECTION_START_FAILURE_TRIGGER) {
            val safeLog = automaticDiagnosticsSafeConnectionIntentLog(
                intervalLog(
                    context,
                    "android-tunnel",
                    MAX_HELPER_LOG_BYTES,
                    startedAt,
                    endedAt,
                ),
            )
            return JSONObject().apply {
                put("report_id", reportId)
                put("trigger", trigger)
                put("generated_at_unix", endedAt)
                putDiagnosticIdentity(context, runtimeIdentity)
                put("platform_version", Build.VERSION.RELEASE.takeIf(String::isNotBlank))
                put("architecture", Build.SUPPORTED_ABIS.firstOrNull()?.take(32) ?: "unknown")
                put("application_log", safeLog)
            }
        }
        val processes = androidProcessMemory(context)
        logMemorySnapshot(context.packageName, processes, "connection_start_failed")
        val finalMemorySample = automaticDiagnosticsMemorySample(
            processes,
            "connection_start_failed",
            endedAt,
        )
        return JSONObject().apply {
            put("report_id", reportId)
            put("trigger", CONNECTION_START_FAILURE_TRIGGER)
            put("generated_at_unix", endedAt)
            putDiagnosticIdentity(context, runtimeIdentity)
            put("platform_version", Build.VERSION.RELEASE.takeIf(String::isNotBlank))
            put("architecture", Build.SUPPORTED_ABIS.firstOrNull()?.take(32) ?: "unknown")
            put("application_log", applicationLog(context, startedAt, endedAt))
            put(
                "helper_log",
                startFailureHelperLog(context, startedAt, endedAt, errorCode),
            )
            put(
                "resource_usage",
                JSONObject().apply {
                    put("measurement_mode", "session_delta")
                    put("session_duration_ms", 0)
                    put("components", automaticDiagnosticsResourceComponents(processes))
                    put(
                        "memory_samples",
                        memoryTimelineForReport(
                            context,
                            startedAt,
                            endedAt,
                            finalMemorySample,
                            capturedMemorySamples,
                        ),
                    )
                },
            )
            redundantSnapshotForReport()?.let { put("redundant_runtime", it) }
        }
    }

    private fun writePendingReport(finalFile: File, payload: JSONObject) {
        val directory = requireNotNull(finalFile.parentFile)
        val temporaryFile = File(directory, ".${finalFile.name}.part")
        val encoded = automaticDiagnosticsCompactReportToBytes(
            payload,
            MAX_REPORT_BYTES,
        ).toString().toByteArray(StandardCharsets.UTF_8)
        try {
            check(encoded.size <= MAX_PENDING_REPORT_BYTES) { "automatic_diagnostics_report_too_large" }
            FileOutputStream(temporaryFile).use { output ->
                val gzip = GZIPOutputStream(output)
                gzip.write(encoded)
                gzip.finish()
                gzip.flush()
                output.fd.sync()
                gzip.close()
            }
            Os.rename(temporaryFile.absolutePath, finalFile.absolutePath)
            fsyncDirectory(directory)
        } finally {
            encoded.fill(0)
            temporaryFile.delete()
        }
    }

    private fun pendingReportFile(context: Context, seal: PendingSeal): File = File(
        pendingDirectory(context),
        automaticDiagnosticsPendingReportName(seal.endedAt, seal.deviceId, seal.reportId),
    )

    private fun loadPendingSeal(preferences: android.content.SharedPreferences): PendingSeal? {
        val encoded = preferences.getString(KEY_PENDING_SEAL, null) ?: return null
        return runCatching {
            val payload = JSONObject(encoded)
            val reportId = UUID.fromString(payload.getString("report_id")).toString()
            val sessionId = UUID.fromString(payload.getString("session_id")).toString()
            val trigger = payload.getString("trigger")
                .takeIf(::automaticDiagnosticsSessionTriggerAllowed)
                ?: error("invalid diagnostics trigger")
            val sequence = payload.getInt("sequence").takeIf { it > 0 }
                ?: error("invalid diagnostics sequence")
            val startedAt = payload.getLong("started_at").takeIf { it > 0 }
                ?: error("invalid diagnostics start")
            val endedAt = payload.getLong("ended_at").takeIf { it >= startedAt }
                ?: error("invalid diagnostics end")
            val deviceId = if (payload.isNull("device_id")) {
                null
            } else {
                UUID.fromString(payload.getString("device_id")).toString()
            }
            PendingSeal(
                reportId = reportId,
                trigger = trigger,
                sessionId = sessionId,
                deviceId = deviceId,
                sequence = sequence,
                startedAt = startedAt,
                endedAt = endedAt,
                tunnelRunning = payload.getBoolean("tunnel_running"),
                connectionLeaseId = if (payload.isNull("connection_lease_id")) {
                    null
                } else {
                    UUID.fromString(payload.getString("connection_lease_id")).toString()
                },
                runtimeIdentity = payload.optJSONObject("runtime_identity")?.toString(),
            )
        }.getOrNull()
    }

    private fun scheduleCheckpointLocked(context: Context, delaySeconds: Long) {
        checkpointFuture?.cancel(false)
        checkpointFuture = executor.schedule(
            { checkpoint(context.applicationContext) },
            delaySeconds.coerceAtLeast(1),
            TimeUnit.SECONDS,
        )
    }

    private fun scheduleMemorySeriesLocked(context: Context) {
        cancelMemorySeriesLocked()
        MEMORY_SAMPLE_DELAYS_SECONDS.forEach { delaySeconds ->
            memorySampleFutures += executor.schedule(
                {
                    if (preferences(context).getBoolean(KEY_SESSION_RUNNING, false)) {
                        recordMemorySnapshot(context, "tunnel_uptime_${delaySeconds}s")
                    }
                },
                delaySeconds,
                TimeUnit.SECONDS,
            )
        }
    }

    private fun cancelMemorySeriesLocked() {
        memorySampleFutures.forEach { it.cancel(false) }
        memorySampleFutures.clear()
    }

    private fun scheduleMemoryGrowthWatchLocked(context: Context) {
        cancelMemoryGrowthWatchLocked()
        memoryGrowthFuture = executor.scheduleWithFixedDelay(
            {
                synchronized(gate) {
                    if (!preferences(context).getBoolean(KEY_SESSION_RUNNING, false)) {
                        return@synchronized
                    }
                    // Reuse the existing 30-second watch: redundant traffic bypasses
                    // TunnelRuntime's legacy data-plane sampler. Never advance a retired owner.
                    runCatching {
                        if (preferences(context).contains(KEY_SESSION_OWNER_ID) &&
                            diagnosticSessionRunning(context) == true
                        ) onDataPlaneObserved(context)
                    }.onFailure { TunnelLog.warning("diagnostics.last_live_observation_failed") }
                    runCatching { androidProcessMemory(context) }
                        .onSuccess { processes ->
                            val residentBytes = automaticDiagnosticsTotalResidentBytes(processes)
                            if (memoryGrowthTracker.observe(residentBytes)) {
                                recordMemorySnapshot(
                                    context,
                                    "memory_growth_threshold",
                                    processes,
                                )
                            }
                            if (
                                sessionMemoryDetailGate.shouldCapture(
                                    processRssBytes(Process.myPid()),
                                )
                            ) {
                                scheduleSessionMemoryMappingSeries(context)
                            }
                        }
                        .onFailure {
                            TunnelLog.warning("diagnostics.memory_watch_failed", error = it)
                        }
                }
            },
            MEMORY_GROWTH_POLL_SECONDS,
            MEMORY_GROWTH_POLL_SECONDS,
            TimeUnit.SECONDS,
        )
    }

    private fun cancelMemoryGrowthWatchLocked() {
        memoryGrowthFuture?.cancel(false)
        memoryGrowthFuture = null
    }

    private fun scheduleSessionMemoryMappingSeries(context: Context) {
        val captureGeneration = memoryCaptureGeneration.current()
        if (captureGeneration <= 0) return
        val capturedAtElapsedMillis = SystemClock.elapsedRealtime()
        val diagnostics = TunnelStartMemoryDiagnostics(captureGeneration, baselineRssBytes = null)
        tunnelStartMemoryMappingSamples().forEach { request ->
            scheduleOptionalMemoryCapture(captureGeneration, request.delayMillis) {
                diagnostics.recordMappingSample(
                    context = context.applicationContext,
                    stage = "session_memory_growth",
                    transport = sessionTransport,
                    sample = request.sample,
                    capturedAtElapsedMillis = capturedAtElapsedMillis,
                    reasonPrefix = "tunnel_session_memory_mappings",
                    captureMode = request.mode,
                )
            }
        }
    }

    private fun recordMemorySnapshot(
        context: Context,
        reason: String,
    ) = automaticDiagnosticsRunWithLifecycleGate(gate) {
        runCatching { androidProcessMemory(context) }
            .onSuccess { recordMemorySnapshot(context, reason, it) }
            .onFailure { TunnelLog.warning("diagnostics.memory_snapshot_failed", error = it) }
    }

    private fun recordMemorySnapshot(
        context: Context,
        reason: String,
        processes: JSONArray,
    ) = automaticDiagnosticsRunWithLifecycleGate(gate) {
        logMemorySnapshot(context.packageName, processes, reason)
        val residentBytes = automaticDiagnosticsTotalResidentBytes(processes)
        memoryGrowthTracker.reset(residentBytes)
        if (preferences(context).getBoolean(KEY_SESSION_RUNNING, false)) {
            appendMemoryTimelineSample(
                context,
                automaticDiagnosticsMemorySample(processes, reason, nowUnix()),
            )
        }
    }

    private fun scheduleUploadLocked(context: Context, requestedDelaySeconds: Long) {
        if (!hasPendingWork(context)) {
            uploadFuture?.cancel(false)
            uploadFuture = null
            uploadScheduleGeneration.incrementAndGet()
            immediateUploadPending.set(false)
            preferences(context).edit()
                .remove(KEY_LAST_ATTEMPTED_REPORT)
                .putInt(KEY_RETRY_ATTEMPT, 0)
                .putLong(KEY_NEXT_UPLOAD_AT, 0)
                .apply()
            if (!systemJobRunning.get()) cancelSystemUpload(context)
            return
        }
        val preferences = preferences(context)
        val persistedDelay = (preferences.getLong(KEY_NEXT_UPLOAD_AT, 0) - nowUnix()).coerceAtLeast(0)
        val delay = maxOf(requestedDelaySeconds, persistedDelay)
        uploadFuture?.cancel(false)
        val scheduleGeneration = uploadScheduleGeneration.incrementAndGet()
        immediateUploadPending.set(delay == 0L)
        uploadFuture = executor.schedule(
            {
                try {
                    processNext(context.applicationContext)
                } finally {
                    if (uploadScheduleGeneration.get() == scheduleGeneration) {
                        immediateUploadPending.set(false)
                    }
                }
            },
            delay,
            TimeUnit.SECONDS,
        )
        scheduleSystemUpload(context, delay)
    }

    private fun processNext(context: Context): Boolean {
        var startFailureMaterializationFailed = false
        try {
            synchronized(gate) {
                runCatching {
                    materializeStartFailureRequest(context)
                }.onFailure { error ->
                    startFailureMaterializationFailed = true
                    TunnelLog.warning(
                        "diagnostics.report_materialization_failed",
                        "automatic_diagnostics_report_queue_failed",
                        error,
                    )
                }
                val preferences = preferences(context)
                if (!preferences.getBoolean(KEY_SESSION_RUNNING, false)) {
                    preferences.edit()
                        .remove(KEY_STOPPED_SESSION_PENDING)
                        .remove(KEY_STOPPED_SESSION_TRIGGER)
                        .remove(KEY_STOPPED_SESSION_ENDED_AT)
                        .remove(KEY_STOPPED_SESSION_IDENTITY)
                        .remove(KEY_PENDING_SEAL)
                        .apply()
                } else if (preferences.getBoolean(KEY_STOPPED_SESSION_PENDING, false)) {
                    if (!sealPendingStop(context)) {
                        scheduleRetry(context, "automatic_diagnostics_report_queue_failed")
                        return true
                    }
                } else {
                    val seal = loadPendingSeal(preferences)
                    if (seal == null && preferences.contains(KEY_PENDING_SEAL)) {
                        preferences.edit().remove(KEY_PENDING_SEAL).apply()
                    }
                    seal?.let {
                        if (!sealCurrentInterval(context, it.trigger, it.tunnelRunning, captureRuntimeIdentity = false)) {
                            scheduleRetry(context, "automatic_diagnostics_report_queue_failed")
                            return true
                        }
                    }
                }
                Unit
            }
        } catch (error: Throwable) {
            TunnelLog.warning(
                "diagnostics.report_materialization_failed",
                "automatic_diagnostics_report_queue_failed",
                error,
            )
            scheduleRetry(context, "automatic_diagnostics_report_queue_failed")
            return true
        }
        val hasUploadableReport = BackgroundCredentialStore.load(context)?.deviceId?.let { deviceId ->
            pendingReports(context).any {
                automaticDiagnosticsPendingReportScope(it.name) == deviceId
            }
        } == true
        if (startFailureMaterializationFailed && !hasUploadableReport) {
            scheduleRetry(context, "automatic_diagnostics_report_queue_failed")
        }
        return uploadNext(context)
    }

    // Serialize the two workers only while freezing the first attachment.
    // No HTTP or service lifecycle lock is held here.
    @Synchronized
    private fun prepareLogcat(
        context: Context,
        report: File,
        uploading: Boolean,
        until: Long? = null,
    ): JSONObject {
        // Retirement shares one deadline with its executor queue. An upload
        // starts its own read only after acquiring this monitor.
        val deadline = until ?: (System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(STOP_SEAL_WAIT_MS))
        if (!uploading && System.nanoTime() >= deadline) return JSONObject()
        val payload = if (uploading || report.isFile) readPendingReport(report) else JSONObject()
        if (uploading && payload.has("logcat_log")) return payload
        val root = context.noBackupFilesDir
        val marker = if (payload.optString("trigger") == "tunnel_stopped") {
            "diagnostics.report_queued report_id=" + payload.getString("report_id")
        } else null
        // Check all pending Stops for this device against the same snapshot.
        // Waiting for the newest marker must not starve an earlier report.
        val scope = automaticDiagnosticsPendingReportScope(report.name)
        val pending = if ((uploading && marker == null) || System.nanoTime() >= deadline) {
            mutableListOf()
        } else pendingReports(context).filterTo(mutableListOf()) {
            it != report && automaticDiagnosticsPendingReportScope(it.name) == scope
        }
        val logs = File(root, "diagnostics/logcat")
        fun tail() = runCatching {
            ru.nelomai.runtime.v1.LogcatJournal.snapshot(logs, 16 * 1024)
        }.getOrNull()
        while ((marker != null || pending.isNotEmpty()) && System.nanoTime() < deadline) {
            // Observe the tail before reading the complete snapshot so a
            // marker arriving between the two cannot be missed.
            val before = tail()
            if (System.nanoTime() >= deadline) break
            val snapshot = ru.nelomai.runtime.v1.PersistentLogcat.snapshot(root.absolutePath)
            if (marker != null && marker in snapshot && !payload.has("logcat_log") &&
                System.nanoTime() < deadline && automaticDiagnosticsAttachLogcatOnce(payload) { snapshot }
            ) {
                if (uploading || (!payload.isNull("logcat_log") && System.nanoTime() < deadline)) {
                    writePendingReport(report, payload)
                } else payload.remove("logcat_log")
            }
            val files = pending.iterator()
            while (files.hasNext() && System.nanoTime() < deadline) {
                val file = files.next()
                val id = file.name.removeSuffix(REPORT_SUFFIX).substringAfterLast('_')
                if ("diagnostics.report_queued report_id=$id" !in snapshot) continue
                files.remove()
                runCatching {
                    val older = readPendingReport(file)
                    if (older.optString("trigger") == "tunnel_stopped" && older.optString("report_id") == id &&
                        automaticDiagnosticsAttachLogcatOnce(older) { snapshot } && !older.isNull("logcat_log") &&
                        System.nanoTime() < deadline
                    ) writePendingReport(file, older)
                }
            }
            if (marker == null || payload.has("logcat_log")) break
            // Any change may belong to a different pending Stop. Periodic
            // complete reads also cover a burst ending in an identical tail.
            val nextScan = minOf(deadline, System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(50))
            while (System.nanoTime() < nextScan) {
                val left = nextScan - System.nanoTime()
                if (left > 0) TimeUnit.NANOSECONDS.sleep(minOf(left, TimeUnit.MILLISECONDS.toNanos(10)))
                if (System.nanoTime() >= nextScan || tail() != before) break
            }
        }
        // Only the first upload can commit a missing attachment. A timeout
        // during optional Stop capture leaves the report eligible for retry.
        if (uploading && automaticDiagnosticsAttachLogcatOnce(payload) {
                // The collector may have advanced during the last tail poll.
                ru.nelomai.runtime.v1.PersistentLogcat.snapshot(root.absolutePath)
            }
        ) {
            writePendingReport(report, payload)
        }
        return payload
    }

    private fun uploadNext(context: Context): Boolean {
        if (!uploadQueued.compareAndSet(false, true)) return false
        try {
            val credential = BackgroundCredentialStore.load(context) ?: return true
            val reports = pendingReports(context).filter {
                automaticDiagnosticsPendingReportScope(it.name) == credential.deviceId
            }
            val preferences = preferences(context)
            val reportName = automaticDiagnosticsNextPendingReport(
                reports.map(File::getName),
                preferences.getString(KEY_LAST_ATTEMPTED_REPORT, null),
            ) ?: return true
            val report = reports.first { it.name == reportName }
            check(
                preferences.edit().putString(KEY_LAST_ATTEMPTED_REPORT, report.name).commit(),
            ) { "automatic_diagnostics_attempt_write_failed" }
            val payload = prepareLogcat(context, report, uploading = true)
            val expectedReportId = payload.getString("report_id")
            val response = BackgroundConnectionClient.uploadDiagnostics(credential, payload)
            if (response.getString("report_id") != expectedReportId) {
                throw BackgroundConnectionException("invalid_diagnostics_response")
            }
            markSent(context, report)
            val morePending = pendingReports(context).any {
                automaticDiagnosticsPendingReportScope(it.name) == credential.deviceId
            }
            preferences(context).edit()
                .putInt(KEY_RETRY_ATTEMPT, 0)
                .putLong(
                    KEY_NEXT_UPLOAD_AT,
                    if (morePending) nowUnix() + SUCCESS_UPLOAD_SPACING_SECONDS else 0,
                )
                .apply()
            TunnelLog.info(
                "diagnostics.report_uploaded",
                mapOf("report_id" to expectedReportId),
            )
            synchronized(gate) {
                scheduleUploadLocked(context, SUCCESS_UPLOAD_SPACING_SECONDS)
            }
        } catch (error: Throwable) {
            val code = (error as? BackgroundConnectionException)?.code
                ?: "automatic_diagnostics_upload_failed"
            TunnelLog.warning("diagnostics.report_upload_failed", code, error)
            scheduleRetry(context, code)
        } finally {
            uploadQueued.set(false)
        }
        return true
    }

    private fun scheduleRetry(context: Context, code: String) {
        val preferences = preferences(context)
        val attempt = preferences.getInt(KEY_RETRY_ATTEMPT, 0)
        val delay = automaticDiagnosticsRetryDelaySeconds(attempt)
        preferences.edit()
            .putInt(KEY_RETRY_ATTEMPT, (attempt + 1).coerceAtMost(RETRY_DELAYS_SECONDS.size))
            .putLong(KEY_NEXT_UPLOAD_AT, nowUnix() + delay)
            .apply()
        TunnelLog.info(
            "diagnostics.upload_retry_scheduled",
            mapOf("code" to code, "delay_seconds" to delay),
        )
        synchronized(gate) {
            scheduleUploadLocked(context, delay)
        }
    }

    private fun readPendingReport(file: File): JSONObject =
        FileInputStream(file).use { input ->
            automaticDiagnosticsReadCompressedReport(input)
        }

    private fun markSent(context: Context, report: File) {
        val destination = File(sentDirectory(context), report.name)
        check(report.renameTo(destination)) { "automatic_diagnostics_sent_move_failed" }
        markStartFailureRequestSent(context, report.name)
        pruneSent(context)
    }

    private fun pruneSent(context: Context) {
        val reports = sentDirectory(context).listFiles()
            .orEmpty()
            .filter { it.isFile && it.name.endsWith(REPORT_SUFFIX) }
        val namesToDelete = automaticDiagnosticsSentReportsToPrune(
            reports.map(File::getName),
        )
        reports.filter { it.name in namesToDelete }.forEach { report ->
            if (report.exists() && !report.delete() && report.exists()) {
                TunnelLog.warning(
                    "diagnostics.sent_prune_failed",
                    "delete_failed",
                )
            }
        }
    }

    private fun pendingReports(context: Context): List<File> =
        pendingDirectory(context).listFiles()
            .orEmpty()
            .filter { it.isFile && it.name.endsWith(REPORT_SUFFIX) }
            .sortedBy(File::getName)

    private fun hasPendingWork(context: Context): Boolean {
        val deviceId = BackgroundCredentialStore.load(context)?.deviceId
        return automaticDiagnosticsHasPendingWork(
            pendingReports(context).map(File::getName),
            preferences(context).getBoolean(KEY_STOPPED_SESSION_PENDING, false),
            preferences(context).contains(KEY_PENDING_SEAL),
            deviceId,
            deviceId?.let {
                hasPendingStartFailureRequest(context, it)
            } == true,
        )
    }

    private fun markStoppedSessionPending(
        context: Context,
        trigger: String,
        endedAtUnix: Long?,
        captureRuntimeIdentity: Boolean = false,
    ) {
        check(trigger == "tunnel_stopped" || trigger == "tunnel_interrupted")
        val preferences = preferences(context)
        val editor = preferences.edit()
            .putBoolean(KEY_STOPPED_SESSION_PENDING, true)
            .putString(KEY_STOPPED_SESSION_TRIGGER, trigger)
        if (!preferences.getBoolean(KEY_STOPPED_SESSION_PENDING, false)) {
            // Freeze public provenance with the first end marker, before Stop ACK.
            // Repeated cleanup must preserve both known identity and legacy absence.
            if (captureRuntimeIdentity) {
                editor.putString(KEY_STOPPED_SESSION_IDENTITY, captureDiagnosticIdentity(context).toString())
            } else {
                editor.remove(KEY_STOPPED_SESSION_IDENTITY)
            }
        }
        if (endedAtUnix == null) {
            editor.remove(KEY_STOPPED_SESSION_ENDED_AT)
        } else {
            editor.putLong(KEY_STOPPED_SESSION_ENDED_AT, endedAtUnix)
        }
        val saved = editor.commit()
        scheduleSystemUpload(context, 0)
        check(saved) { "automatic_diagnostics_session_write_failed" }
    }

    private fun ensureDirectories(context: Context) {
        check(pendingDirectory(context).mkdirs() || pendingDirectory(context).isDirectory)
        check(sentDirectory(context).mkdirs() || sentDirectory(context).isDirectory)
        check(startFailureDirectory(context).mkdirs() || startFailureDirectory(context).isDirectory)
    }

    private fun pendingDirectory(context: Context): File =
        File(AndroidRuntimeNamespace.directory(context), "$AUTOMATIC_DIAGNOSTICS_DIRECTORY/$PENDING_DIRECTORY")

    private fun sentDirectory(context: Context): File =
        File(AndroidRuntimeNamespace.directory(context), "$AUTOMATIC_DIAGNOSTICS_DIRECTORY/$SENT_DIRECTORY")

    private fun startFailureDirectory(context: Context): File =
        File(AndroidRuntimeNamespace.directory(context), "$AUTOMATIC_DIAGNOSTICS_DIRECTORY/$START_FAILURE_DIRECTORY")

    private fun memoryTimelineFile(context: Context): File =
        File(AndroidRuntimeNamespace.directory(context), "$AUTOMATIC_DIAGNOSTICS_DIRECTORY/$MEMORY_TIMELINE_FILE")

    private fun readMemoryTimelineSamples(context: Context): List<JSONObject> {
        val file = memoryTimelineFile(context)
        if (!file.isFile || file.length() > MAX_MEMORY_TIMELINE_FILE_BYTES) return emptyList()
        return file.readLines(StandardCharsets.UTF_8)
            .mapNotNull { line -> runCatching { JSONObject(line) }.getOrNull() }
            .filter { it.optLong("timestamp_unix", -1L) >= 0L }
    }

    private fun snapshotMemoryTimeline(context: Context): List<JSONObject> =
        synchronized(memoryTimelineGate) {
            readMemoryTimelineSamples(context).map { sample ->
                JSONObject(sample.toString())
            }
        }

    private fun writeMemoryTimelineSamples(context: Context, samples: List<JSONObject>) {
        ensureDirectories(context)
        val file = memoryTimelineFile(context)
        val temporary = File(requireNotNull(file.parentFile), ".${file.name}.part")
        try {
            FileOutputStream(temporary).use { output ->
                val writer = output.bufferedWriter(StandardCharsets.UTF_8)
                samples.forEach { sample ->
                    writer.write(sample.toString())
                    writer.newLine()
                }
                writer.flush()
                output.fd.sync()
            }
            check(temporary.length() <= MAX_MEMORY_TIMELINE_FILE_BYTES) {
                "automatic_diagnostics_memory_timeline_too_large"
            }
            Os.rename(temporary.absolutePath, file.absolutePath)
            fsyncDirectory(requireNotNull(file.parentFile))
        } finally {
            temporary.delete()
        }
    }

    private fun appendMemoryTimelineSample(context: Context, sample: JSONObject) {
        synchronized(memoryTimelineGate) {
            val samples = readMemoryTimelineSamples(context) + sample
            writeMemoryTimelineSamples(
                context,
                automaticDiagnosticsBoundMemorySamples(
                    samples,
                    MAX_MEMORY_TIMELINE_SAMPLES,
                ),
            )
        }
    }

    private fun memoryTimelineForReport(
        context: Context,
        startedAt: Long,
        endedAt: Long,
        finalSample: JSONObject?,
        capturedMemorySamples: List<JSONObject>? = null,
    ): JSONArray = synchronized(memoryTimelineGate) {
        JSONArray(
            automaticDiagnosticsMemorySamplesForReport(
                samples = capturedMemorySamples ?: readMemoryTimelineSamples(context),
                startedAt = startedAt,
                endedAt = endedAt,
                finalSample = finalSample,
                maximum = MAX_MEMORY_TIMELINE_SAMPLES,
            ),
        )
    }

    private fun clearMemoryTimeline(context: Context) {
        synchronized(memoryTimelineGate) {
            val file = memoryTimelineFile(context)
            if (file.exists() && !file.delete() && file.exists()) {
                TunnelLog.warning("diagnostics.memory_timeline_clear_failed", "delete_failed")
            }
        }
    }

    private fun retainMemoryTimelineAfter(context: Context, endedAt: Long) {
        synchronized(memoryTimelineGate) {
            val retained = automaticDiagnosticsMemorySamplesAfter(
                readMemoryTimelineSamples(context),
                endedAt,
            )
            if (retained.isEmpty()) {
                val file = memoryTimelineFile(context)
                if (file.exists() && !file.delete() && file.exists()) {
                    TunnelLog.warning("diagnostics.memory_timeline_clear_failed", "delete_failed")
                }
            } else {
                writeMemoryTimelineSamples(context, retained)
            }
        }
    }

    private fun startFailureRequestFile(context: Context, deviceId: String): File =
        File(startFailureDirectory(context), "$deviceId$START_FAILURE_REQUEST_SUFFIX")

    private fun startFailureLockFile(context: Context): File =
        File(startFailureDirectory(context), ".queue.lock")

    private fun <T> withStartFailureLock(context: Context, action: () -> T): T {
        ensureDirectories(context)
        return RandomAccessFile(startFailureLockFile(context), "rw").use { lockFile ->
            lockFile.channel.use { channel ->
                channel.lock().use { action() }
            }
        }
    }

    private fun readStartFailureRequest(
        file: File,
        expectedDeviceId: String,
    ): StartFailureRequest? {
        if (!file.isFile) return null
        check(file.length() <= MAX_START_FAILURE_REQUEST_BYTES) {
            "automatic_diagnostics_start_failure_request_too_large"
        }
        return StartFailureRequest.fromJson(file.readText(StandardCharsets.UTF_8)).also {
            check(it.deviceId == expectedDeviceId) {
                "automatic_diagnostics_start_failure_request_device_mismatch"
            }
        }
    }

    private fun readStartFailureRequestOrQuarantine(
        context: Context,
        file: File,
        expectedDeviceId: String,
    ): StartFailureRequest? = try {
        readStartFailureRequest(file, expectedDeviceId)
    } catch (error: Throwable) {
        val quarantineFile = File(
            startFailureDirectory(context),
            "${file.name}.corrupt-${nowUnix()}-${UUID.randomUUID()}",
        )
        try {
            Os.rename(file.absolutePath, quarantineFile.absolutePath)
            fsyncDirectory(requireNotNull(file.parentFile))
        } catch (quarantineError: Throwable) {
            error.addSuppressed(quarantineError)
            throw error
        }
        TunnelLog.warning(
            "diagnostics.start_failure_request_quarantined",
            "invalid_start_failure_request",
            error,
        )
        null
    }

    private fun writeStartFailureRequest(file: File, request: StartFailureRequest) {
        val temporaryFile = File(requireNotNull(file.parentFile), ".${file.name}.part")
        val encoded = request.toJson().toByteArray(StandardCharsets.UTF_8)
        try {
            check(encoded.size <= MAX_START_FAILURE_REQUEST_BYTES) {
                "automatic_diagnostics_start_failure_request_too_large"
            }
            FileOutputStream(temporaryFile).use { output ->
                output.write(encoded)
                output.flush()
                output.fd.sync()
            }
            Os.rename(temporaryFile.absolutePath, file.absolutePath)
            fsyncDirectory(requireNotNull(file.parentFile))
        } finally {
            encoded.fill(0)
            temporaryFile.delete()
        }
    }

    private fun hasPendingStartFailureRequest(context: Context, deviceId: String): Boolean =
        withStartFailureLock(context) {
            val file = startFailureRequestFile(context, deviceId)
            if (!file.isFile) return@withStartFailureLock false
            readStartFailureRequestOrQuarantine(context, file, deviceId)?.sent == false
        }

    private fun markStartFailureRequestSent(context: Context, reportName: String) {
        val deviceId = automaticDiagnosticsPendingReportScope(reportName) ?: return
        withStartFailureLock(context) {
            val file = startFailureRequestFile(context, deviceId)
            val request = readStartFailureRequestOrQuarantine(context, file, deviceId)
                ?: return@withStartFailureLock
            if (!request.sent && request.reportName == reportName) {
                writeStartFailureRequest(
                    file,
                    request.copy(sent = true, memorySamplesJson = null),
                )
            }
        }
    }

    private fun fsyncDirectory(directory: File) {
        val descriptor = Os.open(directory.absolutePath, OsConstants.O_RDONLY, 0)
        try {
            Os.fsync(descriptor)
        } finally {
            Os.close(descriptor)
        }
    }

    private fun preferences(context: Context) = context.getSharedPreferences(
        AndroidRuntimeNamespace.record(AUTOMATIC_DIAGNOSTICS_PREFERENCES),
        Context.MODE_PRIVATE,
    )

    private fun scheduleSystemUpload(context: Context, delaySeconds: Long) {
        if (systemJobRunning.get()) return
        val delayMillis = delaySeconds.coerceAtLeast(0).let { seconds ->
            if (seconds > Long.MAX_VALUE / 1000L) Long.MAX_VALUE else seconds * 1000L
        }
        val job = JobInfo.Builder(
            AUTOMATIC_DIAGNOSTICS_JOB_ID,
            ComponentName(context, AutomaticDiagnosticsJobService::class.java),
        )
            .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
            .setMinimumLatency(delayMillis)
            .setPersisted(true)
            .build()
        val scheduler = context.getSystemService(JobScheduler::class.java)
        if (scheduler.schedule(job) != JobScheduler.RESULT_SUCCESS) {
            TunnelLog.warning("diagnostics.job_schedule_failed")
        }
    }

    private fun cancelSystemUpload(context: Context) {
        context.getSystemService(JobScheduler::class.java).cancel(AUTOMATIC_DIAGNOSTICS_JOB_ID)
    }

    private fun scheduleSystemUploadFromPersistedState(context: Context) {
        if (!hasPendingWork(context)) {
            cancelSystemUpload(context)
            return
        }
        val delay = (
            preferences(context).getLong(KEY_NEXT_UPLOAD_AT, 0) - nowUnix()
        ).coerceAtLeast(0)
        scheduleSystemUpload(context, delay)
    }
}

class AutomaticDiagnosticsJobService : JobService() {
    override fun onStartJob(parameters: JobParameters): Boolean {
        TunnelLog.initialize(applicationContext)
        AutomaticDiagnostics.captureLegacySessionWatermark(applicationContext)
        AutomaticDiagnostics.runScheduledUpload(applicationContext) {
            jobFinished(parameters, false)
        }
        return true
    }

    override fun onStopJob(parameters: JobParameters): Boolean = true
}

internal fun androidProcessMemory(context: Context): JSONArray {
    val activityManager = context.getSystemService(ActivityManager::class.java)
    val packageName = context.packageName
    val processes = activityManager.runningAppProcesses.orEmpty()
        .asSequence()
        .filter { process ->
            process.uid == Process.myUid() &&
                (process.processName == packageName || process.processName.startsWith("$packageName:"))
        }
        .sortedBy { it.processName }
        .take(4)
        .toList()
    if (processes.isEmpty()) {
        val pid = Process.myPid()
        val info = activityManager.getProcessMemoryInfo(intArrayOf(pid)).firstOrNull()
        val smaps = automaticDiagnosticsReadSmapsRollup(pid)
        return JSONArray().apply {
            put(JSONObject().apply {
                put("processId", pid.toLong())
                put("processName", currentProcessName(context).take(192))
                putNullable("currentResidentMemoryBytes", processRssBytes(pid))
                putNullable("peakResidentMemoryBytes", processPeakRssBytes(pid))
                putNullable("currentProportionalMemoryBytes", info?.totalPss?.toLong()?.times(1024L))
                putNullable("currentPrivateDirtyMemoryBytes", info?.totalPrivateDirty?.toLong()?.times(1024L))
                putNullable("smapsResidentMemoryBytes", smaps?.residentBytes)
                putNullable("smapsProportionalMemoryBytes", smaps?.proportionalBytes)
                putNullable("smapsPrivateDirtyMemoryBytes", smaps?.privateDirtyBytes)
                putAndroidMemoryStats(info)
            })
        }
    }
    val memory = activityManager.getProcessMemoryInfo(processes.map { it.pid }.toIntArray())
    return JSONArray().apply {
        processes.forEachIndexed { index, process ->
            val info = memory.getOrNull(index)
            val smaps = automaticDiagnosticsReadSmapsRollup(process.pid)
            put(JSONObject().apply {
                put("processId", process.pid.toLong())
                put("processName", process.processName.take(192))
                putNullable("currentResidentMemoryBytes", processRssBytes(process.pid))
                putNullable("peakResidentMemoryBytes", processPeakRssBytes(process.pid))
                putNullable("currentProportionalMemoryBytes", info?.totalPss?.toLong()?.times(1024L))
                putNullable("currentPrivateDirtyMemoryBytes", info?.totalPrivateDirty?.toLong()?.times(1024L))
                putNullable("smapsResidentMemoryBytes", smaps?.residentBytes)
                putNullable("smapsProportionalMemoryBytes", smaps?.proportionalBytes)
                putNullable("smapsPrivateDirtyMemoryBytes", smaps?.privateDirtyBytes)
                putAndroidMemoryStats(info)
            })
        }
    }
}

private fun automaticDiagnosticsReadSmapsRollup(
    processId: Int,
): AutomaticDiagnosticsSmapsRollup? = runCatching {
    File("/proc/$processId/smaps_rollup").bufferedReader().useLines {
        automaticDiagnosticsParseSmapsRollup(it)
    }
}.getOrNull()

internal fun automaticDiagnosticsMemorySampleDelaysSeconds(): List<Long> = listOf(
    60L,
    5 * 60L,
    15 * 60L,
    30 * 60L,
    60 * 60L,
    3 * 60 * 60L,
)

internal fun automaticDiagnosticsMemoryStatBytes(
    memoryStats: Map<String, String>,
    name: String,
): Long? = memoryStats[name]?.toLongOrNull()?.times(1024L)

private fun JSONObject.putAndroidMemoryStats(info: Debug.MemoryInfo?) {
    val stats = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
        info?.memoryStats.orEmpty()
    } else {
        emptyMap()
    }
    putNullable("pssJavaHeapBytes", automaticDiagnosticsMemoryStatBytes(stats, "summary.java-heap"))
    putNullable("pssNativeHeapBytes", automaticDiagnosticsMemoryStatBytes(stats, "summary.native-heap"))
    putNullable("pssCodeBytes", automaticDiagnosticsMemoryStatBytes(stats, "summary.code"))
    putNullable("pssStackBytes", automaticDiagnosticsMemoryStatBytes(stats, "summary.stack"))
    putNullable("pssGraphicsBytes", automaticDiagnosticsMemoryStatBytes(stats, "summary.graphics"))
    putNullable("pssPrivateOtherBytes", automaticDiagnosticsMemoryStatBytes(stats, "summary.private-other"))
    putNullable("pssSystemBytes", automaticDiagnosticsMemoryStatBytes(stats, "summary.system"))
}

internal data class AutomaticDiagnosticsProcessMemory(
    val residentBytes: Long?,
    val proportionalBytes: Long?,
)

internal fun automaticDiagnosticsDetailedMemoryComponent(
    processId: Int,
    liveResidentBytes: Long?,
    peakResidentBytes: Long?,
    activityManagerPssBytes: Long?,
    activityManagerCodePssBytes: Long?,
    rollup: AutomaticDiagnosticsSmapsRollup?,
): JSONObject = JSONObject().apply {
    put("component", "android_vpn_process")
    put("process_id", processId)
    putNullable("peak_resident_memory_bytes", peakResidentBytes)
    if (rollup != null) {
        put("source", "android_smaps")
        put("current_resident_memory_bytes", rollup.residentBytes)
        put("current_proportional_memory_bytes", rollup.proportionalBytes)
    } else {
        put("source", "android_activity_manager_memory_info")
        putNullable("current_resident_memory_bytes", liveResidentBytes)
        putNullable("current_proportional_memory_bytes", activityManagerPssBytes)
        putNullable("pss_code_bytes", activityManagerCodePssBytes)
    }
}

internal class AutomaticDiagnosticsMemoryCaptureGeneration {
    private val current = AtomicLong(0)

    fun begin(): Long = current.incrementAndGet()

    fun isCurrent(generation: Long): Boolean = generation > 0 && current.get() == generation

    fun current(): Long = current.get()

    fun invalidate() {
        current.incrementAndGet()
    }
}

internal class AutomaticDiagnosticsMemoryGrowthTracker(
    private val thresholdBytes: Long,
) {
    private var baselineBytes: Long? = null

    @Synchronized
    fun observe(currentBytes: Long?): Boolean {
        val current = currentBytes ?: return false
        val baseline = baselineBytes
        if (baseline == null) {
            baselineBytes = current
            return false
        }
        if (current < baseline) {
            baselineBytes = current
            return false
        }
        if (current - baseline < thresholdBytes) return false
        baselineBytes = current
        return true
    }

    @Synchronized
    fun reset(currentBytes: Long? = null) {
        baselineBytes = currentBytes
    }
}

internal class AutomaticDiagnosticsSessionMemoryDetailGate(
    thresholdBytes: Long,
) {
    private val growthTracker = AutomaticDiagnosticsMemoryGrowthTracker(thresholdBytes)
    private var captured = false

    @Synchronized
    fun shouldCapture(currentBytes: Long?): Boolean {
        val thresholdReached = growthTracker.observe(currentBytes)
        if (!thresholdReached || captured) return false
        captured = true
        return true
    }

    @Synchronized
    fun reset(currentBytes: Long? = null) {
        growthTracker.reset(currentBytes)
        captured = false
    }
}

internal fun automaticDiagnosticsBoundMemorySamples(
    samples: List<JSONObject>,
    maximum: Int,
): List<JSONObject> {
    if (maximum <= 0 || samples.isEmpty()) return emptyList()
    if (samples.size <= maximum) return samples
    if (maximum == 1) return listOf(samples.first())
    val sessionBaselineIndex = samples.indexOfFirst { sample ->
        sample.optString("reason") == "tunnel_started"
    }.takeIf { it >= 0 } ?: 0
    val selectedIndexes = linkedSetOf(sessionBaselineIndex)
    samples.forEachIndexed { index, sample ->
        if (
            selectedIndexes.size < maximum &&
            automaticDiagnosticsIsDetailedMemoryMappingSample(sample.optString("reason"))
        ) {
            selectedIndexes += index
        }
    }
    for (index in samples.lastIndex downTo 0) {
        if (selectedIndexes.size >= maximum) break
        selectedIndexes += index
    }
    return selectedIndexes.sorted().map(samples::get)
}

internal fun automaticDiagnosticsIsDetailedMemoryMappingSample(reason: String): Boolean =
    reason.startsWith("tunnel_start_memory_mappings_") ||
        reason.startsWith("tunnel_session_memory_mappings_")

internal fun automaticDiagnosticsMemorySamplesForReport(
    samples: List<JSONObject>,
    startedAt: Long,
    endedAt: Long,
    finalSample: JSONObject?,
    maximum: Int,
): List<JSONObject> {
    val unique = linkedMapOf<String, JSONObject>()
    (samples + listOfNotNull(finalSample))
        .filter { sample -> sample.optLong("timestamp_unix", -1L) in startedAt..endedAt }
        .forEach { sample ->
            val key = "${sample.optLong("timestamp_unix")}:${sample.optString("reason")}"
            unique[key] = sample
        }
    return automaticDiagnosticsBoundMemorySamples(unique.values.toList(), maximum)
}

internal fun automaticDiagnosticsEncodeMemorySamples(samples: List<JSONObject>): String =
    JSONArray(
        automaticDiagnosticsBoundMemorySamples(samples, MAX_MEMORY_TIMELINE_SAMPLES),
    ).toString().also { encoded ->
        check(
            encoded.toByteArray(StandardCharsets.UTF_8).size <=
                MAX_START_FAILURE_MEMORY_SNAPSHOT_BYTES,
        ) {
            "automatic_diagnostics_memory_snapshot_too_large"
        }
    }

internal fun automaticDiagnosticsDecodeMemorySamples(encoded: String): List<JSONObject> {
    check(
        encoded.toByteArray(StandardCharsets.UTF_8).size <=
            MAX_START_FAILURE_MEMORY_SNAPSHOT_BYTES,
    ) {
        "automatic_diagnostics_memory_snapshot_too_large"
    }
    val payload = JSONArray(encoded)
    check(payload.length() <= MAX_MEMORY_TIMELINE_SAMPLES) {
        "automatic_diagnostics_memory_snapshot_too_many_samples"
    }
    return (0 until payload.length()).map { index ->
        JSONObject(payload.getJSONObject(index).toString())
    }
}

internal fun automaticDiagnosticsMemorySamplesAfter(
    samples: List<JSONObject>,
    endedAt: Long,
): List<JSONObject> = samples.filter { sample ->
    sample.optLong("timestamp_unix", -1L) > endedAt
}

internal fun <T> automaticDiagnosticsRunWithLifecycleGate(
    gate: Any,
    block: () -> T,
): T = synchronized(gate) { block() }

internal fun automaticDiagnosticsCompactReportToBytes(
    payload: JSONObject,
    maximum: Int,
): JSONObject {
    require(maximum > 0)
    val attachment = payload.remove("logcat_log")
    try {
        validateAutomaticDiagnosticsLogcat(attachment)
        // A frozen unavailable snapshot uses null (18 bytes), while a string's
        // field syntax takes 16 bytes before its independently bounded content.
        val attachmentOverhead = when {
            attachment == null -> 0
            attachment == JSONObject.NULL -> 18
            else -> 16
        }
        return compactAutomaticDiagnosticsBaseReport(
            payload,
            maximum - attachmentOverhead,
        )
    } finally {
        if (attachment != null) payload.put("logcat_log", attachment)
    }
}

internal fun automaticDiagnosticsAttachLogcatOnce(
    payload: JSONObject,
    snapshot: () -> String?,
): Boolean {
    if (payload.has("logcat_log")) return false
    val attachment = runCatching {
        snapshot()?.takeIf(String::isNotEmpty)?.also(::validateAutomaticDiagnosticsLogcat)
    }.getOrNull()
    payload.put("logcat_log", attachment ?: JSONObject.NULL)
    return true
}

internal fun automaticDiagnosticsReadCompressedReport(compressed: InputStream): JSONObject =
    GZIPInputStream(compressed).use { input ->
        val output = ByteArrayOutputStream()
        val buffer = ByteArray(8 * 1024)
        while (true) {
            val count = input.read(buffer)
            if (count < 0) break
            check(output.size() + count <= MAX_PENDING_REPORT_BYTES) {
                "automatic_diagnostics_report_too_large"
            }
            output.write(buffer, 0, count)
        }
        val payload = JSONObject(output.toString(StandardCharsets.UTF_8.name()))
        val attachment = payload.remove("logcat_log")
        try {
            validateAutomaticDiagnosticsLogcat(attachment)
            check(payload.toString().toByteArray(StandardCharsets.UTF_8).size <= MAX_REPORT_BYTES) {
                "automatic_diagnostics_report_too_large"
            }
        } finally {
            if (attachment != null) payload.put("logcat_log", attachment)
        }
        payload
    }

private fun validateAutomaticDiagnosticsLogcat(attachment: Any?) {
    if (attachment == null || attachment == JSONObject.NULL) return
    check(attachment is String && attachment.toByteArray(StandardCharsets.UTF_8).size <= MAX_LOGCAT_BYTES) {
        "automatic_diagnostics_logcat_too_large"
    }
}

private fun compactAutomaticDiagnosticsBaseReport(
    payload: JSONObject,
    maximum: Int,
): JSONObject {
    fun encodedSize(): Int = payload.toString().toByteArray(StandardCharsets.UTF_8).size
    if (encodedSize() <= maximum) return payload

    for (field in listOf("application_log", "helper_log", "network_incidents")) {
        if (!payload.has(field) || payload.isNull(field)) continue
        val original = payload.optString(field)
        if (original.isEmpty()) continue

        payload.put(field, "")
        if (encodedSize() > maximum) continue

        var smallest = 0
        var largest = original.length
        var best = 0
        while (smallest <= largest) {
            val candidate = smallest + (largest - smallest) / 2
            payload.put(field, original.takeLast(candidate))
            if (encodedSize() <= maximum) {
                best = candidate
                smallest = candidate + 1
            } else {
                largest = candidate - 1
            }
        }
        payload.put(field, original.takeLast(best))
        return payload
    }

    check(encodedSize() <= maximum) { "automatic_diagnostics_report_too_large" }
    return payload
}

internal fun automaticDiagnosticsTotalResidentBytes(processes: JSONArray): Long? {
    var total = 0L
    var found = false
    for (index in 0 until processes.length()) {
        processes.getJSONObject(index)
            .optLongOrNull("currentResidentMemoryBytes")
            ?.let { value ->
                total = total.saturatingAdd(value)
                found = true
            }
    }
    return total.takeIf { found }
}

internal fun automaticDiagnosticsMemorySample(
    processes: JSONArray,
    reason: String,
    timestampUnix: Long,
): JSONObject = JSONObject().apply {
    put("timestamp_unix", timestampUnix.coerceAtLeast(0))
    put("reason", reason.take(64))
    putNullable("total_resident_memory_bytes", automaticDiagnosticsTotalResidentBytes(processes))
    put("components", automaticDiagnosticsResourceComponents(processes, includeAggregate = false))
}

internal class TunnelStartMemoryDetailGate(
    private val baselineRssBytes: Long?,
) {
    private val captured = AtomicBoolean(false)

    fun shouldCapture(currentRssBytes: Long?): Boolean {
        val current = currentRssBytes ?: return false
        val growth = baselineRssBytes?.let { baseline -> (current - baseline).coerceAtLeast(0) }
        val thresholdReached = current >= TUNNEL_START_MEMORY_ABSOLUTE_THRESHOLD_BYTES ||
            growth?.let { it >= TUNNEL_START_MEMORY_GROWTH_THRESHOLD_BYTES } == true
        return thresholdReached && captured.compareAndSet(false, true)
    }

    fun hasCaptured(): Boolean = captured.get()
}

internal fun tunnelStartMemoryDelayedStages(): List<Pair<String, Long>> = listOf(
    "after_backend_100ms" to 100L,
    "after_backend_1s" to 1_000L,
    "after_backend_5s" to 5_000L,
)

internal fun tunnelStartMemoryMappingSamples(): List<AutomaticDiagnosticsMemoryCaptureRequest> = listOf(
    AutomaticDiagnosticsMemoryCaptureRequest(
        sample = "initial",
        delayMillis = 0L,
        mode = AutomaticDiagnosticsMemoryCaptureMode.ROLLUP,
    ),
    AutomaticDiagnosticsMemoryCaptureRequest(
        sample = "confirmation",
        delayMillis = 500L,
        mode = AutomaticDiagnosticsMemoryCaptureMode.ROLLUP,
    ),
    AutomaticDiagnosticsMemoryCaptureRequest(
        sample = "settled",
        delayMillis = 5_000L,
        mode = AutomaticDiagnosticsMemoryCaptureMode.ROLLUP,
    ),
)

internal fun containTunnelStartMemoryDiagnosticsFailure(block: () -> Unit): Throwable? =
    runCatching(block).exceptionOrNull()

internal fun runTunnelStartupPostActions(
    required: () -> Unit,
    optionalDiagnostics: () -> Unit,
    onDiagnosticsFailure: (Throwable) -> Unit,
) {
    required()
    containTunnelStartMemoryDiagnosticsFailure(optionalDiagnostics)
        ?.let { failure -> runCatching { onDiagnosticsFailure(failure) } }
}

internal fun runTunnelFailureCleanup(
    optionalDiagnostics: () -> Unit,
    requiredCleanup: () -> Unit,
    onDiagnosticsFailure: (Throwable) -> Unit,
) {
    containTunnelStartMemoryDiagnosticsFailure(optionalDiagnostics)
        ?.let { failure -> runCatching { onDiagnosticsFailure(failure) } }
    requiredCleanup()
}

internal class TunnelStartMemoryDiagnostics(
    private val captureGeneration: Long,
    private val baselineRssBytes: Long?,
) {
    private val processId = Process.myPid()
    private val detailGate = TunnelStartMemoryDetailGate(baselineRssBytes)
    private val startedAtElapsedMillis = SystemClock.elapsedRealtime()

    fun record(context: Context, stage: String, transport: String? = null) {
        val failure = containTunnelStartMemoryDiagnosticsFailure {
            recordUnchecked(context, stage, transport)
        }
        if (failure != null) {
            runCatching {
                TunnelLog.warning("diagnostics.memory_start_failed", error = failure)
            }
        }
    }

    fun recordFailure(context: Context, transport: String? = null) {
        val rssBytes = processRssBytes(processId)
        if (detailGate.shouldCapture(rssBytes)) {
            containTunnelStartMemoryDiagnosticsFailure {
                recordDetailedMemory(context, "start_failed", transport, rssBytes)
            }?.let { failure ->
                runCatching {
                    TunnelLog.warning("diagnostics.memory_start_failed", error = failure)
                }
            }
        }
        if (!detailGate.hasCaptured()) return
        recordMappingSample(
            context = context.applicationContext,
            stage = "start_failed",
            transport = transport,
            sample = "failure",
            capturedAtElapsedMillis = SystemClock.elapsedRealtime(),
            reasonPrefix = "tunnel_start_memory_mappings",
            captureMode = AutomaticDiagnosticsMemoryCaptureMode.ROLLUP,
        )
    }

    fun recordMappingSample(
        context: Context,
        stage: String,
        transport: String?,
        sample: String,
        capturedAtElapsedMillis: Long,
        reasonPrefix: String = "tunnel_start_memory_mappings",
        captureMode: AutomaticDiagnosticsMemoryCaptureMode =
            AutomaticDiagnosticsMemoryCaptureMode.ROLLUP,
    ) {
        val failure = containTunnelStartMemoryDiagnosticsFailure {
            recordMemoryMappings(
                context,
                stage,
                transport,
                sample,
                capturedAtElapsedMillis,
                reasonPrefix,
                captureMode,
            )
        }
        if (failure != null) {
            runCatching {
                TunnelLog.warning("diagnostics.memory_mappings_failed", error = failure)
            }
        }
    }

    private fun recordUnchecked(context: Context, stage: String, transport: String?) {
        val rssBytes = processRssBytes(processId)
        TunnelLog.info(
            "diagnostics.memory_start_stage",
            mapOf(
                "stage" to stage.take(64),
                "transport" to transport,
                "pid" to processId,
                "elapsed_ms" to (
                    SystemClock.elapsedRealtime() - startedAtElapsedMillis
                ).coerceAtLeast(0),
                "rss_bytes" to rssBytes,
                "rss_delta_bytes" to baselineRssBytes?.let { baseline ->
                    rssBytes?.let { current -> (current - baseline).coerceAtLeast(0) }
                },
                "peak_rss_bytes" to processPeakRssBytes(processId),
            ),
        )
        if (detailGate.shouldCapture(rssBytes)) {
            recordDetailedMemory(context, stage, transport, rssBytes)
            val applicationContext = context.applicationContext
            val capturedAtElapsedMillis = SystemClock.elapsedRealtime()
            tunnelStartMemoryMappingSamples().forEach { request ->
                AutomaticDiagnostics.scheduleOptionalMemoryCapture(
                    captureGeneration,
                    request.delayMillis,
                ) {
                    recordMappingSample(
                        applicationContext,
                        stage,
                        transport,
                        request.sample,
                        capturedAtElapsedMillis,
                        captureMode = request.mode,
                    )
                }
            }
        }
    }

    private fun recordDetailedMemory(
        context: Context,
        stage: String,
        transport: String?,
        rssBytes: Long?,
    ) {
        val activityManager = context.getSystemService(ActivityManager::class.java)
        val info = activityManager.getProcessMemoryInfo(intArrayOf(processId)).firstOrNull()
        val runtime = Runtime.getRuntime()
        val memoryStats = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            info?.memoryStats.orEmpty()
        } else {
            emptyMap()
        }
        fun statBytes(name: String): Long? = automaticDiagnosticsMemoryStatBytes(memoryStats, name)
        TunnelLog.info(
            "diagnostics.memory_pressure",
            mapOf(
                "stage" to stage.take(64),
                "transport" to transport,
                "pid" to processId,
                "rss_bytes" to rssBytes,
                "peak_rss_bytes" to processPeakRssBytes(processId),
                "pss_bytes" to info?.totalPss?.toLong()?.times(1024L),
                "private_dirty_bytes" to info?.totalPrivateDirty?.toLong()?.times(1024L),
                "java_heap_used_bytes" to (runtime.totalMemory() - runtime.freeMemory()),
                "java_heap_committed_bytes" to runtime.totalMemory(),
                "java_heap_max_bytes" to runtime.maxMemory(),
                "native_heap_allocated_bytes" to Debug.getNativeHeapAllocatedSize(),
                "native_heap_committed_bytes" to Debug.getNativeHeapSize(),
                "pss_java_heap_bytes" to statBytes("summary.java-heap"),
                "pss_native_heap_bytes" to statBytes("summary.native-heap"),
                "pss_code_bytes" to statBytes("summary.code"),
                "pss_stack_bytes" to statBytes("summary.stack"),
                "pss_graphics_bytes" to statBytes("summary.graphics"),
                "pss_private_other_bytes" to statBytes("summary.private-other"),
                "pss_system_bytes" to statBytes("summary.system"),
            ),
        )
    }

    private fun recordMemoryMappings(
        context: Context,
        stage: String,
        transport: String?,
        sample: String,
        capturedAtElapsedMillis: Long,
        reasonPrefix: String,
        captureMode: AutomaticDiagnosticsMemoryCaptureMode,
    ) {
        val activityManager = context.getSystemService(ActivityManager::class.java)
        val info = activityManager.getProcessMemoryInfo(intArrayOf(processId)).firstOrNull()
        val memoryStats = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            info?.memoryStats.orEmpty()
        } else {
            emptyMap()
        }
        val capture = automaticDiagnosticsCaptureSmaps(
            mode = captureMode,
            readRollup = {
                File("/proc/$processId/smaps_rollup").bufferedReader().useLines {
                    automaticDiagnosticsParseSmapsRollup(it)
                }
            },
            readMappings = {
                File("/proc/$processId/smaps").bufferedReader().useLines {
                    automaticDiagnosticsSummarizeSmaps(it, TUNNEL_START_MEMORY_TOP_MAPPINGS)
                }
            },
        )
        val rollup = capture.rollup
        val smaps = capture.mappings
            ?: AutomaticDiagnosticsSmapsSummary(0, 0, emptyList(), emptyList())
        val smapsErrorType = capture.mappingsErrorType
        val rollupErrorType = capture.rollupErrorType
        val encodedMappings = JSONArray().apply {
            smaps.topMappings.forEach { mapping ->
                put(JSONObject().apply {
                    put("category", mapping.category)
                    put("name", mapping.name)
                    put("resident_bytes", mapping.residentBytes)
                    put("proportional_bytes", mapping.proportionalBytes)
                    put("private_clean_bytes", mapping.privateCleanBytes)
                    put("private_dirty_bytes", mapping.privateDirtyBytes)
                    put("shared_clean_bytes", mapping.sharedCleanBytes)
                    put("shared_dirty_bytes", mapping.sharedDirtyBytes)
                    put("swap_bytes", mapping.swapBytes)
                    put("swap_proportional_bytes", mapping.swapProportionalBytes)
                    put("executable", mapping.executable)
                })
            }
        }
        val encodedCategories = JSONArray().apply {
            smaps.categories.forEach { category ->
                put(JSONObject().apply {
                    put("category", category.category)
                    put("resident_bytes", category.residentBytes)
                    put("proportional_bytes", category.proportionalBytes)
                    put("private_clean_bytes", category.privateCleanBytes)
                    put("private_dirty_bytes", category.privateDirtyBytes)
                    put("shared_clean_bytes", category.sharedCleanBytes)
                    put("shared_dirty_bytes", category.sharedDirtyBytes)
                    put("swap_bytes", category.swapBytes)
                    put("swap_proportional_bytes", category.swapProportionalBytes)
                })
            }
        }
        val elapsedSincePressureMillis = (
            SystemClock.elapsedRealtime() - capturedAtElapsedMillis
        ).coerceAtLeast(0)
        val rssBytes = processRssBytes(processId)
        val peakRssBytes = processPeakRssBytes(processId)
        val pssBytes = info?.totalPss?.toLong()?.times(1024L)
        val pssCodeBytes = automaticDiagnosticsMemoryStatBytes(memoryStats, "summary.code")
        TunnelLog.info(
            "diagnostics.memory_mappings",
            mapOf(
                "stage" to stage.take(64),
                "transport" to transport,
                "sample" to sample,
                "pid" to processId,
                "elapsed_since_pressure_ms" to elapsedSincePressureMillis,
                "rss_bytes" to rssBytes,
                "peak_rss_bytes" to peakRssBytes,
                "pss_bytes" to pssBytes,
                "pss_code_bytes" to pssCodeBytes,
                "smaps_requested" to capture.mappingsRequested,
                "smaps_available" to (capture.mappings != null),
                "smaps_rollup_available" to (rollup != null),
                "smaps_mapping_count" to smaps.mappingCount,
                "smaps_mapping_group_count" to smaps.mappingGroupCount,
                "smaps_error_type" to smapsErrorType,
                "smaps_rollup_error_type" to rollupErrorType,
                "smaps_rss_bytes" to rollup?.residentBytes,
                "smaps_pss_bytes" to rollup?.proportionalBytes,
                "smaps_private_clean_bytes" to rollup?.privateCleanBytes,
                "smaps_private_dirty_bytes" to rollup?.privateDirtyBytes,
                "smaps_shared_clean_bytes" to rollup?.sharedCleanBytes,
                "smaps_shared_dirty_bytes" to rollup?.sharedDirtyBytes,
                "smaps_swap_bytes" to rollup?.swapBytes,
                "smaps_swap_pss_bytes" to rollup?.swapProportionalBytes,
                "mapping_categories" to encodedCategories,
                "top_mappings" to encodedMappings,
            ),
        )
        AutomaticDiagnostics.recordMemoryMappingSample(
            context,
            captureGeneration,
            JSONObject().apply {
                put("timestamp_unix", nowUnix())
                put("reason", "${reasonPrefix}_$sample")
                put("stage", stage.take(64))
                put("transport", transport)
                put("sample", sample)
                put("elapsed_since_pressure_ms", elapsedSincePressureMillis)
                put("smaps_requested", capture.mappingsRequested)
                put("smaps_available", capture.mappings != null)
                put("smaps_rollup_available", rollup != null)
                put("smaps_mapping_count", smaps.mappingCount)
                put("smaps_mapping_group_count", smaps.mappingGroupCount)
                smapsErrorType?.let { put("smaps_error_type", it) }
                rollupErrorType?.let { put("smaps_rollup_error_type", it) }
                put(
                    "components",
                    JSONArray().put(
                        automaticDiagnosticsDetailedMemoryComponent(
                            processId = processId,
                            liveResidentBytes = rssBytes,
                            peakResidentBytes = peakRssBytes,
                            activityManagerPssBytes = pssBytes,
                            activityManagerCodePssBytes = pssCodeBytes,
                            rollup = rollup,
                        ),
                    ),
                )
                putNullable("smaps_rss_bytes", rollup?.residentBytes)
                putNullable("smaps_pss_bytes", rollup?.proportionalBytes)
                putNullable("smaps_private_clean_bytes", rollup?.privateCleanBytes)
                putNullable("smaps_private_dirty_bytes", rollup?.privateDirtyBytes)
                putNullable("smaps_shared_clean_bytes", rollup?.sharedCleanBytes)
                putNullable("smaps_shared_dirty_bytes", rollup?.sharedDirtyBytes)
                putNullable("smaps_swap_bytes", rollup?.swapBytes)
                putNullable("smaps_swap_pss_bytes", rollup?.swapProportionalBytes)
                put("mapping_categories", encodedCategories)
                put("top_mappings", encodedMappings)
            },
        )
    }
}

internal fun automaticDiagnosticsCurrentProcessMemory(
    context: Context,
): AutomaticDiagnosticsProcessMemory {
    val processId = Process.myPid()
    val activityManager = context.getSystemService(ActivityManager::class.java)
    val info = activityManager.getProcessMemoryInfo(intArrayOf(processId)).firstOrNull()
    return AutomaticDiagnosticsProcessMemory(
        residentBytes = processRssBytes(processId),
        proportionalBytes = info?.totalPss?.toLong()?.times(1024L),
    )
}

internal fun automaticDiagnosticsResourceComponents(
    processes: JSONArray,
    includeAggregate: Boolean = true,
): JSONArray {
    val result = JSONArray()
    var resident = 0L
    var peakResident = 0L
    var proportional = 0L
    var privateDirty = 0L
    var residentFound = false
    var peakResidentFound = false
    var proportionalFound = false
    var privateDirtyFound = false
    var smapsUsed = false
    var activityManagerUsed = false
    for (index in 0 until processes.length()) {
        val process = processes.getJSONObject(index)
        val name = process.getString("processName")
        val activityManagerResident = process.optLongOrNull("currentResidentMemoryBytes")
        val activityManagerPss = process.optLongOrNull("currentProportionalMemoryBytes")
        val activityManagerPrivateDirty = process.optLongOrNull("currentPrivateDirtyMemoryBytes")
        val smapsResident = process.optLongOrNull("smapsResidentMemoryBytes")
        val smapsPss = process.optLongOrNull("smapsProportionalMemoryBytes")
        val smapsPrivateDirty = process.optLongOrNull("smapsPrivateDirtyMemoryBytes")
        val currentResident = smapsResident ?: activityManagerResident
        val currentPss = smapsPss ?: activityManagerPss
        val currentPrivateDirty = smapsPrivateDirty ?: activityManagerPrivateDirty
        val hasSmaps = smapsResident != null || smapsPss != null || smapsPrivateDirty != null
        smapsUsed = smapsUsed || hasSmaps
        activityManagerUsed = activityManagerUsed || !hasSmaps
        result.put(JSONObject().apply {
            put("component", if (name.endsWith(":vpn")) "android_vpn_process" else "android_ui_process")
            put(
                "source",
                if (hasSmaps) "android_smaps_rollup" else "android_activity_manager_memory_info",
            )
            put("process_id", process.getLong("processId"))
            put("process_name", name)
            putNullable("current_resident_memory_bytes", currentResident)
            copyLong(process, this, "peakResidentMemoryBytes", "peak_resident_memory_bytes")
            putNullable("current_proportional_memory_bytes", currentPss)
            putNullable("current_private_dirty_memory_bytes", currentPrivateDirty)
            putNullable("activity_manager_pss_bytes", activityManagerPss)
            putNullable("activity_manager_private_dirty_bytes", activityManagerPrivateDirty)
            copyLong(process, this, "pssJavaHeapBytes", "pss_java_heap_bytes")
            copyLong(process, this, "pssNativeHeapBytes", "pss_native_heap_bytes")
            copyLong(process, this, "pssCodeBytes", "pss_code_bytes")
            copyLong(process, this, "pssStackBytes", "pss_stack_bytes")
            copyLong(process, this, "pssGraphicsBytes", "pss_graphics_bytes")
            copyLong(process, this, "pssPrivateOtherBytes", "pss_private_other_bytes")
            copyLong(process, this, "pssSystemBytes", "pss_system_bytes")
            if (listOf(
                    "pssJavaHeapBytes",
                    "pssNativeHeapBytes",
                    "pssCodeBytes",
                    "pssStackBytes",
                    "pssGraphicsBytes",
                    "pssPrivateOtherBytes",
                    "pssSystemBytes",
                ).any(process::has)
            ) {
                put("pss_categories_source", "android_activity_manager_memory_info")
            }
        })
        currentResident?.let {
            residentFound = true
            resident = resident.saturatingAdd(it)
        }
        process.optLongOrNull("peakResidentMemoryBytes")?.let {
            peakResidentFound = true
            peakResident = peakResident.saturatingAdd(it)
        }
        currentPss?.let {
            proportionalFound = true
            proportional = proportional.saturatingAdd(it)
        }
        currentPrivateDirty?.let {
            privateDirtyFound = true
            privateDirty = privateDirty.saturatingAdd(it)
        }
    }
    if (includeAggregate) {
        result.put(JSONObject().apply {
            put("component", "android_application_processes")
            put(
                "source",
                when {
                    smapsUsed && !activityManagerUsed -> "android_smaps_rollup_sum"
                    smapsUsed -> "android_process_memory_mixed_sum"
                    else -> "android_activity_manager_memory_sum"
                },
            )
            putNullable("current_resident_memory_bytes", resident.takeIf { residentFound })
            putNullable("peak_resident_memory_bytes", peakResident.takeIf { peakResidentFound })
            putNullable("current_proportional_memory_bytes", proportional.takeIf { proportionalFound })
            putNullable("current_private_dirty_memory_bytes", privateDirty.takeIf { privateDirtyFound })
        })
    }
    return result
}

private fun logMemorySnapshot(packageName: String, processes: JSONArray, reason: String) {
    for (index in 0 until processes.length()) {
        val process = processes.getJSONObject(index)
        val name = process.optString("processName")
        TunnelLog.info(
            "diagnostics.memory_snapshot",
            mapOf(
                "process" to if (name.endsWith(":vpn")) "vpn" else if (name == packageName) "ui" else "app",
                "reason" to reason.take(64),
                "pid" to process.optLong("processId"),
                "rss_bytes" to (
                    process.optLongOrNull("smapsResidentMemoryBytes")
                        ?: process.optLongOrNull("currentResidentMemoryBytes")
                    ),
                "peak_rss_bytes" to process.optLongOrNull("peakResidentMemoryBytes"),
                "pss_bytes" to (
                    process.optLongOrNull("smapsProportionalMemoryBytes")
                        ?: process.optLongOrNull("currentProportionalMemoryBytes")
                    ),
                "private_dirty_bytes" to (
                    process.optLongOrNull("smapsPrivateDirtyMemoryBytes")
                        ?: process.optLongOrNull("currentPrivateDirtyMemoryBytes")
                    ),
                "activity_manager_pss_bytes" to
                    process.optLongOrNull("currentProportionalMemoryBytes"),
                "pss_java_heap_bytes" to process.optLongOrNull("pssJavaHeapBytes"),
                "pss_native_heap_bytes" to process.optLongOrNull("pssNativeHeapBytes"),
                "pss_code_bytes" to process.optLongOrNull("pssCodeBytes"),
                "pss_stack_bytes" to process.optLongOrNull("pssStackBytes"),
                "pss_graphics_bytes" to process.optLongOrNull("pssGraphicsBytes"),
                "pss_private_other_bytes" to process.optLongOrNull("pssPrivateOtherBytes"),
                "pss_system_bytes" to process.optLongOrNull("pssSystemBytes"),
            ),
        )
    }
}

private fun intervalLog(
    context: Context,
    stem: String,
    maximum: Int,
    startedAt: Long,
    endedAt: Long,
): String {
    val diagnostics = File(AndroidRuntimeNamespace.directory(context), "diagnostics")
    val previous = readTail(File(diagnostics, "$stem.previous.jsonl"), maximum / 2)
    val current = readTail(File(diagnostics, "$stem.jsonl"), maximum)
    return automaticDiagnosticsFilterIntervalLog(
        previous + current,
        startedAt,
        endedAt,
    ).takeLast(maximum)
}

private fun startFailureHelperLog(
    context: Context,
    startedAt: Long,
    endedAt: Long,
    errorCode: String,
): String {
    val interval = intervalLog(
        context,
        "android-tunnel",
        MAX_HELPER_LOG_BYTES,
        startedAt,
        endedAt,
    )
    val durableEvent = JSONObject().apply {
        put("timestamp", Instant.ofEpochSecond(endedAt).toString())
        put("level", "warning")
        put("event", "diagnostics.connection_start_failed")
        put("code", automaticDiagnosticsStartFailureCode(errorCode))
        put("reason_class", automaticDiagnosticsConnectionIntentReasonClass(errorCode))
    }.toString() + "\n"
    return (interval + durableEvent).takeLast(MAX_HELPER_LOG_BYTES)
}

private fun applicationLog(context: Context, startedAt: Long, endedAt: Long): String {
    val interval = intervalLog(
        context,
        "application",
        MAX_APPLICATION_LOG_BYTES - MAX_STARTUP_LOG_BYTES,
        startedAt,
        endedAt,
    )
    val startup = readTail(
        File(AndroidRuntimeNamespace.directory(context), "diagnostics/android-startup.jsonl"),
        MAX_STARTUP_LOG_BYTES,
    ).let { automaticDiagnosticsFilterIntervalLog(it, Long.MIN_VALUE, Long.MAX_VALUE) }
    return automaticDiagnosticsCombineApplicationLogs(
        interval,
        startup,
        MAX_APPLICATION_LOG_BYTES,
    )
}

private fun readTail(file: File, maximum: Int): String = runCatching {
    FileInputStream(file).use { input ->
        val skip = (file.length() - maximum).coerceAtLeast(0)
        var remaining = skip
        while (remaining > 0) {
            val skipped = input.skip(remaining)
            if (skipped <= 0) break
            remaining -= skipped
        }
        input.readBytes().toString(StandardCharsets.UTF_8).replace("\u0000", "")
    }
}.getOrDefault("")

private fun appVersion(context: Context): String = runCatching {
    context.packageManager.getPackageInfo(context.packageName, 0).versionName
}.getOrNull()?.takeIf { it.isNotBlank() }?.take(64) ?: "unknown"

private fun currentProcessName(context: Context): String {
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
        return android.app.Application.getProcessName()
    }
    val commandLine = runCatching {
        FileInputStream("/proc/self/cmdline").use { input ->
            val buffer = ByteArray(256)
            val count = input.read(buffer)
            if (count <= 0) null else String(buffer, 0, count, StandardCharsets.UTF_8)
        }
    }.getOrNull()
    return automaticDiagnosticsLegacyProcessName(commandLine, context.packageName)
}

internal fun processRssBytes(processId: Int): Long? = runCatching {
    automaticDiagnosticsStatusMemoryBytes(File("/proc/$processId/status").readText(), "VmRSS")
}.getOrNull()

private fun processPeakRssBytes(processId: Int): Long? = runCatching {
    automaticDiagnosticsStatusMemoryBytes(File("/proc/$processId/status").readText(), "VmHWM")
}.getOrNull()

internal fun automaticDiagnosticsStatusMemoryBytes(status: String, field: String): Long? =
    status.lineSequence().firstNotNullOfOrNull { line ->
        if (!line.startsWith("$field:")) return@firstNotNullOfOrNull null
        val parts = line.substringAfter(':').trim().split(Regex("\\s+"), limit = 2)
        val value = parts.firstOrNull()
            ?.toLongOrNull()
            ?.takeIf { it >= 0 }
            ?: return@firstNotNullOfOrNull null
        when (parts.getOrNull(1)?.lowercase()) {
            "kb" -> value.saturatingMultiply(1024L)
            null, "b" -> value
            else -> null
        }
    }

private fun JSONObject.putNullable(key: String, value: Long?) {
    if (value != null) put(key, value)
}

private fun JSONObject.optLongOrNull(key: String): Long? =
    if (has(key) && !isNull(key)) optLong(key) else null

private fun copyLong(source: JSONObject, destination: JSONObject, sourceKey: String, targetKey: String) {
    source.optLongOrNull(sourceKey)?.let { destination.put(targetKey, it) }
}

private fun Long.saturatingAdd(value: Long): Long =
    if (Long.MAX_VALUE - this < value) Long.MAX_VALUE else this + value

private fun Long.saturatingMultiply(value: Long): Long =
    if (this > Long.MAX_VALUE / value) Long.MAX_VALUE else this * value

private fun nowUnix(): Long = System.currentTimeMillis() / 1000L

internal fun automaticDiagnosticsRetryDelaySeconds(attempt: Int): Long =
    RETRY_DELAYS_SECONDS[attempt.coerceAtLeast(0).coerceAtMost(RETRY_DELAYS_SECONDS.lastIndex)]

internal fun automaticDiagnosticsShouldQueueStartFailure(
    pendingExists: Boolean,
    lastQueuedAt: Long,
    now: Long,
    cooldownSeconds: Long,
): Boolean =
    !pendingExists &&
        (lastQueuedAt <= 0 || now < lastQueuedAt || now - lastQueuedAt >= cooldownSeconds)

internal fun automaticDiagnosticsConnectionIntentQueuePolicy(
    existing: StartFailureRequest?,
    diagnosticsEpisodeId: Long,
    now: Long,
    cooldownSeconds: Long,
): AutomaticDiagnosticsConnectionIntentReportOutcome {
    require(diagnosticsEpisodeId >= 0)
    if (existing?.diagnosticsEpisodeId == diagnosticsEpisodeId) {
        return AutomaticDiagnosticsConnectionIntentReportOutcome
            .ALREADY_DURABLE_THIS_EPISODE
    }
    return if (automaticDiagnosticsShouldQueueStartFailure(
            pendingExists = existing?.sent == false,
            lastQueuedAt = existing?.queuedAt ?: 0,
            now = now,
            cooldownSeconds = cooldownSeconds,
        )
    ) {
        AutomaticDiagnosticsConnectionIntentReportOutcome.QUEUED_THIS_EPISODE
    } else {
        AutomaticDiagnosticsConnectionIntentReportOutcome.SUPPRESSED_BY_POLICY
    }
}

internal fun automaticDiagnosticsNextPendingReport(
    names: List<String>,
    lastAttempted: String?,
): String? {
    val sorted = names.sorted()
    if (sorted.isEmpty()) return null
    if (lastAttempted == null) return sorted.first()
    return sorted.firstOrNull { it > lastAttempted } ?: sorted.first()
}

internal fun automaticDiagnosticsPendingReportName(
    generatedAt: Long,
    deviceId: String?,
    reportId: String,
): String = "%020d_%s_%s%s".format(
    generatedAt,
    deviceId ?: UNSCOPED_REPORT,
    reportId,
    REPORT_SUFFIX,
)

internal data class StartFailureRequest(
    val reportId: String,
    val deviceId: String,
    val errorCode: String,
    val queuedAt: Long,
    val sent: Boolean,
    val memorySamplesJson: String? = null,
    val trigger: String = CONNECTION_START_FAILURE_TRIGGER,
    val diagnosticsEpisodeId: Long? = null,
    val runtimeIdentity: String? = null,
) {
    val reportName: String
        get() = automaticDiagnosticsPendingReportName(queuedAt, deviceId, reportId)

    fun toJson(): String = JSONObject().apply {
        put("format", 1)
        put("report_id", reportId)
        put("device_id", deviceId)
        put("error_code", automaticDiagnosticsStartFailureCode(errorCode))
        put("reason_class", automaticDiagnosticsConnectionIntentReasonClass(errorCode))
        put("queued_at", queuedAt)
        put("sent", sent)
        put("trigger", trigger)
        diagnosticsEpisodeId?.let { put("diagnostics_episode_id", it) }
        memorySamplesJson?.let { put("memory_samples", JSONArray(it)) }
        runtimeIdentity?.let { put("runtime_identity", JSONObject(it)) }
    }.toString()

    companion object {
        fun fromJson(value: String): StartFailureRequest {
            val payload = JSONObject(value)
            check(payload.getInt("format") == 1) { "invalid_start_failure_request_format" }
            val reportId = UUID.fromString(payload.getString("report_id")).toString()
            val deviceId = UUID.fromString(payload.getString("device_id")).toString()
            check(reportId == payload.getString("report_id")) { "invalid_start_failure_report_id" }
            check(deviceId == payload.getString("device_id")) { "invalid_start_failure_device_id" }
            return StartFailureRequest(
                reportId = reportId,
                deviceId = deviceId,
                errorCode = automaticDiagnosticsStartFailureCode(
                    payload.getString("error_code"),
                ),
                queuedAt = payload.getLong("queued_at").coerceAtLeast(0),
                sent = payload.getBoolean("sent"),
                runtimeIdentity = payload.optJSONObject("runtime_identity")?.toString(),
                trigger = payload.optString("trigger", CONNECTION_START_FAILURE_TRIGGER)
                    .takeIf {
                        it in setOf(
                            CONNECTION_START_FAILURE_TRIGGER,
                            CONNECTION_INTENT_SLOW_TRIGGER,
                            CONNECTION_INTENT_TERMINAL_TRIGGER,
                        )
                    } ?: CONNECTION_START_FAILURE_TRIGGER,
                diagnosticsEpisodeId = if (payload.has("diagnostics_episode_id") &&
                    !payload.isNull("diagnostics_episode_id")
                ) {
                    payload.getLong("diagnostics_episode_id").also { check(it >= 0) }
                } else {
                    null
                },
                memorySamplesJson = payload.optJSONArray("memory_samples")?.let { samples ->
                    automaticDiagnosticsEncodeMemorySamples(
                        (0 until samples.length()).map { index ->
                            JSONObject(samples.getJSONObject(index).toString())
                        },
                    )
                },
            )
        }
    }
}

internal fun automaticDiagnosticsPendingReportScope(name: String): String? {
    if (!name.endsWith(REPORT_SUFFIX)) return null
    val parts = name.removeSuffix(REPORT_SUFFIX).split('_')
    if (parts.size != 3 || parts[1] == UNSCOPED_REPORT) return null
    return runCatching { UUID.fromString(parts[1]).toString() }
        .getOrNull()
        ?.takeIf { it == parts[1] }
}

internal fun automaticDiagnosticsHasPendingWork(
    reportNames: List<String>,
    stoppedSessionPending: Boolean,
    pendingSeal: Boolean,
    deviceId: String?,
    pendingStartFailure: Boolean = false,
): Boolean =
    stoppedSessionPending ||
        pendingSeal ||
        pendingStartFailure ||
        deviceId != null && reportNames.any {
            automaticDiagnosticsPendingReportScope(it) == deviceId
        }

internal fun automaticDiagnosticsLegacyProcessName(
    commandLine: String?,
    packageName: String,
): String {
    val processName = commandLine
        ?.substringBefore('\u0000')
        ?.trim()
        ?.takeIf { it == packageName || it.startsWith("$packageName:") }
    return processName ?: packageName
}

internal fun automaticDiagnosticsSentReportsToPrune(names: List<String>): Set<String> =
    names.sortedDescending().drop(MAX_SENT_REPORTS).toSet()

internal fun automaticDiagnosticsFilterIntervalLog(
    value: String,
    startedAt: Long,
    endedAt: Long,
): String {
    val lines = value.lineSequence().mapNotNull { line ->
        if (line.isBlank()) return@mapNotNull null
        val timestamp = runCatching {
            val payload = JSONObject(line)
            if (payload.has("timestamp_unix")) {
                payload.getLong("timestamp_unix")
            } else {
                Instant.parse(payload.getString("timestamp")).epochSecond
            }
        }.getOrNull() ?: return@mapNotNull null
        line.takeIf { timestamp in startedAt..endedAt }
    }.toList()
    return if (lines.isEmpty()) "" else lines.joinToString(separator = "\n", postfix = "\n")
}

internal fun automaticDiagnosticsCombineApplicationLogs(
    intervalLog: String,
    startupLog: String,
    maximum: Int,
): String = (intervalLog + startupLog).takeLast(maximum)
