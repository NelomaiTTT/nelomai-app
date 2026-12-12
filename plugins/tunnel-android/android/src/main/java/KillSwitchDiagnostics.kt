package ru.nelomai.tunnel

import java.time.Instant
import org.json.JSONObject
import ru.nelomai.runtime.v1.KillSwitchLogFields

internal data class KillSwitchDiagnostic(
    val stage: String,
    val outcome: String,
    val state: String,
    val reason: String? = null,
) {
    fun record() {
        val safe = sanitized() ?: return
        TunnelLog.info(EVENT, safe.fields())
    }

    private fun sanitized(): KillSwitchDiagnostic? {
        if (!KillSwitchLogFields.valid(stage, outcome, state)) return null
        return if (KillSwitchLogFields.validReason(reason)) this else copy(reason = null)
    }

    private fun fields(): Map<String, Any?> = mapOf(
        "stage" to stage,
        "outcome" to outcome,
        "state" to state,
        "reason" to reason,
    )

    companion object {
        const val EVENT = "kill_switch.operation"

        fun sanitized(source: JSONObject): JSONObject? {
            val safe = KillSwitchDiagnostic(
                source.optString("stage"),
                source.optString("outcome"),
                source.optString("state"),
                source.optString("reason"),
            ).sanitized() ?: return null
            return JSONObject().apply {
                runCatching { Instant.parse(source.optString("timestamp")).toString() }
                    .getOrNull()?.let { put("timestamp", it) }
                put("event", EVENT)
                safe.fields().forEach { (key, value) ->
                    if (value != null) put(key, value)
                }
            }
        }
    }
}

internal fun killSwitchRecoveryReason(code: String): String = when (code) {
    "recovery_record_corrupt", "recovery_record_read_failed", "recovery_record_write_failed",
    "boot_identity_unavailable", "connection_intent_invalid", "redundant_recovery_invalid",
    "android_stop_history_unavailable", "connection_intent_generation_conflict" -> code
    else -> "recovery_store_unavailable"
}

internal fun localStopFailureReason(
    ownVpn: Boolean,
    result: RecoveryStoreResult<AndroidRecoveryEnvelope>,
): String? = when {
    !ownVpn -> "local_stop_process_unverified"
    result is RecoveryStoreResult.Failure -> killSwitchRecoveryReason(result.code)
    result is RecoveryStoreResult.Success && (result.value.intent.desiredActive ||
        result.value.redundantTransaction?.desiredActive == true) -> "local_stop_intent_still_active"
    else -> null
}

internal class KillSwitchFailureDiagnostics(private val stage: String) {
    private var lastObservation: Pair<Pair<Long, Long>?, String>? = null

    @Synchronized fun observe(
        reason: String?,
        requested: Boolean,
        state: String,
        stopScope: Pair<Long, Long>? = null,
    ): KillSwitchDiagnostic? {
        val held = state == "armed" || state == "blocked" || (stage == "release" && state == "unknown")
        if (reason == null || (!requested && !held)) {
            lastObservation = null
            return null
        }
        val observation = stopScope to reason
        if (observation == lastObservation) return null
        lastObservation = observation
        return KillSwitchDiagnostic(stage, "failed", state, reason)
    }
}
