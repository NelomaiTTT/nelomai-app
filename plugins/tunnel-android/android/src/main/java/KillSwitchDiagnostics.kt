package ru.nelomai.tunnel

import java.time.Instant
import org.json.JSONObject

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
        if (stage !in stages || outcome !in outcomes || state !in states) return null
        return if (reason == null || reason in reasons) this else copy(reason = null)
    }

    private fun fields(): Map<String, Any?> = mapOf(
        "stage" to stage,
        "outcome" to outcome,
        "state" to state,
        "reason" to reason,
    )

    companion object {
        const val EVENT = "kill_switch.operation"
        private val stages = setOf("enable", "disable", "establish", "arm", "retain", "recovery", "release", "permission")
        private val outcomes = setOf("ok", "failed", "deferred")
        private val states = setOf("off", "armed", "blocked", "unknown")
        private val reasons = setOf(
            "confirmation_required", "preference_write_failed", "enforcement_failed",
            "tun_establish_failed", "tun_unavailable", "owner_changed", "descriptor_duplicate_failed",
            "descriptor_close_failed", "local_stop_unconfirmed", "transport_closed", "path_unavailable",
            "protection_lost", "vpn_permission_revoked",
            "service_dispatch_unavailable", "service_timeout",
            "recovery_record_corrupt", "recovery_record_read_failed", "recovery_record_write_failed",
            "boot_identity_unavailable", "recovery_store_unavailable",
            "connection_intent_not_active", "recovery_template_missing",
            "connection_intent_invalid", "redundant_recovery_invalid",
            "android_stop_history_unavailable", "connection_intent_generation_conflict",
        )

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

internal class KillSwitchRecoveryDiagnostics {
    private var lastReason: String? = null

    @Synchronized fun observe(code: String?, requested: Boolean, state: String): KillSwitchDiagnostic? {
        if (code == null || (!requested && state != "armed" && state != "blocked")) {
            lastReason = null
            return null
        }
        val reason = killSwitchRecoveryReason(code)
        if (reason == lastReason) return null
        lastReason = reason
        return KillSwitchDiagnostic("recovery", "failed", state, reason)
    }
}
