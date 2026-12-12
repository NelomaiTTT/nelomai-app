package ru.nelomai.runtime.v1

/** Closed vocabulary shared by the VPN writer and the offline support collector. */
object KillSwitchLogFields {
    private val stages = setOf("enable", "disable", "establish", "arm", "retain", "recovery", "release", "permission")
    private val outcomes = setOf("ok", "failed", "deferred")
    private val states = setOf("off", "armed", "blocked", "unknown")
    private val reasons = setOf(
        "confirmation_required", "preference_write_failed", "enforcement_failed",
        "tun_establish_failed", "tun_permission_denied", "tun_unavailable", "owner_changed", "descriptor_duplicate_failed",
        "owner_proof_unavailable", "start_cancelled", "preference_disabled",
        "descriptor_close_failed", "local_stop_unconfirmed", "transport_closed", "path_unavailable",
        "protection_lost", "vpn_permission_revoked",
        "service_dispatch_unavailable", "service_timeout",
        "recovery_record_corrupt", "recovery_record_read_failed", "recovery_record_write_failed",
        "boot_identity_unavailable", "recovery_store_unavailable",
        "connection_intent_not_active", "recovery_template_missing",
        "connection_intent_invalid", "redundant_recovery_invalid",
        "android_stop_history_unavailable", "connection_intent_generation_conflict",
        "recovery_store_uninitialized", "local_stop_process_unverified",
        "local_stop_intent_still_active",
    )

    fun valid(stage: String, outcome: String, state: String): Boolean =
        stage in stages && outcome in outcomes && state in states

    fun validReason(reason: String?): Boolean = reason == null || reason in reasons
}
