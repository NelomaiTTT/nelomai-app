package ru.nelomai.tunnel

import android.content.ComponentName
import android.content.Context
import android.content.ContextWrapper
import android.content.Intent
import android.os.Looper
import java.time.Duration
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowLog

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34], manifest = Config.NONE)
class ServiceDispatchDiagnosticsTest {
    @Test fun automaticRecoveryRecordsSafeReasonsOnlyWhileProtectionIsRequestedOrHeld() {
        val diagnostics = KillSwitchFailureDiagnostics("recovery")
        assertNull(diagnostics.observe("recovery_record_corrupt", requested = false, state = "off"))
        val first = diagnostics.observe("recovery_record_corrupt", requested = true, state = "off")
        assertEquals(KillSwitchDiagnostic("recovery", "failed", "off", "recovery_record_corrupt"), first)
        assertNull(diagnostics.observe("recovery_record_corrupt", requested = true, state = "off"))
        assertEquals(
            KillSwitchDiagnostic("recovery", "failed", "blocked", "recovery_store_unavailable"),
            diagnostics.observe(killSwitchRecoveryReason("private-error"), requested = false, state = "blocked"),
        )
        assertNull(diagnostics.observe(null, requested = true, state = "off"))
        assertEquals(first, diagnostics.observe("recovery_record_corrupt", requested = true, state = "off"))
    }

    @Test fun connectionIntentReportKeepsManualRecoveryFailureReasons() {
        val reasons = listOf(
            "recovery_record_corrupt", "recovery_record_read_failed", "recovery_record_write_failed",
            "boot_identity_unavailable", "recovery_store_unavailable",
            "connection_intent_not_active", "tun_unavailable", "recovery_template_missing",
            "connection_intent_invalid", "redundant_recovery_invalid",
        )
        val log = reasons.joinToString("\n") { reason ->
            JSONObject()
                .put("event", "kill_switch.operation")
                .put("stage", "recovery")
                .put("outcome", "failed")
                .put("state", "unknown")
                .put("reason", reason)
                .toString()
        }
        val exported = automaticDiagnosticsSafeConnectionIntentLog(log)
            .lineSequence()
            .filter(String::isNotBlank)
            .map { JSONObject(it).getString("reason") }
            .toList()
        assertEquals(reasons, exported)
    }

    @Test fun terminalReportKeepsOnlyTheKnownForcedStopCause() {
        val forced = JSONObject()
            .put("event", "service.local_stop_forced")
            .put("code", "local_teardown_timeout")
            .put("timestamp", "2030-01-02T03:04:05Z")
            .put("raw_error", "private-configuration")
        val unrelated = JSONObject(forced.toString()).put("code", "private-reason")
        val rows = automaticDiagnosticsSafeConnectionIntentLog("$forced\n$unrelated")
            .lineSequence().filter(String::isNotBlank).map(::JSONObject).toList()
        assertEquals(1, rows.size)
        assertEquals("service.local_stop_forced", rows.single().getString("event"))
        assertEquals("local_teardown_timeout", rows.single().getString("code"))
        assertEquals("2030-01-02T03:04:05Z", rows.single().getString("timestamp"))
        assertFalse(rows.single().has("raw_error"))
    }

    @Test fun localStopSeparatesFailuresAndOnlyRepeatsForANewStopScope() {
        val stopped = AndroidRecoveryEnvelope.empty(1)
        val desired = stopped.copy(intent = stopped.intent.copy(desiredActive = true))
        val readFailure = RecoveryStoreResult.Failure("recovery_record_read_failed")
        assertNull(localStopFailureReason(true, RecoveryStoreResult.Success(stopped)))
        assertEquals("recovery_record_read_failed", localStopFailureReason(true, readFailure))
        assertEquals("local_stop_process_unverified", localStopFailureReason(false, readFailure))
        assertEquals("local_stop_intent_still_active", localStopFailureReason(true, RecoveryStoreResult.Success(desired)))

        val diagnostics = KillSwitchFailureDiagnostics("release")
        val reason = localStopFailureReason(true, readFailure)
        val scope = 7L to 1L
        assertNull(diagnostics.observe(reason, requested = false, state = "off", stopScope = scope))
        val expected = KillSwitchDiagnostic("release", "failed", "unknown", "recovery_record_read_failed")
        assertEquals(expected, diagnostics.observe(reason, requested = false, state = "unknown", stopScope = scope))
        assertNull(diagnostics.observe(reason, requested = false, state = "unknown", stopScope = scope))
        assertEquals(expected, diagnostics.observe(reason, requested = false, state = "unknown", stopScope = 8L to 1L))

        val reasons = listOf("recovery_store_uninitialized", "local_stop_process_unverified", "local_stop_intent_still_active")
        val log = reasons.joinToString("\n") { JSONObject().put("event", "kill_switch.operation").put("stage", "release")
                .put("outcome", "failed").put("state", "unknown").put("reason", it).toString() }
        val exported = automaticDiagnosticsSafeConnectionIntentLog(log).lineSequence()
            .filter(String::isNotBlank).map { JSONObject(it).getString("reason") }.toList()
        assertEquals(reasons, exported)
    }

    @Test fun connectionIntentReportKeepsOnlyKnownKillSwitchFields() {
        val event = JSONObject()
            .put("event", "kill_switch.operation")
            .put("stage", "arm")
            .put("outcome", "failed")
            .put("state", "unknown")
            .put("reason", "descriptor_duplicate_failed")
            .put("timestamp", "2030-01-02T03:04:05Z")
            .put("raw_error", "private-configuration")
        val malformed = JSONObject(event.toString()).put("stage", "private-stage")
        val unknownReason = JSONObject(event.toString())
            .put("reason", "private-reason")
            .put("timestamp", "private-timestamp")
        val safe = automaticDiagnosticsSafeConnectionIntentLog("$event\n$malformed\n$unknownReason")
        val rows = safe.lineSequence().filter(String::isNotBlank).map(::JSONObject).toList()
        assertEquals(2, rows.size)
        assertEquals("descriptor_duplicate_failed", rows.first().getString("reason"))
        assertEquals("2030-01-02T03:04:05Z", rows.first().getString("timestamp"))
        assertEquals("arm", rows.last().getString("stage"))
        assertFalse(rows.last().has("reason"))
        assertFalse(rows.last().has("timestamp"))
        assertFalse(safe.contains("private-"))

        KillSwitchDiagnostic("private-stage", "failed", "unknown").record()
        KillSwitchDiagnostic("arm", "failed", "unknown", "private-reason").record()
        val emitted = ShadowLog.getLogsForTag("NelomaiTunnel").single { it.msg.startsWith("kill_switch.operation ") }
        assertTrue(emitted.msg.contains("stage=arm"))
        assertFalse(emitted.msg.contains("private-"))
    }

    private class RejectingHost : ContextWrapper(RuntimeEnvironment.getApplication()) {
        var starts = 0
        override fun getApplicationContext(): Context = this
        override fun startService(intent: Intent): ComponentName {
            starts++
            throw SecurityException("private-token-from-platform")
        }
        override fun startForegroundService(intent: Intent): ComponentName {
            starts++
            throw IllegalStateException("private-token-from-platform")
        }
    }

    @Test fun failedStopRecordsSafeDispatchStageAndClassWithoutChangingCallback() {
        val host = RejectingHost()
        val errors = mutableListOf<String>()
        TunnelServiceClient.stop(host, TUNNEL_API_VERSION, { _, _ -> fail("unexpected success") }, errors::add)
        shadowOf(Looper.getMainLooper()).idleFor(Duration.ofSeconds(31))
        assertEquals(listOf("android_service_dispatch_unavailable"), errors)
        assertEquals(1, host.starts)
        assertSafeEvent("client_service.dispatch_failed", "SecurityException")
    }

    @Test fun unavailableServiceRecordsTheRequestedKillSwitchOperation() {
        val host = RejectingHost()
        val errors = mutableListOf<String>()
        TunnelServiceClient.setKillSwitchPreference(host, true, true, { fail("unexpected success") }, errors::add)
        assertEquals(listOf("android_service_dispatch_unavailable"), errors)
        val emitted = ShadowLog.getLogsForTag("NelomaiTunnel").single { it.msg.startsWith("kill_switch.operation ") }
        assertTrue(emitted.msg.contains("stage=enable outcome=failed state=unknown reason=service_dispatch_unavailable"))
        assertNull(emitted.throwable)
        assertFalse(emitted.msg.contains("private-token"))
    }

    @Test fun failedForegroundStartRecordsDistinctStageWithoutRetryOrSecret() {
        val host = RejectingHost()
        val errors = mutableListOf<String>()
        val args = BeginConnectionIntentArgs().apply {
            apiVersion = TUNNEL_API_VERSION
            template.apply {
                deviceId = "11111111-1111-4111-8111-111111111111"
                accountScope = "private-account-scope"
                layer = "tic"
                ticConnectionMode = "dynamic"
                routeMode = "full"
                egressMode = "auto"
            }
        }
        TunnelServiceClient.beginConnectionIntent(host, args, { fail("unexpected success") }, errors::add)
        shadowOf(Looper.getMainLooper()).idleFor(Duration.ofSeconds(31))
        assertEquals(listOf("android_service_dispatch_unavailable"), errors)
        assertEquals(1, host.starts)
        assertSafeEvent("client_service.foreground_dispatch_failed", "IllegalStateException")
    }

    @Test fun invalidAccessTokenRetainsItsMachineCodeAndTerminalPolicy() {
        val event = automaticDiagnosticsConnectionIntentEvent("terminal_failure", "invalid_access_token")
        val safe = JSONObject(automaticDiagnosticsSafeConnectionIntentLog(event.toString()).trim())
        assertEquals("invalid_access_token", safe.getString("code"))
        assertEquals("authorization", safe.getString("reason_class"))
        val request = StartFailureRequest("33333333-3333-4333-8333-333333333333",
            "11111111-1111-4111-8111-111111111111", "invalid_access_token", 100, false)
        assertEquals("invalid_access_token", StartFailureRequest.fromJson(request.toJson()).errorCode)
        assertEquals(ConnectionIntentDecision.TERMINAL, ConnectionIntentErrorPolicy().classify("invalid_access_token"))
        assertEquals("other", automaticDiagnosticsStartFailureCode("private-token-from-platform"))
    }

    private fun assertSafeEvent(event: String, type: String) {
        val records = ShadowLog.getLogsForTag("NelomaiTunnel")
        val record = records.single { it.msg.contains(event) }
        assertTrue(record.msg.contains("android_service_dispatch_unavailable"))
        assertTrue(record.msg.contains(type))
        assertNull(record.throwable)
        assertFalse(records.any { it.msg.contains("private-token") || it.msg.contains("private-account") })
    }
}
