package ru.nelomai.tunnel

import android.os.Looper
import android.os.Bundle
import android.os.ResultReceiver
import java.time.Duration
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34], manifest = Config.NONE)
class RedundantStartProtocolTest {
    @Test fun expiredLogoutClearIsRejectedBeforeDispatch() {
        val context = RuntimeEnvironment.getApplication()
        val replies = mutableListOf<String>()
        TunnelServiceClient.clearQuickPlan(context, { replies += "done" }, replies::add, android.os.SystemClock.elapsedRealtime())
        assertEquals(listOf("tunnel_service_timeout"), replies)
        assertEquals(null, shadowOf(context).nextStartedService)
    }

    @Test fun logoutClearUsesOnlyRemainingTimeAndDiscardsALateReply() {
        val context = RuntimeEnvironment.getApplication()
        val replies = mutableListOf<String>()
        val deadline = android.os.SystemClock.elapsedRealtime() + 375L
        shadowOf(Looper.getMainLooper()).idleFor(Duration.ofMillis(100))
        TunnelServiceClient.clearQuickPlan(context, { replies += "done" }, replies::add, deadline)
        val intent = shadowOf(context).nextStartedService
        assertEquals(NelomaiVpnService.ACTION_CLEAR_QUICK_PLAN, intent.action)
        assertEquals(deadline, intent.getLongExtra(EXTRA_QUICK_CLEAR_DEADLINE, 0L))
        @Suppress("DEPRECATION")
        val receiver = requireNotNull(intent.getParcelableExtra<ResultReceiver>(EXTRA_RESULT_RECEIVER))
        shadowOf(Looper.getMainLooper()).idleFor(Duration.ofMillis(274))
        assertEquals(emptyList<String>(), replies)
        shadowOf(Looper.getMainLooper()).idleFor(Duration.ofMillis(1))
        assertEquals(listOf("tunnel_service_timeout"), replies)
        receiver.send(SERVICE_RESULT_OK, Bundle())
        shadowOf(Looper.getMainLooper()).idle()
        assertEquals(listOf("tunnel_service_timeout"), replies)
        TunnelServiceClient.clearQuickPlan(context, { replies += "retry" }, replies::add)
        val retry = shadowOf(context).nextStartedService
        assertEquals(false, retry.hasExtra(EXTRA_QUICK_CLEAR_DEADLINE))
        @Suppress("DEPRECATION")
        val ack = requireNotNull(retry.getParcelableExtra<ResultReceiver>(EXTRA_RESULT_RECEIVER))
        shadowOf(Looper.getMainLooper()).idleFor(Duration.ofSeconds(1))
        ack.send(SERVICE_RESULT_OK, Bundle())
        shadowOf(Looper.getMainLooper()).idle()
        assertEquals(listOf("tunnel_service_timeout", "retry"), replies)
    }

    @Test fun deadIpcOwnerFencesPolicyAndReleasesDeathRecipient() {
        val binder = DyingPolicyBinder()
        val fence = OwnedPolicyReplyFence(binder)
        org.junit.Assert.assertTrue(fence.isCurrent())
        binder.die()
        org.junit.Assert.assertFalse(fence.isCurrent())
        fence.close()
        assertNull(binder.recipient)
    }

    private class DyingPolicyBinder : android.os.IBinder by android.os.Binder() {
        var recipient: android.os.IBinder.DeathRecipient? = null
        private var dead = false
        override fun isBinderAlive() = !dead
        override fun linkToDeath(recipient: android.os.IBinder.DeathRecipient, flags: Int) { this.recipient = recipient }
        override fun unlinkToDeath(recipient: android.os.IBinder.DeathRecipient, flags: Int): Boolean {
            if (this.recipient !== recipient) return false
            this.recipient = null
            return true
        }
        fun die() { dead = true; recipient?.binderDied() }
    }

    @Test fun ownedPolicyTimeoutCancelsOnlyItsPolicyOperationAndIgnoresLateReply() {
        val context = RuntimeEnvironment.getApplication()
        val replies = mutableListOf<String>()
        val errors = mutableListOf<String>()
        val args = OwnedRedundantPolicyArgs().also {
            it.apiVersion = TUNNEL_API_VERSION
            it.operationId = "policy-operation"
            it.sessionId = "session"
            it.connection = QuickConnectionArgs().also { connection ->
                connection.leaseId = "lease-b"
                connection.layer = "stray"
                connection.ticConnectionMode = "dynamic"
                connection.routeMode = "standalone"
            }
        }
        TunnelServiceClient.applyOwnedRedundantPolicy(context, args, replies::add, errors::add)
        val apply = shadowOf(context).nextStartedService
        assertEquals(NelomaiVpnService.ACTION_APPLY_OWNED_REDUNDANT_POLICY, apply.action)
        assertEquals(setOf(EXTRA_API_VERSION, EXTRA_CLIENT_OPERATION_ID, EXTRA_POLICY_SESSION_ID,
            EXTRA_POLICY_DEADLINE, EXTRA_POLICY_REPLY_OWNER, EXTRA_QUICK_CONNECTION, EXTRA_OPTIONS,
            EXTRA_RESULT_RECEIVER), apply.extras!!.keySet())
        @Suppress("DEPRECATION")
        val receiver = requireNotNull(apply.getParcelableExtra<ResultReceiver>(EXTRA_RESULT_RECEIVER))
        shadowOf(Looper.getMainLooper()).idleFor(Duration.ofSeconds(30))
        val cancel = shadowOf(context).nextStartedService
        assertEquals(NelomaiVpnService.ACTION_CANCEL_OWNED_REDUNDANT_POLICY, cancel.action)
        assertEquals("policy-operation", cancel.getStringExtra(EXTRA_CLIENT_OPERATION_ID))
        receiver.send(SERVICE_RESULT_OK, Bundle().also { it.putString(EXTRA_POLICY_OUTCOME, "applied") })
        shadowOf(Looper.getMainLooper()).idle()
        assertEquals(emptyList<String>(), replies)
        assertEquals(listOf("tunnel_service_timeout"), errors)
    }

    @Test fun coreStopScopeSurvivesServiceDispatchWhileExplicitStopRemainsUnscoped() {
        val context = RuntimeEnvironment.getApplication()
        for (legacyOnly in listOf(true, false)) {
            TunnelServiceClient.stop(context, TUNNEL_API_VERSION, { _, _ -> }, {}, legacyOnly = legacyOnly)
            val intent = shadowOf(context).nextStartedService
            assertEquals(NelomaiVpnService.ACTION_CLIENT_STOP, intent.action)
            assertEquals(legacyOnly, intent.getBooleanExtra(EXTRA_LEGACY_STOP_ONLY, false))
        }
    }
    @Test fun successfulLegacyStartDoesNotSendLateCancellationAndUsesFreshRequestIdentity() {
        val context = RuntimeEnvironment.getApplication()
        val errors = mutableListOf<String>()
        val successes = mutableListOf<SessionState>()
        fun start() = TunnelServiceClient.start(context,
            StartTunnelArgs().also { it.configuration = byteArrayOf(1) },
            { state, _ -> successes += state }, { errors += it })
        start()
        val first = shadowOf(context).nextStartedService
        @Suppress("DEPRECATION")
        val receiver = requireNotNull(first.getParcelableExtra<ResultReceiver>(EXTRA_RESULT_RECEIVER))
        receiver.send(SERVICE_RESULT_OK, Bundle().also {
            it.putString(EXTRA_STATE, SessionState.RUNNING.wireName)
        })
        shadowOf(Looper.getMainLooper()).idle()
        shadowOf(Looper.getMainLooper()).idleFor(Duration.ofSeconds(30))
        assertEquals(listOf(SessionState.RUNNING), successes)
        assertEquals(emptyList<String>(), errors)
        assertNull(shadowOf(context).nextStartedService)
        start()
        val second = shadowOf(context).nextStartedService
        assertNotEquals(first.getStringExtra(EXTRA_CLIENT_OPERATION_ID),
            second.getStringExtra(EXTRA_CLIENT_OPERATION_ID))
        shadowOf(Looper.getMainLooper()).idleFor(Duration.ofSeconds(30))
        val cancel = shadowOf(context).nextStartedService
        assertEquals(second.getStringExtra(EXTRA_CLIENT_OPERATION_ID),
            cancel.getStringExtra(EXTRA_CLIENT_OPERATION_ID))
    }

    @Test fun legacyStartAndFailedCleanupCarryTheCoreOperationId() {
        val context = RuntimeEnvironment.getApplication()
        val operation = "40000000-0000-4000-8000-000000000001"
        val args = StartTunnelArgs().apply {
            configuration = byteArrayOf(1)
            clientOperationId = operation
        }
        TunnelServiceClient.start(context, args, { _, _ -> }, { })
        val start = shadowOf(context).nextStartedService
        assertEquals(operation, start.getStringExtra(EXTRA_CLIENT_OPERATION_ID))
        start.getParcelableExtra<ResultReceiver>(EXTRA_RESULT_RECEIVER)!!.send(SERVICE_RESULT_OK,
            Bundle().apply { putString(EXTRA_STATE, SessionState.RUNNING.wireName) })
        shadowOf(Looper.getMainLooper()).idle()
        TunnelServiceClient.stop(context, TUNNEL_API_VERSION, { _, _ -> }, {},
            legacyOnly = true, failedStartOperationId = operation)
        val stop = shadowOf(context).nextStartedService
        assertEquals(operation, stop.getStringExtra(EXTRA_FAILED_START_OPERATION_ID))
        stop.getParcelableExtra<ResultReceiver>(EXTRA_RESULT_RECEIVER)!!.send(SERVICE_RESULT_OK,
            Bundle().apply { putString(EXTRA_STATE, SessionState.STOPPED.wireName) })
        shadowOf(Looper.getMainLooper()).idle()
    }

    @Test fun timeoutCancelsTheSameCanonicalOperationThatOwnsTheRedundantSession() {
        val context = RuntimeEnvironment.getApplication()
        val operation = "30000000-0000-4000-8000-000000000001"
        val args = StartTunnelArgs().also {
            it.configuration = byteArrayOf(1)
            it.redundancy = RedundantStartArgs().also { redundant ->
                redundant.operationId = operation
                redundant.sessionId = "20000000-0000-4000-8000-000000000001"
                redundant.state = "disabled"
                redundant.requestFingerprint = "a".repeat(64)
                redundant.virtualAddressV4 = "10.241.0.1/32"
                redundant.activeLeaseId = "10000000-0000-4000-8000-000000000001"
                redundant.localActiveLeaseId = redundant.activeLeaseId
                redundant.primary = RedundantMemberArgs().also { member ->
                    member.slot = "A"
                    member.leaseId = redundant.activeLeaseId
                }
            }
        }
        val errors = mutableListOf<String>()
        TunnelServiceClient.start(context, args, { _, _ -> }, { errors += it })
        val start = shadowOf(context).nextStartedService
        assertEquals(operation, start.getStringExtra(EXTRA_CLIENT_OPERATION_ID))
        shadowOf(Looper.getMainLooper()).idleFor(Duration.ofSeconds(30))
        val cancel = shadowOf(context).nextStartedService
        assertEquals(NelomaiVpnService.ACTION_CANCEL_CLIENT_START, cancel.action)
        assertEquals(operation, cancel.getStringExtra(EXTRA_CLIENT_OPERATION_ID))
        assertEquals(listOf("tunnel_start_timeout"), errors)
    }

    @Test fun unresponsiveStatusStillReportsServiceTimeoutNotConnectionTimeout() {
        // Model an unavailable optional binding and an RPC with no reply.
        // Robolectric's default synthetic binding instead delivers a null
        // component/binder, which is an explicit connection failure, not silence.
        val context = object : android.content.ContextWrapper(RuntimeEnvironment.getApplication()) {
            override fun getApplicationContext(): android.content.Context = this
            override fun bindService(
                intent: android.content.Intent,
                connection: android.content.ServiceConnection,
                flags: Int,
            ): Boolean = false
        }
        val errors = mutableListOf<String>()
        TunnelServiceClient.status(context, TUNNEL_API_VERSION, { _, _ -> }, { errors += it })
        shadowOf(Looper.getMainLooper()).idleFor(Duration.ofSeconds(30))
        assertEquals(listOf("tunnel_service_timeout"), errors)
    }
}
