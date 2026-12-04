package ru.nelomai.tunnel

import android.app.Application
import android.app.Notification
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.os.Looper
import android.os.ResultReceiver
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.annotation.Implementation
import org.robolectric.annotation.Implements
import org.robolectric.shadows.ShadowVpnService
import org.robolectric.util.ReflectionHelpers
import ru.nelomai.runtime.v1.RuntimeServiceIntents
import ru.nelomai.runtime.v1.RuntimeNativeResultV1
import ru.nelomai.runtime.v1.RuntimeVpnHostV1

@RunWith(RobolectricTestRunner::class)
@Config(
    sdk = [34],
    application = Application::class,
    manifest = Config.NONE,
    shadows = [DeniedCleanupForegroundVpnService::class, NoNativeLibrary::class],
)
class VpnPermissionCleanupDispatchTest {
    private lateinit var context: Application

    @Before
    fun setUp() {
        context = RuntimeEnvironment.getApplication()
        val store = AndroidRecoveryStore(InMemoryRecoveryBackend(), BootIdentityProvider { 1 })
        val current = (store.read() as RecoveryStoreResult.Success).value
        assertTrue(
            store.setDesiredActive(current.intent.generation, true) is RecoveryStoreResult.Success,
        )
        ReflectionHelpers.setField(AndroidRecoveryStores, "instance", store)
    }

    @Test
    fun quickToggleStopUsesOrdinaryServiceDispatch() {
        TunnelServiceClient.toggleConnectionIntent(context, {}, {})

        val intent = shadowOf(context).nextStartedService
        assertEquals(NelomaiVpnService.ACTION_QUICK_TOGGLE, intent.action)
        assertFalse(intent.getBooleanExtra(RuntimeServiceIntents.EXTRA_FOREGROUND_START, false))
    }

    @Test
    fun quickTileStopUsesOrdinaryServiceDispatch() {
        NelomaiVpnService.requestToggle(context)

        val intent = shadowOf(context).nextStartedService
        assertEquals(NelomaiVpnService.ACTION_QUICK_TOGGLE, intent.action)
        assertFalse(intent.getBooleanExtra(RuntimeServiceIntents.EXTRA_FOREGROUND_START, false))
    }

    @Test
    fun backgroundLogoutUsesOrdinaryServiceDispatch() {
        TunnelServiceClient.beginBackgroundLogout(context, 1, {}, {})

        val intent = shadowOf(context).nextStartedService
        assertEquals(NelomaiVpnService.ACTION_BEGIN_BACKGROUND_LOGOUT, intent.action)
        assertFalse(intent.getBooleanExtra(RuntimeServiceIntents.EXTRA_FOREGROUND_START, false))
    }

    @Test
    fun nativeProvisionWaitsForLogoutAndUsesOnlyTheSettledRevision() {
        val results = mutableListOf<String>()
        val bridge = LatestRuntimeNativeBridgeV1()
        val looper = shadowOf(Looper.getMainLooper())
        bridge.background(context, "provision", provisionRequest(5_000), recordingNativeResult(results))

        val pending = shadowOf(context).nextStartedService
        assertEquals(NelomaiVpnService.ACTION_BACKGROUND_STATUS, pending.action)
        pending.resultReceiver()!!.send(SERVICE_RESULT_OK, Bundle().apply {
            putBoolean(EXTRA_LOGOUT_PENDING, true)
            putLong(EXTRA_CREDENTIAL_REVISION, 20L)
        })
        looper.idle()
        assertNull(shadowOf(context).nextStartedService)
        assertTrue(results.isEmpty())

        looper.idleFor(500, TimeUnit.MILLISECONDS)
        val settled = shadowOf(context).nextStartedService
        assertEquals(NelomaiVpnService.ACTION_BACKGROUND_STATUS, settled.action)
        settled.resultReceiver()!!.send(SERVICE_RESULT_OK, Bundle().apply {
            putLong(EXTRA_CREDENTIAL_REVISION, 21L)
        })
        looper.idle()
        val provision = shadowOf(context).nextStartedService
        assertEquals(NelomaiVpnService.ACTION_PROVISION_BACKGROUND, provision.action)
        assertEquals(21L, provision.getLongExtra(EXTRA_CREDENTIAL_REVISION, -1))
        assertNull(shadowOf(context).nextStartedService)
    }

    @Test
    fun nativeProvisionDoesNotDispatchAgainPastTheOriginalDeadline() {
        val results = mutableListOf<String>()
        val looper = shadowOf(Looper.getMainLooper())
        LatestRuntimeNativeBridgeV1().background(context, "provision", provisionRequest(200),
            recordingNativeResult(results))
        val pending = shadowOf(context).nextStartedService
        assertEquals(NelomaiVpnService.ACTION_BACKGROUND_STATUS, pending.action)
        pending.resultReceiver()!!.send(SERVICE_RESULT_OK, Bundle().apply {
            putBoolean(EXTRA_LOGOUT_PENDING, true)
        })
        looper.idleFor(500, TimeUnit.MILLISECONDS)
        assertNull(shadowOf(context).nextStartedService)
        assertEquals(listOf("background_owner_cancelled"), results)
    }

    private fun provisionRequest(remainingMillis: Long): String = JSONObject().apply {
        put("expires_at_unix_ms", System.currentTimeMillis() + remainingMillis)
        put("owner_operation", "synthetic-operation")
        put("device_id", "11111111-1111-4111-8111-111111111111")
        put("install_secret", "synthetic-install")
        put("access_token", "synthetic-access")
        put("capability", JSONObject().put("revision", 0).put("enabled", false)
            .put("expires_at", "1970-01-01T00:00:01Z"))
    }.toString()

    private fun recordingNativeResult(results: MutableList<String>) = object : RuntimeNativeResultV1 {
        override fun success(value: String) { results += value }
        override fun failure(code: String) { results += code }
    }

    @Test fun quickPlanPreparationDoesNotStartVpnOrRequireVpnPermission() {
        val args = PrepareQuickPlanArgs().apply {
            apiVersion = TUNNEL_API_VERSION
            deviceId = "11111111-1111-4111-8111-111111111111"
            connection = QuickConnectionArgs().apply {
                leaseId = ""; layer = "stray"; ticConnectionMode = "dynamic"
                routeMode = "standalone"; allowAlternate = true
            }
            reserveEnabled = true
        }
        TunnelServiceClient.prepareQuickPlan(context, args, {}, {})
        val intent = shadowOf(context).nextStartedService
        assertEquals(NelomaiVpnService.ACTION_PREPARE_QUICK_PLAN, intent.action)
        assertFalse(intent.getBooleanExtra(RuntimeServiceIntents.EXTRA_FOREGROUND_START, false))
        assertFalse(requiresVpnStartAdmission(context, intent))
        assertFalse(intent.hasExtra(EXTRA_CONFIGURATION))
        assertEquals("", intent.getBundleExtra(EXTRA_QUICK_CONNECTION)?.toQuickConnection()?.leaseId)
        assertTrue(intent.getBooleanExtra(EXTRA_RESERVE_PREFERENCE, false))
    }

    @Test fun quickPlanPreparationWithoutCredentialIsRejectedWithoutActivatingVpn() {
        val reply = AwaitingReceiver()
        withEngine { engine ->
            engine.start(Intent(NelomaiVpnService.ACTION_PREPARE_QUICK_PLAN)
                .putExtra(EXTRA_API_VERSION, TUNNEL_API_VERSION)
                .putExtra(EXTRA_DEVICE_ID, "11111111-1111-4111-8111-111111111111")
                .putExtra(EXTRA_RESULT_RECEIVER, reply), 0, 1)
            assertTrue(reply.await())
            assertEquals(SERVICE_RESULT_ERROR, reply.resultCode)
            assertEquals("quick_plan_preparation_failed", reply.resultData?.getString(EXTRA_ERROR_CODE))
        }
    }

    @Test fun quickPreparationIpcDistinguishesLegacyFromV2WithReserveDisabled() {
        for (choice in listOf(null, false, true)) {
            val args = PrepareQuickPlanArgs().apply {
                apiVersion = TUNNEL_API_VERSION
                deviceId = "11111111-1111-4111-8111-111111111111"
                connection = QuickConnectionArgs().apply {
                    leaseId = ""; layer = "stray"; ticConnectionMode = "dynamic"
                    routeMode = "standalone"
                }
                reserveEnabled = choice
            }
            TunnelServiceClient.prepareQuickPlan(context, args, {}, {})
            val intent = shadowOf(context).nextStartedService
            assertEquals(choice != null, intent.hasExtra(EXTRA_RESERVE_PREFERENCE))
            if (choice != null) assertEquals(choice, intent.getBooleanExtra(EXTRA_RESERVE_PREFERENCE, !choice))
            assertFalse(requiresVpnStartAdmission(context, intent))
        }
    }

    @Test
    fun bothReservePreferencesUseExistingNonStartingServiceCommand() {
        for (enabled in listOf(false, true)) {
            TunnelServiceClient.releaseRedundantStandby(context, {}, {}, reservePreference = enabled)
            val intent = shadowOf(context).nextStartedService
            assertEquals(NelomaiVpnService.ACTION_RELEASE_REDUNDANT_STANDBY, intent.action)
            assertTrue(intent.hasExtra(EXTRA_RESERVE_PREFERENCE))
            assertEquals(enabled, intent.getBooleanExtra(EXTRA_RESERVE_PREFERENCE, !enabled))
            assertFalse(intent.getBooleanExtra(RuntimeServiceIntents.EXTRA_FOREGROUND_START, false))
            assertFalse(requiresVpnStartAdmission(context, intent))
        }
    }

    @Test
    fun killSwitchPreferenceRemainsAvailableWithoutStartAdmission() {
        val selection = ru.nelomai.client.RuntimeSelectionV1("latest", "test", "test", null, null, "owner")
        assertFalse(ru.nelomai.client.RuntimeDispatchPolicy.mayStart(selection))
        withEngine { engine ->
            for (enabled in listOf(true, false)) {
                val reply = AwaitingReceiver()
                TunnelServiceClient.setKillSwitchPreference(context, enabled, true,
                    { reply.send(SERVICE_RESULT_OK, it) },
                    { code -> reply.send(SERVICE_RESULT_ERROR, Bundle().apply { putString(EXTRA_ERROR_CODE, code) }) })
                val request = shadowOf(context).nextStartedService
                assertFalse(request.getBooleanExtra(RuntimeServiceIntents.EXTRA_FOREGROUND_START, false))
                assertFalse(engine.requiresStartAdmission(request))
                engine.start(request, 0, 1)
                assertTrue(reply.await())
                assertEquals(SERVICE_RESULT_OK, reply.resultCode)
                assertEquals(enabled, KillSwitchPreference(context).enabled)
                assertEquals("off", reply.resultData?.getString("kill_switch_state"))
            }
            assertTrue(engine.requiresStartAdmission(Intent(NelomaiVpnService.ACTION_CLIENT_START)))
            assertTrue(engine.requiresStartAdmission(Intent(NelomaiVpnService.ACTION_ENSURE_RUNNING)))
        }
    }

    @Test
    fun quickToggleStopRunsThroughEngineWithoutForegroundPermission() {
        val reply = AwaitingReceiver()
        withEngine { engine ->
            val result = engine.start(
                Intent(NelomaiVpnService.ACTION_QUICK_TOGGLE)
                    .putExtra(EXTRA_RESULT_RECEIVER, reply),
                0,
                1,
            )

            assertEquals(android.app.Service.START_STICKY, result)
            assertTrue(reply.await())
            assertEquals(SERVICE_RESULT_OK, reply.resultCode)
            assertNotNull(reply.resultData)
        }
    }

    @Test
    fun startCommandStillRequiresSuccessfulForegroundPromotion() {
        withEngine { engine ->
            assertThrows(SecurityException::class.java) {
                engine.start(
                    Intent(NelomaiVpnService.ACTION_BEGIN_CONNECTION_INTENT),
                    0,
                    2,
                )
            }
        }
    }

    private fun withEngine(block: (LatestRuntimeVpnEngineV1) -> Unit) {
        val controller = Robolectric.buildService(VpnService::class.java).create()
        val host = controller.get()
        val engine = LatestRuntimeVpnEngineV1(object : RuntimeVpnHostV1 {
            override val service = host
            override fun builder(beforeEstablish: (VpnService.Builder) -> Unit) = host.Builder()
        })
        engine.create()
        try {
            block(engine)
        } finally {
            engine.destroy()
            controller.destroy()
        }
    }
}

private class AwaitingReceiver : ResultReceiver(null) {
    private val received = CountDownLatch(1)
    var resultCode: Int? = null
        private set
    var resultData: Bundle? = null
        private set

    override fun onReceiveResult(resultCode: Int, resultData: Bundle?) {
        this.resultCode = resultCode
        this.resultData = resultData
        received.countDown()
    }

    fun await(): Boolean {
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(3)
        do {
            // The engine posts the durable worker result back to Android's
            // main looper; Robolectric does not advance that queue while waiting.
            shadowOf(Looper.getMainLooper()).idle()
            if (received.await(10, TimeUnit.MILLISECONDS)) return true
        } while (System.nanoTime() < deadline)
        return false
    }
}

@Implements(VpnService::class)
class DeniedCleanupForegroundVpnService : ShadowVpnService() {
    @Implementation
    override fun startForeground(id: Int, notification: Notification, foregroundServiceType: Int) {
        throw SecurityException("vpn app-op revoked")
    }
}

private class InMemoryRecoveryBackend : EncryptedRecordBackend {
    private var value: ByteArray? = null
    override fun read(): ByteArray? = value?.copyOf()
    override fun write(plaintext: ByteArray): Boolean {
        value = plaintext.copyOf()
        return true
    }
}
