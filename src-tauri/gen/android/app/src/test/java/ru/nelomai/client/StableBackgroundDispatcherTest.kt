package ru.nelomai.client

import android.content.Intent
import android.os.Bundle
import android.os.ResultReceiver
import android.os.Messenger
import android.os.Message
import android.os.Parcel
import android.os.Looper
import java.time.Duration
import org.robolectric.Shadows.shadowOf
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.Implementation
import org.robolectric.annotation.Implements
import org.robolectric.annotation.RealObject
import org.robolectric.util.ReflectionHelpers
import ru.nelomai.runtime.v1.RuntimeServiceIntents
import ru.nelomai.runtime.v1.RuntimeVpnEngineV1
import ru.nelomai.runtime.v1.RuntimeVpnHostV1

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34], application = android.app.Application::class,
    shadows = [TileSelectionShadow::class, StableEnvelopeIoShadow::class, StableEngineAdapterShadow::class])
class StableBackgroundDispatcherTest {
    private var selected = RuntimeSelectionV1("stable", "0.2.20", "0.3.5", 9, null, "stable-test")
    private val device = "11111111-1111-4111-8111-111111111111"
    private fun scope(slot: String, generation: Long) = JSONObject()
        .put("auth_epoch", 3).put("family", "login-family").put("device_id", device)
        .put("identity", JSONObject().put("slot", slot).put("container_version", "0.3.5")
            .put("runtime_version", if (slot == "stable") selected.runtimeVersion else "0.3.5")
            .put("runtime_contract_version", 1).put("session_generation", generation))
    private fun request(generation: Long = 9) = JSONObject().put("device_id", device)
        .put("access_token", "current-bearer").put("install_secret", "install-secret")
        .put("owner_operation", JSONObject().put("ticket", scope("stable", generation)
            .put("operation_id", "22222222-2222-4222-8222-222222222222").put("attempt", 3))
            .put("expires_at_unix_ms", System.currentTimeMillis() + 9000)
            .put("provision_predecessor", scope("latest", 8)).toString()).toString()

    @Before fun setUp() {
        StableEnvelopeIoShadow.version = selected.runtimeVersion
        StableEnvelopeIoShadow.generationBytes = null
        StableEnvelopeIoShadow.failNativeWrites = false
        StableEnvelopeIoShadow.cacheFailedWrite = false
        StableEngineAdapterShadow.generations.clear()
        StableEngineAdapterShadow.starts = 0
        StableEngineAdapterShadow.actions.clear()
        StableEngineAdapterShadow.lastStartId = 0
        TileSelectionShadow.result = Result.success(selected)
        ReflectionHelpers.setStaticField(RuntimeProcessSelection::class.java, "loaded", null)
        ReflectionHelpers.setStaticField(RuntimeProcessSelection::class.java, "admitted", false)
        ReflectionHelpers.setStaticField(RuntimeVpnDispatcherService::class.java, "engineWasLoaded", false)
        StableEnvelopeIoShadow.bytes = JSONObject().put("formatVersion", 3).put("revision", 2)
            .put("deviceId", device).put("panelBase", "https://nelomai.ru")
            .put("installSecret", "install-secret").put("installGeneration", 1)
            .put("ownerScope", scope("stable", 5)).put("ownerAttempt", 1)
            .put("active", JSONObject().put("deviceId", device).put("panelBase", "https://nelomai.ru")
                .put("token", "revoked-token").put("expiresAtUnix", 9999999999L))
            .toString().toByteArray()
    }

    private fun dispatch(
        service: RuntimeVpnDispatcherService, wire: String, prepareOnly: Boolean = false,
    ): Pair<Int, Bundle?> {
        val previousEngine = ReflectionHelpers.getField<Any?>(service, "engine")
        var result: Pair<Int, Bundle?>? = null
        val receiver = Messenger(android.os.Handler(Looper.getMainLooper()) { reply ->
            result = reply.what to reply.data
            true
        })
        val request = Message.obtain(null, if (prepareOnly) 2 else 1).apply {
            replyTo = receiver
            data = Bundle().apply { putString(RuntimeServiceIntents.STABLE_PROVISION_REQUEST, wire) }
        }
        val parcel = Parcel.obtain()
        val transferred = try {
            request.writeToParcel(parcel, 0)
            parcel.setDataPosition(0)
            Message.CREATOR.createFromParcel(parcel)
        } finally { parcel.recycle() }
        Messenger(service.onBind(Intent(RuntimeServiceIntents.PREPARE_STABLE_BACKGROUND))).send(transferred)
        shadowOf(Looper.getMainLooper()).idle()
        assertSame(previousEngine, ReflectionHelpers.getField<Any?>(service, "engine"))
        return requireNotNull(result)
    }

    @Test fun recreatedBrokerCannotLeaveBoundOnlyProcessPermanentlyFenced() {
        val first = Robolectric.buildService(RuntimeVpnDispatcherService::class.java).create()
        assertEquals(1, dispatch(first.get(), request()).first)
        first.destroy()
        assertTrue(StableEngineAdapterShadow.generations.isEmpty())
        val before = StableEnvelopeIoShadow.bytes!!.clone()
        selected = selected.copy(incarnation = "broker-recreated")
        TileSelectionShadow.result = Result.success(selected)
        val second = Robolectric.buildService(RuntimeVpnDispatcherService::class.java).create()
        assertEquals(2, dispatch(second.get(), request()).first)
        assertArrayEquals(before, StableEnvelopeIoShadow.bytes)
        assertTrue(org.robolectric.shadows.ShadowProcess.wasKilled(android.os.Process.myPid()))
        second.destroy()
        // Real process exit resets the process fence; a new binding succeeds.
        ReflectionHelpers.setStaticField(RuntimeProcessSelection::class.java, "loaded", null)
        val third = Robolectric.buildService(RuntimeVpnDispatcherService::class.java).create()
        assertEquals(1, dispatch(third.get(), request()).first)
        third.destroy()
    }

    @Test fun systemVpnBindingStillDelegatesToAndroidAndExpiredPreparationDoesNotMutate() {
        val controller = Robolectric.buildService(RuntimeVpnDispatcherService::class.java).create()
        assertNotNull(controller.get().onBind(Intent(android.net.VpnService.SERVICE_INTERFACE)))
        val before = StableEnvelopeIoShadow.bytes!!.clone()
        val wire = JSONObject(request())
        val op = JSONObject(wire.getString("owner_operation")).put("expires_at_unix_ms", System.currentTimeMillis() - 1)
        wire.put("owner_operation", op.toString())
        assertEquals(2, dispatch(controller.get(), wire.toString()).first)
        assertArrayEquals(before, StableEnvelopeIoShadow.bytes)
        assertNull(StableEnvelopeIoShadow.generationBytes)
        assertTrue(StableEngineAdapterShadow.actions.isEmpty())
        controller.destroy()
    }

    @Test fun anotherUidCannotPrepareCredentials() {
        val controller = Robolectric.buildService(RuntimeVpnDispatcherService::class.java).create()
        val before = StableEnvelopeIoShadow.bytes!!.clone()
        var replied = false
        val receiver = Messenger(android.os.Handler(Looper.getMainLooper()) { replied = true; true })
        val previous = android.os.Binder.getCallingUid()
        try {
            org.robolectric.shadows.ShadowBinder.setCallingUid(android.os.Process.myUid() + 1)
            Messenger(controller.get().onBind(Intent(RuntimeServiceIntents.PREPARE_STABLE_BACKGROUND))).send(
                Message.obtain(null, 1).apply {
                    replyTo = receiver
                    data = Bundle().apply { putString(RuntimeServiceIntents.STABLE_PROVISION_REQUEST, request()) }
                })
        } finally { org.robolectric.shadows.ShadowBinder.setCallingUid(previous) }
        shadowOf(Looper.getMainLooper()).idle()
        assertFalse(replied)
        assertArrayEquals(before, StableEnvelopeIoShadow.bytes)
        assertNull(StableEnvelopeIoShadow.generationBytes)
        controller.destroy()
    }

    @Test fun dispatcherPreparesTheRecordBeforeConstructingImmutableStableEngine() {
        val controller = Robolectric.buildService(RuntimeVpnDispatcherService::class.java).create()
        val (code, data) = dispatch(controller.get(), request())
        assertEquals(1, code)
        assertFalse(data!!.getBoolean("restart_required"))
        val saved = JSONObject(String(StableEnvelopeIoShadow.bytes!!))
        assertEquals(9L, saved.getJSONObject("ownerScope").getJSONObject("identity").getLong("session_generation"))
        assertFalse(saved.has("active"))
        assertTrue(saved.getLong("installGeneration") > 1)
        controller.destroy()
    }

    @Test fun startupDnsCannotLoadAnEngineBeforeStableReentryPreparation() {
        ReflectionHelpers.setField(selected, "stableReentry", true)
        val controller = Robolectric.buildService(RuntimeVpnDispatcherService::class.java).create()
        val service = controller.get()
        service.onStartCommand(Intent("ru.nelomai.runtime.stable.tunnel.UPDATE_QUICK_DNS")
            .putStringArrayListExtra("dns_servers", arrayListOf("1.1.1.1")), 0, 1)
        shadowOf(Looper.getMainLooper()).idle()
        assertTrue(StableEngineAdapterShadow.generations.isEmpty())
        assertEquals(1, dispatch(service, request()).first)
        val prepared = JSONObject(String(StableEnvelopeIoShadow.bytes!!))
        assertEquals(9L, prepared.getJSONObject("ownerScope").getJSONObject("identity")
            .getLong("session_generation"))
        assertFalse(prepared.has("active"))
        service.onStartCommand(Intent("ru.nelomai.runtime.stable.tunnel.UPDATE_QUICK_DNS")
            .putStringArrayListExtra("dns_servers", arrayListOf("1.1.1.1")), 0, 2)
        assertEquals(listOf(2L), StableEngineAdapterShadow.generations)
        assertEquals(listOf("ru.nelomai.runtime.stable.tunnel.UPDATE_QUICK_DNS"), StableEngineAdapterShadow.actions)
        controller.destroy()
    }

    @Test fun pendingSwitchDoesNotColdLoadStableForQuickStatePolling() {
        TileSelectionShadow.result = Result.success(selected.copy(pendingSlot = "latest"))
        val controller = Robolectric.buildService(RuntimeVpnDispatcherService::class.java).create()
        val service = controller.get()
        service.onStartCommand(Intent("ru.nelomai.runtime.stable.tunnel.TAKE_STATE_CHANGE"), 0, 1)
        assertTrue(StableEngineAdapterShadow.generations.isEmpty())
        service.onStartCommand(Intent(RuntimeServiceIntents.CLIENT_STOP)
            .putExtra("api_version", RuntimeServiceIntents.VPN_API_VERSION), 0, 2)
        assertEquals(listOf(RuntimeServiceIntents.CLIENT_STOP), StableEngineAdapterShadow.actions)
        controller.destroy()
    }

    @Suppress("DEPRECATION")
    private fun dispatchStableStop(service: RuntimeVpnDispatcherService, id: Int, replies: MutableList<Int>): ResultReceiver {
        // This command is shared by the signed Stable 0.5.2 and Latest.
        val stop = Intent(RuntimeServiceIntents.CLIENT_STOP)
            .putExtra("api_version", RuntimeServiceIntents.VPN_API_VERSION)
            .putExtra("result_receiver", object : ResultReceiver(null) {
                override fun onReceiveResult(resultCode: Int, resultData: Bundle?) { replies += resultCode }
            })
        service.onStartCommand(stop, 0, id)
        assertEquals(stop.action, StableEngineAdapterShadow.actions.last())
        return requireNotNull(stop.getParcelableExtra<ResultReceiver>("result_receiver"))
    }

    @Test fun stableSwitchHasOneBoundedStopReplyEvenIfTheEngineFinishesLate() {
        val main = shadowOf(Looper.getMainLooper())
        TileSelectionShadow.result = Result.success(selected.copy(pendingSlot = "latest"))
        val controller = Robolectric.buildService(RuntimeVpnDispatcherService::class.java).create()
        val replies = mutableListOf<Int>()
        val token = ReflectionHelpers.getStaticField<StableStopToken>(RuntimeVpnDispatcherService::class.java, "processToken")
        val start = android.os.SystemClock.uptimeMillis()
        StableStopToken.notifyWindow(token, start, start + 10_000)
        val late = dispatchStableStop(controller.get(), 1, replies)
        main.idleFor(Duration.ofMillis(6999))
        assertTrue(replies.isEmpty())
        main.idleFor(Duration.ofMillis(1))
        assertEquals(listOf(2), replies)
        late.send(1, Bundle.EMPTY)
        val timely = dispatchStableStop(controller.get(), 2, replies)
        timely.send(1, Bundle.EMPTY)
        main.idleFor(Duration.ofSeconds(10))
        assertEquals(listOf(2, 1), replies)
        val next = android.os.SystemClock.uptimeMillis()
        StableStopToken.notifyWindow(token, next, next + 10_000)
        main.idle()
        val abandoned = dispatchStableStop(controller.get(), 3, replies)
        controller.destroy()
        StableStopToken.notifyWindow(token, next, 0)
        main.idle()
        abandoned.send(1, Bundle.EMPTY)
        assertEquals(listOf(2, 1, 2), replies)
    }

    @Test fun overlappingStableLogoutAndTransitionEachHaveABoundedReply() {
        val main = shadowOf(Looper.getMainLooper())
        TileSelectionShadow.result = Result.success(selected.copy(pendingSlot = "latest"))
        val controller = Robolectric.buildService(RuntimeVpnDispatcherService::class.java).create()
        val token = ReflectionHelpers.getStaticField<StableStopToken>(RuntimeVpnDispatcherService::class.java, "processToken")
        try {
            for (logoutFirst in listOf(true, false)) {
                val logout = mutableListOf<Int>()
                val transition = mutableListOf<Int>()
                val start = android.os.SystemClock.uptimeMillis()
                val first = dispatchStableStop(controller.get(), 1, if (logoutFirst) logout else transition)
                main.idleFor(Duration.ofMillis(100))
                val second = dispatchStableStop(controller.get(), 2, if (logoutFirst) transition else logout)
                // On the signed V1 wire both requests are full CLIENT_STOP.
                // The hint can reach the VPN looper after both commands.
                StableStopToken.notifyWindow(token, start, start + 10_000)
                main.idleFor(Duration.ofMillis(6899))
                assertTrue(transition.isEmpty() && logout.isEmpty())
                main.idleFor(Duration.ofMillis(1))
                assertEquals(listOf(2), transition)
                assertEquals(listOf(2), logout)
                StableStopToken.notifyWindow(token, start, 0)
                main.idle()
                second.send(1, Bundle.EMPTY)
                first.send(1, Bundle.EMPTY)
                assertEquals(listOf(2), transition)
                assertEquals(listOf(2), logout)
            }
        } finally {
            StableStopToken.notifyWindow(token, android.os.SystemClock.uptimeMillis(), 0)
            main.idle()
            controller.destroy()
        }
    }

    @Test fun stableStopUsesOwnerDeadlineEvenIfTheBrokerSelectionIsStuck() {
        val main = shadowOf(Looper.getMainLooper())
        val controller = Robolectric.buildService(RuntimeVpnDispatcherService::class.java).create()
        val token = ReflectionHelpers.getStaticField<StableStopToken>(RuntimeVpnDispatcherService::class.java, "processToken")
        val replies = mutableListOf<Int>()
        try {
            dispatchStableStop(controller.get(), 1, replies).send(1, Bundle.EMPTY)
            main.idle()
            TileSelectionShadow.pending = mutableListOf()
            val started = android.os.SystemClock.uptimeMillis()
            main.idleFor(Duration.ofSeconds(2))
            val delayed = dispatchStableStop(controller.get(), 2, replies)
            // The one-way hint can reach the main looper after the command.
            StableStopToken.notifyWindow(token, started, started + 10_000)
            main.idleFor(Duration.ofMillis(4999))
            assertEquals(listOf(1), replies)
            main.idleFor(Duration.ofMillis(1))
            assertEquals(listOf(1, 2), replies)
            delayed.send(1, Bundle.EMPTY)
            StableStopToken.notifyWindow(token, started, 0)
            main.idle()
            val ordinary = dispatchStableStop(controller.get(), 3, replies)
            main.idleFor(Duration.ofSeconds(10))
            ordinary.send(1, Bundle.EMPTY)
            assertEquals(listOf(1, 2, 1), replies)
        } finally {
            StableStopToken.notifyWindow(token, android.os.SystemClock.uptimeMillis(), 0)
            main.idle()
            TileSelectionShadow.pending = null
            controller.destroy()
        }
    }

    @Test fun latePendingSelectionDoesNotShortenAnIndependentStableStop() {
        val main = shadowOf(Looper.getMainLooper())
        val controller = Robolectric.buildService(RuntimeVpnDispatcherService::class.java).create()
        val replies = mutableListOf<Int>()
        try {
            dispatchStableStop(controller.get(), 1, replies).send(1, Bundle.EMPTY)
            main.idle()
            TileSelectionShadow.pending = mutableListOf()
            val delayed = dispatchStableStop(controller.get(), 2, replies)
            main.idleFor(Duration.ofSeconds(8))
            assertEquals(listOf(1), replies)
            val verification = requireNotNull(TileSelectionShadow.pending).single()
            TileSelectionShadow.pending = null
            TileSelectionShadow.result = Result.success(selected.copy(pendingSlot = "latest"))
            verification(TileSelectionShadow.result)
            assertEquals(listOf(1), replies)
            delayed.send(1, Bundle.EMPTY)
            main.idleFor(Duration.ofSeconds(4))
            assertEquals(listOf(1, 1), replies)
        } finally {
            TileSelectionShadow.pending = null
            controller.destroy()
        }
    }

    @Test fun pendingSlotDoesNotShortenStopsBeforeOrAfterTheV1Command() {
        val main = shadowOf(Looper.getMainLooper())
        TileSelectionShadow.result = Result.success(selected.copy(pendingSlot = "latest"))
        val controller = Robolectric.buildService(RuntimeVpnDispatcherService::class.java).create()
        val token = ReflectionHelpers.getStaticField<StableStopToken>(RuntimeVpnDispatcherService::class.java, "processToken")
        val replies = mutableListOf<Int>()
        val earlier = dispatchStableStop(controller.get(), 1, replies)
        main.idleFor(Duration.ofSeconds(1))
        val started = android.os.SystemClock.uptimeMillis()
        StableStopToken.notifyWindow(token, started, started + 10_000)
        val transition = dispatchStableStop(controller.get(), 2, replies)
        main.idleFor(Duration.ofSeconds(7))
        assertEquals(listOf(2), replies)
        transition.send(1, Bundle.EMPTY)
        earlier.send(1, Bundle.EMPTY)
        StableStopToken.notifyWindow(token, started, 0)
        main.idle()
        val nativeStop = dispatchStableStop(controller.get(), 3, replies)
        main.idleFor(Duration.ofSeconds(8))
        assertEquals(listOf(2, 1), replies)
        nativeStop.send(1, Bundle.EMPTY)
        assertEquals(listOf(2, 1, 1), replies)
        controller.destroy()
    }

    @Test fun coldStopDoesNotLoadAnUnpreparedStableEngine() {
        ReflectionHelpers.setField(selected, "stableReentry", true)
        val controller = Robolectric.buildService(RuntimeVpnDispatcherService::class.java).create()
        val service = controller.get()
        val stop = Intent(RuntimeServiceIntents.CLIENT_STOP)
            .putExtra("api_version", RuntimeServiceIntents.VPN_API_VERSION)
        service.onStartCommand(stop, 0, 1)
        shadowOf(Looper.getMainLooper()).idle()
        assertTrue(StableEngineAdapterShadow.generations.isEmpty())
        assertEquals(1, dispatch(service, request()).first)
        service.onStartCommand(stop, 0, 2)
        assertEquals(listOf(RuntimeServiceIntents.CLIENT_STOP), StableEngineAdapterShadow.actions)
        controller.destroy()
    }

    private fun brokerSelection(
        authEpoch: Long? = 3, logoutEpoch: Long? = null, resumeId: String? = null, locallyStopped: Boolean = false,
        authDevice: String = device, passwordLoginPending: Boolean = false,
    ): RuntimeSelectionV1 = RuntimeSelectionStore.decode(JSONObject().apply {
        put("slot", "stable")
        put("runtime_version", selected.runtimeVersion)
        put("container_version", selected.containerVersion)
        put("session_generation", selected.sessionGeneration)
        put("pending_slot", if (locallyStopped) "latest" else JSONObject.NULL)
        put("incarnation", selected.incarnation)
        put("vpn_authorization", JSONObject().apply {
            put("blocked", logoutEpoch != null || locallyStopped || passwordLoginPending)
            put("logout_epoch", logoutEpoch ?: JSONObject.NULL)
            put("stable_auth_epoch", authEpoch ?: JSONObject.NULL)
            put("stable_auth_device_id", if (authEpoch != null) authDevice else JSONObject.NULL)
            put("stable_reentry", resumeId != null)
            put("stable_cancel_resume_id", resumeId ?: JSONObject.NULL)
            put("stable_local_stop_confirmed", locallyStopped)
        })
    }.toString())

    @Test fun localStopFencesStaleCommandsAndExactCancelProofPreparesStableWithoutAdmittingStart() {
        val retained = JSONObject(String(StableEnvelopeIoShadow.bytes!!)).put("ownerScope", scope("stable", 8))
        StableEnvelopeIoShadow.bytes = retained.toString().toByteArray()
        val input = JSONObject(request())
        val operation = JSONObject(input.getString("owner_operation"))
        val resume = "55555555-5555-4555-8555-555555555555"
        val proof = scope("stable", 8)
            .put("decision", "cancel")
            .put("reconcile_operation_id", "44444444-4444-4444-8444-444444444444")
            .put("resume_operation_id", resume)
        operation.put("provision_predecessor", proof)
        input.put("owner_operation", operation.toString())
        TileSelectionShadow.result = Result.success(brokerSelection(locallyStopped = true))
        val controller = Robolectric.buildService(RuntimeVpnDispatcherService::class.java).create()
        val service = controller.get()
        service.onStartCommand(Intent(RuntimeServiceIntents.CLIENT_STOP), 0, 1)
        assertTrue(StableEngineAdapterShadow.generations.isEmpty())
        TileSelectionShadow.result = Result.success(brokerSelection(resumeId = resume, locallyStopped = true))
        assertEquals(2, dispatch(service, input.toString()).first)
        proof.put("resume_operation_id", "66666666-6666-4666-8666-666666666666")
        input.put("owner_operation", operation.toString())
        assertEquals(2, dispatch(service, input.toString(), prepareOnly = true).first)
        proof.put("resume_operation_id", resume)
        input.put("owner_operation", operation.toString())
        assertEquals(1, dispatch(service, input.toString(), prepareOnly = true).first)
        val prepared = JSONObject(String(StableEnvelopeIoShadow.bytes!!))
        assertEquals(9L, prepared.getJSONObject("ownerScope").getJSONObject("identity").getLong("session_generation"))
        assertFalse(prepared.has("active"))
        assertFalse(RuntimeDispatchPolicy.mayStart(TileSelectionShadow.result.getOrThrow()))
        assertTrue(StableEngineAdapterShadow.generations.isEmpty())
        controller.destroy()
    }

    @Test fun freshLoginNormalizesFinalizedLogoutBeforeStatusLoadsStable() {
        finalizedLogoutIsNormalizedForLogin(1, 5)
    }

    @Test fun retryOfCurrentUnissuedLoginNormalizesFinalizedLogoutBeforeStatusLoadsStable() {
        finalizedLogoutIsNormalizedForLogin(3, 9)
    }

    @Test fun loginAfterUnownedLogoutNormalizesRecordWithoutReceiptBeforeStatusLoadsStable() {
        finalizedLogoutIsNormalizedForLogin(1, 5, finalized = false)
    }

    private fun finalizedLogoutIsNormalizedForLogin(oldEpoch: Int, generation: Long, finalized: Boolean = true) {
        val record = JSONObject(String(StableEnvelopeIoShadow.bytes!!))
            .put("ownerScope", scope("stable", generation).put("auth_epoch", oldEpoch))
            .put("ownerCancelEpoch", 2)
        if (finalized) record.put("logoutState", JSONObject().put("operationId", "completed-logout")
            .put("installGeneration", 1).put("phase", "finalized"))
        record.remove("installSecret")
        record.remove("active")
        StableEnvelopeIoShadow.bytes = record.toString().toByteArray()
        TileSelectionShadow.result = Result.success(brokerSelection(authEpoch = 2))
        val controller = Robolectric.buildService(RuntimeVpnDispatcherService::class.java).create()
        val service = controller.get()
        val status = Intent("ru.nelomai.runtime.stable.tunnel.CLIENT_STATUS")
        service.onStartCommand(status, 0, 1)
        assertTrue(StableEngineAdapterShadow.generations.isEmpty())
        assertArrayEquals(record.toString().toByteArray(), StableEnvelopeIoShadow.bytes)
        TileSelectionShadow.result = Result.success(brokerSelection())
        service.onStartCommand(status, 0, 2)
        val counter = StableEngineAdapterShadow.generations.single()
        assertTrue(counter > 1)
        assertEquals(counter, JSONObject(String(StableEnvelopeIoShadow.bytes!!)).getLong("installGeneration"))
        val prepared = JSONObject(String(StableEnvelopeIoShadow.bytes!!))
        assertFalse(prepared.has("logoutState"))
        assertFalse(prepared.has("ownerScope"))
        assertEquals(2L, prepared.getLong("ownerCancelEpoch"))
        assertEquals(1, dispatch(service, request()).first)
        controller.destroy()
    }

    @Test fun stableReentryPreparationDoesNotBlockColdLogout() {
        TileSelectionShadow.result = Result.success(brokerSelection(authEpoch = null, logoutEpoch = 4,
            locallyStopped = true))
        val before = StableEnvelopeIoShadow.bytes!!.clone()
        val controller = Robolectric.buildService(RuntimeVpnDispatcherService::class.java).create()
        val action = "ru.nelomai.runtime.stable.tunnel.BEGIN_BACKGROUND_LOGOUT"
        controller.get().onStartCommand(Intent(action).putExtra("owner_cancel_epoch", 3L), 0, 1)
        assertTrue(StableEngineAdapterShadow.generations.isEmpty())
        assertArrayEquals(before, StableEnvelopeIoShadow.bytes)
        controller.get().onStartCommand(Intent(action).putExtra("owner_cancel_epoch", 4L), 0, 2)
        assertEquals(listOf(action), StableEngineAdapterShadow.actions)
        controller.destroy()
    }

    @Test fun coldStopRemainsAvailableDuringLogoutFromAStoppedSwitch() {
        TileSelectionShadow.result = Result.success(brokerSelection(authEpoch = null, logoutEpoch = 4,
            locallyStopped = true))
        val controller = Robolectric.buildService(RuntimeVpnDispatcherService::class.java).create()
        controller.get().onStartCommand(Intent(RuntimeServiceIntents.CLIENT_STOP)
            .putExtra("api_version", RuntimeServiceIntents.VPN_API_VERSION), 0, 1)
        assertEquals(listOf(RuntimeServiceIntents.CLIENT_STOP), StableEngineAdapterShadow.actions)
        controller.destroy()
    }

    @Test fun loggedOutStableCanClearQuickPlanWithFinalizedReceiptAfterPhysicalStop() {
        val record = JSONObject(String(StableEnvelopeIoShadow.bytes!!))
            .put("logoutState", JSONObject().put("operationId", "completed-logout")
                .put("installGeneration", 1).put("phase", "finalized"))
            .put("ownerScope", scope("stable", 5).put("auth_epoch", 1))
            .put("ownerCancelEpoch", 2)
        record.remove("installSecret")
        record.remove("active")
        StableEnvelopeIoShadow.bytes = record.toString().toByteArray()
        TileSelectionShadow.result = Result.success(brokerSelection(authEpoch = null, logoutEpoch = 2))
        val controller = Robolectric.buildService(RuntimeVpnDispatcherService::class.java).create()
        val clear = "ru.nelomai.runtime.stable.tunnel.CLEAR_QUICK_PLAN"
        controller.get().onStartCommand(Intent(clear), 0, 1)
        assertEquals(listOf(clear), StableEngineAdapterShadow.actions)
        assertArrayEquals(record.toString().toByteArray(), StableEnvelopeIoShadow.bytes)
        controller.destroy()
    }

    private fun pendingLogout() = JSONObject(String(StableEnvelopeIoShadow.bytes!!)).apply {
        put("ownerScope", scope("stable", 5).put("auth_epoch", 1))
        put("ownerCancelEpoch", 2)
        put("logoutState", JSONObject().put("operationId", "pending-logout")
            .put("installGeneration", 1).put("phase", "pending"))
        put("cleanupCredential", remove("active"))
    }.toString().toByteArray()

    @Test fun pendingLogoutDoesNotLoadStableDuringPasswordLoginAndNewOwnerCanStartCold() {
        val record = pendingLogout()
        StableEnvelopeIoShadow.bytes = record
        TileSelectionShadow.result = Result.success(brokerSelection(authEpoch = null, passwordLoginPending = true))
        val controller = Robolectric.buildService(RuntimeVpnDispatcherService::class.java).create()
        val service = controller.get()
        val status = Intent("ru.nelomai.runtime.stable.tunnel.CONNECTION_INTENT_STATUS")
        service.onStartCommand(status, 0, 1)
        assertTrue(StableEngineAdapterShadow.generations.isEmpty())
        assertArrayEquals(record, StableEnvelopeIoShadow.bytes)

        TileSelectionShadow.result = Result.success(brokerSelection())
        service.onStartCommand(status, 0, 2)
        val saved = JSONObject(String(StableEnvelopeIoShadow.bytes!!))
        assertTrue(saved.getLong("installGeneration") > 1)
        assertEquals(listOf(saved.getLong("installGeneration")), StableEngineAdapterShadow.generations)
        assertEquals(2L, saved.getLong("ownerCancelEpoch"))
        for (old in listOf("logoutState", "cleanupCredential", "installSecret", "ownerScope")) {
            assertFalse(old, saved.has(old))
        }
        assertEquals(1, dispatch(service, request()).first)
        controller.destroy()
    }

    @Test fun boundProvisionCanRetireSameDevicePendingLogoutBeforeEngineLoads() {
        StableEnvelopeIoShadow.bytes = pendingLogout()
        TileSelectionShadow.result = Result.success(brokerSelection())
        val controller = Robolectric.buildService(RuntimeVpnDispatcherService::class.java).create()
        assertEquals(1, dispatch(controller.get(), request()).first)
        assertTrue(StableEngineAdapterShadow.generations.isEmpty())
        assertFalse(JSONObject(String(StableEnvelopeIoShadow.bytes!!)).has("logoutState"))
        controller.destroy()
    }

    @Test fun pendingLogoutKeepsCleanupProofForAnotherDevice() {
        val record = pendingLogout()
        StableEnvelopeIoShadow.bytes = record
        TileSelectionShadow.result = Result.success(brokerSelection(
            authDevice = "22222222-2222-4222-8222-222222222222"))
        val controller = Robolectric.buildService(RuntimeVpnDispatcherService::class.java).create()
        controller.get().onStartCommand(Intent("ru.nelomai.runtime.stable.tunnel.CONNECTION_INTENT_STATUS"), 0, 1)
        assertArrayEquals(record, StableEnvelopeIoShadow.bytes)
        assertEquals(2, dispatch(controller.get(), request()).first)
        assertArrayEquals(record, StableEnvelopeIoShadow.bytes)
        controller.destroy()
    }

    @Test fun ordinaryStableBootDoesNotRequireOtherSlotPreparation() {
        val controller = Robolectric.buildService(RuntimeVpnDispatcherService::class.java).create()
        controller.get().onStartCommand(
            Intent("ru.nelomai.runtime.stable.tunnel.CONNECTION_INTENT_STATUS"), 0, 1
        )
        assertEquals(listOf("ru.nelomai.runtime.stable.tunnel.CONNECTION_INTENT_STATUS"),
            StableEngineAdapterShadow.actions)
        controller.destroy()
    }

    @Test fun selectedStableVersionControlsPreparationAndStorageNamespace() {
        for (version in listOf("0.2.21", "9.8.7")) {
            selected = selected.copy(runtimeVersion = version)
            setUp()
            dispatcherPreparesTheRecordBeforeConstructingImmutableStableEngine()
        }
    }

    @Test fun anotherRuntimeVersionNeverMutatesSelectedStableStorage() {
        selected = selected.copy(runtimeVersion = "9.8.7")
        setUp()
        val before = StableEnvelopeIoShadow.bytes!!.clone()
        val input = JSONObject(request())
        val owner = JSONObject(input.getString("owner_operation"))
        owner.getJSONObject("ticket").getJSONObject("identity").put("runtime_version", "9.8.6")
        input.put("owner_operation", owner.toString())
        val controller = Robolectric.buildService(RuntimeVpnDispatcherService::class.java).create()
        assertEquals(2, dispatch(controller.get(), input.toString()).first)
        assertArrayEquals(before, StableEnvelopeIoShadow.bytes)
        controller.destroy()
    }

    @Test fun completedResumeCanRetireAnOldReservationBeforeLoadingStable() {
        val retained = JSONObject(String(StableEnvelopeIoShadow.bytes!!))
        retained.put("reservation", JSONObject().put("mutationId", "old-prepare")
            .put("activationOperationId", "old-activate").put("deviceId", device)
            .put("expiresAtUnix", 3000))
        StableEnvelopeIoShadow.bytes = retained.toString().toByteArray()
        val input = JSONObject(request())
        val operation = JSONObject(input.getString("owner_operation"))
        operation.getJSONObject("provision_predecessor")
            .put("reconcile_operation_id", "44444444-4444-4444-8444-444444444444")
            .put("resume_operation_id", "55555555-5555-4555-8555-555555555555")
        input.put("owner_operation", operation.toString())
        val controller = Robolectric.buildService(RuntimeVpnDispatcherService::class.java).create()
        val (code, data) = dispatch(controller.get(), input.toString())
        assertEquals(1, code)
        assertFalse(data!!.getBoolean("restart_required"))
        val saved = JSONObject(String(StableEnvelopeIoShadow.bytes!!))
        assertEquals(9L, saved.getJSONObject("ownerScope").getJSONObject("identity").getLong("session_generation"))
        assertFalse(saved.has("reservation"))
        assertFalse(saved.has("active"))
        controller.destroy()
    }

    @Test fun staleSelectionAndPendingTransitionNeverMutateTheRecord() {
        val before = StableEnvelopeIoShadow.bytes!!.clone()
        val controller = Robolectric.buildService(RuntimeVpnDispatcherService::class.java).create()
        assertEquals(2, dispatch(controller.get(), request(8)).first)
        TileSelectionShadow.result = Result.success(selected.copy(pendingSlot = "latest"))
        assertEquals(2, dispatch(controller.get(), request()).first)
        assertArrayEquals(before, StableEnvelopeIoShadow.bytes)
        controller.destroy()
    }

    @Test fun counterIsPreparedBeforeEngineReadsCredentialsAndDoesNotRestartRunningOwner() {
        val record = JSONObject(String(StableEnvelopeIoShadow.bytes!!)).put("ownerScope", scope("stable", 9))
        StableEnvelopeIoShadow.bytes = record.toString().toByteArray()
        val controller = Robolectric.buildService(RuntimeVpnDispatcherService::class.java).create()
        controller.get().onStartCommand(Intent("background_status"), 0, 1)
        assertEquals(listOf(2L), StableEngineAdapterShadow.generations)
        assertEquals(1, StableEngineAdapterShadow.starts)
        val before = StableEnvelopeIoShadow.bytes!!.clone()
        val (code, reply) = dispatch(controller.get(), request())
        assertEquals(1, code)
        assertFalse(reply!!.getBoolean("restart_required"))
        assertArrayEquals(before, StableEnvelopeIoShadow.bytes)
        assertEquals("revoked-token", JSONObject(String(before)).getJSONObject("active").getString("token"))
        assertEquals(1, StableEngineAdapterShadow.starts)
        controller.destroy()
    }

    @Test fun unexpectedLoadedCounterMismatchFailsWithoutRequestingForceExit() {
        StableEnvelopeIoShadow.bytes = JSONObject(String(StableEnvelopeIoShadow.bytes!!))
            .put("ownerScope", scope("stable", 9)).toString().toByteArray()
        ReflectionHelpers.setStaticField(RuntimeVpnDispatcherService::class.java, "engineWasLoaded", true)
        val before = StableEnvelopeIoShadow.bytes!!.clone()
        val controller = Robolectric.buildService(RuntimeVpnDispatcherService::class.java).create()
        val (code, reply) = dispatch(controller.get(), request())
        assertEquals(2, code)
        assertFalse(reply!!.getBoolean("restart_required"))
        assertArrayEquals(before, StableEnvelopeIoShadow.bytes)
        assertTrue(StableEngineAdapterShadow.generations.isEmpty())
        controller.destroy()
    }

    @Test fun serviceRecreationCannotRewriteCredentialsHeldByAnEarlierEngine() {
        StableEnvelopeIoShadow.bytes = JSONObject(String(StableEnvelopeIoShadow.bytes!!))
            .put("ownerScope", scope("stable", 9)).toString().toByteArray()
        val first = Robolectric.buildService(RuntimeVpnDispatcherService::class.java).create()
        first.get().onStartCommand(Intent("background_status"), 0, 1)
        assertEquals(listOf(2L), StableEngineAdapterShadow.generations)
        val before = StableEnvelopeIoShadow.bytes!!.clone()
        first.destroy()
        StableEnvelopeIoShadow.generationBytes = JSONObject().put("format", 1).put("generation", 9)
            .put("operationKey", "other-process-operation").toString().toByteArray()
        val second = Robolectric.buildService(RuntimeVpnDispatcherService::class.java).create()
        second.get().onStartCommand(Intent("background_status"), 0, 1)
        assertEquals(listOf(2L, 2L), StableEngineAdapterShadow.generations)
        assertArrayEquals(before, StableEnvelopeIoShadow.bytes)
        second.destroy()
    }

    @Test fun failedCounterProjectionNeverConstructsEngineAndRetryReusesReservation() {
        StableEnvelopeIoShadow.bytes = JSONObject(String(StableEnvelopeIoShadow.bytes!!))
            .put("ownerScope", scope("stable", 9)).toString().toByteArray()
        val before = StableEnvelopeIoShadow.bytes!!.clone()
        StableEnvelopeIoShadow.failNativeWrites = true
        val first = Robolectric.buildService(RuntimeVpnDispatcherService::class.java).create()
        first.get().onStartCommand(Intent("background_status"), 0, 1)
        assertTrue(StableEngineAdapterShadow.generations.isEmpty())
        assertArrayEquals(before, StableEnvelopeIoShadow.bytes)
        val reserved = StableEnvelopeIoShadow.generationBytes!!.clone()
        first.destroy()
        StableEnvelopeIoShadow.failNativeWrites = false
        val second = Robolectric.buildService(RuntimeVpnDispatcherService::class.java).create()
        second.get().onStartCommand(Intent("background_status"), 0, 1)
        assertEquals(listOf(2L), StableEngineAdapterShadow.generations)
        assertArrayEquals(reserved, StableEnvelopeIoShadow.generationBytes)
        second.destroy()
    }

    @Test fun failedNativeCommitCacheCannotAdmitEngineBeforeDurableRetry() {
        StableEnvelopeIoShadow.bytes = JSONObject(String(StableEnvelopeIoShadow.bytes!!))
            .put("ownerScope", scope("stable", 9)).toString().toByteArray()
        StableEnvelopeIoShadow.failNativeWrites = true
        StableEnvelopeIoShadow.cacheFailedWrite = true
        val replies = mutableListOf<Pair<Int, String?>>()
        val receiver = object : ResultReceiver(null) {
            override fun onReceiveResult(code: Int, data: Bundle?) {
                replies += code to data?.getString("error_code")
            }
        }
        val first = Robolectric.buildService(RuntimeVpnDispatcherService::class.java).create()
        repeat(2) {
            first.get().onStartCommand(Intent("background_status").putExtra("result_receiver", receiver), 0, 1)
            assertTrue(StableEngineAdapterShadow.generations.isEmpty())
        }
        assertEquals(listOf(2 to "background_credential_unavailable", 2 to "background_credential_unavailable"), replies)
        val reservation = StableEnvelopeIoShadow.generationBytes!!.clone()
        first.destroy()
        StableEnvelopeIoShadow.failNativeWrites = false
        val second = Robolectric.buildService(RuntimeVpnDispatcherService::class.java).create()
        second.get().onStartCommand(Intent("background_status"), 0, 1)
        assertEquals(listOf(2L), StableEngineAdapterShadow.generations)
        assertArrayEquals(reservation, StableEnvelopeIoShadow.generationBytes)
        second.destroy()
    }

    @Test fun delayedNewLoginPreparationCannotForceExitALoadedFinalizedEngine() {
        // Immutable stable can run a legacy foreground tunnel while the earlier
        // completed receipt is retained and first background provision failed.
        val record = JSONObject(String(StableEnvelopeIoShadow.bytes!!))
            .put("logoutState", JSONObject().put("operationId", "completed-logout")
                .put("installGeneration", 1).put("phase", "finalized"))
            .put("ownerScope", scope("stable", 5).put("auth_epoch", 1))
            .put("ownerCancelEpoch", 2)
        record.remove("installSecret")
        record.remove("active")
        val controller = Robolectric.buildService(RuntimeVpnDispatcherService::class.java).create()
        controller.get().onStartCommand(Intent("ru.nelomai.tunnel.CLIENT_START"), 0, 1)
        assertEquals(1, StableEngineAdapterShadow.starts)
        StableEnvelopeIoShadow.bytes = record.toString().toByteArray()
        val before = StableEnvelopeIoShadow.bytes!!.clone()
        val (code, reply) = dispatch(controller.get(), request())
        // The owner force-kills :vpn on restart_required; a delayed generation
        // migration must defer instead, even for an old clean FINALIZED marker.
        assertEquals(2, code)
        assertFalse(reply!!.getBoolean("restart_required"))
        assertArrayEquals(before, StableEnvelopeIoShadow.bytes)
        assertEquals(1, StableEngineAdapterShadow.starts)
        controller.destroy()
    }

    @Test fun boundPreparationDoesNotAdvanceStartedEngineIdOrDisturbItsWork() {
        val record = JSONObject(String(StableEnvelopeIoShadow.bytes!!))
            .put("logoutState", JSONObject().put("operationId", "completed-logout")
                .put("installGeneration", 1).put("phase", "finalized"))
            .put("ownerScope", scope("stable", 5).put("auth_epoch", 1))
            .put("ownerCancelEpoch", 2)
        record.remove("installSecret"); record.remove("active")
        val first = Robolectric.buildService(RuntimeVpnDispatcherService::class.java).create()
        first.get().onStartCommand(Intent("background_status"), 0, 1)
        StableEnvelopeIoShadow.bytes = record.toString().toByteArray()
        val (code, reply) = dispatch(first.get(), request())
        assertEquals(2, code)
        assertFalse(reply!!.getBoolean("restart_required"))
        assertEquals(1, StableEngineAdapterShadow.lastStartId)
        assertEquals(1, StableEngineAdapterShadow.starts)
        assertFalse(shadowOf(first.get()).isStoppedBySelf)
        // Only physical exit (not service recreation) unlocks namespace migration.
        first.destroy()
        ReflectionHelpers.setStaticField(RuntimeVpnDispatcherService::class.java, "engineWasLoaded", false)
        val second = Robolectric.buildService(RuntimeVpnDispatcherService::class.java).create()
        assertEquals(1, dispatch(second.get(), request()).first)
        assertFalse(JSONObject(String(StableEnvelopeIoShadow.bytes!!)).has("logoutState"))
        second.destroy()
    }

    @Test fun serviceRecreationDoesNotStandInForPhysicalProcessExit() {
        ReflectionHelpers.setStaticField(RuntimeVpnDispatcherService::class.java, "engineWasLoaded", true)
        val before = StableEnvelopeIoShadow.bytes!!.clone()
        repeat(2) {
            val controller = Robolectric.buildService(RuntimeVpnDispatcherService::class.java).create()
            val (code, data) = dispatch(controller.get(), request())
            assertEquals(2, code)
            assertFalse(data!!.getBoolean("restart_required"))
            assertArrayEquals(before, StableEnvelopeIoShadow.bytes)
            controller.destroy()
        }
    }
}

/** Replace only encrypted Android I/O; ownership and migration code remain real. */
@Implements(className = "ru.nelomai.tunnel.AndroidSecureEnvelopeBackend", isInAndroidSdk = false)
class StableEnvelopeIoShadow {
    @RealObject private lateinit var backend: Any
    private fun isGenerationRecord(): Boolean {
        val name = ReflectionHelpers.getField<String>(backend, "preferenceName")
        require(ReflectionHelpers.getField<String>(backend, "keyAlias") == name)
        if (name == "nelomai-install-generation") {
            require(ReflectionHelpers.getField<String>(backend, "recordName") == "generation-v1")
            return true
        }
        require(name == "runtime.stable.state.$version.nelomai-background-credential")
        require(ReflectionHelpers.getField<String>(backend, "recordName") == "encrypted-envelope-v3")
        return false
    }
    @Implementation fun read(): ByteArray? = if (isGenerationRecord()) generationBytes?.clone() else bytes?.clone()
    @Implementation fun write(value: ByteArray): Boolean {
        if (isGenerationRecord()) generationBytes = value.clone() else {
            if (failNativeWrites) {
                if (cacheFailedWrite) bytes = value.clone()
                return false
            }
            bytes = value.clone()
        }
        return true
    }
    companion object {
        var bytes: ByteArray? = null
        var generationBytes: ByteArray? = null
        var failNativeWrites = false
        var cacheFailedWrite = false
        var version = "0.2.20"
    }
}

/** Replace the immutable native engine only; dispatcher and storage preparation remain real. */
@Implements(RuntimeAdapters::class, isInAndroidSdk = false)
class StableEngineAdapterShadow {
    @Suppress("UNUSED_PARAMETER")
    @Implementation fun engine(selected: RuntimeSelectionV1, host: RuntimeVpnHostV1): RuntimeVpnEngineV1 {
        require(selected.slot == "stable")
        generations += JSONObject(String(StableEnvelopeIoShadow.bytes!!)).getLong("installGeneration")
        return object : RuntimeVpnEngineV1 {
            override fun requiresStartAdmission(intent: Intent?) = false
            override fun create() = Unit
            override fun start(intent: Intent?, flags: Int, startId: Int): Int {
                starts++; actions += intent?.action; lastStartId = startId
                return 1
            }
            override fun revoke() = Unit
            override fun taskRemoved(intent: Intent?) = Unit
            override fun destroy() = Unit
        }
    }
    companion object {
        val generations = mutableListOf<Long>()
        val actions = mutableListOf<String?>()
        var starts = 0
        var lastStartId = 0
    }
}
