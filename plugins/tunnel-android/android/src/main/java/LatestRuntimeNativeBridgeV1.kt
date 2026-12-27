package ru.nelomai.tunnel

import android.content.Context
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import org.json.JSONObject
import ru.nelomai.runtime.v1.RuntimeNativeBridgeV1
import ru.nelomai.runtime.v1.RuntimeNativeResultV1
import java.time.Instant

internal const val STOP_SEAL_WAIT_MS = 300L

// The common process receives the native Stop receipt independently of
// diagnostic I/O in :vpn. A lost or late seal can never synthesize Stop.
internal class StopSealReply(private val main: Handler) : android.os.ResultReceiver(main) {
    private val ready = java.util.concurrent.CompletableFuture<Unit>()
    // Common bounds the bridge at ten seconds. Leave a callback margin
    // there while retaining the seal window after a normal Stop receipt.
    private val sealDeadline = SystemClock.uptimeMillis() + 10_000L - STOP_SEAL_WAIT_MS

    override fun onReceiveResult(resultCode: Int, resultData: android.os.Bundle?) {
        ready.complete(Unit)
    }

    fun afterStopped(done: () -> Unit) {
        val timeout = Runnable { ready.complete(Unit) }
        val now = SystemClock.uptimeMillis()
        if (now >= sealDeadline || !main.postAtTime(timeout, minOf(now + STOP_SEAL_WAIT_MS, sealDeadline))) {
            ready.complete(Unit)
        }
        ready.thenRun {
            main.removeCallbacks(timeout)
            done()
        }
    }
}

/** Owner-only bridge to the existing protected background credential owner. */
class LatestRuntimeNativeBridgeV1 : RuntimeNativeBridgeV1 {
    private val handler = Handler(Looper.getMainLooper())

    override fun prepareRevocation(context: Context, epoch: Long, result: RuntimeNativeResultV1) {
        TunnelServiceClient.beginBackgroundLogout(context, epoch,
            { result.success(JSONObject().put("ownership", it.wireName).toString()) }, result::failure)
    }
    override fun stop(context: Context, result: RuntimeNativeResultV1) {
        val seal = StopSealReply(handler)
        TunnelServiceClient.stop(context, TUNNEL_API_VERSION,
            { state, _ ->
                if (state == SessionState.STOPPED) seal.afterStopped { result.success("{}") }
                else result.failure("native_stop_incomplete")
            },
            result::failure, sealReply = seal)
    }
    override fun background(context: Context, action: String, request: String, result: RuntimeNativeResultV1) {
        require(request.toByteArray().size <= 65536)
        val input = JSONObject(request)
        if (action == "recover") {
            TunnelServiceClient.recoverBackgroundSession(context, input.getString("install_secret"),
                input.getString("owner_operation"), result::success, result::failure)
            return
        }
        require(action == "status" || action == "provision")
        val nowMillis = System.currentTimeMillis()
        val expiresAt = if (action == "provision") input.getLong("expires_at_unix_ms") else null
        val deadline = expiresAt?.let {
            SystemClock.elapsedRealtime() + (it.coerceAtLeast(nowMillis) - nowMillis).coerceAtMost(10_000L)
        }
        fun expired(): Boolean = deadline != null &&
            (SystemClock.elapsedRealtime() >= deadline || System.currentTimeMillis() >= requireNotNull(expiresAt))

        fun readStatus() {
            if (expired()) {
                result.failure("background_owner_cancelled")
                return
            }
            TunnelServiceClient.backgroundCredentialStatus(context,
                { configured, revision, ready, pending, capability, enabled, expiry, device, tokenExpiry ->
                    if (action == "status") result.success("null") else {
                        if (expired()) {
                            result.failure("background_owner_cancelled")
                            return@backgroundCredentialStatus
                        }
                        val desired = input.getJSONObject("capability")
                        val now = Instant.now().epochSecond
                        val desiredEnabled = desired.getBoolean("enabled")
                        val matches = capability == desired.getLong("revision") && enabled == desiredEnabled &&
                            (!enabled || (expiry == desired.getLong("expires_at_unix") && expiry > now))
                        val args = BackgroundUiProvisionArgs().apply {
                            apiVersion = TUNNEL_API_VERSION
                            ownerOperation = input.getString("owner_operation")
                            mode = NativeBackgroundProvisionPolicy.mode(configured, ready, pending,
                                device == input.getString("device_id"), tokenExpiry != null && tokenExpiry > now + 7L * 24 * 60 * 60,
                                enabled && expiry != null && expiry > now, matches, desiredEnabled)
                            expectedRevision = revision
                            deviceId = input.getString("device_id")
                            panelBase = "https://nelomai.ru"
                            accessToken = input.getString("access_token")
                            installSecret = input.getString("install_secret")
                            capabilityRevision = desired.getLong("revision")
                            capabilityEnabled = desiredEnabled
                            capabilityExpiresAt = desired.getString("expires_at")
                            dns46DotJson = desired.optJSONObject("dns46_dot")?.toString()
                        }
                        TunnelServiceClient.provisionBackground(context, args, { result.success("null") }, result::failure)
                    }
                }, result::failure, onLogoutPending = deadline?.let {
                    {
                        handler.postDelayed({ readStatus() }, 500L)
                        Unit
                    }
                })
        }
        readStatus()
    }
}
