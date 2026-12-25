package ru.nelomai.client

import android.app.ActivityManager
import android.content.Context
import android.content.Intent
import android.content.ComponentName
import android.content.ServiceConnection
import android.os.IBinder
import android.os.Message
import android.os.Messenger
import android.os.Process
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import ru.nelomai.runtime.v1.RuntimeNativeBridgeV1
import ru.nelomai.runtime.v1.RuntimeNativeResultV1
import ru.nelomai.runtime.v1.RuntimeServiceIntents
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit
import org.json.JSONObject

/** Called on the native owner's worker, never on Android's main thread. */
class RuntimeNativeCallbacks(private val context: RuntimeAuthBrokerService) {
    fun automaticLogcat(): ByteArray =
        ru.nelomai.runtime.v1.PersistentLogcat.snapshot(context.noBackupFilesDir.absolutePath)
            .toByteArray(Charsets.UTF_8)
    fun currentProvisionRoute(): Long = context.currentProvisionRoute()
    fun cleanupPush(): Boolean = ru.nelomai.push.CommonPushCleanup.cleanup(context)
    private var migrationStorage: ru.nelomai.runtime.v1.RuntimeNativeStorageV1? = null
    fun prepareNativeStorage(slot: String, version: String, legacyMigration: Boolean, migrationComplete: Boolean): Boolean {
        val namespace = when (slot) {
            "latest" -> "ru.nelomai.tunnel"
            "stable" -> "ru.nelomai.runtime.stable.tunnel"
            else -> error("runtime_slot_unavailable")
        }
        val storage = Class.forName("$namespace.LatestRuntimeStorageV1").getConstructor().newInstance() as ru.nelomai.runtime.v1.RuntimeNativeStorageV1
        storage.prepare(context, slot, version, legacyMigration, migrationComplete)
        migrationStorage = storage
        return true
    }
    fun acknowledgeNativeStorage(): Boolean {
        requireNotNull(migrationStorage).acknowledge(context)
        return true
    }
    fun validateApk(path: String, version: String, signer: String): Boolean {
        RuntimeApkValidation.validate(context, path, version, signer)
        return true
    }
    fun installApk(path: String, version: String, signer: String): Boolean =
        RuntimeApkInstaller.install(context, path, version, signer, context::updateUiForeground)
    fun confirmRuntimeSwitch(runtimePid: Int, timeoutMillis: Long): Boolean =
        RuntimeSwitchConfirmation.confirm(context, timeoutMillis) { context.runtimeSwitchUiForeground(runtimePid) }
    fun delayedRuntimeSwitchFailed(runtimePid: Int): Boolean = context.postRuntimeSwitchFailure(runtimePid)
    fun stableStopWindow(budgetMillis: Long): Boolean {
        VpnProcessDeaths.stableStopWindow(budgetMillis)
        return true
    }
    private fun bridge(): RuntimeNativeBridgeV1 {
        val selected = RuntimeSelectionStore.decode(context.currentSelection())
        val namespace = when (selected.slot) {
            "latest" -> "ru.nelomai.tunnel"
            "stable" -> "ru.nelomai.runtime.stable.tunnel"
            else -> error("runtime_slot_unavailable")
        }
        return Class.forName("$namespace.LatestRuntimeNativeBridgeV1").getConstructor().newInstance() as RuntimeNativeBridgeV1
    }
    private fun await(call: (RuntimeNativeResultV1) -> Unit): String {
        check(android.os.Looper.myLooper() != android.os.Looper.getMainLooper())
        val completed = CompletableFuture<String>()
        call(object : RuntimeNativeResultV1 {
            override fun success(value: String) { completed.complete(value) }
            override fun failure(code: String) { completed.completeExceptionally(IllegalStateException(code)) }
        })
        return completed.get(RuntimeRelaunchOrder.BRIDGE_SECONDS, TimeUnit.SECONDS)
    }
    fun prepareRevocation(cancelEpoch: Long): Boolean {
        ru.nelomai.runtime.v1.RuntimePushGate(context.filesDir).revoke(cancelEpoch)
        await { bridge().prepareRevocation(context, cancelEpoch, it) }
        return true
    }
    fun background(action: String, request: String): String {
        val prepareOnly = action == "prepare_stable_reentry"
        require(prepareOnly || action in setOf("provision", "recover", "status"))
        return try {
            ru.nelomai.runtime.v1.RuntimeNativeBackgroundReplyV1.await { result ->
                val selected = RuntimeSelectionStore.decode(context.currentSelection())
                if (prepareOnly && selected.slot != "stable") {
                    result.failure("background_owner_scope_mismatch")
                    return@await
                }
                if ((prepareOnly || action == "provision") && selected.slot == "stable") {
                    try {
                        prepareStableBackground(request, prepareOnly)
                        val current = RuntimeSelectionStore.decode(context.currentSelection())
                        check(current == selected && current.stableAuthEpoch == selected.stableAuthEpoch &&
                            current.stableAuthDeviceId == selected.stableAuthDeviceId &&
                            current.stableCancelResumeId == selected.stableCancelResumeId &&
                            RuntimeDispatchPolicy.vpnLogoutEpoch(current) == null)
                    } catch (_: Exception) {
                        ru.nelomai.runtime.v1.SupportBackgroundDiagnostics.recordFailure(action, "background_owner_scope_mismatch")
                        result.failure("background_owner_scope_mismatch")
                        return@await
                    }
                }
                if (prepareOnly) {
                    result.success("null")
                    return@await
                }
                bridge().background(context, action, request, object : RuntimeNativeResultV1 {
                    override fun success(value: String) = result.success(value)
                    override fun failure(code: String) {
                        // Diagnostic allowlist only; the actual owner result is untouched.
                        ru.nelomai.runtime.v1.SupportBackgroundDiagnostics.recordFailure(action, code)
                        result.failure(code)
                    }
                })
            }
        } catch (error: Exception) {
            android.util.Log.w("NelomaiOwner", "background.$action.exception class=${error.javaClass.simpleName}")
            throw error
        }
    }

    private fun prepareStableBackground(request: String, prepareOnly: Boolean) {
        require(request.toByteArray().size <= 65536)
        val expiresAt = JSONObject(JSONObject(request).getString("owner_operation"))
            .getLong("expires_at_unix_ms")
        val remaining = expiresAt - System.currentTimeMillis()
        require(remaining in 1..10_000)
        val done = CompletableFuture<Unit>()
        val receiver = Messenger(Handler(Looper.getMainLooper()) { reply ->
            if (reply.what == 1) done.complete(Unit)
            else done.completeExceptionally(IllegalStateException("background_owner_scope_mismatch"))
            true
        })
        // A preparation probe must not advance the started VPN service's
        // startId: stable still owns its pending Start/Stop and idle callbacks.
        val connection = object : ServiceConnection {
            override fun onServiceConnected(name: ComponentName?, binder: IBinder?) {
                try {
                    Messenger(requireNotNull(binder)).send(Message.obtain(null, if (prepareOnly) 2 else 1).apply {
                        replyTo = receiver
                        data = Bundle().apply {
                            putString(RuntimeServiceIntents.STABLE_PROVISION_REQUEST, request)
                        }
                    })
                } catch (error: Exception) { done.completeExceptionally(error) }
            }
            override fun onServiceDisconnected(name: ComponentName?) {
                done.completeExceptionally(IllegalStateException("background_owner_unavailable"))
            }
            override fun onNullBinding(name: ComponentName?) = onServiceDisconnected(name)
            override fun onBindingDied(name: ComponentName?) = onServiceDisconnected(name)
        }
        try {
            val bound = context.bindService(RuntimeServiceIntents.vpn(context)
                .setAction(RuntimeServiceIntents.PREPARE_STABLE_BACKGROUND), connection, Context.BIND_AUTO_CREATE)
            check(bound) { "background_owner_unavailable" }
            val left = expiresAt - System.currentTimeMillis()
            require(left > 0)
            done.get(left, TimeUnit.MILLISECONDS)
        } finally {
            // Android may register the connection even on false/SecurityException.
            try { context.unbindService(connection) } catch (_: IllegalArgumentException) { }
        }
    }

    fun stopVpn(force: Boolean): Boolean {
        val manager = context.getSystemService(ActivityManager::class.java)
        fun pids() = manager.runningAppProcesses.orEmpty().filter { it.uid == Process.myUid() && it.processName == context.packageName + ":vpn" }.map { it.pid }
        if (pids().isEmpty()) return true
        if (!force) await { bridge().stop(context, it) }
        context.stopService(RuntimeServiceIntents.vpn(context))
        // This callback is reached only after the coordinator's durable handoff.
        // Android may retain the process after service destruction; force-stop
        // owns the final process boundary, verified independently of IPC EOF.
        pids().forEach(Process::killProcess)
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(RuntimeRelaunchOrder.VPN_EXIT_SECONDS)
        while (System.nanoTime() < deadline) {
            if (pids().isEmpty()) return true
            Thread.sleep(25)
        }
        return false
    }

    fun relaunchRuntime(runtimePid: Int): Boolean = RuntimeRelaunchOrder.run(
        runtimePid = runtimePid,
        ownUid = Process.myUid(),
        processes = ::runtimeProcesses,
        foregroundHandoff = foreground@{
            val attempt = RuntimeRelaunchGate.begin(runtimePid) ?: return@foreground false
            val launched = runCatching {
                context.startActivity(
                    Intent(context, RuntimeRestartActivity::class.java)
                        .putExtra(RuntimeRelaunchGate.EXTRA_ATTEMPT, attempt)
                        .addFlags(RuntimeRestartLaunchPolicy.handoffFlags()),
                )
            }.isSuccess
            if (!launched) {
                RuntimeRelaunchGate.abort(runtimePid)
                return@foreground false
            }
            val foreground = RuntimeRelaunchGate.awaitForeground(runtimePid, RuntimeRelaunchOrder.FOREGROUND_SECONDS, TimeUnit.SECONDS)
            if (!foreground) RuntimeRelaunchGate.abort(runtimePid)
            foreground
        },
        stopVpn = {
            val selected = RuntimeSelectionStore.decode(context.currentSelection())
            // The Stable Stop receipt is durable. A cold read may have recreated
            // :vpn, but a second legacy Stop would reopen its stopped namespace.
            val alreadyStopped = selected.stableLocalStopConfirmed &&
                RuntimeDispatchPolicy.vpnLogoutEpoch(selected) == null
            stopVpn(force = alreadyStopped)
        },
        kill = context::retireRuntime,
        waitUntilGone = { pid -> RuntimeRelaunchOrder.awaitExit { runtimeExited(context, pid) } },
        foregroundStillVisible = { RuntimeRelaunchGate.isForeground(runtimePid) },
        finishRuntimeStop = { success ->
            if (!success) RuntimeRelaunchGate.complete(runtimePid, false)
        },
    )

    fun releaseRuntimeOwnerReload(runtimePid: Int, success: Boolean): Boolean {
        RuntimeRelaunchGate.complete(runtimePid, success)
        return true
    }

    private fun runtimeProcesses(): Map<Int, RuntimeProcessInfo> =
        context.getSystemService(ActivityManager::class.java).runningAppProcesses.orEmpty()
            .associate { it.pid to RuntimeProcessInfo(it.uid, it.processName) }
}

data class RuntimeProcessInfo(val uid: Int, val name: String)

// An unavailable ActivityManager snapshot is not proof of death.
internal fun runtimeExited(context: Context, pid: Int): Boolean {
    val processes = context.getSystemService(ActivityManager::class.java).runningAppProcesses ?: return false
    // Android can already have recreated an unadmitted :runtime from
    // Recents. ATTACH is fenced until reload and EOF is checked separately.
    return RuntimeRelaunchOrder.retired(pid, Process.myPid(), processes.map { it.pid })
}

object RuntimeRelaunchOrder {
    internal fun retired(pid: Int, owner: Int, live: List<Int>): Boolean = owner in live && pid !in live

    internal const val FOREGROUND_SECONDS = 2L
    internal const val BRIDGE_SECONDS = 10L
    internal const val VPN_EXIT_SECONDS = 2L
    internal const val RUNTIME_EXIT_SECONDS = 8L
    // host.rs waits up to two more seconds for EOF after native relaunch.
    private const val PEER_EXIT_SECONDS = 2L
    internal const val RELEASE_SECONDS = FOREGROUND_SECONDS + BRIDGE_SECONDS + VPN_EXIT_SECONDS +
        RUNTIME_EXIT_SECONDS + PEER_EXIT_SECONDS + 1L

    // ActivityManager can report death several seconds after killProcess.
    // Keep this inside the foreground handoff and still require peer EOF.
    internal fun awaitExit(
        now: () -> Long = System::nanoTime,
        sleep: (Long) -> Unit = { Thread.sleep(it) },
        gone: () -> Boolean,
    ): Boolean {
        val started = now()
        val limit = TimeUnit.SECONDS.toNanos(RUNTIME_EXIT_SECONDS)
        while (now() - started < limit) {
            if (gone()) return now() - started < limit
            sleep(25)
        }
        return false
    }

    fun run(
        runtimePid: Int,
        ownUid: Int,
        processes: () -> Map<Int, RuntimeProcessInfo>,
        foregroundHandoff: () -> Boolean,
        stopVpn: () -> Boolean,
        kill: (Int) -> Unit,
        waitUntilGone: (Int) -> Boolean,
        foregroundStillVisible: () -> Boolean,
        finishRuntimeStop: (Boolean) -> Unit,
    ): Boolean {
        fun validRuntime(): Boolean {
            val process = processes()[runtimePid] ?: return false
            return runtimePid > 0 && process.uid == ownUid && process.name.endsWith(":runtime")
        }
        if (!validRuntime() || !foregroundHandoff()) return false
        val ready = runCatching {
            if (!stopVpn() || !validRuntime() || !foregroundStillVisible()) return@runCatching false
            kill(runtimePid)
            waitUntilGone(runtimePid) && foregroundStillVisible()
        }.getOrDefault(false)
        finishRuntimeStop(ready)
        return ready
    }
}

object RuntimeRelaunchGate {
    const val EXTRA_ATTEMPT = "runtime_restart_attempt"
    private data class Handoff(
        val runtimePid: Int,
        val attempt: String = java.util.UUID.randomUUID().toString(),
        val foreground: CompletableFuture<Unit> = CompletableFuture(),
        val release: CompletableFuture<Boolean> = CompletableFuture(),
        var visible: Boolean = false,
    )
    private var handoff: Handoff? = null

    @Synchronized fun inProgress(): Boolean = handoff != null

    @Synchronized fun begin(runtimePid: Int): String? {
        if (runtimePid <= 0 || handoff != null) return null
        return Handoff(runtimePid).also { handoff = it }.attempt
    }

    // A failed handoff can leave the same runtime alive. Late callbacks from
    // its old Activity must not acknowledge or clear the next attempt.
    @Synchronized fun foreground(attempt: String, visible: Boolean) {
        val current = handoff?.takeIf { it.attempt == attempt } ?: return
        current.visible = visible
        if (visible) current.foreground.complete(Unit)
    }

    fun awaitForeground(runtimePid: Int, timeout: Long, unit: TimeUnit): Boolean {
        val current = synchronized(this) { handoff?.takeIf { it.runtimePid == runtimePid } }
            ?: return false
        return runCatching { current.foreground.get(timeout, unit) }.isSuccess &&
            synchronized(this) { handoff === current && current.visible }
    }

    @Synchronized fun isForeground(runtimePid: Int): Boolean =
        handoff?.takeIf { it.runtimePid == runtimePid }?.visible == true

    @Synchronized fun abort(runtimePid: Int) {
        val current = handoff?.takeIf { it.runtimePid == runtimePid } ?: return
        current.release.complete(false)
        handoff = null
    }

    @Synchronized fun complete(runtimePid: Int, success: Boolean) {
        handoff?.takeIf { it.runtimePid == runtimePid }?.release?.complete(success)
    }

    fun awaitRelease(
        attempt: String,
        timeout: Long,
        unit: TimeUnit,
        claim: (Int) -> Boolean = { true },
    ): Boolean {
        val current = synchronized(this) { handoff?.takeIf { it.attempt == attempt } }
            ?: return false
        val released = runCatching { current.release.get(timeout, unit) }.getOrDefault(false)
        return synchronized(this) {
            if (handoff !== current) return false
            // Claim the old owner before a launcher retry can observe an idle handoff.
            handoff = null
            released && claim(current.runtimePid)
        }
    }
}
