package ru.nelomai.client

import android.app.Activity
import android.content.Intent
import android.os.Bundle
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit

/** Common-process foreground handoff; it never loads Tauri, auth, or a runtime. */
class RuntimeRestartActivity : Activity() {
    private lateinit var attempt: String
    @Volatile private var ownerReady = false
    @Volatile private var visible = false
    private val foreground = CompletableFuture<Unit>()

    override fun onCreate(state: Bundle?) {
        super.onCreate(state)
        attempt = intent.getStringExtra(RuntimeRelaunchGate.EXTRA_ATTEMPT).orEmpty()
        val retryToken = intent.getStringExtra(EXTRA_RETRY)
        if (attempt.isEmpty() && retryToken == null) {
            finishAndRemoveTask()
            return
        }
        show("Перезапуск Nelomai…")
        Thread {
            // The common owner may still be awaiting foreground, VPN Stop,
            // process exit and the old IPC peer. Do not lose its release while
            // those bounded steps are still running.
            val retry = RuntimeOwnerReloadGate.retry(retryToken)
            val claimed = if (retryToken != null) {
                retry != null && runCatching {
                    foreground.get(2, TimeUnit.SECONDS)
                    RuntimeRelaunchOrder.awaitExit {
                        runtimeExited(this, retry.pid) && RuntimeOwnerReloadGate.canRetry(retry)
                    }
                }.getOrDefault(false) && visible && !RuntimeRelaunchGate.inProgress() &&
                    RuntimeOwnerReloadGate.begin(retry)
            } else {
                RuntimeRelaunchGate.awaitRelease(
                    attempt, RuntimeRelaunchOrder.RELEASE_SECONDS, TimeUnit.SECONDS,
                    RuntimeOwnerReloadGate::beginReleased,
                )
            }
            // The old runtime may already have exited before the owner
            // reports a failed release. Keep the recovery screen available.
            if (!claimed) {
                showFailure()
                return@Thread
            }
            if (!RuntimeOwnerReloadGate.closeAndAwait {
                    stopService(Intent(this, RuntimeAuthBrokerService::class.java))
                }) {
                RuntimeOwnerReloadGate.finish()
                showFailure()
                return@Thread
            }
            if (runCatching {
                    startService(Intent(this, RuntimeAuthBrokerService::class.java))
                }.isFailure
            ) {
                RuntimeOwnerReloadGate.finish()
                showFailure()
                return@Thread
            }
            ownerReady = RuntimeOwnerReloadGate.awaitReady(5, TimeUnit.SECONDS)
            RuntimeOwnerReloadGate.finish()
            if (ownerReady) runOnUiThread { launchIfReady() } else showFailure()
        }.start()
    }

    override fun onResume() {
        super.onResume()
        visible = true
        foreground.complete(Unit)
        RuntimeRelaunchGate.foreground(attempt, true)
        launchIfReady()
    }

    override fun onPause() {
        visible = false
        RuntimeRelaunchGate.foreground(attempt, false)
        super.onPause()
    }

    override fun onDestroy() {
        RuntimeRelaunchGate.foreground(attempt, false)
        super.onDestroy()
    }

    companion object {
        const val EXTRA_RETRY = "retry_stopped_runtime"
    }

    private fun show(message: String) {
        setContentView(android.widget.TextView(this).apply {
            text = message
            setTextColor(android.graphics.Color.WHITE)
            setBackgroundColor(android.graphics.Color.BLACK)
            setPadding(32, 64, 32, 32)
        })
    }

    private fun showFailure() {
        runOnUiThread {
            if (!isFinishing && !isDestroyed) {
                show("Перезапуск остановлен. Откройте Nelomai снова.")
            }
        }
    }

    private fun launchIfReady() {
        if (!ownerReady || !visible || isFinishing || isDestroyed) return
        ownerReady = false
        startActivity(
            Intent(this, RuntimeBootstrapActivity::class.java)
                .putExtra("nelomai_update_launch_session", intent.getStringExtra("nelomai_update_launch_session"))
                .addFlags(RuntimeRestartLaunchPolicy.bootstrapFlags()),
        )
        finishAndRemoveTask()
    }
}

object RuntimeRestartLaunchPolicy {
    fun handoffFlags(): Int = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_MULTIPLE_TASK
    fun bootstrapFlags(): Int = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TASK
}

object RuntimeOwnerReloadGate {
    private data class Reload(
        val stopped: CompletableFuture<Boolean> = CompletableFuture(),
        val ready: CompletableFuture<Boolean> = CompletableFuture(),
    )
    private var reload: Reload? = null
    // A failed handoff after killing the runtime leaves the old broker
    // alive at local_stopped. Only this process can remember that boundary.
    class Retirement(val pid: Int) {
        val token: String = java.util.UUID.randomUUID().toString()
    }

    private var retirement: Retirement? = null
    private var disconnected: (() -> Boolean)? = null

    @Synchronized fun runtimeKilled(pid: Int, peerDisconnected: () -> Boolean) {
        retirement = Retirement(pid)
        disconnected = peerDisconnected
    }

    // Keep only the identity after ACK. A retry already in flight must
    // skip stopService, even when the PID has subsequently been reused.
    @Synchronized fun retry(token: String?): Retirement? = retirement?.takeIf { it.token == token }
    @Synchronized fun pendingRuntime(): Retirement? = retirement?.takeIf { disconnected != null }

    @Synchronized fun canRetry(retry: Retirement): Boolean = retirement === retry &&
        (closingHost != null || disconnected?.invoke() != false)

    @Synchronized fun beginReleased(pid: Int): Boolean {
        val retired = retirement?.takeIf { it.pid == pid } ?: return false
        return begin(retired)
    }

    @Synchronized fun begin(retry: Retirement? = null): Boolean {
        if (reload != null || (retry != null && !canRetry(retry))) return false
        reload = Reload().also {
            if (retry != null && disconnected == null) it.stopped.complete(true)
        }
        retirement = if (disconnected == null) null else retirement
        return true
    }

    private var closingHost: Long? = null

    @Synchronized fun closingOwner(): Boolean = closingHost != null

    @Synchronized fun closing(host: Long): Runnable {
        closingHost = host
        return Runnable {
            synchronized(this) {
                if (closingHost == host) {
                    closingHost = null
                    if (reload != null) retirement = null
                    disconnected = null
                    reload?.stopped?.complete(true)
                }
            }
        }
    }

    fun closeAndAwait(stop: () -> Boolean): Boolean {
        // onDestroy can already have removed the service while a native
        // lease is draining. Only its actual drop may release this wait.
        val shouldStop = synchronized(this) { closingHost == null && reload?.stopped?.isDone == false }
        if (shouldStop) runCatching { stop() }
        return awaitStopped(3, TimeUnit.SECONDS)
    }

    @Synchronized fun ownerReady(success: Boolean) {
        reload?.takeIf { it.stopped.getNow(false) }?.ready?.complete(success)
    }

    fun awaitStopped(timeout: Long, unit: TimeUnit): Boolean {
        val current = synchronized(this) { reload } ?: return false
        return runCatching { current.stopped.get(timeout, unit) }.getOrDefault(false)
    }

    fun awaitReady(timeout: Long, unit: TimeUnit): Boolean {
        val current = synchronized(this) { reload } ?: return false
        return runCatching { current.ready.get(timeout, unit) }.getOrDefault(false)
    }

    @Synchronized fun finish() {
        reload = null
    }
}
