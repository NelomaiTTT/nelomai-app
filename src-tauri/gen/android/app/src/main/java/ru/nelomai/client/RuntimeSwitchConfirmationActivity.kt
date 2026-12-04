package ru.nelomai.client

import android.app.Activity
import android.app.AlertDialog
import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.os.SystemClock
import java.lang.ref.WeakReference
import java.util.UUID
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

/** A request belongs to one admitted private call, never to the runtime's WebView. */
internal object RuntimeSwitchConfirmation {
    const val NONCE = "runtime_switch_confirmation"

    class Request(val expiresAt: Long) {
        val nonce: String = UUID.randomUUID().toString()
        val result = CompletableFuture<Boolean>()
        fun remaining(): Long = (expiresAt - SystemClock.elapsedRealtime()).coerceAtLeast(0)
    }

    private val pending = AtomicReference<Request?>()

    fun request(nonce: String?): Request? = pending.get()?.takeIf {
        it.nonce == nonce && !it.result.isDone && it.remaining() > 0
    }

    fun cancelPending() { pending.getAndSet(null)?.result?.complete(false) }

    fun confirm(context: Context, timeoutMillis: Long, foreground: () -> Boolean): Boolean {
        if (timeoutMillis <= 0) return false
        val current = Request(SystemClock.elapsedRealtime() + timeoutMillis)
        val previous = pending.get()
        // A timed-out Binder call can still be blocked on its worker. Its
        // expired token cannot take the slot from a new confirmation.
        if (previous != null && previous.remaining() > 0) return false
        if (!pending.compareAndSet(previous, current)) return false
        previous?.result?.complete(false)
        return try {
            // The foreground probe is synchronous Binder IPC. Keep it on the
            // JNI worker and verify the deadline again when the probe returns.
            if (!foreground() || request(current.nonce) !== current) return false
            context.startActivity(Intent(context, RuntimeSwitchConfirmationActivity::class.java)
                .putExtra(NONCE, current.nonce).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
            current.result.get(current.remaining(), TimeUnit.MILLISECONDS)
        } catch (_: Exception) {
            false
        } finally {
            pending.compareAndSet(current, null)
            current.result.complete(false)
        }
    }
}

class RuntimeSwitchConfirmationActivity : Activity() {
    private var request: RuntimeSwitchConfirmation.Request? = null
    private var dialog: AlertDialog? = null
    private var resumed = false

    override fun onCreate(state: Bundle?) {
        super.onCreate(state)
        val current = RuntimeSwitchConfirmation.request(intent.getStringExtra(RuntimeSwitchConfirmation.NONCE))
        if (current == null) {
            finish()
            return
        }
        request = current
        dialog = AlertDialog.Builder(this, android.R.style.Theme_Material_Dialog_Alert)
            .setTitle("Смена версии runtime")
            .setMessage("При смене runtime VPN и Kill Switch будут отключены, и трафик сможет идти напрямую. В выбранной версии защита может быть недоступна. Системная блокировка Android, если включена, сохранится.")
            .setNegativeButton("Отмена") { _, _ -> current.result.complete(false) }
            .setPositiveButton("Продолжить") { _, _ ->
                val active = RuntimeSwitchConfirmation.request(current.nonce) === current
                current.result.complete(active && resumed && dialog?.isShowing == true)
            }
            .setOnCancelListener { current.result.complete(false) }
            .show()
        val activity = WeakReference(this)
        current.result.whenComplete { _, _ ->
            activity.get()?.let { host -> host.runOnUiThread {
                if (!host.isDestroyed && !host.isFinishing) host.finish()
            } }
        }
    }

    override fun onResume() {
        super.onResume()
        resumed = true
    }

    override fun onPause() {
        resumed = false
        request?.result?.complete(false)
        super.onPause()
    }

    override fun onDestroy() {
        request?.result?.complete(false)
        dialog?.dismiss()
        dialog = null
        super.onDestroy()
    }
}
