package ru.nelomai.client

import android.app.Service
import android.content.Intent
import android.os.Binder
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.Parcel
import android.os.ParcelFileDescriptor
import android.os.Process
import android.os.SystemClock
import android.util.Log
import android.widget.Toast

class RuntimeAuthBrokerService : Service() {
    private var host: Long = 0
    @Volatile private var provisionNetwork: StartNetworkMonitor? = null
    fun currentProvisionRoute(): Long = provisionNetwork?.currentRouteIdentity() ?: 0L
    private data class UpdateUiAdmission(val pid: Int, val incarnation: String, val probe: IBinder? = null)
    private val updateUiLock = Any()
    private var updateUiAdmission: UpdateUiAdmission? = null
    private class SwitchAttempt(val owner: UpdateUiAdmission)
    private var switchAttempt: SwitchAttempt? = null
    fun currentSelection(): String = RuntimeNativeHost.nativeSelection(host)
    fun updateUiForeground(): Boolean {
        val admitted = synchronized(updateUiLock) { updateUiAdmission } ?: return false
        return host != 0L && RuntimeNativeHost.nativeUpdateUiForeground(host) &&
            RuntimeUpdateVisibility.isForeground(admitted.probe) &&
            synchronized(updateUiLock) { updateUiAdmission === admitted }
    }
    fun runtimeSwitchUiForeground(runtimePid: Int): Boolean {
        val attempt = synchronized(updateUiLock) {
            val admitted = updateUiAdmission?.takeIf { it.pid == runtimePid } ?: return false
            SwitchAttempt(admitted).also { switchAttempt = it }
        }
        return RuntimeUpdateVisibility.isForeground(attempt.owner.probe) &&
            synchronized(updateUiLock) { updateUiAdmission === attempt.owner && switchAttempt === attempt }
    }
    fun retireRuntime(pid: Int) = synchronized(updateUiLock) {
        val owner = host
        check(owner != 0L && updateUiAdmission?.pid == pid)
        Process.killProcess(pid)
        RuntimeOwnerReloadGate.runtimeKilled(pid) { RuntimeNativeHost.nativeRuntimeDisconnected(owner) }
    }

    fun postRuntimeSwitchFailure(runtimePid: Int): Boolean {
        val attempt = synchronized(updateUiLock) {
            switchAttempt?.takeIf { it.owner.pid == runtimePid && it.owner === updateUiAdmission }
        } ?: return false
        // A retry or a replacement attachment (even with the same pid) invalidates queued messages.
        return Handler(Looper.getMainLooper()).post {
            synchronized(updateUiLock) {
                if (switchAttempt !== attempt || updateUiAdmission !== attempt.owner) return@post
                switchAttempt = null
            }
            runCatching {
                Toast.makeText(this, "Не удалось сменить версию. Повторите выбор.", Toast.LENGTH_LONG).show()
            }
        }
    }
    private val binder = object : Binder() {
        override fun onTransact(code: Int, data: Parcel, reply: Parcel?, flags: Int): Boolean {
            if (code == INTERFACE_TRANSACTION) { reply?.writeString(DESCRIPTOR); return true }
            if (Binder.getCallingUid() != Process.myUid() || data.dataSize() > 65536 || reply == null) {
                throw SecurityException("runtime_binder_rejected")
            }
            data.enforceInterface(DESCRIPTOR)
            if (code == RuntimeOwnerProtocol.WATCH_VPN_PROCESS) {
                val token = requireNotNull(data.readStrongBinder())
                require(data.dataAvail() == 0)
                val context = applicationContext
                val pid = Binder.getCallingPid()
                VpnProcessDeaths.observe(token) { ru.nelomai.tunnel.signalWatchedVpnProcessDeath(context, pid) }
                reply.writeNoException()
                return true
            }
            check(host != 0L) { "runtime_owner_unavailable" }
            return when (code) {
                SELECTION -> {
                    require(data.dataAvail() == 0)
                    val selection = RuntimeNativeHost.nativeSelection(host)
                    reply.writeNoException(); reply.writeString(selection)
                    true
                }
                ATTACH -> synchronized(updateUiLock) {
                    check(RuntimeOwnerReloadGate.pendingRuntime() == null) { RESTART_PENDING }
                    val request = requireNotNull(data.readString())
                    require(data.dataAvail() == 0)
                    val active = RuntimeSelectionStore.decode(RuntimeNativeHost.nativeSelection(host))
                    require(RuntimeDispatchPolicy.admit(active, RuntimeSelectionStore.decode(request), Binder.getCallingUid(), Process.myUid()))
                    val pair = ParcelFileDescriptor.createSocketPair()
                    try {
                        val started = SystemClock.elapsedRealtime()
                        val bootstrap = RuntimeNativeHost.nativeAttach(host, pair[0].detachFd(), Binder.getCallingPid(), Binder.getCallingUid(), request)
                        updateUiAdmission = UpdateUiAdmission(Binder.getCallingPid(), active.incarnation)
                        Log.i("NelomaiStartup", "owner.attach duration_ms=${SystemClock.elapsedRealtime() - started}")
                        reply.writeNoException(); reply.writeString(bootstrap)
                        reply.writeParcelable(pair[1], 0)
                        reply.writeInt(2) // updater capability; legacy Binder readers ignore the tail
                    } finally { pair.forEach { it.close() } }
                    true
                }
                RuntimeOwnerProtocol.UPDATE_VISIBILITY -> synchronized(updateUiLock) {
                    val incarnation = data.readString()
                    val probe = requireNotNull(data.readStrongBinder())
                    require(data.dataAvail() == 0)
                    val admitted = requireNotNull(updateUiAdmission)
                    require(admitted.pid == Binder.getCallingPid() && admitted.incarnation == incarnation && admitted.probe == null)
                    updateUiAdmission = admitted.copy(probe = probe)
                    reply.writeNoException()
                    true
                }
                else -> super.onTransact(code, data, reply, flags)
            }
        }
    }

    override fun onCreate() {
        super.onCreate()
        // The tile can bind while the previous native owner is draining.
        // Never install a second owner or publish a dead Binder.
        if (RuntimeOwnerReloadGate.closingOwner()) return
        host = runCatching {
            var started = SystemClock.elapsedRealtime()
            val resources = RuntimeContainerAssets.prepare(this)
            Log.i("NelomaiStartup", "owner.assets duration_ms=${SystemClock.elapsedRealtime() - started}")
            started = SystemClock.elapsedRealtime()
            RuntimeNativeHost.nativeOpen(applicationContext, filesDir.absolutePath, resources.absolutePath, RuntimeNativeCallbacks(this)).also {
                Log.i("NelomaiStartup", "owner.open duration_ms=${SystemClock.elapsedRealtime() - started} ready=${it != 0L}")
            }
        }.getOrDefault(0L)
        if (host != 0L) {
            provisionNetwork = StartNetworkMonitor(this, trackRoute = true) {}.also { it.start() }
        }
        RuntimeOwnerReloadGate.ownerReady(host != 0L)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (host != 0L) {
            // A tile may have reopened the broker after the late ACK.
            RuntimeOwnerReloadGate.ownerReady(true)
            return START_STICKY
        }
        // A failed native open must not leave a sticky, unusable broker
        // behind. A later explicit launch needs a fresh onCreate.
        stopSelf(startId)
        return START_NOT_STICKY
    }

    override fun onBind(intent: Intent?): IBinder? =
        if (host != 0L && intent != null && intent.component?.packageName == packageName &&
            intent.component?.className == javaClass.name && intent.action == null) binder else null

    override fun onDestroy() {
        provisionNetwork?.stop()
        provisionNetwork = null
        synchronized(updateUiLock) { updateUiAdmission = null }
        RuntimeSwitchConfirmation.cancelPending()
        val closing = host
        host = 0
        if (closing != 0L) {
            val ack = RuntimeOwnerReloadGate.closing(closing)
            if (RuntimeNativeHost.nativeClose(closing, ack)) ack.run()
        }
        super.onDestroy()
    }

    companion object {
        const val RESTART_PENDING = "runtime_restart_pending"
        const val DESCRIPTOR = RuntimeOwnerProtocol.DESCRIPTOR
        const val SELECTION = RuntimeOwnerProtocol.SELECTION
        const val ATTACH = RuntimeOwnerProtocol.ATTACH
    }
}

// A service binding may go away with its client. Keep the death recipient for the process lifetime.
internal object VpnProcessDeaths {
    private val watched = mutableMapOf<IBinder, IBinder.DeathRecipient>()
    private var stopStarted = 0L
    private var stopDeadline = 0L

    // V1 starts its clock before the signed child dispatches CLIENT_STOP.
    // Send only a timeout hint, never a request to stop or a Stop receipt.
    @Synchronized
    fun stableStopWindow(budgetMillis: Long) {
        stopStarted = SystemClock.uptimeMillis()
        stopDeadline = if (budgetMillis > 0) stopStarted + budgetMillis else 0L
        watched.keys.toList().forEach { StableStopToken.notifyWindow(it, stopStarted, stopDeadline) }
    }


    @Synchronized
    fun observe(token: IBinder, onDeath: () -> Unit) {
        if (token in watched) return
        val recipient = IBinder.DeathRecipient {
            if (synchronized(this) { watched.remove(token) } != null) onDeath()
        }
        watched[token] = recipient
        try {
            token.linkToDeath(recipient, 0)
            // A cold :vpn registers before its first selection read.
            if (SystemClock.uptimeMillis() < stopDeadline) {
                StableStopToken.notifyWindow(token, stopStarted, stopDeadline)
            }
        } catch (_: android.os.RemoteException) {
            recipient.binderDied()
        }
    }
}
