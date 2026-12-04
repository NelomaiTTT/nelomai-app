package ru.nelomai.tunnel

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import androidx.core.content.ContextCompat
import java.util.concurrent.atomic.AtomicBoolean

internal data class QuickStateAcknowledgeResult(
    val saved: Boolean,
    val pendingRevision: Long,
)

internal object QuickDesiredActiveProjection {
    fun read(store: AndroidRecoveryStore): RecoveryStoreResult<AndroidConnectionIntent> =
        when (val result = store.read()) {
            is RecoveryStoreResult.Success -> RecoveryStoreResult.Success(result.value.intent)
            is RecoveryStoreResult.Failure -> result
        }

    fun update(
        store: AndroidRecoveryStore,
        desiredActive: Boolean,
        ownerCurrent: () -> Boolean = { true },
        expectedGeneration: Long? = null,
        expectedQuickStart: AndroidPendingQuickStart? = null,
        newUiStart: Boolean = false,
    ): RecoveryStoreResult<AndroidConnectionIntent> {
        val generation = expectedGeneration ?: when (val current = read(store)) {
            is RecoveryStoreResult.Failure -> return current
            is RecoveryStoreResult.Success -> current.value.generation
        }
        return when (val result = store.setDesiredActive(
            generation,
            desiredActive,
            expectedQuickStart = expectedQuickStart,
            ownerCurrent = ownerCurrent,
            newUiStart = newUiStart,
        )) {
            is RecoveryStoreResult.Success -> RecoveryStoreResult.Success(result.value.intent)
            is RecoveryStoreResult.Failure -> result
        }
    }
}

internal fun quickDesiredActiveSnapshot(
    result: RecoveryStoreResult<AndroidRecoveryEnvelope>,
    includePendingStart: Boolean = false,
): RecoveryStoreResult<Boolean> = when (result) {
    is RecoveryStoreResult.Success -> RecoveryStoreResult.Success(
        result.value.intent.desiredActive || (includePendingStart && result.value.pendingQuickStart != null),
    )
    is RecoveryStoreResult.Failure -> result
}

object QuickTunnelController {
    internal const val ACTION_STATE_CHANGED = "ru.nelomai.tunnel.STATE_CHANGED"
    internal const val EXTRA_STATE_CHANGE_REVISION = "state_change_revision"
    private const val STATE_PREFERENCES = "nelomai-quick-tunnel-state"
    private const val STATE_CHANGED = "changed"
    private const val STATE_CHANGE_REVISION = "change-revision"
    private const val STATE_VALUE = "state"
    private const val REJECTED_TILE_TAP = "rejected-tile-tap"
    private const val STATE_UPDATED_AT_MILLIS = "state-updated-at-millis"
    private const val DESIRED_ACTIVE = "desired-active"
    private const val RECOVERY_PROJECTION_MIGRATED = "recovery-projection-migrated"
    internal const val TRANSITION_TIMEOUT_MILLIS = 120_000L

    @JvmStatic
    fun state(context: Context): String {
        val runtimeState = TunnelRuntime.state()
        if (runtimeState != SessionState.STOPPED) {
            return runtimeState.wireName
        }
        val preferences = preferences(context)
        val persistedState = SessionState.values().firstOrNull {
            it.wireName == preferences.getString(STATE_VALUE, SessionState.STOPPED.wireName)
        } ?: SessionState.STOPPED
        val updatedAt = preferences.getLong(STATE_UPDATED_AT_MILLIS, 0)
        val stoppedByAndroid = isPausedByAndroid(context, persistedState, updatedAt)
        val resolvedState = resolveState(
            runtimeState,
            persistedState,
            updatedAt,
            System.currentTimeMillis(),
            stoppedByAndroid,
        )
        // A system Stop pauses the tile projection. Keep the saved state and
        // resume plan until an explicit Start publishes a fresh state.
        if (resolvedState != persistedState && !stoppedByAndroid) {
            updateState(context, resolvedState)
        }
        return resolvedState.wireName
    }

    internal fun isPausedByAndroid(context: Context): Boolean =
        stateInterruptedByAndroid(context) != null

    internal fun stateInterruptedByAndroid(context: Context): SessionState? {
        val preferences = preferences(context)
        val storedState = SessionState.values().firstOrNull {
            it.wireName == preferences.getString(STATE_VALUE, null)
        } ?: SessionState.STOPPED
        val updatedAt = preferences.getLong(STATE_UPDATED_AT_MILLIS, 0)
        return storedState.takeIf { isPausedByAndroid(context, it, updatedAt) }
    }

    private fun isPausedByAndroid(context: Context, state: SessionState, updatedAt: Long): Boolean {
        if (TunnelRuntime.state() != SessionState.STOPPED) return false
        val lastStop = VpnTaskRemovalLiveness.lastSystemStopMillis(context) ?: return false
        val envelope = when (val record = AndroidRecoveryStores.open(context).read()) {
            is RecoveryStoreResult.Success -> record.value
            is RecoveryStoreResult.Failure -> throw TunnelOperationException(record.code)
        }
        return interruptedAt(state, updatedAt, envelope, lastStop)
    }

    internal fun isPausedByAndroid(context: Context, envelope: AndroidRecoveryEnvelope, lastStop: Long): Boolean {
        if (TunnelRuntime.state() != SessionState.STOPPED) return false
        val prefs = preferences(context)
        val state = SessionState.values().firstOrNull { it.wireName == prefs.getString(STATE_VALUE, null) } ?: SessionState.STOPPED
        return interruptedAt(state, prefs.getLong(STATE_UPDATED_AT_MILLIS, 0), envelope, lastStop)
    }

    internal fun armedSince(context: Context, envelope: AndroidRecoveryEnvelope): Long =
        envelope.armedAtMillis ?: preferences(context).getLong(STATE_UPDATED_AT_MILLIS, 0L)

    private fun interruptedAt(state: SessionState, updatedAt: Long, envelope: AndroidRecoveryEnvelope, lastStop: Long): Boolean {
        if (envelope.intent.desiredActive) {
            // Older records have only the projected timestamp. If both timestamps
            // are missing, an explicit Android Stop takes precedence over restoration.
            return lastStop >= (envelope.armedAtMillis ?: updatedAt)
        }
        return state != SessionState.STOPPED && updatedAt > 0 && lastStop >= updatedAt
    }

    @JvmStatic
    fun requestToggle(context: Context): Boolean {
        return try {
            NelomaiVpnService.requestToggle(context.applicationContext)
            true
        } catch (error: Throwable) {
            TunnelLog.warning("quick_toggle.dispatch_failed", "service_start_failed", error)
            false
        }
    }

    @Synchronized
    internal fun updateState(
        context: Context,
        state: SessionState,
        desiredActive: Boolean? = null,
        changed: Boolean = false,
        ownerCurrent: () -> Boolean = { true },
        expectedGeneration: Long? = null,
        expectedQuickStart: AndroidPendingQuickStart? = null,
        newUiStart: Boolean = false,
        onDesiredActiveSaved: (Long) -> Unit = {},
    ): Boolean {
        val preferences = preferences(context)
        if (desiredActive != null) {
            if (!sealRecoveryProjectionMigration(preferences)) return false
            val recoveryResult = QuickDesiredActiveProjection.update(
                AndroidRecoveryStores.open(context),
                desiredActive,
                ownerCurrent,
                expectedGeneration,
                expectedQuickStart = expectedQuickStart,
                newUiStart = newUiStart,
            )
            when (recoveryResult) {
                is RecoveryStoreResult.Failure -> {
                    TunnelLog.warning("quick_state.recovery_save_failed", recoveryResult.code)
                    return false
                }
                is RecoveryStoreResult.Success -> onDesiredActiveSaved(recoveryResult.value.generation)
            }
        } else if (expectedGeneration != null && generation(context) != expectedGeneration) {
            return false
        }
        val changedRevision = if (changed) {
            val storedRevision = preferences.getLong(STATE_CHANGE_REVISION, 0L)
            val currentRevision = if (preferences.getBoolean(STATE_CHANGED, false)) {
                storedRevision.coerceAtLeast(1L)
            } else {
                storedRevision
            }
            if (currentRevision == Long.MAX_VALUE) Long.MAX_VALUE else currentRevision + 1L
        } else {
            0L
        }
        val saved = preferences.edit().apply {
            putString(STATE_VALUE, state.wireName)
            putLong(STATE_UPDATED_AT_MILLIS, System.currentTimeMillis())
            desiredActive?.let {
                remove(DESIRED_ACTIVE)
                putBoolean(RECOVERY_PROJECTION_MIGRATED, true)
            }
            if (changed) {
                putBoolean(STATE_CHANGED, true)
                putLong(STATE_CHANGE_REVISION, changedRevision)
            }
        }.commit()
        if (!saved) {
            TunnelLog.warning("quick_state.save_failed", "shared_preferences_commit_failed")
        } else if (changed) {
            runCatching {
                context.sendBroadcast(
                    Intent(ACTION_STATE_CHANGED)
                        .setPackage(context.packageName)
                        .putExtra(EXTRA_STATE_CHANGE_REVISION, changedRevision),
                )
            }.onFailure { error ->
                TunnelLog.warning("quick_state.broadcast_failed", "broadcast_failed", error)
            }
        }
        if (saved) {
            // All writers (including client stop and stale completions) must wake
            // SystemUI after persistence. The UI-change flag is not tile delivery.
            runCatching { TunnelPlugin.refreshQuickTile(context) }.onFailure { error ->
                TunnelLog.warning("quick_state.tile_refresh_failed", error = error)
            }
        }
        // The encrypted intent is authoritative. Once it matches the requested value,
        // a best-effort display-state failure must not turn an accepted action into a
        // reported rejection that the service could later restore unexpectedly.
        return saved || desiredActive != null
    }

    internal fun desiredActive(context: Context): Boolean =
        desiredActiveSnapshot(context) ?: false

    internal fun readRecovery(context: Context): RecoveryStoreResult<AndroidRecoveryEnvelope> =
        if (migrateLegacyDesiredActive(context)) AndroidRecoveryStores.open(context).read()
        else RecoveryStoreResult.Failure("quick_state_migration_failed")

    internal fun desiredActiveSnapshot(context: Context, includePendingStart: Boolean = false): Boolean? {
        return when (val result = quickDesiredActiveSnapshot(readRecovery(context), includePendingStart)) {
            is RecoveryStoreResult.Success -> result.value
            is RecoveryStoreResult.Failure -> {
                TunnelLog.warning("quick_state.recovery_read_failed", result.code)
                null
            }
        }
    }

    internal fun generation(context: Context): Long? {
        if (!migrateLegacyDesiredActive(context)) return null
        return when (
            val result = QuickDesiredActiveProjection.read(AndroidRecoveryStores.open(context))
        ) {
            is RecoveryStoreResult.Success -> result.value.generation
            is RecoveryStoreResult.Failure -> null
        }
    }

    @JvmStatic
    fun takeStateChange(context: Context): Boolean = takeStateChangeRevision(context) > 0L

    fun takeStateChangeRevision(context: Context): Long {
        val preferences = preferences(context)
        return if (preferences.getBoolean(STATE_CHANGED, false)) {
            preferences.getLong(STATE_CHANGE_REVISION, 0L).coerceAtLeast(1L)
        } else {
            0L
        }
    }

    @Synchronized
    internal fun acknowledgeStateChange(
        context: Context,
        acknowledgedRevision: Long,
    ): QuickStateAcknowledgeResult {
        val preferences = preferences(context)
        if (!preferences.getBoolean(STATE_CHANGED, false)) {
            return QuickStateAcknowledgeResult(saved = true, pendingRevision = 0L)
        }
        val currentRevision = preferences.getLong(STATE_CHANGE_REVISION, 0L).coerceAtLeast(1L)
        if (acknowledgedRevision != currentRevision) {
            return QuickStateAcknowledgeResult(
                saved = true,
                pendingRevision = currentRevision,
            )
        }
        val saved = preferences.edit().remove(STATE_CHANGED).commit()
        if (!saved) {
            TunnelLog.warning("quick_state.change_clear_failed", "shared_preferences_commit_failed")
        }
        return QuickStateAcknowledgeResult(
            saved = saved,
            pendingRevision = if (saved) 0L else currentRevision,
        )
    }

    @JvmStatic
    @Synchronized
    fun clearStateChange(context: Context): Boolean {
        val preferences = preferences(context)
        val recoveryResult = QuickDesiredActiveProjection.update(
            AndroidRecoveryStores.open(context),
            desiredActive = false,
        )
        if (recoveryResult is RecoveryStoreResult.Failure) {
            TunnelLog.warning("quick_state.recovery_clear_failed", recoveryResult.code)
            return false
        }
        val revision = preferences.getLong(STATE_CHANGE_REVISION, 0L)
        val saved = preferences.edit().clear().apply {
            if (revision > 0L) putLong(STATE_CHANGE_REVISION, revision)
        }.commit()
        if (!saved) {
            TunnelLog.warning("quick_state.clear_failed", "shared_preferences_commit_failed")
        }
        return saved
    }

    internal fun resolveState(
        runtimeState: SessionState,
        persistedState: SessionState,
        updatedAtMillis: Long,
        nowMillis: Long,
        stoppedByAndroid: Boolean = false,
    ): SessionState {
        if (runtimeState != SessionState.STOPPED) return runtimeState
        if (stoppedByAndroid) return SessionState.STOPPED
        if (persistedState !in setOf(SessionState.STARTING, SessionState.STOPPING)) {
            return persistedState
        }
        val transitionAge = nowMillis - updatedAtMillis
        return if (
            updatedAtMillis <= 0 ||
            transitionAge < 0 ||
            transitionAge >= TRANSITION_TIMEOUT_MILLIS
        ) {
            SessionState.STOPPED
        } else {
            persistedState
        }
    }

    // The normal disposition is removal from the encrypted journal. If that
    // write fails, retain the exact rejected tap across a service/process restart.
    internal fun rememberRejectedTap(context: Context, request: AndroidPendingQuickStart): Boolean =
        preferences(context).edit().putString(REJECTED_TILE_TAP, "${request.requestedAtMillis}:${request.runtime}").commit()

    internal fun wasRejectedTap(context: Context, request: AndroidPendingQuickStart): Boolean =
        preferences(context).getString(REJECTED_TILE_TAP, null) == "${request.requestedAtMillis}:${request.runtime}"

    private fun preferences(context: Context) =
        context.applicationContext.getSharedPreferences(AndroidRuntimeNamespace.record(STATE_PREFERENCES), Context.MODE_PRIVATE)

    @Synchronized
    private fun migrateLegacyDesiredActive(context: Context): Boolean {
        val preferences = preferences(context)
        if (preferences.getBoolean(RECOVERY_PROJECTION_MIGRATED, false)) return true
        val legacyDesiredActive = preferences.getBoolean(DESIRED_ACTIVE, false)
        if (!sealRecoveryProjectionMigration(preferences)) return false
        if (legacyDesiredActive) {
            val result = migrateLegacyQuickDesiredActive(
                AndroidRecoveryStores.open(context),
                legacyDesiredActive,
            )
            if (result is RecoveryStoreResult.Failure) {
                TunnelLog.warning("quick_state.recovery_migration_failed", result.code)
                return false
            }
        }
        if (!preferences.edit().remove(DESIRED_ACTIVE).commit()) {
            TunnelLog.warning("quick_state.legacy_cleanup_failed")
        }
        return true
    }

    private fun sealRecoveryProjectionMigration(
        preferences: android.content.SharedPreferences,
    ): Boolean {
        if (preferences.getBoolean(RECOVERY_PROJECTION_MIGRATED, false)) return true
        val saved = preferences.edit()
            .putBoolean(RECOVERY_PROJECTION_MIGRATED, true)
            .commit()
        if (!saved) {
            TunnelLog.warning("quick_state.recovery_migration_marker_failed")
        }
        return saved
    }
}

internal fun migrateLegacyQuickDesiredActive(
    store: AndroidRecoveryStore,
    legacyDesiredActive: Boolean,
): RecoveryStoreResult<AndroidConnectionIntent> = if (legacyDesiredActive) {
    QuickDesiredActiveProjection.update(store, desiredActive = false)
} else {
    QuickDesiredActiveProjection.read(store)
}

internal class QuickStateChangeGate(initialRevision: Long = 0L) {
    private val observedRevision = java.util.concurrent.atomic.AtomicLong(initialRevision)
    private val acknowledgedRevision = java.util.concurrent.atomic.AtomicLong(0)

    fun observe(revision: Long) {
        if (revision <= 0L) return
        observedRevision.updateAndGet { current -> maxOf(current, revision) }
    }

    fun seedPersisted(revision: Long) {
        observe(revision)
    }

    fun current(): Boolean = observedRevision.get() > acknowledgedRevision.get()

    fun snapshot(): Long = observedRevision.get()

    fun acknowledgeThrough(revision: Long) {
        val observed = observedRevision.get()
        val bounded = revision.coerceIn(0L, observed)
        acknowledgedRevision.updateAndGet { current -> maxOf(current, bounded) }
    }

    fun clearPending() {
        acknowledgedRevision.set(observedRevision.get())
    }
}

internal object QuickStateChangeNotifications {
    val gate = QuickStateChangeGate()
    private val registered = AtomicBoolean(false)
    private val receiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            if (intent?.action == QuickTunnelController.ACTION_STATE_CHANGED) {
                gate.observe(
                    intent.getLongExtra(
                        QuickTunnelController.EXTRA_STATE_CHANGE_REVISION,
                        0L,
                    ),
                )
            }
        }
    }

    fun initialize(context: Context) {
        val applicationContext = context.applicationContext
        if (registered.compareAndSet(false, true)) {
            try {
                ContextCompat.registerReceiver(
                    applicationContext,
                    receiver,
                    IntentFilter(QuickTunnelController.ACTION_STATE_CHANGED),
                    ContextCompat.RECEIVER_NOT_EXPORTED,
                )
            } catch (error: Throwable) {
                registered.set(false)
                TunnelLog.warning(
                    "quick_state.receiver_registration_failed",
                    "receiver_registration_failed",
                    error,
                )
            }
        }
        gate.seedPersisted(
            QuickTunnelController.takeStateChangeRevision(applicationContext),
        )
    }
}
