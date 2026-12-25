package ru.nelomai.client

import android.app.Activity
import android.content.Intent
import android.os.Bundle
import ru.nelomai.runtime.v1.RuntimeActivityRecovery
import ru.nelomai.runtime.v1.SupportDiagnosticsEntry

/** Launcher only: no Tauri, keyring or versioned engine is loaded here. */
class MainActivity : Activity() {
    private var selection: RuntimeSelectionStore? = null
    private var launchStarted = false
    private var updateLaunchSession: String? = null
    override fun onCreate(state: Bundle?) {
        super.onCreate(state)
        if (routeDiagnostics(intent)) return
        updateLaunchSession = if (state != null) state.getString("nelomai_update_launch_session")
            else if (intent.action == Intent.ACTION_MAIN || intent.action == "android.service.quicksettings.action.QS_TILE_PREFERENCES")
                java.util.UUID.randomUUID().toString() else null
        selection = RuntimeSelectionStore(this)
        setContentView(android.widget.TextView(this).apply {
            text = "Запуск Nelomai…"
            setPadding(32, 64, 32, 32)
        })
    }
    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        // onCreate can still run at background importance on a cold start.
        if (!hasFocus || launchStarted || isFinishing || isDestroyed) return
        launchStarted = true
        var stage = SupportStartupStage.LAUNCHER_OWNER_START
        runCatching {
            // Never reopen the retired slot against a broker still waiting
            // for the previous handoff. A fresh process has no such marker.
            RuntimeOwnerReloadGate.pendingRuntime()?.let { retired ->
                startActivity(Intent(this, RuntimeRestartActivity::class.java)
                    .putExtra(RuntimeRestartActivity.EXTRA_RETRY, retired.token)
                    .putExtra("nelomai_update_launch_session", updateLaunchSession)
                    .addFlags(RuntimeRestartLaunchPolicy.handoffFlags()))
                finish()
                return
            }
            startService(Intent(this, RuntimeAuthBrokerService::class.java))
            stage = SupportStartupStage.LAUNCHER_OWNER_READ
            selection?.read { result ->
                if (isFinishing || isDestroyed) return@read
                result.onSuccess {
                    startActivity(Intent(this, RuntimeBootstrapActivity::class.java)
                        .putExtra("nelomai_update_launch_session", updateLaunchSession))
                    finish()
                }
                    .onFailure { SupportDiagnosticsStartup.showFailure(this, SupportStartupStage.LAUNCHER_OWNER_READ, it) }
            }
        }.onFailure { SupportDiagnosticsStartup.showFailure(this, stage, it) }
    }
    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        routeDiagnostics(intent)
    }
    private fun routeDiagnostics(intent: Intent): Boolean {
        if (!SupportDiagnosticsEntry.isShortcut(intent)) return false
        launchStarted = true
        SupportDiagnosticsEntry.open(this)
        finish()
        return true
    }
    override fun onDestroy() { selection?.close(); super.onDestroy() }
    override fun onSaveInstanceState(state: Bundle) {
        state.putString("nelomai_update_launch_session", updateLaunchSession)
        super.onSaveInstanceState(state)
    }
}

/** Runs in :runtime so Binder records the actual admitted child PID. */
class RuntimeBootstrapActivity : Activity() {
    private lateinit var selection: RuntimeSelectionStore
    private var failureStage: SupportStartupStage? = null
    private var resumed = false
    private var recoveryReadPending = false
    private val ownerRecovery get() = intent.getBooleanExtra(RuntimeActivityRecovery.OWNER_RECOVERY, false)
    private val recoveryForeground get() = resumed && hasWindowFocus()

    override fun onCreate(state: Bundle?) {
        super.onCreate(state)
        selection = RuntimeSelectionStore(this)
        state?.getString("nelomai.bootstrap.failure_stage")?.let { saved ->
            val stage = runCatching { SupportStartupStage.valueOf(saved) }
                .getOrDefault(SupportStartupStage.BOOTSTRAP_ACTIVITY_PREPARE)
            showFailure(stage, IllegalStateException("bootstrap_failure_restored"))
            return
        }
        if (ownerRecovery) recoveryReadPending = true else readOwner()
    }

    override fun onResume() {
        super.onResume()
        resumed = true
        readRecoveryWhenFocused()
    }

    override fun onPause() {
        resumed = false
        super.onPause()
    }

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        if (hasFocus) readRecoveryWhenFocused()
    }

    private fun readRecoveryWhenFocused() {
        if (!recoveryReadPending || !recoveryForeground || isFinishing || isDestroyed) return
        recoveryReadPending = false
        readOwner()
    }

    private fun returnToLauncher() {
        // Only propagate the fact of an undelivered explicit launch. The
        // exported launcher always creates its own ID and trusts no extras.
        val next = Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        if (intent.getStringExtra("nelomai_update_launch_session") != null) {
            next.action = Intent.ACTION_MAIN
        }
        startActivity(next)
    }

    private fun readOwner() {
        selection.read { result ->
            if (isFinishing || isDestroyed) return@read
            if (ownerRecovery && !recoveryForeground) {
                // Read again on return: the broker may have changed while we were away.
                recoveryReadPending = true
                return@read
            }
            if (result.isFailure) {
                showFailure(SupportStartupStage.BOOTSTRAP_OWNER_READ, requireNotNull(result.exceptionOrNull()))
                return@read
            }
            result.onSuccess { selected ->
                var stage = SupportStartupStage.BOOTSTRAP_PROCESS_CLAIM
                runCatching {
                    if (RuntimeProcessSelection.needsExit(selected)) {
                        check(!intent.getBooleanExtra(RuntimeActivityRecovery.MANUAL_RETRY, false)) {
                            "runtime_recovery_process_conflict"
                        }
                        returnToLauncher()
                        android.util.Log.i("NelomaiExit", "runtime.relaunch")
                        android.os.Process.killProcess(android.os.Process.myPid())
                        return@runCatching
                    }
                    if (RuntimeProcessSelection.hasAdmission(selected)) {
                        stage = SupportStartupStage.BOOTSTRAP_ACTIVITY_START
                        startActivity(Intent().setClassName(packageName, RuntimeAdapters.activity(selected)))
                        return@runCatching
                    }
                    stage = SupportStartupStage.BOOTSTRAP_OWNER_ATTACH
                    val (fd, bootstrap) = selection.attach(selected)
                    fd.use {
                        // A rejected Binder attach has loaded no runtime.
                        // Leave that process free to claim the next owner.
                        stage = SupportStartupStage.BOOTSTRAP_PROCESS_CLAIM
                        RuntimeProcessSelection.claim(selected)
                        val launch = Intent().setClassName(packageName, RuntimeAdapters.activity(selected))
                            .putExtra("runtime_endpoint_v1", fd).putExtra("runtime_bootstrap_v1", bootstrap)
                            .putExtra("runtime_selection_v1", RuntimeSelectionStore.encode(selected))
                            .putExtra("nelomai_update_protocol", selection.updateProtocol)
                            .putExtra("nelomai_update_launch_session", intent.getStringExtra("nelomai_update_launch_session"))
                        stage = SupportStartupStage.BOOTSTRAP_ACTIVITY_PREPARE
                        RuntimeAdapters.prepareActivity(selected, launch)
                        stage = SupportStartupStage.BOOTSTRAP_ACTIVITY_START
                        startActivity(launch)
                    }
                }.onFailure {
                    // Recents can restore an Activity into a new, unadmitted
                    // process during a failed switch. Release its binding so
                    // the common launcher can finish closing the old owner.
                    if (stage == SupportStartupStage.BOOTSTRAP_OWNER_ATTACH &&
                        it is IllegalStateException && it.message == RuntimeAuthBrokerService.RESTART_PENDING
                    ) {
                        selection.close()
                        returnToLauncher()
                        finish()
                        return@read
                    }
                    showFailure(stage, it)
                    return@read
                }
            }
            finish()
        }
    }
    private fun showFailure(stage: SupportStartupStage, error: Throwable) {
        failureStage = stage
        SupportDiagnosticsStartup.showFailure(this, stage, error, ownerRecovery = ownerRecovery)
    }
    override fun onSaveInstanceState(state: Bundle) {
        super.onSaveInstanceState(state)
        failureStage?.let { state.putString("nelomai.bootstrap.failure_stage", it.name) }
    }
    override fun onDestroy() { selection.close(); super.onDestroy() }
}
