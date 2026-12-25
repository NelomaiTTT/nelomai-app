package ru.nelomai.client

import android.app.Application
import android.content.Intent
import android.os.Looper
import android.view.ViewGroup
import android.widget.TextView
import java.util.concurrent.TimeUnit
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34], application = Application::class)
class RuntimeRestartActivityTest {
    @Test fun restoredUnadmittedRuntimeHandsPendingSwitchBackToLauncher() = checkPendingSwitch(false)
    @Test fun userLaunchRacingWithRetirementStillStartsANewPromptSession() = checkPendingSwitch(true)

    private fun checkPendingSwitch(explicit: Boolean) {
        val app = RuntimeEnvironment.getApplication()
        var attachments = 0
        var selected = RuntimeSelectionV1("latest", "0.5.3", "0.5.3", 1L, "stable", "test-owner")
        val binding = object : android.os.Binder() {
            override fun onTransact(code: Int, data: android.os.Parcel, reply: android.os.Parcel?, flags: Int): Boolean {
                data.enforceInterface(RuntimeOwnerProtocol.DESCRIPTOR)
                val response = requireNotNull(reply)
                when (code) {
                    RuntimeOwnerProtocol.SELECTION -> {
                        response.writeNoException()
                        response.writeString(RuntimeSelectionStore.encode(selected))
                    }
                    RuntimeOwnerProtocol.ATTACH -> {
                        attachments++
                        // Stop at the admission boundary instead of loading a native runtime.
                        response.writeException(IllegalStateException(
                            if (attachments == 1) RuntimeAuthBrokerService.RESTART_PENDING else "test_stop"))
                    }
                    else -> return false
                }
                return true
            }
        }
        shadowOf(app).setComponentNameAndServiceForBindService(
            android.content.ComponentName(app, RuntimeAuthBrokerService::class.java), binding)
        val intent = Intent().putExtra("nelomai_update_launch_session",
            if (explicit) java.util.UUID.randomUUID().toString() else null)
        val controller = Robolectric.buildActivity(RuntimeBootstrapActivity::class.java, intent).setup()
        shadowOf(Looper.getMainLooper()).idle()
        val activity = controller.get()
        assertTrue(activity.isFinishing)
        val handoff = requireNotNull(shadowOf(activity).nextStartedActivity)
        assertEquals(MainActivity::class.java.name, handoff.component?.className)
        assertEquals(if (explicit) Intent.ACTION_MAIN else null, handoff.action)
        assertFalse(handoff.hasExtra("nelomai_update_launch_session"))
        assertTrue(shadowOf(app).boundServiceConnections.isEmpty())
        controller.pause().stop().destroy()
        selected = RuntimeSelectionV1("stable", "0.5.2", "0.5.3", 1L, null, "replacement")
        val second = Robolectric.buildActivity(RuntimeBootstrapActivity::class.java).setup()
        shadowOf(Looper.getMainLooper()).idle()
        assertEquals(2, attachments)
        assertNull(shadowOf(second.get()).nextStartedActivity)
        assertFalse(org.robolectric.shadows.ShadowProcess.wasKilled(android.os.Process.myPid()))
        second.pause().stop().destroy()
    }

    @Test fun tileBindingDuringLateCloseCannotRetainAnUnusableBroker() {
        val ack = RuntimeOwnerReloadGate.closing(99L)
        val controller = Robolectric.buildService(RuntimeAuthBrokerService::class.java).create()
        try {
            val service = controller.get()
            val bind = Intent(service, RuntimeAuthBrokerService::class.java)
            assertNull(service.onBind(bind))
            ack.run()
            assertFalse(RuntimeOwnerReloadGate.closingOwner())
            assertNull(service.onBind(bind))
        } finally {
            ack.run()
            controller.destroy()
        }
    }

    @Test fun launcherResumesAnInterruptedOwnerReloadBeforeReadingTheRetiredSlot() {
        RuntimeOwnerReloadGate.runtimeKilled(123) { true }
        try {
            val controller = Robolectric.buildActivity(MainActivity::class.java, Intent(Intent.ACTION_MAIN)).setup()
            val launcher = controller.get()
            launcher.onWindowFocusChanged(true)
            val retry = requireNotNull(shadowOf(launcher).nextStartedActivity)
            assertEquals(RuntimeRestartActivity::class.java.name, retry.component?.className)
            assertEquals(123, RuntimeOwnerReloadGate.retry(retry.getStringExtra(RuntimeRestartActivity.EXTRA_RETRY))?.pid)
            assertFalse(retry.getStringExtra("nelomai_update_launch_session").isNullOrEmpty())
            assertTrue(launcher.isFinishing)
            controller.pause().stop().destroy()
        } finally {
            RuntimeOwnerReloadGate.closing(123L).run()
        }
    }

    @Test fun retryIntentCannotAuthorizeAnOwnerReloadByItself() {
        val intent = Intent(RuntimeEnvironment.getApplication(), RuntimeRestartActivity::class.java)
            .putExtra(RuntimeRestartActivity.EXTRA_RETRY, "unrelated")
        val controller = Robolectric.buildActivity(RuntimeRestartActivity::class.java, intent).setup()
        try {
            val activity = controller.get()
            val content = activity.findViewById<ViewGroup>(android.R.id.content)
            val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(3)
            while ((content.getChildAt(0) as TextView).text.startsWith("Перезапуск Nelomai") &&
                System.nanoTime() < deadline) {
                shadowOf(Looper.getMainLooper()).idle()
                Thread.sleep(5)
            }
            assertTrue((content.getChildAt(0) as TextView).text.contains("Откройте Nelomai снова"))
            assertNull(shadowOf(activity).nextStartedActivity)
        } finally {
            controller.pause().stop().destroy()
        }
    }

    @Test fun failedReleaseKeepsRecoveryInstructionsAndPermitsRetry() {
        val pid = 123
        val gate = RuntimeRelaunchGate
        repeat(2) {
            val attempt = requireNotNull(gate.begin(pid))
            val intent = Intent(RuntimeEnvironment.getApplication(), RuntimeRestartActivity::class.java)
                .putExtra(RuntimeRelaunchGate.EXTRA_ATTEMPT, attempt)
                .addFlags(RuntimeRestartLaunchPolicy.handoffFlags())
            val controller = Robolectric.buildActivity(RuntimeRestartActivity::class.java, intent).setup()
            val activity = controller.get()
            try {
                assertTrue(gate.awaitForeground(pid, 0, TimeUnit.SECONDS))
                gate.complete(pid, false)
                val content = activity.findViewById<ViewGroup>(android.R.id.content)
                val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(3)
                fun instructions() = (content.getChildAt(0) as? TextView)?.text
                    ?.contains("Откройте Nelomai снова") == true
                while (!activity.isFinishing && !instructions() && System.nanoTime() < deadline) {
                    shadowOf(Looper.getMainLooper()).idle()
                    Thread.sleep(5)
                }
                assertFalse(activity.isFinishing)
                assertTrue(instructions())
            } finally {
                gate.abort(pid)
                controller.pause().stop().destroy()
            }
        }
    }
}
