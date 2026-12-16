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
