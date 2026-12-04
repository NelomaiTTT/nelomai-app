package ru.nelomai.client

import android.app.Application
import android.content.DialogInterface
import android.content.Intent
import android.os.Looper
import android.os.SystemClock
import java.time.Duration
import java.util.concurrent.atomic.AtomicReference
import org.junit.After
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import org.robolectric.shadows.ShadowAlertDialog
import org.robolectric.shadows.ShadowSystemClock

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34], application = Application::class)
class RuntimeSwitchConfirmationTest {
    @Suppress("UNCHECKED_CAST")
    private val pending = RuntimeSwitchConfirmation::class.java.getDeclaredField("pending").let {
        it.isAccessible = true
        it.get(RuntimeSwitchConfirmation) as AtomicReference<RuntimeSwitchConfirmation.Request?>
    }

    @After fun clearRequest() { RuntimeSwitchConfirmation.cancelPending() }

    private fun request() = RuntimeSwitchConfirmation.Request(SystemClock.elapsedRealtime() + 1_000).also {
        pending.set(it)
    }

    private fun launch(nonce: String) = Robolectric.buildActivity(
        RuntimeSwitchConfirmationActivity::class.java,
        Intent().putExtra(RuntimeSwitchConfirmation.NONCE, nonce),
    ).setup()

    @Test fun onlyACurrentVisiblePositiveResponseConfirmsTheSwitch() {
        val current = request()
        val controller = launch(current.nonce)
        val dialog = ShadowAlertDialog.getLatestAlertDialog()
        assertTrue(dialog.isShowing)
        assertFalse(current.result.isDone)
        dialog.getButton(DialogInterface.BUTTON_POSITIVE).performClick()
        shadowOf(Looper.getMainLooper()).idle()
        assertEquals(true, current.result.getNow(null))
        assertTrue(controller.get().isFinishing)
    }

    @Test fun cancelAndLeavingForegroundCannotApproveTheSwitch() {
        val cancelled = request()
        launch(cancelled.nonce)
        ShadowAlertDialog.getLatestAlertDialog().cancel()
        shadowOf(Looper.getMainLooper()).idle()
        assertEquals(false, cancelled.result.getNow(null))

        val backgrounded = request()
        val controller = launch(backgrounded.nonce)
        val dialog = ShadowAlertDialog.getLatestAlertDialog()
        controller.pause()
        dialog.getButton(DialogInterface.BUTTON_POSITIVE).performClick()
        shadowOf(Looper.getMainLooper()).idle()
        assertEquals(false, backgrounded.result.getNow(null))
    }

    @Test fun expiredAnswerCannotApproveTheSwitchOrAReplacementRequest() {
        val expired = request()
        launch(expired.nonce)
        val dialog = ShadowAlertDialog.getLatestAlertDialog()
        ShadowSystemClock.advanceBy(Duration.ofSeconds(2))
        val replacement = request()
        dialog.getButton(DialogInterface.BUTTON_POSITIVE).performClick()
        shadowOf(Looper.getMainLooper()).idle()
        assertEquals(false, expired.result.getNow(null))
        assertFalse(replacement.result.isDone)
        assertTrue(launch(expired.nonce).get().isFinishing)
    }

    @Test fun expiredRequestCannotBlockTheNextForegroundProbe() {
        val expired = request()
        ShadowSystemClock.advanceBy(Duration.ofSeconds(2))
        var checked = false
        assertFalse(RuntimeSwitchConfirmation.confirm(RuntimeEnvironment.getApplication(), 1_000) {
            checked = true
            false
        })
        assertTrue("The next caller must reach the foreground probe", checked)
        assertEquals(false, expired.result.getNow(null))
        assertNull(RuntimeSwitchConfirmation.request(expired.nonce))
    }

    @Test fun brokerDestructionClosesPendingDialogAndFencesItsAnswer() {
        val current = request()
        val controller = launch(current.nonce)
        val dialog = ShadowAlertDialog.getLatestAlertDialog()
        val service = Robolectric.buildService(RuntimeAuthBrokerService::class.java).get()
        service.onDestroy()
        assertTrue(controller.get().isFinishing)
        assertNull(RuntimeSwitchConfirmation.request(current.nonce))
        dialog.getButton(DialogInterface.BUTTON_POSITIVE).performClick()
        shadowOf(Looper.getMainLooper()).idle()
        assertEquals(false, current.result.getNow(null))
    }
}
