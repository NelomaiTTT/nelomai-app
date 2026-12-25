package ru.nelomai.client

import android.content.Intent
import org.junit.Assert.*
import org.junit.Test
import java.io.File
import java.util.concurrent.TimeUnit

class RuntimeDispatcherTest {
    private val selected = RuntimeSelectionV1("latest", "0.2.16", "0.2.16", 7L, null, "launch-1")

    @Test fun pendingSwitchBlocksStartButAllowsStop() {
        val pending = selected.copy(pendingSlot = "stable")
        assertFalse(RuntimeDispatchPolicy.mayStart(pending))
        assertTrue(RuntimeDispatchPolicy.mayStop(selected, pending))
        assertTrue(RuntimeDispatchPolicy.mayToggle(pending, durableDesiredActive = true))
        assertFalse(RuntimeDispatchPolicy.mayToggle(pending, durableDesiredActive = false))
    }

    @Test fun binderAdmissionRejectsIdentityGenerationAndUidMismatch() {
        assertTrue(RuntimeDispatchPolicy.admit(selected, selected, 10001, 10001))
        assertFalse(RuntimeDispatchPolicy.admit(selected, selected, 10002, 10001))
        assertFalse(RuntimeDispatchPolicy.admit(selected, selected.copy(slot = "stable"), 10001, 10001))
        assertFalse(RuntimeDispatchPolicy.admit(selected, selected.copy(runtimeVersion = "0.2.15"), 10001, 10001))
        assertFalse(RuntimeDispatchPolicy.admit(selected, selected.copy(sessionGeneration = 6L), 10001, 10001))
        assertFalse(RuntimeDispatchPolicy.admit(selected, selected.copy(incarnation = "launch-0"), 10001, 10001))
    }

    @Test fun unenrolledNullIsNotInventedGeneration() {
        val fresh = selected.copy(sessionGeneration = null)
        assertTrue(RuntimeDispatchPolicy.admit(fresh, fresh, 10001, 10001))
        assertFalse(RuntimeDispatchPolicy.admit(fresh, fresh.copy(sessionGeneration = 0L), 10001, 10001))
        assertFalse(RuntimeDispatchPolicy.mayStart(fresh))
    }

    @Test fun slotOrIncarnationChangeRequiresVpnProcessExit() {
        assertFalse(RuntimeDispatchPolicy.mustExitProcess(selected, selected))
        assertTrue(RuntimeDispatchPolicy.mustExitProcess(selected, selected.copy(slot = "stable")))
        assertTrue(RuntimeDispatchPolicy.mustExitProcess(selected, selected.copy(incarnation = "launch-2")))
        assertTrue(RuntimeDispatchPolicy.mustExitProcess(selected, null))
    }

    @Test fun unavailableOwnerDoesNotProveThatTheRuntimeMustExit() {
        assertFalse(RuntimeDispatchPolicy.mustExitProcessAfterRead(
            selected,
            Result.failure(IllegalStateException("runtime_owner_unavailable")),
        ))
        assertTrue(RuntimeDispatchPolicy.mustExitProcessAfterRead(
            selected,
            Result.success(selected.copy(incarnation = "launch-2")),
        ))
    }

    @Test fun runtimeCannotSupplyLibraryName() {
        assertEquals("nelomai_app_lib", RuntimeDispatchPolicy.library(selected))
        assertEquals("nelomai_runtime_stable", RuntimeDispatchPolicy.library(selected.copy(slot = "stable")))
        assertThrows(IllegalArgumentException::class.java) { RuntimeDispatchPolicy.library(selected.copy(slot = "../../anything")) }
    }

    @Test fun delayedActivityManagerExitIsBoundedAndNeverAssumed() {
        var elapsed = 0L
        fun wait(death: Long) = RuntimeRelaunchOrder.awaitExit(
            now = { TimeUnit.MILLISECONDS.toNanos(elapsed) },
            sleep = { elapsed += it },
            gone = { elapsed >= death },
        )
        assertTrue(wait(4163))
        assertEquals(4175L, elapsed)
        elapsed = 0L
        assertTrue(RuntimeRelaunchOrder.RELEASE_SECONDS > RuntimeRelaunchOrder.FOREGROUND_SECONDS +
            RuntimeRelaunchOrder.BRIDGE_SECONDS + RuntimeRelaunchOrder.VPN_EXIT_SECONDS +
            RuntimeRelaunchOrder.RUNTIME_EXIT_SECONDS + 2L)
        assertFalse(wait(8000))
        assertEquals(8000L, elapsed)
    }

    @Test fun recoveryAfterKillIsScopedToTheRetiredRuntimeAndOwner() {
        val gate = RuntimeOwnerReloadGate
        assertNull(gate.pendingRuntime())
        assertFalse(RuntimeRelaunchOrder.retired(41, 12, listOf(12, 41)))
        assertFalse(RuntimeRelaunchOrder.retired(41, 12, emptyList()))
        // A different cached :runtime is fenced from admission by the broker.
        assertTrue(RuntimeRelaunchOrder.retired(41, 12, listOf(12, 42)))
        var disconnected = false
        gate.runtimeKilled(41) { disconnected }
        val retry = requireNotNull(gate.pendingRuntime())
        try {
            assertFalse(gate.canRetry(retry))
            assertFalse(gate.begin(retry))
            disconnected = true
            assertFalse(gate.begin(RuntimeOwnerReloadGate.Retirement(41)))
            assertTrue(gate.begin(retry))
            assertFalse(gate.begin(retry))
            val ack = gate.closing(101L)
            assertFalse(gate.awaitStopped(0, TimeUnit.SECONDS))
            gate.finish()
            assertTrue(gate.begin(retry))
            var stops = 0
            val thread = Thread { ack.run() }.also { it.start() }
            assertTrue(gate.closeAndAwait { stops++; false })
            thread.join()
            assertEquals(0, stops)
            gate.finish()
            assertNull(gate.pendingRuntime())
            assertFalse(gate.begin(retry))
        } finally {
            gate.closing(103L).run()
            gate.finish()
        }
    }

    @Test fun releaseClaimsRetiredOwnerBeforeLauncherRetry() {
        val gate = RuntimeOwnerReloadGate
        val attempt = requireNotNull(RuntimeRelaunchGate.begin(41))
        gate.runtimeKilled(41) { true }
        val retry = requireNotNull(gate.pendingRuntime())
        try {
            RuntimeRelaunchGate.complete(41, true)
            assertTrue(RuntimeRelaunchGate.awaitRelease(attempt, 0, TimeUnit.SECONDS, gate::beginReleased))
            assertFalse(gate.begin(retry))
            gate.closing(101L).run()
            gate.ownerReady(true)
            gate.finish()
            assertFalse(gate.beginReleased(41))
            assertFalse(gate.begin(retry))
        } finally {
            RuntimeRelaunchGate.abort(41)
            gate.finish()
        }
    }

    @Test fun duplicateReleaseWaitersCannotBothClaimTheSameRestart() {
        val gate = RuntimeRelaunchGate
        val attempt = requireNotNull(gate.begin(41))
        val entered = java.util.concurrent.CountDownLatch(2)
        val results = java.util.concurrent.ConcurrentLinkedQueue<Boolean>()
        val waiters = List(2) {
            Thread {
                entered.countDown()
                results.add(gate.awaitRelease(attempt, 5, TimeUnit.SECONDS))
            }.also { it.start() }
        }
        try {
            assertTrue(entered.await(2, TimeUnit.SECONDS))
            val until = System.nanoTime() + TimeUnit.SECONDS.toNanos(2)
            while (waiters.any { it.state != Thread.State.TIMED_WAITING } && System.nanoTime() < until) {
                Thread.yield()
            }
            assertTrue(waiters.all { it.state == Thread.State.TIMED_WAITING })
            gate.complete(41, true)
            waiters.forEach { it.join(2000) }
            assertEquals(2, results.size)
            assertEquals(1, results.count { it })
        } finally {
            gate.abort(41)
        }
    }

    @Test fun lateAckBetweenLauncherAndRetrySkipsSecondStopAndCannotRetireAnotherOwner() {
        val gate = RuntimeOwnerReloadGate
        gate.runtimeKilled(41) { true }
        val retry = requireNotNull(gate.pendingRuntime())
        gate.closing(104L).run()
        assertNull(gate.pendingRuntime())
        assertSame(retry, gate.retry(retry.token))
        assertTrue(gate.begin(retry))
        try {
            var stopped = false
            assertTrue(gate.closeAndAwait { stopped = true; true })
            assertFalse(stopped)
        } finally {
            gate.finish()
        }
        assertFalse(gate.begin(retry))
        gate.runtimeKilled(41) { true }
        assertNull(gate.retry(retry.token))
        assertFalse(gate.begin(retry))
        gate.closing(105L).run()
    }

    @Test fun relaunchWaitsForForegroundAndOldRuntimeExitBeforeReleasingBootstrap() {
        val events = mutableListOf<String>()
        assertTrue(RuntimeRelaunchOrder.run(
            runtimePid = 42,
            ownUid = 10001,
            processes = { mapOf(42 to RuntimeProcessInfo(10001, "ru.nelomai.client:runtime")) },
            foregroundHandoff = { events += "common_foreground"; true },
            stopVpn = { events += "vpn_stopped"; true },
            kill = { events += "runtime_killed" },
            waitUntilGone = { events += "runtime_gone"; true },
            foregroundStillVisible = { events += "common_still_foreground"; true },
            finishRuntimeStop = { events += "runtime_stop_confirmed:$it" },
        ))
        assertEquals(
            listOf(
                "common_foreground",
                "vpn_stopped",
                "common_still_foreground",
                "runtime_killed",
                "runtime_gone",
                "common_still_foreground",
                "runtime_stop_confirmed:true",
            ),
            events,
        )
    }

    @Test fun failedIndependentVpnStopNeverKillsOrLaunches() {
        val events = mutableListOf<String>()
        assertFalse(RuntimeRelaunchOrder.run(
            runtimePid = 42,
            ownUid = 10001,
            processes = { mapOf(42 to RuntimeProcessInfo(10001, "ru.nelomai.client:runtime")) },
            foregroundHandoff = { events += "common_foreground"; true },
            stopVpn = { events += "vpn_failed"; false },
            kill = { events += "unexpected_kill" },
            waitUntilGone = { events += "unexpected_wait"; true },
            foregroundStillVisible = { events += "unexpected_foreground_check"; true },
            finishRuntimeStop = { events += "runtime_stop_confirmed:$it" },
        ))
        assertEquals(listOf("common_foreground", "vpn_failed", "runtime_stop_confirmed:false"), events)
    }

    @Test fun throwingVpnStopClosesHandoffWithoutKillingRuntime() {
        val events = mutableListOf<String>()
        assertFalse(RuntimeRelaunchOrder.run(
            runtimePid = 42,
            ownUid = 10001,
            processes = { mapOf(42 to RuntimeProcessInfo(10001, "ru.nelomai.client:runtime")) },
            foregroundHandoff = { events += "common_foreground"; true },
            stopVpn = { throw IllegalStateException("vpn_stop_failed") },
            kill = { events += "unexpected_kill" },
            waitUntilGone = { events += "unexpected_wait"; true },
            foregroundStillVisible = { events += "unexpected_foreground_check"; true },
            finishRuntimeStop = { events += "runtime_stop_confirmed:$it" },
        ))
        assertEquals(listOf("common_foreground", "runtime_stop_confirmed:false"), events)
    }

    @Test fun backgroundedHandoffNeverStopsOrReleasesNewRuntime() {
        val events = mutableListOf<String>()
        assertFalse(RuntimeRelaunchOrder.run(
            runtimePid = 42,
            ownUid = 10001,
            processes = { mapOf(42 to RuntimeProcessInfo(10001, "ru.nelomai.client:runtime")) },
            foregroundHandoff = { events += "common_not_foreground"; false },
            stopVpn = { events += "unexpected_vpn_stop"; true },
            kill = { events += "unexpected_kill" },
            waitUntilGone = { events += "unexpected_wait"; true },
            foregroundStillVisible = { events += "unexpected_foreground_check"; true },
            finishRuntimeStop = { events += "unexpected_release:$it" },
        ))
        assertEquals(listOf("common_not_foreground"), events)
    }

    @Test fun losingForegroundWhileStoppingVpnKeepsOldRuntimeAvailable() {
        val events = mutableListOf<String>()
        assertFalse(RuntimeRelaunchOrder.run(
            runtimePid = 42,
            ownUid = 10001,
            processes = { mapOf(42 to RuntimeProcessInfo(10001, "ru.nelomai.client:runtime")) },
            foregroundHandoff = { true },
            stopVpn = { true },
            kill = { events += "unexpected_kill" },
            waitUntilGone = { events += "unexpected_wait"; true },
            foregroundStillVisible = { false },
            finishRuntimeStop = { events += "runtime_stop_confirmed:$it" },
        ))
        assertEquals(listOf("runtime_stop_confirmed:false"), events)
    }

    @Test fun leavingForegroundAfterOldRuntimeExitDoesNotReleaseBootstrap() {
        val events = mutableListOf<String>()
        assertFalse(RuntimeRelaunchOrder.run(
            runtimePid = 42,
            ownUid = 10001,
            processes = { mapOf(42 to RuntimeProcessInfo(10001, "ru.nelomai.client:runtime")) },
            foregroundHandoff = { true },
            stopVpn = { true },
            kill = { events += "runtime_killed" },
            waitUntilGone = { events += "runtime_gone"; true },
            foregroundStillVisible = { "runtime_gone" !in events },
            finishRuntimeStop = { events += "runtime_stop_confirmed:$it" },
        ))
        assertEquals(listOf("runtime_killed", "runtime_gone", "runtime_stop_confirmed:false"), events)
    }

    @Test fun retryWithSameRuntimeIgnoresTheOldActivity() {
        val gate = RuntimeRelaunchGate
        val pid = 123
        val first = requireNotNull(gate.begin(pid))
        gate.foreground(first, true)
        gate.foreground(first, false)
        gate.complete(pid, false)
        assertFalse(gate.awaitRelease(first, 0, TimeUnit.SECONDS))
        val retry = requireNotNull(gate.begin(pid))
        try {
            gate.foreground(first, true)
            assertFalse(gate.awaitForeground(pid, 0, TimeUnit.SECONDS))
            gate.foreground(retry, true)
            gate.foreground(first, false)
            assertTrue(gate.awaitForeground(pid, 0, TimeUnit.SECONDS))
            gate.complete(pid, true)
            assertFalse(gate.awaitRelease(first, 0, TimeUnit.SECONDS))
            assertTrue(gate.awaitRelease(retry, 0, TimeUnit.SECONDS))
        } finally {
            gate.abort(pid)
        }
    }

    @Test fun restartHandoffHasAnIsolatedTaskAndClearsTheRuntimeTaskOnlyAfterRelease() {
        val handoff = RuntimeRestartLaunchPolicy.handoffFlags()
        assertEquals(Intent.FLAG_ACTIVITY_NEW_TASK, handoff and Intent.FLAG_ACTIVITY_NEW_TASK)
        assertEquals(Intent.FLAG_ACTIVITY_MULTIPLE_TASK, handoff and Intent.FLAG_ACTIVITY_MULTIPLE_TASK)
        assertEquals(0, handoff and Intent.FLAG_ACTIVITY_CLEAR_TASK)

        val bootstrap = RuntimeRestartLaunchPolicy.bootstrapFlags()
        assertEquals(Intent.FLAG_ACTIVITY_NEW_TASK, bootstrap and Intent.FLAG_ACTIVITY_NEW_TASK)
        assertEquals(Intent.FLAG_ACTIVITY_CLEAR_TASK, bootstrap and Intent.FLAG_ACTIVITY_CLEAR_TASK)

        val manifest = sequenceOf(
            File("app/src/main/AndroidManifest.xml"),
            File("src/main/AndroidManifest.xml"),
        ).first { it.isFile }.readText()
        assertTrue(manifest.contains("android:name=\".RuntimeRestartActivity\""))
        val restart = manifest.substringAfter("android:name=\".RuntimeRestartActivity\"").substringBefore("/>")
        assertTrue(restart.contains("android:launchMode=\"standard\""))
        assertTrue(manifest.contains("android:exported=\"false\""))
        assertTrue(manifest.contains("android:taskAffinity=\"\${applicationId}.runtime_restart\""))
    }

    @Test fun ownerReloadRequiresBoundedCloseAndOpenAcknowledgements() {
        RuntimeOwnerReloadGate.finish()
        assertTrue(RuntimeOwnerReloadGate.begin())
        assertFalse(RuntimeOwnerReloadGate.begin())
        RuntimeOwnerReloadGate.closing(102L).run()
        assertTrue(RuntimeOwnerReloadGate.awaitStopped(1, java.util.concurrent.TimeUnit.SECONDS))
        RuntimeOwnerReloadGate.ownerReady(true)
        assertTrue(RuntimeOwnerReloadGate.awaitReady(1, java.util.concurrent.TimeUnit.SECONDS))
        RuntimeOwnerReloadGate.finish()
    }
}
