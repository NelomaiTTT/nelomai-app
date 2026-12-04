package ru.nelomai.tunnel

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class AndroidRecoveryStoreTest {
    @Test fun redundantReadinessCheckpointIsScopedAndIdempotentAfterRestart() {
        val backend = FakeEncryptedRecordBackend()
        val store = store(backend)
        val pending = store.beginRedundant(redundantTransaction("current")).success()
        val initialWrites = backend.writeCount
        assertTrue(store.recordRedundantCheckpoint("previous") is RecoveryStoreResult.Failure)
        assertEquals(pending, store.read().success())
        assertEquals(initialWrites, backend.writeCount)
        backend.failWrites = true
        assertTrue(store.recordRedundantCheckpoint("current") is RecoveryStoreResult.Failure)
        backend.failWrites = false
        assertEquals(pending, store.read().success())
        val reopened = store(backend)
        assertTrue(reopened.recordRedundantCheckpoint("current").success().intent.armedHistory)
        val writes = backend.writeCount
        assertTrue(store.recordRedundantCheckpoint("current").success().intent.armedHistory)
        assertEquals(writes, backend.writeCount)
        val stopped = store.cancelSystemStoppedIntent(store.read().success()).success()
        assertTrue(reopened.recordRedundantCheckpoint("current") is RecoveryStoreResult.Failure)
        assertEquals(stopped, reopened.read().success())
        assertFalse(stopped.intent.desiredActive)
    }

    @Test
    fun capturedV1TileStartSurvivesOnlyTheOriginalSystemCancellation() {
        val request = AndroidPendingQuickStart(100, "runtime")
        for (systemStop in listOf(false, true)) for (completed in listOf(false, true)) {
            val backend = FakeEncryptedRecordBackend()
            val recovery = store(backend)
            val original = recovery.beginStart(0, template(), replay()).success()
            val operation = requireNotNull(original.leaseTransaction).startOperationId
            if (systemStop) recovery.cancelSystemStoppedIntent(original).success()
            else recovery.cancelCurrentIntent().success()
            val stopped = recovery.read().success()
            if (completed) recovery.completeCancelledStart(stopped.intent.generation).success()
            val reopened = store(backend)
            val before = reopened.read().success()

            val queued = reopened.queueQuickStart(request, original.intent.generation, operation, null)

            if (systemStop) {
                assertEquals(request, queued.success().pendingQuickStart)
                assertFalse(queued.success().intent.desiredActive)
            } else {
                assertEquals("connection_intent_generation_conflict", queued.failure().code)
                assertEquals(before, reopened.read().success())
            }
        }
    }

    @Test
    fun latestSystemStopSeparatesAnOldRequestFromANewTap() {
        val backend = FakeEncryptedRecordBackend()
        val original = store(backend)
        original.beginRedundant(redundantTransaction("old-start")).success()
        val old = AndroidPendingQuickStart(100L, "runtime")
        val latest = AndroidPendingQuickStart(200L, "runtime")
        val saved = original.queueQuickStart(old, 0, "old-start", null).success()
        val reopened = store(backend)
        assertEquals(saved, reopened.queueQuickStart(latest, 0, "old-start", null, 99L).success())
        assertEquals("connection_intent_generation_conflict",
            reopened.queueQuickStart(old, 0, "old-start", null, 100L).failure().code)
        val fresh = reopened.queueQuickStart(latest, 0, "old-start", null, 100L).success()
        assertEquals(saved.copy(pendingQuickStart = latest), fresh)
        assertEquals(fresh, reopened.clearPendingQuickStart(old).success())
        assertEquals(fresh, reopened.queueQuickStart(latest, 0, "old-start", null, 100L).success())
    }

    @Test
    fun acceptingTileStartKeepsAnAcknowledgedStopAcknowledged() {
        val recovery = store(FakeEncryptedRecordBackend())
        recovery.beginRedundant(redundantTransaction("old-start")).success()
        recovery.cancelRedundantIntentAndDeferStop("old-stop", "old-start").success()
        val old = recovery.updateRedundant("old-start") {
            it.copy(retry = it.retry.copy(stopState = RedundantStopState.ACKNOWLEDGED))
        }.success()
        val request = AndroidPendingQuickStart(100, "runtime")

        val queued = recovery.queueQuickStart(request, old.intent.generation, "old-start", null).success()

        assertEquals(request, queued.pendingQuickStart)
        assertEquals(old.redundantTransaction, queued.redundantTransaction)
        assertNull(recovery.completeRedundantStop("old-stop", "old-start").success().redundantTransaction)
    }

    @Test
    fun queuedCapabilitiesRetryIsClaimedOnceAcrossReopensAndCannotCommitAfterExpiry() {
        val backend = FakeEncryptedRecordBackend()
        val boot = FakeBootIdentityProvider(7)
        val now = 2_000L
        var elapsed = 10_000L
        val first = AndroidRecoveryStore(backend, boot, elapsedMillis = { elapsed }, nowMillis = { now })
        val tap = AndroidPendingQuickStart(now, "runtime")
        val queued = first.queueQuickStart(tap, 0, null, null).success()
        val dispatched = tap.copy(dispatchDeadlineElapsedMillis = elapsed + 90_000L)
        val deferred = first.advanceQuickStartCapabilityRetry(dispatched, elapsed, 2_000L).success()
        val scheduled = requireNotNull(deferred.pendingQuickStart)
        val reopened = AndroidRecoveryStore(backend, boot, elapsedMillis = { elapsed }, nowMillis = { now })
        assertEquals(deferred, reopened.queueQuickStart(tap, queued.intent.generation, null, null).success())
        reopened.advanceQuickStartCapabilityRetry(scheduled, 11_999L, 2_000L).failure()

        val claimed = reopened.advanceQuickStartCapabilityRetry(scheduled, 12_000L, 2_000L).success()
        val afterProcessDeath = AndroidRecoveryStore(backend, boot, elapsedMillis = { elapsed }, nowMillis = { now })
        assertEquals(claimed, afterProcessDeath.read().success())
        val claimedTap = requireNotNull(claimed.pendingQuickStart)
        afterProcessDeath.advanceQuickStartCapabilityRetry(claimedTap, 12_000L, 2_000L).failure()
        assertEquals(claimed, afterProcessDeath.clearPendingQuickStart(tap, matchRetryState = true).success())
        elapsed += 90_000L
        afterProcessDeath.beginStart(0, template(), replay(), claimedTap).failure()
        assertEquals(claimed, afterProcessDeath.read().success())
        assertNull(afterProcessDeath.clearPendingQuickStart(tap).success().pendingQuickStart)
    }

    @Test
    fun clockRollbackCannotReviveAnExpiredTileTapAfterReopen() {
        val backend = FakeEncryptedRecordBackend()
        val boot = FakeBootIdentityProvider(7)
        var wall = 2_000L
        val first = AndroidRecoveryStore(backend, boot, nowMillis = { wall })
        val tap = AndroidPendingQuickStart(wall, "runtime", requestedAtElapsedMillis = 10_000L)
        first.queueQuickStart(tap, 0, null, null).success()
        val dispatched = tap.copy(dispatchDeadlineElapsedMillis = 100_000L)
        val scheduled = requireNotNull(first.advanceQuickStartCapabilityRetry(dispatched, 10_000L, 2_000L)
            .success().pendingQuickStart)

        // After ninety elapsed seconds, a wall-clock correction makes this tap look ten seconds old.
        wall += 10_000L
        val reopened = AndroidRecoveryStore(backend, boot, nowMillis = { wall })
        assertEquals("connection_intent_generation_conflict",
            reopened.advanceQuickStartCapabilityRetry(scheduled, 100_000L, 2_000L).failure().code)
        assertEquals(scheduled, reopened.read().success().pendingQuickStart)
    }

    @Test
    fun wallTimeCatchingUpToTheTapDoesNotRestoreStopHistoryOrdering() {
        val tap = AndroidPendingQuickStart(2_000L, "runtime", requestedAtElapsedMillis = 10_000L)
        assertTrue(tap.stopHistoryClockRewound(12_000L, 35_000L))
        assertFalse(tap.stopHistoryClockRewound(27_000L, 35_000L))
        assertFalse(tap.stopHistoryClockRewound(26_999L, 35_000L))
    }

    @Test
    fun userStopDuringPreparedRecoveryCancelsRestartWithoutLosingCleanup() {
        for (deferred in listOf(false, true)) for (cancel in 0..2) {
            val backend = FakeEncryptedRecordBackend()
            var recovery = store(backend)
            recovery.beginRedundant(redundantTransaction("v2-start")).success()
            recovery.prepareRedundantTotalLoss("v2-start",
                AndroidStartReplay("replacement-start", 2, "replacement-fingerprint")).success()
            if (deferred) recovery.deferRedundantStop("existing-stop", "v2-start").success()
            recovery = store(backend)
            val stopped = when (cancel) {
                0 -> recovery.cancelCurrentIntent()
                1 -> recovery.cancelCurrentIntentForQuickToggle()
                else -> recovery.setDesiredActive(0, false)
            }.success()
            assertFalse(stopped.intent.desiredActive)
            assertEquals(1L, stopped.intent.generation)
            val pending = requireNotNull(stopped.redundantTransaction)
            assertEquals("v2-start", pending.startOperationId)
            assertEquals("22222222-2222-4222-8222-222222222222", pending.sessionId)
            assertEquals(if (deferred) "existing-stop" else null, pending.stopOperationId)
            assertNull(pending.retry.totalLossRestartReplay)
            assertNull(pending.retry.totalLossIntentGeneration)
            assertNull(pending.retry.totalLossSourceStartOperationId)
            assertFalse(pending.retry.sessionStalledRecorded)
            assertEquals(stopped, store(backend).read().success())
            recovery.cancelRedundantIntentAndDeferStop("user-stop", "v2-start", retainActivePeer = true).success()
            recovery.updateRedundant("v2-start") {
                it.copy(retry = it.retry.copy(stopState = RedundantStopState.ACKNOWLEDGED))
            }.success()
            val completed = recovery.completeRedundantStop(pending.stopOperationId ?: "user-stop", "v2-start").success()
            assertFalse(completed.intent.desiredActive)
            assertNull(completed.leaseTransaction)
            assertNull(completed.redundantTransaction)
        }
    }

    @Test
    fun pendingV2HandoffAcceptsRefreshedDotMetadataAtomically() {
        for (dotEnabled in listOf(false, true)) {
            val backend = FakeEncryptedRecordBackend()
            var recovery = store(backend)
            val selected = template().copy(reserveEnabled = true)
            val request = replay().copy(contractVersion = 2, requestFingerprint = "v2-fingerprint")
            val pending = requireNotNull(recovery.beginStart(0, selected, request).success().leaseTransaction)
            val refreshed = selected.copy(options = selected.options.copy(
                dns46DotHostname = if (dotEnabled) "dns.nelomai.ru" else null,
                dns46DotEndpointIpv4s = if (dotEnabled) listOf("93.184.216.34") else emptyList(),
                dns46DotExpiresAtUnix = 4_000_000_000,
            ))
            val allocated = redundantTransaction(request.startOperationId).copy(template = refreshed)
            val before = requireNotNull(backend.record).copyOf()
            backend.failWrites = true
            assertEquals("recovery_record_write_failed",
                recovery.promotePendingRedundant(pending, allocated).failure().code)
            assertArrayEquals(before, backend.record)
            backend.failWrites = false
            recovery.promotePendingRedundant(pending, allocated).success()
            recovery = store(backend)
            val restored = recovery.read().success()
            assertEquals(refreshed, restored.intent.template)
            assertEquals(pending.generation, restored.intent.generation)
            assertTrue(restored.intent.desiredActive)
            assertNull(restored.leaseTransaction)
            assertEquals(allocated, restored.redundantTransaction)
        }
    }

    @Test
    fun freshDotMetadataCannotHideChangedPolicyOrOwnershipDuringV2Handoff() {
        val backend = FakeEncryptedRecordBackend()
        val recovery = store(backend)
        val selected = template().copy(reserveEnabled = true)
        val request = replay().copy(contractVersion = 2, requestFingerprint = "v2-fingerprint")
        val pending = requireNotNull(recovery.beginStart(0, selected, request).success().leaseTransaction)
        val refreshed = selected.copy(options = selected.options.copy(dns46DotExpiresAtUnix = 4_000_000_000))
        for (changed in listOf(
            refreshed.copy(deviceId = "99999999-9999-4999-8999-999999999999"),
            refreshed.copy(accountScope = "another-account"),
            refreshed.copy(egressMode = "prefer_ipv6"),
            refreshed.copy(reserveEnabled = false),
            refreshed.copy(options = refreshed.options.copy(excludeLocalNetworks = !refreshed.options.excludeLocalNetworks)),
            refreshed.copy(options = refreshed.options.copy(dnsServers = listOf("1.1.1.1"))),
        )) {
            val before = requireNotNull(backend.record).copyOf()
            assertEquals("connection_intent_generation_conflict", recovery.promotePendingRedundant(pending,
                redundantTransaction(request.startOperationId).copy(template = changed)).failure().code)
            assertArrayEquals(before, backend.record)
        }
    }

    @Test
    fun dotRoutesPersistAcrossProcessDeathAndPolicyReplacementWithoutChangingOwnership() {
        val backend = FakeEncryptedRecordBackend()
        val options = AndroidTunnelOptions(splitActive = true,
            splitTunnelRoutes = listOf("0.0.0.0/0"), dns46DotHostname = "dns.nelomai.ru",
            dns46DotEndpointIpv4s = listOf("93.184.216.34"), dns46DotExpiresAtUnix = 4_000_000_000)
        val initial = store(backend).beginStart(0,
            template().copy(egressMode = "prefer_ipv6", options = options), replay()).success()
        val recovered = store(backend).read().success()
        assertEquals(initial, recovered)
        val durable = requireNotNull(recovered.intent.template).options
        val reapplied = AndroidSplitTunnel.resolveOptions(34,
            durable.copy(splitTunnelRoutes = listOf("93.184.216.34/32")).toTunnelOptionsArgs(),
            "prefer_ipv6", privateDnsHostname = "dns.nelomai.ru")
        assertEquals(listOf("93.184.216.34/32"), reapplied.dns46DotRoutes.map { it.canonical })
        assertEquals(initial.intent.generation, recovered.intent.generation)
        assertEquals(initial.leaseTransaction?.startOperationId, recovered.leaseTransaction?.startOperationId)
    }

    @Test
    fun pendingV2HandoffRejectsForeignOperationCancellationAndWriteFailure() {
        val backend = FakeEncryptedRecordBackend()
        val store = store(backend)
        val selected = template().copy(reserveEnabled = true)
        val replay = replay().copy(contractVersion = 2, requestFingerprint = "v2-fingerprint")
        val pending = requireNotNull(store.beginStart(0, selected, replay).success().leaseTransaction)
        val target = redundantTransaction(replay.startOperationId).copy(template = selected)
        assertTrue(store.promotePendingRedundant(pending,
            target.copy(startOperationId = "foreign")) is RecoveryStoreResult.Failure)
        assertTrue(store.promotePendingRedundant(pending,
            target.copy(startReserveEnabled = false)) is RecoveryStoreResult.Failure)
        backend.failWrites = true
        assertTrue(store.promotePendingRedundant(pending, target) is RecoveryStoreResult.Failure)
        backend.failWrites = false
        assertEquals(pending, store.read().success().leaseTransaction)
        assertNull(store.read().success().redundantTransaction)
        store.cancelCurrentIntent().success()
        assertTrue(store.promotePendingRedundant(pending, target) is RecoveryStoreResult.Failure)
        assertFalse(store.read().success().intent.desiredActive)
    }

    @Test
    fun activeCheckpointPersistsArmedHistoryAcrossProcessDeath() {
        val backend = FakeEncryptedRecordBackend()
        var store = store(backend)
        val initial = store.beginStart(0, template(), replay()).success()
        assertFalse(initial.intent.armedHistory)

        store.recordLease(1, "lease-1").success()
        store.activateCheckpoint(1).success()
        store = store(backend)

        assertTrue(store.read().success().intent.armedHistory)
    }

    @Test
    fun activeCheckpointAtomicallyRotatesDiagnosticsWithoutBumpingRecoveryGeneration() {
        val backend = FakeEncryptedRecordBackend()
        var store = store(backend)
        val started = store.beginStart(0, template(), replay()).success()
        store.recordLease(1, "lease-1").success()

        val active = store.activateCheckpoint(1).success()
        store = store(backend)
        val reconstructed = store.read().success()

        assertEquals(1L, started.intent.diagnosticsEpisodeId)
        assertEquals(1L, active.intent.generation)
        assertEquals(1L, active.leaseTransaction?.generation)
        assertEquals(2L, active.intent.diagnosticsEpisodeId)
        assertEquals(active, reconstructed)
    }

    @Test
    fun repeatedSuccessfulCheckpointRotationsRemainMonotonicInOneRecoveryGeneration() {
        val store = store(FakeEncryptedRecordBackend())
        store.beginStart(0, template(), replay()).success()
        store.recordLease(1, "lease-1").success()
        val first = store.activateCheckpoint(1).success()

        val second = store.activateCheckpoint(1).success()

        assertEquals(1L, second.intent.generation)
        assertEquals(first.intent.diagnosticsEpisodeId + 1, second.intent.diagnosticsEpisodeId)
        assertEquals(LeasePhase.ACTIVE_CHECKPOINT, second.leaseTransaction?.phase)
    }

    @Test
    fun diagnosticsEpisodeCounterStaysMonotonicWhenRecoveryGenerationMovesIndependently() {
        assertEquals(13L, nextAndroidDiagnosticsEpisodeId(12, 8))
        assertEquals(12L, nextAndroidDiagnosticsEpisodeId(7, 12))
        assertNull(nextAndroidDiagnosticsEpisodeId(Long.MAX_VALUE, Long.MAX_VALUE))
    }

    @Test
    fun diagnosticsEpisodeSurvivesCancelAndBootTombstonesAcrossProcessDeath() {
        val backend = FakeEncryptedRecordBackend()
        var store = store(backend, bootCount = 7)
        val started = store.beginStart(0, template(), replay()).success()

        val cancelled = store.cancelCurrentIntent().success()
        store = store(backend, bootCount = 8)
        val stale = store.read().success()

        assertEquals(1L, started.intent.diagnosticsEpisodeId)
        assertEquals(1L, cancelled.intent.diagnosticsEpisodeId)
        assertEquals(1L, stale.intent.diagnosticsEpisodeId)
        assertTrue(stale.intent.generation > started.intent.generation)
    }

    @Test
    fun missingDiagnosticsEpisodeInV1AndV2DefaultsToPersistedGeneration() {
        val backend = FakeEncryptedRecordBackend()
        store(backend).beginStart(0, template(), replay()).success()
        val currentPayload = org.json.JSONObject(
            requireNotNull(backend.record).toString(Charsets.UTF_8),
        )
        currentPayload.getJSONObject("intent").remove("diagnosticsEpisodeId")

        val restoredV2 = AndroidRecoveryEnvelopeCodec.decode(
            currentPayload.toString().toByteArray(),
        )
        currentPayload.put("formatVersion", 1)
        val restoredV1 = AndroidRecoveryEnvelopeCodec.decode(
            currentPayload.toString().toByteArray(),
        )

        assertEquals(restoredV2.intent.generation, restoredV2.intent.diagnosticsEpisodeId)
        assertEquals(restoredV1.intent.generation, restoredV1.intent.diagnosticsEpisodeId)
    }

    @Test
    fun initialTerminalPendingStartCompletionRetainsGenerationAndDiagnosticGuards() {
        val backend = FakeEncryptedRecordBackend()
        val store = store(backend)
        store.beginStart(0, template().copy(reserveEnabled = true),
            replay().copy(contractVersion = 2)).success()
        val initial = store.scheduleInitialTerminalReconcile(1, "invalid_access_token").success()
        val beforeAck = requireNotNull(backend.record).copyOf()
        assertTrue(store.completeInitialTerminalCleanup(initial.intent.generation) is RecoveryStoreResult.Failure)
        assertTrue(beforeAck.contentEquals(backend.record))
        store.acknowledgeInitialTerminalDiagnostic(initial.intent.generation).success()
        val beforeCleanup = requireNotNull(backend.record).copyOf()
        assertEquals("connection_intent_generation_conflict",
            (store.completeInitialTerminalCleanup(initial.intent.generation - 1) as RecoveryStoreResult.Failure).code)
        assertTrue(beforeCleanup.contentEquals(backend.record))
        backend.failWrites = true
        assertTrue(store.completeInitialTerminalCleanup(initial.intent.generation) is RecoveryStoreResult.Failure)
        backend.failWrites = false
        assertTrue(beforeCleanup.contentEquals(backend.record))
        val idle = store.completeInitialTerminalCleanup(initial.intent.generation).success()
        assertNull(idle.leaseTransaction)
        assertFalse(idle.intent.desiredActive)
        assertNull(idle.intent.template)
    }

    @Test
    fun initialTerminalAfterAcquiredLeaseDisarmsAndClearsEpisodeAfterExactCleanup() {
        val backend = FakeEncryptedRecordBackend()
        var store = store(backend)
        store.beginStart(0, template(), replay()).success()
        store.recordLease(1, "lease-1").success()

        val cleanup = store.scheduleInitialTerminalAfterCleanup(
            1,
            "lease-1",
            "stop-operation",
            "service_timeout",
        ).success()
        assertFalse(cleanup.intent.desiredActive)
        assertEquals("initial_terminal_report_pending", cleanup.intent.retry.pendingAction)
        assertEquals("stop-operation", cleanup.leaseTransaction?.stopOperationId)

        store = store(backend)
        store.acknowledgeInitialTerminalDiagnostic(1).success()
        val idle = store.completeInitialTerminalCleanup(1).success()
        assertFalse(idle.intent.desiredActive)
        assertNull(idle.intent.template)
        assertNull(idle.intent.retry.lastErrorCode)
        assertNull(idle.leaseTransaction)
    }

    @Test
    fun armedTerminalAfterCleanupRemainsBlockedTerminal() {
        val backend = FakeEncryptedRecordBackend()
        val store = store(backend)
        store.beginStart(0, template(), replay()).success()
        store.recordLease(1, "lease-1").success()
        store.activateCheckpoint(1).success()

        val cleanup = store.scheduleTerminalAfterCleanup(
            1,
            "lease-1",
            "stop-operation",
            "service_timeout",
        ).success()
        val terminal = store.completeCleanupAsTerminal(1).success()

        assertTrue(cleanup.intent.armedHistory)
        assertTrue(terminal.intent.desiredActive)
        assertTrue(terminal.intent.armedHistory)
        assertEquals("service_timeout", terminal.intent.retry.lastErrorCode)
        assertNull(terminal.leaseTransaction)
    }

    @Test
    fun retryingAnArmedTerminalPreservesArmedHistoryBeforeTheNextHandshake() {
        val store = store(FakeEncryptedRecordBackend())
        store.beginStart(0, template(), replay()).success()
        store.recordLease(1, "lease-1").success()
        val active = store.activateCheckpoint(1).success()
        store.scheduleTerminalAfterCleanup(
            1,
            "lease-1",
            "stop-operation",
            "service_timeout",
        ).success()
        store.completeCleanupAsTerminal(1).success()

        val retried = store.restartTerminal(
            1,
            template(),
            replay().copy(startOperationId = "retry-operation"),
            "retry-stop-operation",
        ).success()

        assertTrue(retried.intent.desiredActive)
        assertTrue(retried.intent.armedHistory)
        assertEquals(2L, retried.intent.generation)
        assertEquals(3L, retried.intent.diagnosticsEpisodeId)
        assertTrue(retried.intent.diagnosticsEpisodeId > active.intent.diagnosticsEpisodeId)
        assertEquals(LeasePhase.START_PENDING, retried.leaseTransaction?.phase)
    }

    @Test
    fun selectedTunnelOptionsSurviveCodecAndProcessDeathExactly() {
        val backend = FakeEncryptedRecordBackend()
        val selected = template().copy(options = AndroidTunnelOptions(
            splitActive = true,
            policyHash = "policy-7",
            applicationMode = "exclude_selected",
            excludedPackages = listOf("com.example.chat"),
            splitTunnelRoutes = listOf("10.0.0.0/8"),
            excludeLocalNetworks = true,
            dnsServers = listOf("1.1.1.1"),
        ))

        store(backend).beginStart(0, selected, replay()).success()

        assertEquals(selected.options, store(backend).read().success().intent.template?.options)
        val plaintext = requireNotNull(backend.record).toString(Charsets.UTF_8).lowercase()
        listOf("configuration", "privatekey", "token", "credential").forEach {
            assertFalse("unexpected secret field $it", plaintext.contains(it))
        }
    }

    @Test
    fun legacyV1EnvelopeMigratesWithUnarmedHistoryAndEmptyOptions() {
        val legacy = AndroidRecoveryEnvelopeCodec.encode(AndroidRecoveryEnvelope.empty(7))
            .toString(Charsets.UTF_8)
            .replace("\"formatVersion\":$ANDROID_RECOVERY_FORMAT", "\"formatVersion\":1")
            .replace(",\"armedHistory\":false", "")
            .toByteArray()
        val restored = store(FakeEncryptedRecordBackend(legacy)).read().success()

        assertFalse(restored.intent.armedHistory)
        assertEquals(AndroidTunnelOptions(), restored.intent.template?.options ?: AndroidTunnelOptions())
        assertEquals(ANDROID_RECOVERY_FORMAT, restored.formatVersion)
    }

    @Test
    fun legacyV1ActiveCheckpointMigratesAsPreviouslyArmed() {
        val backend = FakeEncryptedRecordBackend()
        val store = store(backend)
        store.beginStart(0, template(), replay()).success()
        store.recordLease(1, "lease-1").success()
        store.activateCheckpoint(1).success()
        val legacy = requireNotNull(backend.record).toString(Charsets.UTF_8)
            .replace("\"formatVersion\":$ANDROID_RECOVERY_FORMAT", "\"formatVersion\":1")
            .replace(",\"armedHistory\":true", "")
            .toByteArray()

        val restored = store(FakeEncryptedRecordBackend(legacy)).read().success()

        assertTrue(restored.intent.armedHistory)
        assertEquals(LeasePhase.ACTIVE_CHECKPOINT, restored.leaseTransaction?.phase)
    }

    @Test
    fun legacyTemplateWithoutBindingSyncFieldDefaultsToFalse() {
        val backend = FakeEncryptedRecordBackend()
        store(backend).beginStart(
            0,
            template().copy(syncBindingPreferences = true),
            replay(),
        ).success()
        val legacyPayload = org.json.JSONObject(
            requireNotNull(backend.record).toString(Charsets.UTF_8),
        )
        val legacyTemplate = legacyPayload.getJSONObject("intent").getJSONObject("template")
        legacyTemplate.remove("syncBindingPreferences")
        assertFalse(legacyTemplate.has("syncBindingPreferences"))

        val restored = AndroidRecoveryEnvelopeCodec.decode(
            legacyPayload.toString().toByteArray(),
        )

        assertFalse(requireNotNull(restored.intent.template).syncBindingPreferences)
    }

    @Test
    fun tunnelOptionsAreNormalizedAndBoundedBeforePersistence() {
        val args = TunnelOptionsArgs().apply {
            splitActive = true
            policyHash = "policy-1"
            applicationMode = "exclude_selected"
            excludedPackages = arrayListOf(" com.example.chat ", "com.example.chat")
            splitTunnelRoutes = arrayListOf("10.0.0.7/8", "10.0.0.0/8")
            dnsServers = arrayListOf("1.1.1.1", "1.1.1.1")
        }

        val normalized = normalizeAndroidTunnelOptions(33, args)

        assertEquals(listOf("com.example.chat"), normalized.excludedPackages)
        assertEquals(listOf("10.0.0.0/8"), normalized.splitTunnelRoutes)
        assertEquals(listOf("1.1.1.1"), normalized.dnsServers)
        val oversized = TunnelOptionsArgs().apply {
            dnsServers = arrayListOf("1.1.1.1", "8.8.8.8", "9.9.9.9", "4.4.4.4", "2.2.2.2")
        }
        assertTrue(runCatching { normalizeAndroidTunnelOptions(33, oversized) }.isFailure)
    }

    @Test
    fun retryPersistsSelectedDelayForExactDiagnosticThresholds() {
        val backend = FakeEncryptedRecordBackend()
        var store = store(backend)
        store.beginStart(0, template(), replay()).success()

        store.recordFailure(1, "transport_error", 1_300, scheduledDelaySeconds = 300).success()
        store = store(backend)

        assertEquals(300L, store.read().success().intent.retry.scheduledDelaySeconds)
    }

    @Test
    fun beginStartPublishesIntentAndPendingTransactionInOneRecord() {
        val backend = FakeEncryptedRecordBackend()
        val store = store(backend)

        val envelope = store.beginStart(0, template(), replay()).success()

        assertEquals(1, envelope.intent.generation)
        assertTrue(envelope.intent.desiredActive)
        assertEquals(LeasePhase.START_PENDING, envelope.leaseTransaction?.phase)
        assertEquals("start-operation", envelope.leaseTransaction?.startOperationId)
        assertEquals(1, backend.writeCount)
    }

    @Test
    fun everyLeasePhaseSurvivesProcessDeathWithTheFullReplayRequest() {
        val backend = FakeEncryptedRecordBackend()
        var store = store(backend)
        store.beginStart(0, template(), replay()).success()
        store = store(backend)
        store.recordLease(1, "lease-1").success()
        store = store(backend)
        val active = store.activateCheckpoint(1).success()
        store = store(backend)
        val restored = store.read().success()

        assertEquals(LeasePhase.ACTIVE_CHECKPOINT, active.leaseTransaction?.phase)
        assertEquals(active, restored)
        assertEquals(replay(), restored.leaseTransaction?.replay)
    }

    @Test
    fun cleanupKeepsOneDurableStopOperationIdUntilTerminalConfirmation() {
        val backend = FakeEncryptedRecordBackend()
        var store = store(backend)
        store.beginStart(0, template(), replay()).success()
        store.recordLease(1, "lease-1").success()
        store.requireCleanup(1, "lease-1", "stop-operation").success()
        store = store(backend)

        val pending = store.read().success()
        assertEquals(LeasePhase.CLEANUP_PENDING, pending.leaseTransaction?.phase)
        assertEquals("stop-operation", pending.leaseTransaction?.stopOperationId)
        assertTrue(store.completeCleanup(1).success().leaseTransaction == null)
    }

    @Test
    fun bootMismatchAtomicallyDisarmsIntentAndPreservesCleanup() {
        val backend = FakeEncryptedRecordBackend()
        store(backend, bootCount = 7).beginStart(0, template(), replay()).success()
        store(backend, bootCount = 7).recordLease(1, "lease-1").success()

        val stale = store(backend, bootCount = 8).read().success()

        assertFalse(stale.intent.desiredActive)
        assertEquals(8, stale.intent.bootCount)
        assertEquals(LeasePhase.STALE_CLEANUP, stale.leaseTransaction?.phase)
        assertEquals("lease-1", stale.leaseTransaction?.leaseId)
        assertEquals(stale.intent.generation, stale.leaseTransaction?.generation)
        assertNull(store(backend, bootCount = 8).completeCleanup(stale.intent.generation)
            .success().leaseTransaction)
    }

    @Test
    fun unavailableBootIdentityFailsClosedWithoutDeletingTheTransaction() {
        val backend = FakeEncryptedRecordBackend()
        store(backend, bootCount = 7).beginStart(0, template(), replay()).success()

        val failure = store(backend, bootCount = null).read().failure()

        assertEquals("boot_identity_unavailable", failure.code)
        val persisted = AndroidRecoveryEnvelopeCodec.decode(requireNotNull(backend.record))
        assertFalse(persisted.intent.desiredActive)
        assertEquals(LeasePhase.STALE_CLEANUP, persisted.leaseTransaction?.phase)
    }

    @Test
    fun corruptRecordIsPreservedAndAdmissionRemainsClosed() {
        val backend = FakeEncryptedRecordBackend("not-json".toByteArray())

        val failure = store(backend).read().failure()

        assertEquals("recovery_record_corrupt", failure.code)
        assertEquals("not-json", requireNotNull(backend.record).toString(Charsets.UTF_8))
        assertEquals(0, backend.writeCount)
        assertEquals("recovery_record_corrupt", store(backend).read().failure().code)
    }

    @Test
    fun corruptCiphertextIsPreservedWithoutWritingAnEmptyEnvelope() {
        val backend = FakeEncryptedRecordBackend(throwCorruptRead = true)

        val failure = store(backend).read().failure()

        assertEquals("recovery_record_corrupt", failure.code)
        assertEquals(0, backend.writeCount)
        assertEquals("recovery_record_corrupt", store(backend).read().failure().code)
    }

    @Test
    fun structurallyInvalidLeaseCheckpointIsRejectedAsCorrupt() {
        val source = FakeEncryptedRecordBackend()
        store(source).beginStart(0, template(), replay()).success()
        val invalidCheckpoint = requireNotNull(source.record)
            .toString(Charsets.UTF_8)
            .replace("\"phase\":\"start_pending\"", "\"phase\":\"active_checkpoint\"")
            .toByteArray()
        val backend = FakeEncryptedRecordBackend(invalidCheckpoint)

        val failure = store(backend).read().failure()

        assertEquals("recovery_record_corrupt", failure.code)
        assertArrayEquals(invalidCheckpoint, backend.record)
        assertEquals("recovery_record_corrupt", store(backend).read().failure().code)
    }

    @Test
    fun generationOverflowRejectsStartWithoutPublishingARecord() {
        val backend = FakeEncryptedRecordBackend(
            AndroidRecoveryEnvelopeCodec.encode(
                AndroidRecoveryEnvelope.empty(bootCount = 7).copy(
                    intent = AndroidConnectionIntent.empty(7).copy(generation = Long.MAX_VALUE),
                ),
            ),
        )
        val before = backend.record?.copyOf()

        val failure = store(backend).beginStart(Long.MAX_VALUE, template(), replay()).failure()

        assertEquals("connection_intent_generation_exhausted", failure.code)
        assertTrue(before!!.contentEquals(requireNotNull(backend.record)))
    }

    @Test
    fun generationOverflowStillAllowsFailClosedStop() {
        val envelope = AndroidRecoveryEnvelope(
            formatVersion = ANDROID_RECOVERY_FORMAT,
            intent = AndroidConnectionIntent(
                generation = Long.MAX_VALUE,
                bootCount = 7,
                desiredActive = true,
                template = template(),
                retry = AndroidRetryState(),
            ),
            leaseTransaction = AndroidLeaseTransaction(
                generation = Long.MAX_VALUE,
                bootCount = 7,
                phase = LeasePhase.ACTIVE_CHECKPOINT,
                leaseId = "lease-1",
                stopOperationId = null,
                replay = replay(),
            ),
        )
        val backend = FakeEncryptedRecordBackend(AndroidRecoveryEnvelopeCodec.encode(envelope))

        val stopped = store(backend).setDesiredActive(Long.MAX_VALUE, false).success()

        assertFalse(stopped.intent.desiredActive)
        assertEquals(Long.MAX_VALUE, stopped.intent.generation)
        assertEquals(LeasePhase.STALE_CLEANUP, stopped.leaseTransaction?.phase)
    }

    @Test
    fun staleExpectedGenerationCannotOverwriteNewerState() {
        val backend = FakeEncryptedRecordBackend()
        val store = store(backend)
        store.beginStart(0, template(), replay()).success()
        val before = backend.record?.copyOf()

        val failure = store.recordLease(0, "lease-1").failure()

        assertEquals("connection_intent_generation_conflict", failure.code)
        assertTrue(before!!.contentEquals(requireNotNull(backend.record)))
    }

    @Test
    fun failedCommitNeverPublishesAnInMemoryTransition() {
        val backend = FakeEncryptedRecordBackend(failWrites = true)
        val store = store(backend)

        val failure = store.beginStart(0, template(), replay()).failure()

        assertEquals("recovery_record_write_failed", failure.code)
        assertNull(backend.record)
        backend.failWrites = false
        assertEquals(0, store.read().success().intent.generation)
    }

    @Test
    fun backendReadFailureReturnsAStableFailureInsteadOfThrowing() {
        val backend = FakeEncryptedRecordBackend(failReads = true)

        val failure = store(backend).read().failure()

        assertEquals("recovery_record_read_failed", failure.code)
    }

    @Test
    fun quickDesiredActiveMutationIsCasProtectedAndDurable() {
        val backend = FakeEncryptedRecordBackend()
        val store = store(backend)

        val enabled = store.setDesiredActive(0, true).success()
        val staleWrite = store.setDesiredActive(0, false).failure()
        val restored = store(backend).read().success()

        assertTrue(enabled.intent.desiredActive)
        assertEquals(1, enabled.intent.generation)
        assertEquals("connection_intent_generation_conflict", staleWrite.code)
        assertEquals(enabled, restored)
    }

    @Test
    fun stoppingAnIdleIntentAdvancesGenerationToTombstoneAQueuedStart() {
        val backend = FakeEncryptedRecordBackend()
        val store = store(backend)

        val stopped = store.setDesiredActive(0, false).success()

        assertFalse(stopped.intent.desiredActive)
        assertEquals(1L, stopped.intent.generation)
        assertEquals(stopped, store(backend).read().success())
    }

    @Test
    fun cancelCurrentIntentAtomicallyTombstonesTheLatestGeneration() {
        val backend = FakeEncryptedRecordBackend()
        val store = store(backend)
        store.beginStart(0, template(), replay()).success()

        val stopped = store.cancelCurrentIntent().success()

        assertFalse(stopped.intent.desiredActive)
        assertEquals(2L, stopped.intent.generation)
        assertEquals(2L, stopped.leaseTransaction?.generation)
        assertEquals(stopped, store(backend).read().success())
    }

    @Test
    fun failedBootMismatchCommitLeavesThePreviousRecordUntouched() {
        val backend = FakeEncryptedRecordBackend()
        store(backend, bootCount = 7).beginStart(0, template(), replay()).success()
        val before = requireNotNull(backend.record).copyOf()
        backend.failWrites = true

        val failure = store(backend, bootCount = 8).read().failure()

        assertEquals("recovery_record_write_failed", failure.code)
        assertTrue(before.contentEquals(requireNotNull(backend.record)))
    }

    @Test
    fun writeFailureAtEveryMutationBoundaryLeavesThePreviousRecordAuthoritative() {
        val backend = FakeEncryptedRecordBackend()
        val store = store(backend)
        store.beginStart(0, template(), replay()).success()
        failWithoutMutation(backend) { store.recordLease(1, "lease-1") }
        store.recordLease(1, "lease-1").success()
        failWithoutMutation(backend) { store.activateCheckpoint(1) }
        store.activateCheckpoint(1).success()
        failWithoutMutation(backend) { store.requireCleanup(1, "lease-1", "stop-operation") }
        store.requireCleanup(1, "lease-1", "stop-operation").success()
        failWithoutMutation(backend) { store.completeCleanup(1) }
    }

    @Test
    fun plaintextEnvelopeContainsNoCredentialOrTunnelConfigurationFields() {
        val backend = FakeEncryptedRecordBackend()
        store(backend).beginStart(0, template(), replay()).success()

        val plaintext = requireNotNull(backend.record).toString(Charsets.UTF_8).lowercase()
        listOf("configuration", "privatekey", "token", "credential", "installsecret").forEach {
            assertFalse("unexpected secret field $it", plaintext.contains(it))
        }
        assertTrue(plaintext.contains("requestfingerprint"))
    }

    @Test
    fun redundantRecoveryEnvelopePersistsControlIdentitiesWithoutConfigurationOrPrivateKey() {
        val backend = FakeEncryptedRecordBackend()
        val envelope = AndroidRecoveryEnvelope(
            formatVersion = ANDROID_RECOVERY_FORMAT,
            intent = AndroidConnectionIntent.empty(7),
            leaseTransaction = null,
            redundantTransaction = AndroidRedundantTransaction(
                desiredActive = true,
                template = template(),
                sessionId = "22222222-2222-4222-8222-222222222222",
                slotALeaseId = "lease-a",
                slotBLeaseId = "lease-b",
                localActiveLeaseId = "lease-b",
                standbyDesired = true,
                roleGeneration = 4,
                membershipGeneration = 9,
                startOperationId = "start-v2",
                startRequestFingerprint = "fingerprint-v2",
                candidateLeaseId = "candidate-lease",
                candidateSlot = RedundantSlot.A,
            ),
        )

        backend.write(AndroidRecoveryEnvelopeCodec.encode(envelope))
        val restored = store(backend).read().success()
        val plaintext = requireNotNull(backend.record).toString(Charsets.UTF_8).lowercase()

        assertEquals("lease-b", restored.redundantTransaction?.localActiveLeaseId)
        assertEquals("candidate-lease", restored.redundantTransaction?.candidateLeaseId)
        listOf("configuration", "privatekey").forEach {
            assertFalse("unexpected secret field $it", plaintext.contains(it))
        }
    }

    @Test
    fun pendingNativeSwitchRoundTripsWithoutPersistingTunnelConfiguration() {
        val backend = FakeEncryptedRecordBackend()
        val pending = redundantTransaction("v2-start").copy(
            retry = AndroidRedundantRetryState(
                pendingNativeSourceLeaseId = "lease-a",
                pendingNativeActiveLeaseId = "lease-b",
                pendingNativeActiveSlot = RedundantSlot.B,
                pendingNativeMembershipGeneration = 0,
                pendingNativeSwitchReason = "primary_unhealthy",
                pendingNativeSwitchAttempt = 2,
            ),
        )

        store(backend).beginRedundant(pending).success()
        val restored = requireNotNull(store(backend).read().success().redundantTransaction)
        val plaintext = requireNotNull(backend.record).toString(Charsets.UTF_8).lowercase()

        assertEquals(pending, restored)
        assertFalse(plaintext.contains("configuration"))
        assertFalse(plaintext.contains("privatekey"))
    }

    @Test
    fun redundantRecordWithoutPendingNativeFieldsRemainsReadable() {
        val backend = FakeEncryptedRecordBackend()
        store(backend).beginRedundant(redundantTransaction("v2-start")).success()
        val payload = org.json.JSONObject(
            requireNotNull(backend.record).toString(Charsets.UTF_8),
        )
        payload.getJSONObject("redundantTransaction").getJSONObject("retry").apply {
            remove("pendingNativeSourceLeaseId")
            remove("pendingNativeActiveLeaseId")
            remove("pendingNativeActiveSlot")
            remove("pendingNativeMembershipGeneration")
            remove("pendingNativeSwitchReason")
            remove("pendingNativeSwitchAttempt")
        }
        backend.record = payload.toString().toByteArray(Charsets.UTF_8)

        val restored = requireNotNull(store(backend).read().success().redundantTransaction)

        assertEquals(redundantTransaction("v2-start"), restored)
    }

    @Test
    fun legacyDisabledStandbyRecordReplaysReleaseButAcknowledgedRecordDoesNot() {
        val backend = FakeEncryptedRecordBackend()
        val disabled = redundantTransaction("v2-start").copy(
            standbyDesired = false,
            slotBLeaseId = null,
        )
        store(backend).beginRedundant(disabled).success()
        val payload = org.json.JSONObject(requireNotNull(backend.record).toString(Charsets.UTF_8))
        payload.getJSONObject("redundantTransaction").getJSONObject("retry")
            .remove("standbyReleasePending")
        backend.record = payload.toString().toByteArray(Charsets.UTF_8)

        val restored = requireNotNull(store(backend).read().success().redundantTransaction)
        assertTrue(restored.retry.standbyReleasePending)

        store(backend).updateRedundant("v2-start") {
            it.copy(retry = it.retry.copy(standbyReleasePending = false))
        }.success()
        assertFalse(requireNotNull(store(backend).read().success().redundantTransaction)
            .retry.standbyReleasePending)
    }

    @Test
    fun legacyEnabledStandbyRecordDoesNotQueueRelease() {
        val backend = FakeEncryptedRecordBackend()
        store(backend).beginRedundant(redundantTransaction("v2-start")).success()
        val payload = org.json.JSONObject(requireNotNull(backend.record).toString(Charsets.UTF_8))
        payload.getJSONObject("redundantTransaction").getJSONObject("retry")
            .remove("standbyReleasePending")
        backend.record = payload.toString().toByteArray(Charsets.UTF_8)

        val restored = requireNotNull(store(backend).read().success().redundantTransaction)
        assertFalse(restored.retry.standbyReleasePending)
    }

    @Test
    fun pendingNativeSwitchMustTargetTheRecordedMembershipAndSlot() {
        val invalid = redundantTransaction("v2-start").copy(
            retry = AndroidRedundantRetryState(
                pendingNativeSourceLeaseId = "lease-a",
                pendingNativeActiveLeaseId = "removed-lease",
                pendingNativeActiveSlot = RedundantSlot.B,
                pendingNativeMembershipGeneration = 0,
                pendingNativeSwitchReason = "primary_unhealthy",
            ),
        )

        val failure = store(FakeEncryptedRecordBackend()).beginRedundant(invalid).failure()

        assertEquals("redundant_recovery_invalid", failure.code)
    }

    @Test
    fun deferredStopAtomicallyClearsPendingNativeSwitch() {
        val store = store(FakeEncryptedRecordBackend())
        store.beginRedundant(redundantTransaction("v2-start").copy(
            retry = AndroidRedundantRetryState(
                pendingNativeSourceLeaseId = "lease-a",
                pendingNativeActiveLeaseId = "lease-b",
                pendingNativeActiveSlot = RedundantSlot.B,
                pendingNativeMembershipGeneration = 0,
                pendingNativeSwitchReason = "primary_unhealthy",
            ),
        )).success()

        val stopped = store.deferRedundantStop("v2-stop", "v2-start").success()
        val retry = requireNotNull(stopped.redundantTransaction).retry

        assertEquals(RedundantStopState.PENDING, retry.stopState)
        assertNull(retry.pendingNativeSourceLeaseId)
        assertNull(retry.pendingNativeActiveLeaseId)
        assertEquals(0, retry.pendingNativeSwitchAttempt)
    }

    @Test
    fun totalLossRestartRetainsV2ReserveChoiceAcrossProcessDeath() {
        for (reserve in listOf(true, false)) {
            val backend = FakeEncryptedRecordBackend()
            var recovery = store(backend)
            // Foreground sessions may have no reserve flag in their old template;
            // standbyDesired is authoritative after an in-session reserve change.
            recovery.beginRedundant(redundantTransaction("v2-start").copy(
                standbyDesired = reserve,
            )).success()
            recovery.prepareRedundantTotalLoss(
                "v2-start", AndroidStartReplay("replacement-start", 1, "old-fingerprint"),
            ).success()
            recovery.deferRedundantStop("v2-stop", "v2-start").success()
            assertTrue(recovery.completeRedundantStop("v2-stop", "v2-start")
                is RecoveryStoreResult.Failure)
            assertNull(recovery.read().success().leaseTransaction)
            recovery = store(backend)
            recovery.updateRedundant("v2-start") { transaction ->
                transaction.copy(retry = transaction.retry.copy(
                    stopState = RedundantStopState.ACKNOWLEDGED,
                ))
            }.success()
            backend.failWrites = true
            assertTrue(recovery.completeRedundantStop("v2-stop", "v2-start")
                is RecoveryStoreResult.Failure)
            backend.failWrites = false
            assertNotNull(store(backend).read().success().redundantTransaction)
            assertNull(store(backend).read().success().leaseTransaction)
            recovery.completeRedundantStop("v2-stop", "v2-start").success()
            val restored = store(backend).read().success()
            val selected = requireNotNull(restored.intent.template)
            val pending = requireNotNull(restored.leaseTransaction)
            val request = backgroundExactStartPayload(selected, pending, emptyList())
            assertEquals(2, request.getInt("recovery_contract_version"))
            assertEquals(1, request.getInt("redundancy_contract_version"))
            assertEquals(reserve, request.getBoolean("reserve_enabled"))
            assertEquals(reserve, selected.reserveEnabled)
            assertEquals("replacement-start", request.getString("operation_id"))
            assertTrue(request.getBoolean("require_measured_selection"))
            assertEquals(if (reserve)
                "03bf9fabd0f53c63b5ae673eeb6d8230126aa89ec3cc998ea419d74c1cf0c2d3"
            else "a476f93c67f4f7c4c0c8a5a6fa316b871ab11e653c5ec63d64d7d61543daf281",
                request.getString("request_fingerprint"))
            val refreshed = selected.copy(options = selected.options.copy(dns46DotExpiresAtUnix = 4_000_000_000))
            val allocated = redundantTransaction(pending.startOperationId).copy(
                template = refreshed, standbyDesired = reserve, startReserveEnabled = reserve,
                startRequestFingerprint = pending.replay.requestFingerprint,
            )
            recovery.promotePendingRedundant(pending, allocated).success()
            val resumed = store(backend).read().success()
            assertEquals(restored.intent.generation, resumed.intent.generation)
            assertEquals(refreshed, resumed.intent.template)
            assertEquals(allocated, resumed.redundantTransaction)
            assertNull(resumed.leaseTransaction)
        }
    }

    @Test
    fun totalLossReplayIsPersistedOnceAndPromotedOnlyAfterAcknowledgedCleanup() {
        val store = store(FakeEncryptedRecordBackend())
        store.beginRedundant(redundantTransaction("v2-start")).success()
        val replay = AndroidStartReplay("replacement-start", 1, "replacement-fingerprint")

        store.prepareRedundantTotalLoss("v2-start", replay).success()
        store.prepareRedundantTotalLoss(
            "v2-start",
            AndroidStartReplay("ignored-start", 1, "ignored-fingerprint"),
        ).success()
        val prepared = requireNotNull(store.read().success().redundantTransaction)
        assertTrue(prepared.retry.sessionStalledRecorded)
        assertEquals(replay, prepared.retry.totalLossRestartReplay)
        assertEquals(0L, prepared.retry.totalLossIntentGeneration)

        store.deferRedundantStop("v2-stop", "v2-start").success()
        store.updateRedundant("v2-start") { transaction ->
            transaction.copy(retry = transaction.retry.copy(
                stopState = RedundantStopState.ACKNOWLEDGED,
            ))
        }.success()
        val promoted = store.completeRedundantStop("v2-stop", "v2-start").success()

        assertNull(promoted.redundantTransaction)
        assertTrue(promoted.intent.desiredActive)
        assertEquals(1L, promoted.intent.generation)
        assertEquals(LeasePhase.START_PENDING, promoted.leaseTransaction?.phase)
        assertEquals(replay.startOperationId, promoted.leaseTransaction?.startOperationId)
        assertEquals(2, promoted.leaseTransaction?.replay?.contractVersion)
        assertEquals(true, promoted.intent.template?.reserveEnabled)
        assertEquals("redundant_total_loss_restart", promoted.intent.retry.pendingAction)
        assertEquals(
            "v2-start",
            promoted.intent.retry.redundantTotalLossSourceStartOperationId,
        )

        val admitted = store.clearPendingRetryAction(promoted.intent.generation).success()
        assertNull(admitted.intent.retry.pendingAction)
        assertNull(admitted.intent.retry.redundantTotalLossSourceStartOperationId)
    }

    @Test
    fun bootChangeCancelsTotalLossReplayWithoutLosingExactCleanupIdentity() {
        for (stopState in RedundantStopState.values()) {
            val backend = FakeEncryptedRecordBackend()
            val recovery = store(backend)
            recovery.beginRedundant(redundantTransaction("v2-start")).success()
            recovery.prepareRedundantTotalLoss(
                "v2-start", AndroidStartReplay("replacement-start", 2, "replacement-fingerprint"),
            ).success()
            if (stopState != RedundantStopState.NONE) {
                recovery.deferRedundantStop("original-stop", "v2-start").success()
                recovery.updateRedundant("v2-start") {
                    it.copy(retry = it.retry.copy(stopState = stopState))
                }.success()
            }

            val rebooted = store(backend, bootCount = 8)
            val stale = rebooted.read().success()
            val transaction = requireNotNull(stale.redundantTransaction)
            assertFalse(stale.intent.desiredActive)
            assertEquals(1L, stale.intent.generation)
            assertEquals(8L, stale.intent.bootCount)
            assertFalse(transaction.desiredActive)
            assertEquals("22222222-2222-4222-8222-222222222222", transaction.sessionId)
            assertEquals("lease-a", transaction.slotALeaseId)
            assertEquals("lease-b", transaction.slotBLeaseId)
            assertEquals("lease-a", transaction.localActiveLeaseId)
            assertEquals("v2-start", transaction.startOperationId)
            assertEquals("v2-fingerprint", transaction.startRequestFingerprint)
            assertEquals(template(), transaction.template)
            assertEquals(stopState, transaction.retry.stopState)
            assertEquals(if (stopState == RedundantStopState.NONE) null else "original-stop",
                transaction.stopOperationId)
            assertNull(transaction.retry.totalLossRestartReplay)
            assertNull(transaction.retry.totalLossIntentGeneration)
            assertNull(transaction.retry.totalLossSourceStartOperationId)
            assertFalse(transaction.retry.sessionStalledRecorded)
            assertNull(stale.leaseTransaction)
            val writes = backend.writeCount
            repeat(2) { assertEquals(stale, store(backend, bootCount = 8).read().success()) }
            assertEquals(writes, backend.writeCount)

            assertEquals("redundant_recovery_generation_conflict",
                rebooted.cancelRedundantIntentAndDeferStop("foreign-stop", "foreign-start")
                    .failure().code)
            assertEquals(stale, rebooted.read().success())
            assertTrue(rebooted.beginStart(stale.intent.generation, template(), replay())
                is RecoveryStoreResult.Failure)
            val stopped = rebooted.cancelRedundantIntentAndDeferStop("user-stop", "v2-start")
                .success()
            val stopId = if (stopState == RedundantStopState.NONE) "user-stop" else "original-stop"
            assertEquals(stopId, stopped.redundantTransaction?.stopOperationId)
            assertEquals("redundant_stop_not_acknowledged",
                rebooted.completeRedundantStop(stopId, "v2-start").failure().code)
            rebooted.updateRedundant("v2-start") {
                it.copy(retry = it.retry.copy(stopState = RedundantStopState.ACKNOWLEDGED))
            }.success()
            val completed = rebooted.completeRedundantStop(stopId, "v2-start").success()
            assertFalse(completed.intent.desiredActive)
            assertNull(completed.leaseTransaction)
            assertNull(completed.redundantTransaction)
            assertNull(completed.intent.retry.pendingAction)
        }
    }

    @Test
    fun bootChangeCancelsPendingRedundantSideEffectsBeforeCleanup() {
        val backend = FakeEncryptedRecordBackend()
        val recovery = store(backend)
        recovery.beginRedundant(redundantTransaction("v2-start").copy(
            candidateLeaseId = "lease-b",
            candidateSlot = RedundantSlot.B,
            retry = AndroidRedundantRetryState(
                roleObservationPending = true,
                pendingRoleLeaseId = "lease-a",
                pendingRoleReason = "primary_unhealthy",
                acquirePending = true,
                acquireOperationId = "acquire-operation",
                acquireReplaceLeaseId = "lease-b",
                standbyReleasePending = true,
                pendingNativeSourceLeaseId = "lease-a",
                pendingNativeActiveLeaseId = "lease-b",
                pendingNativeActiveSlot = RedundantSlot.B,
                pendingNativeMembershipGeneration = 0,
                pendingNativeSwitchReason = "primary_unhealthy",
                pendingNativeSwitchAttempt = 2,
            ),
        )).success()
        recovery.prepareRedundantTotalLoss(
            "v2-start", AndroidStartReplay("replacement-start", 2, "replacement-fingerprint"),
        ).success()

        val stale = store(backend, bootCount = 8).read().success()
        val transaction = requireNotNull(stale.redundantTransaction)
        assertFalse(transaction.desiredActive)
        assertEquals(AndroidRedundantRetryState(), transaction.retry)
        assertNull(transaction.candidateLeaseId)
        assertNull(transaction.candidateSlot)
        assertEquals("lease-a", transaction.slotALeaseId)
        assertEquals("lease-b", transaction.slotBLeaseId)
        assertEquals("lease-a", transaction.localActiveLeaseId)
        assertNull(transaction.stopOperationId)
    }

    @Test
    fun unavailableBootCancelsTotalLossReplayButRetainsCleanupAcrossRepeatedReads() {
        val backend = FakeEncryptedRecordBackend()
        val recovery = store(backend)
        recovery.beginRedundant(redundantTransaction("v2-start")).success()
        recovery.prepareRedundantTotalLoss(
            "v2-start", AndroidStartReplay("replacement-start", 2, "replacement-fingerprint"),
        ).success()
        recovery.deferRedundantStop("original-stop", "v2-start").success()

        repeat(2) {
            assertEquals("boot_identity_unavailable",
                store(backend, bootCount = null).read().failure().code)
            val persisted = AndroidRecoveryEnvelopeCodec.decode(requireNotNull(backend.record))
            assertFalse(persisted.intent.desiredActive)
            val transaction = requireNotNull(persisted.redundantTransaction)
            assertFalse(transaction.desiredActive)
            assertEquals("22222222-2222-4222-8222-222222222222", transaction.sessionId)
            assertEquals("lease-a", transaction.slotALeaseId)
            assertEquals("lease-b", transaction.slotBLeaseId)
            assertEquals("v2-start", transaction.startOperationId)
            assertEquals("original-stop", transaction.stopOperationId)
            assertEquals(AndroidRedundantRetryState(stopState = RedundantStopState.PENDING),
                transaction.retry)
            assertNull(persisted.leaseTransaction)
        }
        val stopped = store(backend, bootCount = 8)
            .cancelRedundantIntentAndDeferStop("ignored-stop", "v2-start").success()
        assertEquals("original-stop", stopped.redundantTransaction?.stopOperationId)
    }

    @Test
    fun failedTotalLossBootNormalizationPreservesTheLastValidJournalForRetry() {
        for (bootCount in listOf(8L, null)) {
            val backend = FakeEncryptedRecordBackend()
            val recovery = store(backend)
            recovery.beginRedundant(redundantTransaction("v2-start")).success()
            recovery.prepareRedundantTotalLoss(
                "v2-start", AndroidStartReplay("replacement-start", 2, "replacement-fingerprint"),
            ).success()
            recovery.deferRedundantStop("original-stop", "v2-start").success()
            val before = requireNotNull(backend.record).copyOf()
            val writes = backend.writeCount
            backend.failWrites = true

            repeat(2) {
                assertEquals("recovery_record_write_failed",
                    store(backend, bootCount).read().failure().code)
                assertTrue(before.contentEquals(requireNotNull(backend.record)))
            }
            assertEquals(writes + 2, backend.writeCount)
            backend.failWrites = false
            val stale = store(backend, bootCount = 8).read().success()
            assertFalse(stale.intent.desiredActive)
            assertEquals("original-stop", stale.redundantTransaction?.stopOperationId)
            assertNull(stale.redundantTransaction?.retry?.totalLossRestartReplay)
        }
    }

    @Test
    fun ordinaryRedundantBootChangeDisarmsTheSessionAndSameBootReadsRemainUnchanged() {
        val backend = FakeEncryptedRecordBackend()
        val current = store(backend).beginRedundant(redundantTransaction("v2-start")).success()
        val writes = backend.writeCount
        assertEquals(current, store(backend).read().success())
        assertEquals(writes, backend.writeCount)

        val stale = store(backend, bootCount = 8).read().success()
        assertFalse(stale.intent.desiredActive)
        assertEquals(redundantTransaction("v2-start").copy(desiredActive = false),
            stale.redundantTransaction)
        assertNull(stale.leaseTransaction)
    }

    @Test
    fun explicitRedundantStopWinsAndClearsEveryRestartAndSwitchFence() {
        val store = store(FakeEncryptedRecordBackend())
        store.beginRedundant(redundantTransaction("v2-start").copy(
            retry = AndroidRedundantRetryState(
                roleObservationPending = true,
                pendingRoleLeaseId = "lease-a",
                pendingRoleReason = "primary_unhealthy",
                pendingNativeSourceLeaseId = "lease-a",
                pendingNativeActiveLeaseId = "lease-b",
                pendingNativeActiveSlot = RedundantSlot.B,
                pendingNativeMembershipGeneration = 0,
                pendingNativeSwitchReason = "primary_unhealthy",
            ),
        )).success()
        store.prepareRedundantTotalLoss(
            "v2-start",
            AndroidStartReplay("replacement-start", 1, "replacement-fingerprint"),
        ).success()

        val stopped = store.cancelRedundantIntentAndDeferStop(
            "v2-stop",
            "v2-start",
        ).success()
        val transaction = requireNotNull(stopped.redundantTransaction)

        assertFalse(stopped.intent.desiredActive)
        assertFalse(transaction.desiredActive)
        assertEquals(RedundantStopState.PENDING, transaction.retry.stopState)
        assertNull(transaction.retry.totalLossRestartReplay)
        assertNull(transaction.retry.pendingNativeActiveLeaseId)
        assertFalse(transaction.retry.roleObservationPending)
        assertFalse(transaction.retry.sessionStalledRecorded)
    }

    @Test
    fun standaloneSessionStalledMarkerCannotBePersistedWithoutRestartReplay() {
        val invalid = redundantTransaction("v2-start").copy(
            retry = AndroidRedundantRetryState(sessionStalledRecorded = true),
        )

        val failure = store(FakeEncryptedRecordBackend()).beginRedundant(invalid).failure()

        assertEquals("redundant_recovery_invalid", failure.code)
    }

    @Test
    fun legacyStandaloneSessionStalledMarkerIsNormalizedToPendingDelivery() {
        val backend = FakeEncryptedRecordBackend()
        val recoveryStore = store(backend)
        recoveryStore.beginRedundant(redundantTransaction("v2-start")).success()
        val payload = org.json.JSONObject(
            requireNotNull(backend.record).toString(Charsets.UTF_8),
        )
        payload.getJSONObject("redundantTransaction").getJSONObject("retry")
            .put("sessionStalledRecorded", true)
        backend.record = payload.toString().toByteArray(Charsets.UTF_8)

        val restored = requireNotNull(store(backend).read().success().redundantTransaction)

        assertFalse(restored.retry.sessionStalledRecorded)
        assertNull(restored.retry.totalLossRestartReplay)
    }

    @Test
    fun explicitStopCanCancelAPromotedTotalLossRestartByItsSourceOperation() {
        val store = store(FakeEncryptedRecordBackend())
        store.beginRedundant(redundantTransaction("v2-start")).success()
        store.prepareRedundantTotalLoss(
            "v2-start",
            AndroidStartReplay("replacement-start", 1, "replacement-fingerprint"),
        ).success()
        store.deferRedundantStop("v2-stop", "v2-start").success()
        store.updateRedundant("v2-start") { transaction ->
            transaction.copy(retry = transaction.retry.copy(
                stopState = RedundantStopState.ACKNOWLEDGED,
            ))
        }.success()
        store.completeRedundantStop("v2-stop", "v2-start").success()

        val cancelled = store.cancelRedundantIntentAndDeferStop(
            "late-explicit-stop",
            "v2-start",
        ).success()

        assertFalse(cancelled.intent.desiredActive)
        assertNull(cancelled.redundantTransaction)
        assertNull(cancelled.leaseTransaction)
        assertNull(cancelled.intent.retry.pendingAction)
    }

    @Test
    fun legacyBeginStartIsRejectedWhileAV2TransactionOwnsTheEnvelope() {
        val backend = FakeEncryptedRecordBackend()
        val store = store(backend)
        store.beginRedundant(AndroidRedundantTransaction(
            desiredActive = true,
            template = template(),
            sessionId = "22222222-2222-4222-8222-222222222222",
            slotALeaseId = "lease-a",
            slotBLeaseId = "lease-b",
            localActiveLeaseId = "lease-a",
            standbyDesired = true,
            roleGeneration = 0,
            membershipGeneration = 0,
            startOperationId = "v2-start",
            startRequestFingerprint = "v2-fingerprint",
        )).success()

        assertEquals("connection_recovery_v2_owned", store.beginStart(0, template(), replay()).failure().code)
        assertEquals(
            "connection_recovery_v2_owned",
            store.restartTerminal(0, template(), replay(), "legacy-stop").failure().code,
        )
    }

    @Test
    fun deferredV2RevokeDurablyDisarmsAndRetainsTheSameStopOperationForAnOwnerReplay() {
        val store = store(FakeEncryptedRecordBackend())
        store.beginRedundant(AndroidRedundantTransaction(
            desiredActive = true,
            template = template(),
            sessionId = "22222222-2222-4222-8222-222222222222",
            slotALeaseId = "lease-a",
            slotBLeaseId = "lease-b",
            localActiveLeaseId = "lease-a",
            standbyDesired = true,
            roleGeneration = 0,
            membershipGeneration = 0,
            startOperationId = "v2-start",
            startRequestFingerprint = "v2-fingerprint",
        )).success()

        store.deferRedundantStop("v2-stop").success()
        val replay = requireNotNull(store.read().success().redundantTransaction)

        assertFalse(replay.desiredActive)
        assertEquals("v2-stop", replay.stopOperationId)
        assertEquals(RedundantStopState.PENDING, replay.retry.stopState)
    }

    @Test
    fun staleRedundantCleanupCannotFenceAReplacementTransaction() {
        val store = store(FakeEncryptedRecordBackend())
        store.beginRedundant(redundantTransaction("v2-start-b")).success()

        val rejected = store.deferRedundantStop(
            expectedStartOperationId = "v2-start-a",
            stopOperationId = "v2-stop-a",
        ).failure()
        val current = requireNotNull(store.read().success().redundantTransaction)

        assertEquals("redundant_recovery_generation_conflict", rejected.code)
        assertEquals("v2-start-b", current.startOperationId)
        assertTrue(current.desiredActive)
        assertNull(current.stopOperationId)
        assertEquals(RedundantStopState.NONE, current.retry.stopState)
    }

    @Test
    fun cleanupBlocksANewStartUntilTheTransactionIsConfirmedTerminal() {
        val backend = FakeEncryptedRecordBackend()
        val store = store(backend)
        store.beginStart(0, template(), replay()).success()
        store.recordLease(1, "lease-1").success()
        store.requireCleanup(1, "lease-1", "stop-operation").success()

        val failure = store.beginStart(1, template(), replay()).failure()

        assertEquals("connection_cleanup_pending", failure.code)
    }

    private fun failWithoutMutation(
        backend: FakeEncryptedRecordBackend,
        mutation: () -> RecoveryStoreResult<AndroidRecoveryEnvelope>,
    ) {
        val before = requireNotNull(backend.record).copyOf()
        backend.failWrites = true
        assertEquals("recovery_record_write_failed", mutation().failure().code)
        backend.failWrites = false
        assertTrue(before.contentEquals(requireNotNull(backend.record)))
    }

    private fun store(
        backend: FakeEncryptedRecordBackend,
        bootCount: Long? = 7,
    ) = AndroidRecoveryStore(backend, FakeBootIdentityProvider(bootCount))

    private fun template() = AndroidIntentTemplate(
        deviceId = "11111111-1111-4111-8111-111111111111",
        accountScope = "account-scope",
        layer = "stray",
        ticConnectionMode = "dynamic",
        routeMode = "standalone",
        egressMode = "ipv4",
        allowAlternate = true,
    )

    private fun replay() = AndroidStartReplay(
        startOperationId = "start-operation",
        contractVersion = 1,
        requestFingerprint = "fingerprint",
    )

    private fun redundantTransaction(startOperationId: String) = AndroidRedundantTransaction(
        desiredActive = true,
        template = template(),
        sessionId = "22222222-2222-4222-8222-222222222222",
        slotALeaseId = "lease-a",
        slotBLeaseId = "lease-b",
        localActiveLeaseId = "lease-a",
        standbyDesired = true,
        roleGeneration = 0,
        membershipGeneration = 0,
        startOperationId = startOperationId,
        startRequestFingerprint = "v2-fingerprint",
    )
}

private class FakeEncryptedRecordBackend(
    initialRecord: ByteArray? = null,
    var failWrites: Boolean = false,
    var failReads: Boolean = false,
    var throwCorruptRead: Boolean = false,
) : EncryptedRecordBackend {
    var record: ByteArray? = initialRecord?.copyOf()
    var writeCount: Int = 0

    override fun read(): ByteArray? {
        if (throwCorruptRead) throw EncryptedRecordCorruptException()
        if (failReads) throw IllegalStateException("read_failed")
        return record?.copyOf()
    }

    override fun write(plaintext: ByteArray): Boolean {
        writeCount += 1
        if (failWrites) return false
        record = plaintext.copyOf()
        return true
    }
}

private class FakeBootIdentityProvider(private val bootCount: Long?) : BootIdentityProvider {
    override fun bootCount(): Long? = bootCount
}

private fun <T> RecoveryStoreResult<T>.success(): T {
    assertTrue(this is RecoveryStoreResult.Success)
    return (this as RecoveryStoreResult.Success).value
}

private fun <T> RecoveryStoreResult<T>.failure(): RecoveryStoreResult.Failure {
    assertTrue(this is RecoveryStoreResult.Failure)
    return this as RecoveryStoreResult.Failure
}
