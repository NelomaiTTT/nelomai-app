package ru.nelomai.tunnel

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.json.JSONArray
import org.json.JSONObject
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

class BackgroundConnectionClientTest {
    @Test
    fun stopDuringRecoveryClosesRequestsWithoutWaitingForTheTimerOrRetryingOnWifi() {
        val template = AndroidIntentTemplate(DEVICE_ID, "account", "stray", "dynamic", "standalone", "ipv4", true)
        val transaction = AndroidLeaseTransaction(1, 1, LeasePhase.START_PENDING, null, null,
            AndroidStartReplay(OPERATION_ID, 1, FINGERPRINT))
        val servers = JSONArray()
        repeat(2) { i ->
            servers.put(JSONObject().put("candidate_id", "candidate-$i").put("layer", "stray")
                .put("region_label", "A").put("probe_url", "https://candidate$i.invalid/health")
                .put("expires_at", "2030-01-01T00:00:00Z"))
        }
        val transport = RecordingBackgroundTransport(JSONObject().put("candidates", servers))
        val stop = CompletableFuture<Unit>()
        val entered = CountDownLatch(2)
        val closed = CountDownLatch(2)
        val release = CountDownLatch(1)
        val calls = AtomicInteger()
        val cache = BackgroundCandidateProbeCache(deadlineMillis = 10_000, probe = { item, _, close ->
            calls.incrementAndGet()
            close.thenRun { closed.countDown() }
            entered.countDown()
            release.await(12, TimeUnit.SECONDS)
            BackgroundProbeResult(item.candidateId, 8.0, null, "1970-01-01T00:01:40Z")
        })
        val result = CompletableFuture.supplyAsync {
            runCatching {
                BackgroundOperationClient(transport).startExact(credential(), template, transaction,
                    alreadyIssued = false, probeCache = cache, cancellation = stop,
                    probeRoute = { BackgroundProbeRoute(if (stop.isDone) "wifi" else "mobile") })
            }.exceptionOrNull()
        }
        try {
            assertTrue(entered.await(2, TimeUnit.SECONDS))
            stop.complete(Unit)
            assertTrue(closed.await(2, TimeUnit.SECONDS))
            assertEquals("tunnel_start_cancelled", (result.get(2, TimeUnit.SECONDS) as? BackgroundConnectionException)?.code)
            assertEquals(2, calls.get())
            assertEquals(listOf("GET"), transport.methods)
        } finally {
            release.countDown()
            result.get(3, TimeUnit.SECONDS)
        }
    }

    @Test
    fun reorderedFreshTokensReuseOnlySuccessesWithoutExtendingExpiry() {
        val owner = NativeOwnerScope(1, "test", DEVICE_ID, "latest", "0.5.3", "0.5.3", 1, 1)
        val scope = BackgroundCandidateProbeCache.Scope(owner, "account", "panel", "standalone")
        val calls = AtomicInteger()
        var now = 100_000L
        val cache = BackgroundCandidateProbeCache(nowMillis = { now }, probe = { item, _, _ ->
            calls.incrementAndGet()
            val failed = item.candidateId == "old2"
            BackgroundProbeResult(item.candidateId, if (failed) null else 8.0,
                if (failed) "timeout" else null, java.time.Instant.ofEpochMilli(now).toString())
        })
        fun measure(token: String, order: List<Int>) = cache.measure("stray", "ipv4", "wifi",
            order.map { candidate(it, if (token == "old") 120 else 500).copy(candidateId = "$token$it") }, scope)
        measure("old", listOf(1, 2))
        now = 110_000L
        val next = measure("next", listOf(2, 1))
        assertEquals(3, calls.get())
        assertEquals(listOf("next2", "next1"), next.map { it.candidateId })
        assertEquals(listOf("1970-01-01T00:01:50Z", "1970-01-01T00:01:40Z"), next.map { it.measuredAt })
        assertTrue(next.all { it.failureCode == null })
        measure("more", listOf(1, 2))
        assertEquals(3, calls.get())
        now = 120_000L
        measure("last", listOf(2, 1))
        assertEquals(5, calls.get())
    }

    @Test
    fun repeatedStartReusesOnlyTheTimingAndSendsTheFreshCandidateToken() {
        val owner = NativeOwnerScope(1, "test", DEVICE_ID, "latest", "0.5.3", "0.5.3", 1, 1)
        val template = AndroidIntentTemplate(DEVICE_ID, "account", "tic", "dynamic", "via_tak", "ipv4", true)
        val calls = AtomicInteger()
        var onProbe: () -> Unit = {}
        var cache = BackgroundCandidateProbeCache(nowMillis = { 100_000L }, probe = { item, _, _ ->
            onProbe()
            BackgroundProbeResult(item.candidateId, calls.incrementAndGet().toDouble(), null, "1970-01-01T00:01:40Z")
        })
        fun start(index: Int, expected: Int, network: String = "wifi", endpoint: String = "a",
            session: NativeOwnerScope? = owner, after: String = network, planEpoch: String = "") {
            val token = "fresh-token-$index"
            val candidate = JSONObject().put("candidate_id", token).put("layer", "tic")
                .put("region_label", "A").put("probe_url", "https://$endpoint.invalid/health")
                .put("expires_at", "2030-01-01T00:00:00Z")
            val issued = JSONObject().put("configuration", "issued-config").put("connection", JSONObject()
                .put("lease_id", "issued-lease").put("layer", "tic").put("tic_connection_mode", "dynamic")
                .put("route_mode", "via_tak"))
            val transport = RecordingBackgroundTransport(JSONObject().put("candidates", JSONArray().put(candidate)), issued)
            val transaction = AndroidLeaseTransaction(index.toLong(), 1, LeasePhase.START_PENDING, null, null,
                AndroidStartReplay(java.util.UUID.randomUUID().toString(), 1, FINGERPRINT))
            var reads = 0
            BackgroundOperationClient(transport).startExact(credential(), template, transaction,
                alreadyIssued = false, probeCache = cache, probeOwner = session, planEpoch = planEpoch,
                probeRoute = { BackgroundProbeRoute(if (reads++ == 0) network else after) })
            assertEquals(listOf("GET", "POST"), transport.methods)
            val sent = requireNotNull(transport.payloads.last()).getJSONArray("probes").getJSONObject(0)
            assertEquals(token, sent.getString("candidate_id"))
            assertEquals(expected, calls.get())
            assertEquals(expected.toDouble(), sent.getDouble("latency_ms"), 0.0)
            assertEquals("1970-01-01T00:01:40Z", sent.getString("measured_at"))
        }
        start(1, 1)
        // Stop destroys the service even before Android recycles the VPN process.
        val retired = cache
        cache = retired.forNextService()
        retired.invalidateNetwork()
        repeat(2) { cache.invalidateNetwork(initialIdentity = "wifi") }
        start(2, 1)
        start(3, 2, network = "mobile")
        start(4, 3, network = "mobile", endpoint = "b")
        cache = cache.forNextService()
        start(5, 4, network = "mobile", endpoint = "b", session = owner.copy(sessionGeneration = 2))
        start(6, 5, network = "unavailable")
        start(7, 6, network = "unavailable")
        start(8, 7, session = null)
        start(9, 8, session = null)
        start(10, 9)
        cache.invalidateNetwork()
        start(11, 10)
        cache.invalidateNetwork(initialIdentity = "mobile")
        start(12, 11)
        // A handoff during the batch invalidates the first measurements
        // for the pending POST, not only for subsequent cache lookups.
        start(13, 13, network = "mobile", after = "wifi")
        start(14, 14, network = "mobile")
        start(15, 16, network = "mobile", after = "wifi")
        start(16, 17, network = "mobile")
        // The default and its properties have returned to A before either
        // snapshot can detect B. Only the callback has witnessed the change.
        val changes = AtomicInteger()
        onProbe = { if (changes.getAndIncrement() == 0) cache.invalidateNetwork() }
        start(17, 19, network = "wifi")
        assertEquals(2, changes.get())
        onProbe = { cache.invalidateNetwork() }
        val failure = runCatching { start(18, 21, network = "mobile") }.exceptionOrNull()
        assertEquals("server_probes_unavailable", (failure as? BackgroundConnectionException)?.code)
        assertEquals(21, calls.get())
        // A dropped clear does not invalidate this warm service's in-memory cache.
        // On rebind, even identical endpoints require a new measurement.
        onProbe = {}
        start(19, 22, planEpoch = "old")
        start(20, 22, planEpoch = "old")
        cache = cache.forNextService()
        start(21, 23, planEpoch = "new")
        start(22, 23, planEpoch = "new")
    }

    @Test
    fun lateMeasurementCannotRefillTheCacheAfterNetworkLoss() {
        val calls = AtomicInteger()
        lateinit var cache: BackgroundCandidateProbeCache
        cache = BackgroundCandidateProbeCache(nowMillis = { 100_000L }, probe = { item, _, _ ->
            if (calls.incrementAndGet() == 1) cache.invalidateNetwork()
            BackgroundProbeResult(item.candidateId, 12.0, null, "1970-01-01T00:01:40Z")
        })
        repeat(3) { cache.measure("stray", "ipv4", "wifi", listOf(candidate(1, expiresAtUnix = 400))) }
        assertEquals(2, calls.get())
    }

    @Test
    fun issuedConfigurationReplaySkipsCandidateLookupAndKeepsTheRequestIdentity() {
        val template = AndroidIntentTemplate(DEVICE_ID, "account", "stray", "dynamic", "standalone", "ipv4", true)
        val transaction = AndroidLeaseTransaction(1, 1, LeasePhase.START_PENDING, null, null,
            AndroidStartReplay(OPERATION_ID, 1, FINGERPRINT))
        val issued = JSONObject().put("configuration", "issued-config").put("connection", JSONObject()
            .put("lease_id", "issued-lease").put("layer", "stray").put("tic_connection_mode", "dynamic")
            .put("route_mode", "standalone"))
        val transport = RecordingBackgroundTransport(issued)
        val response = BackgroundOperationClient(transport).startExact(credential(), template, transaction,
            alreadyIssued = true, probeCache = BackgroundCandidateProbeCache(),
            probeRoute = { error("candidate selection in an issued operation") })

        assertEquals("issued-config", String(response.configuration))
        assertEquals(listOf("background/connections/start"), transport.endpoints)
        val payload = requireNotNull(transport.payloads.single())
        assertEquals(OPERATION_ID, payload.getString("operation_id"))
        assertEquals(FINGERPRINT, payload.getString("request_fingerprint"))
        assertTrue(payload.getBoolean("require_measured_selection"))
        assertEquals(0, payload.getJSONArray("probes").length())
    }

    @Test
    fun unissuedDynamicStartStillRequiresAReachableCandidate() {
        val template = AndroidIntentTemplate(DEVICE_ID, "account", "stray", "dynamic", "standalone", "ipv4", true)
        val transaction = AndroidLeaseTransaction(1, 1, LeasePhase.START_PENDING, null, null,
            AndroidStartReplay(OPERATION_ID, 1, FINGERPRINT))
        val candidate = JSONObject().put("candidate_id", "candidate-a").put("layer", "stray")
            .put("region_label", "A").put("probe_url", "https://candidate.invalid/health")
            .put("expires_at", "2030-01-01T00:00:00Z")
        val transport = RecordingBackgroundTransport(JSONObject().put("candidates", JSONArray().put(candidate)))
        val probeCalls = AtomicInteger()
        val probes = BackgroundCandidateProbeCache(probe = { server, _, _ ->
            probeCalls.incrementAndGet()
            BackgroundProbeResult(server.candidateId, null, "timeout", "2026-11-20T00:00:00Z")
        })

        val failure = runCatching {
            BackgroundOperationClient(transport).startExact(credential(), template, transaction,
                alreadyIssued = false, probeCache = probes, probeRoute = { BackgroundProbeRoute("wifi") })
        }.exceptionOrNull()
        assertEquals("server_probes_unavailable", (failure as? BackgroundConnectionException)?.code)
        assertEquals(1, probeCalls.get())
        assertEquals(listOf("background/server-candidates?layer=stray&egress_mode=ipv4"), transport.endpoints)
    }

    @Test
    fun redundantRecoveryHealthProbesEnforceTheSharedWireContract() {
        fun probe() = JSONObject().apply {
            put("kind", "dns_a")
            put("target_ipv4", "8.8.8.8")
            put("query_name", "nelomai.ru")
            put("timeout_ms", 4_000)
        }

        listOf(999L, 8_001L).forEach { timeoutMs ->
            assertRejected {
                redundantHealthProbeFromJson(probe().put("timeout_ms", timeoutMs))
            }
        }
        assertRejected {
            redundantHealthProbeFromJson(probe().put("target_ipv4", "08.8.8.8"))
        }
        assertRejected {
            redundantHealthProbeFromJson(probe().put("query_name", "Nelomai.ru"))
        }
    }

    @Test
    fun disabledSingleMemberRecoveryAcceptsNoHealthProbe() {
        val primaryLease = "10000000-0000-4000-8000-000000000001"
        val transaction = AndroidRedundantTransaction(
            desiredActive = true,
            template = AndroidIntentTemplate(
                DEVICE_ID, DEVICE_ID, "stray", "dynamic", "standalone", "ipv4", true,
            ),
            sessionId = "20000000-0000-4000-8000-000000000001",
            slotALeaseId = primaryLease,
            slotBLeaseId = null,
            localActiveLeaseId = primaryLease,
            standbyDesired = false,
            roleGeneration = 1,
            membershipGeneration = 1,
            startOperationId = OPERATION_ID,
            startRequestFingerprint = "a".repeat(64),
        )
        val payload = JSONObject().apply {
            put("connection", JSONObject().put("lease_id", primaryLease))
            put("configuration", "primary-config")
            put("redundancy", JSONObject().apply {
                put("session_id", transaction.sessionId)
                put("state", "disabled")
                put("role_generation", 1)
                put("membership_generation", 1)
                put("virtual_address_v4", "10.0.0.2/32")
                put("standby_desired", false)
                put("reason", "capability_disabled")
                put("standby", JSONObject.NULL)
            })
        }

        val recovered = redundantRecoveryTransportFromJson(payload, transaction)

        assertEquals(setOf(primaryLease), recovered.configurations.keys)
        assertTrue(recovered.healthProbes.isEmpty())
        recovered.configurations.values.forEach { it.fill(0) }
    }

    @Test
    fun degradedSingleMemberRecoveryRejectsMissingPrimaryHealthProbe() {
        val primaryLease = "10000000-0000-4000-8000-000000000001"
        val transaction = AndroidRedundantTransaction(
            desiredActive = true,
            template = AndroidIntentTemplate(
                DEVICE_ID, DEVICE_ID, "stray", "dynamic", "standalone", "ipv4", true,
            ),
            sessionId = "20000000-0000-4000-8000-000000000001",
            slotALeaseId = primaryLease,
            slotBLeaseId = null,
            localActiveLeaseId = primaryLease,
            standbyDesired = false,
            roleGeneration = 1,
            membershipGeneration = 1,
            startOperationId = OPERATION_ID,
            startRequestFingerprint = "a".repeat(64),
        )
        val payload = JSONObject().apply {
            put("connection", JSONObject().put("lease_id", primaryLease))
            put("configuration", "primary-config")
            put("redundancy", JSONObject().apply {
                put("session_id", transaction.sessionId)
                put("state", "degraded")
                put("role_generation", 1)
                put("membership_generation", 1)
                put("virtual_address_v4", "10.200.0.2/32")
                put("standby_desired", false)
                put("reason", "standby_released")
                put("standby", JSONObject.NULL)
            })
        }

        assertRejected { redundantRecoveryTransportFromJson(payload, transaction) }
    }

    private fun assertRejected(block: () -> Unit) {
        try {
            block()
            throw AssertionError("expected invalid redundant health probe")
        } catch (_: IllegalArgumentException) {
            // Expected.
        }
    }

    @Test
    fun redundantRecoveryReplayMapsCommittedCandidateBackToItsFixedSlot() {
        val oldA = "10000000-0000-4000-8000-000000000001"
        val activeB = "10000000-0000-4000-8000-000000000002"
        val candidateA = "10000000-0000-4000-8000-000000000003"
        val transaction = AndroidRedundantTransaction(
            desiredActive = true,
            template = AndroidIntentTemplate(
                deviceId = DEVICE_ID,
                accountScope = DEVICE_ID,
                layer = "stray",
                ticConnectionMode = "dynamic",
                routeMode = "standalone",
                egressMode = "ipv4",
                allowAlternate = true,
            ),
            sessionId = "20000000-0000-4000-8000-000000000001",
            slotALeaseId = oldA,
            slotBLeaseId = activeB,
            localActiveLeaseId = activeB,
            standbyDesired = true,
            roleGeneration = 3,
            membershipGeneration = 4,
            startOperationId = OPERATION_ID,
            startRequestFingerprint = "a".repeat(64),
            candidateLeaseId = candidateA,
            candidateSlot = RedundantSlot.A,
            retry = AndroidRedundantRetryState(
                acquirePending = true,
                acquireOperationId = PREPARE_ID,
                acquireReplaceLeaseId = oldA,
            ),
        )
        val probe = JSONObject().apply {
            put("kind", "dns_a")
            put("target_ipv4", "8.8.8.8")
            put("query_name", "nelomai.ru")
            put("timeout_ms", 4_000)
        }
        fun connection(leaseId: String) = JSONObject().put("lease_id", leaseId)
        val payload = JSONObject().apply {
            put("connection", connection(activeB))
            put("configuration", "primary-config")
            put("health_probe", probe)
            put("redundancy", JSONObject().apply {
                put("session_id", transaction.sessionId)
                put("state", "ready")
                put("role_generation", 3)
                put("membership_generation", 5)
                put("virtual_address_v4", "10.200.0.2/32")
                put("standby_desired", true)
                put("reason", JSONObject.NULL)
                put("standby", JSONObject().apply {
                    put("connection", connection(candidateA))
                    put("configuration", "candidate-config")
                    put("health_probe", probe)
                })
            })
        }

        val recovered = redundantRecoveryTransportFromJson(payload, transaction)

        assertEquals(candidateA, recovered.session.slotALeaseId)
        assertEquals(activeB, recovered.session.slotBLeaseId)
        assertEquals(activeB, recovered.session.activeLeaseId)
        assertEquals("10.200.0.2/32", recovered.virtualAddressV4)
        assertEquals(setOf(activeB, candidateA), recovered.configurations.keys)
        recovered.configurations.values.forEach { it.fill(0) }
    }

    @Test
    fun redundantBackgroundPayloadsUseTaskSixSessionContractsWithoutConfiguration() {
        val transaction = AndroidRedundantTransaction(
            desiredActive = true,
            template = AndroidIntentTemplate(
                deviceId = DEVICE_ID,
                accountScope = "account",
                layer = "stray",
                ticConnectionMode = "dynamic",
                routeMode = "standalone",
                egressMode = "ipv4",
                allowAlternate = true,
            ),
            sessionId = "20000000-0000-4000-8000-000000000001",
            slotALeaseId = "lease-a",
            slotBLeaseId = "lease-b",
            localActiveLeaseId = "lease-b",
            standbyDesired = true,
            roleGeneration = 1,
            membershipGeneration = 2,
            startOperationId = "start-v2",
            startRequestFingerprint = "fingerprint-v2",
            stopOperationId = "stop-v2",
        )

        val role = backgroundRedundantRolePayload(transaction, "primary_unhealthy")
        val stop = backgroundRedundantStopPayload(transaction, "lease-b")
        val degradedRelease = backgroundRedundantStandbyReleasePayload(transaction, null)
        val regularRelease = backgroundRedundantStandbyReleasePayload(transaction, "lease-a")

        assertEquals("lease-b", role.getString("active_lease_id"))
        assertEquals(2, stop.getInt("recovery_contract_version"))
        assertEquals(transaction.sessionId, stop.getString("session_id"))
        assertFalse(degradedRelease.has("inactive_lease_id"))
        assertEquals("lease-a", regularRelease.getString("inactive_lease_id"))
        assertFalse(role.has("configuration"))
        assertFalse(stop.has("configuration"))
    }

    @Test
    fun redundantStartUsesTheV2AndReserveContractFields() {
        val connection = QuickConnectionArgs().apply {
            layer = "stray"
            ticConnectionMode = "dynamic"
            routeMode = "standalone"
            egressMode = "ipv4"
            allowAlternate = true
        }
        val transaction = AndroidRedundantTransaction(
            desiredActive = true,
            template = AndroidIntentTemplate(
                DEVICE_ID, "account", "stray", "dynamic", "standalone", "ipv4", true,
            ),
            sessionId = "20000000-0000-4000-8000-000000000001",
            slotALeaseId = null,
            slotBLeaseId = null,
            localActiveLeaseId = null,
            standbyDesired = true,
            roleGeneration = 0,
            membershipGeneration = 0,
            startOperationId = OPERATION_ID,
            startRequestFingerprint = FINGERPRINT,
        )

        val payload = backgroundRedundantStartPayload(QuickTunnelTemplate(TunnelOptionsArgs(), connection), transaction)

        assertEquals(2, payload.getInt("recovery_contract_version"))
        assertEquals(1, payload.getInt("redundancy_contract_version"))
        assertTrue(payload.getBoolean("reserve_enabled"))
    }

    @Test
    fun redundantRecoveryReplaysTheOriginalReserveFlagAfterStandbyRelease() {
        val connection = QuickConnectionArgs().apply {
            layer = "stray"
            ticConnectionMode = "dynamic"
            routeMode = "standalone"
            egressMode = "ipv4"
            allowAlternate = true
        }
        val released = AndroidRedundantTransaction(
            desiredActive = true,
            template = AndroidIntentTemplate(
                DEVICE_ID, "account", "stray", "dynamic", "standalone", "ipv4", true,
            ),
            sessionId = "20000000-0000-4000-8000-000000000001",
            slotALeaseId = "30000000-0000-4000-8000-000000000001",
            slotBLeaseId = null,
            localActiveLeaseId = "30000000-0000-4000-8000-000000000001",
            standbyDesired = false,
            roleGeneration = 1,
            membershipGeneration = 2,
            startOperationId = OPERATION_ID,
            startRequestFingerprint = FINGERPRINT,
            startReserveEnabled = false,
        )

        val payload = backgroundRedundantStartPayload(
            QuickTunnelTemplate(TunnelOptionsArgs(), connection),
            released,
        )

        assertFalse(payload.getBoolean("reserve_enabled"))
    }

    @Test
    fun bindingPreflightCarriesOnlyPreferencesAndRejectsConfigurationResponses() {
        val payload = backgroundBindingPreferencesPayload(
            AndroidIntentTemplate(
                deviceId = "11111111-1111-4111-8111-111111111111",
                accountScope = "account-1",
                layer = "tic",
                ticConnectionMode = "personal",
                routeMode = "via_tak",
                egressMode = "prefer_ipv6",
                allowAlternate = true,
                syncBindingPreferences = true,
            ),
        )

        assertEquals(
            setOf("preferred_layer", "tic_connection_mode", "route_mode", "egress_mode"),
            payload.keys().asSequence().toSet(),
        )
        validateBackgroundBindingSyncResponse(JSONObject().put("ok", true))
        val rejected = runCatching {
            validateBackgroundBindingSyncResponse(
                JSONObject().put("ok", true).put("configuration", "secret"),
            )
        }.exceptionOrNull() as BackgroundConnectionException
        assertEquals("invalid_background_response", rejected.code)
    }
    @Test
    fun missingCapabilityEndpointIsAStableUnsupportedResponse() {
        assertEquals(
            "recovery_contract_unsupported",
            backgroundPanelErrorCode("background/capabilities", 404, "not_found"),
        )
    }

    @Test
    fun unstructuredServerFailureNormalizesToStableHttp5xx() {
        assertEquals(
            "http_5xx",
            backgroundPanelErrorCode("background/connections/stop", 503, null),
        )
    }

    @Test
    fun normalizedServerFailurePreservesRetryAfter() {
        val error = backgroundPanelException(
            endpoint = "background/connections/stop",
            status = 503,
            panelCode = null,
            retryAfterHeader = "17",
        )

        assertEquals("http_5xx", error.code)
        assertEquals("17", error.retryAfterHeader)
    }

    @Test
    fun onlyLogoutFinalizationConflictCarriesAnIntegerGenerationFloor() {
        val endpoint = "background/auth/logout-finalize"
        fun error(rawFloor: Any?) = backgroundPanelException(
            endpoint, 409, "operation_id_conflict", null, rawFloor,
        )

        assertEquals(51L, error(51).logoutGenerationFloor)
        assertEquals(51L, error(51L).logoutGenerationFloor)
        for (invalid in listOf(null, 0, -1, "51", 51.5, Int.MAX_VALUE)) {
            assertNull(error(invalid).logoutGenerationFloor)
        }
        assertNull(backgroundPanelException(endpoint, 503, "operation_id_conflict", null, 51).logoutGenerationFloor)
        assertNull(backgroundPanelException(endpoint, 409, "other_conflict", null, 51).logoutGenerationFloor)
        assertNull(backgroundPanelException("background/connections/stop", 409, "operation_id_conflict", null, 51)
            .logoutGenerationFloor)
    }

    @Test
    fun structuredServerFailurePreservesThePanelCode() {
        assertEquals(
            "connection_stop_failed",
            backgroundPanelErrorCode(
                "background/connections/stop",
                503,
                "connection_stop_failed",
            ),
        )
    }

    @Test
    fun stableUnsupportedCapabilityRefreshPersistsADisabledSnapshot() {
        val previous = BackgroundCapabilitySnapshot(7, enabled = true, expiresAtUnix = 100)

        val refreshed = refreshBackgroundCapability(previous, nowUnix = 200) {
            throw BackgroundConnectionException("recovery_contract_unsupported")
        }

        assertEquals(7, refreshed.revision)
        assertFalse(refreshed.enabled)
        assertEquals(200, refreshed.expiresAtUnix)
    }

    @Test
    fun transportFailureDoesNotBecomeACapabilityDowngrade() {
        try {
            refreshBackgroundCapability(null, nowUnix = 200) {
                throw BackgroundConnectionException("background_transport_unavailable")
            }
            fail("transport failure must remain retryable")
        } catch (error: BackgroundConnectionException) {
            assertEquals("background_transport_unavailable", error.code)
        }
    }

    @Test
    fun recoveredSessionDebugOutputRedactsBothTokens() {
        val result = BackgroundSessionRecoveryResult("{\"access_token\":\"secret-access\",\"refresh_token\":\"secret-refresh\"}")

        assertFalse(result.toString().contains("secret-access"))
        assertFalse(result.toString().contains("secret-refresh"))
        assertTrue(result.toString().contains("<redacted>"))
    }

    @Test
    fun uiAuthenticatedProvisionPersistsStagedTokenBeforeActivationWithoutAnActiveToken() {
        val store = BackgroundCredentialStore(ProvisionCredentialBackend())
        var pendingWasDurableAtActivation = false

        val provisioned = provisionBackgroundCredential(
            store = store,
            request = BackgroundUiProvisionRequest(
                expectedRevision = 0,
                deviceId = DEVICE_ID,
                panelBase = "https://nelomai.test",
                accessToken = "ui-access-token",
                installSecret = INSTALL_SECRET,
                installGeneration = 1,
                capability = BackgroundCapabilitySnapshot(1, true, 500),
            ),
            nowUnix = 100,
            operationIds = { PREPARE_ID to ACTIVATE_ID },
            prepare = { credential, prepareId, activateId, installSecret ->
                assertEquals("ui-access-token", credential.token)
                assertEquals(PREPARE_ID, prepareId)
                assertEquals(ACTIVATE_ID, activateId)
                assertEquals(INSTALL_SECRET, installSecret)
                pendingToken()
            },
            activate = { _, pending, _ ->
                pendingWasDurableAtActivation =
                    store.read().successProvisionEnvelope().pending == pending
                BackgroundActivationResult(2, 10_000)
            },
        )

        assertTrue(pendingWasDurableAtActivation)
        assertEquals("staged-token", provisioned.active?.token)
        assertNull(provisioned.pending)
    }

    @Test
    fun finalizedOfflineLogoutSurvivesFailedReplacementAndProcessRecreationUntilPromotion() {
        val backend = ProvisionCredentialBackend()
        var store = BackgroundCredentialStore(backend)
        val configured = store.configure(
            0,
            BackgroundCredentialProvision(
                DEVICE_ID,
                "https://nelomai.test",
                "old-background-token",
                10_000,
                INSTALL_SECRET,
                1,
                BackgroundCapabilitySnapshot(1, true, 500),
            ),
        ).successProvisionEnvelope()
        val pendingLogout = store.beginLogout(
            configured.revision,
            LOGOUT_ID,
            1,
        ).successProvisionEnvelope()
        val finalized = store.finalizeLogout(
            pendingLogout.revision,
            LOGOUT_ID,
        ).successProvisionEnvelope()

        store = BackgroundCredentialStore(backend)
        var replacementPendingWasRecoverable = false
        try {
            provisionBackgroundCredential(
                store,
                uiProvisionRequest(finalized.revision).copy(
                    installSecret = "replacement-install-secret",
                    installGeneration = 2,
                ),
                100,
                { PREPARE_ID to ACTIVATE_ID },
                { _, _, _, _ -> pendingToken() },
                { _, _, _ ->
                    replacementPendingWasRecoverable = hasRecoverableBackgroundCredential(
                        store.read().successProvisionEnvelope(),
                    )
                    throw BackgroundConnectionException("activation_not_applied")
                },
            )
            fail("failed replacement must surface its authoritative activation result")
        } catch (error: BackgroundConnectionException) {
            assertEquals("activation_not_applied", error.code)
        }
        assertTrue(replacementPendingWasRecoverable)

        store = BackgroundCredentialStore(backend)
        val afterFailure = store.read().successProvisionEnvelope()
        assertEquals(BackgroundLogoutPhase.FINALIZED, afterFailure.logoutState?.phase)
        assertNull(afterFailure.active)
        assertNull(afterFailure.pending)
        assertNull(afterFailure.reservation)

        val promoted = provisionBackgroundCredential(
            store,
            uiProvisionRequest(afterFailure.revision).copy(
                installSecret = "replacement-install-secret",
                installGeneration = 2,
            ),
            100,
            { SECOND_PREPARE_ID to SECOND_ACTIVATE_ID },
            { _, prepareId, activationId, _ ->
                pendingToken(prepareId, activationId)
            },
            { _, _, _ -> BackgroundActivationResult(2, 10_000) },
        )

        assertEquals("staged-token", promoted.active?.token)
        assertNull(promoted.logoutState)
        assertEquals(2L, promoted.installGeneration)
    }

    @Test
    fun rotatingProvisionAuthenticatesActivationWithTheStagedToken() {
        val store = BackgroundCredentialStore(ProvisionCredentialBackend())
        val configured = store.configure(
            expectedRevision = 0,
            provision = BackgroundCredentialProvision(
                deviceId = DEVICE_ID,
                panelBase = "https://nelomai.test",
                token = "old-active-token",
                expiresAtUnix = 10_000,
                installSecret = INSTALL_SECRET,
                installGeneration = 1,
                capability = BackgroundCapabilitySnapshot(1, true, 500),
            ),
        ).successProvisionEnvelope()

        provisionBackgroundCredential(
            store = store,
            request = uiProvisionRequest(configured.revision),
            nowUnix = 100,
            operationIds = { PREPARE_ID to ACTIVATE_ID },
            prepare = { _, _, _, _ -> pendingToken() },
            activate = { credential, pending, _ ->
                assertEquals(pending.token, credential.token)
                assertEquals(pending.stagedExpiresAtUnix, credential.expiresAtUnix)
                BackgroundActivationResult(2, 10_000)
            },
        )
    }

    @Test
    fun pendingActivationPersistsAuthoritativeDowngradeBeforeReplay() {
        val store = BackgroundCredentialStore(ProvisionCredentialBackend())
        val configured = store.configure(
            expectedRevision = 0,
            provision = BackgroundCredentialProvision(
                deviceId = DEVICE_ID,
                panelBase = "https://nelomai.test",
                token = "old-active-token",
                expiresAtUnix = 10_000,
                installSecret = INSTALL_SECRET,
                installGeneration = 1,
                capability = BackgroundCapabilitySnapshot(1, true, 500),
            ),
        ).successProvisionEnvelope()
        store.reserveMutation(
            configured.revision,
            PREPARE_ID,
            DEVICE_ID,
            500,
            100,
            ACTIVATE_ID,
        ).successProvisionEnvelope()
        store.savePendingToken(configured.revision, PREPARE_ID, pendingToken(), 100)
            .successProvisionEnvelope()

        val provisioned = provisionBackgroundCredential(
            store = store,
            request = uiProvisionRequest(
                configured.revision,
                BackgroundCapabilitySnapshot(2, enabled = false, expiresAtUnix = 110),
            ),
            nowUnix = 105,
            operationIds = { throw AssertionError("pending replay must reuse operation ids") },
            prepare = { _, _, _, _ ->
                throw AssertionError("pending replay must not prepare another token")
            },
            activate = { _, _, _ -> BackgroundActivationResult(2, 10_000) },
        )

        assertEquals("staged-token", provisioned.active?.token)
        assertNull(provisioned.pending)
        assertEquals(2L, provisioned.capability?.revision)
        assertFalse(provisioned.capability?.enabled ?: true)
    }

    @Test
    fun recoveryFallsBackToTheOldActiveTokenAfterAuthoritativePendingDiscard() {
        val store = BackgroundCredentialStore(ProvisionCredentialBackend())
        val configured = store.configure(
            0,
            BackgroundCredentialProvision(
                DEVICE_ID,
                "https://nelomai.test",
                "old-active-token",
                10_000,
                INSTALL_SECRET,
                1,
                BackgroundCapabilitySnapshot(1, true, 500),
            ),
        ).successProvisionEnvelope()
        store.reserveMutation(
            configured.revision,
            PREPARE_ID,
            DEVICE_ID,
            500,
            100,
            ACTIVATE_ID,
        ).successProvisionEnvelope()
        store.savePendingToken(configured.revision, PREPARE_ID, pendingToken(), 100)
            .successProvisionEnvelope()

        val credential = backgroundCredentialForSessionRecovery(store) { envelope ->
            store.discardNotApplied(envelope.revision, ACTIVATE_ID)
                .successProvisionEnvelope()
            throw BackgroundConnectionException("activation_not_applied")
        }

        assertEquals("old-active-token", credential.token)
    }

    @Test
    fun initialPendingDiscardPreservesActivationNotAppliedForNormalAuthFallback() {
        val store = BackgroundCredentialStore(ProvisionCredentialBackend())
        val reserved = store.reserveProvision(
            0,
            provisionReservation(),
            PREPARE_ID,
            ACTIVATE_ID,
            500,
            100,
        ).successProvisionEnvelope()
        store.savePendingToken(reserved.revision, PREPARE_ID, pendingToken(), 100)
            .successProvisionEnvelope()

        try {
            backgroundCredentialForSessionRecovery(store) { envelope ->
                store.discardNotApplied(envelope.revision, ACTIVATE_ID)
                    .successProvisionEnvelope()
                throw BackgroundConnectionException("activation_not_applied")
            }
            fail("initial pending discard must fall back to normal authentication")
        } catch (error: BackgroundConnectionException) {
            assertEquals("activation_not_applied", error.code)
        }
    }

    @Test
    fun expiredUiProvisionReservationStartsANewPrepareOperation() {
        val store = BackgroundCredentialStore(ProvisionCredentialBackend())
        val reserved = store.reserveProvision(
            0,
            provisionReservation(),
            PREPARE_ID,
            ACTIVATE_ID,
            expiresAtUnix = 101,
            nowUnix = 100,
        ).successProvisionEnvelope()

        val provisioned = provisionBackgroundCredential(
            store = store,
            request = uiProvisionRequest(reserved.revision),
            nowUnix = 150,
            operationIds = { SECOND_PREPARE_ID to SECOND_ACTIVATE_ID },
            prepare = { _, prepareId, activateId, _ ->
                assertEquals(SECOND_PREPARE_ID, prepareId)
                assertEquals(SECOND_ACTIVATE_ID, activateId)
                pendingToken(prepareId, activateId)
            },
            activate = { _, _, _ -> BackgroundActivationResult(2, 10_000) },
        )

        assertEquals("staged-token", provisioned.active?.token)
    }

    @Test
    fun freshUiCapabilityUnblocksReplacementOfAnExpiredPrepareReservation() {
        val store = BackgroundCredentialStore(ProvisionCredentialBackend())
        val reserved = store.reserveProvision(
            0,
            provisionReservation(
                BackgroundCapabilitySnapshot(1, enabled = true, expiresAtUnix = 101),
            ),
            PREPARE_ID,
            ACTIVATE_ID,
            expiresAtUnix = 101,
            nowUnix = 100,
        ).successProvisionEnvelope()

        val provisioned = provisionBackgroundCredential(
            store = store,
            request = uiProvisionRequest(
                reserved.revision,
                BackgroundCapabilitySnapshot(2, enabled = true, expiresAtUnix = 500),
            ),
            nowUnix = 150,
            operationIds = { SECOND_PREPARE_ID to SECOND_ACTIVATE_ID },
            prepare = { _, prepareId, activateId, _ ->
                pendingToken(prepareId, activateId)
            },
            activate = { _, _, _ -> BackgroundActivationResult(2, 10_000) },
        )

        assertEquals(2L, provisioned.capability?.revision)
        assertEquals("staged-token", provisioned.active?.token)
    }

    @Test
    fun capabilityDowngradeDiscardsUncommittedReservationWithoutAnotherPrepare() {
        val store = BackgroundCredentialStore(ProvisionCredentialBackend())
        val configured = store.configure(
            0,
            BackgroundCredentialProvision(
                DEVICE_ID,
                "https://nelomai.test",
                "old-active-token",
                10_000,
                INSTALL_SECRET,
                1,
                BackgroundCapabilitySnapshot(1, true, 500),
            ),
        ).successProvisionEnvelope()
        val reserved = store.reserveMutation(
            configured.revision,
            PREPARE_ID,
            DEVICE_ID,
            500,
            100,
            ACTIVATE_ID,
        ).successProvisionEnvelope()
        var prepareCalls = 0

        try {
            provisionBackgroundCredential(
                store = store,
                request = uiProvisionRequest(
                    reserved.revision,
                    BackgroundCapabilitySnapshot(2, false, 500),
                ),
                nowUnix = 110,
                operationIds = { SECOND_PREPARE_ID to SECOND_ACTIVATE_ID },
                prepare = { _, _, _, _ ->
                    prepareCalls += 1
                    pendingToken()
                },
                activate = { _, _, _ -> BackgroundActivationResult(2, 10_000) },
            )
            fail("capability downgrade must stop an uncommitted prepare")
        } catch (error: BackgroundConnectionException) {
            assertEquals("background_credential_capability_unavailable", error.code)
        }

        val downgraded = store.read().successProvisionEnvelope()
        assertEquals(0, prepareCalls)
        assertFalse(downgraded.capability?.enabled ?: true)
        assertNull(downgraded.reservation)
        assertEquals("old-active-token", downgraded.active?.token)
    }

    @Test
    fun capabilityDowngradeWithoutMutationPersistsLocallyWithoutNetworkCalls() {
        val store = BackgroundCredentialStore(ProvisionCredentialBackend())
        store.configure(
            0,
            BackgroundCredentialProvision(
                DEVICE_ID,
                "https://nelomai.test",
                "old-active-token",
                10_000,
                INSTALL_SECRET,
                1,
                BackgroundCapabilitySnapshot(1, true, 500),
            ),
        ).successProvisionEnvelope()
        var operationIdCalls = 0
        var prepareCalls = 0
        var activateCalls = 0

        val downgraded = provisionBackgroundCredential(
            store = store,
            request = uiProvisionRequest(
                expectedRevision = 1,
                capability = BackgroundCapabilitySnapshot(2, false, 500),
            ),
            nowUnix = 110,
            operationIds = {
                operationIdCalls += 1
                SECOND_PREPARE_ID to SECOND_ACTIVATE_ID
            },
            prepare = { _, _, _, _ ->
                prepareCalls += 1
                pendingToken()
            },
            activate = { _, _, _ ->
                activateCalls += 1
                BackgroundActivationResult(2, 10_000)
            },
        )

        assertEquals(2L, downgraded.capability?.revision)
        assertFalse(downgraded.capability?.enabled ?: true)
        assertEquals("old-active-token", downgraded.active?.token)
        assertNull(downgraded.reservation)
        assertNull(downgraded.pending)
        assertEquals(0, operationIdCalls)
        assertEquals(0, prepareCalls)
        assertEquals(0, activateCalls)
    }

    @Test
    fun capabilityOnlyDowngradeRejectsADifferentInstallIdentity() {
        val store = BackgroundCredentialStore(ProvisionCredentialBackend())
        store.configure(
            0,
            BackgroundCredentialProvision(
                DEVICE_ID,
                "https://nelomai.test",
                "old-active-token",
                10_000,
                INSTALL_SECRET,
                1,
                BackgroundCapabilitySnapshot(1, true, 500),
            ),
        ).successProvisionEnvelope()

        try {
            provisionBackgroundCredential(
                store = store,
                request = uiProvisionRequest(
                    expectedRevision = 1,
                    capability = BackgroundCapabilitySnapshot(2, false, 500),
                ).copy(installSecret = "different-install-secret"),
                nowUnix = 110,
                operationIds = { throw AssertionError("identity conflict must not mint IDs") },
                prepare = { _, _, _, _ ->
                    throw AssertionError("identity conflict must not prepare")
                },
                activate = { _, _, _ ->
                    throw AssertionError("identity conflict must not activate")
                },
            )
            fail("a different install identity must not mutate the capability")
        } catch (error: BackgroundConnectionException) {
            assertEquals("background_credential_mutation_conflict", error.code)
        }

        val persisted = store.read().successProvisionEnvelope()
        assertEquals(1L, persisted.capability?.revision)
        assertTrue(persisted.capability?.enabled ?: false)
    }

    @Test
    fun equalRevisionDowngradeBlocksResumedUiProvision() {
        val store = BackgroundCredentialStore(ProvisionCredentialBackend())
        val reserved = store.reserveProvision(
            0,
            provisionReservation(
                BackgroundCapabilitySnapshot(1, enabled = true, expiresAtUnix = 500),
            ),
            PREPARE_ID,
            ACTIVATE_ID,
            expiresAtUnix = 500,
            nowUnix = 100,
        ).successProvisionEnvelope()
        val downgraded = store.updateCapability(
            reserved.revision,
            BackgroundCapabilitySnapshot(1, enabled = false, expiresAtUnix = 110),
        ).successProvisionEnvelope()
        var prepareCalls = 0

        try {
            provisionBackgroundCredential(
                store = store,
                request = uiProvisionRequest(
                    downgraded.revision,
                    BackgroundCapabilitySnapshot(1, enabled = true, expiresAtUnix = 500),
                ),
                nowUnix = 105,
                operationIds = { SECOND_PREPARE_ID to SECOND_ACTIVATE_ID },
                prepare = { _, _, _, _ ->
                    prepareCalls += 1
                    pendingToken()
                },
                activate = { _, _, _ -> BackgroundActivationResult(2, 10_000) },
            )
            fail("equal-revision downgrade must stop a resumed prepare")
        } catch (error: BackgroundConnectionException) {
            assertEquals("background_credential_capability_unavailable", error.code)
        }

        val persisted = store.read().successProvisionEnvelope()
        assertEquals(0, prepareCalls)
        assertFalse(persisted.capability?.enabled ?: true)
        assertNull(persisted.reservation)
    }

    @Test
    fun expiredStoredCapabilityBlocksServicePrepareFromAnExistingReservation() {
        val store = BackgroundCredentialStore(ProvisionCredentialBackend())
        val configured = store.configure(
            0,
            BackgroundCredentialProvision(
                DEVICE_ID,
                "https://nelomai.test",
                "old-active-token",
                10_000,
                INSTALL_SECRET,
                1,
                BackgroundCapabilitySnapshot(1, true, 101),
            ),
        ).successProvisionEnvelope()
        val reserved = store.reserveMutation(
            configured.revision,
            PREPARE_ID,
            DEVICE_ID,
            500,
            100,
            ACTIVATE_ID,
        ).successProvisionEnvelope()
        var prepareCalls = 0

        try {
            prepareBackgroundTokenDurably(
                store,
                reserved,
                requireNotNull(reserved.active),
                INSTALL_SECRET,
                nowUnix = 150,
                operationIds = { SECOND_PREPARE_ID to SECOND_ACTIVATE_ID },
                prepare = { _, _, _, _ ->
                    prepareCalls += 1
                    pendingToken()
                },
            )
            fail("expired capability must block a service prepare")
        } catch (error: BackgroundConnectionException) {
            assertEquals("background_credential_capability_unavailable", error.code)
        }

        assertEquals(0, prepareCalls)
        assertEquals(PREPARE_ID, store.read().successProvisionEnvelope().reservation?.mutationId)
    }

    @Test
    fun authoritativePrepareConflictReplacesOnlyTheUncommittedReservation() {
        val store = BackgroundCredentialStore(ProvisionCredentialBackend())
        val reserved = store.reserveProvision(
            0,
            provisionReservation(),
            PREPARE_ID,
            ACTIVATE_ID,
            expiresAtUnix = 500,
            nowUnix = 100,
        ).successProvisionEnvelope()
        var prepareCalls = 0

        val provisioned = provisionBackgroundCredential(
            store = store,
            request = uiProvisionRequest(reserved.revision),
            nowUnix = 110,
            operationIds = { SECOND_PREPARE_ID to SECOND_ACTIVATE_ID },
            prepare = { _, prepareId, activateId, _ ->
                prepareCalls += 1
                if (prepareCalls == 1) {
                    assertEquals(PREPARE_ID, prepareId)
                    throw BackgroundConnectionException("operation_id_conflict")
                }
                assertEquals(SECOND_PREPARE_ID, prepareId)
                pendingToken(prepareId, activateId)
            },
            activate = { _, _, _ -> BackgroundActivationResult(2, 10_000) },
        )

        assertEquals(2, prepareCalls)
        assertEquals("staged-token", provisioned.active?.token)
    }

    @Test
    fun typedCredentialRotationUsesExactOperationIdsAndInstallSecret() {
        val transport = RecordingBackgroundTransport(
            JSONObject().apply {
                put("token", "staged-token")
                put("staged_expires_at", "2026-08-29T12:00:00Z")
                put("token_generation", 2)
                put("prepare_operation_id", PREPARE_ID)
                put("activation_operation_id", ACTIVATE_ID)
            },
            JSONObject().apply {
                put("token_generation", 2)
                put("active_expires_at", "2026-09-29T12:00:00Z")
            },
        )
        val client = BackgroundOperationClient(transport)

        val prepared = client.prepareToken(credential(), PREPARE_ID, ACTIVATE_ID, INSTALL_SECRET)
        val activated = client.activateToken(credential(), prepared, INSTALL_SECRET)

        assertEquals("staged-token", prepared.token)
        assertEquals(2, activated.tokenGeneration)
        assertEquals(listOf("background/token/prepare", "background/token/activate"), transport.endpoints)
        assertEquals(PREPARE_ID, transport.payloads[0]?.getString("prepare_operation_id"))
        assertEquals(ACTIVATE_ID, transport.payloads[1]?.getString("activation_operation_id"))
        assertEquals(INSTALL_SECRET, transport.payloads[0]?.getString("install_secret"))
        assertEquals(INSTALL_SECRET, transport.payloads[1]?.getString("install_secret"))
    }

    @Test
    fun uiPrepareUsesBearerAuthorizationInsteadOfTheExpiredDeviceToken() {
        val transport = RecordingBackgroundTransport(JSONObject().apply {
            put("token", "staged-token")
            put("staged_expires_at", "2026-08-29T12:00:00Z")
            put("token_generation", 2)
            put("prepare_operation_id", PREPARE_ID)
            put("activation_operation_id", ACTIVATE_ID)
        })

        BackgroundOperationClient(transport).prepareTokenWithBearer(
            credential().copy(token = "ui-access-token"),
            PREPARE_ID,
            ACTIVATE_ID,
            INSTALL_SECRET,
        )

        assertEquals(listOf(BackgroundAuthorization.BEARER), transport.authorizations)
    }

    @Test
    fun typedCapabilityAndCandidatesUseDeviceAuthenticatedGets() {
        val transport = RecordingBackgroundTransport(
            JSONObject().apply {
                put("revision", 7)
                put("expires_at", "2026-08-29T12:00:00Z")
                put("connection_intent_recovery_v1", true)
                put("android_hot_standby_v1", true)
            },
            JSONObject().apply {
                put("candidates", JSONArray().put(JSONObject().apply {
                    put("candidate_id", "candidate-1")
                    put("layer", "tic")
                    put("region_label", "Moscow")
                    put("probe_url", "https://probe.example/health")
                    put("expires_at", "2026-08-29T12:00:00Z")
                }))
            },
        )
        val client = BackgroundOperationClient(transport)

        val capability = client.capabilities(credential())
        val candidates = client.serverCandidates(credential(), "tic", "prefer_ipv6")

        assertTrue(capability.enabled)
        assertTrue(capability.reserveEnabled)
        assertEquals(7, capability.revision)
        assertEquals("candidate-1", candidates.single().candidateId)
        assertEquals(listOf("GET", "GET"), transport.methods)
        assertEquals(
            "background/server-candidates?layer=tic&egress_mode=prefer_ipv6",
            transport.endpoints[1],
        )
    }

    @Test
    fun serverCandidateResponseEnforcesTheInclusiveTwentyMaximum() {
        fun response(count: Int): JSONObject {
            val candidates = JSONArray()
            (1..count).forEach { index ->
                candidates.put(JSONObject().apply {
                    put("candidate_id", "candidate-token-123456789$index")
                    put("layer", "stray")
                    put("region_label", "Region $index")
                    put("probe_url", "https://probe$index.example/health")
                    put("expires_at", "2026-08-29T12:00:00Z")
                })
            }
            return JSONObject().put("candidates", candidates)
        }

        assertEquals(
            20,
            BackgroundOperationClient(RecordingBackgroundTransport(response(20)))
                .serverCandidates(credential(), "stray", "ipv4").size,
        )

        try {
            BackgroundOperationClient(RecordingBackgroundTransport(response(21)))
                .serverCandidates(credential(), "stray", "ipv4")
            fail("a server response above the contract maximum must fail closed")
        } catch (error: BackgroundConnectionException) {
            assertEquals("invalid_background_response", error.code)
        }
    }

    @Test
    fun enabledCapabilityRejectsANonPositiveRevision() {
        for (revision in listOf(0L, -1L)) {
            val transport = RecordingBackgroundTransport(
                JSONObject().apply {
                    put("revision", revision)
                    put("expires_at", "2026-08-29T12:00:00Z")
                    put("connection_intent_recovery_v1", true)
                },
            )

            try {
                BackgroundOperationClient(transport).capabilities(credential())
                fail("enabled capability with revision $revision must fail closed")
            } catch (error: BackgroundConnectionException) {
                assertEquals("invalid_background_response", error.code)
            }
        }
    }

    @Test
    fun logoutSupersededIsExplicitAndCannotClaimCleanupWork() {
        for ((code, jobs, valid) in listOf(
            Triple("background_logout_superseded", 0, true),
            Triple("background_logout_superseded", 1, false),
            Triple("unknown_logout_result", 0, false),
        )) {
            val transport = RecordingBackgroundTransport(JSONObject().apply {
                put("code", code)
                put("cleanup_jobs", jobs)
            })
            try {
                val result = BackgroundOperationClient(transport).finalizeLogout(
                    credential(), DEVICE_ID, 4, LOGOUT_ID, INSTALL_SECRET,
                )
                assertTrue(valid)
                assertEquals("background_logout_superseded", result.code)
                assertEquals(0, result.cleanupJobs)
            } catch (error: BackgroundConnectionException) {
                if (valid) throw error
                assertEquals("invalid_background_response", error.code)
            }
        }
    }

    @Test
    fun reconcileAndLogoutFinalizePreserveImmutableSignature() {
        val transport = RecordingBackgroundTransport(
            JSONObject().apply {
                put("state", "applying")
                put("cancel_requested", true)
                put("retry_count", 3)
            },
            JSONObject().apply {
                put("code", "device_revoked_cleanup_accepted")
                put("cleanup_jobs", 2)
            },
        )
        val client = BackgroundOperationClient(transport)

        val reconciled = client.reconcile(
            credential(), OPERATION_ID, "start", 1, FINGERPRINT, cancelIfAbsent = true,
        )
        val finalized = client.finalizeLogout(
            credential(), DEVICE_ID, 4, LOGOUT_ID, INSTALL_SECRET,
        )

        assertEquals("applying", reconciled.state)
        assertTrue(reconciled.cancelRequested)
        assertEquals(2, finalized.cleanupJobs)
        assertEquals(FINGERPRINT, transport.payloads[0]?.getString("request_fingerprint"))
        assertEquals(4L, transport.payloads[1]?.getLong("install_generation"))
        assertEquals(LOGOUT_ID, transport.payloads[1]?.getString("operation_id"))
    }

    @Test
    fun cleanupStopAlwaysUsesTheDurableCallerOperationId() {
        val transport = RecordingBackgroundTransport(JSONObject())
        val client = BackgroundOperationClient(transport)

        client.stop(credential(), "lease-1", OPERATION_ID)

        assertEquals("background/connections/stop", transport.endpoints.single())
        assertEquals(OPERATION_ID, transport.payloads.single()?.getString("operation_id"))
        assertEquals("lease-1", transport.payloads.single()?.getString("lease_id"))
        assertFalse(requireNotNull(transport.payloads.single()).has("failure_code"))
    }

    @Test
    fun stalledCleanupStopCarriesTheTypedDataPlaneFailure() {
        val transport = RecordingBackgroundTransport(JSONObject())

        BackgroundOperationClient(transport).stop(
            credential(),
            "lease-1",
            OPERATION_ID,
            "tunnel_data_plane_stalled",
        )

        assertEquals(
            "tunnel_data_plane_stalled",
            transport.payloads.single()?.getString("failure_code"),
        )
    }

    @Test
    fun recoveryStartCarriesMeasuredProbesAndImmutableSignature() {
        val template = QuickTunnelTemplate(
            TunnelOptionsArgs(),
            QuickConnectionArgs().apply {
                leaseId = ""
                layer = "stray"
                ticConnectionMode = "dynamic"
                routeMode = "standalone"
                egressMode = "ipv4"
                allowAlternate = true
            },
        )
        val payload = backgroundStartPayload(
            template,
            OPERATION_ID,
            listOf(
                BackgroundProbeResult(
                    "candidate-token-1234567890",
                    latencyMillis = 12.5,
                    failureCode = null,
                    measuredAt = "2026-08-29T12:00:00Z",
                ),
            ),
            contractVersion = 1,
            requestFingerprint = FINGERPRINT,
        )

        assertEquals(true, payload.getBoolean("require_measured_selection"))
        assertEquals(1, payload.getInt("recovery_contract_version"))
        assertEquals(FINGERPRINT, payload.getString("request_fingerprint"))
        assertEquals(12.5, payload.getJSONArray("probes").getJSONObject(0).getDouble("latency_ms"), 0.0)
    }

    @Test
    fun recoveryStartRejectsMoreThanTwentyProbesBeforeSerialization() {
        val template = QuickTunnelTemplate(
            TunnelOptionsArgs(),
            QuickConnectionArgs().apply {
                layer = "stray"
                ticConnectionMode = "dynamic"
                routeMode = "standalone"
                egressMode = "ipv4"
                allowAlternate = true
            },
        )
        val probes = (1..21).map { index ->
            BackgroundProbeResult(
                "candidate-token-123456789$index",
                latencyMillis = 10.0,
                failureCode = null,
                measuredAt = "2026-08-29T12:00:00Z",
            )
        }

        assertEquals(
            20,
            backgroundStartPayload(
                template,
                OPERATION_ID,
                probes.take(20),
                contractVersion = 1,
                requestFingerprint = FINGERPRINT,
            ).getJSONArray("probes").length(),
        )

        try {
            backgroundStartPayload(
                template,
                OPERATION_ID,
                probes,
                contractVersion = 1,
                requestFingerprint = FINGERPRINT,
            )
            fail("an oversized probe request must not be serialized")
        } catch (error: BackgroundConnectionException) {
            assertEquals("invalid_background_response", error.code)
        }
    }

    @Test
    fun personalTicSkipsMeasuredCandidates() {
        assertFalse(requiresMeasuredCandidateSelection("tic", "personal"))
        assertTrue(requiresMeasuredCandidateSelection("tic", "dynamic"))
        assertTrue(requiresMeasuredCandidateSelection("stray", "dynamic"))
        assertFalse(
            requiresMeasuredCandidateSelection(
                "stray",
                "dynamic",
                allowAlternate = false,
            ),
        )
    }

    @Test
    fun allTwentyProbesStartBeforeAnyResponseAndEachGetsThreeSeconds() {
        val active = AtomicInteger(0)
        val maximum = AtomicInteger(0)
        val entered = CountDownLatch(20)
        val release = CountDownLatch(1)
        val timeoutValues = mutableListOf<Int>()
        val cache = BackgroundCandidateProbeCache(
            nowMillis = { 1_000L },
            probe = { candidate, timeoutMillis, _ ->
                synchronized(timeoutValues) { timeoutValues += timeoutMillis }
                val current = active.incrementAndGet()
                maximum.updateAndGet { previous -> maxOf(previous, current) }
                entered.countDown()
                check(release.await(2, TimeUnit.SECONDS))
                active.decrementAndGet()
                BackgroundProbeResult(
                    candidate.candidateId,
                    latencyMillis = 10.0,
                    failureCode = null,
                    measuredAt = "1970-01-01T00:00:01Z",
                )
            },
        )
        val candidates = (1..20).map { index -> candidate(index, expiresAtUnix = 400) }
        var results: List<BackgroundProbeResult>? = null
        val measurement = Thread {
            results = cache.measure("stray", "ipv4", "network-a", candidates)
        }.apply { start() }

        try {
            assertTrue(entered.await(1, TimeUnit.SECONDS))
            assertEquals(20, maximum.get())
        } finally {
            release.countDown()
            measurement.join(2_000L)
        }

        assertFalse(measurement.isAlive)
        assertEquals(candidates.map { it.candidateId }, results?.map { it.candidateId })
        assertEquals(List(20) { 3_000 }, timeoutValues)
    }

    @Test fun entirelyFailedProbesAreMeasuredAgainOnTheSameNetwork() {
        var calls = 0
        val cache = BackgroundCandidateProbeCache(nowMillis = { 1_000L }, probe = { item, _, _ ->
            calls++
            BackgroundProbeResult(item.candidateId, if (calls == 1) null else 12.0,
                if (calls == 1) "timeout" else null, "1970-01-01T00:00:01Z")
        })
        val candidates = listOf(candidate(1, expiresAtUnix = 400))
        assertEquals("timeout", cache.measure("tic", "ipv4", "same", candidates).single().failureCode)
        assertEquals(12.0, cache.measure("tic", "ipv4", "same", candidates).single().latencyMillis)
        assertEquals(2, calls)
        cache.measure("tic", "ipv4", "same", candidates)
        assertEquals(2, calls)
    }

    @Test
    fun oversizedCandidateBatchIsRejectedBeforeAnyProbeIsAllocated() {
        var probeCalls = 0
        val cache = BackgroundCandidateProbeCache(
            nowMillis = { 1_000L },
            probe = { candidate, _, _ ->
                probeCalls += 1
                BackgroundProbeResult(
                    candidate.candidateId,
                    latencyMillis = 10.0,
                    failureCode = null,
                    measuredAt = "1970-01-01T00:00:01Z",
                )
            },
        )

        try {
            cache.measure(
                "stray",
                "ipv4",
                "network-a",
                (1..21).map { candidate(it, expiresAtUnix = 400) },
            )
            fail("an oversized candidate batch must not allocate probes")
        } catch (error: BackgroundConnectionException) {
            assertEquals("invalid_background_response", error.code)
        }
        assertEquals(0, probeCalls)
    }

    @Test
    fun candidateProbeBatchAcceptsExactlyTwenty() {
        val probeCalls = AtomicInteger(0)
        val cache = BackgroundCandidateProbeCache(
            nowMillis = { 1_000L },
            probe = { candidate, _, _ ->
                probeCalls.incrementAndGet()
                BackgroundProbeResult(
                    candidate.candidateId,
                    latencyMillis = 10.0,
                    failureCode = null,
                    measuredAt = "1970-01-01T00:00:01Z",
                )
            },
        )

        val results = cache.measure(
            "stray",
            "ipv4",
            "network-a",
            (1..20).map { candidate(it, expiresAtUnix = 400) },
        )

        assertEquals(20, results.size)
        assertEquals(20, probeCalls.get())
    }

    @Test
    fun lastProbeGetsItsOwnDeadlineEvenWhenTheFirstOneAlreadyTimedOut() {
        val firstCancelled = CountDownLatch(1)
        val first = candidate(1, expiresAtUnix = 400)
        val last = candidate(2, expiresAtUnix = 400)
        // Delay dispatch of the second endpoint until the first request has
        // expired. No request should lose time waiting for another worker.
        val candidates = object : AbstractList<BackgroundServerCandidate>() {
            override val size = 2
            override fun get(index: Int): BackgroundServerCandidate {
                if (index == 0) return first
                check(firstCancelled.await(2, TimeUnit.SECONDS))
                return last
            }
        }
        val cache = BackgroundCandidateProbeCache(
            nowMillis = { 1_000L },
            deadlineMillis = 200,
            probe = { item, _, _ ->
                if (item == first) {
                    try {
                        Thread.sleep(5_000)
                    } catch (interrupted: InterruptedException) {
                        firstCancelled.countDown()
                        throw interrupted
                    }
                }
                BackgroundProbeResult(item.candidateId, 10.0, null, "1970-01-01T00:00:01Z")
            },
        )
        val results = cache.measure("stray", "ipv4", "network-a", candidates)
        assertEquals("timeout", results.first().failureCode)
        assertEquals(10.0, results.last().latencyMillis)
    }

    @Test
    fun interruptingTheBatchClosesEveryActiveRequestAndDoesNotCacheIt() {
        val candidates = (1..20).map { candidate(it, expiresAtUnix = 400) }
        val entered = CountDownLatch(candidates.size)
        val closed = CountDownLatch(candidates.size)
        val stopped = CountDownLatch(1)
        val attempts = AtomicInteger()
        val cache = BackgroundCandidateProbeCache(
            nowMillis = { 1_000L },
            probe = { item, _, cancelled ->
                if (attempts.incrementAndGet() <= candidates.size) {
                    cancelled.thenRun { closed.countDown() }
                    entered.countDown()
                    Thread.sleep(5_000)
                }
                BackgroundProbeResult(item.candidateId, 10.0, null, "1970-01-01T00:00:01Z")
            },
        )
        val caller = Thread {
            try {
                cache.measure("stray", "ipv4", "network-a", candidates)
            } catch (_: InterruptedException) {
                stopped.countDown()
            }
        }
        caller.start()
        try {
            assertTrue(entered.await(2, TimeUnit.SECONDS))
        } finally {
            caller.interrupt()
            caller.join(1_000)
        }
        assertFalse(caller.isAlive)
        assertEquals(0L, stopped.count)
        assertTrue(closed.await(1, TimeUnit.SECONDS))
        val retry = cache.measure("stray", "ipv4", "network-a", candidates)
        assertEquals(40, attempts.get())
        assertTrue(retry.all { it.latencyMillis == 10.0 })
    }

    @Test
    fun blockingDisconnectDoesNotExtendAnotherRequestsDeadline() {
        val release = CountDownLatch(1)
        val closing = CountDownLatch(2)
        val cache = BackgroundCandidateProbeCache(
            nowMillis = { 1_000L },
            deadlineMillis = 200,
            probe = { item, _, cancelled ->
                cancelled.thenRun {
                    closing.countDown()
                    release.await(2, TimeUnit.SECONDS)
                }
                Thread.sleep(500)
                BackgroundProbeResult(item.candidateId, 500.0, null, "1970-01-01T00:00:01Z")
            },
        )
        val results = try {
            cache.measure("stray", "ipv4", "network-a", (1..2).map { candidate(it, expiresAtUnix = 400) })
        } finally {
            release.countDown()
        }
        assertEquals(listOf("timeout", "timeout"), results.map { it.failureCode })
        assertTrue(closing.await(1, TimeUnit.SECONDS))
    }

    @Test
    fun slowProbesTimeOutConcurrentlyAndCannotHideTheLastReachableServer() {
        val candidates = (1..20).map { candidate(it, expiresAtUnix = 400) }
        val startedProbes = AtomicInteger()
        val closed = CountDownLatch(19)
        val cache = BackgroundCandidateProbeCache(
            nowMillis = { 1_000L },
            deadlineMillis = 200,
            probe = { candidate, _, cancelled ->
                startedProbes.incrementAndGet()
                cancelled.thenRun { closed.countDown() }
                if (candidate != candidates.last()) Thread.sleep(2_000)
                BackgroundProbeResult(
                    candidate.candidateId,
                    latencyMillis = 10.0,
                    failureCode = null,
                    measuredAt = "1970-01-01T00:00:01Z",
                )
            },
        )
        val started = System.nanoTime()

        val results = cache.measure(
            "stray",
            "ipv4",
            "network-deadline",
            candidates,
        )

        val elapsedMillis = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started)
        assertTrue("elapsed=$elapsedMillis", elapsedMillis in 150L..1_200L)
        assertEquals(20, startedProbes.get())
        assertTrue(closed.await(1, TimeUnit.SECONDS))
        assertEquals(candidates.map { it.candidateId }, results.map { it.candidateId })
        assertTrue(results.dropLast(1).all { it.failureCode == "timeout" })
        assertEquals(10.0, results.last().latencyMillis)
    }

    @Test
    fun probeCacheExpiresAtFiveMinutesOrEarliestCandidateAndInvalidatesOnNetworkChange() {
        var nowMillis = 100_000L
        var probeCalls = 0
        val cache = BackgroundCandidateProbeCache(
            nowMillis = { nowMillis },
            probe = { candidate, _, _ ->
                probeCalls += 1
                BackgroundProbeResult(
                    candidate.candidateId,
                    latencyMillis = 7.0,
                    failureCode = null,
                    measuredAt = "1970-01-01T00:01:40Z",
                )
            },
        )
        val candidates = listOf(candidate(1, expiresAtUnix = 120))

        cache.measure("stray", "ipv4", "network-a", candidates)
        cache.measure("stray", "ipv4", "network-a", candidates)
        assertEquals(1, probeCalls)

        nowMillis = 121_000L
        cache.measure("stray", "ipv4", "network-a", candidates)
        assertEquals(2, probeCalls)

        cache.invalidateNetwork()
        cache.measure("stray", "ipv4", "network-b", candidates)
        assertEquals(3, probeCalls)
    }

    @Test
    fun prepareRejectsMismatchedEchoWithoutPublishingToken() {
        val client = BackgroundOperationClient(RecordingBackgroundTransport(
            JSONObject().apply {
                put("token", "staged-token")
                put("staged_expires_at", "2026-08-29T12:00:00Z")
                put("token_generation", 2)
                put("prepare_operation_id", OPERATION_ID)
                put("activation_operation_id", ACTIVATE_ID)
            },
        ))

        try {
            client.prepareToken(credential(), PREPARE_ID, ACTIVATE_ID, INSTALL_SECRET)
            fail("mismatched operation echo must fail")
        } catch (error: BackgroundConnectionException) {
            assertEquals("invalid_background_response", error.code)
        }
    }

    @Test
    fun backgroundStartFailureIsReportedBeforeLeaseCleanupRuns() {
        val events = mutableListOf<String>()
        var scheduledCleanup: (() -> Unit)? = null

        scheduleBackgroundStartFailure(
            scheduleCleanup = { task ->
                events += "cleanup_scheduled"
                scheduledCleanup = task
            },
            cleanupLease = { events += "lease_cleaned" },
            notifyFailure = { events += "failure_reported" },
            completeOperation = { events += "operation_completed" },
            onCleanupFailure = { fail("cleanup must not fail") },
        )

        assertEquals(listOf("failure_reported", "cleanup_scheduled"), events)
        assertNotNull(scheduledCleanup)

        scheduledCleanup?.invoke()

        assertEquals(
            listOf(
                "failure_reported",
                "cleanup_scheduled",
                "lease_cleaned",
                "operation_completed",
            ),
            events,
        )
    }

    @Test
    fun failedLeaseCleanupStillCompletesTheBackgroundOperation() {
        val events = mutableListOf<String>()

        scheduleBackgroundStartFailure(
            scheduleCleanup = { task -> task() },
            cleanupLease = {
                events += "cleanup_started"
                error("panel unavailable")
            },
            notifyFailure = { events += "failure_reported" },
            completeOperation = { events += "operation_completed" },
            onCleanupFailure = { events += "cleanup_failed" },
        )

        assertEquals(
            listOf(
                "failure_reported",
                "cleanup_started",
                "cleanup_failed",
                "operation_completed",
            ),
            events,
        )
    }

    @Test
    fun cleanupFailureLoggingCannotLeaveTheBackgroundOperationLocked() {
        val events = mutableListOf<String>()
        var scheduledCleanup: (() -> Unit)? = null

        scheduleBackgroundStartFailure(
            scheduleCleanup = { task -> scheduledCleanup = task },
            cleanupLease = { error("panel unavailable") },
            notifyFailure = { events += "failure_reported" },
            completeOperation = { events += "operation_completed" },
            onCleanupFailure = { error("logger unavailable") },
        )

        scheduledCleanup?.invoke()

        assertEquals(listOf("failure_reported", "operation_completed"), events)
    }

    @Test
    fun rejectedLeaseCleanupSchedulingStillCompletesTheBackgroundOperation() {
        val events = mutableListOf<String>()

        scheduleBackgroundStartFailure(
            scheduleCleanup = {
                events += "cleanup_rejected"
                error("executor unavailable")
            },
            cleanupLease = { fail("rejected cleanup must not run") },
            notifyFailure = { events += "failure_reported" },
            completeOperation = { events += "operation_completed" },
            onCleanupFailure = { events += "cleanup_failed" },
        )

        assertEquals(
            listOf(
                "failure_reported",
                "cleanup_rejected",
                "cleanup_failed",
                "operation_completed",
            ),
            events,
        )
    }

    @Test
    fun backgroundStartTreatsEveryNonRunningResultAsFailure() {
        assertNull(backgroundStartFailureCode(SessionState.RUNNING))
        assertEquals("connection_start_failed", backgroundStartFailureCode(SessionState.FAILED))
        assertEquals("connection_start_failed", backgroundStartFailureCode(SessionState.STOPPED))
    }

    @Test
    fun currentPanelPolicyReplacesCachedPackagesAndRoutes() {
        val fallback = TunnelOptionsArgs().apply {
            splitActive = true
            excludedPackages = arrayListOf("old.package")
            splitTunnelRoutes = arrayListOf("198.51.100.0/24")
            dnsServers = arrayListOf("9.9.9.9", "149.112.112.112")
            dns46DotHostname = "dns.nelomai.ru"
            dns46DotEndpointIpv4s = arrayListOf("93.184.216.34")
            dns46DotExpiresAtUnix = 4_000_000_000
        }
        val payload = JSONObject().apply {
            put("enabled", true)
            put("mode", "exclude_selected")
            put("exclude_local_networks", false)
            put("mandatory_excluded_packages", JSONArray(listOf("mandatory.package")))
            put("selected_packages", JSONArray(listOf("selected.package", "missing.package")))
            put("excluded_ipv4_cidrs", JSONArray(listOf("203.0.113.0/24")))
            put("address_rules", JSONArray().apply {
                put(JSONObject(mapOf("kind" to "ipv4", "value" to "192.0.2.10")))
                put(JSONObject(mapOf("kind" to "domain", "value" to "example.test")))
            })
        }

        val options = backgroundTunnelOptions(
            payload,
            setOf("mandatory.package", "selected.package"),
            fallback,
        ) { listOf("192.0.2.20/32") }

        assertTrue(options.splitActive)
        assertEquals(
            listOf("mandatory.package", "selected.package"),
            options.excludedPackages,
        )
        assertTrue(options.includedPackages.isEmpty())
        assertEquals(
            listOf("203.0.113.0/24", "192.0.2.10/32", "192.0.2.20/32"),
            options.splitTunnelRoutes,
        )
        assertFalse(options.excludeLocalNetworks)
        assertEquals(listOf("9.9.9.9", "149.112.112.112"), options.dnsServers)
        for (policy in listOf(payload, JSONObject().put("enabled", false))) {
            val applied = backgroundTunnelOptions(policy, emptySet(), fallback) { emptyList() }
            assertEquals(listOf("93.184.216.34/32"), AndroidSplitTunnel.resolveOptions(34, applied,
                "prefer_ipv6", privateDnsHostname = "dns.nelomai.ru").dns46DotRoutes.map { it.canonical })
        }
    }

    @Test
    fun failedDomainRefreshKeepsLastKnownRoutes() {
        val fallback = TunnelOptionsArgs().apply {
            splitActive = true
            splitTunnelRoutes = arrayListOf("198.51.100.7/32")
        }
        val payload = JSONObject().apply {
            put("enabled", true)
            put("mode", "exclude_selected")
            put("mandatory_excluded_packages", JSONArray())
            put("selected_packages", JSONArray())
            put("excluded_ipv4_cidrs", JSONArray())
            put("address_rules", JSONArray().put(
                JSONObject(mapOf("kind" to "domain", "value" to "offline.test")),
            ))
        }

        val options = backgroundTunnelOptions(payload, emptySet(), fallback) {
            error("dns unavailable")
        }

        assertEquals(listOf("198.51.100.7/32"), options.splitTunnelRoutes)
    }

    @Test
    fun emptyIncludeSelectionNeverFallsBackToAFullTunnel() {
        val payload = JSONObject().apply {
            put("enabled", true)
            put("mode", "include_selected")
            put("mandatory_excluded_packages", JSONArray())
            put("selected_packages", JSONArray(listOf("missing.package")))
            put("excluded_ipv4_cidrs", JSONArray())
            put("address_rules", JSONArray())
        }

        try {
            backgroundTunnelOptions(payload, emptySet(), TunnelOptionsArgs()) { emptyList() }
            fail("empty include selection must be rejected")
        } catch (error: BackgroundConnectionException) {
            assertEquals("empty_include_selection", error.code)
        }
    }

    @Test
    fun packagePolicyUsesTheUniqueInstalledSpelling() {
        val payload = JSONObject().apply {
            put("enabled", true)
            put("mode", "include_selected")
            put("mandatory_excluded_packages", JSONArray())
            put("selected_packages", JSONArray(listOf("eu.livesport.flashscore_com")))
            put("excluded_ipv4_cidrs", JSONArray())
            put("address_rules", JSONArray())
        }

        val options = backgroundTunnelOptions(
            payload,
            setOf("eu.livesport.FlashScore_com"),
            TunnelOptionsArgs(),
        ) { emptyList() }

        assertEquals(listOf("eu.livesport.FlashScore_com"), options.includedPackages)
    }

    @Test
    fun packagePolicyDoesNotGuessAnAmbiguousCaseInsensitiveMatch() {
        val payload = JSONObject().apply {
            put("enabled", true)
            put("mode", "include_selected")
            put("mandatory_excluded_packages", JSONArray())
            put("selected_packages", JSONArray(listOf("com.example.FOO")))
            put("excluded_ipv4_cidrs", JSONArray())
            put("address_rules", JSONArray())
        }

        try {
            backgroundTunnelOptions(
                payload,
                setOf("com.example.Foo", "com.example.foo"),
                TunnelOptionsArgs(),
            ) { emptyList() }
            fail("ambiguous include selection must be rejected")
        } catch (error: BackgroundConnectionException) {
            assertEquals("empty_include_selection", error.code)
        }
    }

    @Test
    fun serviceRestoreRetriesOnlyTransientFailures() {
        assertTrue(shouldRetryServiceRestore("background_transport_unavailable"))
        assertTrue(shouldRetryServiceRestore("connection_unavailable"))
        assertFalse(shouldRetryServiceRestore("invalid_background_token"))
        assertFalse(shouldRetryServiceRestore("vpn_permission_required"))
    }

    private fun credential() = BackgroundCredential(
        DEVICE_ID,
        "https://nelomai.example",
        "device-token",
        1_900_000_000,
    )

    private fun candidate(index: Int, expiresAtUnix: Long) = BackgroundServerCandidate(
        candidateId = "candidate-token-123456789$index",
        layer = "stray",
        regionLabel = "Region $index",
        probeUrl = "https://probe$index.example/health",
        expiresAtUnix = expiresAtUnix,
    )

    private fun pendingToken(
        prepareOperationId: String = PREPARE_ID,
        activationOperationId: String = ACTIVATE_ID,
    ) = BackgroundPendingToken(
        token = "staged-token",
        stagedExpiresAtUnix = 200,
        tokenGeneration = 2,
        prepareOperationId = prepareOperationId,
        activationOperationId = activationOperationId,
        contractVersion = 1,
    )

    private fun provisionReservation(
        capability: BackgroundCapabilitySnapshot = BackgroundCapabilitySnapshot(1, true, 500),
    ) = BackgroundCredentialProvisionReservation(
        deviceId = DEVICE_ID,
        panelBase = "https://nelomai.test",
        installSecret = INSTALL_SECRET,
        installGeneration = 1,
        capability = capability,
    )

    private fun uiProvisionRequest(
        expectedRevision: Long,
        capability: BackgroundCapabilitySnapshot = BackgroundCapabilitySnapshot(1, true, 500),
    ) = BackgroundUiProvisionRequest(
        expectedRevision = expectedRevision,
        deviceId = DEVICE_ID,
        panelBase = "https://nelomai.test",
        accessToken = "ui-access-token",
        installSecret = INSTALL_SECRET,
        installGeneration = 1,
        capability = capability,
    )

    companion object {
        private const val DEVICE_ID = "11111111-1111-4111-8111-111111111111"
        private const val PREPARE_ID = "22222222-2222-4222-8222-222222222222"
        private const val ACTIVATE_ID = "33333333-3333-4333-8333-333333333333"
        private const val SECOND_PREPARE_ID = "66666666-6666-4666-8666-666666666666"
        private const val SECOND_ACTIVATE_ID = "77777777-7777-4777-8777-777777777777"
        private const val OPERATION_ID = "44444444-4444-4444-8444-444444444444"
        private const val LOGOUT_ID = "55555555-5555-4555-8555-555555555555"
        private const val INSTALL_SECRET =
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        private const val FINGERPRINT =
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    }
}

private class ProvisionCredentialBackend : EncryptedRecordBackend {
    private var record: ByteArray? = null

    override fun read(): ByteArray? = record?.copyOf()

    override fun write(plaintext: ByteArray): Boolean {
        record = plaintext.copyOf()
        return true
    }
}

private fun CredentialStoreResult<BackgroundCredentialEnvelope>.successProvisionEnvelope():
    BackgroundCredentialEnvelope {
    assertTrue(this is CredentialStoreResult.Success)
    return (this as CredentialStoreResult.Success).value
}

internal class RecordingBackgroundTransport(
    vararg responses: JSONObject,
) : BackgroundApiTransport {
    private val queued = ArrayDeque(responses.toList())
    val methods = mutableListOf<String>()
    val endpoints = mutableListOf<String>()
    val payloads = mutableListOf<JSONObject?>()
    val authorizations = mutableListOf<BackgroundAuthorization>()

    override fun execute(
        credential: BackgroundCredential,
        method: String,
        endpoint: String,
        payload: JSONObject?,
        authorization: BackgroundAuthorization,
    ): JSONObject {
        methods += method
        endpoints += endpoint
        payloads += payload
        authorizations += authorization
        return queued.removeFirst()
    }
}
