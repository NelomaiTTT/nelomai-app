package ru.nelomai.client

import org.junit.Assert.assertFalse
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class RuntimeDispatchGuardTest {
    @Test fun leasesProtectRecycleAndReleaseExactlyOnce() {
        val first = RuntimeDispatchGuard.begin()
        val second = RuntimeDispatchGuard.begin()
        assertTrue(RuntimeDispatchGuard.hasPending())

        first.close()
        first.close()
        assertTrue(RuntimeDispatchGuard.hasPending())

        second.close()
        assertFalse(RuntimeDispatchGuard.hasPending())
    }

    @Test fun cancelledSwitchStillBlocksStableStartUntilReconciled() {
        val stable = RuntimeSelectionV1("stable", "0.5.0", "0.5.1", 7L, null, "launch-1")
        assertTrue(RuntimeDispatchPolicy.mayStartVpn(stable))
        stable.vpnAuthorization = VpnBrokerAuthorization("scope", blocked = false, logoutEpoch = null)
        val beforeHandoff = stable.copy().apply {
            vpnAuthorization = stable.vpnAuthorization!!.copy(startBlocked = true)
        }
        val settling = stable.copy().apply {
            vpnAuthorization = VpnBrokerAuthorization("scope", blocked = true, logoutEpoch = null)
        }
        for (blocked in listOf(beforeHandoff, settling)) {
            assertFalse(RuntimeDispatchPolicy.mayStart(blocked))
            assertFalse(RuntimeDispatchPolicy.mayStartVpn(blocked))
            assertFalse(RuntimeDispatchPolicy.mayToggle(blocked, durableDesiredActive = false))
            assertTrue(RuntimeDispatchPolicy.mayToggle(blocked, durableDesiredActive = true))
            assertTrue(RuntimeDispatchPolicy.mayStop(stable, blocked))
        }
        assertTrue(RuntimeDispatchPolicy.sameTileOwner(stable, beforeHandoff))
        assertTrue(RuntimeDispatchPolicy.mayStartVpn(stable))
    }

    @Test fun earlySwitchFencesNewLatestWorkWithoutRevokingItsOwner() {
        val latest = RuntimeSelectionV1("latest", "0.5.1", "0.5.1", 7L, null, "launch-1")
        val proof = VpnBrokerAuthorization("scope", blocked = false, logoutEpoch = null)
        latest.vpnAuthorization = proof
        val preparing = latest.copy().apply { vpnAuthorization = proof.copy(startBlocked = true) }
        val stopping = latest.copy().apply { vpnAuthorization = proof.copy(blocked = true) }
        assertFalse(RuntimeDispatchPolicy.mayStartVpn(preparing))
        assertTrue(RuntimeDispatchPolicy.mayRetainVpnOwner(latest, preparing))
        assertTrue(RuntimeDispatchPolicy.sameTileOwner(latest, preparing))
        assertEquals(RuntimeDispatchPolicy.LatestVpnRecovery.RETRY,
            RuntimeDispatchPolicy.latestVpnRecovery(latest, preparing))
        assertEquals(RuntimeDispatchPolicy.LatestVpnRecovery.REJECT,
            RuntimeDispatchPolicy.latestVpnRecovery(latest, stopping))
        assertTrue(RuntimeDispatchPolicy.mayRecoverLatestVpn(latest, latest))
    }

}
