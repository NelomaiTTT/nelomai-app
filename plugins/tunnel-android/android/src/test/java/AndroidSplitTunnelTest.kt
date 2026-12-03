package ru.nelomai.tunnel

import org.amnezia.awg.config.Config
import java.io.ByteArrayInputStream
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AndroidSplitTunnelTest {
    @Test
    fun api32DropsEverySplitOptionWithoutValidation() {
        val args = TunnelOptionsArgs().apply {
            splitActive = true
            excludedPackages = ArrayList(List(513) { "bad package $it" })
            includedPackages = arrayListOf("also bad")
            splitTunnelRoutes = arrayListOf("not-a-cidr")
            excludeLocalNetworks = true
        }

        val effective = AndroidSplitTunnel.resolveOptions(32, args)

        assertTrue(effective.isEmpty())
    }

    @Test
    fun api33RejectsConflictingApplicationModes() {
        val args = TunnelOptionsArgs().apply {
            splitActive = true
            excludedPackages = arrayListOf("com.example.excluded")
            includedPackages = arrayListOf("com.example.included")
        }

        val error = runCatching {
            AndroidSplitTunnel.resolveOptions(33, args)
        }.exceptionOrNull() as AndroidSplitTunnelException

        assertEquals("conflicting_application_rules", error.code)
    }

    @Test
    fun api33DropsPanelRulesButKeepsLanModeWhenSplitIsInactive() {
        val args = TunnelOptionsArgs().apply {
            excludedPackages = arrayListOf("com.example.excluded")
            splitTunnelRoutes = arrayListOf("203.0.113.0/24")
            excludeLocalNetworks = true
        }

        val options = AndroidSplitTunnel.resolveOptions(33, args)
        assertFalse(options.splitSupported)
        assertTrue(options.excludedPackages.isEmpty())
        assertTrue(options.excludedRoutes.isEmpty())
        assertTrue(options.excludeLocalNetworks)
    }

    @Test
    fun api33DeduplicatesPackagesAndEnforcesTheLimit() {
        val valid = TunnelOptionsArgs().apply {
            splitActive = true
            excludedPackages = arrayListOf(
                "com.example.first",
                "com.example.first",
                "com.example.second",
            )
        }

        assertEquals(
            listOf("com.example.first", "com.example.second"),
            AndroidSplitTunnel.resolveOptions(33, valid).excludedPackages,
        )

        val oversized = TunnelOptionsArgs().apply {
            splitActive = true
            excludedPackages = ArrayList(List(513) { "com.example.package$it" })
        }
        val error = runCatching {
            AndroidSplitTunnel.resolveOptions(33, oversized)
        }.exceptionOrNull() as AndroidSplitTunnelException
        assertEquals("application_rules_limit", error.code)
    }

    @Test
    fun api33CanonicalizesAndDeduplicatesIpv4Cidrs() {
        val args = TunnelOptionsArgs().apply {
            splitActive = true
            splitTunnelRoutes = arrayListOf(
                "203.0.113.17/24",
                "203.0.113.0/24",
                "198.51.100.255/25",
            )
            excludeLocalNetworks = true
        }

        val effective = AndroidSplitTunnel.resolveOptions(33, args)

        assertEquals(
            listOf("203.0.113.0/24", "198.51.100.128/25"),
            effective.excludedRoutes.map { it.canonical },
        )
        assertTrue(effective.excludeLocalNetworks)
    }

    @Test
    fun api33EnforcesTheIpv4CidrLimit() {
        val args = TunnelOptionsArgs().apply {
            splitActive = true
            splitTunnelRoutes = ArrayList(
                List(16_385) { index ->
                    val first = index ushr 16
                    val second = index ushr 8 and 0xff
                    val third = index and 0xff
                    "$first.$second.$third.1/32"
                },
            )
        }

        val error = runCatching {
            AndroidSplitTunnel.resolveOptions(33, args)
        }.exceptionOrNull() as AndroidSplitTunnelException

        assertEquals("split_tunnel_routes_limit", error.code)
    }

    @Test
    fun localNetworksAreMergedInMemoryWithoutChangingPanelRoutes() {
        val panelRoutes = listOf(
            prefix("203.0.113.0/24"),
            prefix("192.168.1.0/24"),
        )
        val localRoutes = listOf(
            prefix("192.168.1.0/24"),
            prefix("10.0.0.0/8"),
        )

        val merged = AndroidSplitTunnel.mergeExcludedRoutes(panelRoutes, localRoutes)

        assertEquals(
            listOf("10.0.0.0/8", "192.168.1.0/24", "203.0.113.0/24"),
            merged.map { it.canonical },
        )
        assertEquals(
            listOf("203.0.113.0/24", "192.168.1.0/24"),
            panelRoutes.map { it.canonical },
        )
    }

    @Test
    fun everyApiKeepsControlTrafficOutsideTheTunnel() {
        val original = parseConfig(
            """
            [Interface]
            PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
            Address = 10.8.1.2/32
            DNS = 8.8.8.8
            MTU = 1280
            ExcludedApplications = com.example.old

            [Peer]
            PublicKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=
            AllowedIPs = 0.0.0.0/0
            Endpoint = 127.0.0.1:10001
            PersistentKeepalive = 21
            """.trimIndent(),
        )
        val args = TunnelOptionsArgs().apply {
            splitActive = true
            includedPackages = arrayListOf("com.example.selected")
            splitTunnelRoutes = arrayListOf("203.0.113.0/24")
        }

        val api32 = AndroidSplitTunnel.applyOptions(
            original,
            AndroidSplitTunnel.resolveOptions(32, args),
            "ru.nelomai.client",
        )
        assertEquals(
            setOf("com.example.old", "ru.nelomai.client"),
            api32.getInterface().excludedApplications,
        )

        val api33 = AndroidSplitTunnel.applyOptions(
            original,
            AndroidSplitTunnel.resolveOptions(33, args),
            "ru.nelomai.client",
        )
        assertTrue(api33.getInterface().excludedApplications.isEmpty())
        assertEquals(
            setOf("com.example.selected"),
            api33.getInterface().includedApplications,
        )
        assertEquals(original.getInterface().addresses, api33.getInterface().addresses)
        assertEquals(original.getInterface().dnsServers, api33.getInterface().dnsServers)
        assertEquals(original.getInterface().keyPair, api33.getInterface().keyPair)
        assertEquals(original.getInterface().mtu, api33.getInterface().mtu)
        assertEquals(original.peers, api33.peers)
        assertEquals(
            setOf("0.0.0.0/0"),
            api33.peers.single().allowedIps.map { it.toString() }.toSet(),
        )
    }

    @Test
    fun dnsOverrideAppliesIndependentlyFromSplitTunnelSupport() {
        val original = parseConfig(
            """
            [Interface]
            PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
            Address = 10.8.1.2/32
            DNS = 8.8.8.8

            [Peer]
            PublicKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=
            AllowedIPs = 0.0.0.0/0
            Endpoint = 127.0.0.1:10001
            """.trimIndent(),
        )
        val args = TunnelOptionsArgs().apply {
            dnsServers = arrayListOf("9.9.9.9", "149.112.112.112")
        }

        val updated = AndroidSplitTunnel.applyOptions(
            original,
            AndroidSplitTunnel.resolveOptions(32, args),
            "ru.nelomai.client",
        )

        assertEquals(
            setOf("9.9.9.9", "149.112.112.112"),
            updated.getInterface().dnsServers.map { it.hostAddress }.toSet(),
        )
    }

    @Test
    fun dns46UsesTheTunnelResolverWithoutChangingTheProviderPreference() {
        val original = dns46Config()
        val args = TunnelOptionsArgs().apply {
            dnsServers = arrayListOf("9.9.9.9", "149.112.112.112")
        }

        for (api in listOf(24, 32, 36)) {
            val updated = AndroidSplitTunnel.applyOptions(
                original,
                AndroidSplitTunnel.resolveOptions(api, args, "prefer_ipv6"),
                "ru.nelomai.client",
            )

            assertEquals(
                listOf("10.255.255.53"),
                updated.getInterface().dnsServers.map { it.hostAddress },
            )
            assertEquals(original.getInterface().addresses, updated.getInterface().addresses)
            assertEquals(original.getInterface().keyPair, updated.getInterface().keyPair)
            assertEquals(original.peers, updated.peers)
        }
        assertEquals(listOf("9.9.9.9", "149.112.112.112"), args.dnsServers)
        assertEquals(listOf("8.8.8.8"), original.getInterface().dnsServers.map { it.hostAddress })
    }

    @Test
    fun dns46DoesNotFallBackToTheConfigurationPublicResolverWhenOptionsAreEmpty() {
        val updated = AndroidSplitTunnel.applyOptions(
            dns46Config(),
            AndroidSplitTunnel.resolveOptions(36, TunnelOptionsArgs(), "prefer_ipv6"),
            "ru.nelomai.client",
        )

        assertEquals(listOf("10.255.255.53"), updated.getInterface().dnsServers.map { it.hostAddress })
    }

    @Test
    fun dns46ResolverRemainsInTheTunnelWhenLocalNetworksAreExcluded() {
        val args = TunnelOptionsArgs().apply {
            splitActive = true
            excludeLocalNetworks = true
            splitTunnelRoutes = arrayListOf("10.0.0.0/8")
            dnsServers = arrayListOf("9.9.9.9", "149.112.112.112")
        }
        val options = AndroidSplitTunnel.resolveOptions(36, args, "prefer_ipv6")
        val excluded = AndroidSplitTunnel.mergeExcludedRoutes(
            options.excludedRoutes,
            listOf(prefix("192.168.3.0/24")),
        )
        val routes = AndroidSplitTunnel.planVpnRoutes(excluded, options.dnsServers)

        assertEquals(listOf("10.0.0.0/8", "192.168.3.0/24"), routes.excludedRoutes.map { it.canonical })
        assertEquals(listOf("10.255.255.53/32"), routes.forcedTunnelRoutes.map { it.canonical })
    }

    @Test
    fun switchingBackToIpv4KeepsTheSelectedPublicResolvers() {
        val args = TunnelOptionsArgs().apply {
            dnsServers = arrayListOf("9.9.9.9", "149.112.112.112")
        }
        AndroidSplitTunnel.resolveOptions(36, args, "prefer_ipv6")

        val options = AndroidSplitTunnel.resolveOptions(36, args, "ipv4")

        assertEquals(listOf("9.9.9.9", "149.112.112.112"), options.dnsServers.map { it.hostAddress })
    }

    @Test
    fun dns46StillValidatesTheRequestedDnsOptions() {
        val args = TunnelOptionsArgs().apply { dnsServers = arrayListOf("not-an-address") }

        val error = runCatching {
            AndroidSplitTunnel.resolveOptions(36, args, "prefer_ipv6")
        }.exceptionOrNull() as AndroidSplitTunnelException

        assertEquals("invalid_dns_server", error.code)
    }

    @Test
    fun dns46AvoidsTheAssignedTunnelAddressAndForcesTheAlternativeRoute() {
        val original = dns46Config("10.255.255.53/32")
        val args = TunnelOptionsArgs().apply {
            splitActive = true
            splitTunnelRoutes = arrayListOf("10.0.0.0/8", "10.255.255.54/32")
            dnsServers = arrayListOf("9.9.9.9", "149.112.112.112")
        }
        val options = AndroidSplitTunnel.resolveOptions(
            36, args, "prefer_ipv6", listOf("10.255.255.53"),
        )
        val config = AndroidSplitTunnel.applyOptions(original, options, "ru.nelomai.client")
        val routes = AndroidSplitTunnel.planVpnRoutes(options.excludedRoutes, options.dnsServers)

        assertEquals(listOf("10.255.255.54"), config.getInterface().dnsServers.map { it.hostAddress })
        assertEquals(listOf("10.255.255.54/32"), routes.forcedTunnelRoutes.map { it.canonical })
        assertEquals(original.getInterface().addresses, config.getInterface().addresses)
        assertEquals(listOf("9.9.9.9", "149.112.112.112"), args.dnsServers)
    }

    @Test
    fun dns46RefusesAConfigurationThatOwnsEveryResolverAlias() {
        val error = runCatching {
            AndroidSplitTunnel.resolveOptions(
                36, TunnelOptionsArgs(), "prefer_ipv6",
                listOf("10.255.255.53", "10.255.255.54"),
            )
        }.exceptionOrNull()

        assertTrue(error is AndroidSplitTunnelException)
        assertEquals("dns46_resolver_address_conflict", (error as AndroidSplitTunnelException).code)
    }

    @Test
    fun dns46FreshRedundantConfigurationChoosesAnUnassignedResolver() {
        val config = dns46Config("10.255.255.53/32")
        val options = AndroidSplitTunnel.resolveConfigurationOptions(
            36, TunnelOptionsArgs(), "prefer_ipv6", config,
        )
        val prepared = AndroidSplitTunnel.applyOptions(config, options, "ru.nelomai.client")

        assertEquals(listOf("10.255.255.54"), prepared.getInterface().dnsServers.map { it.hostAddress })
        assertEquals(config.getInterface().addresses, prepared.getInterface().addresses)
    }

    @Test
    fun dns46ColdRecoveryUsesTheLateConfigurationForItsDnsAndRoute() {
        val args = TunnelOptionsArgs().apply { dnsServers = arrayListOf("9.9.9.9") }
        val initial = AndroidSplitTunnel.resolveOptions(36, args, "prefer_ipv6")
        assertEquals(listOf("10.255.255.53"), initial.dnsServers.map { it.hostAddress })
        val recovered = dns46Config("10.255.255.53/32")
        val options = AndroidSplitTunnel.resolveConfigurationOptions(36, args, "prefer_ipv6", recovered)
        val prepared = AndroidSplitTunnel.applyOptions(recovered, options, "ru.nelomai.client")
        val routes = AndroidSplitTunnel.planVpnRoutes(initial.excludedRoutes, prepared.getInterface().dnsServers.toList())
        assertEquals(listOf("10.255.255.54/32"), routes.forcedTunnelRoutes.map { it.canonical })
        assertEquals(listOf("9.9.9.9"), args.dnsServers)
    }

    @Test
    fun dns46PreparationRefusesAResolverThatBecameAnInterfaceAddress() {
        val options = AndroidSplitTunnel.resolveOptions(36, TunnelOptionsArgs(), "prefer_ipv6")
        val error = runCatching {
            AndroidSplitTunnel.applyOptions(
                dns46Config("10.255.255.53/32"), options, "ru.nelomai.client",
            )
        }.exceptionOrNull()

        assertTrue(error is AndroidSplitTunnelException)
        assertEquals("dns46_resolver_address_conflict", (error as AndroidSplitTunnelException).code)
    }

    @Test
    fun splitTunnelRebuildPreservesAmneziaWg3Parameters() {
        val original = parseConfig(
            """
            [Interface]
            PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
            Address = 10.8.1.2/32
            DNS = 8.8.8.8
            MTU = 1280
            Jc = 6
            Jmin = 64
            Jmax = 256
            S1 = 32
            S2 = 40
            S3 = 48
            S4 = 56
            H1 = 100000-104095
            H2 = 104096-108191
            H3 = 108192-112287
            H4 = 112288-116383
            HeaderProtectionKey = AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=
            ContentPaddingAddition = 0-64

            [Peer]
            PublicKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=
            AllowedIPs = 0.0.0.0/0
            Endpoint = 127.0.0.1:10001
            PersistentKeepalive = 21
            """.trimIndent(),
        )

        val updated = AndroidSplitTunnel.applyOptions(
            original,
            AndroidSplitTunnel.resolveOptions(
                33,
                TunnelOptionsArgs().apply {
                    splitActive = true
                    excludedPackages = arrayListOf("com.example.excluded")
                },
            ),
            "ru.nelomai.client",
        ).getInterface()

        assertEquals(original.getInterface().junkPacketCount, updated.junkPacketCount)
        assertEquals(original.getInterface().transportPacketJunkSize, updated.transportPacketJunkSize)
        assertEquals(original.getInterface().transportPacketMagicHeader, updated.transportPacketMagicHeader)
        assertEquals(original.getInterface().headerProtectionKey, updated.headerProtectionKey)
        assertEquals(original.getInterface().contentPaddingAddition, updated.contentPaddingAddition)
    }

    @Test
    fun dnsRoutesStayInTheTunnelWhenAParentPrefixIsExcluded() {
        val args = TunnelOptionsArgs().apply {
            splitActive = true
            splitTunnelRoutes = arrayListOf("9.0.0.0/8", "149.112.0.0/16")
            dnsServers = arrayListOf("9.9.9.9", "149.112.112.112")
        }
        val options = AndroidSplitTunnel.resolveOptions(33, args)

        val routes = AndroidSplitTunnel.planVpnRoutes(
            options.excludedRoutes,
            options.dnsServers,
        )

        assertEquals(
            listOf("9.0.0.0/8", "149.112.0.0/16"),
            routes.excludedRoutes.map { it.canonical },
        )
        assertEquals(
            listOf("9.9.9.9/32", "149.112.112.112/32"),
            routes.forcedTunnelRoutes.map { it.canonical },
        )
    }

    @Test
    fun dnsRotationKeepsAllFourResolversInsideTheTunnel() {
        val dnsServers = arrayListOf(
            "8.8.8.8",
            "77.88.8.8",
            "9.9.9.9",
            "8.8.4.4",
        )
        val args = TunnelOptionsArgs().apply {
            splitActive = true
            splitTunnelRoutes = arrayListOf("8.0.0.0/8", "9.0.0.0/8", "77.0.0.0/8")
            this.dnsServers = dnsServers
        }
        val options = AndroidSplitTunnel.resolveOptions(33, args)

        val routes = AndroidSplitTunnel.planVpnRoutes(
            options.excludedRoutes,
            options.dnsServers,
        )

        assertEquals(
            dnsServers.map { "$it/32" },
            routes.forcedTunnelRoutes.map { it.canonical },
        )
    }

    @Test
    fun awg3WithoutExplicitPreambleGetsFiveAsciiPackets() {
        val original = preambleConfig(true)
        val updated = AndroidSplitTunnel.applyOptions(original,
            AndroidSplitTunnel.resolveOptions(33, TunnelOptionsArgs()), "ru.nelomai.client")
        val actual = updated.getInterface()
        val packets = listOf(actual.specialJunkI1, actual.specialJunkI2, actual.specialJunkI3,
            actual.specialJunkI4, actual.specialJunkI5)
        packets.forEachIndexed { index, packet ->
            val ascii = (0 until 278).map { ('a'.code + it % 26).toChar() }.joinToString("") + "I${index + 1}"
            val hex = ascii.map { "%02x".format(it.code) }.joinToString("")
            assertEquals("<b 0x$hex>", packet.orElse(""))
        }
        assertEquals(original.peers, updated.peers)
        assertEquals(original.getInterface().keyPair, actual.keyPair)
        assertEquals(original.getInterface().rekeyTimeout, actual.rekeyTimeout)
        assertEquals(original.getInterface().maxHandshakeAttempts, actual.maxHandshakeAttempts)
    }

    @Test
    fun explicitPreambleIsPreservedAsAWhole() {
        val original = preambleConfig(true, "I3 = <b 0x010203>")
        val actual = AndroidSplitTunnel.applyOptions(original,
            AndroidSplitTunnel.resolveOptions(33, TunnelOptionsArgs()), "ru.nelomai.client").getInterface()
        assertEquals(original.getInterface().specialJunkI3, actual.specialJunkI3)
        assertTrue(listOf(actual.specialJunkI1, actual.specialJunkI2, actual.specialJunkI4,
            actual.specialJunkI5).none { it.isPresent })
    }

    @Test
    fun plainWireGuardDoesNotGetAwgPreamble() {
        val actual = AndroidSplitTunnel.applyOptions(preambleConfig(false),
            AndroidSplitTunnel.resolveOptions(33, TunnelOptionsArgs()), "ru.nelomai.client").getInterface()
        assertTrue(listOf(actual.specialJunkI1, actual.specialJunkI2, actual.specialJunkI3,
            actual.specialJunkI4, actual.specialJunkI5).none { it.isPresent })
    }

    private fun preambleConfig(awg3: Boolean, extra: String = ""): Config = parseConfig(
        """
        [Interface]
        PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
        Address = 10.8.1.2/32
        ${if (awg3) "HeaderProtectionKey = AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=" else ""}
        RekeyTimeout = 5
        MaxHandshakeAttempts = 18
        $extra
        [Peer]
        PublicKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=
        AllowedIPs = 0.0.0.0/0
        Endpoint = 127.0.0.1:10001
        """.trimIndent(),
    )

    private fun parseConfig(value: String): Config =
        Config.parse(ByteArrayInputStream(value.encodeToByteArray()))

    private fun dns46Config(address: String = "10.241.0.3/32"): Config = parseConfig(
        """
        [Interface]
        PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
        Address = $address
        DNS = 8.8.8.8

        [Peer]
        PublicKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=
        AllowedIPs = 0.0.0.0/0
        Endpoint = 127.0.0.1:10001
        """.trimIndent(),
    )

    private fun prefix(value: String): Ipv4Prefix {
        val args = TunnelOptionsArgs().apply {
            splitActive = true
            splitTunnelRoutes = arrayListOf(value)
        }
        return AndroidSplitTunnel.resolveOptions(33, args).excludedRoutes.single()
    }
}
