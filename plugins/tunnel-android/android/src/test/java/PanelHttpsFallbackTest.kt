package ru.nelomai.tunnel

import java.io.EOFException
import java.net.InetAddress
import java.net.Proxy
import java.net.ServerSocket
import java.net.SocketTimeoutException
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import javax.net.SocketFactory
import javax.net.ssl.SSLHandshakeException
import okhttp3.Protocol
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody
import okhttp3.mockwebserver.Dispatcher
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.mockwebserver.RecordedRequest
import okhttp3.mockwebserver.SocketPolicy
import okio.Buffer
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import org.robolectric.annotation.ConscryptMode
import ru.nelomai.runtime.v1.PanelDns
import ru.nelomai.testing.PanelTlsFixture

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34], manifest = Config.NONE)
@ConscryptMode(ConscryptMode.Mode.OFF)
class PanelHttpsFallbackTest {
    private val credential = BackgroundCredential("11111111-1111-4111-8111-111111111111", "https://nelomai.ru", "synthetic", 1_900_000_000)
    private val ownerCredential = credential.copy(
        ownerScope = NativeOwnerScope(1, "test", credential.deviceId, "latest", "0.5.3", "0.5.3", 1, 1),
    )
    private val loopback = InetAddress.getByName("127.0.0.1")

    @Test fun physicalNetworkLossDuringTlsRetriesBeforeAnyGetWasSent() {
        ServerSocket(0, 1, loopback).use { stalledTls ->
            PanelTlsFixture(backupCertificate = false).use { healthyTls ->
                healthyTls.server.enqueue(MockResponse().setBody("{\"ok\":true}"))
                val client = healthyTls.client(backgroundHttpClient, PanelDns()).newBuilder()
                    .proxy(Proxy.NO_PROXY).socketFactory(SocketFactory.getDefault())
                    .hostnameVerifier { host, _ -> host == loopback.hostAddress }.build()
                val calls = AtomicInteger()
                val transport = BackgroundHttpApiTransport(
                    ownerProvisionDeadlineNanos = System.nanoTime() + TimeUnit.SECONDS.toNanos(3),
                    watchProvisionNetwork = { onLost ->
                        val server = CompletableFuture.runAsync {
                            stalledTls.accept().use { socket ->
                                socket.soTimeout = 5_000
                                // Wait for the ClientHello and leave the connection open until the client cancels it.
                                assertTrue(socket.getInputStream().read() >= 0)
                                onLost(setOf(loopback))
                                socket.getInputStream().readBytes()
                            }
                        }
                        AutoCloseable { server.get(5, TimeUnit.SECONDS) }
                    },
                    newCall = { request ->
                        val port = if (calls.getAndIncrement() == 0) stalledTls.localPort else healthyTls.server.port
                        val local = request.url.newBuilder().host(loopback.hostAddress).port(port).build()
                        newBackgroundPanelCall(request.newBuilder().url(local).build(), client)
                    },
                )
                assertTrue(transport.execute(credential, "GET", "background/capabilities").getBoolean("ok"))
                assertEquals(2, calls.get())
                assertEquals(1, healthyTls.server.requestCount)
                assertEquals("GET", healthyTls.server.takeRequest(1, TimeUnit.SECONDS)?.method)
            }
        }
    }

    @Test fun provisionCapabilityReadRetriesOnANewConnection() {
        for (networkLost in listOf(true, false)) {
            MockWebServer().use { server ->
                val watch = if (networkLost) {
                    watchSimulatedNetworkLoss(server, MockResponse().setSocketPolicy(SocketPolicy.NO_RESPONSE),
                        MockResponse().setBody("{\"ok\":true}"))
                } else {
                    server.enqueue(MockResponse().setBody("x".repeat(16_384))
                        .setSocketPolicy(SocketPolicy.DISCONNECT_DURING_RESPONSE_BODY))
                    server.enqueue(MockResponse().setBody("{\"ok\":true}"))
                    null
                }
                server.start(loopback, 0)
                val transport = ownerTransport(server, 2_500, watchNetwork = watch)
                assertTrue(transport.execute(credential, "GET", "background/capabilities").getBoolean("ok"))
                assertEquals(2, server.requestCount)
                repeat(2) {
                    val request = requireNotNull(server.takeRequest(1, TimeUnit.SECONDS))
                    assertEquals(0, request.sequenceNumber)
                    assertEquals("GET", request.method)
                    assertEquals("Device synthetic", request.getHeader("Authorization"))
                }
            }
        }
    }

    @Test fun slowResponseKeepsTheOriginalSocketWhenADifferentNetworkIsLost() {
        MockWebServer().use { server ->
            val watch = watchSimulatedNetworkLoss(server,
                MockResponse().setHeadersDelay(3_200, TimeUnit.MILLISECONDS).setBody("{\"ok\":true}"),
                MockResponse().setResponseCode(401).setBody("{}"),
                lostAddress = InetAddress.getByName("192.0.2.1"),
            )
            server.start(loopback, 0)
            val transport = ownerTransport(server, 5_000, watchNetwork = watch)
            assertTrue(transport.execute(credential, "GET", "background/capabilities").getBoolean("ok"))
            assertEquals(1, server.requestCount)
        }
    }

    @Test fun lostPhysicalSocketInterruptsPairRequestsWithoutReplayingPosts() {
        for (operation in listOf("role", "standby/acquire", "standby/commit")) {
            MockWebServer().use { server ->
                val watch = watchSimulatedNetworkLoss(server,
                    MockResponse().setSocketPolicy(SocketPolicy.NO_RESPONSE), MockResponse().setResponseCode(401))
                server.start(loopback, 0)
                val transport = ownerTransport(server, 4_000, watchNetwork = watch)
                val started = System.nanoTime()
                val failure = runCatching {
                    transport.execute(credential, "POST", "background/connections/$operation", JSONObject())
                }.exceptionOrNull()
                assertEquals("background_transport_unavailable", (failure as BackgroundConnectionException).code)
                assertEquals(1, server.requestCount)
                assertTrue(operation, System.nanoTime() - started < TimeUnit.SECONDS.toNanos(3))
            }
        }
    }

    @Test fun ownerBudgetLimitsAllAttemptsAndNeverReplaysThePost() {
        for ((method, endpoint, expectedRequests) in listOf(
            Triple("GET", "background/capabilities", 2),
            Triple("POST", "background/token", 1),
        )) {
            MockWebServer().use { server ->
                val watch = watchSimulatedNetworkLoss(server,
                    MockResponse().setSocketPolicy(SocketPolicy.NO_RESPONSE), MockResponse().setSocketPolicy(SocketPolicy.NO_RESPONSE))
                server.start(loopback, 0)
                val started = System.nanoTime()
                val transport = ownerTransport(server, 1_600, watchNetwork = watch)
                val failure = runCatching { transport.execute(credential, method, endpoint) }.exceptionOrNull()
                val code = if (method == "POST") "background_credential_outcome_unknown" else "background_transport_unavailable"
                assertEquals(code, (failure as BackgroundConnectionException).code)
                assertEquals(expectedRequests, server.requestCount)
                assertTrue("Exceeded total owner budget", System.nanoTime() - started < TimeUnit.SECONDS.toNanos(3))
            }
        }
    }

    @Test fun expiredOwnerBudgetDoesNotOpenAConnection() {
        MockWebServer().use { server ->
            server.enqueue(MockResponse().setBody("{\"ok\":true}"))
            server.start(loopback, 0)
            for ((method, endpoint) in listOf("GET" to "background/capabilities", "POST" to "background/token")) {
                val failure = runCatching { ownerTransport(server, 0).execute(credential, method, endpoint) }.exceptionOrNull()
                assertEquals("background_transport_unavailable", (failure as BackgroundConnectionException).code)
            }
            assertEquals(0, server.requestCount)
        }
    }

    @Test fun ownerCancellationAfterStalledReadPreventsRetry() {
        MockWebServer().use { server ->
            val watch = watchSimulatedNetworkLoss(server, MockResponse().setSocketPolicy(SocketPolicy.NO_RESPONSE),
                MockResponse().setBody("{\"ok\":true}"))
            server.start(loopback, 0)
            val transport = ownerTransport(server, 2_500, watchNetwork = watch) {
                throw BackgroundConnectionException("background_owner_cancelled")
            }
            val failure = runCatching { transport.execute(credential, "GET", "background/capabilities") }.exceptionOrNull()
            assertEquals("background_owner_cancelled", (failure as BackgroundConnectionException).code)
            assertEquals(1, server.requestCount)
        }
    }

    private fun watchSimulatedNetworkLoss(
        server: MockWebServer,
        first: MockResponse,
        next: MockResponse,
        lostAddress: InetAddress = loopback,
    ): (((Set<InetAddress>) -> Unit) -> AutoCloseable) {
        val firstRequest = CompletableFuture<Unit>()
        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse =
                if (firstRequest.complete(Unit)) first else next
        }
        return { onLost ->
            val registered = firstRequest.thenRun { onLost(setOf(lostAddress)) }
            AutoCloseable { registered.cancel(false) }
        }
    }

    private fun ownerTransport(
        server: MockWebServer,
        budgetMillis: Long,
        watchNetwork: (((Set<InetAddress>) -> Unit) -> AutoCloseable)? = null,
        checkProvisionOwner: () -> Unit = {},
    ): BackgroundHttpApiTransport {
        val client = backgroundHttpClient.newBuilder().proxy(Proxy.NO_PROXY).addInterceptor { chain ->
            val request = chain.request()
            chain.proceed(request.newBuilder().url(server.url(request.url.encodedPath)).build())
        }.build()
        return BackgroundHttpApiTransport(
            newCall = client::newCall,
            ownerProvisionDeadlineNanos = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(budgetMillis),
            checkProvisionOwner = checkProvisionOwner,
            watchProvisionNetwork = watchNetwork,
        )
    }

    @Test fun directIpRouteIsOnlyAttemptedAfterBothDomainFailures() {
        val hosts = mutableListOf<String>()
        val client = backgroundHttpClient.newBuilder().addInterceptor { chain ->
            val request = chain.request()
            hosts += request.url.host
            if (hosts.size < 3) throw java.net.UnknownHostException("synthetic DNS outage")
            Response.Builder().request(request).protocol(Protocol.HTTP_1_1).code(200).message("OK")
                .body("{\"ok\":true}".toResponseBody()).build()
        }.build()
        val result = runCatching { BackgroundHttpApiTransport(newCall = client::newCall)
            .execute(credential, "POST", "background/token", JSONObject()) }
        assertEquals(listOf("nelomai.ru", "nelomai.top", "nelomai.top"), hosts)
        assertTrue(result.getOrThrow().getBoolean("ok"))
    }

    @Test fun handshakeFailureChangesHostAndSendsBodyOnlyOnBackup() {
        val hosts = mutableListOf<String>()
        var written = ""
        val client = backgroundHttpClient.newBuilder().addInterceptor { chain ->
            val request = chain.request()
            hosts += request.url.host
            if (request.url.host == "nelomai.ru") throw SSLHandshakeException("synthetic TLS failure")
            assertEquals("Device synthetic", request.header("Authorization"))
            written = Buffer().also { request.body!!.writeTo(it) }.readUtf8()
            Response.Builder().request(request).protocol(Protocol.HTTP_1_1).code(200).message("OK")
                .body("{\"ok\":true}".toResponseBody()).build()
        }.build()
        val payload = JSONObject().put("operation_id", "22222222-2222-4222-8222-222222222222")
        assertTrue(BackgroundHttpApiTransport(newCall = client::newCall)
            .execute(credential, "POST", "background/token", payload).getBoolean("ok"))
        assertEquals(listOf("nelomai.ru", "nelomai.top"), hosts)
        assertEquals(payload.toString(), written)
    }

    @Test fun numericNetworkFailureDoesNotRepeatWithAnotherHostname() {
        val hosts = mutableListOf<String>()
        val client = backgroundHttpClient.newBuilder().addInterceptor { chain ->
            hosts += chain.request().url.host
            throw java.net.ConnectException("unreachable")
        }.build()
        assertTrue(runCatching { BackgroundHttpApiTransport(newCall = client::newCall)
            .execute(credential, "POST", "background/token", JSONObject()) }.isFailure)
        assertEquals(listOf("nelomai.ru", "nelomai.top", "nelomai.top"), hosts)
    }

    @Test fun lateTlsFailureOnIpDoesNotReplayTheBodyWithAnotherIdentity() {
        val hosts = mutableListOf<String>()
        var writes = 0
        val client = backgroundHttpClient.newBuilder().addInterceptor { chain ->
            hosts += chain.request().url.host
            if (hosts.size < 3) throw java.net.UnknownHostException("outage")
            chain.request().body!!.writeTo(Buffer())
            writes++
            throw SSLHandshakeException("late failure after body write")
        }.build()
        assertTrue(runCatching { BackgroundHttpApiTransport(newCall = client::newCall)
            .execute(credential, "POST", "background/token", JSONObject()) }.isFailure)
        assertEquals(listOf("nelomai.ru", "nelomai.top", "nelomai.top"), hosts)
        assertEquals(1, writes)
    }

    @Test fun legacyConnectionFailureBeforeHttpRemainsRetryable() {
        val client = backgroundHttpClient.newBuilder().addInterceptor {
            throw java.net.UnknownHostException("synthetic DNS outage")
        }.build()
        val failure = runCatching { BackgroundOperationClient(BackgroundHttpApiTransport(newCall = client::newCall))
            .legacyTokenWithBearer(ownerCredential) }.exceptionOrNull() as BackgroundConnectionException
        assertEquals("background_transport_unavailable", failure.code)
    }

    @Test fun failureAfterWritingBodyNeverReplaysEvenIfItLooksLikeHandshakeFailure() {
        for (error in listOf(EOFException(), SocketTimeoutException(), SSLHandshakeException("late"))) {
            var calls = 0
            val client = backgroundHttpClient.newBuilder().addInterceptor { chain ->
                calls++
                chain.request().body!!.writeTo(Buffer())
                throw error
            }.build()
            val failure = runCatching { BackgroundOperationClient(BackgroundHttpApiTransport(newCall = client::newCall))
                .legacyTokenWithBearer(ownerCredential) }.exceptionOrNull() as BackgroundConnectionException
            assertEquals("background_credential_outcome_unknown", failure.code)
            assertEquals(1, calls)
        }
    }

    @Test fun httpErrorsAndOtherOriginsDoNotAcquireAnotherAttempt() {
        for (code in listOf(307, 401, 429, 503)) {
            var calls = 0
            val client = backgroundHttpClient.newBuilder().addInterceptor { chain ->
                calls++
                Response.Builder().request(chain.request()).protocol(Protocol.HTTP_1_1).code(code).message("failed")
                    .body("{}".toResponseBody()).build()
            }.build()
            assertTrue(runCatching { BackgroundHttpApiTransport(newCall = client::newCall)
                .execute(credential, "POST", "background/token", JSONObject()) }.isFailure)
            assertEquals(1, calls)
        }
        for (base in listOf("https://nelomai.ru:8443", "https://x.nelomai.ru", "https://nelomai.ru.evil.test")) {
            var calls = 0
            val client = backgroundHttpClient.newBuilder().addInterceptor { calls++; throw SSLHandshakeException("fail") }.build()
            assertTrue(runCatching { BackgroundHttpApiTransport(newCall = client::newCall)
                .execute(credential.copy(panelBase = base), "POST", "background/token", JSONObject()) }.isFailure)
            assertEquals(1, calls)
        }
    }

    @Test fun cancellationDuringFailedConnectPreventsBackupCall() {
        val cancellation = CompletableFuture<Unit>()
        var calls = 0
        val client = backgroundHttpClient.newBuilder().addInterceptor {
            calls++; cancellation.complete(Unit); throw SSLHandshakeException("fail")
        }.build()
        val error = runCatching { BackgroundHttpApiTransport(cancellation, newCall = client::newCall)
            .execute(credential, "POST", "background/token", JSONObject()) }.exceptionOrNull() as BackgroundConnectionException
        assertEquals("tunnel_start_cancelled", error.code)
        assertEquals(1, calls)
    }

    @Test fun backupPostIsNotReplayedByOkHttpAfterAnHttpError() {
        for (status in listOf(408, 503)) {
            MockWebServer().use { server ->
                server.enqueue(MockResponse().setResponseCode(status).setHeader("Retry-After", "0").setBody("{}"))
                server.enqueue(MockResponse().setBody("{\"ok\":true}"))
                server.start()
                val hosts = mutableListOf<String>()
                val client = backgroundHttpClient.newBuilder().proxy(Proxy.NO_PROXY).addInterceptor { chain ->
                    val request = chain.request()
                    hosts += request.url.host
                    if (request.url.host == "nelomai.ru") throw SSLHandshakeException("primary unavailable")
                    // Keep OkHttp's actual protocol/retry stack; replace only the destination.
                    chain.proceed(request.newBuilder().url(server.url(request.url.encodedPath)).build())
                }.build()
                val payload = JSONObject().put("operation_id", "22222222-2222-4222-8222-222222222222")
                val result = runCatching { BackgroundHttpApiTransport(newCall = client::newCall)
                    .execute(credential, "POST", "background/token", payload) }
                assertEquals("POST repeated internally after HTTP $status", 1, server.requestCount)
                assertTrue(result.isFailure)
                assertEquals(listOf("nelomai.ru", "nelomai.top"), hosts)
                val received = server.takeRequest(1, TimeUnit.SECONDS)!!
                assertEquals("POST", received.method)
                assertEquals("Device synthetic", received.getHeader("Authorization"))
                assertEquals(payload.toString(), received.body.readUtf8())
            }
        }
    }

    @Test fun oneShotBodyStillTriesTheNextAddressBeforeSending() {
        MockWebServer().use { server ->
            server.enqueue(MockResponse().setBody("{\"ok\":true}"))
            server.start(InetAddress.getByName("127.0.0.1"), 0)
            var lookups = 0
            val client = backgroundHttpClient.newBuilder()
                .proxy(Proxy.NO_PROXY)
                .dns(object : okhttp3.Dns {
                    override fun lookup(hostname: String): List<InetAddress> {
                        lookups++
                        return listOf(InetAddress.getByName("127.0.0.2"), InetAddress.getByName("127.0.0.1"))
                    }
                })
                .addInterceptor { chain ->
                    val request = chain.request()
                    val target = server.url(request.url.encodedPath).newBuilder().host("panel-route.test").build()
                    chain.proceed(request.newBuilder().url(target).build())
                }.build()
            val payload = JSONObject().put("operation_id", "22222222-2222-4222-8222-222222222222")
            assertTrue(BackgroundHttpApiTransport(newCall = client::newCall)
                .execute(credential, "POST", "background/token", payload).getBoolean("ok"))
            assertEquals(1, lookups)
            assertEquals(1, server.requestCount)
            assertEquals(payload.toString(), server.takeRequest(1, TimeUnit.SECONDS)!!.body.readUtf8())
        }
    }
}
