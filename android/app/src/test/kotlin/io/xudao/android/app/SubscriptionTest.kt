package io.xudao.android.app

import io.xudao.android.vpn.NativeErrorCode
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.ByteArrayOutputStream
import java.io.File
import java.net.InetAddress
import java.net.Proxy
import java.net.ServerSocket
import java.net.Socket
import java.security.KeyStore
import java.util.UUID
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

import java.util.zip.GZIPOutputStream
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

class SubscriptionTest {
    @get:Rule val folder = TemporaryFolder()

    @Test
    fun httpsOnlyWithNoCredentialsOrLocalPaths() {
        val uri = subscriptionUri("https://example.org:8443/p.yml?q=a%2Fb")
        assertEquals("yml", profileExtension(uri.rawPath))
        assertEquals("q=a%2Fb", uri.rawQuery)
        for (url in listOf(
            "file:///a.yaml", "content://local/a.toml", "../foo", "/etc/example.yaml", "//example.org",
            "http://example.org", "https:/foo", "https://user@example.org", "https://example.org/#f",
            "https://example.org:0", "https://example.org:65536", "https://example.org/\r\nHost: other",
            "https://example.org/" + "a".repeat(8192),
        )) {
            val error = assertThrows(ProfileError::class.java) { subscriptionUri(url) }
            assertEquals(NativeErrorCode.INVALID_ARGUMENT, error.code)
            assertNull(error.cause)
        }
    }

    @Test
    fun protectRefusalClosesTheUnconnectedSocket() {
        lateinit var socket: Socket
        val client = subscriptionClient {
            socket = it
            false
        }
        assertEquals(Proxy.NO_PROXY, client.proxy)
        assertTrue(client.connectionSpecs.all { it.isTls })
        assertTrue(client.callTimeoutMillis in 1..30_000)
        val error = assertThrows(ProfileError::class.java) {
            runBlocking { downloadSubscription(subscriptionUri("https://127.0.0.1/profile"), client) }
        }
        assertEquals(NativeErrorCode.PROTECT, error.code)
        assertFalse(socket.isConnected)
        assertFalse(socket.isBound)
        assertTrue(socket.isClosed)
    }

    @Test
    fun cancellationClosesTheSocketDuringTlsHandshake() = runBlocking {
        ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { server ->
            server.soTimeout = 5_000
            val started = CompletableDeferred<Socket>()
            val client = subscriptionClient { started.complete(it) }
            val pending = launch {
                downloadSubscription(subscriptionUri("https://127.0.0.1:${server.localPort}/p"), client)
            }
            val socket = withTimeout(5_000) { started.await() }
            server.accept().use {
                pending.cancelAndJoin()
                assertTrue(socket.isClosed)
            }
        }
    }

    @Test
    fun streamChunkedGzipUnderTheDecodedLimitAndRejectRedirects() {
        val (tls, trust) = loopbackTls()
        val protected = AtomicInteger()
        val client = subscriptionClient {
            protected.incrementAndGet()
            !it.isConnected && !it.isBound
        }.newBuilder().sslSocketFactory(tls.socketFactory, trust).build()
        tls.serverSocketFactory.createServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { server ->
            server.soTimeout = 5_000
            val uri = subscriptionUri("https://127.0.0.1:${server.localPort}/profile")
            fun fetch(response: ByteArray) = runBlocking {
                val pending = async(start = CoroutineStart.UNDISPATCHED) { downloadSubscription(uri, client) }
                server.accept().use { peer ->
                    peer.soTimeout = 5_000
                    val headers = peer.getInputStream().bufferedReader().lineSequence().takeWhile { it.isNotEmpty() }.toList()
                    assertEquals("User-Agent: clashmeta", headers.single { it.startsWith("User-Agent:", ignoreCase = true) })
                    peer.getOutputStream().write(response)
                }
                pending.await()
            }

            val yaml = "rules: ['MATCH,DIRECT']\n".encodeToByteArray()
            assertTrue(yaml.contentEquals(fetch(chunkedGzip(yaml))))
            val oversized = assertThrows(ProfileError::class.java) { fetch(chunkedGzip(ByteArray(PROFILE_LIMIT + 1))) }
            assertEquals(NativeErrorCode.CONFIG, oversized.code)
            val redirect = assertThrows(ProfileError::class.java) {
                fetch("HTTP/1.1 302 Found\r\nLocation: /other\r\nContent-Length: 0\r\n\r\n".encodeToByteArray())
            }
            assertEquals(NativeErrorCode.IO, redirect.code)
            assertNull(redirect.cause)
            assertEquals(3, protected.get())
        }
    }

    private fun chunkedGzip(bytes: ByteArray): ByteArray {
        val gzip = ByteArrayOutputStream()
        GZIPOutputStream(gzip).use { it.write(bytes) }
        val headers = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Encoding: gzip\r\n\r\n"
        return (headers + gzip.size().toString(16) + "\r\n").encodeToByteArray() +
            gzip.toByteArray() + "\r\n0\r\n\r\n".encodeToByteArray()
    }

    // Generate a short-lived loopback identity with the test JDK. Trust it only on this client.
    private fun loopbackTls(): Pair<SSLContext, X509TrustManager> {
        val store = folder.root.resolve("loopback.p12")
        val password = UUID.randomUUID().toString()
        val process = ProcessBuilder(
            File(System.getProperty("java.home"), "bin/keytool").path,
            "-genkeypair", "-alias", "loopback", "-keyalg", "EC", "-validity", "1",
            "-dname", "CN=localhost", "-ext", "SAN=ip:127.0.0.1", "-storetype", "PKCS12",
            "-keystore", store.path, "-storepass", password, "-noprompt",
        ).start()
        try {
            assertTrue(process.waitFor(15, TimeUnit.SECONDS))
            assertEquals(0, process.exitValue())
        } finally {
            process.destroyForcibly()
        }
        val keys = KeyStore.getInstance("PKCS12")
        store.inputStream().use { keys.load(it, password.toCharArray()) }
        val identity = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm())
        identity.init(keys, password.toCharArray())
        val trust = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
        trust.init(keys)
        val tls = SSLContext.getInstance("TLS")
        tls.init(identity.keyManagers, trust.trustManagers, null)
        return tls to (trust.trustManagers.single() as X509TrustManager)
    }
}
