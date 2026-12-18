package io.xudao.android.app

import io.xudao.android.vpn.NativeErrorCode
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.EOFException
import java.net.Socket
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

class SubscriptionTest {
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
        val error = assertThrows(ProfileError::class.java) {
            runBlocking {
                downloadSubscription(subscriptionUri("https://example.invalid/profile")) {
                    socket = it
                    assertFalse(it.isConnected)
                    assertFalse(it.isBound)
                    false
                }
            }
        }
        assertEquals(NativeErrorCode.PROTECT, error.code)
        assertTrue(socket.isClosed)
    }

    @Test
    fun cancellationClosesTheSocketWhileTheWorkerIsBlocked() = runBlocking {
        val started = CompletableDeferred<Socket>()
        val release = CountDownLatch(1)
        val pending = launch {
            downloadSubscription(subscriptionUri("https://example.invalid/p")) {
                started.complete(it)
                release.await(5, TimeUnit.SECONDS)
                false
            }
        }
        try {
            val socket = withTimeout(5_000) { started.await() }
            pending.cancelAndJoin()
            assertTrue(socket.isClosed)
        } finally {
            release.countDown()
        }
    }

    @Test
    fun rejectRedirectsAndAmbiguousOrOversizedBodies() {
        fun response(headers: String, status: String = "200 OK") =
            subscriptionResponse(("HTTP/1.1 " + status + "\r\n" + headers + "\r\n\r\nabc").byteInputStream())

        val length = "Content-Length: 3"
        assertEquals("abc", response("content-length: 3").decodeToString())
        assertThrows(ProfileError::class.java) { response("Location: https://other.invalid\r\n" + length, "302 Found") }
        for (headers in listOf(
            "Content-Length: -1", "Content-Length: 4194305", "Content-Length: 999999999999",
            length + "\r\n" + length, "Transfer-Encoding: chunked\r\n" + length, "Content-Encoding: gzip\r\n" + length,
            "X-Pad: " + "a".repeat(32768) + "\r\n" + length, " " + length, "X-Only: test",
        )) {
            assertThrows(ProfileError::class.java) { response(headers) }
        }
        assertThrows(EOFException::class.java) { response("Content-Length: 4") }
    }
}
