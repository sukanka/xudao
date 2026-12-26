package io.xudao.android.vpn

import android.net.VpnService
import io.xudao.android.NativeBridge
import java.lang.reflect.Modifier
import java.net.InetAddress
import java.net.InetSocketAddress
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

class ConnectionOwnerLookupTest {
    private val local = "fd00:111::1"
    private val remote = "2001:db8::7"
    private val addresses = listOf(local, remote).associateWith { InetAddress.getByName(it) }

    private fun lookup(query: (Int, InetSocketAddress, InetSocketAddress) -> Int) =
        ConnectionOwnerLookup(setOf(addresses.getValue(local)), { addresses.getValue(it) }, query)

    @Test
    fun registrationOverloadsAndOwnerCallbacksKeepTheirJvmSignatures() {
        val bridge = NativeBridge::class.java
        val service = VpnService::class.java
        val string = String::class.java
        val int = Int::class.javaPrimitiveType!!
        val boolean = Boolean::class.javaPrimitiveType!!
        assertEquals(boolean, bridge.getMethod("register", service).returnType)
        assertEquals(boolean, bridge.getMethod("register", service, string, string).returnType)

        val install = bridge.getDeclaredMethod("nativeInstallOwnerUid", string, string)
        assertEquals(boolean, install.returnType)
        assertTrue(Modifier.isStatic(install.modifiers) && Modifier.isNative(install.modifiers))

        val callback = bridge.getMethod("lookupConnectionOwnerUid", int, string, int, string, int)
        assertTrue(Modifier.isStatic(callback.modifiers))
        assertEquals(int, callback.returnType)
        assertEquals(-1, callback.invoke(null, 17, local, 41001, remote, 443))
    }

    @Test
    fun optionalRegistrationPreservesSuccessAndToleratesUnavailableLookup() {
        val provider = lookup { _, _, _ -> 1 }
        assertSame(provider, ConnectionOwnerLookup.installOrNull { provider })
        assertNull(ConnectionOwnerLookup.installOrNull { null })
        assertNull(ConnectionOwnerLookup.installOrNull { throw SecurityException() })
        assertNull(ConnectionOwnerLookup.installOrNull { throw IllegalArgumentException() })
        assertNull(ConnectionOwnerLookup.installOrNull { throw UnsatisfiedLinkError() })
    }

    @Test
    fun tcpAndUdpKeepTheOriginalEndpointsAndZeroIsAUid() {
        for (protocol in listOf(6, 17)) {
            val provider = lookup { actual, source, destination ->
                assertEquals(protocol, actual)
                assertEquals(InetSocketAddress(addresses.getValue(local), 41001), source)
                assertEquals(InetSocketAddress(addresses.getValue(remote), 443), destination)
                0
            }
            assertEquals(0, provider.lookup(protocol, local, 41001, remote, 443))
        }
    }

    @Test
    fun invalidUnknownAndDeniedTuplesYieldNoUid() {
        val unexpected = lookup { _, _, _ -> throw AssertionError("unexpected platform call") }
        assertEquals(-1, unexpected.lookup(1, local, 1234, remote, 80))
        assertEquals(-1, unexpected.lookup(6, local, 0, remote, 80))
        assertEquals(-1, unexpected.lookup(6, local, 1234, remote, 65536))
        assertEquals(-1, unexpected.lookup(6, local, 1234, "invalid", 80))
        assertEquals(-1, unexpected.lookup(17, remote, 1234, local, 80))
        for (failure in listOf(SecurityException(), IllegalArgumentException())) {
            assertEquals(-1, lookup { _, _, _ -> throw failure }.lookup(17, local, 1234, remote, 80))
        }
        for (uid in listOf(-1, -2)) {
            assertEquals(-1, lookup { _, _, _ -> uid }.lookup(17, local, 1234, remote, 80))
        }
    }

    @Test
    fun revocationDiscardsAnInFlightResultAndDisablesFurtherCalls() {
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val provider = lookup { _, _, _ ->
            entered.countDown()
            assertTrue(release.await(5, TimeUnit.SECONDS))
            10234
        }
        val worker = Executors.newSingleThreadExecutor()
        try {
            val pending = worker.submit<Int> { provider.lookup(17, local, 1234, remote, 80) }
            assertTrue(entered.await(5, TimeUnit.SECONDS))
            provider.revoke()
            provider.revoke()
            release.countDown()
            assertEquals(-1, pending.get(5, TimeUnit.SECONDS).toInt())
            assertEquals(-1, provider.lookup(17, local, 1234, remote, 80))
        } finally {
            release.countDown()
            worker.shutdownNow()
        }
    }
}
