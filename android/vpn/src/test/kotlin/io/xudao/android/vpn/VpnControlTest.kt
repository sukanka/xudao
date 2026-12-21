package io.xudao.android.vpn

import android.content.Context
import io.xudao.android.NativeBridge
import java.io.File
import java.lang.reflect.Modifier
import java.net.Socket
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit.SECONDS
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class VpnControlTest {
    @Test
    fun idleControlAndProtectionLeaveTheCallerInChargeOfTheSocket() {
        assertEquals("{\"code\":4}", XudaoVpnControl.control("{}").get(2, SECONDS))
        assertEquals(0L, XudaoVpnControl.startedAtMillis)
        assertNull(XudaoVpnControl.activeProfile)
        Socket().use { socket ->
            assertTrue(XudaoVpnControl.protectSocket(socket))
            assertFalse(socket.isClosed || socket.isConnected || socket.isBound)
        }
    }

    @Test
    fun protectionFailsClosedDuringTransitionsAndWithoutALiveRegistration() {
        val original = VpnManagement.snapshot
        try {
            Socket().use { socket ->
                for (state in listOf(VpnLifecycleState.STARTING, VpnLifecycleState.STOPPING)) {
                    VpnManagement.snapshot = VpnSnapshot(VpnServiceStatus(state))
                    assertFalse(XudaoVpnControl.protectSocket(socket))
                }
                VpnManagement.snapshot = VpnSnapshot(VpnServiceStatus(VpnLifecycleState.RUNNING), 42, 100, "work.yml")
                assertFalse(XudaoVpnControl.protectSocket(socket))
                assertEquals("{\"code\":4}", XudaoVpnControl.control("{}").get(2, SECONDS))
                assertFalse(socket.isClosed || socket.isConnected || socket.isBound)
            }
        } finally {
            VpnManagement.snapshot = original
        }
    }

    @Test
    fun retainedStartupErrorAllowsSubscriptionSocketsAfterCleanup() {
        val original = VpnManagement.snapshot
        try {
            val error = NativeErrorCode.error(NativeErrorCode.CONFIG)
            VpnManagement.snapshot = VpnSnapshot(VpnServiceStatus(VpnLifecycleState.ERROR, error))
            Socket().use { socket ->
                assertTrue(XudaoVpnControl.protectSocket(socket))
                assertFalse(socket.isClosed || socket.isConnected || socket.isBound)
            }
            assertEquals(error, XudaoVpnControl.status.error)
        } finally {
            VpnManagement.snapshot = original
        }
    }

    @Test
    fun offlineValidationUsesTheSameBasenameAndPrivateRootChecksAsStartup() {
        val queue = VpnControlQueue(currentGeneration = { error("validation queried a service") })
        assertEquals(NativeErrorCode.INVALID_ARGUMENT, queue.validate("../bad.yaml") { error("read storage") }.get(2, SECONDS))
        assertEquals(NativeErrorCode.CONFIG, queue.validate("work.yaml") { File("no-parent") }.get(2, SECONDS))
        assertEquals(NativeErrorCode.IO, queue.validate("work.yaml") { throw SecurityException() }.get(2, SECONDS))
    }

    @Test
    fun subscriptionPreflightOnlyChecksPlainProfilesAndFailsClosedWithoutNativeCode() {
        val queue = VpnControlQueue(currentGeneration = { error("queried a service") })
        for (name in listOf("../bad.yaml", "bundle-${"a".repeat(32)}/profile.yaml")) {
            val result = queue.subscriptionStatus(name) { error("read storage") }
            assertEquals(NativeErrorCode.INVALID_ARGUMENT, result.get(2, SECONDS))
        }
        assertEquals(NativeErrorCode.CONFIG, queue.subscriptionStatus("work.yaml") { File("no-parent") }.get(2, SECONDS))
        assertEquals(NativeErrorCode.IO, queue.subscriptionStatus("work.yaml") { File("/private") }.get(2, SECONDS))
        val string = String::class.java
        val method = NativeBridge::class.java.getDeclaredMethod("nativeSubscriptionStatus", string, string, Int::class.javaPrimitiveType)
        assertTrue(Modifier.isStatic(method.modifiers) && Modifier.isNative(method.modifiers))
        assertEquals(Int::class.javaPrimitiveType, method.returnType)
        assertEquals("E_SUBSCRIPTION_RULES", NativeErrorCode.error(13).code)
        assertEquals("E_ROUTING_REQUIRED", NativeErrorCode.error(14).code)
    }

    @Test
    fun globalConsentCannotTargetSnapshotsAndLegacyReloadStillAcceptsTheirNames() {
        val bundle = "bundle-${"a".repeat(32)}/profile.yaml"
        assertEquals(NativeErrorCode.INVALID_ARGUMENT, XudaoVpnControl.reload(bundle, true).get(2, SECONDS))
        assertEquals(NativeErrorCode.NOT_RUNNING, XudaoVpnControl.reload(bundle).get(2, SECONDS))
        val engine = NativeVpnEngine { error("read a snapshot with a routing override") }
        engine.profileName = bundle
        engine.globalNodes = true
        assertTrue(engine.readiness() is EngineReadiness.Unavailable)
    }

    @Test
    fun profileInfoAndBothValidationOverloadsKeepTheirJvmSignatures() {
        val string = String::class.java
        val method = NativeBridge::class.java.getDeclaredMethod("nativeProfileInfo", string, string, Int::class.javaPrimitiveType)
        assertTrue(Modifier.isPrivate(method.modifiers) && Modifier.isStatic(method.modifiers) && Modifier.isNative(method.modifiers))
        assertEquals(string, method.returnType)
        val control = XudaoVpnControl::class.java
        val original = control.getMethod("validate", Context::class.java, string)
        val extended = control.getMethod("validate", Context::class.java, string, Boolean::class.javaPrimitiveType)
        assertEquals(java.util.concurrent.CompletableFuture::class.java, original.returnType)
        assertEquals(original.returnType, extended.returnType)
    }

    @Test
    fun controlHasTheExpectedJniSignatureAndHandlesAMissingLibrary() {
        val method = NativeBridge::class.java.getDeclaredMethod("nativeControl", Long::class.javaPrimitiveType, String::class.java)
        assertTrue(Modifier.isPrivate(method.modifiers) && Modifier.isStatic(method.modifiers) && Modifier.isNative(method.modifiers))
        assertEquals(String::class.java, method.returnType)
        assertEquals("{\"code\":11}", NativeBridge.control(1, "{}"))
    }

    @Test
    fun fullProbeQueueCannotBlockLifecycleOrRetargetOldRequests() {
        val generation = AtomicLong(41)
        val entered = CountDownLatch(2)
        val release = CountDownLatch(1)
        val calls = AtomicInteger()
        val queue = VpnControlQueue(generation::get) { id, request ->
            calls.incrementAndGet()
            if (id == 41L) {
                entered.countDown()
                assertTrue(release.await(5, SECONDS))
            }
            "{\"code\":0,\"id\":$id,\"request\":$request}"
        }
        try {
            val probes = List(2) { queue.control("{}") }
            assertTrue(entered.await(2, SECONDS))
            val queued = List(8) { queue.control("{}") }
            assertEquals("{\"code\":11}", queue.control("{}").get(1, SECONDS))
            assertEquals("{\"code\":1}", queue.control("x".repeat(65537)).get(1, SECONDS))
            val invalid = queue.validate("../bad.yaml") { error("read storage") }
            assertEquals(NativeErrorCode.INVALID_ARGUMENT, invalid.get(1, SECONDS))
            val refused = queue.validate("work.yaml") { error("read storage") }
            assertEquals(NativeErrorCode.IO, refused.get(1, SECONDS))
            assertEquals(42L, VpnManagement.submit { generation.incrementAndGet() }.get(2, SECONDS))
            release.countDown()
            for (result in probes + queued) assertEquals("{\"code\":4}", result.get(2, SECONDS))
            assertEquals(2, calls.get())
            assertEquals("{\"code\":0,\"id\":42,\"request\":{}}", queue.control("{}").get(2, SECONDS))
        } finally {
            release.countDown()
        }
    }
}
