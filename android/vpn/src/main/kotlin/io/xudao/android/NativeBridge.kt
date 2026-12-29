package io.xudao.android

import android.net.ConnectivityManager
import android.net.InetAddresses
import android.net.VpnService
import io.xudao.android.vpn.ConnectionOwnerLookup
import io.xudao.android.vpn.NativeErrorCode
import io.xudao.android.vpn.VpnManagement
import java.net.Socket
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/** One service registration, published only after its native callbacks are installed. */
object NativeBridge {
    private sealed interface Slot
    private data object Changing : Slot
    private class Registration(val service: VpnService, val ownerUid: ConnectionOwnerLookup?, val generation: Long) : Slot {
        val active = AtomicBoolean(true)
    }
    private val slot = AtomicReference<Slot?>()
    @Volatile private var loaded = false

    fun load(): Boolean {
        if (loaded) return true
        return try {
            System.loadLibrary("xudao_android")
            loaded = true
            true
        } catch (_: UnsatisfiedLinkError) {
            false
        } catch (_: SecurityException) {
            false
        }
    }

    fun register(service: VpnService): Boolean = register(service, 0) { null }

    fun register(service: VpnService, ipv4: String, ipv6: String): Boolean =
        registerForForwarding(service, ipv4, ipv6, 0)

    internal fun registerForForwarding(service: VpnService, ipv4: String, ipv6: String, generation: Long): Boolean =
        register(service, generation) {
            ConnectionOwnerLookup.installOrNull { installOwnerUid(service, ipv4, ipv6) }
        }

    private fun register(service: VpnService, generation: Long, owner: () -> ConnectionOwnerLookup?): Boolean {
        if (!load() || !slot.compareAndSet(null, Changing)) return false
        var installed = false
        var published = false
        try {
            installed = nativeInstallSocketProtector() == NativeErrorCode.OK
            if (!installed) return false
            slot.set(Registration(service, owner(), generation))
            published = true
            return true
        } catch (_: LinkageError) {
            return false
        } catch (_: RuntimeException) {
            return false
        } finally {
            if (!published) {
                if (installed) nativeCode { nativeRevokeSocketProtector() }
                slot.set(null)
            }
        }
    }

    private fun installOwnerUid(service: VpnService, ipv4: String, ipv6: String): ConnectionOwnerLookup? {
        val context = service.applicationContext
        val addresses = setOf(InetAddresses.parseNumericAddress(ipv4), InetAddresses.parseNumericAddress(ipv6))
        val lookup = ConnectionOwnerLookup(addresses, InetAddresses::parseNumericAddress) { protocol, local, remote ->
            context.getSystemService(ConnectivityManager::class.java)?.getConnectionOwnerUid(protocol, local, remote)
                ?: ConnectionOwnerLookup.UNKNOWN
        }
        return if (nativeInstallOwnerUid(ipv4, ipv6)) lookup else null
    }

    internal fun invalidate(service: VpnService) {
        val current = slot.get() as? Registration ?: return
        if (current.service === service) {
            current.active.set(false)
            current.ownerUid?.revoke()
        }
    }

    fun unregister(service: VpnService): Boolean {
        val current = slot.get() as? Registration ?: return false
        if (current.service !== service || !slot.compareAndSet(current, Changing)) return false
        return try {
            current.active.set(false)
            current.ownerUid?.revoke()
            nativeCode { nativeRevokeSocketProtector() } == NativeErrorCode.OK
        } finally {
            slot.set(null)
        }
    }

    private fun activeRegistration(generation: Long): Registration? {
        val current = slot.get() as? Registration ?: return null
        return current.takeIf { it.generation == generation && it.active.get() }
    }

    internal fun isActive(generation: Long): Boolean = activeRegistration(generation) != null

    // A changing or invalidated registration still belongs to a service until removal.
    internal fun isUnregistered(): Boolean = slot.get() == null

    internal fun protectSocket(generation: Long, socket: Socket): Boolean {
        val current = activeRegistration(generation) ?: return false
        return try {
            if (socket.isClosed || socket.isConnected) return false
            // Materialize a lazy Socket descriptor without binding or connecting it.
            socket.tcpNoDelay
            current.service.protect(socket) && current.active.get() && slot.get() === current
        } catch (_: Exception) {
            false
        }
    }

    @JvmStatic
    fun protectFd(fd: Int): Boolean {
        val current = slot.get() as? Registration ?: return false
        if (fd < 0 || !current.active.get()) return false
        val protected = try { current.service.protect(fd) } catch (_: Throwable) { false }
        if (!protected && current.generation != 0L && current.active.compareAndSet(true, false)) {
            current.ownerUid?.revoke()
            onNativeEvent(current.generation, NativeErrorCode.PROTECT)
        }
        return protected && current.active.get() && slot.get() === current
    }

    @JvmStatic
    fun lookupConnectionOwnerUid(protocol: Int, localIp: String, localPort: Int, remoteIp: String, remotePort: Int): Int {
        val lookup = (slot.get() as? Registration)?.ownerUid ?: return ConnectionOwnerLookup.UNKNOWN
        return lookup.lookup(protocol, localIp, localPort, remoteIp, remotePort)
    }

    @JvmStatic private fun onNativeEvent(generation: Long, code: Int) = VpnManagement.terminal(generation, code)

    private inline fun nativeCode(call: () -> Int): Int = try { call() }
        catch (_: LinkageError) { NativeErrorCode.IO }
        catch (_: RuntimeException) { NativeErrorCode.INTERNAL }

    internal fun profileInfo(root: String, profile: String, mtu: Int): String =
        if (load()) nativeJson { nativeProfileInfo(root, profile, mtu) } else "{\"code\":11}"
    internal fun subscriptionStatus(root: String, profile: String, mtu: Int): Int =
        if (load()) nativeCode { nativeSubscriptionStatus(root, profile, mtu) } else NativeErrorCode.IO
    internal fun importPlan(yaml: String): String =
        if (load()) nativeJson { nativeImportPlan(yaml) } else "{\"code\":11}"
    internal fun start(
        id: Long, root: String, profile: String, fd: Int, mtu: Int, globalNodes: Boolean, dnsEnabled: Boolean,
    ): Int = nativeCode { nativeStartChecked(id, root, profile, fd, mtu, globalNodes, dnsEnabled) }
    internal fun reload(id: Long, profile: String, globalNodes: Boolean): Int = nativeCode {
        if (globalNodes) nativeUpdateGlobalNodes(id, profile) else nativeUpdateConfig(id, profile)
    }
    internal fun stop(id: Long): Int = nativeCode { nativeStop(id) }
    internal fun stats(id: Long): String = nativeJson { nativeStats(id) }
    internal fun control(id: Long, request: String): String = nativeJson { nativeControl(id, request) }

    private inline fun nativeJson(call: () -> String?): String = try { call() ?: "{\"code\":9}" }
        catch (_: LinkageError) { "{\"code\":11}" }
        catch (_: RuntimeException) { "{\"code\":9}" }

    @JvmStatic private external fun nativeProfileInfo(root: String, profile: String, mtu: Int): String?
    @JvmStatic private external fun nativeSubscriptionStatus(root: String, profile: String, mtu: Int): Int
    @JvmStatic private external fun nativeImportPlan(yaml: String): String?
    @JvmStatic private external fun nativeStartChecked(
        id: Long, root: String, profile: String, fd: Int, mtu: Int, globalNodes: Boolean, dnsEnabled: Boolean,
    ): Int
    @JvmStatic private external fun nativeStart(id: Long, root: String, profile: String, fd: Int, mtu: Int): Int
    @JvmStatic private external fun nativeStartGlobalNodes(id: Long, root: String, profile: String, fd: Int, mtu: Int): Int
    @JvmStatic private external fun nativeUpdateConfig(id: Long, profile: String): Int
    @JvmStatic private external fun nativeUpdateGlobalNodes(id: Long, profile: String): Int
    @JvmStatic private external fun nativeStop(id: Long): Int
    @JvmStatic private external fun nativeStats(id: Long): String?
    @JvmStatic private external fun nativeControl(id: Long, request: String): String?
    @JvmStatic private external fun nativeInstallOwnerUid(ipv4: String, ipv6: String): Boolean
    @JvmStatic external fun nativeInstallSocketProtector(): Int
    @JvmStatic external fun nativeRevokeSocketProtector(): Int
    @JvmStatic external fun nativeCanProtectSocket(path: Int): Boolean
}
