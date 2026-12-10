package io.xudao.android

import android.annotation.TargetApi
import android.net.ConnectivityManager
import android.net.InetAddresses
import android.net.VpnService
import android.os.Build
import io.xudao.android.vpn.ConnectionOwnerLookup
import io.xudao.android.vpn.NativeErrorCode

/**
 * JNI callbacks for the active VPN's outbound socket protection and optional UID lookup.
 *
 * The class name and method signatures are part of the ABI: they must match
 * `Java_io_xudao_android_NativeBridge_*` exports in
 * `crates/xudao-android/src/jni.rs` and the cached callback lookup performed by
 * `nativeInstallSocketProtector`. Renaming either class or method breaks
 * protection, so `consumer-rules.pro` keeps them.
 *
 * Registration is one owned slot. [register] publishes this service only after
 * the native slot accepts it; a refused or competing install never touches the
 * existing owner. [unregister] revokes only the matching owner.
 */
object NativeBridge {
    private class Registration(val service: VpnService, val ownerUid: ConnectionOwnerLookup?)

    @Volatile
    private var registration: Registration? = null

    @Volatile
    private var loaded: Boolean = false

    @Volatile
    private var loadError: String? = null

    /**
     * Loads `libxudao_android.so` once. The service calls this only after the
     * forwarding gate accepts a start, never during ordinary startup.
     */
    fun load(): Boolean {
        if (loaded) return true
        synchronized(this) {
            if (loaded) return true
            if (loadError != null) return false
            return try {
                System.loadLibrary("xudao_android")
                loaded = true
                true
            } catch (error: UnsatisfiedLinkError) {
                loadError = "libxudao_android.so could not be loaded."
                false
            } catch (error: SecurityException) {
                loadError = "Loading libxudao_android.so was refused."
                false
            }
        }
    }

    /**
     * Installs the protector for [service] and then publishes it as the
     * synchronous `protect` target. Returns false when another owner exists,
     * the library is missing, or the native slot refuses; a failed install
     * never revokes the existing registration.
     */
    fun register(service: VpnService): Boolean = register(service, null, null)

    internal fun register(service: VpnService, ipv4: String?, ipv6: String?): Boolean {
        synchronized(this) {
            if (registration != null) return false
            if (!load()) return false
            val status = try {
                nativeInstallSocketProtector()
            } catch (throwable: Throwable) {
                NativeErrorCode.INTERNAL
            }
            if (status != NativeErrorCode.OK) return false
            val ownerUid = if (ipv4 == null || ipv6 == null) null else {
                ConnectionOwnerLookup.forApi(Build.VERSION.SDK_INT) { installOwnerUid(service, ipv4, ipv6) }
            }
            registration = Registration(service, ownerUid)
            return true
        }
    }

    @TargetApi(Build.VERSION_CODES.Q)
    private fun installOwnerUid(service: VpnService, ipv4: String, ipv6: String): ConnectionOwnerLookup? {
        val context = service.applicationContext
        val addresses = setOf(InetAddresses.parseNumericAddress(ipv4), InetAddresses.parseNumericAddress(ipv6))
        val lookup = ConnectionOwnerLookup(addresses, InetAddresses::parseNumericAddress) { protocol, local, remote ->
            val manager = context.getSystemService(ConnectivityManager::class.java)
            manager?.getConnectionOwnerUid(protocol, local, remote) ?: ConnectionOwnerLookup.UNKNOWN
        }
        return if (nativeInstallOwnerUid(ipv4, ipv6)) lookup else null
    }

    internal fun revokeOwnerUid(service: VpnService) {
        val current = registration ?: return
        if (current.service === service) current.ownerUid?.revoke()
    }

    /**
     * Revokes [service] only when it is the current owner, then clears the
     * callback target. Returns false when [service] does not own the slot.
     */
    fun unregister(service: VpnService): Boolean {
        synchronized(this) {
            val current = registration ?: return false
            if (current.service !== service) return false
            current.ownerUid?.revoke()
            val revoked = try {
                load() && nativeRevokeSocketProtector() == NativeErrorCode.OK
            } catch (throwable: Throwable) {
                false
            }
            registration = null
            return revoked
        }
    }

    /**
     * Cached by Rust as a static method and called on the socket-creation
     * thread while the fd is unbound. It must return before the caller can use
     * the socket, and it never retains, adopts, duplicates, or closes the fd.
     */
    @JvmStatic
    fun protectFd(fd: Int): Boolean {
        if (fd < 0) return false
        val current = registration ?: return false
        val protected = try {
            current.service.protect(fd)
        } catch (throwable: Throwable) {
            // A revoked or torn-down service must refuse, not fail the engine.
            false
        }
        // A revoke or hand-over during protect() invalidates this approval.
        return registration === current && protected
    }

    @JvmStatic
    fun lookupConnectionOwnerUid(protocol: Int, localIp: String, localPort: Int, remoteIp: String, remotePort: Int): Int {
        val lookup = registration?.ownerUid ?: return ConnectionOwnerLookup.UNKNOWN
        return lookup.lookup(protocol, localIp, localPort, remoteIp, remotePort)
    }

    @JvmStatic
    private external fun nativeInstallOwnerUid(ipv4: String, ipv6: String): Boolean

    @JvmStatic
    external fun nativeInstallSocketProtector(): Int

    @JvmStatic
    external fun nativeRevokeSocketProtector(): Int

    @JvmStatic
    external fun nativeCanProtectSocket(path: Int): Boolean
}
