package io.xudao.android.vpn

import java.net.InetAddress
import java.net.InetSocketAddress

/** One active VPN's synchronous callback, invoked from a native blocking worker. */
internal class ConnectionOwnerLookup(
    private val localAddresses: Set<InetAddress>,
    private val parseNumeric: (String) -> InetAddress,
    private val getUid: (Int, InetSocketAddress, InetSocketAddress) -> Int,
) {
    @Volatile private var active = true

    fun revoke() {
        active = false
    }

    fun lookup(protocol: Int, localIp: String, localPort: Int, remoteIp: String, remotePort: Int): Int {
        if (!active || (protocol != TCP && protocol != UDP) ||
            localPort !in 1..65535 || remotePort !in 1..65535) return UNKNOWN
        val uid = try {
            val local = InetSocketAddress(parseNumeric(localIp), localPort)
            val remote = InetSocketAddress(parseNumeric(remoteIp), remotePort)
            if (local.address !in localAddresses || remote.address.isAnyLocalAddress ||
                local.address.javaClass != remote.address.javaClass) return UNKNOWN
            getUid(protocol, local, remote)
        } catch (_: RuntimeException) {
            // Includes permission denial and tuples rejected by ConnectivityManager.
            return UNKNOWN
        }
        return if (active && uid >= 0) uid else UNKNOWN
    }

    companion object {
        const val UNKNOWN = -1
        private const val TCP = 6
        private const val UDP = 17

        fun forApi(api: Int, install: () -> ConnectionOwnerLookup?): ConnectionOwnerLookup? {
            if (api < 29) return null
            return try {
                install()
            } catch (_: RuntimeException) {
                null
            } catch (_: LinkageError) {
                null
            }
        }
    }
}
