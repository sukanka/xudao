package io.xudao.android.vpn

import android.os.ParcelFileDescriptor
import android.system.Os
import android.system.OsConstants
import android.system.StructStat
import android.util.JsonReader
import android.util.JsonToken
import java.io.DataInputStream
import java.io.File
import java.io.FileDescriptor
import java.io.FileInputStream
import java.io.StringReader
import java.net.InetAddress

internal data class VpnRoute(val address: InetAddress, val prefix: Int)

internal object VpnRoutes {
    private const val MAX_BYTES = 8 * 1024
    private const val MAX_EXCLUSIONS = 64
    private const val MAX_ROUTES = 512
    private val cidr = Regex("([0-9a-fA-F:.]{2,45})/(0|[1-9][0-9]{0,2})")

    class Plan(val excluded: Set<VpnRoute>, val included: List<VpnRoute>) {
        // Even a single excluded address could be returned to a VPN client.
        fun captures(pool: VpnRoute): Boolean {
            val network = pool.address.address
            return excluded.none { hole ->
                val other = hole.address.address
                network.size == other.size && (0 until minOf(pool.prefix, hole.prefix)).all {
                    network.bit(it) == other.bit(it)
                }
            }
        }
    }

    private val defaults = Plan(emptySet(), listOf(
        VpnRoute(InetAddress.getByAddress(ByteArray(4)), 0),
        VpnRoute(InetAddress.getByAddress(ByteArray(16)), 0),
    ))

    fun forProfile(root: File, name: String): Plan? {
        if ('/' !in name) return defaults
        return try {
            root.inDirectory { storage ->
                File(storage, name.substringBefore('/')).inDirectory { bundle -> readRoutes(bundle) }
            }
        } catch (_: Exception) {
            // An unavailable or malformed sidecar must never restore the default routes.
            null
        }
    }

    private inline fun <T> File.openPrivate(block: (FileDescriptor, StructStat) -> T): T {
        val flags = OsConstants.O_RDONLY or OsConstants.O_NOFOLLOW or OsConstants.O_NONBLOCK or OsConstants.O_NOCTTY
        val fd = Os.open(path, flags, 0)
        try {
            val stat = Os.fstat(fd)
            require(stat.st_uid == Os.getuid())
            return block(fd, stat)
        } finally {
            Os.close(fd)
        }
    }

    private inline fun <T> File.inDirectory(block: (File) -> T): T = openPrivate { fd, stat ->
        require(OsConstants.S_ISDIR(stat.st_mode))
        // Android can grant write access to the app's own per-UID group.
        require(stat.st_mode and OsConstants.S_IWOTH == 0)
        require(stat.st_mode and OsConstants.S_IWGRP == 0 || stat.st_gid == stat.st_uid)
        // Pin each parent while opening its child with O_NOFOLLOW.
        ParcelFileDescriptor.dup(fd).use { block(File("/proc/self/fd/${it.fd}")) }
    }

    private inline fun <T> File.withData(block: (FileDescriptor, Long) -> T): T = openPrivate { fd, stat ->
        require(stat.st_mode == (OsConstants.S_IFREG or OsConstants.S_IRUSR or OsConstants.S_IWUSR))
        require(stat.st_size > 0)
        block(fd, stat.st_size)
    }

    private fun readRoutes(bundle: File): Plan {
        val json = File(bundle, "routes.json").withData { fd, size ->
            require(size <= MAX_BYTES)
            val bytes = ByteArray(size.toInt())
            DataInputStream(FileInputStream(fd)).use {
                it.readFully(bytes)
                require(it.read() == -1)
            }
            String(bytes, Charsets.UTF_8)
        }
        val exclusions = mutableListOf<VpnRoute>()
        JsonReader(StringReader(json)).use { reader ->
            val keys = mutableSetOf<String>()
            reader.beginObject()
            while (reader.hasNext()) {
                val key = reader.nextName()
                require(keys.add(key))
                when (key) {
                    "exclude" -> {
                        reader.beginArray()
                        while (reader.hasNext()) {
                            require(exclusions.size < MAX_EXCLUSIONS && reader.peek() == JsonToken.STRING)
                            exclusions.add(parseExclusion(reader.nextString()))
                        }
                        reader.endArray()
                    }
                    "geoip", "geosite" -> {
                        require(reader.peek() == JsonToken.BOOLEAN)
                        if (reader.nextBoolean()) {
                            val file = if (key == "geoip") "GeoIP.dat" else "GeoSite.dat"
                            File(bundle, file).withData { _, _ -> Unit }
                        }
                    }
                    else -> throw IllegalArgumentException()
                }
            }
            reader.endObject()
            require(keys.size == 3 && reader.peek() == JsonToken.END_DOCUMENT)
        }
        if (exclusions.isEmpty()) return defaults
        val result = mutableListOf<VpnRoute>()
        for (route in defaults.included) {
            val network = route.address.address
            complement(network, 0, exclusions.filter { it.address.address.size == network.size }, result)
        }
        return Plan(exclusions.toSet(), result)
    }

    private fun ByteArray.bit(index: Int) = this[index / 8].toInt() and (0x80 ushr (index % 8)) != 0

    fun parseNetwork(value: String): VpnRoute {
        val (literal, length) = requireNotNull(cidr.matchEntire(value)).destructured
        val ipv6 = ':' in literal
        val family = if (ipv6) OsConstants.AF_INET6 else OsConstants.AF_INET
        val address = requireNotNull(Os.inet_pton(family, literal))
        val network = address.address
        val bits = if (ipv6) 128 else 32
        val prefix = length.toInt()
        require(network.size * 8 == bits && prefix <= bits)
        require((prefix until bits).none { network.bit(it) })
        return VpnRoute(address, prefix)
    }

    private fun parseExclusion(value: String): VpnRoute {
        val route = parseNetwork(value)
        val network = route.address.address
        val ipv6 = network.size == 16
        val family = if (ipv6) OsConstants.AF_INET6 else OsConstants.AF_INET
        val dns = if (ipv6) XudaoVpnService.DNS_V6 else XudaoVpnService.DNS_V4
        val assigned = requireNotNull(Os.inet_pton(family, dns)).address
        require((0 until route.prefix).any { network.bit(it) != assigned.bit(it) })
        return route
    }

    // Split only prefixes containing a hole. Each emitted subtree is maximal, even for overlapping exclusions.
    private fun complement(network: ByteArray, prefix: Int, holes: List<VpnRoute>, result: MutableList<VpnRoute>) {
        if (holes.isEmpty()) {
            require(result.size < MAX_ROUTES)
            val address = InetAddress.getByAddress(network)
            require(address.address.size == network.size && !address.isLoopbackAddress)
            result.add(VpnRoute(address, prefix))
            return
        }
        if (holes.any { it.prefix == prefix }) return
        val (upper, lower) = holes.partition { it.address.address.bit(prefix) }
        complement(network, prefix + 1, lower, result)
        val next = network.copyOf()
        next[prefix / 8] = (next[prefix / 8].toInt() or (0x80 ushr (prefix % 8))).toByte()
        complement(next, prefix + 1, upper, result)
    }
}
