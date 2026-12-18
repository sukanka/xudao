package io.xudao.android.app

import android.system.Os
import android.system.OsConstants
import io.xudao.android.vpn.NativeErrorCode
import io.xudao.android.vpn.XudaoVpnControl
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import okhttp3.Call
import okhttp3.Callback
import okhttp3.ConnectionPool
import okhttp3.ConnectionSpec
import okhttp3.Dns
import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.io.InputStream
import java.net.InetAddress
import java.net.Proxy
import java.net.Socket
import java.net.URI
import java.net.URISyntaxException
import java.net.UnknownHostException
import java.util.concurrent.TimeUnit
import javax.net.SocketFactory
import kotlin.coroutines.CoroutineContext
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

private const val DEADLINE_MS = 30_000L
private const val MAX_LINKED_BYTES = 64 * 1024 * 1024
private val dnsLabel = Regex("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
private val subscriptions by lazy { subscriptionClient(XudaoVpnControl::protectSocket) }
private val linkedResources by lazy { subscriptions.newBuilder().dns(PublicDns).build() }

internal fun subscriptionUri(url: String): URI {
    checkProfile(url.length in 1..8192 && url.all { it.code in 33..126 })
    val uri = try {
        URI(url)
    } catch (_: URISyntaxException) {
        throw ProfileError(NativeErrorCode.INVALID_ARGUMENT)
    }
    checkProfile(
        uri.scheme.equals("https", ignoreCase = true) && !uri.host.isNullOrEmpty() &&
            uri.rawUserInfo == null && uri.rawFragment == null && !uri.rawAuthority.endsWith(":") &&
            (uri.port == -1 || uri.port in 1..65535),
    )
    return uri
}

private fun linkedUrl(url: String): HttpUrl {
    val uri = subscriptionUri(url)
    val target = url.toHttpUrlOrNull() ?: throw ProfileError(NativeErrorCode.INVALID_ARGUMENT)
    checkProfile(
        target.isHttps && target.port == (if (uri.port == -1) 443 else uri.port) &&
            target.username.isEmpty() && target.password.isEmpty() && '%' !in uri.rawAuthority,
    )
    // Literal IPs can bypass OkHttp's DNS hook. Parse only the canonical host, without a lookup.
    val host = target.host
    if (':' in host || host.all { it in '0'..'9' || it == '.' }) {
        val family = if (':' in host) OsConstants.AF_INET6 else OsConstants.AF_INET
        val address = Os.inet_pton(family, host) ?: throw ProfileError(NativeErrorCode.INVALID_ARGUMENT)
        checkProfile(family != OsConstants.AF_INET || address.hostAddress == host)
        checkProfile(address.isPublicInternet())
    } else {
        val name = host.removeSuffix(".")
        checkProfile(host.equals(uri.host, ignoreCase = true) && name.length <= 253 && '.' in name)
        checkProfile(name.split('.').all(dnsLabel::matches))
    }
    return target
}

private object PublicDns : Dns {
    override fun lookup(hostname: String): List<InetAddress> {
        // Check the entire answer OkHttp will dial, without a separate preflight resolution.
        val addresses = try {
            Dns.SYSTEM.lookup(hostname)
        } catch (_: Exception) {
            throw UnknownHostException()
        }
        if (addresses.isEmpty() || addresses.any { !it.isPublicInternet() }) throw UnknownHostException()
        return addresses
    }
}

private fun InetAddress.isPublicInternet(): Boolean {
    val bytes = address
    fun octet(i: Int) = bytes[i].toInt() and 0xff
    if (bytes.size == 4) {
        val second = octet(1)
        val third = octet(2)
        return when (octet(0)) {
            0, 10, 127, in 224..255 -> false
            100 -> second !in 64..127
            169 -> second != 254
            172 -> second !in 16..31
            192 -> when (second) {
                0 -> third != 0 && third != 2
                31 -> third != 196
                52 -> third != 193
                88 -> third != 99
                168 -> false
                175 -> third != 48
                else -> true
            }
            198 -> second !in 18..19 && !(second == 51 && third == 100)
            203 -> !(second == 0 && third == 113)
            else -> true
        }
    }
    if (bytes.size != 16) return false
    // Only global unicast, excluding special assignments, transition and documentation prefixes.
    fun group(i: Int) = (octet(i * 2) shl 8) or octet(i * 2 + 1)
    return when (group(0)) {
        0x2001 -> group(1) >= 0x200 && group(1) != 0xdb8
        0x2002, 0x3ffe -> false
        0x2620 -> !(group(1) == 0x4f && group(2) == 0x8000)
        0x3fff -> group(1) >= 0x1000
        else -> group(0) in 0x2000..0x3fff
    }
}

private class ProtectionRefused : IOException()

private class ProtectedSockets(private val protect: (Socket) -> Boolean) : SocketFactory() {
    override fun createSocket(): Socket {
        val socket = Socket(Proxy.NO_PROXY)
        val allowed = try {
            protect(socket)
        } catch (_: Exception) {
            false
        }
        if (allowed) return socket
        socket.close()
        throw ProtectionRefused()
    }

    // Only OkHttp may connect the protected socket, under its connect timeout.
    override fun createSocket(host: String, port: Int): Socket = throw ProtectionRefused()
    override fun createSocket(host: InetAddress, port: Int): Socket = throw ProtectionRefused()
    override fun createSocket(host: String, port: Int, local: InetAddress, localPort: Int): Socket = throw ProtectionRefused()
    override fun createSocket(host: InetAddress, port: Int, local: InetAddress, localPort: Int): Socket = throw ProtectionRefused()
}

internal fun subscriptionClient(protect: (Socket) -> Boolean): OkHttpClient = OkHttpClient.Builder()
    .proxy(Proxy.NO_PROXY)
    .socketFactory(ProtectedSockets(protect))
    // Never reuse a connection made before VPN startup or under another generation.
    .connectionPool(ConnectionPool(0, 1, TimeUnit.SECONDS))
    .connectionSpecs(listOf(ConnectionSpec.MODERN_TLS))
    .followRedirects(false)
    .followSslRedirects(false)
    .retryOnConnectionFailure(false)
    .callTimeout(DEADLINE_MS, TimeUnit.MILLISECONDS)
    .build()

internal suspend fun downloadSubscription(uri: URI, client: OkHttpClient = subscriptions): ByteArray =
    profileIo {
        val request = Request.Builder().url(uri.toASCIIString())
            .header("User-Agent", "clashmeta")
            .build()
        download(client, request, PROFILE_LIMIT) { input, _ -> input.boundedBytes() }
    }

// Only the confirmed offline import supplies the staging path and per-resource budget.
internal suspend fun downloadLinkedResource(url: String, userAgent: String, destination: File, limit: Int): Long {
    val file = LinkedFile(destination, limit)
    try {
        return profileIo {
            checkProfile(limit in 1..MAX_LINKED_BYTES)
            checkProfile(
                userAgent.length in 1..512 && userAgent.all { it.code in 32..126 } && userAgent == userAgent.trim(),
            )
            val request = Request.Builder().url(linkedUrl(url))
                .header("User-Agent", userAgent)
                .build()
            download(linkedResources, request, limit, file::write)
        }
    } catch (failure: Throwable) {
        file.discard()
        throw failure
    }
}

private suspend fun <T : Any> download(
    client: OkHttpClient,
    request: Request,
    limit: Int,
    consume: (InputStream, CoroutineContext) -> T,
): T =
    // Include time in the dispatcher queue and any blocking platform DNS lookup.
    withTimeoutOrNull(DEADLINE_MS) {
        suspendCancellableCoroutine<T> { reply ->
            val call = client.newCall(request)
            reply.invokeOnCancellation { call.cancel() }
            call.enqueue(object : Callback {
                override fun onFailure(call: Call, e: IOException) {
                    val code = if (e is ProtectionRefused) NativeErrorCode.PROTECT else NativeErrorCode.IO
                    reply.resumeWithException(ProfileError(code))
                }

                override fun onResponse(call: Call, response: Response) {
                    val result = try {
                        response.use {
                            reply.context.ensureActive()
                            val value = consume(it.checkedStream(limit), reply.context)
                            checkProfile(!call.isCanceled(), NativeErrorCode.IO)
                            value
                        }
                    } catch (error: Exception) {
                        reply.resumeWithException(ProfileError((error as? ProfileError)?.code ?: NativeErrorCode.IO))
                        return
                    }
                    reply.resume(result)
                }
            })
        }
    } ?: throw ProfileError(NativeErrorCode.IO)

private fun Response.checkedStream(limit: Int): InputStream {
    checkProfile(code == 200 && header("Content-Range") == null, NativeErrorCode.IO)
    // OkHttp removes the gzip encoding and length when it decodes the stream.
    checkProfile(headers("Content-Encoding").all { it.equals("identity", true) }, NativeErrorCode.IO)
    val content = body ?: throw ProfileError(NativeErrorCode.IO)
    checkProfile(content.contentLength() <= limit, NativeErrorCode.CONFIG)
    return content.byteStream()
}

private class LinkedFile(private val destination: File, private val limit: Int) {
    // Cancellation can resume the caller while OkHttp is still writing or about to start.
    private val writer = Mutex()
    private var created = false

    suspend fun discard() = withContext(NonCancellable) {
        profileIo {
            writer.withLock<Unit> { if (created) destination.delete() }
        }
    }

    fun write(input: InputStream, context: CoroutineContext): Long {
        checkProfile(writer.tryLock(), NativeErrorCode.IO)
        try {
            context.ensureActive()
            val directory = destination.parentFile ?: throw ProfileError(NativeErrorCode.IO)
            directory.checkDirectory()
            val mode = OsConstants.S_IRUSR or OsConstants.S_IWUSR
            val flags = OsConstants.O_CREAT or OsConstants.O_EXCL or OsConstants.O_WRONLY or OsConstants.O_NOFOLLOW
            val fd = Os.open(destination.path, flags, mode)
            created = true
            try {
                val stat = Os.fstat(fd)
                checkProfile(
                    stat.st_uid == Os.getuid() && stat.st_mode == (OsConstants.S_IFREG or mode),
                    NativeErrorCode.IO,
                )
                val size = FileOutputStream(fd).use { output -> copyBounded(input, output, context) }
                context.ensureActive()
                Os.fsync(fd)
                return size
            } finally {
                Os.close(fd)
            }
        } finally {
            writer.unlock()
        }
    }

    private fun copyBounded(input: InputStream, output: FileOutputStream, context: CoroutineContext): Long {
        val buffer = ByteArray(DEFAULT_BUFFER_SIZE)
        var size = 0
        while (true) {
            context.ensureActive()
            val count = input.read(buffer, 0, minOf(buffer.size, limit - size + 1))
            if (count == -1) break
            checkProfile(count > 0 && count <= limit - size, NativeErrorCode.CONFIG)
            context.ensureActive()
            output.write(buffer, 0, count)
            size += count
        }
        checkProfile(size > 0, NativeErrorCode.CONFIG)
        return size.toLong()
    }
}
