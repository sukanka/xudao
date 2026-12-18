package io.xudao.android.app

import io.xudao.android.vpn.NativeErrorCode
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.asExecutor
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withTimeoutOrNull
import java.io.DataInputStream
import java.io.InputStream
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.Socket
import java.net.URI
import java.net.URISyntaxException
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLSocket

private val transport = Dispatchers.IO.limitedParallelism(1).asExecutor()
private const val TIMEOUT_MS = 10_000
private const val HEADER_LIMIT = 32 * 1024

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

// Android HttpsURLConnection connects TCP before calling its TLS factory. Protect
// the actual socket first, then layer the platform trust and hostname checks on it.
internal suspend fun downloadSubscription(uri: URI, protect: (Socket) -> Boolean): ByteArray =
    withTimeoutOrNull(30_000) {
        suspendCancellableCoroutine { reply ->
            val socket = Socket(Proxy.NO_PROXY)
            reply.invokeOnCancellation { runCatching { socket.close() } }
            // Platform DNS can block independently of the socket's connect timeout.
            transport.execute {
                if (reply.isActive) reply.resumeWith(runCatching { socket.use { fetch(it, uri, protect) } })
            }
        }
    } ?: throw ProfileError(NativeErrorCode.IO)

private fun fetch(socket: Socket, uri: URI, protect: (Socket) -> Boolean): ByteArray {
    // Android creates the descriptor lazily. Setting an option creates it without binding.
    socket.soTimeout = TIMEOUT_MS
    val protected = try {
        protect(socket)
    } catch (_: Exception) {
        false
    }
    checkProfile(protected, NativeErrorCode.PROTECT)
    val host = uri.host.removeSurrounding("[", "]")
    val port = if (uri.port == -1) 443 else uri.port
    socket.connect(InetSocketAddress(host, port), TIMEOUT_MS)
    val factory = HttpsURLConnection.getDefaultSSLSocketFactory()
    return (factory.createSocket(socket, host, port, true) as SSLSocket).use { tls ->
        tls.soTimeout = TIMEOUT_MS
        tls.sslParameters = tls.sslParameters.apply { endpointIdentificationAlgorithm = "HTTPS" }
        tls.startHandshake()
        checkProfile(HttpsURLConnection.getDefaultHostnameVerifier().verify(host, tls.session), NativeErrorCode.IO)
        val path = uri.rawPath.ifEmpty { "/" } + (uri.rawQuery?.let { "?$it" } ?: "")
        val request = "GET $path HTTP/1.0\r\nHost: ${uri.rawAuthority}\r\n" +
            "Accept-Encoding: identity\r\nConnection: close\r\n\r\n"
        tls.outputStream.write(request.toByteArray(Charsets.US_ASCII))
        subscriptionResponse(tls.inputStream.buffered())
    }
}

// Only a single fixed-length identity response is accepted. No redirect, trailer,
// compression, transfer coding or connection reuse can change the document boundary.
internal fun subscriptionResponse(input: InputStream): ByteArray {
    var remaining = HEADER_LIMIT
    fun line(): String = buildString {
        while (true) {
            checkProfile(--remaining > 0, NativeErrorCode.IO)
            val next = input.read()
            if (next == 13) {
                checkProfile(--remaining >= 0 && input.read() == 10, NativeErrorCode.IO)
                break
            }
            checkProfile(next in 32..126 || next == 9, NativeErrorCode.IO)
            append(next.toChar())
        }
    }

    checkProfile(Regex("HTTP/1\\.[01] 200( .*)?").matches(line()), NativeErrorCode.IO)
    var length: Int? = null
    while (true) {
        val header = line()
        if (header.isEmpty()) break
        val key = header.substringBefore(":", "")
        checkProfile(key.isNotEmpty() && key.all { it.isLetterOrDigit() || it == '-' }, NativeErrorCode.IO)
        val value = header.substringAfter(":").trim()
        when (key.lowercase()) {
            "transfer-encoding", "content-range" -> throw ProfileError(NativeErrorCode.IO)
            "content-encoding" -> checkProfile(value.equals("identity", true), NativeErrorCode.IO)
            "content-length" -> {
                checkProfile(length == null && value.all(Char::isDigit), NativeErrorCode.IO)
                length = value.toIntOrNull() ?: throw ProfileError(NativeErrorCode.IO)
            }
        }
    }
    val size = length ?: throw ProfileError(NativeErrorCode.IO)
    checkProfile(size in 1..PROFILE_LIMIT, NativeErrorCode.CONFIG)
    return ByteArray(size).also { DataInputStream(input).readFully(it) }
}
