package io.xudao.android.app

import io.xudao.android.vpn.NativeErrorCode
import io.xudao.android.vpn.XudaoVpnControl
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withTimeoutOrNull
import okhttp3.Call
import okhttp3.Callback
import okhttp3.ConnectionPool
import okhttp3.ConnectionSpec
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import java.io.IOException
import java.net.InetAddress
import java.net.Proxy
import java.net.Socket
import java.net.URI
import java.net.URISyntaxException
import java.util.concurrent.TimeUnit
import javax.net.SocketFactory
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

private const val DEADLINE_MS = 30_000L
private val subscriptions by lazy { subscriptionClient(XudaoVpnControl::protectSocket) }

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
    // Include time in the dispatcher queue and any blocking platform DNS lookup.
    withTimeoutOrNull(DEADLINE_MS) {
        val request = Request.Builder().url(uri.toASCIIString())
            .header("User-Agent", "Clash.Meta/1.19.0 (compatible, xudao)")
            .build()
        suspendCancellableCoroutine { reply ->
            val call = client.newCall(request)
            reply.invokeOnCancellation { call.cancel() }
            call.enqueue(object : Callback {
                override fun onFailure(call: Call, e: IOException) {
                    val code = if (e is ProtectionRefused) NativeErrorCode.PROTECT else NativeErrorCode.IO
                    reply.resumeWithException(ProfileError(code))
                }

                override fun onResponse(call: Call, response: Response) {
                    val bytes = try {
                        response.use { it.profileBody() }
                    } catch (error: Exception) {
                        reply.resumeWithException(ProfileError((error as? ProfileError)?.code ?: NativeErrorCode.IO))
                        return
                    }
                    reply.resume(bytes)
                }
            })
        }
    } ?: throw ProfileError(NativeErrorCode.IO)

private fun Response.profileBody(): ByteArray {
    checkProfile(code == 200 && header("Content-Range") == null, NativeErrorCode.IO)
    // OkHttp removes the gzip encoding and length when it decodes the stream.
    checkProfile(headers("Content-Encoding").all { it.equals("identity", true) }, NativeErrorCode.IO)
    val content = body ?: throw ProfileError(NativeErrorCode.IO)
    checkProfile(content.contentLength() <= PROFILE_LIMIT, NativeErrorCode.CONFIG)
    return content.byteStream().boundedBytes()
}
