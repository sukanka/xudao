package io.xudao.android.app

import android.content.Context
import android.system.Os
import android.system.OsConstants
import android.util.JsonReader
import android.util.JsonToken
import io.xudao.android.vpn.NativeErrorCode
import io.xudao.android.vpn.XudaoVpnControl
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.future.await
import org.json.JSONArray
import org.json.JSONObject
import java.io.File

private const val PROVIDER_LIMIT = 8 * 1024 * 1024
private const val PROVIDERS_LIMIT = 64 * 1024 * 1024
private const val GEO_LIMIT = 64 * 1024 * 1024
private const val METADATA = "metadata.bin"

private class Resource(val file: String, val url: String, val userAgent: String, val viaProxy: Boolean) {
    val geo = file.endsWith(".dat")

    suspend fun download(directory: File, limit: Int): Int = try {
        currentCoroutineContext().ensureActive()
        checkProfile(limit > 0)
        val destination = File(directory, file)
        val size = downloadLinkedResource(url, userAgent, destination, limit)
        checkProfile(size in 1L..limit.toLong() && destination.isBundleFile(size..size))
        size.toInt()
    } catch (_: Exception) {
        currentCoroutineContext().ensureActive()
        throw ProfileError(if (geo) 103 else 102)
    }
}

private inline fun JsonReader.fields(vararg keys: String, read: (String) -> Unit) {
    val missing = keys.toMutableSet()
    beginObject()
    while (hasNext()) {
        val key = nextName()
        require(missing.remove(key))
        read(key)
    }
    endObject()
    require(missing.isEmpty())
}

private fun JsonReader.string(): String {
    require(peek() == JsonToken.STRING)
    return nextString()
}

private fun JsonReader.resource(): Resource {
    var kind = ""
    var file = ""
    var url = ""
    var userAgent = ""
    var viaProxy = false
    fields("kind", "file", "url", "userAgent", "viaProxy") {
        when (it) {
            "kind" -> kind = string()
            "file" -> file = string()
            "url" -> url = string()
            "userAgent" -> userAgent = string()
            "viaProxy" -> viaProxy = nextBoolean()
        }
    }
    require(when (kind) {
        "proxy", "rule" -> (0 until 32).any { file == "$kind-$it.yaml" }
        "geoip" -> file == "GeoIP.dat"
        "geosite" -> file == "GeoSite.dat"
        else -> false
    })
    subscriptionUri(url)
    require(userAgent.length in 1..512 && userAgent == userAgent.trim() && userAgent.all { it.code in 32..126 })
    return Resource(file, url, userAgent, viaProxy)
}

private fun JsonReader.prefix(): String {
    val cidr = string()
    require(cidr.length in 1..49)
    val address = cidr.substringBefore('/')
    val bits = cidr.substringAfter('/', "")
    val ipv6 = ':' in address
    require(bits.length in 1..3 && bits.all { it in '0'..'9' } && bits.toInt() <= (if (ipv6) 128 else 32))
    require(address.all { it in "0123456789abcdefABCDEF:." })
    require(Os.inet_pton(if (ipv6) OsConstants.AF_INET6 else OsConstants.AF_INET, address) != null)
    return cidr
}

internal class ProfileBundle private constructor(
    private val yaml: ByteArray,
    private val resources: List<Resource>,
    private val exclude: List<String>,
) {
    val summary = ImportSummary(
        providers = resources.count { !it.geo },
        geoFiles = resources.count { it.geo },
        exclusions = exclude.size,
        overrides = resources.count { it.viaProxy },
    )

    suspend fun stage(app: Context, directory: File, file: String, name: String) {
        // Two unique Geo filenames and the shared provider budget cap downloads at 192 MiB.
        var remaining = PROVIDERS_LIMIT
        for (resource in resources) {
            val limit = if (resource.geo) GEO_LIMIT else minOf(PROVIDER_LIMIT, remaining)
            val size = resource.download(directory, limit)
            if (!resource.geo) remaining -= size
        }
        val routes = JSONObject()
            .put("exclude", JSONArray(exclude))
            .put("geoip", resources.any { it.file == "GeoIP.dat" })
            .put("geosite", resources.any { it.file == "GeoSite.dat" })
        File(directory, "profile.yaml").writeNew(yaml)
        File(directory, "routes.json").writeNew(routes.toString().encodeToByteArray())
        File(directory, METADATA).writeNew(ProfileMetadata(name).encrypt(file))
        val code = XudaoVpnControl.validate(app, "${directory.name}/profile.yaml", requireRouting = true).await()
        if (code == NativeErrorCode.CONFIG) throw ProfileError(105)
        checkProfile(code == NativeErrorCode.OK, code)
    }

    companion object {
        suspend fun plan(bytes: ByteArray, source: String?): ProfileBundle {
            val json = XudaoVpnControl.planImport(bytes.decodeToString(throwOnInvalidSequence = true)).await()
            return try {
                JsonReader(json.reader()).use { reader ->
                    var yaml = ""
                    val resources = mutableListOf<Resource>()
                    val exclude = mutableListOf<String>()
                    reader.fields("code", "yaml", "resources", "exclude") {
                        when (it) {
                            "code" -> {
                                require(reader.peek() == JsonToken.NUMBER)
                                val code = reader.nextString().toInt()
                                checkProfile(code == NativeErrorCode.OK, code)
                            }
                            "yaml" -> yaml = reader.string()
                            "resources" -> {
                                reader.beginArray()
                                while (reader.hasNext()) {
                                    require(resources.size < 32)
                                    val item = reader.resource()
                                    require(resources.none { other -> other.file == item.file })
                                    resources.add(item)
                                }
                                reader.endArray()
                            }
                            "exclude" -> {
                                reader.beginArray()
                                while (reader.hasNext()) {
                                    require(exclude.size < 64)
                                    exclude.add(reader.prefix())
                                }
                                reader.endArray()
                            }
                        }
                    }
                    require(reader.peek() == JsonToken.END_DOCUMENT && yaml.isNotBlank())
                    require(resources.isNotEmpty() || exclude.isNotEmpty())
                    require((source == null || source !in yaml) && resources.none { it.url in yaml })
                    ProfileBundle(profileBytes(yaml), resources, exclude)
                }
            } catch (error: Exception) {
                throw ProfileError((error as? ProfileError)?.code ?: NativeErrorCode.CONFIG)
            }
        }
    }
}

internal fun File.bundleProfile(): Profile? {
    if (!bundleDirectories.matches(name) || !isBundleDirectory()) return null
    val target = File(this, "profile.yaml")
    if (!target.isBundleFile(1L..PROFILE_LIMIT.toLong()) || !File(this, "routes.json").isBundleFile(1L..16384L)) return null
    val file = "$name/profile.yaml"
    val metadata = ProfileMetadata.load(file) { File(this, METADATA).readPrivate(16 * 1024) }
    return Profile(file, metadata.name, subscription = false, updatedAt = target.lastModified())
}
