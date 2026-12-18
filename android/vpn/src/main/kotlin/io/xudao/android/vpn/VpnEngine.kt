package io.xudao.android.vpn

import io.xudao.android.NativeBridge
import java.io.File
import java.io.IOException
import org.json.JSONException
import org.json.JSONObject

interface VpnEngine {
    /** Runs on the lifecycle executor before the interface exists. */
    fun readiness(): EngineReadiness
    fun start(tunFd: Int): EngineStartResult
    fun stop()
}

sealed interface EngineReadiness {
    data object Ready : EngineReadiness
    data class Unavailable(val error: VpnError) : EngineReadiness
}

sealed interface EngineStartResult {
    data object Started : EngineStartResult
    data class Failed(val error: VpnError) : EngineStartResult
}

internal object VpnProfiles {
    const val DEFAULT = "vpn.toml"
    private val basename = Regex("[A-Za-z0-9][A-Za-z0-9._-]*\\.(toml|yaml|yml)")
    fun valid(name: String): Boolean = name.length in 1..255 && basename.matches(name)

    class Validation(val code: Int, val root: File? = null, val dnsEnabled: Boolean = false)

    fun validate(name: String, privateDirectory: () -> File, requireRouting: Boolean = false): Validation {
        if (!valid(name)) return Validation(NativeErrorCode.INVALID_ARGUMENT)
        return try {
            // Resolve Android system aliases in the trusted parent only. Rust checks
            // the private directory and each profile component with O_NOFOLLOW.
            val storage = privateDirectory()
            val parent = storage.parentFile ?: return Validation(NativeErrorCode.CONFIG)
            val root = File(parent.canonicalFile, storage.name)
            val info = JSONObject(NativeBridge.profileInfo(root.path, File(root, name).path, XudaoVpnService.DEFAULT_MTU))
            val code = info.opt("code") as? Int ?: return Validation(NativeErrorCode.INTERNAL)
            if (code != NativeErrorCode.OK) return Validation(code)
            val dns = info.opt("dns") as? Boolean ?: return Validation(NativeErrorCode.INTERNAL)
            val routing = info.opt("routing") as? Boolean ?: return Validation(NativeErrorCode.INTERNAL)
            if (requireRouting && !routing) return Validation(NativeErrorCode.CONFIG)
            Validation(code, root, dns)
        } catch (_: JSONException) {
            Validation(NativeErrorCode.INTERNAL)
        } catch (_: IOException) {
            Validation(NativeErrorCode.IO)
        } catch (_: SecurityException) {
            Validation(NativeErrorCode.IO)
        }
    }
}

/** Confined to the service executor. Only the trusted Context supplies the directory. */
internal class NativeVpnEngine(private val privateDirectory: () -> File) : VpnEngine {
    var id = 0L
    var profileName = VpnProfiles.DEFAULT
    private var validated: VpnProfiles.Validation? = null
    val dnsEnabled: Boolean get() = validated?.dnsEnabled == true
    var stopCode = NativeErrorCode.OK
        private set

    override fun readiness(): EngineReadiness {
        val validation = VpnProfiles.validate(profileName, privateDirectory)
        validated = validation
        return if (validation.code == NativeErrorCode.OK) EngineReadiness.Ready
        else EngineReadiness.Unavailable(NativeErrorCode.error(validation.code))
    }

    override fun start(tunFd: Int): EngineStartResult {
        val root = validated?.root ?: return EngineStartResult.Failed(NativeErrorCode.error(NativeErrorCode.CONFIG))
        val code = NativeBridge.start(id, root.path, File(root, profileName).path, tunFd, XudaoVpnService.DEFAULT_MTU)
        return if (code == NativeErrorCode.OK) EngineStartResult.Started
        else EngineStartResult.Failed(NativeErrorCode.error(code))
    }

    fun reload(name: String): Int {
        if (!VpnProfiles.valid(name)) return NativeErrorCode.INVALID_ARGUMENT
        val root = validated?.root ?: return NativeErrorCode.NOT_RUNNING
        val code = NativeBridge.reload(id, File(root, name).path)
        if (code == NativeErrorCode.OK) profileName = name
        return code
    }

    fun stats(): String = NativeBridge.stats(id)

    override fun stop() {
        stopCode = NativeBridge.stop(id)
        validated = null
    }
}
