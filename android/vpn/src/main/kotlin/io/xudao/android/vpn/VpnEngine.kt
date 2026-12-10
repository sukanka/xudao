package io.xudao.android.vpn

import io.xudao.android.NativeBridge
import java.io.File
import java.io.IOException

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
}

/** Confined to the service executor. Only the trusted Context supplies the directory. */
internal class NativeVpnEngine(private val privateDirectory: () -> File) : VpnEngine {
    var id = 0L
    var profileName = VpnProfiles.DEFAULT
    private var directory: File? = null
    var stopCode = NativeErrorCode.OK
        private set

    override fun readiness(): EngineReadiness {
        val code = try {
            if (!VpnProfiles.valid(profileName)) return EngineReadiness.Unavailable(NativeErrorCode.error(NativeErrorCode.INVALID_ARGUMENT))
            // Resolve Android system aliases in the trusted root only. Rust checks
            // the profile and each provider component with O_NOFOLLOW on open.
            val storage = privateDirectory()
            val parent = storage.parentFile ?: return EngineReadiness.Unavailable(NativeErrorCode.error(NativeErrorCode.CONFIG))
            val root = File(parent.canonicalFile, storage.name)
            directory = root
            NativeBridge.validate(root.path, File(root, profileName).path, XudaoVpnService.DEFAULT_MTU)
        } catch (_: IOException) {
            NativeErrorCode.IO
        } catch (_: SecurityException) {
            NativeErrorCode.IO
        }
        return if (code == NativeErrorCode.OK) EngineReadiness.Ready
        else EngineReadiness.Unavailable(NativeErrorCode.error(code))
    }

    override fun start(tunFd: Int): EngineStartResult {
        val root = directory ?: return EngineStartResult.Failed(NativeErrorCode.error(NativeErrorCode.CONFIG))
        val code = NativeBridge.start(id, root.path, File(root, profileName).path, tunFd, XudaoVpnService.DEFAULT_MTU)
        return if (code == NativeErrorCode.OK) EngineStartResult.Started
        else EngineStartResult.Failed(NativeErrorCode.error(code))
    }

    fun reload(name: String): Int {
        if (!VpnProfiles.valid(name)) return NativeErrorCode.INVALID_ARGUMENT
        val root = directory ?: return NativeErrorCode.NOT_RUNNING
        val code = NativeBridge.reload(id, File(root, name).path)
        if (code == NativeErrorCode.OK) profileName = name
        return code
    }

    fun stats(): String = NativeBridge.stats(id)

    override fun stop() {
        stopCode = NativeBridge.stop(id)
        directory = null
    }
}
