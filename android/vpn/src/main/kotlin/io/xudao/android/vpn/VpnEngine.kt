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
    private val bundle = Regex("bundle-[0-9a-f]{32}/profile\\.yaml")
    private val staging = Regex("staging-[0-9a-f]{32}/profile\\.yaml")

    fun valid(name: String): Boolean = name.length in 1..255 && (basename.matches(name) || bundle.matches(name))
    fun canValidate(name: String): Boolean = valid(name) || staging.matches(name)

    class Validation(
        val code: Int,
        val root: File? = null,
        val dnsEnabled: Boolean = false,
        val routes: VpnRoutes.Plan? = null,
    )

    // Resolve Android system aliases in the trusted parent only. Rust checks
    // the private directory and each profile component with O_NOFOLLOW.
    private fun root(storage: File): File? = storage.parentFile?.let { File(it.canonicalFile, storage.name) }

    fun subscriptionStatus(name: String, privateDirectory: () -> File): Int = try {
        val root = root(privateDirectory())
        if (root == null) NativeErrorCode.CONFIG
        else NativeBridge.subscriptionStatus(root.path, File(root, name).path, XudaoVpnService.DEFAULT_MTU)
    } catch (_: IOException) {
        NativeErrorCode.IO
    } catch (_: SecurityException) {
        NativeErrorCode.IO
    }

    fun validate(name: String, privateDirectory: () -> File, requireRouting: Boolean = false): Validation {
        if (!canValidate(name)) return Validation(NativeErrorCode.INVALID_ARGUMENT)
        return try {
            val root = root(privateDirectory()) ?: return Validation(NativeErrorCode.CONFIG)
            val routes = VpnRoutes.forProfile(root, name) ?: return Validation(NativeErrorCode.CONFIG)
            val info = JSONObject(NativeBridge.profileInfo(root.path, File(root, name).path, XudaoVpnService.DEFAULT_MTU))
            val code = info.opt("code") as? Int ?: return Validation(NativeErrorCode.INTERNAL)
            if (code != NativeErrorCode.OK) return Validation(code)
            val dns = info.opt("dns") as? Boolean ?: return Validation(NativeErrorCode.INTERNAL)
            val routing = info.opt("routing") as? Boolean ?: return Validation(NativeErrorCode.INTERNAL)
            if (requireRouting && !routing) return Validation(NativeErrorCode.CONFIG)
            if (dns && routes.excluded.isNotEmpty()) {
                val pool = info.get("fakeIpRange")
                if (pool !== JSONObject.NULL) {
                    if (pool !is String) return Validation(NativeErrorCode.INTERNAL)
                    if (!routes.captures(VpnRoutes.parseNetwork(pool))) return Validation(NativeErrorCode.CONFIG)
                }
            }
            Validation(code, root, dns, routes)
        } catch (_: IllegalArgumentException) {
            Validation(NativeErrorCode.INTERNAL)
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
    var globalNodes = false
    private var validated: VpnProfiles.Validation? = null
    val dnsEnabled: Boolean get() = validated?.dnsEnabled == true
    val routes: List<VpnRoute> get() = checkNotNull(validated?.routes).included
    var stopCode = NativeErrorCode.OK
        private set

    override fun readiness(): EngineReadiness {
        // A direct service intent must never activate an unpublished staging directory.
        val validation = if (VpnProfiles.valid(profileName) && !(globalNodes && '/' in profileName)) {
            VpnProfiles.validate(profileName, privateDirectory)
        } else VpnProfiles.Validation(NativeErrorCode.INVALID_ARGUMENT)
        validated = validation.takeIf { it.code == NativeErrorCode.OK }
        return if (validation.code == NativeErrorCode.OK) EngineReadiness.Ready
        else EngineReadiness.Unavailable(NativeErrorCode.error(validation.code))
    }

    override fun start(tunFd: Int): EngineStartResult {
        val root = validated?.root ?: return EngineStartResult.Failed(NativeErrorCode.error(NativeErrorCode.CONFIG))
        val code = NativeBridge.start(
            id, root.path, File(root, profileName).path, tunFd, XudaoVpnService.DEFAULT_MTU,
            globalNodes = globalNodes, dnsEnabled = dnsEnabled,
        )
        return if (code == NativeErrorCode.OK) EngineStartResult.Started
        else EngineStartResult.Failed(NativeErrorCode.error(code))
    }

    fun reload(name: String, globalNodes: Boolean = false): Int {
        if (!VpnProfiles.valid(name) || (globalNodes && '/' in name)) return NativeErrorCode.INVALID_ARGUMENT
        val active = validated ?: return NativeErrorCode.NOT_RUNNING
        val root = active.root ?: return NativeErrorCode.NOT_RUNNING
        // Plain profiles have no sidecar. Native reload already checks their topology atomically.
        if ('/' in profileName || '/' in name) {
            val target = VpnProfiles.validate(name, { root })
            if (target.code != NativeErrorCode.OK) return target.code
            if (target.dnsEnabled != active.dnsEnabled || target.routes?.excluded != active.routes?.excluded) {
                return NativeErrorCode.RESTART_REQUIRED
            }
        }
        val code = NativeBridge.reload(id, File(root, name).path, globalNodes)
        if (code == NativeErrorCode.OK) profileName = name
        return code
    }

    fun stats(): String = NativeBridge.stats(id)

    override fun stop() {
        stopCode = NativeBridge.stop(id)
        validated = null
    }
}
