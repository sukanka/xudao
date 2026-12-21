package io.xudao.android.vpn

/** Stable, user-visible failure codes. Messages stay English and carry no secrets. */
object VpnErrorCode {
    const val ALREADY_RUNNING = "E_ALREADY_RUNNING"
    const val STOPPING = "E_STOPPING"
    const val NOT_PREPARED = "E_NOT_PREPARED"
    const val INVALID_REQUEST = "E_INVALID_ARGUMENT"
    const val START_REFUSED = "E_START_REFUSED"

    const val ENGINE_START_FAILED = "E_ENGINE_START_FAILED"
    const val ESTABLISH_FAILED = "E_ESTABLISH_FAILED"
    const val PROTECT_UNAVAILABLE = "E_PROTECT"
    const val TUN_FD = "E_TUN_FD"
    const val INTERNAL = "E_INTERNAL"
}

data class VpnError(val code: String, val message: String)

/** Native return codes mirrored from ADR 0011 section 4.3 and the JNI bridge. */
object NativeErrorCode {
    const val OK = 0
    const val INVALID_ARGUMENT = 1
    const val CONFIG = 2
    const val ALREADY_RUNNING = 3
    const val NOT_RUNNING = 4
    const val TUN_FD = 5
    const val NETSTACK = 6
    const val RESTART_REQUIRED = 7
    const val PROTECT = 8
    const val INTERNAL = 9
    const val UNSUPPORTED = 10
    const val IO = 11
    const val SHUTDOWN_TIMEOUT = 12
    const val SUBSCRIPTION_RULES = 13
    const val ROUTING_REQUIRED = 14

    internal fun error(code: Int): VpnError = VpnError(when (code) {
        INVALID_ARGUMENT -> VpnErrorCode.INVALID_REQUEST
        CONFIG -> "E_CONFIG"
        ALREADY_RUNNING -> VpnErrorCode.ALREADY_RUNNING
        NOT_RUNNING -> "E_NOT_RUNNING"
        TUN_FD -> VpnErrorCode.TUN_FD
        NETSTACK -> "E_NETSTACK"
        RESTART_REQUIRED -> "E_RESTART_REQUIRED"
        PROTECT -> VpnErrorCode.PROTECT_UNAVAILABLE
        UNSUPPORTED -> "E_UNSUPPORTED"
        IO -> "E_IO"
        SHUTDOWN_TIMEOUT -> "E_SHUTDOWN_TIMEOUT"
        SUBSCRIPTION_RULES -> "E_SUBSCRIPTION_RULES"
        ROUTING_REQUIRED -> "E_ROUTING_REQUIRED"
        else -> VpnErrorCode.INTERNAL
    }, describe(code))

    fun describe(code: Int): String = when (code) {
        OK -> "ok"
        INVALID_ARGUMENT -> "invalid argument"
        CONFIG -> "configuration rejected"
        ALREADY_RUNNING -> "already running"
        NOT_RUNNING -> "not running"
        TUN_FD -> "tunnel descriptor failure"
        NETSTACK -> "netstack failure"
        RESTART_REQUIRED -> "restart required"
        PROTECT -> "socket protection refused"
        INTERNAL -> "internal error"
        UNSUPPORTED -> "unsupported"
        IO -> "I/O failure"
        SHUTDOWN_TIMEOUT -> "shutdown timed out"
        SUBSCRIPTION_RULES -> "subscription has proxy nodes but no routing rules"
        ROUTING_REQUIRED -> "subscription requires routing rules or an explicit mode"
        else -> "unknown native error"
    }
}
