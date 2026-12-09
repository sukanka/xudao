package io.xudao.android.vpn

/**
 * Functional gate in front of `VpnService.Builder.establish()`.
 *
 * A backend reports [EngineReadiness.Ready] only when it can attach a real
 * forwarding worker to the descriptor that Kotlin is about to create. Holding a
 * duplicated descriptor or being able to call `protect` proves nothing about
 * packet forwarding and must not be reported as ready.
 */
interface VpnEngine {
    /** Cheap, side-effect-free probe. Called before the TUN interface exists. */
    fun readiness(): EngineReadiness

    /**
     * Starts forwarding on a descriptor owned by Kotlin. Return
     * [EngineStartResult.Started] only after the worker has attached.
     */
    fun start(tunFd: Int): EngineStartResult

    /** Stops the worker and releases native state. Must be idempotent. */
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

/**
 * Fixed production backend for this slice.
 *
 * The workspace has no embedded Android engine, no userspace netstack, and no
 * `nativeStart` JNI export yet. This backend therefore refuses both readiness
 * and start, so the service never builds an interface that would black-hole
 * all device traffic. It deliberately has no setter, Intent override, or
 * test-only escape hatch.
 */
class UnavailableVpnEngine(
    private val reason: String = DEFAULT_REASON,
) : VpnEngine {
    override fun readiness(): EngineReadiness = EngineReadiness.Unavailable(
        VpnError(VpnErrorCode.ENGINE_UNAVAILABLE, reason),
    )

    override fun start(tunFd: Int): EngineStartResult = EngineStartResult.Failed(
        VpnError(VpnErrorCode.ENGINE_UNAVAILABLE, reason),
    )

    override fun stop() = Unit

    companion object {
        const val DEFAULT_REASON =
            "Android forwarding is not linked: the embedded engine, userspace netstack, " +
                "and nativeStart export are still pending."
    }
}
