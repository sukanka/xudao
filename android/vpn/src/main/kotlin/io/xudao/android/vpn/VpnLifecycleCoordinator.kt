package io.xudao.android.vpn

/**
 * Orderly teardown. The forwarding worker stops first, then the protector is
 * revoked, then Kotlin closes its own descriptor, and only then does the
 * foreground service disappear. The worker owns its own duplicate of the
 * borrowed descriptor, so Kotlin keeps its PFD until [StopEngine] completes.
 */
sealed interface VpnAction {
    data class EstablishInterface(val generation: Long) : VpnAction

    data class StartEngine(val generation: Long, val tunFd: Int) : VpnAction

    data object StopEngine : VpnAction

    data object RevokeSocketProtector : VpnAction

    data object CloseTun : VpnAction

    data object StopSelf : VpnAction
}

enum class VpnLifecycleState { STOPPED, STARTING, RUNNING, STOPPING, ERROR }

enum class StopReason { USER, REVOKED, DESTROYED, SYSTEM_RESTART, UNEXPECTED }

data class StartDecision(
    val generation: Long,
    val actions: List<VpnAction>,
    val error: VpnError? = null,
) {
    val accepted: Boolean get() = error == null
}

data class StopDecision(
    val generation: Long,
    val actions: List<VpnAction>,
    val reason: StopReason,
)

/**
 * Pure lifecycle state machine.
 *
 * The service executes the returned [VpnAction]s in order on one executor.
 * Every asynchronous result carries the generation it belongs to, so a late
 * establish or start callback from an old start cannot resurrect or tear down
 * the current one. Nothing here touches Android, JNI, or descriptors, which
 * keeps the ordering testable on the host JVM.
 */
class VpnLifecycleCoordinator(private val engine: VpnEngine) {

    private var generation: Long = 0
    private var engineRunning = false
    private var protectorInstalled = false
    private var tunOpen = false

    var state: VpnLifecycleState = VpnLifecycleState.STOPPED
        private set

    var lastError: VpnError? = null
        private set

    /**
     * Checks the engine gate before any interface exists. A refusal returns only
     * foreground/service cleanup, never an establish action.
     */
    fun requestStart(): StartDecision = requestStart(null)

    internal fun requestStart(id: Long?): StartDecision {
        val decision = reserveStart(id)
        if (!decision.accepted) return decision
        val readiness = try {
            engine.readiness()
        } catch (_: Throwable) {
            EngineReadiness.Unavailable(VpnError(VpnErrorCode.INTERNAL, "The forwarding engine readiness probe failed."))
        }
        return synchronized(this) {
            if (generation != decision.generation || state != VpnLifecycleState.STARTING) {
                StartDecision(decision.generation, emptyList(), VpnError(VpnErrorCode.STOPPING, "VPN start cancelled."))
            } else if (readiness is EngineReadiness.Unavailable) {
                state = VpnLifecycleState.ERROR
                lastError = readiness.error
                StartDecision(generation, listOf(VpnAction.StopSelf), readiness.error)
            } else decision
        }
    }

    @Synchronized
    private fun reserveStart(id: Long?): StartDecision {
        when (state) {
            VpnLifecycleState.STARTING, VpnLifecycleState.RUNNING -> return StartDecision(
                generation,
                emptyList(),
                VpnError(VpnErrorCode.ALREADY_RUNNING, "A VPN start is already in progress."),
            )

            VpnLifecycleState.STOPPING -> return StartDecision(
                generation,
                emptyList(),
                VpnError(VpnErrorCode.STOPPING, "The previous VPN instance is still shutting down."),
            )

            VpnLifecycleState.STOPPED, VpnLifecycleState.ERROR -> Unit
        }

        generation = id ?: (generation + 1)
        state = VpnLifecycleState.STARTING
        lastError = null
        return StartDecision(generation, listOf(VpnAction.EstablishInterface(generation)), null)
    }

    /**
     * Accept ownership of the just-established PFD. The caller closes its local
     * PFD if a stale result is rejected before transfer to the service slot.
     */
    @Synchronized
    fun onInterfaceEstablished(generation: Long, tunFd: Int): List<VpnAction> {
        if (generation != this.generation || state != VpnLifecycleState.STARTING) {
            return emptyList()
        }
        tunOpen = true
        return listOf(VpnAction.StartEngine(generation, tunFd))
    }

    @Synchronized
    internal fun onProtectorInstalled(generation: Long) {
        if (generation == this.generation && state == VpnLifecycleState.STARTING) protectorInstalled = true
    }

    @Synchronized
    fun onInterfaceFailed(generation: Long, error: VpnError): List<VpnAction> {
        if (generation != this.generation || state != VpnLifecycleState.STARTING) return emptyList()
        state = VpnLifecycleState.ERROR
        lastError = error
        return terminalActions()
    }

    @Synchronized
    fun onProtectorRefused(generation: Long, error: VpnError): List<VpnAction> {
        if (generation != this.generation || state != VpnLifecycleState.STARTING) return emptyList()
        state = VpnLifecycleState.ERROR
        lastError = error
        protectorInstalled = false
        return terminalActions()
    }

    @Synchronized
    fun onEngineStarted(generation: Long): List<VpnAction> {
        if (generation != this.generation || state != VpnLifecycleState.STARTING) {
            return emptyList()
        }
        engineRunning = true
        state = VpnLifecycleState.RUNNING
        return emptyList()
    }

    @Synchronized
    fun onEngineFailed(generation: Long, error: VpnError): List<VpnAction> {
        if (generation != this.generation || (state != VpnLifecycleState.STARTING && state != VpnLifecycleState.RUNNING)) return emptyList()
        state = VpnLifecycleState.ERROR
        lastError = error
        // A failed start may still have attached a partial worker.
        return terminalActions(includeEngine = true)
    }

    /**
     * Idempotent stop. Repeated stops while stopping or stopped return no
     * actions; the terminal actions always end with [VpnAction.StopSelf].
     */
    @Synchronized
    fun requestStop(reason: StopReason): StopDecision {
        if (state == VpnLifecycleState.STOPPED || state == VpnLifecycleState.STOPPING || state == VpnLifecycleState.ERROR) {
            return StopDecision(generation, emptyList(), reason)
        }

        generation += 1
        state = VpnLifecycleState.STOPPING
        val actions = mutableListOf<VpnAction>()
        if (engineRunning) {
            actions += VpnAction.StopEngine
            engineRunning = false
        }
        if (protectorInstalled) {
            actions += VpnAction.RevokeSocketProtector
            protectorInstalled = false
        }
        if (tunOpen) {
            actions += VpnAction.CloseTun
            tunOpen = false
        }
        actions += VpnAction.StopSelf
        return StopDecision(generation, actions, reason)
    }

    @Synchronized
    internal fun onStopError(error: VpnError) {
        state = VpnLifecycleState.ERROR
        if (lastError == null || error.code == "E_SHUTDOWN_TIMEOUT") lastError = error
    }

    @Synchronized
    fun onCleanupComplete() {
        if (state == VpnLifecycleState.STOPPING) {
            state = VpnLifecycleState.STOPPED
        }
    }

    @Synchronized
    fun isCurrent(generation: Long): Boolean = generation == this.generation

    private fun terminalActions(includeEngine: Boolean = false): List<VpnAction> {
        val actions = mutableListOf<VpnAction>()
        if (includeEngine || engineRunning) {
            actions += VpnAction.StopEngine
            engineRunning = false
        }
        if (protectorInstalled) {
            actions += VpnAction.RevokeSocketProtector
            protectorInstalled = false
        }
        if (tunOpen) {
            actions += VpnAction.CloseTun
            tunOpen = false
        }
        actions += VpnAction.StopSelf
        return actions
    }
}
