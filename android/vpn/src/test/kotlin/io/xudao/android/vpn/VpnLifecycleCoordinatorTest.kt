package io.xudao.android.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class VpnLifecycleCoordinatorTest {

    private class FakeEngine(
        var readiness: EngineReadiness = EngineReadiness.Ready,
        var startResult: EngineStartResult = EngineStartResult.Started,
        var readinessThrows: Boolean = false,
    ) : VpnEngine {
        val calls = mutableListOf<String>()
        var startedFd: Int? = null

        override fun readiness(): EngineReadiness {
            calls += "readiness"
            if (readinessThrows) throw IllegalStateException("probe failed")
            return readiness
        }

        override fun start(tunFd: Int): EngineStartResult {
            calls += "start:$tunFd"
            startedFd = tunFd
            return startResult
        }

        override fun stop() {
            calls += "stop"
        }
    }

    @Test
    fun unavailableEngineRefusesBeforeAnyInterfaceExists() {
        val engine = FakeEngine(
            readiness = EngineReadiness.Unavailable(
                VpnError(VpnErrorCode.ENGINE_UNAVAILABLE, "no forwarding engine"),
            ),
        )
        val coordinator = VpnLifecycleCoordinator(engine)

        val decision = coordinator.requestStart()

        assertFalse(decision.accepted)
        assertEquals(VpnErrorCode.ENGINE_UNAVAILABLE, decision.error?.code)
        assertEquals(
            listOf(VpnAction.StopSelf),
            decision.actions,
        )
        assertTrue(decision.actions.none { it is VpnAction.EstablishInterface })
        assertEquals(VpnLifecycleState.ERROR, coordinator.state)
        assertEquals(listOf("readiness"), engine.calls)
    }

    @Test
    fun readyStartEstablishesThenStartsEngine() {
        val engine = FakeEngine()
        val coordinator = VpnLifecycleCoordinator(engine)

        val decision = coordinator.requestStart()

        assertTrue(decision.accepted)
        assertEquals(1L, decision.generation)
        assertEquals(listOf(VpnAction.EstablishInterface(1L)), decision.actions)
        assertEquals(VpnLifecycleState.STARTING, coordinator.state)

        val actions = coordinator.onInterfaceEstablished(1L, 7)

        assertEquals(listOf(VpnAction.StartEngine(1L, 7)), actions)
        assertTrue(coordinator.onEngineStarted(1L).isEmpty())
        assertEquals(VpnLifecycleState.RUNNING, coordinator.state)
        assertEquals(1, engine.calls.count { it == "readiness" })
    }

    @Test
    fun establishFailureIsTerminalAndNeverStartsEngine() {
        val engine = FakeEngine()
        val coordinator = VpnLifecycleCoordinator(engine)
        coordinator.requestStart()

        val actions = coordinator.onInterfaceFailed(
            1L,
            VpnError(VpnErrorCode.ESTABLISH_FAILED, "establish returned null"),
        )

        assertEquals(listOf(VpnAction.StopSelf), actions)
        assertEquals(VpnLifecycleState.ERROR, coordinator.state)
        assertTrue(engine.calls.none { it.startsWith("start:") })
    }

    @Test
    fun engineFailureReleasesNativeResourcesInSafeOrder() {
        val coordinator = VpnLifecycleCoordinator(FakeEngine())
        coordinator.requestStart()
        coordinator.onInterfaceEstablished(1L, 9)

        val actions = coordinator.onEngineFailed(
            1L,
            VpnError(VpnErrorCode.ENGINE_START_FAILED, "worker refused"),
        )

        assertEquals(
            listOf(
                VpnAction.StopEngine,
                VpnAction.RevokeSocketProtector,
                VpnAction.CloseTun,
                VpnAction.StopSelf,
            ),
            actions,
        )
        assertEquals(VpnLifecycleState.ERROR, coordinator.state)
    }

    @Test
    fun protectorRefusalClosesTunnel() {
        val coordinator = VpnLifecycleCoordinator(FakeEngine())
        coordinator.requestStart()
        coordinator.onInterfaceEstablished(1L, 9)

        val actions = coordinator.onProtectorRefused(
            1L,
            VpnError(VpnErrorCode.PROTECT_UNAVAILABLE, "install failed"),
        )

        assertEquals(
            listOf(
                VpnAction.CloseTun,
                VpnAction.StopSelf,
            ),
            actions,
        )
        assertEquals(VpnLifecycleState.ERROR, coordinator.state)
    }

    @Test
    fun repeatedStartWhileStartingIsRefusedWithoutANewGeneration() {
        val engine = FakeEngine()
        val coordinator = VpnLifecycleCoordinator(engine)

        val first = coordinator.requestStart()
        val second = coordinator.requestStart()

        assertFalse(second.accepted)
        assertEquals(VpnErrorCode.ALREADY_RUNNING, second.error?.code)
        assertEquals(first.generation, second.generation)
        assertTrue(second.actions.isEmpty())
        assertEquals(1, engine.calls.count { it == "readiness" })
    }

    @Test
    fun startWhileStoppingIsRefused() {
        val coordinator = VpnLifecycleCoordinator(FakeEngine())
        coordinator.requestStart()
        coordinator.requestStop(StopReason.USER)

        val decision = coordinator.requestStart()

        assertFalse(decision.accepted)
        assertEquals(VpnErrorCode.STOPPING, decision.error?.code)
        assertTrue(decision.actions.isEmpty())
    }

    @Test
    fun staleEstablishAfterStopOnlyClosesTheTunnel() {
        val coordinator = VpnLifecycleCoordinator(FakeEngine())
        coordinator.requestStart()
        coordinator.requestStop(StopReason.USER)

        val actions = coordinator.onInterfaceEstablished(1L, 5)

        assertEquals(listOf(VpnAction.CloseTun), actions)
        assertEquals(VpnLifecycleState.STOPPING, coordinator.state)
    }

    @Test
    fun staleEngineStartAfterStopStopsEngineAndRevokesProtection() {
        val coordinator = VpnLifecycleCoordinator(FakeEngine())
        coordinator.requestStart()
        coordinator.onInterfaceEstablished(1L, 5)
        coordinator.requestStop(StopReason.USER)

        val actions = coordinator.onEngineStarted(1L)

        assertEquals(
            listOf(VpnAction.StopEngine, VpnAction.RevokeSocketProtector),
            actions,
        )
        assertEquals(VpnLifecycleState.STOPPING, coordinator.state)
    }

    @Test
    fun stopOrdersEngineBeforeProtectorAndTunnel() {
        val coordinator = VpnLifecycleCoordinator(FakeEngine())
        coordinator.requestStart()
        coordinator.onInterfaceEstablished(1L, 11)
        coordinator.onEngineStarted(1L)

        val decision = coordinator.requestStop(StopReason.USER)

        assertEquals(
            listOf(
                VpnAction.StopEngine,
                VpnAction.RevokeSocketProtector,
                VpnAction.CloseTun,
                VpnAction.StopSelf,
            ),
            decision.actions,
        )
        assertEquals(VpnLifecycleState.STOPPING, coordinator.state)
    }

    @Test
    fun repeatedStopIsIdempotent() {
        val coordinator = VpnLifecycleCoordinator(FakeEngine())
        coordinator.requestStart()
        coordinator.onInterfaceEstablished(1L, 11)
        coordinator.onEngineStarted(1L)
        coordinator.requestStop(StopReason.USER)

        val duringCleanup = coordinator.requestStop(StopReason.USER)

        assertTrue(duringCleanup.actions.isEmpty())
        coordinator.onCleanupComplete()
        assertEquals(VpnLifecycleState.STOPPED, coordinator.state)

        val afterCleanup = coordinator.requestStop(StopReason.REVOKED)

        assertTrue(afterCleanup.actions.isEmpty())
        assertEquals(VpnLifecycleState.STOPPED, coordinator.state)
    }

    @Test
    fun stopBeforeEstablishmentDoesNotTouchNativeResources() {
        val coordinator = VpnLifecycleCoordinator(FakeEngine())
        coordinator.requestStart()

        val decision = coordinator.requestStop(StopReason.USER)

        assertEquals(listOf(VpnAction.StopSelf), decision.actions)
    }

    @Test
    fun restartUsesAFreshGenerationAndIgnoresTheOldOne() {
        val coordinator = VpnLifecycleCoordinator(FakeEngine())
        coordinator.requestStart()
        coordinator.requestStop(StopReason.USER)
        coordinator.onCleanupComplete()

        val restart = coordinator.requestStart()

        assertTrue(restart.accepted)
        assertEquals(3L, restart.generation)
        assertEquals(listOf(VpnAction.EstablishInterface(3L)), restart.actions)
        assertEquals(VpnLifecycleState.STARTING, coordinator.state)

        val stale = coordinator.onInterfaceEstablished(1L, 4)

        assertEquals(listOf(VpnAction.CloseTun), stale)
        assertEquals(VpnLifecycleState.STARTING, coordinator.state)
    }

    @Test
    fun readinessProbeExceptionFailsClosed() {
        val engine = FakeEngine(readinessThrows = true)
        val coordinator = VpnLifecycleCoordinator(engine)

        val decision = coordinator.requestStart()

        assertFalse(decision.accepted)
        assertEquals(VpnErrorCode.INTERNAL, decision.error?.code)
        assertEquals(listOf(VpnAction.StopSelf), decision.actions)
        assertEquals(VpnLifecycleState.ERROR, coordinator.state)
    }

    @Test
    fun engineFailureRemainsErrorAfterCleanupForReporting() {
        val coordinator = VpnLifecycleCoordinator(FakeEngine())
        coordinator.requestStart()
        coordinator.onInterfaceEstablished(1L, 3)
        coordinator.onEngineFailed(1L, VpnError(VpnErrorCode.ENGINE_START_FAILED, "refused"))

        coordinator.onCleanupComplete()

        assertEquals(VpnLifecycleState.ERROR, coordinator.state)
        assertEquals(VpnErrorCode.ENGINE_START_FAILED, coordinator.lastError?.code)
    }

    @Test
    fun staleProtectorRefusalIsIgnored() {
        val coordinator = VpnLifecycleCoordinator(FakeEngine())
        coordinator.requestStart()

        val actions = coordinator.onProtectorRefused(
            999L,
            VpnError(VpnErrorCode.PROTECT_UNAVAILABLE, "stale"),
        )

        assertTrue(actions.isEmpty())
        assertEquals(VpnLifecycleState.STARTING, coordinator.state)
    }

    @Test
    fun productionBackendNeverReportsReadyOrStarts() {
        val engine = UnavailableVpnEngine()
        val coordinator = VpnLifecycleCoordinator(engine)

        val decision = coordinator.requestStart()

        assertFalse(decision.accepted)
        assertTrue(engine.readiness() is EngineReadiness.Unavailable)
        assertTrue(decision.actions.none { it is VpnAction.EstablishInterface })

        val start = engine.start(0)
        assertTrue(start is EngineStartResult.Failed)
        assertEquals(
            VpnErrorCode.ENGINE_UNAVAILABLE,
            (start as EngineStartResult.Failed).error.code,
        )
        engine.stop()
    }
}
