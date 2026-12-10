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
                NativeErrorCode.error(NativeErrorCode.CONFIG),
            ),
        )
        val coordinator = VpnLifecycleCoordinator(engine)

        val decision = coordinator.requestStart()

        assertFalse(decision.accepted)
        assertEquals("E_CONFIG", decision.error?.code)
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
        coordinator.onProtectorInstalled(1L)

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
    fun staleEstablishAfterStopLeavesTheDescriptorWithTheCaller() {
        val coordinator = VpnLifecycleCoordinator(FakeEngine())
        coordinator.requestStart()
        coordinator.requestStop(StopReason.USER)

        val actions = coordinator.onInterfaceEstablished(1L, 5)

        assertTrue(actions.isEmpty())
        assertEquals(VpnLifecycleState.STOPPING, coordinator.state)
    }

    @Test
    fun staleEngineStartAfterStopCannotTouchANewerRegistration() {
        val coordinator = VpnLifecycleCoordinator(FakeEngine())
        coordinator.requestStart()
        coordinator.onInterfaceEstablished(1L, 5)
        coordinator.requestStop(StopReason.USER)

        val actions = coordinator.onEngineStarted(1L)

        assertTrue(actions.isEmpty())
        assertEquals(VpnLifecycleState.STOPPING, coordinator.state)
    }

    @Test
    fun stopOrdersEngineBeforeProtectorAndTunnel() {
        val coordinator = VpnLifecycleCoordinator(FakeEngine())
        coordinator.requestStart()
        coordinator.onInterfaceEstablished(1L, 11)
        coordinator.onProtectorInstalled(1L)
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

        assertTrue(stale.isEmpty())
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
    fun workerFaultCleansOnceAndIgnoresLateEventsAcrossRestart() {
        val coordinator = VpnLifecycleCoordinator(FakeEngine())
        val generation = coordinator.requestStart(41L).generation
        coordinator.onInterfaceEstablished(generation, 7)
        coordinator.onProtectorInstalled(generation)
        coordinator.onEngineStarted(generation)
        val fault = NativeErrorCode.error(NativeErrorCode.TUN_FD)
        assertEquals(listOf(VpnAction.StopEngine, VpnAction.RevokeSocketProtector, VpnAction.CloseTun, VpnAction.StopSelf),
            coordinator.onEngineFailed(generation, fault))
        assertTrue(coordinator.onEngineFailed(generation, fault).isEmpty())
        assertTrue(coordinator.requestStop(StopReason.DESTROYED).actions.isEmpty())
        assertEquals(fault, coordinator.lastError)
        coordinator.requestStart(42L)
        assertTrue(coordinator.onEngineFailed(generation, fault).isEmpty())
        assertEquals(VpnLifecycleState.STARTING, coordinator.state)
    }

    @Test
    fun stopDeadlineStillClosesOriginalAndKeepsSafeStatus() {
        val coordinator = VpnLifecycleCoordinator(FakeEngine())
        val generation = coordinator.requestStart().generation
        coordinator.onInterfaceEstablished(generation, 8)
        coordinator.onProtectorInstalled(generation)
        coordinator.onEngineStarted(generation)
        val executed = mutableListOf<VpnAction>()
        for (action in coordinator.requestStop(StopReason.REVOKED).actions) {
            executed += action
            when (action) {
                VpnAction.StopEngine -> coordinator.onStopError(NativeErrorCode.error(12))
                VpnAction.StopSelf -> coordinator.onCleanupComplete()
                else -> Unit
            }
        }
        assertEquals(listOf(VpnAction.StopEngine, VpnAction.RevokeSocketProtector, VpnAction.CloseTun, VpnAction.StopSelf), executed)
        assertEquals("E_SHUTDOWN_TIMEOUT", coordinator.lastError?.code)
        assertTrue(coordinator.requestStop(StopReason.USER).actions.isEmpty())
    }

    @Test
    fun idleQueriesAndReloadDoNotStartAServiceOrLoadJni() {
        val deadline = java.util.concurrent.TimeUnit.SECONDS
        assertEquals("{\"code\":4}", XudaoVpnControl.stats().get(2, deadline))
        assertEquals(NativeErrorCode.NOT_RUNNING, XudaoVpnControl.reload("vpn.toml").get(2, deadline))
        assertEquals(NativeErrorCode.INVALID_ARGUMENT, XudaoVpnControl.reload("../vpn.toml").get(2, deadline))
        assertEquals(VpnLifecycleState.STOPPED, XudaoVpnControl.status.state)
    }

    @Test
    fun invalidProfileNeverConsultsStorageOrLoadsJni() {
        val engine = NativeVpnEngine { throw AssertionError("consulted storage") }
        for (name in listOf("", "../vpn.toml", "/vpn.toml", "a/b.yml", "x\\\\y.toml", "a\u0000.yaml", "x".repeat(256) + ".toml")) {
            engine.profileName = name
            assertEquals("E_INVALID_ARGUMENT", (engine.readiness() as EngineReadiness.Unavailable).error.code)
        }
        for (name in listOf("vpn.toml", "work-v2.yaml", "lab_1.yml")) assertTrue(VpnProfiles.valid(name))
    }
}
