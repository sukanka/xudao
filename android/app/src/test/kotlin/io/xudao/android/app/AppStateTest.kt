package io.xudao.android.app

import io.xudao.android.vpn.NativeErrorCode
import io.xudao.android.vpn.PerAppRouting
import io.xudao.android.vpn.VpnErrorCode
import io.xudao.android.vpn.VpnLifecycleState
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.async
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class AppStateTest {
    @Test
    fun notificationRequestWaitsForPreflightAndAcceptsFastStarts() = runBlocking {
        for ((status, shouldAsk) in listOf(
            VpnLifecycleState.STARTING to true,
            VpnLifecycleState.RUNNING to true,
            VpnLifecycleState.STOPPING to false,
            VpnLifecycleState.STOPPED to false,
            VpnLifecycleState.ERROR to false,
        )) {
            val state = MutableStateFlow(AppState(busy = true))
            val pending = async(start = CoroutineStart.UNDISPATCHED) { state.awaitStartForNotifications() }
            assertFalse(pending.isCompleted)
            state.value = AppState(status = status)
            assertEquals(shouldAsk, pending.await())
        }
    }

    @Test
    fun measuresBothDirectionsByElapsedTimeAndRestartsAfterCounterReset() {
        val first = Dashboard(Mode.RULE, 1_000, 20_000, 5)
        val state = AppState().sample(first, 5_000)
        assertNull(state.rate)
        val next = state.sample(first.copy(upload = 1_250, download = 21_500), 6_250)
        assertEquals(Rate(200, 1_200), next.rate)
        assertEquals(21_500L, next.dashboard?.download)
        assertNull(next.sample(first, 7_000).rate)
        assertNull(next.sample(first.copy(upload = 1_500, download = 22_000), 6_250).rate)
        assertNull(next.clearSession().dashboard)
        assertTrue(next.clearSession().history.isEmpty())
    }

    @Test
    fun chartAndLogDiscardOldestEntries() {
        var state = AppState()
        for (i in 0L..250L) {
            state = state.sample(Dashboard(Mode.RULE, i * i, i, 1), i * 1_000)
                .record(LogEntry(i, "connected", false))
        }
        assertEquals(60, state.history.size)
        assertEquals(Rate(499, 1), state.rate)
        assertEquals(200, state.logs.size)
        assertEquals(51L, state.logs.first().timeMillis)
    }

    @Test
    fun groupPreviewUsesActualSelectionAndHandlesNestedGroupsAndCycles() {
        val auto = ProxyGroup("Auto", "fallback", "working", "preferred", emptyList())
        val global = ProxyGroup("GLOBAL", "select", "Auto", null, emptyList())
        val state = AppState(dashboard = Dashboard(Mode.GLOBAL, 0, 0, 0), groups = listOf(auto, global))
        assertEquals("working", state.activeProxy)
        assertNull(state.copy(groups = listOf(auto.copy(now = "GLOBAL"), global)).activeProxy)
        assertTrue(auto.canReset)
        assertTrue(auto.copy(kind = "url-test").canReset)
        assertTrue(global.canSelect)
        assertFalse(global.canReset)
        assertFalse(auto.copy(kind = "load-balance").canSelect)
    }

    @Test
    fun activeServiceTakesPriorityOverSavedChoiceAndOnlyOldSubscriptionsAreDue() {
        val local = Profile("a", "local", false, 0)
        val due = Profile("b", "old", true, 100)
        val fresh = Profile("c", "recent", true, 101)
        val state = AppState(profiles = listOf(local, due, fresh), preferences = AppPreferences(selectedFile = "a"))
        assertEquals(local, state.selected)
        assertEquals(due, state.copy(activeFile = "b").selected)
        assertNull(state.copy(activeFile = "unknown").selected)
        assertEquals(listOf(due), state.due(86_400_100L))
    }

    @Test
    fun lifecycleAndNativeFailuresUseOnlyStableCodes() {
        assertEquals(Issue.E_NOT_PREPARED, Issue.from(VpnErrorCode.NOT_PREPARED))
        assertEquals(Issue.E_PER_APP_EMPTY_ALLOW, Issue.from(PerAppRouting.EMPTY_ALLOW))
        assertEquals(Issue.E_RESTART_REQUIRED, Issue.from(NativeErrorCode.RESTART_REQUIRED))
        assertEquals(Issue.E_INTERNAL, Issue.from("https://example.org/private"))
        assertEquals(Issue.E_INTERNAL, Issue.from(999))
    }

    @Test
    fun pollScheduleFetchesGroupsOnlyWhileVisibleAndOnEntry() {
        val schedule = PollSchedule()
        assertFalse(schedule.groupsDue(0))
        schedule.showGroups(true)
        assertTrue(schedule.groupsDue(0))
        schedule.groupsRefreshed(0)
        assertFalse(schedule.groupsDue(4_999))
        assertTrue(schedule.groupsDue(5_000))
        schedule.showGroups(false)
        assertFalse(schedule.groupsDue(10_000))
        schedule.showGroups(true)
        assertTrue(schedule.groupsDue(10_000))
    }

    @Test
    fun engineFailuresBackOffIndependentlyAndSessionResetRequestsAgain() {
        val schedule = PollSchedule()
        schedule.showGroups(true)
        schedule.showConnections(true)
        schedule.dashboardFailed(1_000)
        schedule.groupsFailed(1_000)
        schedule.connectionsFailed(1_000)
        assertFalse(schedule.dashboardDue(1_001))
        assertFalse(schedule.groupsDue(1_001))
        assertFalse(schedule.connectionsDue(1_001))
        assertTrue(schedule.groupsDue(6_000))
        assertTrue(schedule.connectionsDue(6_000))
        // A dashboard success must not advance the group or connection retry.
        schedule.dashboardRefreshed()
        assertTrue(schedule.dashboardDue(6_000))
        assertFalse(schedule.groupsDue(5_999))
        assertFalse(schedule.connectionsDue(5_999))
        // A new session makes visible pages due immediately without losing visibility.
        schedule.reset()
        assertTrue(schedule.dashboardDue(0))
        assertTrue(schedule.groupsDue(0))
        assertTrue(schedule.connectionsDue(0))
        schedule.showGroups(false)
        assertFalse(schedule.groupsDue(0))
    }

    @Test
    fun clearSessionDropsLoadedGroups() {
        val state = AppState(groupsLoaded = true, groups = listOf(ProxyGroup("G", "select", "a", null, emptyList())))
        assertTrue(state.clearSession().groups.isEmpty())
        assertFalse(state.clearSession().groupsLoaded)
    }

    @Test
    fun loadedConnectionsDriveCountAndResetWhenSessionEnds() {
        val rows = listOf(Connection(1, "tcp", "a.example", "", emptyList(), 0, 0))
        val loaded = AppState(connections = rows, connectionsLoaded = true)
        assertEquals(1, loaded.connectionCount)
        assertEquals(1, loaded.copy(dashboard = Dashboard(Mode.RULE, 0, 0, 0)).connectionCount)
        assertEquals(0, loaded.copy(connections = emptyList()).connectionCount)
        assertNull(AppState().connectionCount)
        assertFalse(loaded.clearSession().connectionsLoaded)
        assertNull(loaded.clearSession().connectionCount)
    }

    @Test
    fun truncatedConnectionsReportDashboardCountButNotBelowVisibleRows() {
        val rows = (1L..3L).map { Connection(it, "tcp", "host$it", "", emptyList(), 0, 0) }
        val truncated = AppState(connections = rows, connectionsTruncated = true, connectionsLoaded = true)
        assertEquals(3, truncated.connectionCount)
        assertEquals(9, truncated.copy(dashboard = Dashboard(Mode.RULE, 0, 0, 9)).connectionCount)
        assertEquals(3, truncated.copy(dashboard = Dashboard(Mode.RULE, 0, 0, 1)).connectionCount)
    }
}
