package io.xudao.android.app

import io.xudao.android.vpn.NativeErrorCode
import io.xudao.android.vpn.PerAppRouting
import io.xudao.android.vpn.VpnErrorCode
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class AppStateTest {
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
}
