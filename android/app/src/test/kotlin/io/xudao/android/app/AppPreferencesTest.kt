package io.xudao.android.app

import androidx.datastore.preferences.core.PreferenceDataStoreFactory
import io.xudao.android.vpn.PerAppMode
import io.xudao.android.vpn.PerAppRequest
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class AppPreferencesTest {
    @get:Rule val folder = TemporaryFolder()

    @Test
    fun savesSettingsTogetherAndClearsRemovedSelection() = runBlocking {
        val scope = CoroutineScope(Dispatchers.IO + SupervisorJob())
        val data = PreferenceDataStoreFactory.create(scope = scope) { folder.root.resolve("settings.preferences_pb") }
        try {
            assertFalse(data.data.first().decode().autoUpdate)
            for (theme in AppTheme.entries) {
                val preferences = AppPreferences(theme, true, PerAppMode.DENY, setOf("io.example"), true, "file.toml")
                data.change { preferences }
                assertEquals(preferences, data.data.first().decode())
                data.change { copy(selectedFile = null) }
                assertNull(data.data.first().decode().selectedFile)
            }
        } finally {
            scope.cancel()
        }
    }

    @Test
    fun retainedPackagesNeverLeakIntoTheOtherListOrAllApps() {
        val preferences = AppPreferences(packages = setOf("io.example"))
        assertEquals(PerAppRequest(PerAppMode.ALL), preferences.routing())
        assertEquals(PerAppRequest(PerAppMode.ALLOW, allowPackages = listOf("io.example")),
            preferences.copy(perAppMode = PerAppMode.ALLOW).routing())
        assertEquals(PerAppRequest(PerAppMode.DENY, denyPackages = listOf("io.example")),
            preferences.copy(perAppMode = PerAppMode.DENY).routing())
    }
}
