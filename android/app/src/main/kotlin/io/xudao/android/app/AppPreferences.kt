package io.xudao.android.app

import android.content.Context
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.PreferenceDataStoreFactory
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.core.stringSetPreferencesKey

import io.xudao.android.vpn.PerAppMode
import io.xudao.android.vpn.PerAppRequest

enum class AppTheme { SYSTEM, LIGHT, DARK }

data class AppPreferences(
    val theme: AppTheme = AppTheme.SYSTEM,
    val dynamicColor: Boolean = false,
    val perAppMode: PerAppMode = PerAppMode.ALL,
    val packages: Set<String> = emptySet(),
    val autoUpdate: Boolean = false,
    val selectedFile: String? = null,
) {
    internal fun routing() = when (perAppMode) {
        PerAppMode.ALL -> PerAppRequest(perAppMode)
        PerAppMode.ALLOW -> PerAppRequest(perAppMode, allowPackages = packages.toList())
        PerAppMode.DENY -> PerAppRequest(perAppMode, denyPackages = packages.toList())
    }
}

private var instance: DataStore<Preferences>? = null
internal val Context.settings: DataStore<Preferences>
    get() = synchronized(AppPreferences::class.java) {
        instance ?: PreferenceDataStoreFactory.create {
            noBackupFilesDir.resolve("datastore/settings.preferences_pb")
        }.also { instance = it }
    }

private val themeKey = stringPreferencesKey("theme")
private val dynamicKey = booleanPreferencesKey("dynamicColor")
private val modeKey = stringPreferencesKey("perAppMode")
private val packagesKey = stringSetPreferencesKey("packages")
private val autoKey = booleanPreferencesKey("autoUpdate")
private val fileKey = stringPreferencesKey("selectedFile")

internal fun Preferences.decode() = AppPreferences(
    theme = this[themeKey]?.let(AppTheme::valueOf) ?: AppTheme.SYSTEM,
    dynamicColor = this[dynamicKey] ?: false,
    perAppMode = this[modeKey]?.let(PerAppMode::valueOf) ?: PerAppMode.ALL,
    packages = this[packagesKey].orEmpty(),
    autoUpdate = this[autoKey] ?: false,
    selectedFile = this[fileKey],
)

internal suspend fun DataStore<Preferences>.change(transform: AppPreferences.() -> AppPreferences) = edit { data ->
    val next = data.decode().transform()
    data[themeKey] = next.theme.name
    data[dynamicKey] = next.dynamicColor
    data[modeKey] = next.perAppMode.name
    data[packagesKey] = next.packages
    data[autoKey] = next.autoUpdate
    if (next.selectedFile == null) data.remove(fileKey) else data[fileKey] = next.selectedFile
}.decode()
