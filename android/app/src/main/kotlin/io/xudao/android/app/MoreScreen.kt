package io.xudao.android.app

import android.os.Build
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.sizeIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.KeyboardArrowRight
import androidx.compose.material.icons.rounded.Apps
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.DarkMode
import androidx.compose.material.icons.rounded.Gavel
import androidx.compose.material.icons.rounded.History
import androidx.compose.material.icons.rounded.Hub
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Lan
import androidx.compose.material.icons.rounded.LightMode
import androidx.compose.material.icons.rounded.Palette
import androidx.compose.material.icons.rounded.SettingsBrightness
import androidx.compose.material.icons.rounded.Update
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import io.xudao.android.vpn.XudaoVpnService
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

private enum class MorePanel { APPS, LICENSES }

@Composable
fun MoreScreen(
    state: AppState,
    vm: AppViewModel,
    onConnections: () -> Unit,
    onLogs: () -> Unit,
) {
    val preferences = state.preferences
    var panel by rememberSaveable { mutableStateOf<MorePanel?>(null) }
    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(start = 16.dp, top = 8.dp, end = 16.dp, bottom = 24.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        item {
            MoreGroup {
                MoreLink(
                    Icons.Rounded.Hub, stringResource(R.string.more_connections), onConnections,
                    count = state.dashboard?.count,
                )
                MoreDivider()
                MoreLink(
                    Icons.Rounded.History, stringResource(R.string.more_logs), onLogs,
                    count = state.logs.size, secondary = true,
                )
            }
        }
        item {
            MoreGroup(stringResource(R.string.more_theme)) {
                ThemePicker(preferences.theme, vm::setTheme)
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                    MoreToggle(
                        Icons.Rounded.Palette, stringResource(R.string.more_dynamic_colors),
                        preferences.dynamicColor, vm::setDynamicColor,
                    )
                }
            }
        }
        item {
            MoreGroup(stringResource(R.string.more_network)) {
                MoreLink(
                    Icons.Rounded.Apps, stringResource(R.string.more_apps),
                    onClick = { panel = MorePanel.APPS }, detail = routingSummary(preferences),
                )
                MoreDivider()
                MoreRow(
                    Icons.Rounded.Lan,
                    stringResource(R.string.more_interface, XudaoVpnService.DEFAULT_MTU),
                    detail = stringResource(R.string.more_dns_ipv6),
                    secondary = true,
                )
            }
        }
        item {
            MoreGroup(stringResource(R.string.more_subscriptions)) {
                MoreToggle(
                    Icons.Rounded.Update, stringResource(R.string.more_daily_refresh),
                    preferences.autoUpdate, vm::setAutoUpdate,
                    detail = stringResource(R.string.more_refresh_detail),
                )
            }
        }
        item {
            MoreGroup(stringResource(R.string.more_about)) {
                VersionRow()
                MoreDivider()
                MoreLink(
                    Icons.Rounded.Gavel, stringResource(R.string.more_licenses),
                    onClick = { panel = MorePanel.LICENSES }, secondary = true,
                )
            }
        }
    }
    when (panel) {
        MorePanel.APPS -> AppsScreen(preferences, vm::setPerAppMode, vm::setPackage) { panel = null }
        MorePanel.LICENSES -> LicensesScreen { panel = null }
        null -> Unit
    }
}

@Composable
private fun VersionRow() {
    val context = LocalContext.current
    val version by produceState<String?>(null, context) {
        value = withContext(Dispatchers.IO) {
            @Suppress("DEPRECATION")
            context.packageManager.getPackageInfo(context.packageName, 0).versionName
        }
    }
    MoreRow(
        Icons.Rounded.Info, stringResource(R.string.app_name),
        detail = version?.let { stringResource(R.string.more_version, it) },
    )
}

@Composable
internal fun MoreDialog(title: String, onDismiss: () -> Unit, content: @Composable () -> Unit) {
    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false, decorFitsSystemWindows = false),
    ) {
        Box(Modifier.fillMaxSize().safeDrawingPadding().padding(16.dp), contentAlignment = Alignment.Center) {
            Surface(
                modifier = Modifier.sizeIn(maxWidth = 560.dp, maxHeight = 760.dp).fillMaxSize(),
                shape = RoundedCornerShape(24.dp),
                color = MaterialTheme.colorScheme.surfaceContainerLow,
            ) {
                Column {
                    Row(
                        Modifier.fillMaxWidth().padding(start = 20.dp, top = 8.dp, end = 8.dp, bottom = 4.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            title, Modifier.weight(1f).semantics { heading() },
                            style = MaterialTheme.typography.titleLarge,
                        )
                        IconButton(onClick = onDismiss) {
                            Icon(Icons.Rounded.Close, stringResource(R.string.more_close))
                        }
                    }
                    content()
                }
            }
        }
    }
}

@Composable
private fun MoreGroup(title: String? = null, content: @Composable () -> Unit) {
    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
        if (title != null) {
            Text(
                title,
                modifier = Modifier.padding(start = 8.dp).semantics { heading() },
                style = MaterialTheme.typography.labelLarge,
                color = MaterialTheme.colorScheme.primary,
            )
        }
        Surface(shape = RoundedCornerShape(22.dp), color = MaterialTheme.colorScheme.surfaceContainerLow) {
            Column { content() }
        }
    }
}

@Composable
private fun MoreDivider() {
    HorizontalDivider(Modifier.padding(start = 64.dp), color = MaterialTheme.colorScheme.outlineVariant)
}

@Composable
private fun MoreLink(
    icon: ImageVector,
    title: String,
    onClick: () -> Unit,
    detail: String? = null,
    count: Int? = null,
    secondary: Boolean = false,
) {
    MoreRow(icon, title, Modifier.clickable(role = Role.Button, onClick = onClick), detail, secondary) {
        if (count != null && count > 0) {
            Text(
                count.toString(),
                modifier = Modifier
                    .background(MaterialTheme.colorScheme.surfaceContainerHighest, RoundedCornerShape(12.dp))
                    .padding(horizontal = 9.dp, vertical = 2.dp),
                style = MaterialTheme.typography.labelMedium,
            )
        }
        Icon(Icons.AutoMirrored.Rounded.KeyboardArrowRight, null, tint = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

@Composable
private fun MoreToggle(
    icon: ImageVector,
    title: String,
    checked: Boolean,
    onChange: (Boolean) -> Unit,
    detail: String? = null,
) {
    MoreRow(icon, title, Modifier.toggleable(checked, role = Role.Switch, onValueChange = onChange), detail) {
        Switch(checked = checked, onCheckedChange = null)
    }
}

@Composable
private fun MoreRow(
    icon: ImageVector,
    title: String,
    modifier: Modifier = Modifier,
    detail: String? = null,
    secondary: Boolean = false,
    trailing: @Composable () -> Unit = {},
) {
    val colors = MaterialTheme.colorScheme
    Row(
        modifier = modifier.fillMaxWidth().heightIn(min = 60.dp).padding(horizontal = 16.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Box(
            modifier = Modifier.size(36.dp).background(
                if (secondary) colors.secondaryContainer else colors.primaryContainer, RoundedCornerShape(12.dp),
            ),
            contentAlignment = Alignment.Center,
        ) {
            Icon(
                icon, null, Modifier.size(21.dp),
                tint = if (secondary) colors.onSecondaryContainer else colors.onPrimaryContainer,
            )
        }
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(title, style = MaterialTheme.typography.bodyLarge, fontWeight = FontWeight.Medium)
            if (detail != null) {
                Text(detail, style = MaterialTheme.typography.bodySmall, color = colors.onSurfaceVariant)
            }
        }
        trailing()
    }
}

@Composable
private fun ThemePicker(current: AppTheme, onSelect: (AppTheme) -> Unit) {
    val colors = MaterialTheme.colorScheme
    Row(
        modifier = Modifier.fillMaxWidth().selectableGroup().padding(12.dp),
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        for (theme in AppTheme.entries) {
            val (icon, label) = when (theme) {
                AppTheme.SYSTEM -> Icons.Rounded.SettingsBrightness to R.string.more_theme_system
                AppTheme.LIGHT -> Icons.Rounded.LightMode to R.string.more_theme_light
                AppTheme.DARK -> Icons.Rounded.DarkMode to R.string.more_theme_dark
            }
            val selected = theme == current
            val foreground = if (selected) colors.onPrimary else colors.onSurfaceVariant
            Column(
                modifier = Modifier.weight(1f).clip(RoundedCornerShape(14.dp))
                    .background(if (selected) colors.primary else colors.surfaceContainerHigh)
                    .selectable(selected, role = Role.RadioButton) { if (!selected) onSelect(theme) }
                    .padding(horizontal = 4.dp, vertical = 8.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                Icon(icon, null, Modifier.size(20.dp), tint = foreground)
                Text(
                    stringResource(label), color = foreground, textAlign = TextAlign.Center,
                    style = MaterialTheme.typography.labelLarge,
                )
            }
        }
    }
}
