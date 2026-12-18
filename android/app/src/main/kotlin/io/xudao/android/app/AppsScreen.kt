package io.xudao.android.app

import android.content.Context
import android.content.Intent
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.RemoveCircleOutline
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material3.Checkbox
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import io.xudao.android.vpn.PerAppMode
import java.text.Collator
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

@Composable
internal fun routingSummary(preferences: AppPreferences): String = when (preferences.perAppMode) {
    PerAppMode.ALL -> stringResource(R.string.more_apps_all_summary)
    PerAppMode.ALLOW -> if (preferences.packages.isEmpty()) {
        stringResource(R.string.more_apps_empty_allow)
    } else {
        stringResource(R.string.more_apps_allow_summary, preferences.packages.size)
    }
    PerAppMode.DENY -> stringResource(R.string.more_apps_deny_summary, preferences.packages.size)
}

@Composable
internal fun AppsScreen(
    preferences: AppPreferences,
    onMode: (PerAppMode) -> Unit,
    onPackage: (String, Boolean) -> Unit,
    onDismiss: () -> Unit,
) {
    val context = LocalContext.current
    val apps by produceState<Map<String, String>?>(null, context) {
        value = withContext(Dispatchers.IO) { launcherApps(context) }
    }
    val mode = preferences.perAppMode
    val selected = preferences.packages
    var query by rememberSaveable { mutableStateOf("") }
    val filter = query.trim()
    val matches = remember(apps, filter) {
        apps.orEmpty().entries.filter { (name, label) ->
            label.contains(filter, ignoreCase = true) || name.contains(filter, ignoreCase = true)
        }
    }
    val missing = remember(apps, selected, filter) {
        val available = apps ?: return@remember emptyList()
        selected.filter { it !in available && it != context.packageName && it.contains(filter, ignoreCase = true) }
    }

    MoreDialog(stringResource(R.string.more_apps), onDismiss) {
        val list = rememberLazyListState()
        LazyColumn(state = list, contentPadding = PaddingValues(bottom = 12.dp)) {
            item { RoutingModes(mode, onMode) }
            stickyHeader {
                AppSearch(query, mode == PerAppMode.ALLOW && selected.isEmpty()) {
                    query = it
                    if (list.firstVisibleItemIndex > 1) list.requestScrollToItem(1)
                }
            }
            if (apps == null) {
                item { LinearProgressIndicator(Modifier.fillMaxWidth().padding(horizontal = 16.dp)) }
            } else if (matches.isEmpty() && missing.isEmpty()) {
                item {
                    Text(
                        stringResource(if (filter.isEmpty()) R.string.more_apps_none else R.string.more_apps_no_match),
                        modifier = Modifier.padding(20.dp), color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
            items(missing, key = { it }) { name ->
                AppRow(name, null, true, onPackage)
            }
            items(matches, key = { it.key }) { (name, label) ->
                AppRow(name, label, if (mode == PerAppMode.ALL) null else name in selected, onPackage)
            }
        }
    }
}

@Composable
private fun RoutingModes(mode: PerAppMode, onMode: (PerAppMode) -> Unit) {
    Column(Modifier.padding(horizontal = 16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
        SingleChoiceSegmentedButtonRow(Modifier.fillMaxWidth()) {
            PerAppMode.entries.forEachIndexed { index, option ->
                SegmentedButton(
                    selected = option == mode,
                    onClick = { if (option != mode) onMode(option) },
                    shape = SegmentedButtonDefaults.itemShape(index, PerAppMode.entries.size),
                ) {
                    val label = when (option) {
                        PerAppMode.ALL -> R.string.more_apps_all
                        PerAppMode.ALLOW -> R.string.more_apps_allow
                        PerAppMode.DENY -> R.string.more_apps_deny
                    }
                    Text(stringResource(label))
                }
            }
        }
        val hint = when (mode) {
            PerAppMode.ALL -> R.string.more_apps_all_hint
            PerAppMode.ALLOW -> R.string.more_apps_allow_hint
            PerAppMode.DENY -> R.string.more_apps_deny_hint
        }
        Text(stringResource(hint), style = MaterialTheme.typography.bodyMedium)
        Text(
            stringResource(R.string.more_apps_next_start),
            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}

@Composable
private fun AppSearch(query: String, emptyAllowlist: Boolean, onQuery: (String) -> Unit) {
    Column(
        Modifier.fillMaxWidth().background(MaterialTheme.colorScheme.surfaceContainerLow)
            .padding(horizontal = 16.dp, vertical = 8.dp),
        verticalArrangement = Arrangement.spacedBy(4.dp),
    ) {
        OutlinedTextField(
            value = query,
            onValueChange = onQuery,
            modifier = Modifier.fillMaxWidth(),
            singleLine = true,
            shape = RoundedCornerShape(16.dp),
            label = { Text(stringResource(R.string.more_apps_search)) },
            leadingIcon = { Icon(Icons.Rounded.Search, null) },
            trailingIcon = if (query.isEmpty()) null else {
                {
                    IconButton(onClick = { onQuery("") }) {
                        Icon(Icons.Rounded.Close, stringResource(R.string.more_apps_clear))
                    }
                }
            },
        )
        if (emptyAllowlist) {
            Text(
                stringResource(R.string.more_apps_empty_allow),
                modifier = Modifier.semantics { liveRegion = LiveRegionMode.Polite },
                style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.error,
            )
        }
    }
}

@Composable
private fun AppRow(name: String, label: String?, selected: Boolean?, onPackage: (String, Boolean) -> Unit) {
    val action = when {
        label == null -> Modifier.clickable(
            onClickLabel = stringResource(R.string.more_apps_remove), role = Role.Button,
        ) { onPackage(name, false) }
        selected != null -> Modifier.toggleable(selected, role = Role.Checkbox) { onPackage(name, it) }
        else -> Modifier
    }
    Row(
        modifier = action.fillMaxWidth().heightIn(min = 60.dp).padding(horizontal = 20.dp, vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Column(Modifier.weight(1f)) {
            Text(
                label ?: stringResource(R.string.more_apps_missing), style = MaterialTheme.typography.titleSmall,
                color = if (label == null) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurface,
                maxLines = 2, overflow = TextOverflow.Ellipsis,
            )
            Text(name, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        if (label == null) {
            Icon(Icons.Rounded.RemoveCircleOutline, null, tint = MaterialTheme.colorScheme.error)
        } else if (selected != null) {
            Checkbox(checked = selected, onCheckedChange = null)
        }
    }
}

@Suppress("DEPRECATION")
private fun launcherApps(context: Context): Map<String, String> {
    val intent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
    val manager = context.packageManager
    return manager.queryIntentActivities(intent, 0).asSequence()
        .filter { it.activityInfo.packageName != context.packageName }
        .distinctBy { it.activityInfo.packageName }
        .map {
            val name = it.activityInfo.packageName
            name to it.loadLabel(manager).toString().trim().ifEmpty { name }
        }
        .sortedWith(compareBy(Collator.getInstance()) { it.second })
        .toMap()
}
