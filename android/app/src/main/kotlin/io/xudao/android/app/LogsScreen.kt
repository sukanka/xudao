package io.xudao.android.app

import android.text.format.DateFormat
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.ErrorOutline
import androidx.compose.material.icons.rounded.History
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import java.text.SimpleDateFormat
import java.util.Date

@Composable
fun LogsScreen(state: AppState, vm: AppViewModel) {
    var query by remember { mutableStateOf("") }
    var errorsOnly by rememberSaveable { mutableStateOf(false) }
    val errorCount = remember(state.logs) { state.logs.count { it.error } }
    val visible = remember(state.logs, query, errorsOnly) {
        val search = query.trim()
        state.logs.asReversed().filter {
            (!errorsOnly || it.error) && it.message.contains(search, ignoreCase = true)
        }
    }
    val context = LocalContext.current
    val locale = LocalConfiguration.current.locales[0]
    val clock = remember(locale, context) {
        val skeleton = if (DateFormat.is24HourFormat(context)) "MMMdHms" else "MMMdhms"
        SimpleDateFormat(DateFormat.getBestDateTimePattern(locale, skeleton), locale)
    }
    val clearFilters = {
        query = ""
        errorsOnly = false
    }
    val list = rememberLazyListState()
    val filterKey = query to errorsOnly
    var lastFilter by remember { mutableStateOf(filterKey) }
    LaunchedEffect(filterKey) {
        if (filterKey == lastFilter) return@LaunchedEffect
        lastFilter = filterKey
        if (state.logs.isNotEmpty() && (list.firstVisibleItemIndex > 1 ||
                list.firstVisibleItemIndex == 1 && list.firstVisibleItemScrollOffset > 0)
        ) list.requestScrollToItem(1)
    }

    LazyColumn(
        state = list, modifier = Modifier.fillMaxSize(), contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        item {
            LogSummary(state.logs.size, onClear = {
                clearFilters()
                vm.clearLogs()
            })
        }
        if (state.logs.isNotEmpty()) {
            stickyHeader {
                Surface(Modifier.fillMaxWidth(), color = MaterialTheme.colorScheme.background) {
                    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        OutlinedTextField(
                            value = query, onValueChange = { query = it }, singleLine = true,
                            modifier = Modifier.fillMaxWidth(), shape = RoundedCornerShape(22.dp),
                            label = { Text(stringResource(R.string.monitor_search_logs)) },
                            leadingIcon = { Icon(Icons.Rounded.Search, null) },
                            trailingIcon = {
                                if (query.isNotEmpty()) {
                                    IconButton(onClick = { query = "" }) {
                                        Icon(Icons.Rounded.Close, stringResource(R.string.monitor_clear_search))
                                    }
                                }
                            },
                        )
                        FlowRow(
                            Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween,
                            itemVerticalAlignment = Alignment.CenterVertically,
                        ) {
                            FilterChip(
                                selected = errorsOnly, onClick = { errorsOnly = !errorsOnly }, shape = CircleShape,
                                leadingIcon = {
                                    Icon(if (errorsOnly) Icons.Rounded.Check else Icons.Rounded.ErrorOutline, null, Modifier.size(18.dp))
                                },
                                label = { Text(stringResource(R.string.monitor_errors_only, errorCount)) },
                            )
                            if (errorsOnly || query.isNotBlank()) {
                                Text(
                                    stringResource(R.string.monitor_filtered_count, visible.size, state.logs.size),
                                    style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                        }
                    }
                }
            }
        }
        if (visible.isEmpty()) {
            item {
                LogEmptyState(state.logs.isEmpty(), errorsOnly && errorCount == 0, clearFilters)
            }
        }
        items(visible) { entry ->
            val timestamp = remember(clock, entry.timeMillis) { clock.format(Date(entry.timeMillis)) }
            LogCard(entry, timestamp)
        }
    }
}

@Composable
private fun LogSummary(count: Int, onClear: () -> Unit) {
    var confirming by remember { mutableStateOf(false) }
    val colors = MaterialTheme.colorScheme
    Surface(shape = RoundedCornerShape(24.dp), color = colors.secondaryContainer) {
        Column(Modifier.fillMaxWidth().padding(start = 16.dp, top = 8.dp, end = 16.dp, bottom = 16.dp)) {
            FlowRow(
                Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween,
                itemVerticalAlignment = Alignment.CenterVertically,
            ) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    Icon(Icons.Rounded.History, null)
                    Text(pluralStringResource(R.plurals.monitor_log_count, count, count), style = MaterialTheme.typography.titleMedium)
                }
                TextButton(enabled = count > 0, onClick = { confirming = true }) {
                    Icon(Icons.Rounded.DeleteOutline, null, Modifier.size(18.dp))
                    Spacer(Modifier.size(6.dp))
                    Text(stringResource(R.string.monitor_clear_log))
                }
            }
            Text(stringResource(R.string.monitor_log_memory), style = MaterialTheme.typography.bodySmall)
        }
    }
    if (!confirming) return
    AlertDialog(
        onDismissRequest = { confirming = false },
        icon = { Icon(Icons.Rounded.DeleteOutline, null, tint = colors.error) },
        title = { Text(stringResource(R.string.monitor_clear_log_title)) },
        text = { Text(stringResource(R.string.monitor_clear_log_message)) },
        confirmButton = {
            Button(
                onClick = {
                    confirming = false
                    onClear()
                },
                colors = ButtonDefaults.buttonColors(containerColor = colors.error, contentColor = colors.onError),
            ) { Text(stringResource(R.string.monitor_clear_log)) }
        },
        dismissButton = {
            TextButton(onClick = { confirming = false }) { Text(stringResource(R.string.monitor_cancel)) }
        },
    )
}

@Composable
private fun LogCard(entry: LogEntry, timestamp: String) {
    val colors = MaterialTheme.colorScheme
    Surface(
        modifier = Modifier.fillMaxWidth().semantics(mergeDescendants = true) {},
        shape = RoundedCornerShape(20.dp),
        color = if (entry.error) colors.errorContainer else colors.surfaceContainerLow,
    ) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            FlowRow(
                Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween,
                itemVerticalAlignment = Alignment.CenterVertically, verticalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    Icon(
                        if (entry.error) Icons.Rounded.ErrorOutline else Icons.Rounded.Info,
                        null, Modifier.size(18.dp), tint = if (entry.error) colors.onErrorContainer else colors.primary,
                    )
                    Text(
                        stringResource(if (entry.error) R.string.monitor_log_error else R.string.monitor_log_info),
                        style = MaterialTheme.typography.labelLarge,
                    )
                }
                Text(
                    timestamp, style = MaterialTheme.typography.labelMedium,
                    color = if (entry.error) colors.onErrorContainer else colors.onSurfaceVariant,
                )
            }
            Text(entry.message, style = MaterialTheme.typography.bodyMedium)
        }
    }
}

@Composable
private fun LogEmptyState(empty: Boolean, noErrors: Boolean, onReset: () -> Unit) {
    Surface(Modifier.fillMaxWidth(), shape = RoundedCornerShape(20.dp), color = MaterialTheme.colorScheme.surfaceContainerLow) {
        Column(Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            if (empty) {
                Text(stringResource(R.string.monitor_log_empty), style = MaterialTheme.typography.titleMedium)
                Text(stringResource(R.string.monitor_log_hint), color = MaterialTheme.colorScheme.onSurfaceVariant)
            } else {
                Text(stringResource(if (noErrors) R.string.monitor_no_errors else R.string.monitor_no_matches))
                TextButton(onClick = onReset) { Text(stringResource(R.string.monitor_clear_filters)) }
            }
        }
    }
}
