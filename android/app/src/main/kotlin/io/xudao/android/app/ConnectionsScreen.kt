package io.xudao.android.app

import android.text.format.Formatter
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
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.ArrowDownward
import androidx.compose.material.icons.rounded.ArrowUpward
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Lan
import androidx.compose.material.icons.rounded.LinkOff
import androidx.compose.material.icons.rounded.Route
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import io.xudao.android.vpn.VpnLifecycleState

@Composable
fun ConnectionsScreen(state: AppState, vm: AppViewModel) {
    DisposableEffect(vm) {
        vm.showConnections(true)
        onDispose { vm.showConnections(false) }
    }

    var query by remember(state.activeFile, state.running) { mutableStateOf("") }
    val visible = remember(state.connections, query) {
        val search = query.trim()
        if (search.isEmpty()) state.connections else state.connections.filter {
            it.target.contains(search, ignoreCase = true)
        }
    }
    val total = state.connectionCount ?: 0
    val headerVisible = state.running && state.connectionCount != null
    val list = rememberLazyListState()
    var lastQuery by remember { mutableStateOf(query) }
    LaunchedEffect(query) {
        if (query == lastQuery) return@LaunchedEffect
        lastQuery = query
        if (headerVisible && (list.firstVisibleItemIndex > 1 ||
                list.firstVisibleItemIndex == 1 && list.firstVisibleItemScrollOffset > 0)
        ) list.requestScrollToItem(1)
    }
    LazyColumn(
        state = list, modifier = Modifier.fillMaxSize(), contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        if (!headerVisible) {
            item { ConnectionStatus(state) }
            return@LazyColumn
        }
        item {
            ConnectionSummary(total, canDisconnect = total > 0, onCloseAll = vm::closeAll)
        }
        stickyHeader {
            Surface(Modifier.fillMaxWidth(), color = MaterialTheme.colorScheme.background) {
                OutlinedTextField(
                    value = query, onValueChange = { query = it }, singleLine = true, modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(22.dp), label = { Text(stringResource(R.string.monitor_search_targets)) },
                    leadingIcon = { Icon(Icons.Rounded.Search, null) },
                    trailingIcon = {
                        if (query.isNotEmpty()) {
                            IconButton(onClick = { query = "" }) {
                                Icon(Icons.Rounded.Close, stringResource(R.string.monitor_clear_search))
                            }
                        }
                    },
                )
            }
        }
        if (state.connectionsTruncated) {
            item {
                Row(Modifier.padding(4.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Icon(Icons.Rounded.Info, null, Modifier.size(18.dp), tint = MaterialTheme.colorScheme.secondary)
                    Text(stringResource(R.string.monitor_connections_truncated), style = MaterialTheme.typography.bodySmall)
                }
            }
        }
        if (state.connections.isEmpty() && !state.connectionsTruncated) {
            item { ConnectionStatus(state) }
        } else if (visible.isEmpty() && query.isNotBlank()) {
            item {
                Text(
                    stringResource(R.string.monitor_no_matches), Modifier.padding(8.dp),
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
        items(visible, key = { it.id }, contentType = { "connection" }) { connection ->
            ConnectionCard(connection, onDisconnect = { vm.close(connection.id) })
        }
    }
}

@Composable
private fun ConnectionSummary(total: Int, canDisconnect: Boolean, onCloseAll: () -> Unit) {
    Surface(shape = RoundedCornerShape(24.dp), color = MaterialTheme.colorScheme.primaryContainer) {
        FlowRow(
            modifier = Modifier.fillMaxWidth().padding(16.dp),
            horizontalArrangement = Arrangement.SpaceBetween, itemVerticalAlignment = Alignment.CenterVertically,
        ) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                Icon(Icons.Rounded.Lan, null, Modifier.size(28.dp))
                Column {
                    Text(stringResource(R.string.monitor_active), style = MaterialTheme.typography.labelLarge)
                    Text(total.toString(), style = MaterialTheme.typography.headlineMedium)
                }
            }
            if (canDisconnect) DisconnectButton(target = null, onConfirm = onCloseAll)
        }
    }
}

@Composable
private fun ConnectionCard(connection: Connection, onDisconnect: () -> Unit) {
    val colors = MaterialTheme.colorScheme
    val route = remember(connection.chain) { connection.chain.asReversed().joinToString(" → ") }
    Surface(shape = RoundedCornerShape(20.dp), color = colors.surfaceContainerLow) {
        Column(Modifier.fillMaxWidth().padding(start = 16.dp, top = 6.dp, end = 6.dp, bottom = 16.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(connection.target, Modifier.weight(1f), style = MaterialTheme.typography.titleMedium)
                DisconnectButton(connection.target, onConfirm = onDisconnect)
            }
            Column(Modifier.padding(end = 10.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    Surface(shape = CircleShape, color = colors.secondaryContainer) {
                        Text(
                            connection.network.uppercase(), Modifier.padding(horizontal = 10.dp, vertical = 3.dp),
                            style = MaterialTheme.typography.labelMedium,
                        )
                    }
                    Text(
                        if (connection.rule.isBlank()) stringResource(R.string.monitor_no_rule)
                        else stringResource(R.string.monitor_rule, connection.rule),
                        style = MaterialTheme.typography.bodySmall, color = colors.onSurfaceVariant,
                    )
                }
                Row(Modifier.semantics(mergeDescendants = true) {}, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Icon(Icons.Rounded.Route, stringResource(R.string.monitor_route), Modifier.size(20.dp), colors.secondary)
                    Text(route.ifEmpty { stringResource(R.string.monitor_no_route) }, style = MaterialTheme.typography.bodyMedium)
                }
                FlowRow(horizontalArrangement = Arrangement.spacedBy(20.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    TransferSize(Icons.Rounded.ArrowUpward, stringResource(R.string.monitor_uploaded), connection.upload)
                    TransferSize(Icons.Rounded.ArrowDownward, stringResource(R.string.monitor_downloaded), connection.download)
                }
            }
        }
    }
}

@Composable
private fun TransferSize(icon: ImageVector, label: String, bytes: Long) {
    Row(
        Modifier.semantics(mergeDescendants = true) {}, verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(4.dp),
    ) {
        Icon(icon, label, Modifier.size(18.dp), tint = MaterialTheme.colorScheme.primary)
        Text(Formatter.formatShortFileSize(LocalContext.current, bytes), style = MaterialTheme.typography.labelLarge)
    }
}

@Composable
private fun DisconnectButton(target: String?, onConfirm: () -> Unit) {
    var confirming by remember(target) { mutableStateOf(false) }
    val all = target == null
    val action = stringResource(if (all) R.string.monitor_disconnect_all else R.string.monitor_disconnect)
    if (target == null) {
        TextButton(onClick = { confirming = true }) {
            Icon(Icons.Rounded.LinkOff, null, Modifier.size(18.dp))
            Spacer(Modifier.size(6.dp))
            Text(action)
        }
    } else {
        IconButton(onClick = { confirming = true }) {
            Icon(Icons.Rounded.LinkOff, stringResource(R.string.monitor_disconnect_target, target))
        }
    }
    if (!confirming) return

    val colors = MaterialTheme.colorScheme
    AlertDialog(
        onDismissRequest = { confirming = false },
        icon = { Icon(Icons.Rounded.LinkOff, null, tint = colors.error) },
        title = {
            Text(stringResource(if (all) R.string.monitor_disconnect_all_title else R.string.monitor_disconnect_title))
        },
        text = {
            Text(
                if (target == null) stringResource(R.string.monitor_disconnect_all_message)
                else stringResource(R.string.monitor_disconnect_message, target),
                Modifier.verticalScroll(rememberScrollState()),
            )
        },
        confirmButton = {
            Button(
                onClick = {
                    confirming = false
                    onConfirm()
                },
                colors = ButtonDefaults.buttonColors(containerColor = colors.error, contentColor = colors.onError),
            ) { Text(action) }
        },
        dismissButton = {
            TextButton(onClick = { confirming = false }) { Text(stringResource(R.string.monitor_cancel)) }
        },
    )
}

@Composable
private fun ConnectionStatus(state: AppState) {
    val (title, hint) = when (state.status) {
        VpnLifecycleState.STARTING -> R.string.monitor_starting to null
        VpnLifecycleState.STOPPING -> R.string.monitor_stopping to null
        VpnLifecycleState.ERROR -> R.string.monitor_error to R.string.monitor_connections_offline
        VpnLifecycleState.STOPPED -> R.string.monitor_offline to R.string.monitor_connections_offline
        VpnLifecycleState.RUNNING -> if (state.connectionCount == 0) {
            R.string.monitor_connections_empty to R.string.monitor_connections_hint
        } else R.string.monitor_connections_loading to null
    }
    Surface(
        Modifier.fillMaxWidth(), shape = RoundedCornerShape(24.dp), color = MaterialTheme.colorScheme.surfaceContainer,
    ) {
        Column(Modifier.padding(24.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            if (hint == null) CircularProgressIndicator(Modifier.size(28.dp))
            else Icon(Icons.Rounded.Lan, null, Modifier.size(32.dp), tint = MaterialTheme.colorScheme.primary)
            Text(stringResource(title), style = MaterialTheme.typography.titleLarge)
            if (hint != null) Text(state.error ?: stringResource(hint), color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}
