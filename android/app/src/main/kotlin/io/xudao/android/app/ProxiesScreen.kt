package io.xudao.android.app

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.grid.GridCells
import androidx.compose.foundation.lazy.grid.GridItemSpan
import androidx.compose.foundation.lazy.grid.LazyVerticalGrid
import androidx.compose.foundation.lazy.grid.items
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.Sort
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.Hub
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.PushPin
import androidx.compose.material.icons.rounded.RadioButtonUnchecked
import androidx.compose.material.icons.rounded.RestartAlt
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Shuffle

import androidx.compose.material.icons.rounded.Speed
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.FilledTonalIconButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import io.xudao.android.vpn.VpnLifecycleState

private enum class NodeOrder(val label: Int) {
    PROFILE(R.string.monitor_sort_profile),
    NAME(R.string.monitor_sort_name),
    DELAY(R.string.monitor_sort_delay),
}

@Composable
fun ProxiesScreen(state: AppState, vm: AppViewModel) {
    var selectedName by rememberSaveable(state.activeFile) { mutableStateOf<String?>(null) }
    val group = state.groups.find { it.name == selectedName } ?: state.groups.firstOrNull()
    if (!state.running || group == null) {
        ProxyStatus(state)
        return
    }

    var order by rememberSaveable { mutableStateOf(NodeOrder.PROFILE) }
    Column(Modifier.fillMaxSize()) {
        if (state.groups.size > 1) {
            LazyRow(
                modifier = Modifier.fillMaxWidth().selectableGroup(),
                contentPadding = PaddingValues(horizontal = 16.dp),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                items(state.groups, key = { it.name }) { item ->
                    FilterChip(
                        selected = group.name == item.name,
                        onClick = { selectedName = item.name },
                        shape = CircleShape,
                        label = {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                if (group.name == item.name) {
                                    Icon(Icons.Rounded.Check, null, Modifier.size(18.dp))
                                    Spacer(Modifier.size(6.dp))
                                }
                                Text(
                                    item.name, Modifier.widthIn(max = 200.dp),
                                    maxLines = 1, overflow = TextOverflow.Ellipsis,
                                )
                            }
                        },
                    )
                }
            }
        }
        key(group.name) {
            var query by rememberSaveable { mutableStateOf("") }
            val nodes = remember(group.members, query, order) {
                val search = query.trim()
                val matches = if (search.isEmpty()) group.members else {
                    group.members.filter { it.name.contains(search, ignoreCase = true) }
                }
                when (order) {
                    NodeOrder.PROFILE -> matches
                    NodeOrder.NAME -> matches.sortedWith(compareBy(String.CASE_INSENSITIVE_ORDER) { it.name })
                    NodeOrder.DELAY -> matches.sortedBy { it.delay ?: Int.MAX_VALUE }
                }
            }
            LazyVerticalGrid(
                columns = GridCells.Adaptive(264.dp),
                modifier = Modifier.fillMaxSize().selectableGroup(),
                contentPadding = PaddingValues(16.dp),
                horizontalArrangement = Arrangement.spacedBy(12.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                item(span = { GridItemSpan(maxLineSpan) }) {
                    GroupSummary(group, onReset = { vm.reset(group.name) })
                }
                if (state.groupsTruncated) {
                    item(span = { GridItemSpan(maxLineSpan) }) { ProxyLimitNotice() }
                }
                if (group.members.isNotEmpty()) {
                    item(span = { GridItemSpan(maxLineSpan) }) {
                        NodeSearch(query, { query = it }, order, { order = it })
                    }
                }
                if (nodes.isEmpty()) {
                    item(span = { GridItemSpan(maxLineSpan) }) {
                        val message = if (group.members.isEmpty()) R.string.monitor_nodes_empty
                            else R.string.monitor_no_matches
                        Text(
                            stringResource(message),
                            Modifier.padding(8.dp), color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
                items(nodes, contentType = { "node" }) { member ->
                    NodeCard(
                        group, member, state.probing,
                        onSelect = { vm.select(group.name, member.name) },
                        onTest = { vm.probe(member.name) },
                    )
                }
            }
        }
    }
}

@Composable
private fun GroupSummary(group: ProxyGroup, onReset: () -> Unit) {
    val colors = MaterialTheme.colorScheme
    val kind = when (group.kind) {
        "select" -> stringResource(R.string.monitor_kind_select)
        "url-test" -> stringResource(R.string.monitor_kind_url_test)
        "fallback" -> stringResource(R.string.monitor_kind_fallback)
        "load-balance" -> stringResource(R.string.monitor_kind_balance)
        else -> group.kind
    }
    val count = group.members.size
    Surface(shape = RoundedCornerShape(24.dp), color = colors.secondaryContainer) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Icon(Icons.Rounded.Hub, null, Modifier.size(20.dp))
                Text(kind, Modifier.weight(1f), style = MaterialTheme.typography.labelLarge)
                Text(
                    pluralStringResource(R.plurals.monitor_node_count, count, count),
                    style = MaterialTheme.typography.labelMedium,
                )
            }
            Text(group.name, style = MaterialTheme.typography.titleLarge)
            if (group.now.isNotEmpty()) {
                val label = if (group.canSelect) R.string.monitor_current else R.string.monitor_preview
                Text(
                    stringResource(R.string.monitor_choice, stringResource(label), group.now),
                    style = MaterialTheme.typography.bodyMedium,
                )
            }
            if (group.fixed != null) {
                Text(
                    stringResource(R.string.monitor_choice, stringResource(R.string.monitor_preferred), group.fixed),
                    style = MaterialTheme.typography.bodyMedium,
                )
            }
            when {
                group.canReset && group.fixed != null -> TextButton(onClick = onReset) {
                    Icon(Icons.Rounded.RestartAlt, null, Modifier.size(18.dp))
                    Spacer(Modifier.size(6.dp))
                    Text(stringResource(R.string.monitor_reset))
                }
                group.canReset -> Text(
                    stringResource(R.string.monitor_auto_hint), style = MaterialTheme.typography.bodySmall,
                )
                group.kind == "load-balance" -> Text(
                    stringResource(R.string.monitor_balance_hint), style = MaterialTheme.typography.bodySmall,
                )
            }
        }
    }
}

@Composable
private fun NodeSearch(query: String, onQuery: (String) -> Unit, order: NodeOrder, onOrder: (NodeOrder) -> Unit) {
    var expanded by remember { mutableStateOf(false) }
    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        OutlinedTextField(
            value = query, onValueChange = onQuery, singleLine = true, modifier = Modifier.weight(1f),
            shape = RoundedCornerShape(22.dp), label = { Text(stringResource(R.string.monitor_search_nodes)) },
            leadingIcon = { Icon(Icons.Rounded.Search, null) },
            trailingIcon = {
                if (query.isNotEmpty()) {
                    IconButton(onClick = { onQuery("") }) {
                        Icon(Icons.Rounded.Close, stringResource(R.string.monitor_clear_search))
                    }
                }
            },
        )
        Box {
            FilledTonalIconButton(onClick = { expanded = true }) {
                Icon(
                    Icons.AutoMirrored.Rounded.Sort,
                    stringResource(R.string.monitor_sort_nodes, stringResource(order.label)),
                )
            }
            DropdownMenu(expanded = expanded, onDismissRequest = { expanded = false }) {
                NodeOrder.entries.forEach { option ->
                    DropdownMenuItem(
                        text = { Text(stringResource(option.label)) },
                        trailingIcon = { if (order == option) Icon(Icons.Rounded.Check, null) },
                        onClick = {
                            onOrder(option)
                            expanded = false
                        },
                    )
                }
            }
        }
    }
}

@Composable
private fun NodeCard(
    group: ProxyGroup,
    member: ProxyMember,
    probing: String?,
    onSelect: () -> Unit,
    onTest: () -> Unit,
) {
    val colors = MaterialTheme.colorScheme
    val current = group.now == member.name
    val fixed = group.fixed == member.name
    val selected = group.canSelect && (group.fixed ?: group.now) == member.name
    val testing = probing == member.name
    val testLabel = stringResource(
        if (testing) R.string.monitor_testing_node else R.string.monitor_test_node, member.name,
    )
    Surface(
        shape = RoundedCornerShape(20.dp),
        color = if (selected) colors.primaryContainer else colors.surfaceContainerLow,
        border = if (selected) BorderStroke(1.dp, colors.primary) else null,
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            val choice = if (group.canSelect) {
                Modifier.selectable(selected, role = Role.RadioButton, onClick = onSelect)
            } else Modifier
            Row(
                Modifier.weight(1f).then(choice).heightIn(min = 76.dp).padding(14.dp),
                verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                val icon = when {
                    !group.canSelect -> Icons.Rounded.Shuffle
                    fixed && group.canReset -> Icons.Rounded.PushPin
                    selected -> Icons.Rounded.CheckCircle
                    else -> Icons.Rounded.RadioButtonUnchecked
                }
                Icon(icon, null, Modifier.size(22.dp), tint = if (selected) colors.primary else colors.onSurfaceVariant)
                Column(verticalArrangement = Arrangement.spacedBy(5.dp)) {
                    Text(member.name, style = MaterialTheme.typography.titleSmall)
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalArrangement = Arrangement.spacedBy(4.dp),
                    ) {
                        Surface(
                            shape = CircleShape,
                            color = if (member.delay == null) colors.surfaceContainerHighest else colors.secondaryContainer,
                        ) {
                            Text(
                                member.delay?.let { stringResource(R.string.monitor_delay, it) }
                                    ?: stringResource(R.string.monitor_delay_unknown),
                                Modifier.padding(horizontal = 8.dp, vertical = 2.dp),
                                style = MaterialTheme.typography.labelSmall,
                            )
                        }
                        if (current || fixed) {
                            val label = when {
                                !group.canSelect -> R.string.monitor_preview
                                current -> R.string.monitor_current
                                else -> R.string.monitor_preferred
                            }
                            Text(stringResource(label), style = MaterialTheme.typography.labelMedium)
                        }
                    }
                }
            }
            TextButton(
                onClick = onTest, enabled = probing == null,
                modifier = Modifier.padding(end = 6.dp).semantics { contentDescription = testLabel },
            ) {
                if (testing) {
                    CircularProgressIndicator(Modifier.size(20.dp), strokeWidth = 2.dp)
                } else {
                    Icon(Icons.Rounded.Speed, null, Modifier.size(18.dp))
                    Spacer(Modifier.size(4.dp))
                    Text(stringResource(R.string.monitor_test))
                }
            }
        }
    }
}

@Composable
private fun ProxyLimitNotice() {
    Row(Modifier.padding(4.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        Icon(Icons.Rounded.Info, null, Modifier.size(18.dp), tint = MaterialTheme.colorScheme.secondary)
        Text(stringResource(R.string.monitor_groups_truncated), style = MaterialTheme.typography.bodySmall)
    }
}

@Composable
private fun ProxyStatus(state: AppState) {
    val (title, hint) = when (state.status) {
        VpnLifecycleState.STARTING -> R.string.monitor_starting to null
        VpnLifecycleState.STOPPING -> R.string.monitor_stopping to null
        VpnLifecycleState.ERROR -> R.string.monitor_error to R.string.monitor_proxies_offline
        VpnLifecycleState.STOPPED -> R.string.monitor_offline to R.string.monitor_proxies_offline
        VpnLifecycleState.RUNNING -> if (state.dashboard == null) R.string.monitor_groups_loading to null
            else R.string.monitor_groups_empty to R.string.monitor_groups_hint
    }
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(16.dp)) {
        Surface(
            Modifier.fillMaxWidth(), shape = RoundedCornerShape(24.dp),
            color = MaterialTheme.colorScheme.surfaceContainer,
        ) {
            Column(Modifier.padding(24.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                if (hint == null) CircularProgressIndicator(Modifier.size(28.dp))
                else Icon(Icons.Rounded.Hub, null, Modifier.size(32.dp), tint = MaterialTheme.colorScheme.primary)
                Text(stringResource(title), style = MaterialTheme.typography.titleLarge)
                if (state.running && state.groupsTruncated) {
                    ProxyLimitNotice()
                } else if (hint != null) {
                    Text(state.error ?: stringResource(hint), color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
        }
    }
}
