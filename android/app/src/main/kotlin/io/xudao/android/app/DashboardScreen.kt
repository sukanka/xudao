package io.xudao.android.app

import android.text.format.Formatter
import androidx.compose.animation.animateColorAsState
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.text.BasicText
import androidx.compose.foundation.text.TextAutoSize
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.KeyboardArrowRight
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.ArrowDownward
import androidx.compose.material.icons.rounded.ArrowUpward
import androidx.compose.material.icons.rounded.Description
import androidx.compose.material.icons.rounded.Hub
import androidx.compose.material.icons.rounded.Lan
import androidx.compose.material.icons.rounded.PowerSettingsNew
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.lerp
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.xudao.android.vpn.VpnLifecycleState
import java.util.Locale

@Composable
internal fun DashboardScreen(
    state: AppState,
    vm: AppViewModel,
    connect: () -> Unit,
    profiles: () -> Unit,
    proxies: () -> Unit,
    connections: () -> Unit,
) {
    val spacing = Arrangement.spacedBy(12.dp)
    BoxWithConstraints(
        Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(horizontal = 16.dp, vertical = 6.dp),
    ) {
        FlowRow(
            horizontalArrangement = spacing, verticalArrangement = spacing,
            maxItemsInEachRow = if (maxWidth >= 648.dp) 2 else 1,
        ) {
            Column(Modifier.weight(1f), verticalArrangement = spacing) {
                StatusCard(state, vm, connect, profiles)
                TrafficCard(state)
            }
            Column(Modifier.weight(1f), verticalArrangement = spacing) {
                ModePicker(state.dashboard?.mode, state.running && !state.busy, vm::setMode)
                val proxy = remember(state.groups, state.dashboard?.mode) { state.activeProxy }
                Surface(shape = MaterialTheme.shapes.large) {
                    Column {
                        SummaryRow(Icons.Rounded.Description, R.string.shell_profile, state.selected?.name, profiles)
                        RowDivider()
                        SummaryRow(Icons.Rounded.Hub, R.string.shell_group, proxy, proxies)
                        RowDivider()
                        SummaryRow(
                            Icons.Rounded.Lan, R.string.shell_connections, state.dashboard?.count?.toString(), connections,
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun StatusCard(state: AppState, vm: AppViewModel, connect: () -> Unit, profiles: () -> Unit) {
    val colors = MaterialTheme.colorScheme
    val status = when (state.status) {
        VpnLifecycleState.RUNNING -> R.string.shell_connected
        VpnLifecycleState.STARTING -> R.string.shell_connecting
        VpnLifecycleState.STOPPING -> R.string.shell_disconnecting
        VpnLifecycleState.STOPPED -> R.string.shell_disconnected
        VpnLifecycleState.ERROR -> R.string.shell_error
    }
    val transitioning = state.status == VpnLifecycleState.STARTING || state.status == VpnLifecycleState.STOPPING
    val (action, onClick) = when {
        state.running -> R.string.shell_disconnect to vm::stop
        transitioning -> status to null
        state.busy -> (if (state.ready) R.string.shell_busy else R.string.shell_loading) to null
        !state.ready -> R.string.shell_reload to vm::recheck
        state.profiles.isEmpty() -> R.string.shell_add to profiles
        state.selected == null -> R.string.shell_select to profiles
        else -> R.string.shell_connect to connect
    }
    val tint by animateColorAsState(
        if (state.running) colors.primaryContainer else colors.tertiaryContainer, label = "status",
    )
    val actionLabel = stringResource(action)
    Column(
        Modifier.fillMaxWidth().clip(MaterialTheme.shapes.extraLarge)
            .background(Brush.linearGradient(listOf(lerp(colors.surface, tint, 0.5f), tint)))
            .clickable(enabled = onClick != null, role = Role.Button, onClickLabel = actionLabel) { onClick?.invoke() }
            .padding(start = 20.dp, end = 14.dp, top = 14.dp, bottom = 14.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                if (!transitioning) {
                    val dot = when (state.status) {
                        VpnLifecycleState.ERROR -> colors.error
                        VpnLifecycleState.RUNNING -> colors.primary
                        else -> colors.onSurfaceVariant
                    }
                    Row(
                        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(7.dp),
                    ) {
                        Box(Modifier.size(8.dp).background(dot, CircleShape))
                        Text(stringResource(status), color = dot, style = MaterialTheme.typography.labelLarge)
                    }
                }
                val title = MaterialTheme.typography.headlineSmall
                if (state.running && state.dashboard != null) {
                    val seconds = state.elapsedMillis / 1_000
                    val elapsed = String.format(
                        Locale.ROOT, "%02d:%02d:%02d", seconds / 3600, seconds / 60 % 60, seconds % 60,
                    )
                    val description = stringResource(R.string.shell_duration, elapsed)
                    BasicText(
                        elapsed, Modifier.semantics { contentDescription = description },
                        style = title.copy(color = colors.onSurface, fontFeatureSettings = "tnum"),
                        maxLines = 1, autoSize = TextAutoSize.StepBased(16.sp, 26.sp),
                    )
                } else {
                    Text(actionLabel, style = title)
                }
            }
            PowerIcon(state.running, action, waiting = onClick == null)
        }
        state.error?.let {
            Text(it, Modifier.padding(top = 8.dp), color = colors.error, style = MaterialTheme.typography.bodyMedium)
        }
    }
}

@Composable
private fun PowerIcon(running: Boolean, action: Int, waiting: Boolean) {
    val colors = MaterialTheme.colorScheme
    val accent by animateColorAsState(if (running) colors.primary else colors.tertiary, label = "power")
    val ink = if (running) colors.onPrimary else colors.onTertiary
    val halo = accent.copy(alpha = 0.12f)
    Box(
        Modifier.size(80.dp).drawBehind {
            for (ring in 1..3) drawCircle(halo, (38 + 12 * ring).dp.toPx(), style = Stroke(1.dp.toPx()))
        }.background(halo, CircleShape).padding(7.dp).background(accent, CircleShape),
        contentAlignment = Alignment.Center,
    ) {
        if (waiting) {
            CircularProgressIndicator(Modifier.size(30.dp), color = ink, strokeWidth = 3.dp)
        } else {
            val icon = when (action) {
                R.string.shell_reload -> Icons.Rounded.Refresh
                R.string.shell_add -> Icons.Rounded.Add
                R.string.shell_select -> Icons.Rounded.Description
                else -> Icons.Rounded.PowerSettingsNew
            }
            Icon(icon, null, Modifier.size(36.dp), tint = ink)
        }
    }
}

@Composable
private fun TrafficCard(state: AppState) {
    val colors = MaterialTheme.colorScheme
    Surface(shape = MaterialTheme.shapes.large) {
        Column(
            Modifier.fillMaxWidth().padding(horizontal = 18.dp, vertical = 14.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            FlowRow(
                maxItemsInEachRow = if (LocalDensity.current.fontScale > 1.5f) 1 else 2,
                horizontalArrangement = Arrangement.spacedBy(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                TrafficValue(state.rate?.upload, state.dashboard?.upload, upload = true, modifier = Modifier.weight(1f))
                TrafficValue(state.rate?.download, state.dashboard?.download, upload = false, modifier = Modifier.weight(1f))
            }
            if (state.history.isEmpty()) {
                Box(
                    Modifier.fillMaxWidth().background(colors.surfaceContainer, MaterialTheme.shapes.medium).padding(12.dp),
                    contentAlignment = Alignment.Center,
                ) {
                    Text(
                        stringResource(if (state.running) R.string.shell_sampling else R.string.shell_offline),
                        style = MaterialTheme.typography.bodySmall, color = colors.onSurfaceVariant,
                    )
                }
            } else {
                TrafficGraph(state.history, colors.tertiary, colors.primary)
            }
        }
    }
}

@Composable
private fun TrafficValue(rate: Long?, total: Long?, upload: Boolean, modifier: Modifier) {
    val context = LocalContext.current
    val colors = MaterialTheme.colorScheme
    val tint = if (upload) colors.tertiary else colors.primary
    Column(modifier.semantics(mergeDescendants = true) {}) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
            val arrow = if (upload) Icons.Rounded.ArrowUpward else Icons.Rounded.ArrowDownward
            Icon(arrow, null, Modifier.size(17.dp), tint)
            Text(
                stringResource(if (upload) R.string.shell_upload else R.string.shell_download),
                color = tint, style = MaterialTheme.typography.labelLarge,
            )
        }
        BasicText(
            rate?.let { stringResource(R.string.shell_rate, Formatter.formatShortFileSize(context, it)) } ?: "—",
            style = MaterialTheme.typography.titleLarge.copy(color = colors.onSurface, fontFeatureSettings = "tnum"),
            maxLines = 1, autoSize = TextAutoSize.StepBased(14.sp, 22.sp),
        )
        if (total != null) Text(
            stringResource(R.string.shell_total, Formatter.formatShortFileSize(context, total)),
            style = MaterialTheme.typography.bodySmall, color = colors.onSurfaceVariant,
        )
    }
}

@Composable
private fun TrafficGraph(history: List<Rate>, upload: Color, download: Color) {
    val grid = MaterialTheme.colorScheme.outlineVariant
    Canvas(Modifier.fillMaxWidth().height(70.dp).padding(5.dp)) {
        val dashes = PathEffect.dashPathEffect(floatArrayOf(3.dp.toPx(), 4.dp.toPx()))
        for (y in listOf(0f, center.y, size.height)) {
            drawLine(grid, Offset(0f, y), Offset(size.width, y), 1.dp.toPx(), pathEffect = dashes)
        }
        val peak = history.maxOf { maxOf(it.upload, it.download) }.coerceAtLeast(1).toFloat()
        trace(history, peak, upload) { it.upload }
        trace(history, peak, download) { it.download }
    }
}

private fun DrawScope.trace(history: List<Rate>, peak: Float, color: Color, bytes: (Rate) -> Long) {
    val step = size.width / maxOf(history.lastIndex, 8)
    val line = Path()
    val left = size.width - step * history.lastIndex
    var y = 0f
    history.forEachIndexed { index, sample ->
        val x = left + index * step
        val next = size.height * (1f - bytes(sample) / peak)
        // Horizontal tangents keep the curve within each pair of measured values.
        if (index == 0) line.moveTo(x, next) else line.cubicTo(x - step / 2, y, x - step / 2, next, x, next)
        y = next
    }
    drawPath(line, color, style = Stroke(2.dp.toPx(), cap = StrokeCap.Round))
    line.lineTo(size.width, size.height)
    line.lineTo(left, size.height)
    line.close()
    drawPath(line, Brush.verticalGradient(listOf(color.copy(alpha = 0.24f), color.copy(alpha = 0f))))
    val last = Offset(size.width, y)
    drawCircle(color.copy(alpha = 0.2f), 5.dp.toPx(), last)
    drawCircle(color, 2.5.dp.toPx(), last)
}

@Composable
private fun ModePicker(mode: Mode?, enabled: Boolean, select: (Mode) -> Unit) {
    val colors = MaterialTheme.colorScheme
    val description = stringResource(R.string.shell_mode)
    val available = enabled && mode != null
    Row(
        Modifier.fillMaxWidth().background(colors.surfaceContainerHigh, CircleShape).padding(4.dp)
            .selectableGroup().semantics { contentDescription = description },
    ) {
        for (option in Mode.entries) {
            val selected = mode == option
            val label = when (option) {
                Mode.RULE -> R.string.shell_rule
                Mode.GLOBAL -> R.string.shell_global
                Mode.DIRECT -> R.string.shell_direct
            }
            Box(
                Modifier.weight(1f).heightIn(min = 48.dp).clip(CircleShape)
                    .background(if (selected) colors.primary else Color.Transparent)
                    .selectable(selected, available, role = Role.RadioButton) { if (!selected) select(option) },
                contentAlignment = Alignment.Center,
            ) {
                val text = when {
                    selected -> colors.onPrimary
                    available -> colors.onSurfaceVariant
                    else -> colors.outline
                }
                Text(stringResource(label), style = MaterialTheme.typography.labelLarge, color = text)
            }
        }
    }
}

@Composable
private fun SummaryRow(icon: ImageVector, label: Int, value: String?, onClick: () -> Unit) {
    val colors = MaterialTheme.colorScheme
    Row(
        Modifier.fillMaxWidth().clickable(role = Role.Button, onClick = onClick)
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Icon(
            icon, null, Modifier.size(32.dp).background(colors.secondaryContainer, MaterialTheme.shapes.small)
                .padding(6.dp), tint = colors.onSecondaryContainer,
        )
        val stacked = LocalDensity.current.fontScale > 1.3f
        FlowRow(
            Modifier.weight(1f), maxItemsInEachRow = if (stacked) 1 else 2,
            horizontalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Text(stringResource(label), style = MaterialTheme.typography.bodyMedium)
            val unavailable = stringResource(R.string.shell_unavailable)
            Text(
                value ?: "—", Modifier.weight(1f).semantics { if (value == null) contentDescription = unavailable },
                style = MaterialTheme.typography.labelLarge, color = colors.onSurfaceVariant,
                textAlign = if (stacked) TextAlign.Start else TextAlign.End,
                maxLines = 1, overflow = TextOverflow.Ellipsis,
            )
        }
        Icon(Icons.AutoMirrored.Rounded.KeyboardArrowRight, null, Modifier.size(18.dp), tint = colors.outline)
    }
}

@Composable
private fun RowDivider() {
    HorizontalDivider(
        Modifier.padding(start = 58.dp, end = 16.dp), color = MaterialTheme.colorScheme.surfaceContainerHigh,
    )
}
