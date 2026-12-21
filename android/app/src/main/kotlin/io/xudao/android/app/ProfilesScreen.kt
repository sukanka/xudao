package io.xudao.android.app

import android.text.format.DateUtils
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.KeyboardArrowRight
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.CloudDownload
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.Description
import androidx.compose.material.icons.rounded.Edit
import androidx.compose.material.icons.rounded.EditNote
import androidx.compose.material.icons.rounded.FolderOpen
import androidx.compose.material.icons.rounded.Layers
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.IconButtonDefaults
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.LocalSaveableStateRegistry
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.viewmodel.compose.viewModel

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ProfilesScreen(state: AppState, vm: AppViewModel) {
    val list = rememberLazyListState()
    val drafts: ProfileDraftViewModel = viewModel()
    var adding by remember { mutableStateOf(false) }
    var removing by remember { mutableStateOf<Profile?>(null) }
    val document = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) vm.importFile(uri)
    }
    val enabled = state.profileActionsEnabled
    val current = drafts.current
    if (current != null) {
        CompositionLocalProvider(LocalSaveableStateRegistry provides null) {
            ProfileEditorScreen(
                draft = current,
                state = state,
                enabled = enabled,
                onSave = { drafts.save(vm, current) },
                onClose = { drafts.close(vm, current) },
            )
        }
        return
    }

    val defaultFile = stringResource(R.string.profiles_default_file)
    val sources: @Composable () -> Unit = {
        ProfileSources(
            enabled = enabled,
            onSubscribe = {
                adding = false
                drafts.open(vm, ProfileEditor.Subscription)
            },
            onCreate = {
                adding = false
                drafts.open(vm, ProfileEditor.Local, defaultFile)
            },
            onImport = {
                adding = false
                // Providers disagree on MIME types for YAML and TOML. The store checks the display name.
                document.launch(arrayOf("*/*"))
            },
        )
    }
    val colors = MaterialTheme.colorScheme
    val selected = state.selected?.file
    Box(Modifier.fillMaxSize().background(colors.surface)) {
        if (!state.ready) {
            Column(
                Modifier.align(Alignment.Center).verticalScroll(rememberScrollState()).padding(16.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(16.dp),
            ) {
                if (state.busy) {
                    CircularProgressIndicator()
                    Text(stringResource(R.string.profiles_loading))
                } else {
                    Text(stringResource(R.string.profiles_load_failed), style = MaterialTheme.typography.titleMedium)
                    Button(onClick = vm::recheck) { Text(stringResource(R.string.profiles_retry)) }
                }
            }
            return@Box
        }
        LazyColumn(
            modifier = Modifier.fillMaxSize(),
            state = list,
            contentPadding = PaddingValues(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            if (state.profiles.isEmpty()) {
                item { ProfileWelcome() }
                item { sources() }
            } else {
                item {
                    Row(
                        Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            stringResource(R.string.profiles_saved, state.profiles.size),
                            Modifier.weight(1f).semantics { heading() },
                            style = MaterialTheme.typography.titleMedium,
                        )
                        Button(
                            onClick = { adding = true },
                            enabled = enabled,
                            modifier = Modifier.heightIn(min = 48.dp),
                        ) {
                            Icon(Icons.Rounded.Add, null, Modifier.size(20.dp))
                            Text(stringResource(R.string.profiles_add), Modifier.padding(start = 8.dp))
                        }
                    }
                }
                items(state.profiles, key = { it.file }) { profile ->
                    ProfileCard(
                        profile = profile,
                        selected = selected == profile.file,
                        active = state.activeFile == profile.file,
                        enabled = enabled,
                        onSelect = { vm.switchProfile(profile.file) },
                        onRefresh = { vm.refresh(profile.file) },
                        onEdit = { drafts.open(vm, ProfileEditor.Existing(profile)) },
                        onRemove = { removing = profile },
                        modifier = Modifier.animateItem(),
                    )
                }
            }
        }
        if (state.busy) LinearProgressIndicator(Modifier.fillMaxWidth())
    }

    if (adding) {
        ModalBottomSheet(
            onDismissRequest = { adding = false },
            sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true),
            containerColor = colors.surface,
        ) {
            Column(
                Modifier.verticalScroll(rememberScrollState()).padding(start = 16.dp, end = 16.dp, bottom = 16.dp),
                verticalArrangement = Arrangement.spacedBy(16.dp),
            ) {
                Text(
                    stringResource(R.string.profiles_add),
                    Modifier.semantics { heading() },
                    style = MaterialTheme.typography.titleLarge,
                )
                sources()
            }
        }
    }
    removing?.let { profile ->
        ProfileConfirmation(
            title = stringResource(R.string.profiles_remove_title),
            message = stringResource(R.string.profiles_remove_message, profile.name),
            confirm = stringResource(R.string.profiles_remove),
            cancel = stringResource(R.string.profiles_cancel),
            enabled = enabled && state.activeFile != profile.file,
            onDismiss = { removing = null },
            onConfirm = {
                removing = null
                vm.deleteProfile(profile.file)
            },
        )
    }
}

@Composable
private fun ProfileWelcome() {
    val colors = MaterialTheme.colorScheme
    Column(
        Modifier.fillMaxWidth().background(
            Brush.linearGradient(listOf(colors.primaryContainer, colors.secondaryContainer)),
            RoundedCornerShape(24.dp),
        ).padding(20.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Surface(shape = CircleShape, color = colors.primary, contentColor = colors.onPrimary) {
                Icon(Icons.Rounded.Layers, null, Modifier.padding(10.dp).size(26.dp))
            }
            Canvas(Modifier.weight(1f).height(46.dp)) {
                val end = Offset(size.width * 0.92f, size.height * 0.36f)
                val mid = Offset(size.width * 0.48f, size.height * 0.68f)
                val route = Path().apply {
                    moveTo(0f, center.y)
                    cubicTo(mid.x * 0.5f, center.y, mid.x * 0.55f, mid.y, mid.x, mid.y)
                    cubicTo(mid.x * 1.45f, mid.y, end.x * 0.75f, end.y, end.x, end.y)
                }
                val gradient = Brush.horizontalGradient(listOf(colors.primary, colors.secondary))
                drawPath(route, gradient, style = Stroke(2.dp.toPx()))
                drawCircle(colors.primary, 4.dp.toPx(), mid)
                drawCircle(colors.secondary.copy(alpha = 0.14f), 16.dp.toPx(), end)
                drawCircle(colors.secondary, 8.dp.toPx(), end)
                drawCircle(colors.onSecondary, 3.dp.toPx(), end)
            }
        }
        Text(
            stringResource(R.string.profiles_welcome),
            Modifier.padding(top = 12.dp).semantics { heading() },
            style = MaterialTheme.typography.titleLarge,
            color = colors.onPrimaryContainer,
        )
        Text(
            stringResource(R.string.profiles_intro),
            Modifier.padding(top = 4.dp),
            style = MaterialTheme.typography.bodyMedium,
            color = colors.onPrimaryContainer,
        )
    }
}

@Composable
private fun ProfileSources(enabled: Boolean, onSubscribe: () -> Unit, onImport: () -> Unit, onCreate: () -> Unit) {
    val colors = MaterialTheme.colorScheme
    Surface(shape = RoundedCornerShape(24.dp), color = colors.surfaceContainerLow) {
        Column {
            ProfileSourceRow(
                Icons.Rounded.CloudDownload, R.string.profiles_subscribe, R.string.profiles_subscribe_hint,
                enabled, onSubscribe, primary = true,
            )
            HorizontalDivider(Modifier.padding(start = 72.dp, end = 16.dp), color = colors.outlineVariant)
            ProfileSourceRow(
                Icons.Rounded.FolderOpen, R.string.profiles_import, R.string.profiles_import_hint, enabled, onImport,
            )
            HorizontalDivider(Modifier.padding(start = 72.dp, end = 16.dp), color = colors.outlineVariant)
            ProfileSourceRow(
                Icons.Rounded.EditNote, R.string.profiles_create, R.string.profiles_create_hint, enabled, onCreate,
            )
        }
    }
}

@Composable
private fun ProfileSourceRow(
    icon: ImageVector,
    title: Int,
    hint: Int,
    enabled: Boolean,
    onClick: () -> Unit,
    primary: Boolean = false,
) {
    Row(
        Modifier.fillMaxWidth().clickable(enabled = enabled, role = Role.Button, onClick = onClick)
            .alpha(if (enabled) 1f else 0.38f).padding(horizontal = 16.dp, vertical = 14.dp),
        horizontalArrangement = Arrangement.spacedBy(12.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        ProfileIcon(icon, primary)
        Column(Modifier.weight(1f)) {
            Text(stringResource(title), style = MaterialTheme.typography.titleMedium)
            Text(
                stringResource(hint),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        Icon(Icons.AutoMirrored.Rounded.KeyboardArrowRight, null, tint = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

@Composable
private fun ProfileIcon(icon: ImageVector, primary: Boolean) {
    val colors = MaterialTheme.colorScheme
    Surface(
        shape = RoundedCornerShape(14.dp),
        color = if (primary) colors.primaryContainer else colors.secondaryContainer,
        contentColor = if (primary) colors.onPrimaryContainer else colors.onSecondaryContainer,
    ) {
        Icon(icon, null, Modifier.padding(10.dp).size(24.dp))
    }
}

@Composable
private fun ProfileCard(
    profile: Profile,
    selected: Boolean,
    active: Boolean,
    enabled: Boolean,
    onSelect: () -> Unit,
    onRefresh: () -> Unit,
    onEdit: () -> Unit,
    onRemove: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val colors = MaterialTheme.colorScheme
    val context = LocalContext.current
    val updated = remember(profile.updatedAt, LocalConfiguration.current) {
        DateUtils.formatDateTime(
            context, profile.updatedAt,
            DateUtils.FORMAT_SHOW_DATE or DateUtils.FORMAT_SHOW_YEAR or
                DateUtils.FORMAT_ABBREV_MONTH or DateUtils.FORMAT_SHOW_TIME,
        )
    }
    val status = when {
        active -> R.string.profiles_active
        selected -> R.string.profiles_selected
        else -> R.string.profiles_select
    }
    Surface(
        modifier = modifier.fillMaxWidth(),
        shape = RoundedCornerShape(22.dp),
        color = if (selected) colors.surfaceContainer else colors.surfaceContainerLow,
        border = if (selected) BorderStroke(1.5.dp, colors.primary) else null,
    ) {
        Column(
            Modifier.selectable(selected, enabled = enabled, role = Role.RadioButton) { if (!selected) onSelect() },
        ) {
            Row(
                Modifier.padding(16.dp),
                horizontalArrangement = Arrangement.spacedBy(12.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                ProfileIcon(
                    icon = if (profile.subscription) Icons.Rounded.CloudDownload else Icons.Rounded.Description,
                    primary = profile.subscription,
                )
                Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    Text(
                        profile.name,
                        style = MaterialTheme.typography.titleMedium,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis,
                    )
                    Text(
                        stringResource(
                            when {
                                profile.snapshot -> R.string.profiles_snapshot
                                !profile.metadataAvailable -> R.string.profiles_unavailable
                                profile.subscription -> R.string.profiles_subscription
                                else -> R.string.profiles_local
                            },
                            profile.file.substringAfterLast('.').uppercase(),
                        ),
                        style = MaterialTheme.typography.labelMedium,
                        color = if (profile.subscription) colors.primary else colors.secondary,
                    )
                    Text(
                        stringResource(R.string.profiles_updated, updated),
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.onSurfaceVariant,
                    )
                }
            }
            HorizontalDivider(Modifier.padding(horizontal = 16.dp), color = colors.outlineVariant)
            Row(
                Modifier.padding(start = 16.dp, end = 8.dp, top = 4.dp, bottom = 4.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                RadioButton(selected, onClick = null, enabled = enabled)
                Text(
                    stringResource(status),
                    Modifier.weight(1f).padding(start = 10.dp),
                    style = MaterialTheme.typography.labelLarge,
                    color = if (selected) colors.primary else colors.onSurfaceVariant,
                )
                if (!profile.snapshot && profile.metadataAvailable) {
                    if (profile.subscription) {
                        IconButton(onClick = onRefresh, enabled = enabled) {
                            Icon(Icons.Rounded.Refresh, stringResource(R.string.profiles_refresh, profile.name))
                        }
                    }
                    IconButton(onClick = onEdit, enabled = enabled) {
                        Icon(Icons.Rounded.Edit, stringResource(R.string.profiles_edit_named, profile.name))
                    }
                }
                IconButton(
                    onClick = onRemove,
                    enabled = enabled && !active,
                    colors = IconButtonDefaults.iconButtonColors(contentColor = colors.error),
                ) {
                    val description = if (active) R.string.profiles_remove_active else R.string.profiles_remove_named
                    Icon(Icons.Rounded.DeleteOutline, stringResource(description, profile.name))
                }
            }
        }
    }
}

@Composable
internal fun ImportConfirmation(prompt: ImportPrompt) {
    val summary = prompt.snapshot
    val message: String
    val confirm: Int
    if (summary == null) {
        message = stringResource(R.string.profiles_global_message)
        confirm = R.string.profiles_global_confirm
    } else if (summary.providers == 0 && summary.geoFiles == 0) {
        message = stringResource(R.string.profiles_snapshot_exclusions, summary.exclusions)
        confirm = R.string.profiles_snapshot_import
    } else {
        message = stringResource(
            R.string.profiles_snapshot_message, summary.providers.toLong() + summary.geoFiles,
            summary.providers, summary.geoFiles, summary.overrides, summary.exclusions,
        )
        confirm = R.string.profiles_snapshot_confirm
    }
    ProfileConfirmation(
        title = stringResource(if (summary == null) R.string.profiles_global_title else R.string.profiles_snapshot_title),
        message = message,
        confirm = stringResource(confirm),
        cancel = stringResource(R.string.profiles_cancel),
        enabled = true,
        onDismiss = { prompt.answer(false) },
        onConfirm = { prompt.answer(true) },
    )
}

@Composable
internal fun ProfileConfirmation(
    title: String,
    message: String,
    confirm: String,
    cancel: String,
    enabled: Boolean,
    onDismiss: () -> Unit,
    onConfirm: () -> Unit,
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(title) },
        text = { Text(message, Modifier.verticalScroll(rememberScrollState())) },
        confirmButton = {
            TextButton(
                onClick = onConfirm,
                enabled = enabled,
                colors = ButtonDefaults.textButtonColors(contentColor = MaterialTheme.colorScheme.error),
            ) { Text(confirm) }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text(cancel) } },
    )
}
