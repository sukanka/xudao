package io.xudao.android.app

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.AltRoute
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.CloudDownload
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material3.Button
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp

internal sealed interface ProfileEditor {
    data object Subscription : ProfileEditor
    data object Local : ProfileEditor
    data class Existing(val profile: Profile) : ProfileEditor
}

private val directTemplate = """
    mode: rule
    proxy-groups:
      - name: Route
        type: select
        proxies: [DIRECT, REJECT]
    rules:
      - MATCH,Route
""".trimIndent()

@Composable
internal fun ProfileEditorScreen(
    editor: ProfileEditor,
    state: AppState,
    vm: AppViewModel,
    enabled: Boolean,
    onClose: () -> Unit,
) {
    val profile = (editor as? ProfileEditor.Existing)?.profile
    val subscription = editor == ProfileEditor.Subscription
    val defaultFile = stringResource(R.string.profiles_default_file)
    val initialName = if (editor == ProfileEditor.Local) defaultFile else ""
    // Drafts can contain credentials. Keep both the URL and configuration out of saved instance state.
    var name by remember { mutableStateOf(initialName) }
    var original by remember { mutableStateOf(if (profile == null) "" else null) }
    var draft by remember { mutableStateOf("") }
    var discarding by remember { mutableStateOf(false) }
    var saving by remember { mutableStateOf(false) }
    var previousError by remember { mutableStateOf<LogEntry?>(null) }
    var failure by remember { mutableStateOf<String?>(null) }
    val latestError = state.logs.lastOrNull { it.error }
    val changed = original != null && (draft != original || name != initialName)
    val canSave = enabled && !saving && changed && draft.isNotEmpty() && (profile != null || name.isNotBlank())
    val scroll = rememberScrollState()
    val focus = LocalFocusManager.current
    val colors = MaterialTheme.colorScheme

    LaunchedEffect(profile?.file) {
        if (profile != null) {
            val text = vm.readProfile(profile.file)
            if (text == null) {
                onClose()
            } else {
                original = text
                draft = text
            }
        }
    }
    // The shell consumes events. Only surface a new, sanitized error from this save attempt.
    LaunchedEffect(saving, state.busy, latestError) {
        if (saving && !state.busy && latestError != null && latestError !== previousError) {
            saving = false
            failure = latestError.message
            scroll.scrollTo(0)
        }
    }

    fun closeEditor() {
        if (saving) return
        if (changed) discarding = true else onClose()
    }

    fun saveEditor() {
        if (!canSave) return
        focus.clearFocus()
        previousError = latestError
        failure = null
        saving = true
        when (editor) {
            ProfileEditor.Subscription -> vm.subscribe(name, draft.trim(), onClose)
            ProfileEditor.Local -> vm.createLocal(name, draft, onClose)
            is ProfileEditor.Existing -> vm.saveProfile(editor.profile.file, draft, onClose)
        }
    }

    BackHandler(onBack = ::closeEditor)
    Column(
        Modifier.fillMaxSize().background(colors.surface).imePadding().verticalScroll(scroll).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            IconButton(onClick = ::closeEditor, enabled = !saving) {
                Icon(Icons.AutoMirrored.Rounded.ArrowBack, stringResource(R.string.profiles_back))
            }
            val title = when (editor) {
                ProfileEditor.Subscription -> R.string.profiles_subscribe
                ProfileEditor.Local -> R.string.profiles_create
                is ProfileEditor.Existing -> R.string.profiles_edit
            }
            Text(stringResource(title), Modifier.semantics { heading() }, style = MaterialTheme.typography.titleLarge)
        }
        if (original == null || state.busy) LinearProgressIndicator(Modifier.fillMaxWidth())
        if (original == null) return@Column
        failure?.let { message ->
            Surface(shape = RoundedCornerShape(20.dp), color = colors.errorContainer) {
                Text(
                    message,
                    Modifier.fillMaxWidth().padding(16.dp).semantics { liveRegion = LiveRegionMode.Polite },
                    style = MaterialTheme.typography.bodyMedium,
                    color = colors.onErrorContainer,
                )
            }
        }
        Surface(shape = RoundedCornerShape(24.dp), color = colors.surfaceContainerLow) {
            Column(Modifier.fillMaxWidth().padding(16.dp), verticalArrangement = Arrangement.spacedBy(16.dp)) {
                if (profile == null) {
                    val label = if (subscription) R.string.profiles_name else R.string.profiles_file_name
                    OutlinedTextField(
                        value = name,
                        onValueChange = {
                            name = it
                            failure = null
                        },
                        modifier = Modifier.fillMaxWidth(),
                        label = { Text(stringResource(label)) },
                        supportingText = if (subscription) null else {
                            { Text(stringResource(R.string.profiles_file_hint)) }
                        },
                        readOnly = saving,
                        singleLine = true,
                        keyboardOptions = KeyboardOptions(autoCorrectEnabled = false, imeAction = ImeAction.Next),
                        shape = RoundedCornerShape(16.dp),
                    )
                } else {
                    Text(profile.name, style = MaterialTheme.typography.titleMedium)
                    if (profile.subscription) Text(stringResource(R.string.profiles_refresh_warning))
                    if (profile.file == state.activeFile) Text(stringResource(R.string.profiles_active_warning))
                }
                ProfileDraftField(draft, subscription, saving) {
                    draft = it
                    failure = null
                }
                if (editor == ProfileEditor.Local && (draft.isEmpty() || draft == directTemplate)) {
                    DirectTemplateOption(showButton = draft.isEmpty(), enabled = enabled && !saving) {
                        val file = name.trim().ifEmpty { defaultFile }
                        name = when (profileExtension(file)) {
                            "yaml", "yml" -> file
                            "toml" -> file.substringBeforeLast('.') + ".yaml"
                            else -> "$file.yaml"
                        }
                        draft = directTemplate
                        failure = null
                        focus.clearFocus()
                    }
                }
            }
        }
        Button(onClick = ::saveEditor, enabled = canSave, modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp)) {
            Icon(if (subscription) Icons.Rounded.CloudDownload else Icons.Rounded.Check, null, Modifier.size(20.dp))
            Text(
                stringResource(if (subscription) R.string.profiles_subscribe else R.string.profiles_save),
                Modifier.padding(start = 8.dp),
            )
        }
    }
    if (discarding) {
        ProfileConfirmation(
            title = stringResource(R.string.profiles_discard_title),
            message = stringResource(R.string.profiles_discard_message),
            confirm = stringResource(R.string.profiles_discard),
            cancel = stringResource(R.string.profiles_keep_editing),
            enabled = !saving,
            onDismiss = { discarding = false },
            onConfirm = onClose,
        )
    }
}

@Composable
private fun ProfileDraftField(value: String, subscription: Boolean, readOnly: Boolean, onChange: (String) -> Unit) {
    if (subscription) {
        val focus = LocalFocusManager.current
        OutlinedTextField(
            value = value,
            onValueChange = onChange,
            modifier = Modifier.fillMaxWidth(),
            label = { Text(stringResource(R.string.profiles_url)) },
            supportingText = { Text(stringResource(R.string.profiles_url_hint)) },
            leadingIcon = { Icon(Icons.Rounded.Lock, null) },
            visualTransformation = PasswordVisualTransformation(),
            readOnly = readOnly,
            singleLine = true,
            keyboardOptions = KeyboardOptions(
                autoCorrectEnabled = false,
                keyboardType = KeyboardType.Password,
                imeAction = ImeAction.Done,
            ),
            keyboardActions = KeyboardActions(onDone = { focus.clearFocus() }),
            shape = RoundedCornerShape(16.dp),
        )
    } else {
        OutlinedTextField(
            value = value,
            onValueChange = onChange,
            modifier = Modifier.fillMaxWidth(),
            label = { Text(stringResource(R.string.profiles_content)) },
            placeholder = { Text(stringResource(R.string.profiles_paste)) },
            readOnly = readOnly,
            minLines = 5,
            maxLines = 12,
            keyboardOptions = KeyboardOptions(autoCorrectEnabled = false),
            textStyle = MaterialTheme.typography.bodyMedium.copy(fontFamily = FontFamily.Monospace),
            shape = RoundedCornerShape(16.dp),
        )
    }
}

@Composable
private fun DirectTemplateOption(showButton: Boolean, enabled: Boolean, onUse: () -> Unit) {
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text(
            stringResource(R.string.profiles_template_hint),
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        if (showButton) {
            FilledTonalButton(onClick = onUse, enabled = enabled, modifier = Modifier.heightIn(min = 48.dp)) {
                Icon(Icons.AutoMirrored.Rounded.AltRoute, null, Modifier.size(20.dp))
                Text(stringResource(R.string.profiles_template), Modifier.padding(start = 8.dp))
            }
        }
    }
}
