package io.xudao.android.app

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import io.xudao.android.vpn.VpnLifecycleState
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch

internal val AppState.profileActionsEnabled: Boolean
    get() = ready && !busy && status != VpnLifecycleState.STARTING && status != VpnLifecycleState.STOPPING

// The draft can contain credentials. Its lifetime is the activity's ViewModel store, never saved state.
internal class ProfileDraft(val editor: ProfileEditor, val initialName: String) {
    val profile = (editor as? ProfileEditor.Existing)?.profile
    var name by mutableStateOf(initialName)
    var original by mutableStateOf<String?>(if (profile == null) "" else null)
    var text by mutableStateOf("")
    var saving by mutableStateOf(false)
    var failure by mutableStateOf<String?>(null)
    val changed get() = original != null && (text != original || name != initialName)
}

internal class ProfileDraftViewModel : ViewModel() {
    var current by mutableStateOf<ProfileDraft?>(null)
        private set

    fun open(vm: AppViewModel, editor: ProfileEditor, initialName: String = "") {
        // Check the live state at the tap, then pause refresh before the first suspension.
        if (current != null || !vm.state.value.profileActionsEnabled) return
        val draft = ProfileDraft(editor, initialName)
        val profile = draft.profile
        if (profile?.subscription == true) vm.editingProfile(profile.file)
        current = draft
        if (profile == null) return
        viewModelScope.launch {
            val text = vm.readProfile(profile.file)
            if (current !== draft) return@launch
            if (text == null) {
                close(vm, draft)
            } else {
                draft.original = text
                draft.text = text
            }
        }
    }

    fun save(vm: AppViewModel, draft: ProfileDraft) {
        val state = vm.state.value
        if (current !== draft || draft.saving || !state.profileActionsEnabled) return
        val previousError = state.logs.lastOrNull { it.error }
        draft.failure = null
        draft.saving = true
        val success = { close(vm, draft) }
        when (val editor = draft.editor) {
            ProfileEditor.Subscription -> vm.subscribe(draft.name, draft.text.trim(), success)
            ProfileEditor.Local -> vm.createLocal(draft.name, draft.text, success)
            is ProfileEditor.Existing -> vm.saveProfile(editor.profile.file, draft.text, success)
        }
        // Success closes the draft before the VM goes idle. Keep failures visible even if the tab is away.
        viewModelScope.launch {
            val result = vm.state.first { !it.busy }
            if (current !== draft) return@launch
            draft.saving = false
            draft.failure = result.logs.lastOrNull { it.error }?.takeUnless { it === previousError }?.message
        }
    }

    fun close(vm: AppViewModel, draft: ProfileDraft) {
        if (current !== draft) return
        current = null
        if (draft.profile?.subscription == true) vm.editingProfile(null)
    }
}
