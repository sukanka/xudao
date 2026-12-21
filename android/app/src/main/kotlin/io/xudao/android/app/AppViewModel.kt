package io.xudao.android.app

import android.app.Application
import android.net.Uri
import android.os.SystemClock.elapsedRealtime
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import io.xudao.android.vpn.NativeErrorCode
import io.xudao.android.vpn.PerAppMode
import io.xudao.android.vpn.VpnLifecycleState
import io.xudao.android.vpn.VpnServiceStatus
import io.xudao.android.vpn.XudaoVpnControl
import io.xudao.android.vpn.XudaoVpnStartResult
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.channels.BufferOverflow
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.receiveAsFlow
import kotlinx.coroutines.future.await
import kotlinx.coroutines.isActive
import kotlinx.coroutines.job
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

class AppViewModel(application: Application) : AndroidViewModel(application) {
    private val app: Application = application
    private val store = ProfileStore(app)
    private val engine = EngineClient()
    private val vpn = XudaoVpnControl
    private val mutable = MutableStateFlow(AppState())
    private val messages = Channel<String>(8, BufferOverflow.DROP_OLDEST)
    val state = mutable.asStateFlow()
    val events = messages.receiveAsFlow()

    private var current: AppState
        get() = mutable.value
        set(value) { mutable.value = value }

    private val polling = Mutex()
    private val writing = Mutex()
    private val schedule = PollSchedule()
    private var pendingStart: VpnServiceStatus? = null
    private var startDeadline = 0L
    private var stopping = false
    private var started = 0L
    private var revision = 0L
    private var nextProbe = 0L
    private var probeJob: Job? = null
    private var nextUpdate = 0L
    private var editingFile: String? = null
    private var scheduledRefresh: Pair<String, Job>? = null
    private var commanding = false
    private val mutating get() = current.busy || commanding || current.probing != null
    private var dashboardIssue: Issue? = null
    private var groupsIssue: Issue? = null
    private var connectionsIssue: Issue? = null

    init {
        load(validate = false)
    }

    private fun record(message: String, error: Boolean = false, notify: Boolean = error) {
        current = current.record(LogEntry(System.currentTimeMillis(), message, error))
        if (notify) messages.trySend(message)
    }

    private fun text(issue: Issue) = issue.name + " · " + app.getString(issue.message)
    private fun report(issue: Issue) = record(text(issue), error = true)
    private fun warn(message: Int) = record(app.getString(message), error = true)
    fun clearLogs() { current = current.copy(logs = emptyList()) }

    private suspend fun <T> attempt(action: suspend () -> T): T? = try {
        action()
    } catch (failure: Exception) {
        currentCoroutineContext().ensureActive()
        // A declined import must release the editor without reporting an error or triggering onSuccess.
        if (failure !is ProfileError || failure.code != 101) report(failure.issue())
        null
    }

    private fun observeService() {
        if (stopping) return
        val status = vpn.status
        // Android acknowledges submission before onStartCommand publishes a new snapshot.
        if (status === pendingStart && elapsedRealtime() < startDeadline) return
        if (status === pendingStart) report(Issue.E_START_REFUSED)
        pendingStart = null
        val active = vpn.activeProfile
        val since = vpn.startedAtMillis
        if (since != started || active != current.activeFile) {
            started = since
            resetSession(active)
        }
        val error = status.error?.let { text(Issue.from(it.code)) }
        if (status.state == current.status && error == current.error) return
        current = current.copy(status = status.state, error = error)
        if (error != null) return record(error, error = true)
        val label = when (status.state) {
            VpnLifecycleState.STARTING -> R.string.state_starting
            VpnLifecycleState.RUNNING -> R.string.state_connected
            VpnLifecycleState.STOPPING -> R.string.state_stopping
            VpnLifecycleState.STOPPED -> R.string.state_stopped
            VpnLifecycleState.ERROR -> return report(Issue.E_INTERNAL)
        }
        record(app.getString(label))
    }

    /** Called only in response to a user gesture after the system consent flow. */
    fun start() {
        observeService()
        if (!current.ready || mutating || writing.isLocked || current.transitioning) return warn(R.string.state_busy)
        if (current.running) return report(Issue.E_ALREADY_RUNNING)
        val file = current.selected?.file ?: return warn(R.string.state_pick_profile)
        val request = current.preferences.routing()
        if (request.mode == PerAppMode.ALLOW && request.allowPackages.isEmpty()) return report(Issue.E_PER_APP_EMPTY_ALLOW)
        profileTask {
            val globalNodes = store.validateForActivation(file)
            val before = vpn.status
            when (val result = vpn.startIfGranted(app, file, request, globalNodes)) {
                XudaoVpnStartResult.ConsentRequired -> consentDenied()
                is XudaoVpnStartResult.Refused -> report(Issue.from(result.error.code))
                XudaoVpnStartResult.Started -> {
                    pendingStart = before
                    startDeadline = elapsedRealtime() + 10_000
                    current = current.copy(status = VpnLifecycleState.STARTING, error = null)
                    record(app.getString(R.string.state_starting))
                }
            }
        }
    }

    fun consentDenied() = report(Issue.E_NOT_PREPARED)

    fun stop() {
        if (stopping) return
        stopping = true
        pendingStart = null
        resetSession()
        current = current.copy(status = VpnLifecycleState.STOPPING, error = null)
        record(app.getString(R.string.state_stopping))
        viewModelScope.launch {
            val code = attempt { vpn.stop(app).await() }
            stopping = false
            observeService()
            if (code != null && code != NativeErrorCode.OK && current.error == null) report(Issue.from(code))
        }
    }

    /** Run once inside repeatOnLifecycle(STARTED). All periodic work is a child of this call. */
    suspend fun poll() = withContext(Dispatchers.Main.immediate) {
        polling.withLock {
            val updates = launch { autoUpdate() }
            try {
                while (isActive) {
                    observeService()
                    if (current.running) sample()
                    delay(1_000)
                }
            } finally {
                updates.cancel()
                clearConnections()
            }
        }
    }

    private fun resetSession(activeFile: String? = current.activeFile) {
        probeJob?.cancel()
        current = current.clearSession().copy(activeFile = activeFile)
        revision++
        schedule.reset()
        dashboardIssue = null
        groupsIssue = null
        connectionsIssue = null
    }

    private fun valid(version: Long = revision) = revision == version && current.running &&
        vpn.status.state == VpnLifecycleState.RUNNING && vpn.startedAtMillis == started &&
        vpn.activeProfile == current.activeFile

    private suspend fun sample() {
        val version = revision
        val now = elapsedRealtime()
        if (schedule.dashboardDue(now)) sampleDashboard(version)
        // A session change can occur while the dashboard request suspends.
        if (valid(version) && schedule.groupsDue(elapsedRealtime())) sampleGroups(version)
        if (valid(version) && schedule.connectionsDue(elapsedRealtime())) sampleConnections(version)
    }

    private suspend fun sampleDashboard(version: Long) {
        try {
            val dashboard = engine.dashboard()
            if (!valid(version)) return
            current = current.sample(dashboard, elapsedRealtime() - started)
            schedule.dashboardRefreshed()
            dashboardIssue = null
        } catch (failure: Exception) {
            currentCoroutineContext().ensureActive()
            if (!valid(version)) return
            schedule.dashboardFailed(elapsedRealtime())
            val issue = failure.issue()
            if (dashboardIssue != issue) report(issue)
            dashboardIssue = issue
        }
    }

    private suspend fun sampleGroups(version: Long) {
        val previous = current.groups
        try {
            val page = engine.groups()
            // A probe or a page change can supersede this result while it is in flight.
            if (!valid(version) || !schedule.groupsVisible || current.groups !== previous) return
            current = current.copy(groups = page.items, groupsTruncated = page.truncated, groupsLoaded = true)
            schedule.groupsRefreshed(elapsedRealtime())
            groupsIssue = null
        } catch (failure: Exception) {
            currentCoroutineContext().ensureActive()
            if (!valid(version) || !schedule.groupsVisible) return
            schedule.groupsFailed(elapsedRealtime())
            val issue = failure.issue()
            if (groupsIssue != issue) report(issue)
            groupsIssue = issue
        }
    }

    private suspend fun sampleConnections(version: Long) {
        try {
            val page = engine.connections()
            if (!valid(version) || !schedule.connectionsVisible) return
            current = current.copy(
                connections = page.items, connectionsTruncated = page.truncated, connectionsLoaded = true,
            )
            schedule.connectionsRefreshed()
            connectionsIssue = null
        } catch (failure: Exception) {
            currentCoroutineContext().ensureActive()
            if (!valid(version) || !schedule.connectionsVisible) return
            schedule.connectionsFailed(elapsedRealtime())
            val issue = failure.issue()
            if (connectionsIssue != issue) report(issue)
            connectionsIssue = issue
        }
    }

    fun showGroups(visible: Boolean) = schedule.showGroups(visible)

    fun showConnections(open: Boolean) {
        schedule.showConnections(open)
        if (!open) clearConnections()
    }

    private fun clearConnections() {
        current = current.copy(connections = emptyList(), connectionsTruncated = false, connectionsLoaded = false)
    }

    private fun command(message: Int, refreshGroups: Boolean = false, action: suspend () -> Unit) {
        if (mutating) return warn(R.string.state_busy)
        val version = revision
        if (!valid(version)) return report(Issue.E_NOT_RUNNING)
        viewModelScope.launch(start = CoroutineStart.UNDISPATCHED) {
            commanding = true
            try {
                if (attempt(action) != null && valid(version)) {
                    if (refreshGroups) schedule.requestGroups()
                    revision++
                    record(app.getString(message))
                }
            } finally {
                commanding = false
            }
        }
    }

    fun select(group: String, name: String) = command(R.string.state_selected, refreshGroups = true) {
        val target = current.groups.find { it.name == group }
        checkProfile(target != null && target.canSelect && target.members.any { it.name == name })
        engine.select(group, name)
    }

    fun reset(group: String) = command(R.string.state_reset, refreshGroups = true) {
        checkProfile(current.groups.any { it.name == group && it.canReset })
        engine.reset(group)
    }

    fun setMode(mode: Mode) = command(R.string.state_mode) { engine.setMode(mode) }
    fun close(id: Long) = command(R.string.state_closed) { engine.close(id) }
    fun closeAll() = command(R.string.state_closed_all) { engine.closeAll() }

    fun probe(name: String) {
        if (mutating || elapsedRealtime() < nextProbe) return warn(R.string.state_busy)
        val version = revision
        if (!valid(version)) return report(Issue.E_NOT_RUNNING)
        nextProbe = elapsedRealtime() + 1_000
        current = current.copy(probing = name)
        probeJob = viewModelScope.launch {
            val delay = attempt { engine.probe(name) }
            if (delay != null && valid(version)) {
                val groups = current.groups.map { group ->
                    group.copy(members = group.members.map { if (it.name == name) it.copy(delay = delay) else it })
                }
                current = current.copy(groups = groups)
                record(app.getString(R.string.state_probe, delay), notify = true)
            }
            current = current.copy(probing = null)
        }
    }

    fun recheck() = load(validate = true)

    private fun load(validate: Boolean) = profileTask(readOnly = true) {
        val profiles = store.list()
        val preferences = writing.withLock { app.settings.data.first().decode() }
        current = current.copy(ready = true, preferences = preferences, profiles = profiles)
        if (validate) {
            val selected = current.selected ?: return@profileTask warn(R.string.state_pick_profile)
            store.validateForActivation(selected.file)
            record(app.getString(R.string.state_checked), notify = true)
        }
    }

    private fun profileTask(readOnly: Boolean = false, onSuccess: () -> Unit = {}, action: suspend () -> Unit) {
        observeService()
        if (mutating || (!readOnly && current.transitioning)) return warn(R.string.state_busy)
        viewModelScope.launch(start = CoroutineStart.UNDISPATCHED) {
            if (runProfileTask(action)) onSuccess()
        }
    }

    private suspend fun runProfileTask(action: suspend () -> Unit): Boolean {
        current = current.copy(busy = true)
        return try {
            attempt(action) != null
        } finally {
            current = current.copy(busy = false)
            observeService()
        }
    }

    private suspend fun upsert(profile: Profile) {
        val first = current.profiles.isEmpty() && current.activeFile == null
        val profiles = listOf(profile) + current.profiles.filterNot { it.file == profile.file }
        current = current.copy(profiles = profiles)
        if (first) persist { copy(selectedFile = profile.file) }
        if (profile.file == current.activeFile) resetSession()
    }

    private fun save(message: Int, onSuccess: () -> Unit = {}, action: suspend () -> Profile) =
        profileTask(onSuccess = onSuccess) {
            val profile = action()
            upsert(profile)
            record(app.getString(if (profile.snapshot) R.string.state_snapshot_imported else message), notify = true)
        }

    private suspend fun approveImport(snapshot: ImportSummary?): Boolean = withContext(Dispatchers.Main.immediate) {
        if (current.importPrompt != null) return@withContext false
        val decision = CompletableDeferred<Boolean>()
        current = current.copy(importPrompt = ImportPrompt(snapshot) { decision.complete(it) })
        try {
            decision.await()
        } finally {
            current = current.copy(importPrompt = null)
        }
    }

    fun importFile(uri: Uri) = save(R.string.state_imported) { store.importFile(uri, ::approveImport) }
    fun createLocal(name: String, text: String, onSuccess: () -> Unit = {}) =
        save(R.string.state_created, onSuccess) { store.createLocal(name, text, ::approveImport) }
    fun subscribe(name: String, url: String, onSuccess: () -> Unit = {}) =
        save(R.string.state_subscribed, onSuccess) {
            store.subscribe(name, url, ::approveImport, approveGlobal = { approveImport(snapshot = null) })
        }
    fun refresh(file: String) = save(R.string.state_refreshed) { store.refresh(file) }

    fun editingProfile(file: String?) {
        editingFile = file
        scheduledRefresh?.let { (downloading, job) -> if (file == downloading) job.cancel() }
    }

    suspend fun readProfile(file: String): String? = withContext(Dispatchers.Main.immediate) { attempt { store.read(file) } }
    fun saveProfile(file: String, text: String, onSuccess: () -> Unit = {}) =
        save(R.string.state_saved, onSuccess) { store.save(file, text) }

    fun deleteProfile(file: String) = profileTask {
        store.remove(file)
        current = current.copy(profiles = current.profiles.filterNot { it.file == file })
        if (current.preferences.selectedFile == file) persist { copy(selectedFile = null) }
        record(app.getString(R.string.state_removed), notify = true)
    }

    fun switchProfile(file: String) = profileTask {
        checkProfile(current.profiles.any { it.file == file })
        val session = started
        val globalNodes = store.validateForActivation(file)
        if (session != 0L) {
            checkProfile(session == started && valid(), NativeErrorCode.NOT_RUNNING)
            checkCode(vpn.reload(file, globalNodes).await())
        } else {
            checkProfile(vpn.startedAtMillis == 0L, NativeErrorCode.ALREADY_RUNNING)
        }
        observeService()
        if (persist { copy(selectedFile = file) }) record(app.getString(R.string.state_switched), notify = true)
    }

    private suspend fun autoUpdate() {
        state.map { it.ready && it.preferences.autoUpdate }.distinctUntilChanged().collectLatest { enabled ->
            while (enabled && currentCoroutineContext().isActive) {
                if (!mutating && !current.transitioning && elapsedRealtime() >= nextUpdate) {
                    val due = current.due(System.currentTimeMillis()).filterNot { it.file == editingFile }
                    for (profile in due) refreshDue(profile)
                }
                delay(60_000)
            }
        }
    }

    // Give the editor a cancellable download without cancelling the foreground scheduler.
    private suspend fun refreshDue(profile: Profile) = coroutineScope {
        launch {
            if (mutating || current.transitioning || !current.preferences.autoUpdate) return@launch
            if (profile.file == editingFile || profile !in current.profiles) return@launch
            scheduledRefresh = profile.file to coroutineContext.job
            try {
                runProfileTask {
                    upsert(store.refresh(profile.file))
                    record(app.getString(R.string.state_refreshed))
                }
                nextUpdate = elapsedRealtime() + 3_600_000
            } finally {
                scheduledRefresh = null
            }
        }
    }

    private suspend fun persist(change: AppPreferences.() -> AppPreferences): Boolean = try {
        writing.withLock {
            val preferences = app.settings.change(change)
            current = current.copy(preferences = preferences)
        }
        true
    } catch (_: Exception) {
        currentCoroutineContext().ensureActive()
        warn(R.string.state_preferences_failed)
        false
    }

    private fun settings(message: Int = R.string.state_preferences, change: AppPreferences.() -> AppPreferences) {
        viewModelScope.launch {
            if (persist(change)) record(app.getString(message))
        }
    }

    fun setTheme(theme: AppTheme) = settings { copy(theme = theme) }
    fun setDynamicColor(enabled: Boolean) = settings { copy(dynamicColor = enabled) }
    fun setAutoUpdate(enabled: Boolean) = settings { copy(autoUpdate = enabled) }
    fun setPerAppMode(mode: PerAppMode) = settings(R.string.state_per_app) { copy(perAppMode = mode) }
    fun setPackage(packageName: String, selected: Boolean) = settings(R.string.state_per_app) {
        copy(packages = if (selected) packages + packageName else packages - packageName)
    }
}

private val AppState.transitioning get() = status == VpnLifecycleState.STARTING || status == VpnLifecycleState.STOPPING

private fun Exception.issue() = when (this) {
    is EngineError -> Issue.from(code)
    is ProfileError -> when (code) {
        102 -> Issue.E_PROVIDER_IMPORT
        103 -> Issue.E_GEO_IMPORT
        104 -> Issue.E_SUBSCRIPTION_DOCUMENT
        105 -> Issue.E_SNAPSHOT_CONFIG
        else -> Issue.from(code)
    }
    else -> Issue.E_INTERNAL
}
