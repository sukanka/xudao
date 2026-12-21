package io.xudao.android.app

import io.xudao.android.vpn.NativeErrorCode
import io.xudao.android.vpn.VpnLifecycleState

enum class Mode { RULE, GLOBAL, DIRECT }

data class Dashboard(val mode: Mode, val upload: Long, val download: Long, val count: Int)

data class Rate(val upload: Long, val download: Long)

data class ProxyMember(val name: String, val delay: Int?)

data class ProxyGroup(
    val name: String,
    val kind: String,
    val now: String,
    val fixed: String?,
    val members: List<ProxyMember>,
) {
    val canReset get() = kind == "url-test" || kind == "fallback"
    val canSelect get() = kind == "select" || canReset
}

data class Connection(
    val id: Long,
    val network: String,
    val target: String,
    val rule: String,
    val chain: List<String>,
    val upload: Long,
    val download: Long,
)

data class LogEntry(val timeMillis: Long, val message: String, val error: Boolean)

class ImportPrompt internal constructor(
    internal val snapshot: ImportSummary?,
    internal val answer: (Boolean) -> Unit,
)

data class AppState(
    val ready: Boolean = false,
    val busy: Boolean = false,
    val preferences: AppPreferences = AppPreferences(),
    val profiles: List<Profile> = emptyList(),
    val activeFile: String? = null,
    val status: VpnLifecycleState = VpnLifecycleState.STOPPED,
    val error: String? = null,
    val dashboard: Dashboard? = null,
    val elapsedMillis: Long = 0,
    val history: List<Rate> = emptyList(),
    val groups: List<ProxyGroup> = emptyList(),
    val groupsTruncated: Boolean = false,
    val groupsLoaded: Boolean = false,
    val probing: String? = null,
    val connections: List<Connection> = emptyList(),
    val connectionsTruncated: Boolean = false,
    val connectionsLoaded: Boolean = false,
    val logs: List<LogEntry> = emptyList(),
    val importPrompt: ImportPrompt? = null,
) {
    val running get() = status == VpnLifecycleState.RUNNING
    val selected get() = profiles.find { it.file == (activeFile ?: preferences.selectedFile) }
    val rate get() = history.lastOrNull()

    /**
     * Connections to report in the summary and use to distinguish empty from loading. A loaded,
     * untruncated list is authoritative even when the dashboard sample is stale or unavailable.
     * A truncated list prefers the dashboard total but never reports fewer than the visible rows.
     */
    val connectionCount: Int?
        get() = if (connectionsLoaded && !connectionsTruncated) {
            connections.size
        } else {
            dashboard?.count?.coerceAtLeast(connections.size)
                ?: connections.size.takeIf { connectionsLoaded || connections.isNotEmpty() }
        }

    // In rule mode preview the first declared group. Each connection can have a different route.
    val activeProxy: String?
        get() {
            var group = when (dashboard?.mode) {
                Mode.DIRECT -> return "DIRECT"
                Mode.GLOBAL -> groups.find { it.name == "GLOBAL" }
                Mode.RULE -> groups.find { it.name != "GLOBAL" }
                null -> null
            } ?: return null
            val byName = groups.associateBy { it.name }
            repeat(groups.size) {
                val member = group.now.ifEmpty { return null }
                group = byName[member] ?: return member
            }
            return null
        }

    internal fun sample(next: Dashboard, elapsed: Long): AppState {
        val previous = dashboard
        val interval = elapsed - elapsedMillis
        val samples = if (previous == null || interval <= 0 || next.upload < previous.upload ||
            next.download < previous.download
        ) {
            emptyList()
        } else {
            fun perSecond(bytes: Long) = (bytes * 1000.0 / interval).toLong()
            val rate = Rate(perSecond(next.upload - previous.upload), perSecond(next.download - previous.download))
            (history + rate).takeLast(60)
        }
        return copy(dashboard = next, elapsedMillis = elapsed, history = samples)
    }

    internal fun clearSession() = copy(
        dashboard = null, elapsedMillis = 0, history = emptyList(), probing = null,
        groups = emptyList(), groupsTruncated = false, groupsLoaded = false,
        connections = emptyList(), connectionsTruncated = false, connectionsLoaded = false,
    )

    internal fun record(entry: LogEntry) = copy(logs = (logs + entry).takeLast(200))

    internal fun due(now: Long) = profiles.filter { it.subscription && !it.snapshot && now - it.updatedAt >= 86_400_000L }
}

/**
 * Polling cadence for the engine pages. Times are absolute monotonic values supplied by the caller.
 * Dashboard and heavy pages back off independently so one failing request does not stall the other.
 */
internal class PollSchedule(
    private val groupsInterval: Long = 5_000,
    private val retryInterval: Long = 5_000,
) {
    var groupsVisible = false
        private set
    var connectionsVisible = false
        private set
    private var dashboardAt = 0L
    private var groupsAt = 0L
    private var connectionsAt = 0L

    fun showGroups(visible: Boolean) {
        groupsVisible = visible
        if (visible) groupsAt = 0
    }

    fun showConnections(visible: Boolean) {
        connectionsVisible = visible
        if (visible) connectionsAt = 0
    }

    /** Request a fresh group page on the next tick, for example after a selection. */
    fun requestGroups() { groupsAt = 0 }

    fun dashboardDue(now: Long) = now >= dashboardAt
    fun groupsDue(now: Long) = groupsVisible && now >= groupsAt
    fun connectionsDue(now: Long) = connectionsVisible && now >= connectionsAt

    fun dashboardRefreshed() { dashboardAt = 0 }
    fun groupsRefreshed(now: Long) { groupsAt = now + groupsInterval }
    fun connectionsRefreshed() { connectionsAt = 0 }

    fun dashboardFailed(now: Long) { dashboardAt = now + retryInterval }
    fun groupsFailed(now: Long) { groupsAt = now + retryInterval }
    fun connectionsFailed(now: Long) { connectionsAt = now + retryInterval }

    /** A new session starts fresh but keeps the current page visibility. */
    fun reset() {
        dashboardAt = 0
        groupsAt = 0
        connectionsAt = 0
    }
}

// Only allowlisted codes reach the UI. Neither exception text nor service messages are displayable.
internal enum class Issue(val message: Int, val native: Int? = null) {
    E_INVALID_ARGUMENT(R.string.state_invalid, NativeErrorCode.INVALID_ARGUMENT),
    E_CONFIG(R.string.state_config, NativeErrorCode.CONFIG),
    E_ALREADY_RUNNING(R.string.state_running, NativeErrorCode.ALREADY_RUNNING),
    E_NOT_RUNNING(R.string.state_not_running, NativeErrorCode.NOT_RUNNING),
    E_TUN_FD(R.string.state_tunnel, NativeErrorCode.TUN_FD),
    E_NETSTACK(R.string.state_tunnel, NativeErrorCode.NETSTACK),
    E_RESTART_REQUIRED(R.string.state_restart, NativeErrorCode.RESTART_REQUIRED),
    E_PROTECT(R.string.state_protect, NativeErrorCode.PROTECT),
    E_INTERNAL(R.string.state_internal, NativeErrorCode.INTERNAL),
    E_UNSUPPORTED(R.string.state_unsupported, NativeErrorCode.UNSUPPORTED),
    E_PROVIDER_IMPORT(R.string.state_provider_import),
    E_GEO_IMPORT(R.string.state_geo_import),
    E_SUBSCRIPTION_DOCUMENT(R.string.state_subscription_document),
    E_SUBSCRIPTION_RULES(R.string.state_subscription_rules, NativeErrorCode.SUBSCRIPTION_RULES),
    E_ROUTING_REQUIRED(R.string.state_routing_required, NativeErrorCode.ROUTING_REQUIRED),
    E_SNAPSHOT_CONFIG(R.string.state_snapshot_config),
    E_IO(R.string.state_io, NativeErrorCode.IO),
    E_SHUTDOWN_TIMEOUT(R.string.state_timeout, NativeErrorCode.SHUTDOWN_TIMEOUT),
    E_NOT_PREPARED(R.string.state_consent),
    E_START_REFUSED(R.string.state_refused),
    E_ESTABLISH_FAILED(R.string.state_establish),
    E_ENGINE_START_FAILED(R.string.state_tunnel),
    E_STOPPING(R.string.state_busy),
    E_PER_APP_EMPTY_ALLOW(R.string.state_empty_allow),
    E_PER_APP_OWN_PACKAGE(R.string.state_apps),
    E_PER_APP_UNKNOWN_PACKAGE(R.string.state_apps),
    E_PER_APP_INVALID_PACKAGE(R.string.state_apps),
    E_PER_APP_MIXED(R.string.state_apps),
    E_PER_APP_UNEXPECTED_LIST(R.string.state_apps);

    companion object {
        fun from(code: String) = entries.find { it.name == code } ?: E_INTERNAL
        fun from(code: Int) = entries.find { it.native == code } ?: E_INTERNAL
    }
}
