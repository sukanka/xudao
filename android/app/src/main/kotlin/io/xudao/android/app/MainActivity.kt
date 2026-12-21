package io.xudao.android.app

import android.Manifest
import android.app.Activity
import android.content.ActivityNotFoundException
import android.content.pm.PackageManager
import android.graphics.Color
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts.RequestPermission
import androidx.activity.result.contract.ActivityResultContracts.StartActivityForResult
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.WindowInsetsSides
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.only
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.rounded.Folder
import androidx.compose.material.icons.rounded.Hub
import androidx.compose.material.icons.rounded.MoreHoriz
import androidx.compose.material.icons.rounded.SpaceDashboard
import androidx.compose.material.icons.rounded.Terminal
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.saveable.rememberSaveableStateHolder
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.colorResource
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.repeatOnLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import io.xudao.android.vpn.VpnLifecycleState
import io.xudao.android.vpn.VpnPermission
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            val vm: AppViewModel = viewModel()
            val state by vm.state.collectAsStateWithLifecycle()
            XudaoTheme(state.preferences) {
                val light = MaterialTheme.colorScheme.background.luminance() > 0.5f
                LaunchedEffect(light) {
                    // Android 7 needs a dark navigation scrim for its always-white buttons.
                    val style = if (light) {
                        SystemBarStyle.light(Color.TRANSPARENT, 0xCC0C1419.toInt())
                    } else SystemBarStyle.dark(Color.TRANSPARENT)
                    enableEdgeToEdge(statusBarStyle = style, navigationBarStyle = style)
                }
                AppShell(state, vm)
            }
        }
    }
}

private enum class Tab(val title: Int, val icon: ImageVector) {
    DASHBOARD(R.string.shell_dashboard, Icons.Rounded.SpaceDashboard),
    PROXIES(R.string.shell_proxies, Icons.Rounded.Hub),
    PROFILES(R.string.shell_profiles, Icons.Rounded.Folder),
    MORE(R.string.shell_more, Icons.Rounded.MoreHoriz),
}

private enum class Detail(val title: Int) {
    CONNECTIONS(R.string.shell_connections), LOGS(R.string.shell_logs),
}

@Composable
private fun AppShell(state: AppState, vm: AppViewModel) {
    val owner = LocalLifecycleOwner.current
    val messages = remember { SnackbarHostState() }
    LaunchedEffect(owner, vm) {
        owner.repeatOnLifecycle(Lifecycle.State.STARTED) {
            launch { vm.poll() }
            launch { vm.events.collect { messages.showSnackbar(it) } }
        }
    }

    var tab by rememberSaveable { mutableStateOf(Tab.DASHBOARD) }
    var detail by rememberSaveable { mutableStateOf<Detail?>(null) }
    // Group pages are heavy, so fetch them only while the dashboard or proxies are in view.
    val groupsVisible = detail == null && (tab == Tab.DASHBOARD || tab == Tab.PROXIES)
    LaunchedEffect(groupsVisible, vm) { vm.showGroups(groupsVisible) }
    val screens = rememberSaveableStateHolder()
    val connect = rememberConnect(vm)
    val connections = { detail = Detail.CONNECTIONS }
    val logs = { detail = Detail.LOGS }
    BackHandler(detail != null || tab != Tab.DASHBOARD) {
        if (detail != null) detail = null else tab = Tab.DASHBOARD
    }

    Box(
        Modifier.fillMaxSize().background(MaterialTheme.colorScheme.background)
            .windowInsetsPadding(WindowInsets.safeDrawing.only(WindowInsetsSides.Horizontal)),
        contentAlignment = Alignment.TopCenter,
    ) {
        Scaffold(
            modifier = Modifier.widthIn(max = 960.dp),
            topBar = { ShellHeader(tab, detail, { detail = null }, logs) },
            bottomBar = { if (detail == null) Tabs(tab) { tab = it } },
            snackbarHost = { SnackbarHost(messages) },
        ) { padding ->
            Box(Modifier.fillMaxSize().padding(padding).consumeWindowInsets(padding)) {
                screens.SaveableStateProvider(detail?.name ?: tab.name) {
                    when (detail) {
                        Detail.CONNECTIONS -> ConnectionsScreen(state, vm)
                        Detail.LOGS -> LogsScreen(state, vm)
                        null -> when (tab) {
                            Tab.DASHBOARD -> DashboardScreen(
                                state, vm, connect, { tab = Tab.PROFILES }, { tab = Tab.PROXIES }, connections,
                            )
                            Tab.PROXIES -> ProxiesScreen(state, vm)
                            Tab.PROFILES -> ProfilesScreen(state, vm)
                            Tab.MORE -> MoreScreen(state, vm, connections, logs)
                        }
                    }
                }
            }
        }
    }
    state.importPrompt?.let { ImportConfirmation(it) }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun ShellHeader(tab: Tab, detail: Detail?, back: () -> Unit, logs: () -> Unit) {
    val home = detail == null && tab == Tab.DASHBOARD
    TopAppBar(
        colors = TopAppBarDefaults.topAppBarColors(containerColor = MaterialTheme.colorScheme.background),
        title = {
            Row(horizontalArrangement = Arrangement.spacedBy(10.dp), verticalAlignment = Alignment.CenterVertically) {
                if (home) {
                    Image(
                        painterResource(R.drawable.ic_launcher_tunnel), null,
                        Modifier.size(34.dp)
                            .background(colorResource(R.color.launcher_background), RoundedCornerShape(11.dp))
                            .padding(2.dp),
                    )
                }
                Text(
                    stringResource(if (home) R.string.app_name else detail?.title ?: tab.title),
                    style = MaterialTheme.typography.titleLarge, maxLines = 1, overflow = TextOverflow.Ellipsis,
                )
            }
        },
        navigationIcon = {
            if (detail != null) IconButton(onClick = back) {
                Icon(Icons.AutoMirrored.Rounded.ArrowBack, stringResource(R.string.shell_back))
            }
        },
        actions = {
            if (home) IconButton(onClick = logs) {
                Icon(Icons.Rounded.Terminal, stringResource(R.string.shell_logs))
            }
        },
    )
}

@Composable
private fun Tabs(selected: Tab, select: (Tab) -> Unit) {
    val colors = MaterialTheme.colorScheme
    NavigationBar(containerColor = colors.background) {
        for (tab in Tab.entries) {
            NavigationBarItem(
                selected = selected == tab,
                onClick = { select(tab) },
                icon = { Icon(tab.icon, null) },
                label = { Text(stringResource(tab.title), maxLines = 1, overflow = TextOverflow.Ellipsis) },
                colors = NavigationBarItemDefaults.colors(
                    selectedIconColor = colors.onPrimaryContainer, selectedTextColor = colors.primary,
                    indicatorColor = colors.primaryContainer,
                ),
            )
        }
    }
}

internal suspend fun StateFlow<AppState>.awaitStartForNotifications(): Boolean {
    // Preflight runs asynchronously. A fast start may already have reached RUNNING.
    val result = first { !it.busy }
    return result.status == VpnLifecycleState.STARTING || result.running
}

@Composable
private fun rememberConnect(vm: AppViewModel): () -> Unit {
    val context = LocalContext.current
    var askedNotifications by rememberSaveable { mutableStateOf(false) }
    var awaitingStart by rememberSaveable { mutableStateOf(false) }
    val notifications = rememberLauncherForActivityResult(RequestPermission()) {}
    if (Build.VERSION.SDK_INT >= 33 && awaitingStart && !askedNotifications) {
        val owner = LocalLifecycleOwner.current
        LaunchedEffect(owner, vm) {
            owner.repeatOnLifecycle(Lifecycle.State.RESUMED) {
                val started = vm.state.awaitStartForNotifications()
                awaitingStart = false
                if (!started || askedNotifications) return@repeatOnLifecycle
                if (context.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
                    askedNotifications = true
                    notifications.launch(Manifest.permission.POST_NOTIFICATIONS)
                }
            }
        }
    }
    fun start() {
        vm.start()
        awaitingStart = Build.VERSION.SDK_INT >= 33 && !askedNotifications
    }
    val consent = rememberLauncherForActivityResult(StartActivityForResult()) {
        if (it.resultCode == Activity.RESULT_OK) start() else vm.consentDenied()
    }
    return {
        try {
            val intent = VpnPermission.prepareIntent(context)
            if (intent == null) start() else consent.launch(intent)
        } catch (_: ActivityNotFoundException) {
            vm.consentDenied()
        } catch (_: SecurityException) {
            vm.consentDenied()
        }
    }
}
