package io.xudao.android.vpn

import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.os.SystemClock
import android.util.Log
import io.xudao.android.NativeBridge
import java.io.IOException


/**
 * Non-UI VpnService lifecycle.
 *
 * The process lifecycle executor owns the original PFD and sequences lifecycle
 * changes. Platform revocation invalidates callbacks immediately.
 */
class XudaoVpnService : VpnService() {

    private val engine = NativeVpnEngine { applicationContext.noBackupFilesDir }
    private val lifecycle = VpnLifecycleCoordinator(engine)
    private val mainHandler = Handler(Looper.getMainLooper())

    @Volatile private var terminal = false
    @Volatile private var latestStartId = 0
    private var handledStartId = 0
    private var tunInterface: ParcelFileDescriptor? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        latestStartId = startId
        val promotionFailed = !terminal && intent?.action == ACTION_START && !promote()
        VpnManagement.execute {
            handledStartId = startId
            when {
                terminal -> stop(StopReason.REVOKED, startId)
                promotionFailed -> stop(StopReason.UNEXPECTED, startId,
                    VpnError(VpnErrorCode.START_REFUSED, "Foreground service promotion failed."))
                intent == null -> stop(StopReason.SYSTEM_RESTART, startId)
                intent.action == ACTION_START -> start(intent, startId)
                intent.action == ACTION_STOP -> stop(StopReason.USER, startId)
                else -> stop(StopReason.UNEXPECTED, startId)
            }
        }
        return START_NOT_STICKY
    }

    private fun promote(): Boolean = try {
        VpnNotifications.ensureChannel(this)
        val notification = VpnNotifications.build(this)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(VpnNotifications.NOTIFICATION_ID, notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(VpnNotifications.NOTIFICATION_ID, notification)
        }
        true
    } catch (_: RuntimeException) {
        false
    }

    override fun onRevoke() {
        terminate(StopReason.REVOKED)
    }

    override fun onDestroy() {
        terminate(StopReason.DESTROYED)

        super.onDestroy()
    }

    private fun terminate(reason: StopReason) {
        terminal = true
        NativeBridge.invalidate(this)
        val startId = latestStartId
        VpnManagement.execute { stop(reason, startId) }
    }

    private fun finish(startId: Int) {
        mainHandler.post {
            if (stopSelfResult(startId)) stopForeground(STOP_FOREGROUND_REMOVE)
        }
    }

    private fun granted(): Boolean = try {
        VpnPermission.isGranted(this)
    } catch (failure: RuntimeException) {
        false
    }

    private fun start(intent: Intent, startId: Int) {
        if (VpnManagement.active != null) {
            Log.w(TAG, VpnErrorCode.ALREADY_RUNNING)
            if (VpnManagement.active !== this) finish(startId)
            return
        }
        VpnManagement.active = this
        VpnManagement.snapshot = VpnSnapshot(VpnServiceStatus(VpnLifecycleState.STARTING))
        if (!granted()) {
            Log.w(TAG, VpnErrorCode.NOT_PREPARED)
            stop(StopReason.UNEXPECTED, startId, VpnError(VpnErrorCode.NOT_PREPARED, "VPN consent is required."))
            return
        }
        engine.id = VpnManagement.nextGeneration()
        engine.profileName = try {
            engine.globalNodes = intent.getBooleanExtra(EXTRA_GLOBAL_NODES, false)
            if (intent.hasExtra(EXTRA_PROFILE)) intent.getStringExtra(EXTRA_PROFILE).orEmpty() else VpnProfiles.DEFAULT
        } catch (_: RuntimeException) { "" }
        val decision = lifecycle.requestStart(engine.id)
        decision.error?.let { Log.w(TAG, it.code) }
        for (action in decision.actions) {
            if (action is VpnAction.EstablishInterface) establish(intent, action.generation, startId)
            else cleanup(action, startId)
        }
    }

    private fun establish(intent: Intent, generation: Long, startId: Int) {
        fun fail(code: String) {
            Log.w(TAG, code)
            lifecycle.onInterfaceFailed(generation, VpnError(code, "VPN establishment refused."))
                .forEach { cleanup(it, startId) }
        }
        if (terminal) return stop(StopReason.REVOKED, startId)
        val plan = try {
            val mode = PerAppMode.valueOf(intent.getStringExtra(EXTRA_MODE).orEmpty())
            fun packages(key: String): List<String> = if (intent.hasExtra(key)) {
                requireNotNull(intent.getStringArrayListExtra(key))
            } else emptyList()
            PerAppRouting.resolve(PerAppRequest(mode, packages(EXTRA_ALLOW), packages(EXTRA_DENY)),
                packageName) { isPackageInstalled(this, it) }
        } catch (failure: RuntimeException) {
            return fail(VpnErrorCode.INVALID_REQUEST)
        }
        if (plan is PerAppDecision.Rejected) return fail(plan.error.code)
        if (terminal) return stop(StopReason.REVOKED, startId)
        val pfd = try {
            val builder = Builder().setSession(SESSION_NAME).setMtu(DEFAULT_MTU).setBlocking(false)
                .addAddress(ADDRESS_V4, 32).addAddress(ADDRESS_V6, 128)
            for (route in engine.routes) builder.addRoute(route.address, route.prefix)
            // Without an embedded resolver, inherit DNS from the default network.
            if (engine.dnsEnabled) builder.addDnsServer(DNS_V4).addDnsServer(DNS_V6)
            when (val route = (plan as PerAppDecision.Accepted).plan) {
                is PerAppPlan.AllowOnly -> route.packages.forEach(builder::addAllowedApplication)
                is PerAppPlan.AllApps -> route.excludedPackages.forEach(builder::addDisallowedApplication)
                is PerAppPlan.DenyOnly -> route.excludedPackages.forEach(builder::addDisallowedApplication)
            }
            if (!granted()) return fail(VpnErrorCode.NOT_PREPARED)
            if (terminal) return stop(StopReason.REVOKED, startId)
            builder.establish()
        } catch (failure: Exception) {
            null
        } ?: return fail(VpnErrorCode.ESTABLISH_FAILED)
        val actions = lifecycle.onInterfaceEstablished(generation, pfd.fd)
        if (actions.isEmpty()) return closeDescriptor(pfd)
        tunInterface = pfd
        if (terminal) return stop(StopReason.REVOKED, startId)
        for (action in actions) {
            if (action is VpnAction.StartEngine) attach(action, startId) else cleanup(action, startId)
        }
    }

    private fun attach(action: VpnAction.StartEngine, startId: Int) {
        if (terminal) return stop(StopReason.REVOKED, startId)
        if (!NativeBridge.registerForForwarding(this, ADDRESS_V4, ADDRESS_V6, action.generation)) {
            val error = VpnError(VpnErrorCode.PROTECT_UNAVAILABLE, "Socket protection registration failed.")
            Log.w(TAG, error.code)
            lifecycle.onProtectorRefused(action.generation, error).forEach { cleanup(it, startId) }
            return
        }
        lifecycle.onProtectorInstalled(action.generation)
        if (terminal) return stop(StopReason.REVOKED, startId)
        val result = try {
            engine.start(action.tunFd)
        } catch (failure: Throwable) {
            EngineStartResult.Failed(VpnError(VpnErrorCode.ENGINE_START_FAILED, "Engine start failed."))
        }
        val actions = when (result) {
            EngineStartResult.Started -> lifecycle.onEngineStarted(action.generation).also {
                if (!terminal) publishStatus()
            }
            is EngineStartResult.Failed -> {
                Log.w(TAG, result.error.code)
                lifecycle.onEngineFailed(action.generation, result.error)
            }
        }
        actions.forEach { cleanup(it, startId) }
        if (terminal) stop(StopReason.REVOKED, startId)
    }

    internal fun stopFromHost(): Int {
        stop(StopReason.USER, handledStartId)
        return engine.stopCode
    }

    internal fun reload(profileName: String, globalNodes: Boolean): Int = engine.reload(profileName, globalNodes).also { code ->
        if (code == NativeErrorCode.OK && !terminal) publishStatus()
    }
    internal fun stats(): String = engine.stats()

    internal fun onWorkerExit(generation: Long, code: Int) {
        if (engine.id != generation || lifecycle.state != VpnLifecycleState.RUNNING) return
        val error = NativeErrorCode.error(if (code == NativeErrorCode.OK) NativeErrorCode.INTERNAL else code)
        Log.w(TAG, error.code)
        NativeBridge.invalidate(this)
        val actions = lifecycle.onEngineFailed(generation, error)
        publishStatus()
        actions.forEach { cleanup(it, handledStartId) }
    }

    private fun publishStatus() {
        if (VpnManagement.active !== this) return
        val status = VpnServiceStatus(lifecycle.state, lifecycle.lastError)
        VpnManagement.snapshot = if (status.state == VpnLifecycleState.RUNNING) {
            val previous = VpnManagement.snapshot
            val started = if (previous.generation == engine.id) previous.startedAtMillis else SystemClock.elapsedRealtime()
            VpnSnapshot(status, engine.id, started, engine.profileName)
        } else VpnSnapshot(status)
    }

    private fun stop(reason: StopReason, startId: Int, error: VpnError? = null) {
        NativeBridge.invalidate(this)
        val actions = lifecycle.requestStop(reason).actions
        if (error != null) {
            lifecycle.onStopError(error)
            if (VpnManagement.active == null) VpnManagement.snapshot = VpnSnapshot(VpnServiceStatus(lifecycle.state, error))
        }
        publishStatus()
        if (actions.isEmpty()) cleanup(VpnAction.StopSelf, startId)
        else actions.forEach { cleanup(it, startId) }
    }

    private fun cleanup(action: VpnAction, startId: Int) {
        when (action) {
            VpnAction.StopEngine -> {
                try {
                    engine.stop()
                    if (engine.stopCode != NativeErrorCode.OK) lifecycle.onStopError(NativeErrorCode.error(engine.stopCode))
                } catch (_: Throwable) {
                    lifecycle.onStopError(NativeErrorCode.error(NativeErrorCode.INTERNAL))
                    Log.w(TAG, VpnErrorCode.INTERNAL)
                }
            }
            VpnAction.RevokeSocketProtector -> NativeBridge.unregister(this)
            VpnAction.CloseTun -> closeInterface()
            VpnAction.StopSelf -> {
                lifecycle.onCleanupComplete()
                publishStatus()
                if (VpnManagement.active === this) VpnManagement.active = null
                finish(startId)
            }
            is VpnAction.EstablishInterface, is VpnAction.StartEngine -> error("Unexpected start action")
        }
    }

    private fun closeInterface() {
        val interfaceFd = tunInterface ?: return
        tunInterface = null
        closeDescriptor(interfaceFd)
    }

    private fun closeDescriptor(pfd: ParcelFileDescriptor) {
        try {
            pfd.close()
        } catch (failure: IOException) {
            Log.w(TAG, "Closing the tunnel descriptor failed.")
        }
    }

    companion object {
        const val ACTION_START = "io.xudao.android.vpn.action.START"
        const val ACTION_STOP = "io.xudao.android.vpn.action.STOP"

        internal const val EXTRA_PROFILE = "io.xudao.android.vpn.PROFILE"
        internal const val EXTRA_GLOBAL_NODES = "io.xudao.android.vpn.GLOBAL_NODES"
        const val EXTRA_MODE = "io.xudao.android.vpn.MODE"
        const val EXTRA_ALLOW = "io.xudao.android.vpn.ALLOW"
        const val EXTRA_DENY = "io.xudao.android.vpn.DENY"

        const val DEFAULT_MTU = 1500
        const val ADDRESS_V4 = "10.111.0.1"
        const val ADDRESS_V6 = "fd00:111::1"
        const val DNS_V4 = "10.111.0.1"
        const val DNS_V6 = "fd00:111::1"

        private const val SESSION_NAME = "xudao"
        private const val TAG = "XudaoVpnService"
    }
}
