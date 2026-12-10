package io.xudao.android.vpn

import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.util.Log
import io.xudao.android.NativeBridge
import java.io.IOException
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException

/**
 * Non-UI VpnService lifecycle.
 *
 * Startup is gated on [VpnEngine.readiness] before `Builder.establish()`: this
 * slice's production backend is [UnavailableVpnEngine], so the service refuses
 * to install an interface that would forward nothing. All interface, JNI, and
 * native work runs on one lifecycle executor, so establish/start/stop cannot
 * interleave. `startForeground` happens on the main thread before slow work,
 * as the platform requires.
 */
class XudaoVpnService : VpnService() {

    private val engine: VpnEngine = UnavailableVpnEngine()
    private val lifecycle = VpnLifecycleCoordinator(engine)
    private val lifecycleExecutor = Executors.newSingleThreadExecutor { runnable ->
        Thread(runnable, "xudao-vpn-lifecycle").apply { isDaemon = true }
    }
    private val mainHandler = Handler(Looper.getMainLooper())

    @Volatile private var terminal = false
    @Volatile private var latestStartId = 0
    private var tunInterface: ParcelFileDescriptor? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        latestStartId = startId
        val promoted = try {
            VpnNotifications.ensureChannel(this)
            val notification = VpnNotifications.build(this)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                startForeground(VpnNotifications.NOTIFICATION_ID, notification,
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
            } else {
                startForeground(VpnNotifications.NOTIFICATION_ID, notification)
            }
            true
        } catch (failure: RuntimeException) {
            Log.w(TAG, VpnErrorCode.START_REFUSED)
            false
        }
        enqueue(startId) {
            when {
                terminal || !promoted -> stop(StopReason.UNEXPECTED, startId)
                intent == null -> stop(StopReason.SYSTEM_RESTART, startId)
                intent.action == ACTION_START -> start(intent, startId)
                intent.action == ACTION_STOP -> stop(StopReason.USER, startId)
                else -> stop(StopReason.UNEXPECTED, startId)
            }
        }
        return START_NOT_STICKY
    }

    override fun onRevoke() {
        terminate(StopReason.REVOKED)
    }

    override fun onDestroy() {
        terminate(StopReason.DESTROYED)
        lifecycleExecutor.shutdown()
        super.onDestroy()
    }

    private fun terminate(reason: StopReason) {
        terminal = true
        NativeBridge.revokeOwnerUid(this)
        val startId = latestStartId
        enqueue(startId) { stop(reason, startId) }
    }

    private fun enqueue(startId: Int, command: () -> Unit) {
        try {
            lifecycleExecutor.execute(command)
        } catch (closed: RejectedExecutionException) {
            finish(startId)
        }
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
        if (!granted()) {
            Log.w(TAG, VpnErrorCode.NOT_PREPARED)
            stop(StopReason.UNEXPECTED, startId)
            return
        }
        val decision = lifecycle.requestStart()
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
            val builder = Builder().setSession(SESSION_NAME).setMtu(DEFAULT_MTU)
                .addAddress(ADDRESS_V4, 32).addAddress(ADDRESS_V6, 128)
                .addRoute("0.0.0.0", 0).addRoute("::", 0)
                .addDnsServer(DNS_V4).addDnsServer(DNS_V6)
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
        tunInterface = pfd
        val actions = lifecycle.onInterfaceEstablished(generation, pfd.fd)
        if (terminal) return stop(StopReason.REVOKED, startId)
        for (action in actions) {
            if (action is VpnAction.StartEngine) attach(action, startId) else cleanup(action, startId)
        }
    }

    private fun attach(action: VpnAction.StartEngine, startId: Int) {
        if (terminal) return stop(StopReason.REVOKED, startId)
        if (!NativeBridge.register(this, ADDRESS_V4, ADDRESS_V6)) {
            val error = VpnError(VpnErrorCode.PROTECT_UNAVAILABLE, "Socket protection registration failed.")
            Log.w(TAG, error.code)
            lifecycle.onProtectorRefused(action.generation, error).forEach { cleanup(it, startId) }
            return
        }
        if (terminal) return stop(StopReason.REVOKED, startId)
        val result = try {
            engine.start(action.tunFd)
        } catch (failure: Throwable) {
            EngineStartResult.Failed(VpnError(VpnErrorCode.ENGINE_START_FAILED, "Engine start failed."))
        }
        val actions = when (result) {
            EngineStartResult.Started -> lifecycle.onEngineStarted(action.generation)
            is EngineStartResult.Failed -> {
                Log.w(TAG, result.error.code)
                lifecycle.onEngineFailed(action.generation, result.error)
            }
        }
        actions.forEach { cleanup(it, startId) }
        if (terminal) stop(StopReason.REVOKED, startId)
    }

    private fun stop(reason: StopReason, startId: Int) {
        NativeBridge.revokeOwnerUid(this)
        val actions = lifecycle.requestStop(reason).actions
        if (actions.isEmpty()) finish(startId) else actions.forEach { cleanup(it, startId) }
    }

    private fun cleanup(action: VpnAction, startId: Int) {
        when (action) {
            VpnAction.StopEngine -> {
                try {
                    engine.stop()
                } catch (_: Throwable) {
                    Log.w(TAG, VpnErrorCode.INTERNAL)
                }
            }
            VpnAction.RevokeSocketProtector -> NativeBridge.unregister(this)
            VpnAction.CloseTun -> closeInterface()
            VpnAction.StopSelf -> {
                lifecycle.onCleanupComplete()
                finish(startId)
            }
            is VpnAction.EstablishInterface, is VpnAction.StartEngine -> error("Unexpected start action")
        }
    }

    private fun closeInterface() {
        val interfaceFd = tunInterface ?: return
        tunInterface = null
        try {
            interfaceFd.close()
        } catch (failure: IOException) {
            Log.w(TAG, "Closing the tunnel descriptor failed.")
        }
    }

    companion object {
        const val ACTION_START = "io.xudao.android.vpn.action.START"
        const val ACTION_STOP = "io.xudao.android.vpn.action.STOP"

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
