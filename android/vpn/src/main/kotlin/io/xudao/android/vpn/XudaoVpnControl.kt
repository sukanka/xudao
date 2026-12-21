package io.xudao.android.vpn

import android.content.Context
import android.content.Intent
import android.os.Build
import io.xudao.android.NativeBridge
import java.net.Socket
import java.util.concurrent.CompletableFuture
import java.util.concurrent.Executors

/** Outcome of [XudaoVpnControl.startIfGranted]. */
sealed interface XudaoVpnStartResult {
    /** The service was asked to start; establishment is reported by later state. */
    data object Started : XudaoVpnStartResult

    /** Consent is missing; show [VpnPermission.prepareIntent] and recheck afterwards. */
    data object ConsentRequired : XudaoVpnStartResult

    /** The platform refused the service start, for example background limits. */
    data class Refused(val error: VpnError) : XudaoVpnStartResult
}

/**
 * Host-facing control surface. There is no UI in this module: the host asks for
 * the consent intent, launches it, then calls [startIfGranted] again.
 *
 * The per-application request is validated again inside the service before any
 * interface is built; an invalid request fails the start and never falls back
 * to routing all applications.
 */
object XudaoVpnControl {
    private val controls = VpnControlQueue(currentGeneration = {
        VpnManagement.snapshot.generation?.takeIf(NativeBridge::isActive)
    })

    val status: VpnServiceStatus get() = VpnManagement.snapshot.status

    /** Start time on the SystemClock.elapsedRealtime() clock, or zero while idle. */
    val startedAtMillis: Long get() = VpnManagement.snapshot.startedAtMillis
    val activeProfile: String? get() = VpnManagement.snapshot.activeProfile

    /** Preflight a private profile without starting the VPN. Subscriptions can require routing content. */
    @JvmOverloads
    fun validate(
        context: Context,
        profileName: String,
        requireRouting: Boolean = false,
    ): CompletableFuture<Int> {
        val app = context.applicationContext
        return controls.validate(profileName, requireRouting) { app.noBackupFilesDir }
    }

    /** Check a subscription document. SUBSCRIPTION_RULES requires explicit Global consent (ADR 0073). */
    fun subscriptionStatus(context: Context, profileName: String): CompletableFuture<Int> {
        val app = context.applicationContext
        return controls.subscriptionStatus(profileName) { app.noBackupFilesDir }
    }

    /** Plan an offline import. The returned JSON may contain credentials and must stay private. */
    fun planImport(yaml: String): CompletableFuture<String> = controls.planImport(yaml)

    /** JSON for the generation running at submission. Code 4 means stopped, 11 includes queue refusal. */
    fun control(request: String): CompletableFuture<String> = controls.control(request)

    /** Call before connecting. The caller retains the socket and must abandon it on failure. */
    fun protectSocket(socket: Socket): Boolean {
        val snapshot = VpnManagement.snapshot
        return when (snapshot.status.state) {
            // ERROR can describe either ongoing teardown or a completed, rejected start.
            VpnLifecycleState.STOPPED, VpnLifecycleState.ERROR ->
                VpnManagement.active == null && NativeBridge.isUnregistered() && VpnManagement.snapshot === snapshot
            VpnLifecycleState.RUNNING -> NativeBridge.protectSocket(snapshot.generation ?: return false, socket)
            else -> false
        }
    }

    /** Results are ADR 0011 codes. A topology change requires an explicit reconnect. */
    fun reload(profileName: String): CompletableFuture<Int> = reload(profileName, globalNodes = false)

    /** Pass globalNodes only with explicit consent for this subscription. */
    fun reload(profileName: String, globalNodes: Boolean): CompletableFuture<Int> = VpnManagement.submit {
        if (!VpnProfiles.valid(profileName) || (globalNodes && '/' in profileName)) NativeErrorCode.INVALID_ARGUMENT
        else VpnManagement.active?.reload(profileName, globalNodes) ?: NativeErrorCode.NOT_RUNNING
    }

    /** Bounded aggregate JSON with a numeric `code` field. */
    fun stats(): CompletableFuture<String> = VpnManagement.submit {
        VpnManagement.active?.stats() ?: "{\"code\":4}"
    }

    /** Stops the active generation or cancels a service start still pending in Android. */
    fun stop(context: Context): CompletableFuture<Int> {
        val app = context.applicationContext
        return VpnManagement.submit {
            VpnManagement.active?.stopFromHost() ?: try {
                app.stopService(Intent(app, XudaoVpnService::class.java))
                NativeErrorCode.OK
            } catch (_: RuntimeException) {
                NativeErrorCode.IO
            }
        }
    }

    fun startIfGranted(
        context: Context,
        request: PerAppRequest = PerAppRequest(PerAppMode.ALL),
    ): XudaoVpnStartResult = startIfGranted(context, VpnProfiles.DEFAULT, request)

    fun startIfGranted(
        context: Context,
        profileName: String,
        request: PerAppRequest = PerAppRequest(PerAppMode.ALL),
    ): XudaoVpnStartResult = startIfGranted(context, profileName, request, globalNodes = false)

    /** Pass globalNodes only with explicit consent for this subscription. */
    fun startIfGranted(
        context: Context,
        profileName: String,
        request: PerAppRequest,
        globalNodes: Boolean,
    ): XudaoVpnStartResult {
        if (!VpnProfiles.valid(profileName) || (globalNodes && '/' in profileName)) {
            return XudaoVpnStartResult.Refused(NativeErrorCode.error(NativeErrorCode.INVALID_ARGUMENT))
        }
        return try {
            val app = context.applicationContext
            if (!VpnPermission.isGranted(app)) return XudaoVpnStartResult.ConsentRequired

            val intent = Intent(app, XudaoVpnService::class.java)
                .setAction(XudaoVpnService.ACTION_START)
                .putExtra(XudaoVpnService.EXTRA_PROFILE, profileName)
                .putExtra(XudaoVpnService.EXTRA_GLOBAL_NODES, globalNodes)
                .putExtra(XudaoVpnService.EXTRA_MODE, request.mode.name)
                .putStringArrayListExtra(XudaoVpnService.EXTRA_ALLOW, ArrayList(request.allowPackages))
                .putStringArrayListExtra(XudaoVpnService.EXTRA_DENY, ArrayList(request.denyPackages))
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                app.startForegroundService(intent)
            } else {
                app.startService(intent)
            }
            XudaoVpnStartResult.Started
        } catch (_: RuntimeException) {
            XudaoVpnStartResult.Refused(
                VpnError(
                    VpnErrorCode.START_REFUSED,
                    "The system refused to start the VPN service.",
                ),
            )
        }
    }
}

data class VpnServiceStatus(val state: VpnLifecycleState, val error: VpnError? = null)

/** Publish the running generation and its metadata together for readers outside the lifecycle executor. */
internal class VpnSnapshot(
    val status: VpnServiceStatus,
    val generation: Long? = null,
    val startedAtMillis: Long = 0L,
    val activeProfile: String? = null,
)

/** Service lifetimes may overlap after onDestroy. Commands and events share this executor. */
internal object VpnManagement {
    private val executor = Executors.newSingleThreadExecutor { task ->
        Thread(task, "xudao-vpn-lifecycle").apply { isDaemon = true }
    }
    @Volatile var active: XudaoVpnService? = null
    @Volatile var snapshot = VpnSnapshot(VpnServiceStatus(VpnLifecycleState.STOPPED))
    private var generation = 0L
    fun nextGeneration(): Long = ++generation
    fun execute(task: () -> Unit) = executor.execute(task)
    fun terminal(id: Long, code: Int) = execute { active?.onWorkerExit(id, code) }

    fun <T> submit(task: () -> T): CompletableFuture<T> {
        val reply = CompletableFuture<T>()
        execute {
            val result = runCatching(task)
            // A host continuation may block or submit another service command.
            CompletableFuture.runAsync { result.fold(reply::complete, reply::completeExceptionally) }
        }
        return reply
    }
}
