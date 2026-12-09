package io.xudao.android.vpn

import android.content.Context
import android.content.Intent
import android.os.Build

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
    fun startIfGranted(
        context: Context,
        request: PerAppRequest = PerAppRequest(PerAppMode.ALL),
    ): XudaoVpnStartResult {
        return try {
            val app = context.applicationContext
            if (!VpnPermission.isGranted(app)) return XudaoVpnStartResult.ConsentRequired

            val intent = Intent(app, XudaoVpnService::class.java)
                .setAction(XudaoVpnService.ACTION_START)
                .putExtra(XudaoVpnService.EXTRA_MODE, request.mode.name)
                .putStringArrayListExtra(XudaoVpnService.EXTRA_ALLOW, ArrayList(request.allowPackages))
                .putStringArrayListExtra(XudaoVpnService.EXTRA_DENY, ArrayList(request.denyPackages))
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                app.startForegroundService(intent)
            } else {
                app.startService(intent)
            }
            XudaoVpnStartResult.Started
        } catch (refused: RuntimeException) {
            XudaoVpnStartResult.Refused(
                VpnError(
                    VpnErrorCode.START_REFUSED,
                    "The system refused to start the VPN service (${refused.javaClass.simpleName}).",
                ),
            )
        }
    }
}
