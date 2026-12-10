package io.xudao.android.vpn

import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService

/**
 * Consent helper for the host application. `VpnService.prepare` is consulted on
 * every attempt, because another VPN or a revoked grant changes the answer.
 */
object VpnPermission {
    /** Returns the system consent intent, or `null` when the grant is present. */
    fun prepareIntent(context: Context): Intent? = VpnService.prepare(context)

    /**
     * Must be called again after the host activity returns from the system
     * consent screen; consent can be denied or superseded while the screen runs.
     */
    fun isGranted(context: Context): Boolean = prepareIntent(context) == null
}

/** True when the package is currently resolvable by the caller. */
internal fun isPackageInstalled(context: Context, packageName: String): Boolean = try {
    context.packageManager.getPackageInfo(packageName, 0)
    true
} catch (exception: PackageManager.NameNotFoundException) {
    false
}
