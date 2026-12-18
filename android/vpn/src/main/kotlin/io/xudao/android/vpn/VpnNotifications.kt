package io.xudao.android.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.graphics.drawable.Icon
import android.os.Build
import io.xudao.android.R

/** Ongoing notification with an optional host launcher and an immutable disconnect command. */
internal object VpnNotifications {
    const val CHANNEL_ID = "io.xudao.android.vpn.status"
    const val NOTIFICATION_ID = 0x5855
    private const val REQUEST_OPEN = 0
    private const val REQUEST_STOP = 1

    fun ensureChannel(context: Context) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return
        val manager = context.getSystemService(NotificationManager::class.java) ?: return
        val channel = NotificationChannel(
            CHANNEL_ID,
            context.getString(R.string.xudao_vpn_channel_name),
            NotificationManager.IMPORTANCE_LOW,
        ).apply {
            description = context.getString(R.string.xudao_vpn_channel_description)
            setShowBadge(false)
            lockscreenVisibility = Notification.VISIBILITY_PRIVATE
        }
        manager.createNotificationChannel(channel)
    }

    fun build(context: Context): Notification {
        val disconnect = PendingIntent.getService(
            context,
            REQUEST_STOP,
            Intent(context, XudaoVpnService::class.java).setAction(XudaoVpnService.ACTION_STOP),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(context, CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(context)
        }
        context.packageManager.getLaunchIntentForPackage(context.packageName)?.let { launch ->
            builder.setContentIntent(PendingIntent.getActivity(
                context, REQUEST_OPEN, launch, PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            ))
        }
        return builder
            .setSmallIcon(R.drawable.ic_xudao_vpn)
            .setContentTitle(context.getString(R.string.xudao_vpn_notification_title))
            .setContentText(context.getString(R.string.xudao_vpn_notification_text))
            .setCategory(Notification.CATEGORY_SERVICE)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .addAction(
                Notification.Action.Builder(
                    Icon.createWithResource(context, R.drawable.ic_xudao_vpn),
                    context.getString(R.string.xudao_vpn_notification_disconnect),
                    disconnect,
                ).build(),
            )
            .build()
    }
}
