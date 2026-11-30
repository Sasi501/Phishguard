package com.phishguard.aegis.notify

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import com.phishguard.aegis.MainActivity
import com.phishguard.aegis.R

/**
 * Posts alerts through [NotificationManagerCompat]. Tap-through carries only
 * the Room history id — never URL or result data — and is resolved by
 * MainActivity into the stored scan record.
 */
class AndroidAlertPoster(private val context: Context) : AlertPoster {

    companion object {
        const val CHANNEL_ID = "phishguard_alerts"
        const val EXTRA_HISTORY_ID = "history_id"
        private const val NOTIFICATION_ID_BASE = 0xA391
    }

    private val manager = NotificationManagerCompat.from(context)

    override fun areNotificationsEnabled(): Boolean = manager.areNotificationsEnabled()

    override fun post(alert: AlertDecider.Alert) {
        ensureChannel()
        val builder = NotificationCompat.Builder(context, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.ic_dialog_alert)
            .setContentTitle(alert.title)
            .setContentText(alert.text)
            .setStyle(NotificationCompat.BigTextStyle().bigText(alert.text))
            .setPriority(
                if (alert.severity == AlertDecider.Severity.PHISHING)
                    NotificationCompat.PRIORITY_HIGH else NotificationCompat.PRIORITY_DEFAULT,
            )
            .setAutoCancel(true)
            .setCategory(NotificationCompat.CATEGORY_ALARM)

        alert.historyId?.let { id ->
            val intent = Intent(context, MainActivity::class.java).apply {
                putExtra(EXTRA_HISTORY_ID, id)
                addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP)
            }
            val pi = PendingIntent.getActivity(
                context,
                id.toInt(),
                intent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )
            builder.setContentIntent(pi)
        }

        try {
            manager.notify(alert.tag, notificationId(alert), builder.build())
        } catch (_: SecurityException) {
            // POST_NOTIFICATIONS revoked between check and post — drop silently.
        }
    }

    private fun notificationId(alert: AlertDecider.Alert): Int =
        NOTIFICATION_ID_BASE + (alert.historyId?.toInt()?.and(0xFFFF) ?: alert.tag.hashCode().and(0xFFFF))

    private fun ensureChannel() {
        val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        if (nm.getNotificationChannel(CHANNEL_ID) == null) {
            nm.createNotificationChannel(
                NotificationChannel(
                    CHANNEL_ID,
                    context.getString(R.string.channel_alerts_name),
                    NotificationManager.IMPORTANCE_HIGH,
                ).apply {
                    description = context.getString(R.string.channel_alerts_desc)
                },
            )
        }
    }
}
