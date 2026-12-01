package com.netsentinel.app.scan

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.PowerManager
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import androidx.lifecycle.LifecycleService
import androidx.lifecycle.lifecycleScope
import com.netsentinel.app.MainActivity
import com.netsentinel.app.NetSentinelApp
import com.netsentinel.app.R
import com.netsentinel.core.model.ScanStatus
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch

/**
 * Foreground service that exists only while a user-started scan is running. Shows progress, offers a cancel
 * action, holds a partial wake lock bounded by the scan's maximum duration and stops itself afterwards.
 */
class ScanService : LifecycleService() {

    private var wakeLock: PowerManager.WakeLock? = null
    private var started = false

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        super.onStartCommand(intent, flags, startId)
        val container = (application as NetSentinelApp).container
        if (intent?.action == ACTION_CANCEL) {
            container.scanController.cancel()
            return START_NOT_STICKY
        }
        if (started) return START_NOT_STICKY
        started = true
        createChannel(this)
        val notification = build("Scan wird vorbereitet …", 0, true)
        if (Build.VERSION.SDK_INT >= 34) {
            ServiceCompat.startForeground(this, NOTIF_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIF_ID, notification)
        }
        val maxMinutes = container.scanController.pendingConfig?.maxDurationMinutes ?: 60
        wakeLock = (getSystemService(Context.POWER_SERVICE) as PowerManager)
            .newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "NetSentinel:scan").apply { acquire((maxMinutes + 5) * 60_000L) }
        lifecycleScope.launch(Dispatchers.Default) {
            var lastUpdate = 0L
            val result = container.scanController.execute { p ->
                val now = System.currentTimeMillis()
                if (now - lastUpdate > 1000) {
                    lastUpdate = now
                    notify(build("${p.phase.label}: ${p.message.take(60)}", p.percent, false))
                }
            }
            val text = when {
                result == null -> "Scan fehlgeschlagen"
                result.status == ScanStatus.COMPLETED -> "Scan abgeschlossen – ${result.stats.devices} Geräte, ${result.stats.findings} Befunde, Score ${result.score?.value ?: "–"}"
                else -> "Scan ${result.status.label.lowercase()} – Teilergebnisse gespeichert"
            }
            finishNotification(text)
            stopSelf()
        }
        return START_NOT_STICKY
    }

    private fun notify(n: android.app.Notification) {
        runCatching { (getSystemService(NOTIFICATION_SERVICE) as NotificationManager).notify(NOTIF_ID, n) }
    }

    private fun finishNotification(text: String) {
        val n = NotificationCompat.Builder(this, CHANNEL_EVENTS)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle("NetSentinel")
            .setContentText(text)
            .setStyle(NotificationCompat.BigTextStyle().bigText(text))
            .setContentIntent(openApp())
            .setAutoCancel(true)
            .build()
        runCatching { (getSystemService(NOTIFICATION_SERVICE) as NotificationManager).notify(NOTIF_DONE_ID, n) }
    }

    private fun openApp(): PendingIntent = PendingIntent.getActivity(
        this, 0, Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP), PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
    )

    private fun build(text: String, percent: Int, indeterminate: Boolean): android.app.Notification {
        val cancel = PendingIntent.getService(this, 1, Intent(this, ScanService::class.java).setAction(ACTION_CANCEL), PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        return NotificationCompat.Builder(this, CHANNEL_SCAN)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle("NetSentinel – Sicherheitsscan läuft")
            .setContentText(text)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setProgress(100, percent, indeterminate)
            .setContentIntent(openApp())
            .addAction(0, getString(R.string.notif_cancel), cancel)
            .setForegroundServiceBehavior(NotificationCompat.FOREGROUND_SERVICE_IMMEDIATE)
            .build()
    }

    override fun onDestroy() {
        runCatching { if (wakeLock?.isHeld == true) wakeLock?.release() }
        super.onDestroy()
    }

    companion object {
        const val CHANNEL_SCAN = "scan"
        const val CHANNEL_EVENTS = "events"
        const val NOTIF_ID = 4711
        const val NOTIF_DONE_ID = 4712
        const val ACTION_CANCEL = "com.netsentinel.app.CANCEL_SCAN"

        fun createChannel(ctx: Context) {
            val nm = ctx.getSystemService(NotificationManager::class.java)
            nm.createNotificationChannel(NotificationChannel(CHANNEL_SCAN, ctx.getString(R.string.notif_channel_scan), NotificationManager.IMPORTANCE_LOW).apply {
                description = ctx.getString(R.string.notif_channel_scan_desc)
            })
            nm.createNotificationChannel(NotificationChannel(CHANNEL_EVENTS, ctx.getString(R.string.notif_channel_events), NotificationManager.IMPORTANCE_DEFAULT))
        }
    }
}
