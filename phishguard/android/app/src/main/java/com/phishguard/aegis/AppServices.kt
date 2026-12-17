package com.phishguard.aegis

import android.app.Application
import com.phishguard.aegis.data.ScanRepository
import com.phishguard.aegis.data.ScanResultNotifier
import com.phishguard.aegis.data.SettingsStore
import com.phishguard.aegis.data.local.AppDatabase
import com.phishguard.aegis.notify.AndroidAlertPoster
import com.phishguard.aegis.notify.ScanAlertNotifier

/** Simple service locator — avoids DI framework weight for this milestone. */
class PhisGuardApp : Application() {
    lateinit var container: AppContainer
        private set

    override fun onCreate() {
        super.onCreate()
        container = AppContainer(this)
    }
}

class AppContainer(app: Application) {
    val settingsStore = SettingsStore(app)
    val database = AppDatabase.get(app)
    val repository = ScanRepository(
        { settingsStore.baseUrl() },
        database.scanHistoryDao(),
        { settingsStore.analystToken() },
        onUnauthorized = { settingsStore.setAnalystToken(null) },
    )

    private val alertPoster = AndroidAlertPoster(app)
    val scanNotifier: ScanResultNotifier = ScanAlertNotifier(
        poster = alertPoster,
        alertsEnabled = { settingsStore.notificationsEnabled() },
        notificationsAllowed = { alertPoster.areNotificationsEnabled() },
    )
}
