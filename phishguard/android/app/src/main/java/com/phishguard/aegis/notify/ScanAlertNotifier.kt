package com.phishguard.aegis.notify

import com.phishguard.aegis.data.ScanResultNotifier
import com.phishguard.aegis.data.api.AnalyzeResponse
import com.phishguard.aegis.data.api.Phase2ScanResponse

/**
 * Minimal bridge to the platform notification system — abstracted so the
 * notifier logic is unit-testable without Android framework classes.
 */
interface AlertPoster {
    /** True when the app may post notifications (permission + user setting
     *  handled by the caller; this is the OS-level capability). */
    fun areNotificationsEnabled(): Boolean

    fun post(alert: AlertDecider.Alert)
}

/**
 * Turns scan outcomes into alerts with dedup and permission gating.
 *
 * - Only fresh successful scan results reach this class (callers invoke it
 *   from the success branch of a live scan — never for history replays or
 *   failures).
 * - Dedup is in-memory per process: one alert per scan record/URL+type.
 * - If alerts are disabled or OS permission is missing, nothing is posted and
 *   nothing is marked — a later scan after enabling can still alert.
 */
class ScanAlertNotifier(
    private val poster: AlertPoster,
    private val alertsEnabled: () -> Boolean = { true },
    private val notificationsAllowed: () -> Boolean = { true },
) : ScanResultNotifier {

    private val posted = HashSet<String>()

    override fun onScanResult(url: String, result: AnalyzeResponse, historyId: Long?) {
        route(AlertDecider.forScan(url, result, historyId))
    }

    override fun onDeepResult(url: String, result: Phase2ScanResponse, historyId: Long?) {
        route(AlertDecider.forDeepScan(url, result, historyId))
    }

    private fun route(alert: AlertDecider.Alert?) {
        alert ?: return
        if (alert.tag in posted) return
        if (!alertsEnabled() || !notificationsAllowed()) return
        poster.post(alert)
        posted += alert.tag
    }
}
