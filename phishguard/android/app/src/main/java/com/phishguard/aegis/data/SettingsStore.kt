package com.phishguard.aegis.data

import android.content.Context
import android.content.SharedPreferences

/**
 * Lightweight settings store (SharedPreferences).
 *
 * Holds only non-sensitive configuration: backend base URL, UI prefs and an
 * optional analyst token (used solely as a Bearer credential for the
 * investigation/SOC APIs — never stored in scan history or sent elsewhere).
 */
class SettingsStore(context: Context) {

    private val prefs: SharedPreferences =
        context.getSharedPreferences("phishguard_settings", Context.MODE_PRIVATE)

    companion object {
        /** Android emulator alias for the host machine's loopback. */
        const val DEFAULT_BASE_URL = "http://10.0.2.2:8000"
        private const val KEY_BASE_URL = "backend_base_url"
        private const val KEY_ALERTS = "alerts_enabled"
        private const val KEY_ANALYST_TOKEN = "analyst_token"
    }

    fun baseUrl(): String =
        prefs.getString(KEY_BASE_URL, DEFAULT_BASE_URL)?.trim()?.ifBlank { DEFAULT_BASE_URL }
            ?: DEFAULT_BASE_URL

    fun setBaseUrl(url: String) {
        prefs.edit().putString(KEY_BASE_URL, url.trim().trimEnd('/')).apply()
    }

    /** User preference for phishing/suspicious alerts (default on). */
    fun notificationsEnabled(): Boolean = prefs.getBoolean(KEY_ALERTS, true)

    fun setNotificationsEnabled(enabled: Boolean) {
        prefs.edit().putBoolean(KEY_ALERTS, enabled).apply()
    }

    /** Optional analyst Bearer token for investigation/SOC endpoints (M34). */
    fun analystToken(): String? =
        prefs.getString(KEY_ANALYST_TOKEN, null)?.trim()?.ifBlank { null }

    fun setAnalystToken(token: String?) {
        prefs.edit().apply {
            if (token.isNullOrBlank()) remove(KEY_ANALYST_TOKEN)
            else putString(KEY_ANALYST_TOKEN, token.trim())
        }.apply()
    }
}
