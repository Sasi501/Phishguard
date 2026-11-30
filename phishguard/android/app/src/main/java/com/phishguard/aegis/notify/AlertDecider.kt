package com.phishguard.aegis.notify

import com.phishguard.aegis.data.api.AnalyzeResponse
import com.phishguard.aegis.data.api.Phase2ScanResponse
import com.phishguard.aegis.util.UrlValidator

/**
 * Pure decision + content logic for phishing alerts — no Android types, fully
 * unit-testable.
 *
 * Rules:
 * - Regular scans alert on the authoritative ensemble verdict only:
 *   `ensemble_risk_level` phishing → PHISHING, suspicious → SUSPICIOUS.
 *   safe / null / inconclusive → no alert.
 * - Deep scans alert on strong heuristic signals (predictive risk or forensic
 *   assessment) and always label the content as heuristic — never "confirmed".
 * - Notification text uses [UrlValidator.sanitizeForStorage] output: no
 *   userinfo, no fragment, sensitive query params masked.
 */
object AlertDecider {

    enum class Severity { PHISHING, SUSPICIOUS }

    data class Alert(
        /** Stable dedup/posting tag — history id when available, else URL hash. */
        val tag: String,
        val title: String,
        val text: String,
        val severity: Severity,
        /** Room history id for tap-through navigation; null when not persisted. */
        val historyId: Long?,
    )

    private const val MAX_TEXT = 160

    fun forScan(url: String, res: AnalyzeResponse, historyId: Long?): Alert? {
        val severity = when (res.ensembleRiskLevel?.lowercase()) {
            "phishing" -> Severity.PHISHING
            "suspicious" -> Severity.SUSPICIOUS
            else -> return null
        }
        val safeUrl = UrlValidator.sanitizeForStorage(url).take(MAX_TEXT)
        val detail = (res.xaiSummary?.takeIf { it.isNotBlank() }
            ?: res.reasons.firstOrNull())?.take(100)
        val title = if (severity == Severity.PHISHING) "PHISHING SITE DETECTED" else "SUSPICIOUS SITE DETECTED"
        val text = buildString {
            append(safeUrl)
            detail?.let { append(" — ").append(it) }
        }.take(MAX_TEXT)
        return Alert(
            tag = "scan:${historyId ?: safeUrl.hashCode()}",
            title = title,
            text = text,
            severity = severity,
            historyId = historyId,
        )
    }

    fun forDeepScan(url: String, res: Phase2ScanResponse, historyId: Long?): Alert? {
        val pred = res.predictiveIntelligence?.prediction?.riskLevel?.lowercase()
        val forensic = res.forensics?.overallAssessment?.lowercase()
        val level = pred ?: forensic
        val severity = when {
            level in setOf("phishing", "critical") -> Severity.PHISHING
            level in setOf("suspicious", "high", "medium") -> Severity.SUSPICIOUS
            else -> return null
        }
        val safeUrl = UrlValidator.sanitizeForStorage(url).take(MAX_TEXT)
        val title = if (severity == Severity.PHISHING)
            "DEEP SCAN — PHISHING INDICATORS" else "DEEP SCAN — SUSPICIOUS INDICATORS"
        val text = ("$safeUrl — heuristic risk: ${level ?: "unknown"}. " +
            "Prediction only, not confirmed threat intelligence.").take(MAX_TEXT)
        return Alert(
            tag = "deep:${historyId ?: safeUrl.hashCode()}",
            title = title,
            text = text,
            severity = severity,
            historyId = historyId,
        )
    }
}
