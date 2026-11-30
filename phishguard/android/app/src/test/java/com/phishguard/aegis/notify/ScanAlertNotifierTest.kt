package com.phishguard.aegis.notify

import com.phishguard.aegis.data.api.AnalyzeResponse
import com.phishguard.aegis.data.api.Phase2ScanResponse
import com.phishguard.aegis.data.api.PredictiveIntelligence
import com.phishguard.aegis.data.api.Prediction
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class ScanAlertNotifierTest {

    private class FakePoster(var allowed: Boolean = true) : AlertPoster {
        val posted = mutableListOf<AlertDecider.Alert>()
        override fun areNotificationsEnabled() = allowed
        override fun post(alert: AlertDecider.Alert) { posted += alert }
    }

    private fun notifier(
        poster: FakePoster,
        enabled: () -> Boolean = { true },
        allowed: () -> Boolean = { poster.allowed },
    ) = ScanAlertNotifier(poster, alertsEnabled = enabled, notificationsAllowed = allowed)

    @Test
    fun `phishing result posts one alert`() {
        val poster = FakePoster()
        notifier(poster).onScanResult(
            "https://evil.example", AnalyzeResponse(ensembleRiskLevel = "phishing"), 1,
        )
        assertEquals(1, poster.posted.size)
        assertEquals("PHISHING SITE DETECTED", poster.posted[0].title)
    }

    @Test
    fun `suspicious result posts one alert`() {
        val poster = FakePoster()
        notifier(poster).onScanResult(
            "https://s.example", AnalyzeResponse(ensembleRiskLevel = "suspicious"), 2,
        )
        assertEquals(1, poster.posted.size)
    }

    @Test
    fun `safe result posts nothing`() {
        val poster = FakePoster()
        notifier(poster).onScanResult(
            "https://ok.example", AnalyzeResponse(ensembleRiskLevel = "safe"), 3,
        )
        assertTrue(poster.posted.isEmpty())
    }

    @Test
    fun `duplicate scan result is suppressed`() {
        val poster = FakePoster()
        val n = notifier(poster)
        val res = AnalyzeResponse(ensembleRiskLevel = "phishing")
        n.onScanResult("https://evil.example", res, 9)
        n.onScanResult("https://evil.example", res, 9) // same history id
        n.onScanResult("https://evil.example", res, 9)
        assertEquals(1, poster.posted.size)
    }

    @Test
    fun `different scans each alert once`() {
        val poster = FakePoster()
        val n = notifier(poster)
        n.onScanResult("https://a.example", AnalyzeResponse(ensembleRiskLevel = "phishing"), 1)
        n.onScanResult("https://b.example", AnalyzeResponse(ensembleRiskLevel = "phishing"), 2)
        assertEquals(2, poster.posted.size)
    }

    @Test
    fun `alerts disabled posts nothing and does not mark dedup`() {
        val poster = FakePoster()
        var enabled = false
        val n = notifier(poster, enabled = { enabled })
        val res = AnalyzeResponse(ensembleRiskLevel = "phishing")
        n.onScanResult("https://evil.example", res, 5)
        assertTrue(poster.posted.isEmpty())
        enabled = true
        n.onScanResult("https://evil.example", res, 5)
        assertEquals(1, poster.posted.size)
    }

    @Test
    fun `os permission denied posts nothing`() {
        val poster = FakePoster(allowed = false)
        notifier(poster).onScanResult(
            "https://evil.example", AnalyzeResponse(ensembleRiskLevel = "phishing"), 6,
        )
        assertTrue(poster.posted.isEmpty())
    }

    @Test
    fun `deep scan alert flows through notifier`() {
        val poster = FakePoster()
        notifier(poster).onDeepResult(
            "https://deep.example",
            Phase2ScanResponse(
                predictiveIntelligence = PredictiveIntelligence(prediction = Prediction(riskLevel = "high")),
            ),
            8,
        )
        assertEquals(1, poster.posted.size)
        assertTrue(poster.posted[0].text.contains("not confirmed threat intelligence"))
    }

    @Test
    fun `missing history id still alerts with url-hash dedup`() {
        val poster = FakePoster()
        val n = notifier(poster)
        val res = AnalyzeResponse(ensembleRiskLevel = "phishing")
        n.onScanResult("https://noid.example", res, null)
        n.onScanResult("https://noid.example", res, null)
        assertEquals(1, poster.posted.size)
        assertEquals(null, poster.posted[0].historyId)
    }
}
