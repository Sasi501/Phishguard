package com.phishguard.aegis.notify

import com.phishguard.aegis.data.api.AnalyzeResponse
import com.phishguard.aegis.data.api.Forensics
import com.phishguard.aegis.data.api.Phase2ScanResponse
import com.phishguard.aegis.data.api.PredictiveIntelligence
import com.phishguard.aegis.data.api.Prediction
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class AlertDeciderTest {

    private fun scan(level: String?, url: String = "https://evil.example/x?token=SEKRET") =
        AnalyzeResponse(ensembleRiskLevel = level)

    @Test
    fun `phishing verdict produces phishing alert`() {
        val a = AlertDecider.forScan("https://evil.example", scan("phishing"), 42)
        assertNotNull(a)
        assertEquals(AlertDecider.Severity.PHISHING, a!!.severity)
        assertEquals("PHISHING SITE DETECTED", a.title)
        assertEquals(42L, a.historyId)
    }

    @Test
    fun `suspicious verdict produces suspicious alert`() {
        val a = AlertDecider.forScan("https://shady.example", scan("suspicious"), 7)
        assertNotNull(a)
        assertEquals(AlertDecider.Severity.SUSPICIOUS, a!!.severity)
        assertEquals("SUSPICIOUS SITE DETECTED", a.title)
    }

    @Test
    fun `safe and inconclusive verdicts produce no alert`() {
        assertNull(AlertDecider.forScan("https://ok.example", scan("safe"), 1))
        assertNull(AlertDecider.forScan("https://ok.example", scan(null), 1))
        assertNull(AlertDecider.forScan("https://ok.example", scan("unknown"), 1))
    }

    @Test
    fun `notification text never contains sensitive query params`() {
        val a = AlertDecider.forScan(
            "https://evil.example/cb?code=TOPSECRET&state=ok",
            scan("phishing"),
            1,
        )!!
        assertTrue(!a.text.contains("TOPSECRET"))
        assertTrue(a.text.contains("code=***"))
    }

    @Test
    fun `notification text strips fragment and credentials`() {
        // Urls reaching the notifier are already validated; defense in depth.
        val a = AlertDecider.forScan(
            "https://example.com/page#oauth_token=abc",
            scan("suspicious"),
            2,
        )!!
        assertTrue(!a.text.contains("oauth_token"))
        assertTrue(!a.text.contains('#'))
    }

    @Test
    fun `deep scan high predictive risk alerts as heuristic`() {
        val res = Phase2ScanResponse(
            predictiveIntelligence = PredictiveIntelligence(
                prediction = Prediction(riskLevel = "high"),
            ),
        )
        val a = AlertDecider.forDeepScan("https://deep.example", res, 9)
        assertNotNull(a)
        assertTrue(a!!.text.contains("not confirmed threat intelligence"))
        assertTrue(a.text.contains("https://deep.example"))
    }

    @Test
    fun `deep scan critical forensic assessment alerts`() {
        val res = Phase2ScanResponse(forensics = Forensics(overallAssessment = "critical"))
        assertEquals(
            AlertDecider.Severity.PHISHING,
            AlertDecider.forDeepScan("https://d.example", res, 3)!!.severity,
        )
    }

    @Test
    fun `deep scan low risk produces no alert`() {
        val res = Phase2ScanResponse(
            predictiveIntelligence = PredictiveIntelligence(prediction = Prediction(riskLevel = "low")),
        )
        assertNull(AlertDecider.forDeepScan("https://d.example", res, 3))
    }

    @Test
    fun `alert tag is stable per history record`() {
        val a1 = AlertDecider.forScan("https://e.example", scan("phishing"), 55)!!
        val a2 = AlertDecider.forScan("https://e.example", scan("phishing"), 55)!!
        assertEquals(a1.tag, a2.tag)
    }
}
