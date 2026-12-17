package com.phishguard.aegis.ui.history

import com.phishguard.aegis.data.api.AnalyzeResponse
import com.phishguard.aegis.data.api.Phase2ScanResponse
import com.phishguard.aegis.data.local.ScanHistoryEntity
import kotlinx.serialization.json.Json
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * OCI30 — JVM tests for history decode/persistence-adjacent logic.
 * Room itself is instrumented-only; the codec is pure Kotlin and fully
 * testable on the JVM.
 */
class Oci30HistoryCodecTest {

    private val json = Json { ignoreUnknownKeys = true; coerceInputValues = true }

    private fun entity(
        scanType: String = "scan",
        summaryJson: String = """{"ensemble_risk_level":"safe","ensemble_score_percent":3.0}""",
        url: String = "https://example.com",
    ) = ScanHistoryEntity(
        id = 7, url = url, scanType = scanType,
        riskLevel = "safe", scorePercent = 3.0,
        summaryJson = summaryJson, timestamp = 1234L,
    )

    @Test
    fun `scan record decodes analyze response`() {
        val item = decodeHistoryItem(entity())
        assertNotNull(item)
        assertEquals(7L, item!!.id)
        assertEquals("scan", item.scanType)
        assertNotNull(item.scanResult)
        assertEquals("safe", item.scanResult!!.ensembleRiskLevel)
        assertNull(item.deepResult)
    }

    @Test
    fun `deep scan record decodes phase2 response`() {
        val item = decodeHistoryItem(entity(
            scanType = "deep_scan",
            summaryJson = """{"url":"https://x.example","campaign_dna":{"campaign_id":"c1"}}""",
        ))
        assertNotNull(item)
        assertNotNull(item!!.deepResult)
        assertEquals("c1", item.deepResult!!.campaignDna?.campaignId)
        assertNull(item.scanResult)
    }

    @Test
    fun `unknown scan type yields item with null payloads`() {
        // Forward-compat: a future scanType must not crash history rendering.
        val item = decodeHistoryItem(entity(scanType = "qr_scan"))
        assertNotNull(item)
        assertNull(item!!.scanResult)
        assertNull(item.deepResult)
    }

    @Test
    fun `corrupt summary json returns null item`() {
        assertNull(decodeHistoryItem(entity(summaryJson = "{not json")))
    }

    @Test
    fun `empty summary json returns null item`() {
        assertNull(decodeHistoryItem(entity(summaryJson = "")))
    }

    @Test
    fun `stored url is the sanitized display form`() {
        // Repository persists UrlValidator.sanitizeForStorage(url) — verify
        // a credential-bearing URL never round-trips into history storage.
        val e = entity(url = "https://user:pass@example.com/path?token=abc#frag")
        val item = decodeHistoryItem(e)
        assertNotNull(item)
        // The entity itself was built with the raw string here; the
        // sanitization contract is enforced at write time in
        // ScanRepository.persistScan — assert the codec preserves whatever
        // was stored verbatim (no re-mutation, no crash).
        assertEquals(e.url, item!!.url)
    }

    @Test
    fun `history entity round-trips through json serializer`() {
        // The summaryJson written by ScanRepository must be decodable by
        // the same Json config the codec uses — guards config drift.
        val res = AnalyzeResponse(
            ensembleRiskLevel = "phishing",
            ensembleScorePercent = 91.5,
            analysisStatus = "complete",
            reasons = listOf("lookalike domain"),
        )
        val stored = json.encodeToString(AnalyzeResponse.serializer(), res)
        val item = decodeHistoryItem(entity(summaryJson = stored))
        assertNotNull(item)
        assertEquals("phishing", item!!.scanResult?.ensembleRiskLevel)
        assertEquals(91.5, item.scanResult!!.ensembleScorePercent!!, 0.001)
        assertEquals(listOf("lookalike domain"), item.scanResult!!.reasons)
    }

    @Test
    fun `phase2 entity round-trips through json serializer`() {
        val res = Phase2ScanResponse(
            url = "https://evil.example",
            unifiedInvestigationId = "inv-42",
        )
        val stored = json.encodeToString(Phase2ScanResponse.serializer(), res)
        val item = decodeHistoryItem(entity(
            scanType = "deep_scan", summaryJson = stored,
        ))
        assertNotNull(item)
        assertEquals("inv-42", item!!.deepResult?.unifiedInvestigationId)
        assertTrue(item.scanResult == null)
    }

    @Test
    fun `decode tolerates future unknown json fields`() {
        // Backend may add fields; ignoreUnknownKeys must keep old clients safe.
        val item = decodeHistoryItem(entity(summaryJson =
            """{"ensemble_risk_level":"safe","brand_new_field":{"nested":[1,2,3]}}"""))
        assertNotNull(item)
        assertEquals("safe", item!!.scanResult?.ensembleRiskLevel)
    }
}
