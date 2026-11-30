package com.phishguard.aegis.data

import com.phishguard.aegis.data.api.AnalyzeResponse
import com.phishguard.aegis.data.api.Phase2ScanResponse
import com.phishguard.aegis.data.local.ScanHistoryDao
import com.phishguard.aegis.data.local.ScanHistoryEntity
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.Json
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * API contract tests against a real HTTP server (MockWebServer) using the
 * actual Retrofit stack — validates multipart form encoding, JSON request
 * bodies and DTO mapping against backend-shaped payloads.
 */
class ScanRepositoryTest {

    private lateinit var server: MockWebServer
    private lateinit var dao: FakeDao
    private lateinit var repo: ScanRepository

    private class FakeDao : ScanHistoryDao {
        val inserted = mutableListOf<ScanHistoryEntity>()
        override suspend fun insert(entry: ScanHistoryEntity): Long {
            inserted += entry
            return inserted.size.toLong()
        }
        override fun observeRecent(limit: Int): Flow<List<ScanHistoryEntity>> =
            flowOf(inserted.takeLast(limit))
        override suspend fun byId(id: Long) = inserted.firstOrNull { it.id == id }
        override suspend fun delete(id: Long) { inserted.removeAll { it.id == id } }
        override suspend fun clear() { inserted.clear() }
    }

    @Before fun setUp() {
        server = MockWebServer()
        server.start()
        dao = FakeDao()
        repo = ScanRepository({ server.url("/").toString().trimEnd('/') }, dao)
    }

    @After fun tearDown() = server.shutdown()

    @Test
    fun `scan posts multipart url field and maps response`() = runTest {
        server.enqueue(MockResponse().setBody(SCAN_JSON).setResponseCode(200))
        val result = repo.scan("https://example.com")
        assertTrue(result is ApiResult.Success)
        val res = (result as ApiResult.Success).data
        assertEquals("safe", res.ensembleRiskLevel)
        assertEquals(12.5, res.ensembleScorePercent!!, 0.001)

        val recorded = server.takeRequest()
        assertEquals("POST", recorded.method)
        assertTrue(recorded.path!!.startsWith("/api/scan/"))
        assertTrue(recorded.getHeader("Content-Type")!!.startsWith("multipart/form-data"))
        val body = recorded.body.readUtf8()
        assertTrue(body.contains("""name="url""""))
        assertTrue(body.contains("https://example.com"))

        // History persisted with serialized payload.
        assertEquals(1, dao.inserted.size)
        assertEquals("scan", dao.inserted[0].scanType)
        assertEquals("safe", dao.inserted[0].riskLevel)
    }

    @Test
    fun `deep scan posts json and maps phase2 response`() = runTest {
        server.enqueue(MockResponse().setBody(PHASE2_JSON).setResponseCode(200))
        val result = repo.deepScan("https://evil.example")
        assertTrue(result is ApiResult.Success)
        val res = (result as ApiResult.Success).data
        assertEquals("camp-abc123", res.campaignDna?.campaignId)
        assertEquals("critical", res.behaviourChange?.diff?.severity)
        assertEquals("high", res.predictiveIntelligence?.prediction?.riskLevel)
        assertTrue(res.predictiveIntelligence?.prediction?.notConfirmedThreatIntelligence == true)
        assertEquals("fr-1", res.forensics?.reportId)

        val recorded = server.takeRequest()
        assertEquals("POST", recorded.method)
        assertTrue(recorded.path!!.startsWith("/api/phase2/scan/"))
        assertTrue(recorded.getHeader("Content-Type")!!.startsWith("application/json"))
        assertTrue(recorded.body.readUtf8().contains(""""url":"https://evil.example""""))
    }

    @Test
    fun `http error maps to friendly message`() = runTest {
        server.enqueue(MockResponse().setResponseCode(503).setBody("""{"detail":"down"}"""))
        val result = repo.scan("https://example.com")
        assertTrue(result is ApiResult.Error)
        val err = (result as ApiResult.Error)
        assertEquals(ApiErrorKind.HTTP, err.kind)
        assertTrue(err.message.contains("503"))
    }

    @Test
    fun `network failure maps to network error`() = runTest {
        server.shutdown() // nothing listening now
        val result = repo.health()
        assertTrue(result is ApiResult.Error)
        assertEquals(ApiErrorKind.NETWORK, (result as ApiResult.Error).kind)
    }

    @Test
    fun `invalid json maps to error not crash`() = runTest {
        server.enqueue(MockResponse().setBody("not json").setResponseCode(200))
        val result = repo.scan("https://example.com")
        assertTrue(result is ApiResult.Error)
    }

    @Test
    fun `health endpoint maps status`() = runTest {
        server.enqueue(MockResponse().setBody("""{"status":"ok","service":"PhishGuard"}""").setResponseCode(200))
        val result = repo.health()
        assertTrue(result is ApiResult.Success)
        assertEquals("ok", (result as ApiResult.Success).data.status)
    }

    companion object {
        private const val SCAN_JSON = """
        {
          "ensemble_risk_level": "safe",
          "ensemble_score_percent": 12.5,
          "xai_summary": "No significant indicators.",
          "reasons": [],
          "analysis_status": "complete",
          "individual_scores_percent": {"url_ml": 10.0},
          "engine_status": {"url_ml": {"status": "available", "applicable": true}},
          "xai": {
            "summary": "ok",
            "risk_factors": [{"title": "t", "description": "d", "severity": "low"}],
            "safety_factors": [],
            "engine_signals": [{"engine": "URL ML", "score": 10.0, "risk_level": "safe", "source": "url_ml", "score_type": "engine_signal"}]
          },
          "redirect_analysis": {"original_url": "https://example.com", "final_url": "https://example.com", "num_redirects": 0, "resolution_state": "completed", "suspicious_redirects": false, "redirect_chain": []}
        }
        """

        private const val PHASE2_JSON = """
        {
          "url": "https://evil.example",
          "campaign_dna": {"campaign_id": "camp-abc123", "match_count": 2, "matches": [{"domain": "other.evil", "classification": "possible", "score": 0.6}]},
          "behaviour_change": {"is_first_observation": false, "history_depth": 3, "diff": {"changed": true, "severity": "critical", "changes": [{"type": "new_credential_form", "detail": "new form", "severity": "critical"}]}},
          "predictive_intelligence": {"prediction": {"is_prediction": true, "not_confirmed_threat_intelligence": true, "risk_level": "high", "score": 0.7, "confidence": "moderate", "factors": [{"signal": "very_new_domain", "weight": 0.22, "detail": "new"}]}, "confirmed_intelligence": {"threat_intel_hits": 0}},
          "forensics": {"report_id": "fr-1", "overall_assessment": "critical", "narrative": "n", "risk_factors": [{"signal": "x", "severity": "high", "detail": "d", "source": "s"}]},
          "engine_evidence": {"errors": []}
        }
        """
    }
}
