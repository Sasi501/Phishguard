package com.phishguard.aegis.data

import com.phishguard.aegis.data.api.AnalyzeResponse
import com.phishguard.aegis.data.api.Phase2ScanResponse
import com.phishguard.aegis.data.local.ScanHistoryDao
import com.phishguard.aegis.data.local.ScanHistoryEntity
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.runBlocking
import okhttp3.mockwebserver.SocketPolicy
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
    fun `scan posts multipart url field and maps response`() = runBlocking {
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
    fun `deep scan posts json and maps phase2 response`() = runBlocking {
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
    fun `http error maps to friendly message`() = runBlocking {
        server.enqueue(MockResponse().setResponseCode(503).setBody("""{"detail":"down"}"""))
        val result = repo.scan("https://example.com")
        assertTrue(result is ApiResult.Error)
        val err = (result as ApiResult.Error)
        assertEquals(ApiErrorKind.HTTP, err.kind)
        assertTrue(err.message.contains("503"))
    }

    @Test
    fun `network failure maps to network error`() = runBlocking {
        server.shutdown() // nothing listening now
        val result = repo.health()
        assertTrue(result is ApiResult.Error)
        assertEquals(ApiErrorKind.NETWORK, (result as ApiResult.Error).kind)
    }

    @Test
    fun `invalid json maps to error not crash`() = runBlocking {
        server.enqueue(MockResponse().setBody("not json").setResponseCode(200))
        val result = repo.scan("https://example.com")
        assertTrue(result is ApiResult.Error)
    }

    @Test
    fun `health endpoint maps status`() = runBlocking {
        server.enqueue(MockResponse().setBody("""{"status":"ok","service":"PhishGuard"}""").setResponseCode(200))
        val result = repo.health()
        assertTrue(result is ApiResult.Success)
        assertEquals("ok", (result as ApiResult.Success).data.status)
    }

    // ── M78: bounded-call reliability ─────────────────────────────────────
    // These tests run on the real clock (runBlocking) because withTimeout
    // must measure real elapsed time against a real HTTP server.

    /** Repo whose every call bound is 300 ms — fast enough for tests. */
    private fun fastRepo(): ScanRepository = ScanRepository(
        { server.url("/").toString().trimEnd('/') },
        dao,
        timeouts = CallTimeouts(
            healthMs = 300, scanMs = 300, deepScanMs = 300, investigationMs = 300,
        ),
    )

    @Test
    fun `scan returns timeout error when backend never responds`() = runBlocking {
        // Server accepts the connection but never writes a response — the
        // exact M76 hang shape. The coroutine-level bound must fire.
        server.enqueue(MockResponse().setSocketPolicy(SocketPolicy.NO_RESPONSE))
        val result = fastRepo().scan("https://example.com")
        assertTrue(result is ApiResult.Error)
        val err = result as ApiResult.Error
        assertEquals(ApiErrorKind.TIMEOUT, err.kind)
        assertTrue(err.message.contains("timed out", ignoreCase = true))
        // A timed-out scan must never persist a fabricated history record.
        assertTrue(dao.inserted.isEmpty())
    }

    @Test
    fun `deep scan returns timeout error when backend never responds`() = runBlocking {
        server.enqueue(MockResponse().setSocketPolicy(SocketPolicy.NO_RESPONSE))
        val result = fastRepo().deepScan("https://example.com")
        assertTrue(result is ApiResult.Error)
        assertEquals(ApiErrorKind.TIMEOUT, (result as ApiResult.Error).kind)
    }

    @Test
    fun `unreachable backend maps to network error quickly`() = runBlocking {
        // Nothing listens on port 1 — connection refused, not a hang.
        val deadRepo = ScanRepository({ "http://127.0.0.1:1" }, dao)
        val result = deadRepo.scan("https://example.com")
        assertTrue(result is ApiResult.Error)
        assertEquals(ApiErrorKind.NETWORK, (result as ApiResult.Error).kind)
    }

    @Test
    fun `cancellation propagates instead of being swallowed`() = runBlocking {
        server.enqueue(MockResponse().setSocketPolicy(SocketPolicy.NO_RESPONSE))
        val deferred = async { repo.scan("https://example.com") }
        kotlinx.coroutines.delay(150) // let the call reach the network layer
        deferred.cancel()
        val thrown = try {
            deferred.await()
            null
        } catch (ce: CancellationException) {
            ce
        }
        assertTrue("expected CancellationException, got success", thrown != null)
    }

    @Test
    fun `retry after timeout submits a fresh request`() = runBlocking {
        server.enqueue(MockResponse().setSocketPolicy(SocketPolicy.NO_RESPONSE))
        server.enqueue(MockResponse().setBody(SCAN_JSON).setResponseCode(200))
        val fast = fastRepo()
        val first = fast.scan("https://example.com")
        assertTrue(first is ApiResult.Error)
        // Second attempt must be a brand-new HTTP call, not a cached hang.
        val second = fast.scan("https://example.com")
        assertTrue(second is ApiResult.Success)
        assertEquals(2, server.requestCount)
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
