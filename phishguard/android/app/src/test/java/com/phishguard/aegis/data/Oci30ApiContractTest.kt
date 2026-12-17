package com.phishguard.aegis.data

import com.phishguard.aegis.data.local.ScanHistoryDao
import com.phishguard.aegis.data.local.ScanHistoryEntity
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.runBlocking
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

/**
 * OCI30 — device-independent API contract tests.
 *
 * Drives the REAL Retrofit/OkHttp stack against MockWebServer to verify
 * response parsing across the full verdict/status matrix, malformed-body
 * handling, HTTP error mapping (incl. 429/401), and analyst-token auth
 * header behaviour — without a device or emulator.
 */
class Oci30ApiContractTest {

    private lateinit var server: MockWebServer
    private lateinit var dao: FakeDao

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

    private fun repo(token: String? = null) = ScanRepository(
        { server.url("/").toString().trimEnd('/') },
        dao,
        analystTokenProvider = { token },
    )

    @Before fun setUp() {
        server = MockWebServer()
        server.start()
        dao = FakeDao()
    }

    @After fun tearDown() = server.shutdown()

    // ── Task 5: verdict/status parsing matrix ─────────────────────────────

    @Test
    fun `safe verdict parses with score and reasons`() = runBlocking {
        server.enqueue(MockResponse().setResponseCode(200).setBody(
            """{"ensemble_risk_level":"safe","ensemble_score_percent":4.2,""" +
            """"analysis_status":"complete","reasons":["clean"],""" +
            """"xai_summary":"ok","fusion_method":"weighted"}"""))
        val r = repo().scan("https://example.com")
        assertTrue(r is ApiResult.Success)
        val d = (r as ApiResult.Success).data
        assertEquals("safe", d.ensembleRiskLevel)
        assertEquals(4.2, d.ensembleScorePercent!!, 0.001)
        assertEquals("complete", d.analysisStatus)
    }

    @Test
    fun `suspicious verdict parses`() = runBlocking {
        server.enqueue(MockResponse().setResponseCode(200).setBody(
            """{"ensemble_risk_level":"suspicious","ensemble_score_percent":61.0,""" +
            """"analysis_status":"complete"}"""))
        val d = (repo().scan("https://a.example") as ApiResult.Success).data
        assertEquals("suspicious", d.ensembleRiskLevel)
        assertEquals(61.0, d.ensembleScorePercent!!, 0.001)
    }

    @Test
    fun `phishing verdict parses with engine signals`() = runBlocking {
        server.enqueue(MockResponse().setResponseCode(200).setBody(
            """{"ensemble_risk_level":"phishing","ensemble_score_percent":97.5,""" +
            """"analysis_status":"complete","engine_status":{"url_ml":{"status":"ok"}},""" +
            """"xai":{"engine_signals":[{"engine":"url_ml","score":0.9}]}}"""))
        val d = (repo().scan("https://evil.example") as ApiResult.Success).data
        assertEquals("phishing", d.ensembleRiskLevel)
        assertEquals(97.5, d.ensembleScorePercent!!, 0.001)
        assertEquals("url_ml", d.xai?.engine_signals?.first()?.engine)
        assertEquals("ok", d.engineStatus["url_ml"]?.status)
    }

    @Test
    fun `partial analysis status passes through honestly`() = runBlocking {
        // Backend emits analysis_status=partial when evidence is incomplete
        // (e.g. domain engine unavailable). The DTO must surface it verbatim —
        // the UI degrades the recommendation on partial|failed.
        server.enqueue(MockResponse().setResponseCode(200).setBody(
            """{"ensemble_risk_level":"suspicious","ensemble_score_percent":55.0,""" +
            """"analysis_status":"partial","engine_status":{"domain":{"status":"unavailable"}}}"""))
        val d = (repo().scan("https://b.example") as ApiResult.Success).data
        assertEquals("partial", d.analysisStatus)
        assertEquals("unavailable", d.engineStatus["domain"]?.status)
    }

    @Test
    fun `failed analysis status with null score parses`() = runBlocking {
        server.enqueue(MockResponse().setResponseCode(200).setBody(
            """{"ensemble_risk_level":null,"ensemble_score_percent":null,""" +
            """"analysis_status":"failed","engine_status":{}}"""))
        val d = (repo().scan("https://c.example") as ApiResult.Success).data
        assertEquals("failed", d.analysisStatus)
        assertNull(d.ensembleScorePercent)
        assertNull(d.ensembleRiskLevel)
    }

    @Test
    fun `unknown future risk level does not crash parser`() = runBlocking {
        // Forward-compat: a backend adding a new verdict string must not
        // break the client — the DTO carries it verbatim.
        server.enqueue(MockResponse().setResponseCode(200).setBody(
            """{"ensemble_risk_level":"critical_new","ensemble_score_percent":88.0,""" +
            """"analysis_status":"complete"}"""))
        val d = (repo().scan("https://d.example") as ApiResult.Success).data
        assertEquals("critical_new", d.ensembleRiskLevel)
    }

    @Test
    fun `empty json object parses as inconclusive not crash`() = runBlocking {
        server.enqueue(MockResponse().setResponseCode(200).setBody("{}"))
        val d = (repo().scan("https://e.example") as ApiResult.Success).data
        assertNull(d.ensembleRiskLevel)
        assertNull(d.analysisStatus)
    }

    // ── Task 5: malformed bodies ──────────────────────────────────────────

    @Test
    fun `json array body maps to error`() = runBlocking {
        server.enqueue(MockResponse().setResponseCode(200).setBody("[]"))
        val r = repo().scan("https://f.example")
        assertTrue(r is ApiResult.Error)
    }

    @Test
    fun `json string body maps to error`() = runBlocking {
        server.enqueue(MockResponse().setResponseCode(200).setBody("\"just a string\""))
        val r = repo().scan("https://g.example")
        assertTrue(r is ApiResult.Error)
    }

    @Test
    fun `truncated json maps to error`() = runBlocking {
        server.enqueue(MockResponse().setResponseCode(200)
            .setBody("""{"ensemble_risk_level":"phishing","ensemble_score_per"""))
        val r = repo().scan("https://h.example")
        assertTrue(r is ApiResult.Error)
    }

    @Test
    fun `wrong-typed score field maps to error not crash`() = runBlocking {
        server.enqueue(MockResponse().setResponseCode(200).setBody(
            """{"ensemble_score_percent":"high","ensemble_risk_level":"phishing"}"""))
        val r = repo().scan("https://i.example")
        assertTrue(r is ApiResult.Error)
    }

    @Test
    fun `empty body maps to error`() = runBlocking {
        server.enqueue(MockResponse().setResponseCode(200).setBody(""))
        val r = repo().scan("https://j.example")
        assertTrue(r is ApiResult.Error)
    }

    @Test
    fun `deep scan malformed phase2 body maps to error`() = runBlocking {
        server.enqueue(MockResponse().setResponseCode(200).setBody("{broken"))
        val r = repo().deepScan("https://k.example")
        assertTrue(r is ApiResult.Error)
    }

    // ── Task 8: HTTP error matrix ─────────────────────────────────────────

    @Test
    fun `http 429 maps to http error with status in message`() = runBlocking {
        server.enqueue(MockResponse().setResponseCode(429).setBody("""{"detail":"slow down"}"""))
        val r = repo().scan("https://l.example")
        assertTrue(r is ApiResult.Error)
        val e = r as ApiResult.Error
        assertEquals(ApiErrorKind.HTTP, e.kind)
        assertTrue(e.message.contains("429"))
    }

    @Test
    fun `http 401 maps to http error`() = runBlocking {
        server.enqueue(MockResponse().setResponseCode(401).setBody("""{"detail":"unauthorized"}"""))
        val r = repo().investigationHistory()
        assertTrue(r is ApiResult.Error)
        assertEquals(ApiErrorKind.HTTP, (r as ApiResult.Error).kind)
    }

    @Test
    fun `http 500 maps to http error`() = runBlocking {
        server.enqueue(MockResponse().setResponseCode(500).setBody("""{"detail":"boom"}"""))
        val r = repo().health()
        assertTrue(r is ApiResult.Error)
        assertEquals(ApiErrorKind.HTTP, (r as ApiResult.Error).kind)
    }

    @Test
    fun `rate-limit response does not persist history`() = runBlocking {
        server.enqueue(MockResponse().setResponseCode(429).setBody("{}"))
        repo().scan("https://m.example")
        assertTrue(dao.inserted.isEmpty())
    }

    // ── Task 7: analyst token auth header ─────────────────────────────────

    @Test
    fun `investigation history sends bearer token when configured`() = runBlocking {
        server.enqueue(MockResponse().setResponseCode(200)
            .setBody("""{"count":0,"investigations":[]}"""))
        repo(token = "secret-analyst-token").investigationHistory()
        val req = server.takeRequest()
        assertEquals("Bearer secret-analyst-token", req.getHeader("Authorization"))
        assertTrue(req.path!!.startsWith("/api/investigations/"))
    }

    @Test
    fun `investigation history omits auth header when no token`() = runBlocking {
        server.enqueue(MockResponse().setResponseCode(200)
            .setBody("""{"count":0,"investigations":[]}"""))
        repo(token = null).investigationHistory()
        val req = server.takeRequest()
        assertNull(req.getHeader("Authorization"))
    }

    @Test
    fun `blank token is treated as absent`() = runBlocking {
        server.enqueue(MockResponse().setResponseCode(200)
            .setBody("""{"count":0,"investigations":[]}"""))
        // Defence in depth: even if a provider returns whitespace, the
        // repository must not emit a malformed "Bearer    " header.
        repo(token = "   ").investigationHistory()
        val req = server.takeRequest()
        assertNull(req.getHeader("Authorization"))
    }

    @Test
    fun `scan endpoint never sends analyst token`() = runBlocking {
        // Scan payloads must not leak the analyst credential to the public
        // scan path — auth is only attached to investigation endpoints.
        server.enqueue(MockResponse().setResponseCode(200).setBody("{}"))
        repo(token = "tok-123").scan("https://n.example")
        val req = server.takeRequest()
        assertNull(req.getHeader("Authorization"))
    }

    @Test
    fun `investigation submit parses duplicate flag`() = runBlocking {
        server.enqueue(MockResponse().setResponseCode(200).setBody(
            """{"investigation":{"investigation_id":"inv-9","kind":"url","status":"queued"},"duplicate":true}"""))
        val r = repo(token = "t").submitInvestigation(kind = "url", target = "https://o.example")
        assertTrue(r is ApiResult.Success)
        val d = (r as ApiResult.Success).data
        assertEquals(true, d.duplicate)
        assertEquals("inv-9", d.investigation?.investigationId)
        val req = server.takeRequest()
        assertEquals("Bearer t", req.getHeader("Authorization"))
    }

    @Test
    fun `phase2 request body shape matches backend contract`() = runBlocking {
        server.enqueue(MockResponse().setResponseCode(200).setBody("""{"url":"https://p.example"}"""))
        repo().deepScan("https://p.example")
        val req = server.takeRequest()
        val body = req.body.readUtf8()
        assertTrue(body.contains(""""url":"https://p.example""""))
        assertTrue(body.contains(""""record_investigation":true"""))
    }
}
