package com.phishguard.aegis.util

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class QrPayloadClassifierTest {

    @Test
    fun `https url payload becomes scan target`() {
        val r = QrPayloadClassifier.classify("https://example.com/verify?id=1")
        assertTrue(r is QrPayloadClassifier.Result.Url)
        val u = r as QrPayloadClassifier.Result.Url
        assertEquals("https://example.com/verify?id=1", u.target)
    }

    @Test
    fun `http url payload becomes scan target`() {
        val r = QrPayloadClassifier.classify("http://example.com")
        assertTrue(r is QrPayloadClassifier.Result.Url)
    }

    @Test
    fun `url with surrounding whitespace is trimmed`() {
        val r = QrPayloadClassifier.classify("  https://example.com/x  ")
        assertTrue(r is QrPayloadClassifier.Result.Url)
    }

    @Test
    fun `bare domain is promoted to https`() {
        val r = QrPayloadClassifier.classify("example.com/path")
        assertTrue(r is QrPayloadClassifier.Result.Url)
        assertEquals("https://example.com/path", (r as QrPayloadClassifier.Result.Url).target)
    }

    @Test
    fun `plain text payload is non-url`() {
        val r = QrPayloadClassifier.classify("Meeting at 3pm, bring docs")
        assertTrue(r is QrPayloadClassifier.Result.NonUrl)
        assertEquals("Meeting at 3pm, bring docs", (r as QrPayloadClassifier.Result.NonUrl).text)
    }

    @Test
    fun `single word payload stays non-url`() {
        // No dot → must not be promoted to a bogus https://hello URL.
        val r = QrPayloadClassifier.classify("hello")
        assertTrue(r is QrPayloadClassifier.Result.NonUrl)
    }

    @Test
    fun `javascript scheme is rejected`() {
        val r = QrPayloadClassifier.classify("javascript:alert(1)")
        assertTrue(r is QrPayloadClassifier.Result.Rejected)
    }

    @Test
    fun `file scheme is rejected`() {
        val r = QrPayloadClassifier.classify("file:///etc/passwd")
        assertTrue(r is QrPayloadClassifier.Result.Rejected)
    }

    @Test
    fun `tel and wifi payloads are rejected as schemes`() {
        assertTrue(QrPayloadClassifier.classify("tel:+1234567890") is QrPayloadClassifier.Result.Rejected)
        assertTrue(QrPayloadClassifier.classify("WIFI:T:WPA;S:net;P:pass;;") is QrPayloadClassifier.Result.Rejected)
    }

    @Test
    fun `malformed http url is rejected`() {
        val r = QrPayloadClassifier.classify("https://")
        assertTrue(r is QrPayloadClassifier.Result.Rejected)
    }

    @Test
    fun `credential-bearing url is rejected by validator`() {
        val r = QrPayloadClassifier.classify("https://user:pass@example.com/")
        assertTrue(r is QrPayloadClassifier.Result.Rejected)
    }

    @Test
    fun `empty payload is rejected`() {
        assertTrue(QrPayloadClassifier.classify("") is QrPayloadClassifier.Result.Rejected)
        assertTrue(QrPayloadClassifier.classify("   ") is QrPayloadClassifier.Result.Rejected)
        assertTrue(QrPayloadClassifier.classify(null) is QrPayloadClassifier.Result.Rejected)
    }

    @Test
    fun `oversized payload is rejected`() {
        val r = QrPayloadClassifier.classify("https://example.com/" + "a".repeat(3000))
        assertTrue(r is QrPayloadClassifier.Result.Rejected)
    }

    @Test
    fun `sensitive query params are masked in display but kept in target`() {
        val r = QrPayloadClassifier.classify("https://example.com/cb?token=SECRET123&id=5")
        val u = r as QrPayloadClassifier.Result.Url
        assertTrue(u.display.contains("token=***"))
        assertTrue(!u.display.contains("SECRET123"))
        assertTrue(u.target.contains("token=SECRET123"))
    }
}
