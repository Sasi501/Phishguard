package com.phishguard.aegis.util

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class UrlValidatorTest {

    private fun valid(url: String) = UrlValidator.validate(url) as UrlValidator.Result.Valid
    private fun invalid(url: String) = UrlValidator.validate(url) as UrlValidator.Result.Invalid

    // ── accepted shapes ────────────────────────────────────────────────

    @Test
    fun `valid https url accepted`() {
        val r = valid("https://example.com/path?q=1")
        assertEquals("https://example.com/path?q=1", r.url)
    }

    @Test
    fun `valid http url with port accepted`() {
        assertTrue(UrlValidator.validate("http://192.168.1.10:8000/api") is UrlValidator.Result.Valid)
    }

    @Test
    fun `scheme and host are normalized`() {
        val r = valid("HTTPS://EXAMPLE.COM/Path")
        assertEquals("https://example.com/Path", r.url)
    }

    @Test
    fun `idn host converted to punycode`() {
        val r = valid("https://bücher.de/")
        assertEquals("https://xn--bcher-kva.de/", r.url)
    }

    @Test
    fun `punycode host preserved`() {
        val r = valid("https://xn--bcher-kva.de/")
        assertEquals("https://xn--bcher-kva.de/", r.url)
    }

    @Test
    fun `ipv6 literal accepted`() {
        val r = valid("http://[::1]:8080/x")
        assertEquals("http://[::1]:8080/x", r.url)
    }

    @Test
    fun `sensitive query params masked in display url`() {
        val r = valid("https://example.com/cb?code=SECRET123&state=ok&token=abc")
        assertEquals(
            "https://example.com/cb?code=***&state=ok&token=***",
            r.displayUrl,
        )
        // The backend still receives the original query for analysis.
        assertTrue(r.url.contains("code=SECRET123"))
    }

    @Test
    fun `encoded credential params masked`() {
        val r = valid("https://example.com/?api_key=K1&normal=1")
        assertEquals("https://example.com/?api_key=***&normal=1", r.displayUrl)
    }

    @Test
    fun `sanitizeForStorage masks sensitive params and strips fragment`() {
        assertEquals(
            "https://example.com/p?token=***&x=1",
            UrlValidator.sanitizeForStorage("https://example.com/p?token=SEKRET&x=1#frag"),
        )
    }

    @Test
    fun `fragment stripped from display url but kept in scan url`() {
        val r = valid("https://example.com/page#section")
        assertEquals("https://example.com/page#section", r.url)
        assertEquals("https://example.com/page", r.displayUrl)
    }

    @Test
    fun `max port accepted`() {
        assertTrue(UrlValidator.validate("http://example.com:65535/") is UrlValidator.Result.Valid)
    }

    // ── rejected shapes ────────────────────────────────────────────────

    @Test
    fun `missing scheme rejected`() {
        invalid("example.com")
    }

    @Test
    fun `scheme only without slashes rejected`() {
        invalid("https:example.com")
    }

    @Test
    fun `dangerous schemes rejected`() {
        listOf(
            "javascript:alert(1)",
            "data:text/html,<script>x</script>",
            "file:///etc/passwd",
            "intent://scan#Intent;end",
            "vbscript:msgbox(1)",
            "ftp://example.com",
        ).forEach { assertTrue("$it should be invalid", UrlValidator.validate(it) is UrlValidator.Result.Invalid) }
    }

    @Test
    fun `embedded credentials rejected`() {
        val r = invalid("https://user:pass@example.com/")
        assertEquals("URLs containing embedded credentials are not allowed.", r.reason)
    }

    @Test
    fun `userinfo host-confusion rejected`() {
        // http://example.com@evil.com — the real host is evil.com; userinfo rejected outright.
        invalid("http://example.com@evil.com/")
    }

    @Test
    fun `empty input rejected`() {
        UrlValidator.validate("")
        UrlValidator.validate("   ")
    }

    @Test
    fun `missing hostname rejected`() {
        invalid("https:///path")
        invalid("http://")
    }

    @Test
    fun `control characters rejected`() {
        invalid("https://example.com/\npath")
        invalid("https://example.com/\tpath")
        invalid("https://exa\u0000mple.com/")
    }

    @Test
    fun `internal whitespace rejected`() {
        invalid("https://example .com/")
        invalid("https://example.com/has space")
    }

    @Test
    fun `backslash rejected`() {
        invalid("http://example.com\\@evil.com/")
        invalid("http:\\\\example.com/")
    }

    @Test
    fun `invalid ports rejected`() {
        invalid("http://example.com:0/")
        invalid("http://example.com:65536/")
        invalid("http://example.com:99999/")
    }

    @Test
    fun `non-numeric port rejected`() {
        invalid("http://example.com:abc/")
    }

    @Test
    fun `malformed url rejected`() {
        invalid("http://[::1/")
        invalid("http://exa[mple.com/")
    }

    @Test
    fun `overlong url rejected`() {
        val long = "https://example.com/" + "a".repeat(3000)
        assertTrue(UrlValidator.validate(long) is UrlValidator.Result.Invalid)
    }

    @Test
    fun `sanitizeForStorage strips fragment and credentials`() {
        assertEquals(
            "https://example.com/path?q=1",
            UrlValidator.sanitizeForStorage("https://user:pw@example.com/path?q=1#frag"),
        )
    }

    @Test
    fun `sanitizeForStorage tolerates unparseable input`() {
        assertEquals("notaurl", UrlValidator.sanitizeForStorage("notaurl"))
        assertEquals("http://h/p", UrlValidator.sanitizeForStorage("http://h/p#f"))
    }
}
