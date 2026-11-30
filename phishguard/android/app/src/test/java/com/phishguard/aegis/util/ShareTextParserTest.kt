package com.phishguard.aegis.util

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class ShareTextParserTest {

    @Test
    fun `extracts single url from surrounding text`() {
        val urls = ShareTextParser.extract("Check this out: https://evil.example/login?x=1 thanks")
        assertEquals(listOf("https://evil.example/login?x=1"), urls)
    }

    @Test
    fun `trims trailing sentence punctuation`() {
        val urls = ShareTextParser.extract("look at https://example.com/page.")
        assertEquals(listOf("https://example.com/page"), urls)
    }

    @Test
    fun `extracts multiple urls conservatively`() {
        val urls = ShareTextParser.extract("https://a.example https://b.example/x")
        assertEquals(2, urls.size)
    }

    @Test
    fun `dedupes identical urls`() {
        val urls = ShareTextParser.extract("https://a.example https://a.example")
        assertEquals(1, urls.size)
    }

    @Test
    fun `bare domain promoted to https`() {
        val urls = ShareTextParser.extract("example.com/login")
        assertEquals(listOf("https://example.com/login"), urls)
    }

    @Test
    fun `text without url returns empty`() {
        assertTrue(ShareTextParser.extract("just some words, no links") .isEmpty())
        assertTrue(ShareTextParser.extract(null).isEmpty())
        assertTrue(ShareTextParser.extract("").isEmpty())
        assertTrue(ShareTextParser.extract("   ").isEmpty())
    }

    @Test
    fun `non http schemes not extracted`() {
        assertTrue(ShareTextParser.extract("javascript:alert(1)").isEmpty())
        assertTrue(ShareTextParser.extract("ftp://example.com").isEmpty())
    }

    @Test
    fun `www links in prose are extracted`() {
        val urls = ShareTextParser.extract("visit www.example.com/path today")
        assertEquals(listOf("https://www.example.com/path"), urls)
    }

    @Test
    fun `candidate count bounded`() {
        val many = (1..50).joinToString(" ") { "https://site$it.example" }
        assertTrue(ShareTextParser.extract(many).size <= ShareTextParser.MAX_CANDIDATES)
    }

    // ── M21 / M17-F1: unbalanced trailing brackets are trimmed ──────────────

    @Test
    fun `trims unbalanced closing bracket from url`() {
        val urls = ShareTextParser.extract("(see https://a.com/x)")
        assertEquals(listOf("https://a.com/x"), urls)
    }

    @Test
    fun `trims unbalanced closing brackets and brace`() {
        assertEquals(listOf("https://a.com/x"),
            ShareTextParser.extract("[https://a.com/x]"))
        assertEquals(listOf("https://a.com/x"),
            ShareTextParser.extract("{https://a.com/x}"))
    }

    @Test
    fun `keeps balanced brackets inside url`() {
        val urls = ShareTextParser.extract("see https://a.com/f(x)")
        assertEquals(listOf("https://a.com/f(x)"), urls)
    }

    // ── M21 / M17-F2: www must not match inside hyphenated tokens ───────────

    @Test
    fun `www inside hyphenated token is not extracted`() {
        // The whole hyphenated domain may still be captured as a bare domain,
        // but never truncated to the bogus "www.evil-corp.example" substring.
        val urls = ShareTextParser.extract("x-www.evil-corp.example")
        assertEquals(listOf("https://x-www.evil-corp.example"), urls)
    }

    @Test
    fun `www after whitespace still extracted`() {
        val urls = ShareTextParser.extract("go to (www.example.com) now")
        assertTrue(urls.contains("https://www.example.com"))
    }

    // ── M21 / M17-F3: bare domains extracted in mixed messages ──────────────

    @Test
    fun `bare domain extracted alongside explicit url`() {
        val urls = ShareTextParser.extract("go to https://a.com or example.com")
        assertTrue(urls.contains("https://a.com"))
        assertTrue(urls.contains("https://example.com"))
    }

    @Test
    fun `bare domain in prose with punctuation extracted`() {
        val urls = ShareTextParser.extract("also check evil.net/login!")
        assertEquals(listOf("https://evil.net/login"), urls)
    }

    @Test
    fun `filenames are not treated as bare domains`() {
        val urls = ShareTextParser.extract("open report.pdf and data.csv please")
        assertTrue(urls.none { it.contains("report.pdf") || it.contains("data.csv") })
    }
}
