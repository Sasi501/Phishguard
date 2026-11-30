package com.phishguard.aegis.util

/**
 * Extracts candidate scan URLs from shared text (ACTION_SEND payloads).
 *
 * Conservative by design: only explicit http(s) URLs are extracted, plus a
 * single bare-domain fallback (e.g. "example.com/login") which is promoted to
 * https:// for validation. Nothing is followed or fetched here — extraction is
 * purely textual, and every candidate still goes through [UrlValidator] before
 * a scan is allowed.
 */
object ShareTextParser {

    /** Matches http(s) URLs; trailing sentence punctuation is trimmed later. */
    private val URL_RE = Regex("""https?://[^\s<>"'`]+""", RegexOption.IGNORE_CASE)

    /** Matches scheme-less "www.example.com/path" links inside prose.
     *  The lookbehind rejects matches glued to word chars or hyphens so
     *  "x-www.evil.example" does not yield a bogus "www.evil.example". */
    private val WWW_RE = Regex("""(?<![A-Za-z0-9-])www\.[^\s<>"'`]+""", RegexOption.IGNORE_CASE)

    /** A lone "domain.tld[/path]" token with no scheme. */
    private val BARE_DOMAIN_RE = Regex(
        """^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}""" +
            """(?::\d{1,5})?(?:/\S*)?$"""
    )

    /** Sentence punctuation that commonly trails a pasted URL. */
    private val TRAILING_PUNCT = charArrayOf('.', ',', ';', ':', '!', '?', '\'')

    /** Closing brackets prose adds around links; trimmed only when unbalanced. */
    private val BRACKET_PAIRS = mapOf(')' to '(', ']' to '[', '}' to '{')

    /** Common file extensions — bare tokens ending in these are filenames,
     *  not links, and are excluded from bare-domain extraction. */
    private val FILE_EXTENSIONS = setOf(
        "txt", "pdf", "jpg", "jpeg", "png", "gif", "webp", "svg", "zip", "rar",
        "7z", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "mp3", "mp4", "mov",
        "apk", "exe", "dmg", "iso", "csv", "json", "xml", "html", "htm",
    )

    /** Bound on candidates so a hostile share cannot flood the UI. */
    const val MAX_CANDIDATES = 10

    /**
     * @return distinct candidate URL strings (raw, unvalidated). Empty when the
     *         text contains no usable link.
     */
    /**
     * Trim trailing prose punctuation, then drop trailing closing brackets
     * only while they are unbalanced — "(see https://a.com/x)" loses the ")"
     * but "https://a.com/f(x)" keeps its balanced pair.
     */
    private fun trimCandidate(raw: String): String {
        var s = raw.trimEnd(*TRAILING_PUNCT)
        while (s.isNotEmpty() && s.last() in BRACKET_PAIRS) {
            val close = s.last()
            val open = BRACKET_PAIRS.getValue(close)
            if (s.count { it == open } >= s.count { it == close }) break
            s = s.dropLast(1).trimEnd(*TRAILING_PUNCT)
        }
        return s
    }

    /** Strip prose wrappers around a bare-domain token candidate. */
    private fun unwrapToken(token: String): String =
        token.trim()
            .trimStart('(', '[', '{', '<', '"', '\'', '`')
            .trimEnd(*TRAILING_PUNCT)
            .let(::trimCandidate)

    private fun looksLikeFileName(token: String): Boolean {
        val ext = token.substringAfterLast('.', "")
        return ext.lowercase() in FILE_EXTENSIONS
    }

    fun extract(text: String?): List<String> {
        if (text.isNullOrBlank()) return emptyList()
        val found = URL_RE.findAll(text)
            .map { trimCandidate(it.value) }
            .filter { it.length > "http://x".length }
            .toMutableList()
        // Scheme-less www. links are promoted to https:// for validation —
        // the user still confirms before anything is scanned.
        found += WWW_RE.findAll(text)
            .map { "https://" + trimCandidate(it.value) }
            .filter { it.length > "https://x".length }
        // Bare "domain.tld/path" tokens are extracted even alongside explicit
        // links — a mixed message must not silently drop domains. Tokens that
        // are filenames or already contain a scheme are skipped by the
        // anchored regex / extension filter.
        for (token in text.split(Regex("\\s+"))) {
            val t = unwrapToken(token)
            if (t.none { it.isISOControl() } &&
                BARE_DOMAIN_RE.matches(t) &&
                !looksLikeFileName(t) &&
                !t.startsWith("http", ignoreCase = true)
            ) {
                found += "https://$t"
            }
        }
        return found.distinct().take(MAX_CANDIDATES)
    }
}
