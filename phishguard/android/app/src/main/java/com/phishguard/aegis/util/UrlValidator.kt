package com.phishguard.aegis.util

import java.net.IDN
import java.net.URI
import java.net.URLDecoder

/**
 * Conservative URL validator for user-submitted and share-intake scan targets.
 *
 * Accepts only absolute http(s) URLs with a real hostname. The validator
 * canonicalizes the destination (lowercase scheme/host, IDN → punycode) without
 * changing where the URL points, and produces a [Result.Valid.displayUrl] that
 * is safe to render in the UI and persist in history (no fragment, ASCII host).
 *
 * Important: a valid result means the URL is *well-formed for scanning*, NOT
 * that it is safe. Safety is the backend ensemble's job.
 */
object UrlValidator {

    const val MAX_URL_LENGTH = 2048
    private const val MAX_PORT = 65535

    sealed interface Result {
        /**
         * @param url canonical scan target sent to the backend (normalized).
         * @param displayUrl same destination minus the fragment — safe to show/store.
         */
        data class Valid(val url: String, val displayUrl: String) : Result
        data class Invalid(val reason: String) : Result
    }

    private val SCHEME_RE = Regex("^https?://", RegexOption.IGNORE_CASE)

    /**
     * Query parameters whose values are masked in display/history URLs.
     * The backend still receives the original query — masking is presentation
     * and storage hygiene only (OAuth tokens, API keys, session ids, etc.).
     */
    private val SENSITIVE_PARAMS = setOf(
        "token", "access_token", "id_token", "refresh_token",
        "api_key", "apikey", "key", "secret", "client_secret",
        "password", "passwd", "pwd", "auth", "authorization",
        "signature", "sig", "session", "sessionid", "session_id",
        "code", "code_verifier", "jwt", "bearer", "credential",
    )

    fun validate(input: String): Result {
        val trimmed = input.trim()
        if (trimmed.isEmpty()) return Result.Invalid("Enter a URL to scan.")
        if (trimmed.length > MAX_URL_LENGTH) return Result.Invalid("URL is too long.")
        // Reject every whitespace/control byte (space is 0x20, DEL is 0x7F).
        if (trimmed.any { it.code < 0x21 || it.code == 0x7F }) {
            return Result.Invalid("URL contains invalid characters.")
        }
        // Backslashes are treated as path separators by browsers — reject to
        // avoid authority-confusion tricks like http://good.com\@evil.com.
        if (trimmed.contains('\\')) {
            return Result.Invalid("URL contains invalid characters.")
        }
        if (!SCHEME_RE.containsMatchIn(trimmed)) {
            return Result.Invalid("URL must start with http:// or https://")
        }
        val uri = try {
            URI(trimmed)
        } catch (e: Exception) {
            return Result.Invalid("URL is malformed.")
        }
        if (uri.scheme == null || uri.scheme.lowercase() !in setOf("http", "https")) {
            return Result.Invalid("Only http:// and https:// URLs are supported.")
        }
        if (uri.userInfo != null || (uri.rawAuthority?.contains('@') == true)) {
            return Result.Invalid("URLs containing embedded credentials are not allowed.")
        }
        val authority = authorityParts(uri)
            ?: return Result.Invalid("URL must include a valid hostname.")
        val asciiHost = toAsciiHost(authority.first)
            ?: return Result.Invalid("URL hostname is not valid.")
        if (authority.second == 0 || authority.second > MAX_PORT) {
            return Result.Invalid("URL port is out of range (1–65535).")
        }
        val scheme = uri.scheme.lowercase()
        val portPart = if (authority.second > 0) ":${authority.second}" else ""
        val path = uri.rawPath ?: ""
        val query = uri.rawQuery?.let { "?$it" } ?: ""
        val maskedQuery = uri.rawQuery?.let { "?${maskQuery(it)}" } ?: ""
        val fragment = uri.rawFragment?.let { "#$it" } ?: ""
        return Result.Valid(
            url = "$scheme://$asciiHost$portPart$path$query$fragment",
            displayUrl = "$scheme://$asciiHost$portPart$path$maskedQuery",
        )
    }

    /**
     * Strip credentials and fragment from a URL for safe display/storage.
     * Returns the input unchanged (minus fragment) if it cannot be parsed.
     */
    fun sanitizeForStorage(url: String): String = try {
        val u = URI(url)
        val authority = u.rawAuthority?.substringAfterLast('@') ?: return url.substringBefore('#')
        buildString {
            u.scheme?.let { append(it.lowercase()).append("://") }
            append(authority)
            u.rawPath?.let { append(it) }
            u.rawQuery?.let { append('?').append(maskQuery(it)) }
        }
    } catch (e: Exception) {
        url.substringBefore('#')
    }

    /**
     * Replace values of sensitive query parameters with `***`. Keys are matched
     * case-insensitively after percent-decoding; non-sensitive params and
     * params without values are preserved verbatim.
     */
    private fun maskQuery(rawQuery: String): String = rawQuery.split('&').joinToString("&") { part ->
        val eq = part.indexOf('=')
        if (eq < 0) return@joinToString part
        val key = part.substring(0, eq)
        val decodedKey = try {
            URLDecoder.decode(key, Charsets.UTF_8.name())
        } catch (e: Exception) {
            key
        }
        if (decodedKey.lowercase() in SENSITIVE_PARAMS) {
            "$key=***"
        } else {
            part
        }
    }

    /**
     * Resolve (host, port) from the URI, falling back to manual authority
     * parsing when [URI.getHost] returns null (e.g. non-ASCII reg-name hosts).
     * Port is -1 when absent. Returns null when the authority is malformed.
     */
    private fun authorityParts(uri: URI): Pair<String, Int>? {
        uri.host?.let { host ->
            return host.ifEmpty { null }?.let { it to uri.port }
        }
        val authority = uri.rawAuthority ?: return null
        // rawAuthority includes userinfo — already rejected, but strip anyway.
        val hostPort = authority.substringAfterLast('@')
        if (hostPort.isEmpty()) return null
        if (hostPort.startsWith("[")) {
            // Bracketed IPv6 literal, optionally followed by :port.
            val end = hostPort.indexOf(']')
            if (end < 0) return null
            val host = hostPort.substring(0, end + 1)
            val rest = hostPort.substring(end + 1)
            return when {
                rest.isEmpty() -> host to -1
                rest.startsWith(":") && rest.drop(1).all { it.isDigit() } ->
                    // Overflowing ports saturate so the range check rejects them.
                    host to (rest.drop(1).toLongOrNull()?.coerceAtMost(Int.MAX_VALUE.toLong())
                        ?.toInt() ?: Int.MAX_VALUE)
                else -> null
            }
        }
        val colonCount = hostPort.count { it == ':' }
        return when {
            colonCount == 0 -> hostPort.ifEmpty { null }?.let { it to -1 }
            colonCount == 1 -> {
                val portStr = hostPort.substringAfter(':')
                val host = hostPort.substringBefore(':')
                if (host.isEmpty() || portStr.isEmpty() || !portStr.all { it.isDigit() }) {
                    null
                } else {
                    host to (portStr.toIntOrNull() ?: return null)
                }
            }
            else -> null // unbracketed IPv6 or multi-colon authority
        }
    }

    /** Lowercase + IDN→punycode. IPv6 literals pass through unchanged. */
    private fun toAsciiHost(host: String): String? = try {
        if (host.startsWith("[")) {
            host
        } else {
            IDN.toASCII(host.lowercase())
        }
    } catch (e: Exception) {
        null
    }
}
