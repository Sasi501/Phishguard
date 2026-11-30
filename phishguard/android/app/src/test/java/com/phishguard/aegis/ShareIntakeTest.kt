package com.phishguard.aegis

import kotlinx.coroutines.flow.first
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.assertNotNull
import org.junit.Before
import org.junit.Test

class ShareIntakeTest {

    @Before fun reset() = ShareIntake.consume()

    @Test
    fun `offer sets pending payload`() = runTest {
        ShareIntake.offer("https://example.com")
        val p = ShareIntake.pending.value
        assertNotNull(p)
        assertEquals("https://example.com", p!!.text)
    }

    @Test
    fun `blank text is ignored`() = runTest {
        ShareIntake.offer("   ")
        ShareIntake.offer("")
        assertNull(ShareIntake.pending.value)
    }

    @Test
    fun `consume clears pending`() = runTest {
        ShareIntake.offer("https://a.example")
        ShareIntake.consume()
        assertNull(ShareIntake.pending.value)
    }

    @Test
    fun `each offer gets a unique id so nav retriggers`() = runTest {
        ShareIntake.offer("https://a.example")
        val first = ShareIntake.pending.value!!.id
        ShareIntake.consume()
        ShareIntake.offer("https://a.example") // identical text, must still retrigger
        val second = ShareIntake.pending.value!!.id
        assertNotEquals(first, second)
    }

    @Test
    fun `pending is observable as stateflow`() = runTest {
        ShareIntake.offer("https://b.example")
        assertEquals("https://b.example", ShareIntake.pending.first()!!.text)
    }

    @Test
    fun `router send text reaches intake`() = runTest {
        ShareIntentRouter.route(
            action = ShareIntentRouter.ACTION_SEND,
            mimeType = "text/plain",
            sendText = "see https://r.example/x",
            viewUrl = null,
        )
        assertTrue(ShareIntake.pending.value!!.text.contains("r.example"))
    }

    @Test
    fun `router view http reaches intake`() = runTest {
        ShareIntentRouter.route(
            action = ShareIntentRouter.ACTION_VIEW,
            mimeType = null,
            sendText = null,
            viewUrl = "https://v.example/page",
        )
        assertEquals("https://v.example/page", ShareIntake.pending.value!!.text)
    }

    @Test
    fun `non-text send without any content produces nothing`() = runTest {
        ShareIntentRouter.route(
            action = ShareIntentRouter.ACTION_SEND,
            mimeType = "application/octet-stream",
            sendText = null,
            viewUrl = null,
        )
        assertNull(ShareIntake.pending.value)
    }

    @Test
    fun `router rejects dangerous view schemes`() = runTest {
        listOf("javascript:alert(1)", "file:///etc/passwd", "intent://x#i", "ftp://h/")
            .forEach { url ->
                ShareIntake.consume()
                ShareIntentRouter.route(
                    action = ShareIntentRouter.ACTION_VIEW,
                    mimeType = null, sendText = null, viewUrl = url,
                )
                assertNull("$url must not reach intake", ShareIntake.pending.value)
            }
    }

    @Test
    fun `router ignores unrelated actions`() = runTest {
        ShareIntentRouter.route(
            action = "android.intent.action.MAIN",
            mimeType = null, sendText = "https://x.example", viewUrl = "https://x.example",
        )
        assertNull(ShareIntake.pending.value)
    }

    @Test
    fun `send multiple with stream uris reaches intake`() = runTest {
        ShareIntentRouter.route(
            action = ShareIntentRouter.ACTION_SEND_MULTIPLE,
            mimeType = "text/uri-list",
            sendText = null,
            viewUrl = null,
            streamUris = listOf("https://a.example", "https://b.example/x"),
        )
        val p = ShareIntake.pending.value!!
        assertTrue(p.text.contains("a.example") && p.text.contains("b.example"))
    }

    @Test
    fun `image share without text is marked unsupported`() = runTest {
        ShareIntentRouter.route(
            action = ShareIntentRouter.ACTION_SEND,
            mimeType = "image/png",
            sendText = null,
            viewUrl = null,
            streamUris = listOf("content://media/123"),
        )
        val p = ShareIntake.pending.value!!
        assertTrue(p.isUnsupported)
        assertEquals("image", p.unsupportedKind)
    }

    @Test
    fun `image share with caption text still extracts urls`() = runTest {
        ShareIntentRouter.route(
            action = ShareIntentRouter.ACTION_SEND,
            mimeType = "image/png",
            sendText = "check https://caption.example",
            viewUrl = null,
        )
        val p = ShareIntake.pending.value!!
        assertTrue(!p.isUnsupported)
        assertTrue(p.text.contains("caption.example"))
    }
}
