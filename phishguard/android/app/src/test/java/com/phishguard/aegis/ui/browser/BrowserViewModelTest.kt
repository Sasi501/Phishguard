package com.phishguard.aegis.ui.browser

import com.phishguard.aegis.FakeGateway
import com.phishguard.aegis.data.ApiResult
import com.phishguard.aegis.data.api.AnalyzeResponse
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class BrowserViewModelTest {

    private val dispatcher = StandardTestDispatcher()

    @Before fun setUp() = Dispatchers.setMain(dispatcher)
    @After fun tearDown() = Dispatchers.resetMain()

    private fun vm(gateway: FakeGateway = FakeGateway()) = BrowserViewModel(gateway)

    private fun scan(level: String?) =
        ApiResult.Success(AnalyzeResponse(ensembleRiskLevel = level))

    // ── scan-before-navigation ────────────────────────────────────────────

    @Test
    fun `invalid url never reaches gateway`() = runTest {
        val gateway = FakeGateway()
        val vm = vm(gateway)
        vm.start("javascript:alert(1)")
        advanceUntilIdle()
        assertTrue(vm.state.value.phase is BrowserPhase.Invalid)
        assertTrue(gateway.scanCalls.isEmpty())
    }

    @Test
    fun `null url is invalid`() = runTest {
        val gateway = FakeGateway()
        val vm = vm(gateway)
        vm.start(null)
        advanceUntilIdle()
        assertTrue(vm.state.value.phase is BrowserPhase.Invalid)
        assertTrue(gateway.scanCalls.isEmpty())
    }

    @Test
    fun `safe result allows browsing`() = runTest {
        val gateway = FakeGateway(scanResult = scan("safe"))
        val vm = vm(gateway)
        vm.start("https://ok.example/path")
        advanceUntilIdle()
        val p = vm.state.value.phase
        assertTrue(p is BrowserPhase.Browsing)
        assertEquals("https://ok.example/path", (p as BrowserPhase.Browsing).nav.target)
        assertEquals(listOf("https://ok.example/path"), gateway.scanCalls)
    }

    @Test
    fun `phishing result blocks browsing`() = runTest {
        val gateway = FakeGateway(scanResult = scan("phishing"))
        val vm = vm(gateway)
        vm.start("https://evil.example")
        advanceUntilIdle()
        val p = vm.state.value.phase
        assertTrue(p is BrowserPhase.Blocked)
        assertEquals("https://evil.example", (p as BrowserPhase.Blocked).nav.target)
    }

    @Test
    fun `suspicious result requires explicit confirmation`() = runTest {
        val gateway = FakeGateway(scanResult = scan("suspicious"))
        val vm = vm(gateway)
        vm.start("https://shady.example")
        advanceUntilIdle()
        assertTrue(vm.state.value.phase is BrowserPhase.Confirm)
        // Without proceed() the page must not be marked browsable.
        vm.proceed()
        advanceUntilIdle()
        assertTrue(vm.state.value.phase is BrowserPhase.Browsing)
    }

    @Test
    fun `unknown verdict requires confirmation, never silent safe`() = runTest {
        val gateway = FakeGateway(scanResult = scan(null))
        val vm = vm(gateway)
        vm.start("https://mystery.example")
        advanceUntilIdle()
        assertTrue(vm.state.value.phase is BrowserPhase.Confirm)
    }

    @Test
    fun `network failure is not treated as safe`() = runTest {
        val gateway = FakeGateway(
            scanResult = ApiResult.Error("down", com.phishguard.aegis.data.ApiErrorKind.NETWORK),
        )
        val vm = vm(gateway)
        vm.start("https://a.example")
        advanceUntilIdle()
        val p = vm.state.value.phase
        assertTrue(p is BrowserPhase.Failed)
        assertFalse(p is BrowserPhase.Browsing)
    }

    @Test
    fun `retry rescans after failure`() = runTest {
        val gateway = FakeGateway(
            scanResult = ApiResult.Error("down", com.phishguard.aegis.data.ApiErrorKind.NETWORK),
        )
        val vm = vm(gateway)
        vm.start("https://a.example")
        advanceUntilIdle()
        gateway.scanResult = scan("safe")
        vm.retry()
        advanceUntilIdle()
        assertTrue(vm.state.value.phase is BrowserPhase.Browsing)
        assertEquals(2, gateway.scanCalls.size)
    }

    // ── navigation gating ─────────────────────────────────────────────────

    @Test
    fun `non-http schemes are always blocked`() = runTest {
        val gateway = FakeGateway(scanResult = scan("safe"))
        val vm = vm(gateway)
        vm.start("https://a.example")
        advanceUntilIdle()
        assertTrue(vm.state.value.phase is BrowserPhase.Browsing)
        listOf("javascript:alert(1)", "file:///etc/passwd", "intent://x",
            "content://media/x", "data:text/html,x", "ftp://h/x", "about:blank")
            .forEach { assertTrue("$it must be blocked", vm.onNavigationRequest(it, true)) }
    }

    @Test
    fun `same-host navigation is allowed without rescan`() = runTest {
        val gateway = FakeGateway(scanResult = scan("safe"))
        val vm = vm(gateway)
        vm.start("https://a.example/start")
        advanceUntilIdle()
        assertFalse(vm.onNavigationRequest("https://a.example/other", true))
        assertEquals(1, gateway.scanCalls.size) // no extra scan
    }

    @Test
    fun `cross-host navigation is blocked pending confirmation`() = runTest {
        val gateway = FakeGateway(scanResult = scan("safe"))
        val vm = vm(gateway)
        vm.start("https://a.example")
        advanceUntilIdle()
        assertTrue(vm.onNavigationRequest("https://b.example/x", true))
        assertEquals("https://b.example/x", vm.state.value.pendingNav)
        // Still only the initial scan ran.
        assertEquals(1, gateway.scanCalls.size)
    }

    @Test
    fun `confirm pending nav rescans destination and can block phishing`() = runTest {
        val gateway = FakeGateway()
        gateway.scanResult = scan("safe")
        val vm = vm(gateway)
        vm.start("https://a.example")
        advanceUntilIdle()
        assertTrue(vm.onNavigationRequest("https://evil.example", true))
        gateway.scanResult = scan("phishing")
        vm.confirmPendingNav()
        advanceUntilIdle()
        assertTrue(vm.state.value.phase is BrowserPhase.Blocked)
        assertTrue(vm.state.value.canReturn)
        assertEquals(listOf("https://a.example", "https://evil.example"), gateway.scanCalls)
    }

    @Test
    fun `cancel pending nav stays on current page`() = runTest {
        val gateway = FakeGateway(scanResult = scan("safe"))
        val vm = vm(gateway)
        vm.start("https://a.example")
        advanceUntilIdle()
        vm.onNavigationRequest("https://b.example", true)
        vm.cancelPendingNav()
        assertNull(vm.state.value.pendingNav)
        assertTrue(vm.state.value.phase is BrowserPhase.Browsing)
        assertEquals(1, gateway.scanCalls.size)
    }

    @Test
    fun `subresource requests are not gated`() = runTest {
        val gateway = FakeGateway(scanResult = scan("safe"))
        val vm = vm(gateway)
        vm.start("https://a.example")
        advanceUntilIdle()
        assertFalse(vm.onNavigationRequest("https://cdn.other.com/lib.js", false))
        assertNull(vm.state.value.pendingNav)
    }

    @Test
    fun `navigation before any verified origin is blocked`() = runTest {
        val vm = vm(FakeGateway())
        // No scan has completed — nothing may load, even same-looking hosts.
        assertTrue(vm.onNavigationRequest("https://anything.example", true))
        assertNull(vm.state.value.pendingNav)
    }

    @Test
    fun `returnToSite restores previous browsing context`() = runTest {
        val gateway = FakeGateway(scanResult = scan("safe"))
        val vm = vm(gateway)
        vm.start("https://a.example")
        advanceUntilIdle()
        vm.onNavigationRequest("https://evil.example", true)
        gateway.scanResult = scan("phishing")
        vm.confirmPendingNav()
        advanceUntilIdle()
        vm.returnToSite()
        val p = vm.state.value.phase
        assertTrue(p is BrowserPhase.Browsing)
        assertEquals("https://a.example", (p as BrowserPhase.Browsing).nav.target)
    }
}
