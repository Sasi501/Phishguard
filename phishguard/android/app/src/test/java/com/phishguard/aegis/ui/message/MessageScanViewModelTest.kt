package com.phishguard.aegis.ui.message

import com.phishguard.aegis.FakeGateway
import com.phishguard.aegis.data.ApiResult
import com.phishguard.aegis.data.ApiErrorKind
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class MessageScanViewModelTest {

    private val dispatcher = StandardTestDispatcher()

    @Before fun setUp() = Dispatchers.setMain(dispatcher)
    @After fun tearDown() = Dispatchers.resetMain()

    private fun vm(gateway: com.phishguard.aegis.data.ScanGateway = FakeGateway()) =
        MessageScanViewModel(gateway)

    @Test
    fun `empty message finds no links`() {
        val vm = vm()
        vm.extract()
        val s = vm.state.value
        assertTrue(s.extracted)
        assertTrue(s.urls.isEmpty())
        assertNotNull(s.notice)
    }

    @Test
    fun `single url extracted from sms-style message`() {
        val vm = vm()
        vm.onMessageChange("Your bank account is suspended. Verify at https://example.com/verify")
        vm.extract()
        val s = vm.state.value
        assertEquals(1, s.urls.size)
        assertEquals("https://example.com/verify", s.urls[0].target)
    }

    @Test
    fun `www link and multiple links extracted`() {
        val vm = vm()
        vm.onMessageChange(
            "Claim at www.example.com/reward. " +
                "Also see https://iana.org and http://a.example/x."
        )
        vm.extract()
        val targets = vm.state.value.urls.map { it.target }
        assertEquals(3, targets.size)
        assertTrue(targets.contains("https://www.example.com/reward"))
        assertTrue(targets.contains("https://iana.org"))
        assertTrue(targets.contains("http://a.example/x"))
    }

    @Test
    fun `duplicates are removed`() {
        val vm = vm()
        vm.onMessageChange("https://a.example https://a.example www.a.example")
        vm.extract()
        // www.a.example promotes to https://www.a.example — distinct host.
        val targets = vm.state.value.urls.map { it.target }
        assertEquals(targets.distinct(), targets)
        assertEquals(2, targets.size)
    }

    @Test
    fun `dangerous schemes are not extracted`() {
        val vm = vm()
        vm.onMessageChange("click javascript:alert(1) or file:///etc/passwd now")
        vm.extract()
        assertTrue(vm.state.value.urls.isEmpty())
    }

    @Test
    fun `sensitive params masked in display but original preserved`() {
        val vm = vm()
        vm.onMessageChange("verify https://example.com/cb?token=SECRET&uid=1")
        vm.extract()
        val u = vm.state.value.urls.single()
        assertTrue(u.display.contains("token=***"))
        assertTrue(!u.display.contains("SECRET"))
        assertTrue(u.target.contains("token=SECRET"))
    }

    @Test
    fun `very long message is handled`() {
        val vm = vm()
        vm.onMessageChange("lorem ipsum ".repeat(5000) + "https://example.com/end")
        vm.extract()
        assertEquals(1, vm.state.value.urls.size)
    }

    @Test
    fun `url count is capped`() {
        val vm = vm()
        val links = (1..30).joinToString(" ") { "https://site$it.example/" }
        vm.onMessageChange(links)
        vm.extract()
        assertTrue(vm.state.value.urls.size <= 10)
    }

    @Test
    fun `scan one navigates with display and target`() = runTest {
        val gateway = FakeGateway()
        val vm = vm(gateway)
        vm.onMessageChange("https://example.com/x?api_key=KEY123")
        vm.extract()
        var nav: Triple<String, String, com.phishguard.aegis.data.api.AnalyzeResponse>? = null
        vm.scanOne(0) { d, t, r -> nav = Triple(d, t, r) }
        advanceUntilIdle()
        assertEquals(listOf("https://example.com/x?api_key=KEY123"), gateway.scanCalls)
        assertNotNull(nav)
        assertTrue(nav!!.first.contains("api_key=***"))
        assertEquals(LinkOutcome.Status.DONE, vm.state.value.outcomes[0].status)
        assertNotNull(vm.state.value.outcomes[0].result)
    }

    @Test
    fun `scan all processes every link sequentially`() = runTest {
        val gateway = FakeGateway()
        val vm = vm(gateway)
        vm.onMessageChange("https://a.example https://b.example https://c.example")
        vm.extract()
        vm.scanAll()
        advanceUntilIdle()
        assertEquals(3, gateway.scanCalls.size)
        assertTrue(!vm.state.value.scanningAll)
        assertTrue(vm.state.value.outcomes.all { it.status == LinkOutcome.Status.DONE })
    }

    @Test
    fun `scan all continues past a failed link`() = runTest {
        val inner = FakeGateway()
        val gateway = object : com.phishguard.aegis.data.ScanGateway by inner {
            override suspend fun scan(url: String): ApiResult<com.phishguard.aegis.data.api.AnalyzeResponse> {
                return if (url.contains("b.example")) {
                    inner.scanCalls += url // record the call, then fail it
                    ApiResult.Error("boom", ApiErrorKind.NETWORK)
                } else inner.scan(url)
            }
        }
        val vm = vm(gateway)
        vm.onMessageChange("https://a.example https://b.example https://c.example")
        vm.extract()
        vm.scanAll()
        advanceUntilIdle()
        assertEquals(3, inner.scanCalls.size)
        val statuses = vm.state.value.outcomes.map { it.status }
        assertEquals(LinkOutcome.Status.DONE, statuses[0])
        assertEquals(LinkOutcome.Status.FAILED, statuses[1])
        assertEquals(LinkOutcome.Status.DONE, statuses[2])
        assertNotNull(vm.state.value.outcomes[1].error)
    }

    @Test
    fun `duplicate scan-all submission is ignored`() = runTest {
        val gateway = FakeGateway()
        gateway.gate = kotlinx.coroutines.CompletableDeferred()
        val vm = vm(gateway)
        vm.onMessageChange("https://a.example https://b.example")
        vm.extract()
        vm.scanAll()
        vm.scanAll() // must be ignored while running
        gateway.gate!!.complete(Unit)
        advanceUntilIdle()
        assertEquals(2, gateway.scanCalls.size)
    }

    @Test
    fun `editing message resets extraction`() {
        val vm = vm()
        vm.onMessageChange("https://a.example")
        vm.extract()
        assertEquals(1, vm.state.value.urls.size)
        vm.onMessageChange("no links here")
        val s = vm.state.value
        assertTrue(!s.extracted)
        assertTrue(s.urls.isEmpty())
    }

    @Test
    fun `resultFor returns stored response for completed scan`() = runTest {
        val gateway = FakeGateway()
        val vm = vm(gateway)
        vm.onMessageChange("https://a.example")
        vm.extract()
        vm.scanAll()
        advanceUntilIdle()
        val r = vm.resultFor(0)
        assertNotNull(r)
        assertEquals("https://a.example", r!!.second)
        assertNull(vm.resultFor(5))
    }
}
