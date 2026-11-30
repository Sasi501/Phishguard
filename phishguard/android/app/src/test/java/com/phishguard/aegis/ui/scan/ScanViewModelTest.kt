package com.phishguard.aegis.ui.scan

import com.phishguard.aegis.FakeGateway
import com.phishguard.aegis.data.ApiResult
import com.phishguard.aegis.data.ScanResultNotifier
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
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class ScanViewModelTest {

    private val dispatcher = StandardTestDispatcher()

    @Before fun setUp() = Dispatchers.setMain(dispatcher)
    @After fun tearDown() = Dispatchers.resetMain()

    @Test
    fun `invalid url shows validation error and never calls gateway`() = runTest {
        val gateway = FakeGateway()
        val vm = ScanViewModel(gateway)
        vm.onUrlChange("javascript:alert(1)")
        vm.scan { _, _, _ -> }
        advanceUntilIdle()
        assertTrue(vm.state.value.validationError != null)
        assertTrue(gateway.scanCalls.isEmpty())
    }

    @Test
    fun `valid url scans normalized target and reports display url`() = runTest {
        val gateway = FakeGateway()
        val vm = ScanViewModel(gateway)
        vm.onUrlChange("HTTPS://EXAMPLE.COM/path#frag")
        var reported: String? = null
        vm.scan { d, _, _ -> reported = d }
        advanceUntilIdle()
        assertEquals(listOf("https://example.com/path#frag"), gateway.scanCalls)
        assertEquals("https://example.com/path", reported)
        assertTrue(!vm.state.value.loading)
    }

    @Test
    fun `duplicate taps while in-flight submit once`() = runTest {
        val gateway = FakeGateway()
        gateway.gate = kotlinx.coroutines.CompletableDeferred()
        val vm = ScanViewModel(gateway)
        vm.onUrlChange("https://a.example")
        vm.scan { _, _, _ -> }
        vm.scan { _, _, _ -> } // must be ignored — loading set synchronously
        gateway.gate!!.complete(Unit)
        advanceUntilIdle()
        assertEquals(1, gateway.scanCalls.size)
    }

    private class RecordingNotifier : ScanResultNotifier {
        val calls = mutableListOf<Triple<String, AnalyzeResponse, Long?>>()
        override fun onScanResult(url: String, result: AnalyzeResponse, historyId: Long?) {
            calls += Triple(url, result, historyId)
        }
        override fun onDeepResult(url: String, result: com.phishguard.aegis.data.api.Phase2ScanResponse, historyId: Long?) {}
    }

    @Test
    fun `successful scan notifies with history id`() = runTest {
        val gateway = FakeGateway()
        val notifier = RecordingNotifier()
        val vm = ScanViewModel(gateway, notifier)
        vm.onUrlChange("https://evil.example")
        vm.scan { _, _, _ -> }
        advanceUntilIdle()
        assertEquals(1, notifier.calls.size)
        assertEquals("https://evil.example", notifier.calls[0].first)
    }

    @Test
    fun `failed scan does not notify`() = runTest {
        val gateway = FakeGateway(
            scanResult = ApiResult.Error("down", com.phishguard.aegis.data.ApiErrorKind.NETWORK),
        )
        val notifier = RecordingNotifier()
        val vm = ScanViewModel(gateway, notifier)
        vm.onUrlChange("https://evil.example")
        vm.scan { _, _, _ -> }
        advanceUntilIdle()
        assertTrue(notifier.calls.isEmpty())
    }

    @Test
    fun `backend error surfaces friendly message`() = runTest {
        val gateway = FakeGateway(
            scanResult = ApiResult.Error("Cannot reach the backend.", com.phishguard.aegis.data.ApiErrorKind.NETWORK),
        )
        val vm = ScanViewModel(gateway)
        vm.onUrlChange("https://a.example")
        vm.scan { _, _, _ -> }
        advanceUntilIdle()
        assertEquals("Cannot reach the backend.", vm.state.value.error)
    }
}
