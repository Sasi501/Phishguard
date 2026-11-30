package com.phishguard.aegis.ui.qr

import com.phishguard.aegis.FakeGateway
import com.phishguard.aegis.data.ApiResult
import com.phishguard.aegis.data.ApiErrorKind
import com.phishguard.aegis.data.ScanResultNotifier
import com.phishguard.aegis.data.api.AnalyzeResponse
import com.phishguard.aegis.util.QrPayloadClassifier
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
class QrScanViewModelTest {

    private val dispatcher = StandardTestDispatcher()

    @Before fun setUp() = Dispatchers.setMain(dispatcher)
    @After fun tearDown() = Dispatchers.resetMain()

    private fun vm(gateway: FakeGateway = FakeGateway()) = QrScanViewModel(gateway)

    @Test
    fun `permission denied state is surfaced`() {
        val vm = vm()
        vm.onPermissionResult(false)
        val s = vm.state.value
        assertTrue(s.permissionAsked)
        assertTrue(!s.permissionGranted)
        assertNotNull(s.notice)
    }

    @Test
    fun `https payload classifies as url`() {
        val vm = vm()
        vm.onDecoded("https://example.com/verify")
        assertTrue(vm.state.value.classification is QrPayloadClassifier.Result.Url)
    }

    @Test
    fun `non-url payload shows notice and no scan target`() {
        val vm = vm()
        vm.onDecoded("just some text, no link")
        val s = vm.state.value
        assertTrue(s.classification is QrPayloadClassifier.Result.NonUrl)
        assertNotNull(s.notice)
    }

    @Test
    fun `dangerous scheme payload is rejected`() {
        val vm = vm()
        vm.onDecoded("javascript:alert(1)")
        assertTrue(vm.state.value.classification is QrPayloadClassifier.Result.Rejected)
    }

    @Test
    fun `empty payload ignored`() {
        val vm = vm()
        vm.onDecoded("")
        vm.onDecoded(null)
        assertNull(vm.state.value.classification)
    }

    @Test
    fun `long payload retains full text for classification`() {
        // M17-F4: display truncation must not truncate what gets scanned.
        val vm = vm()
        val longUrl = "https://evil.example/" + "a".repeat(800)
        vm.onDecoded(longUrl)
        val s = vm.state.value
        assertEquals(longUrl, s.rawPayload)          // full payload kept
        val c = s.classification as QrPayloadClassifier.Result.Url
        assertEquals(longUrl, c.target)               // scan target is full URL
    }

    @Test
    fun `duplicate payload is ignored`() {
        val vm = vm()
        vm.onDecoded("https://a.example")
        vm.onDecoded("https://a.example") // same payload — must not reset state
        vm.reset()                          // new scan session
        vm.onDecoded("https://b.example")
        val s = vm.state.value
        assertTrue(s.classification is QrPayloadClassifier.Result.Url)
        assertEquals("https://b.example", (s.classification as QrPayloadClassifier.Result.Url).target)
    }

    @Test
    fun `image with no qr reports notice`() {
        val vm = vm()
        vm.onImageResult(null)
        assertEquals("No QR code was found in the selected image.", vm.state.value.notice)
    }

    @Test
    fun `valid payload scans through gateway`() = runTest {
        val gateway = FakeGateway()
        val vm = vm(gateway)
        var navigated: Triple<String, String, AnalyzeResponse>? = null
        vm.onDecoded("https://evil.example/phish?token=abc")
        vm.scan { d, t, r -> navigated = Triple(d, t, r) }
        advanceUntilIdle()
        assertEquals(listOf("https://evil.example/phish?token=abc"), gateway.scanCalls)
        assertNotNull(navigated)
        // Display URL masks the token; target keeps the original.
        assertTrue(navigated!!.first.contains("token=***"))
        assertTrue(navigated!!.second.contains("token=abc"))
    }

    @Test
    fun `non-url payload cannot trigger a scan`() = runTest {
        val gateway = FakeGateway()
        val vm = vm(gateway)
        vm.onDecoded("WIFI:T:WPA;S:home;P:secret;;")
        vm.scan { _, _, _ -> }
        advanceUntilIdle()
        assertTrue(gateway.scanCalls.isEmpty())
    }

    @Test
    fun `double scan tap submits once`() = runTest {
        val gateway = FakeGateway()
        gateway.gate = kotlinx.coroutines.CompletableDeferred()
        val vm = vm(gateway)
        vm.onDecoded("https://a.example")
        vm.scan { _, _, _ -> }
        vm.scan { _, _, _ -> }
        gateway.gate!!.complete(Unit)
        advanceUntilIdle()
        assertEquals(1, gateway.scanCalls.size)
    }

    @Test
    fun `backend error surfaces and does not navigate`() = runTest {
        val gateway = FakeGateway(
            scanResult = ApiResult.Error("down", ApiErrorKind.NETWORK),
        )
        val vm = vm(gateway)
        var navigated = false
        vm.onDecoded("https://a.example")
        vm.scan { _, _, _ -> navigated = true }
        advanceUntilIdle()
        assertTrue(!navigated)
        assertEquals("down", vm.state.value.error)
    }

    @Test
    fun `successful scan notifies`() = runTest {
        val gateway = FakeGateway()
        val calls = mutableListOf<String>()
        val notifier = object : ScanResultNotifier {
            override fun onScanResult(url: String, result: AnalyzeResponse, historyId: Long?) {
                calls += url
            }
            override fun onDeepResult(url: String, result: com.phishguard.aegis.data.api.Phase2ScanResponse, historyId: Long?) {}
        }
        val vm = QrScanViewModel(gateway, notifier)
        vm.onDecoded("https://notify.example")
        vm.scan { _, _, _ -> }
        advanceUntilIdle()
        assertEquals(listOf("https://notify.example"), calls)
    }
}
