package com.phishguard.aegis.ui.share

import com.phishguard.aegis.FakeGateway
import com.phishguard.aegis.ShareIntake
import com.phishguard.aegis.data.ApiResult
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class ShareScanViewModelTest {

    private val dispatcher = StandardTestDispatcher()

    @Before fun setUp() {
        Dispatchers.setMain(dispatcher)
        ShareIntake.consume()
    }

    @After fun tearDown() {
        Dispatchers.resetMain()
        ShareIntake.consume()
    }

    private fun vm(gateway: FakeGateway = FakeGateway()) = ShareScanViewModel(gateway)

    @Test
    fun `load extracts and validates urls`() = runTest {
        val vm = vm()
        vm.load(ShareIntake.Payload(1, "check https://a.example/x and https://b.example/y"))
        advanceUntilIdle()
        val s = vm.state.value
        assertTrue(s.loaded)
        assertEquals(2, s.urls.size)
        assertTrue(s.notice!!.contains("Multiple"))
    }

    @Test
    fun `load is idempotent`() = runTest {
        val vm = vm()
        vm.load(ShareIntake.Payload(1, "https://a.example"))
        vm.load(ShareIntake.Payload(1, "https://different.example"))
        advanceUntilIdle()
        assertEquals(listOf("https://a.example"), vm.state.value.urls.map { it.display })
    }

    @Test
    fun `new payload id reloads while same id is ignored`() = runTest {
        val vm = vm()
        vm.load(ShareIntake.Payload(1, "https://a.example"))
        advanceUntilIdle()
        vm.load(ShareIntake.Payload(1, "https://ignored.example"))
        advanceUntilIdle()
        assertEquals(listOf("https://a.example"), vm.state.value.urls.map { it.display })
        // A genuinely new share (new id) must reload — singleTop nav reuses the VM.
        vm.load(ShareIntake.Payload(2, "https://b.example"))
        advanceUntilIdle()
        assertEquals(listOf("https://b.example"), vm.state.value.urls.map { it.display })
    }

    @Test
    fun `empty shared text yields notice and no urls`() = runTest {
        val vm = vm()
        vm.load(ShareIntake.Payload(1, "no links here at all"))
        advanceUntilIdle()
        val s = vm.state.value
        assertTrue(s.urls.isEmpty())
        assertTrue(s.notice != null)
    }

    @Test
    fun `invalid candidates are dropped`() = runTest {
        val vm = vm()
        vm.load(ShareIntake.Payload(1, "javascript:alert(1) and ftp://x.example"))
        advanceUntilIdle()
        assertTrue(vm.state.value.urls.isEmpty())
    }

    @Test
    fun `multiple urls require explicit selection`() = runTest {
        val gateway = FakeGateway()
        val vm = vm(gateway)
        vm.load(ShareIntake.Payload(1, "https://a.example https://b.example"))
        advanceUntilIdle()
        vm.select(1)
        var resultUrl: String? = null
        vm.scan(deep = false, onScan = { d, _, _ -> resultUrl = d }, onDeep = { _, _, _ -> })
        advanceUntilIdle()
        assertEquals(listOf("https://b.example"), gateway.scanCalls)
        assertEquals("https://b.example", resultUrl)
    }

    @Test
    fun `scan with no urls does not call gateway`() = runTest {
        val gateway = FakeGateway()
        val vm = vm(gateway)
        vm.load(ShareIntake.Payload(1, "nothing"))
        advanceUntilIdle()
        vm.scan(deep = false, onScan = { _, _, _ -> }, onDeep = { _, _, _ -> })
        advanceUntilIdle()
        assertTrue(gateway.scanCalls.isEmpty())
    }

    @Test
    fun `duplicate scan while in-flight is rejected`() = runTest {
        val gateway = FakeGateway()
        gateway.gate = kotlinx.coroutines.CompletableDeferred()
        val vm = vm(gateway)
        vm.load(ShareIntake.Payload(1, "https://a.example"))
        advanceUntilIdle()
        vm.scan(deep = false, onScan = { _, _, _ -> }, onDeep = { _, _, _ -> })
        // loading was set synchronously — a second tap must be ignored.
        assertTrue(vm.state.value.loading)
        vm.scan(deep = false, onScan = { _, _, _ -> }, onDeep = { _, _, _ -> })
        gateway.gate!!.complete(Unit)
        advanceUntilIdle()
        assertEquals(1, gateway.scanCalls.size)
    }

    @Test
    fun `api error surfaces message and clears loading`() = runTest {
        val gateway = FakeGateway(
            scanResult = ApiResult.Error("Cannot reach the backend.", com.phishguard.aegis.data.ApiErrorKind.NETWORK),
        )
        val vm = vm(gateway)
        vm.load(ShareIntake.Payload(1, "https://a.example"))
        advanceUntilIdle()
        vm.scan(deep = false, onScan = { _, _, _ -> }, onDeep = { _, _, _ -> })
        advanceUntilIdle()
        val s = vm.state.value
        assertEquals("Cannot reach the backend.", s.error)
        assertTrue(!s.loading)
    }

    @Test
    fun `unsupported image share shows graceful notice`() = runTest {
        val gateway = FakeGateway()
        val vm = vm(gateway)
        vm.load(ShareIntake.Payload(1, "", unsupportedKind = "image"))
        advanceUntilIdle()
        val s = vm.state.value
        assertTrue(s.urls.isEmpty())
        assertTrue(s.notice!!.contains("can't be scanned"))
    }

    @Test
    fun `uri-list stream share extracts links`() = runTest {
        val vm = vm()
        vm.load(ShareIntake.Payload(1, "https://a.example/x\nhttps://b.example/y"))
        advanceUntilIdle()
        assertEquals(2, vm.state.value.urls.size)
    }

    @Test
    fun `deep scan routes to deepScan`() = runTest {
        val gateway = FakeGateway()
        val vm = vm(gateway)
        vm.load(ShareIntake.Payload(1, "https://a.example"))
        advanceUntilIdle()
        vm.scan(deep = true, onScan = { _, _, _ -> }, onDeep = { _, _, _ -> })
        advanceUntilIdle()
        assertEquals(listOf("https://a.example"), gateway.deepCalls)
        assertTrue(gateway.scanCalls.isEmpty())
    }
}
