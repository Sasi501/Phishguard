package com.phishguard.aegis.ui.history

import com.phishguard.aegis.FakeGateway
import com.phishguard.aegis.data.local.ScanHistoryEntity
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import kotlinx.serialization.json.Json
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class HistoryResultViewModelTest {

    private val dispatcher = StandardTestDispatcher()
    private val json = Json { ignoreUnknownKeys = true }

    @Before fun setUp() = Dispatchers.setMain(dispatcher)
    @After fun tearDown() = Dispatchers.resetMain()

    private fun entity(id: Long, scanType: String = "scan") = ScanHistoryEntity(
        id = id,
        url = "https://example.com",
        scanType = scanType,
        riskLevel = "safe",
        scorePercent = 10.0,
        summaryJson = if (scanType == "scan")
            """{"ensemble_risk_level":"safe","ensemble_score_percent":10.0}"""
        else """{"url":"https://example.com"}""",
    )

    @Test
    fun `existing record resolves to found item`() = runTest {
        val gateway = FakeGateway().apply { historyEntity = entity(42) }
        val vm = HistoryResultViewModel(gateway, 42)
        advanceUntilIdle()
        val s = vm.state.value
        assertTrue(s is HistoryLookup.Found)
        assertEquals(42L, (s as HistoryLookup.Found).item.id)
    }

    @Test
    fun `missing record resolves to missing`() = runTest {
        val gateway = FakeGateway() // historyEntity = null
        val vm = HistoryResultViewModel(gateway, 999)
        advanceUntilIdle()
        assertTrue(vm.state.value is HistoryLookup.Missing)
    }

    @Test
    fun `wrong id does not resolve another record`() = runTest {
        val gateway = FakeGateway().apply { historyEntity = entity(42) }
        val vm = HistoryResultViewModel(gateway, 43)
        advanceUntilIdle()
        assertTrue(vm.state.value is HistoryLookup.Missing)
    }

    @Test
    fun `undecodable payload resolves to missing not crash`() = runTest {
        val gateway = FakeGateway().apply {
            historyEntity = ScanHistoryEntity(
                id = 7, url = "https://x.example", scanType = "scan",
                riskLevel = null, scorePercent = null, summaryJson = "{corrupt",
            )
        }
        val vm = HistoryResultViewModel(gateway, 7)
        advanceUntilIdle()
        assertTrue(vm.state.value is HistoryLookup.Missing)
    }
}
