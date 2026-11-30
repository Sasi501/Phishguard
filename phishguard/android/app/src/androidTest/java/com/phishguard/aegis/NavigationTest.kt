package com.phishguard.aegis

import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import org.junit.Rule
import org.junit.Test

/**
 * Instrumentation smoke test: app launches, home dashboard renders, and the
 * scan entry point navigates to the scanner. Requires an emulator/device.
 */
class NavigationTest {

    @get:Rule
    val composeRule = createAndroidComposeRule<MainActivity>()

    @Test
    fun homeShowsBrandAndScanEntry() {
        composeRule.onNodeWithText("PHISHGUARD").assertIsDisplayed()
        composeRule.onNodeWithText("SCAN URL").assertIsDisplayed()
        composeRule.onNodeWithText("DEEP SCAN (PHASE II)").assertIsDisplayed()
    }

    @Test
    fun scanButtonNavigatesToScanner() {
        composeRule.onNodeWithText("SCAN URL").performClick()
        composeRule.onNodeWithText("URL SCAN").assertIsDisplayed()
    }
}
