package com.phishguard.aegis

import androidx.test.ext.junit.rules.ActivityScenarioRule
import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Smoke test: the Application class named in the manifest must instantiate
 * and MainActivity must reach composition. Regression guard for the M13/M14
 * launch crash (manifest android:name vs actual class spelling).
 * Requires a device/emulator — not executed in this environment.
 */
@RunWith(AndroidJUnit4::class)
class AppLaunchTest {

    @get:Rule
    val scenario = ActivityScenarioRule(MainActivity::class.java)

    @Test
    fun applicationAndMainActivityLaunch() {
        // ActivityScenarioRule already launched the activity; reaching this
        // point proves Application.onCreate + onCreate + setContent survived.
        scenario.scenario.onActivity { /* no-op: launch itself is the assertion */ }
    }
}
