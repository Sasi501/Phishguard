package com.phishguard.aegis.ui.settings

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Regression tests for backend base-URL validation (Retrofit http(s)-only). */
class SettingsViewModelTest {

    @Test
    fun `valid http and https urls accepted`() {
        assertTrue(SettingsViewModel.isValidBackendUrl("http://10.0.2.2:8000"))
        assertTrue(SettingsViewModel.isValidBackendUrl("https://api.example.com"))
        assertTrue(SettingsViewModel.isValidBackendUrl("HTTPS://EXAMPLE.COM:8443/base"))
        assertTrue(SettingsViewModel.isValidBackendUrl("  http://192.168.1.10:8000/  "))
    }

    @Test
    fun `non-http schemes rejected`() {
        assertFalse(SettingsViewModel.isValidBackendUrl("ftp://example.com"))
        assertFalse(SettingsViewModel.isValidBackendUrl("file:///etc/passwd"))
        assertFalse(SettingsViewModel.isValidBackendUrl("javascript:alert(1)"))
        assertFalse(SettingsViewModel.isValidBackendUrl("intent://scan"))
        assertFalse(SettingsViewModel.isValidBackendUrl("content://media/x"))
    }

    @Test
    fun `missing scheme host or garbage rejected`() {
        assertFalse(SettingsViewModel.isValidBackendUrl("example.com:8000"))
        assertFalse(SettingsViewModel.isValidBackendUrl("http://"))
        assertFalse(SettingsViewModel.isValidBackendUrl("http:///path"))
        assertFalse(SettingsViewModel.isValidBackendUrl(""))
        assertFalse(SettingsViewModel.isValidBackendUrl("   "))
        assertFalse(SettingsViewModel.isValidBackendUrl("not a url"))
    }

    @Test
    fun `public http backend rejected in all build types`() {
        // Cleartext to a public host is never a valid backend configuration.
        assertFalse(SettingsViewModel.isValidBackendUrl("http://example.com"))
        assertFalse(SettingsViewModel.isValidBackendUrl("http://8.8.8.8:8000"))
    }
}
