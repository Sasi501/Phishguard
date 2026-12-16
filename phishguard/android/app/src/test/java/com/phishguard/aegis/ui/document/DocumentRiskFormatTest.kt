package com.phishguard.aegis.ui.document

import org.junit.Assert.assertEquals
import org.junit.Test

/** M79 closeout: investigation risk.score is already a percentage —
 * the UI must not multiply it by 100 again (12.0 → "12%", not "1200%"). */
class DocumentRiskFormatTest {

    @Test
    fun `score is displayed as percent without rescaling`() {
        assertEquals(" (12%)", formatInvestigationRiskScore(12.0))
        assertEquals(" (0%)", formatInvestigationRiskScore(0.0))
        assertEquals(" (72%)", formatInvestigationRiskScore(72.31))
    }

    @Test
    fun `null score renders nothing`() {
        assertEquals("", formatInvestigationRiskScore(null))
    }
}
