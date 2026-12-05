package com.ahoura.asha_scanner_ip

import com.ahoura.asha_scanner_ip.ui.ScanViewModel
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class VersionCompareTest {

    @Test
    fun newerVersionsReturnTrue() {
        assertTrue(ScanViewModel.isNewerVersion("v0.9.0", "0.8.9"))
        assertTrue(ScanViewModel.isNewerVersion("v0.8.10", "0.8.9"))
        assertTrue(ScanViewModel.isNewerVersion("1.0.0", "0.9.9"))
        assertTrue(ScanViewModel.isNewerVersion("v0.9", "0.8.9"))
        assertTrue(ScanViewModel.isNewerVersion("v1.0.0", "1.0.0-beta1"))
    }

    @Test
    fun equalOrOlderVersionsReturnFalse() {
        assertFalse(ScanViewModel.isNewerVersion("v0.8.9", "0.8.9"))
        assertFalse(ScanViewModel.isNewerVersion("v0.8.8", "0.8.9"))
        assertFalse(ScanViewModel.isNewerVersion("v0.8.9", "0.8.10"))
        assertFalse(ScanViewModel.isNewerVersion("v0.8.9-dev", "0.8.9"))
    }
}
