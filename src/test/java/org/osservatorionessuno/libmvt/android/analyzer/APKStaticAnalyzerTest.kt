package org.osservatorionessuno.libmvt.android.analyzer

import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.osservatorionessuno.libmvt.common.Utils

class APKStaticAnalyzerTest {

    @Test
    fun permissionsLookSuspicious_extraDangerousTriggers() {
        for (name in Utils.EXTRA_DANGEROUS_PERMISSIONS) {
            assertTrue(APKStaticAnalyzer.permissionsLookSuspicious(listOf(name)), name)
        }
        assertFalse(
            APKStaticAnalyzer.permissionsLookSuspicious(listOf("android.permission.INTERNET")),
        )
    }

    @Test
    fun permissionsLookSuspicious_thresholdNeedsMoreThanTenDangerousPermissions() {
        val dangerous = Utils.DANGEROUS_PERMISSIONS.toList()
        val threshold = Utils.DANGEROUS_PERMISSIONS_THRESHOLD
        assertTrue(dangerous.size > threshold, "need more than $threshold dangerous permissions")

        // The threshold is exclusive: exactly `threshold` hits are not suspicious yet.
        assertFalse(
            APKStaticAnalyzer.permissionsLookSuspicious(dangerous.take(threshold)),
        )
        assertTrue(
            APKStaticAnalyzer.permissionsLookSuspicious(dangerous.take(threshold + 1)),
        )
    }
}
