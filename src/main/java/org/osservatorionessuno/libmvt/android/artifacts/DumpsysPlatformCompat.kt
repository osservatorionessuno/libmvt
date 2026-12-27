package org.osservatorionessuno.libmvt.android.artifacts

import org.osservatorionessuno.libmvt.common.AbstractInput
import org.osservatorionessuno.libmvt.common.Indicators.IndicatorType

/** Parser for dumpsys platform_compat output. */
class DumpsysPlatformCompat : DumpsysArtifact() {

    override fun parse(artifactInput: AbstractInput) {
        extractDumpsysSection(artifactInput.inputStream, "platform_compat:") { line ->
            val trimmed = line.trim()
            if (!trimmed.startsWith("ChangeId(168419799; name=DOWNSCALED")) return@extractDumpsysSection
            val idx = trimmed.indexOf("rawOverrides={")
            if (idx < 0) return@extractDumpsysSection
            var overrides = trimmed.substring(idx + 14)
            val end = overrides.indexOf("};")
            if (end >= 0) overrides = overrides.substring(0, end)
            for (entry in overrides.split(",")) {
                perRecord {
                    val pkg = entry.split("=")[0].trim()
                    emit(mapOf("package_name" to pkg))
                }
            }
        }
    }

    override fun checkRecord(record: Any) {
        if (indicators == null) return
        val override = record as? Map<*, *> ?: return
        detected.addAll(indicators!!.matchString(override["package_name"] as? String ?: "", IndicatorType.APP_ID))
    }
}
