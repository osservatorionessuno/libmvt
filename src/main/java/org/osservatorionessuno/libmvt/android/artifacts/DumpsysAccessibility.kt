package org.osservatorionessuno.libmvt.android.artifacts

import org.osservatorionessuno.libmvt.common.AbstractInput
import org.osservatorionessuno.libmvt.common.Indicators.IndicatorType

/** Parser for dumpsys accessibility output. */
class DumpsysAccessibility : DumpsysArtifact() {

    override fun parse(artifactInput: AbstractInput) {
        var inLegacyBlock = false
        var inV14Search = false

        extractDumpsysSection(artifactInput.inputStream, "accessibility:") { line ->
            perRecord {
                val trimmed = line.trim()
                if (trimmed.startsWith("installed services:")) {
                    inLegacyBlock = true
                    inV14Search = false
                    return@perRecord
                }
                if (inLegacyBlock) {
                    if (trimmed.startsWith("}")) {
                        inLegacyBlock = false
                        return@perRecord
                    }
                    val m = LEGACY_PATTERN.find(line)
                    if (m != null) {
                        val fullService = m.groupValues[2].trim()
                        val packageName = fullService.split("/")[0]
                        emit(
                            mapOf(
                                "package_name" to packageName,
                                "service" to fullService,
                            ),
                        )
                    }
                    return@perRecord
                }
                if (trimmed.startsWith("Enabled services:")) {
                    inV14Search = true
                }
                if (inV14Search) {
                    val m = V14_PATTERN.find(line)
                    if (m != null) {
                        val fullService = m.groupValues[1].trim()
                        val parts = fullService.split("/")
                        val packageName = parts[0]
                        val service = if (parts.size > 1) parts[1] else ""
                        emit(
                            mapOf(
                                "package_name" to packageName,
                                "service" to if (service.isEmpty()) fullService else service,
                            ),
                        )
                        inV14Search = false
                    }
                }
            }
        }
    }

    override fun checkRecord(record: Any) {
        if (indicators == null) return
        val service = record as? Map<*, *> ?: return
        detected.addAll(indicators!!.matchString(service["package_name"] as? String ?: "", IndicatorType.APP_ID))
    }

    companion object {
        private val LEGACY_PATTERN = Regex("\\s*(\\d+) : (.+)")
        private val V14_PATTERN = Regex("\\{\\{(.+?)\\}\\}", RegexOption.DOT_MATCHES_ALL)
    }
}
