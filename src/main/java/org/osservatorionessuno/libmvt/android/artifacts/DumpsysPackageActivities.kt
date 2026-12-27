package org.osservatorionessuno.libmvt.android.artifacts

import org.osservatorionessuno.libmvt.common.AbstractInput
import org.osservatorionessuno.libmvt.common.Indicators.IndicatorType

/** Parser for dumpsys packages activities output. */
class DumpsysPackageActivities : DumpsysArtifact() {

    override fun parse(artifactInput: AbstractInput) {
        var inActivityResolver = false
        var inNonDataActions = false
        var done = false
        var intent: String? = null

        extractDumpsysSection(artifactInput.inputStream, "package:") { line ->
            perRecord {
                if (done) return@perRecord
                if (line.startsWith("Activity Resolver Table:")) {
                    inActivityResolver = true
                    return@perRecord
                }
                if (!inActivityResolver) return@perRecord
                if (line.startsWith("  Non-Data Actions:")) {
                    inNonDataActions = true
                    return@perRecord
                }
                if (!inNonDataActions) return@perRecord
                if (line.trim().isEmpty()) {
                    done = true
                    return@perRecord
                }
                if (line.startsWith("      ") && !line.startsWith("        ") && line.contains(":")) {
                    intent = line.trim().replace(":", "")
                    return@perRecord
                }
                val currentIntent = intent ?: return@perRecord
                if (!line.startsWith("        ")) {
                    intent = null
                    return@perRecord
                }
                val parts = line.trim().split(" ")
                check(parts.size >= 2) { "malformed activity line: $line" }
                val activity = parts[1]
                val packageName = activity.split("/")[0]
                emit(
                    mapOf(
                        "intent" to currentIntent,
                        "package_name" to packageName,
                        "activity" to activity,
                    ),
                )
            }
        }
    }

    override fun checkRecord(record: Any) {
        if (indicators == null) return
        val activity = record as? Map<*, *> ?: return
        detected.addAll(indicators!!.matchString(activity["package_name"] as? String ?: "", IndicatorType.APP_ID))
    }
}
