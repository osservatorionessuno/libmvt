package org.osservatorionessuno.libmvt.android.artifacts

import org.osservatorionessuno.libmvt.common.AbstractInput
import org.osservatorionessuno.libmvt.common.Detection
import org.osservatorionessuno.libmvt.common.DetectionType
import org.osservatorionessuno.libmvt.common.Indicators.IndicatorType
import kotlinx.datetime.LocalDate
import kotlinx.datetime.TimeZone
import kotlinx.datetime.todayIn
import kotlin.time.ExperimentalTime

/**
 * Parser for the output of the `getprop` command.
 */
class GetProp : AndroidArtifact() {

    /** Kept from the stream, since the records themselves are not retained. */
    private var deviceTimezone: String? = null

    override fun paths(): List<String> = listOf("getprop.txt")

    override fun parse(artifactInput: AbstractInput) {
        forEachLine(artifactInput.inputStream) { raw ->
            perRecord {
                val line = raw.trim()
                if (line.isEmpty()) return@perRecord
                val m = PATTERN.find(line) ?: return@perRecord
                if (m.groupValues.size < 3) return@perRecord
                emit(
                    hashMapOf<String, Any>(
                        "name" to m.groupValues[1],
                        "value" to m.groupValues[2],
                    ),
                )
            }
        }
    }

    override fun checkRecord(record: Any) {
        val property = record as? Map<*, *> ?: return
        val name = property["name"] as? String
        val value = property["value"] as? String ?: ""

        // First occurrence wins, as when the whole property list was scanned in order.
        if (deviceTimezone == null && name == "persist.sys.timezone") {
            deviceTimezone = value
        }
        if (name == "ro.build.version.security_patch" && daysSinceSecurityPatchLevel(value) > 180) {
            detected.add(Detection(DetectionType.GETPROP_SECURITY_PATCH, value))
        }

        // Every property is matched, including the ones handled above.
        if (indicators == null) return
        detected.addAll(indicators!!.matchString(name ?: "", IndicatorType.PROPERTY))
    }

    /** Helper to obtain the timezone property value. */
    fun getDeviceTimezone(): String? = deviceTimezone

    @OptIn(ExperimentalTime::class)
    private fun daysSinceSecurityPatchLevel(patchLevel: String): Long {
        if (patchLevel.matches(Regex("\\d{4}-\\d{2}-\\d{2}"))) {
            try {
                val patchDate = LocalDate.parse(patchLevel)
                val now = kotlin.time.Clock.System.todayIn(TimeZone.currentSystemDefault())
                // If more than 6 months have passed
                return now.toEpochDays() - patchDate.toEpochDays()
            } catch (_: Exception) {
                // ignore parse errors
            }
        }
        return 0
    }

    companion object {
        private val PATTERN = Regex("\\[(.+?)]: \\[(.*?)]")
    }
}
