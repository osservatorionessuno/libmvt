package org.osservatorionessuno.libmvt.android.artifacts

import org.osservatorionessuno.libmvt.common.AbstractInput
import org.osservatorionessuno.libmvt.common.Indicators.IndicatorType

/**
 * Parser for the output of the `ps` command.
 */
class Processes : AndroidArtifact() {

    override fun paths(): List<String> =
        // AndroidQF uses "ps.txt"; keep "processes.txt" for legacy naming.
        listOf("processes.txt", "ps.txt")

    override fun parse(artifactInput: AbstractInput) {
        forEachLine(artifactInput.inputStream) { raw ->
            perRecord {
                if (raw.startsWith("USER")) return@perRecord // Skip header line
                val line = raw.trim()
                if (line.isEmpty()) return@perRecord
                var parts = line.split(Regex("\\s+"))
                // Sometimes WCHAN is empty or label present; adjust length
                if (parts.size == 8) {
                    parts = parts.toMutableList().apply { add(5, "") }
                }
                var label = ""
                if (parts[0].startsWith("u:r")) {
                    label = parts[0]
                    parts = parts.drop(1)
                }
                if (parts.size < 9) {
                    parts = parts.toMutableList().apply { add(5, "") }
                }
                if (parts.size < 9) return@perRecord
                val rec = hashMapOf<String, Any>(
                    "user" to parts[0],
                    "pid" to parts[1].toLong(),
                    "ppid" to parts[2].toLong(),
                    "virtual_memory_size" to parts[3].toLong(),
                    "resident_set_size" to parts[4].toLong(),
                    "wchan" to parts[5],
                    "aprocress" to parts[6],
                    "stat" to parts[7],
                    "proc_name" to parts[8].replace("[", "").replace("]", ""),
                    "label" to label,
                )
                emit(rec)
            }
        }
    }

    override fun checkRecord(record: Any) {
        if (indicators == null) return
        val process = record as? Map<*, *> ?: return
        val name = process["proc_name"] as? String ?: return
        // We skip this process because of false positives.
        if (name == "gatekeeperd") return

        detected.addAll(indicators!!.matchString(name, IndicatorType.APP_ID))
        detected.addAll(indicators!!.matchString(name, IndicatorType.PROCESS))
    }
}
