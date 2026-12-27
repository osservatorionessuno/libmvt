package org.osservatorionessuno.libmvt.android.artifacts

import org.osservatorionessuno.libmvt.common.AbstractInput
import org.osservatorionessuno.libmvt.common.Indicators.IndicatorType

/** Parser for dumpsys dbinfo output. */
class DumpsysDBInfo : DumpsysArtifact() {

    override fun parse(artifactInput: AbstractInput) {
        var pool: String? = null
        var inOperations = false

        extractDumpsysSection(artifactInput.inputStream, "dbinfo:") { line ->
            perRecord {
                if (line.startsWith("Connection pool for ")) {
                    pool = line.replace("Connection pool for ", "").replaceFirst(Regex(":$"), "")
                }
                val currentPool = pool ?: return@perRecord
                if (line.trim() == "Most recently executed operations:") {
                    inOperations = true
                    return@perRecord
                }
                if (!inOperations) return@perRecord
                if (!line.startsWith("        ")) {
                    inOperations = false
                    pool = null
                    return@perRecord
                }
                val m = RXP.find(line)
                if (m != null) {
                    val g = m.groupValues
                    emit(
                        mapOf(
                            "isodate" to g[1],
                            "pid" to g[2],
                            "action" to g[3],
                            "sql" to g[4],
                            "path" to currentPool,
                        ),
                    )
                } else {
                    val m2 = RXP_NO_PID.find(line) ?: return@perRecord
                    val g = m2.groupValues
                    emit(
                        mapOf(
                            "isodate" to g[1],
                            "action" to g[2],
                            "sql" to g[3],
                            "path" to currentPool,
                        ),
                    )
                }
            }
        }
    }

    override fun checkRecord(record: Any) {
        if (indicators == null) return
        val operation = record as? Map<*, *> ?: return
        for (part in (operation["path"] as? String ?: "").split("/")) {
            detected.addAll(indicators!!.matchString(part, IndicatorType.APP_ID))
        }
    }

    companion object {
        private val RXP =
            Regex(".*\\[([0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}\\.[0-9]{3})\\].*\\[Pid:\\((\\d+)\\)\\](\\w+).*sql=\\\"(.+?)\\\"")
        private val RXP_NO_PID =
            Regex(".*\\[([0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}\\.[0-9]{3})\\] (\\w+).*sql=\\\"(.+?)\\\"")
    }
}
