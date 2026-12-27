package org.osservatorionessuno.libmvt.android.artifacts

import org.osservatorionessuno.libmvt.common.AbstractInput
import org.osservatorionessuno.libmvt.common.Indicators.IndicatorType

/** Parser for dumpsys battery history output. */
class DumpsysBatteryHistory : DumpsysArtifact() {

    override fun parse(artifactInput: AbstractInput) {
        var done = false

        extractDumpsysSection(artifactInput.inputStream, "batterystats:") { line ->
            perRecord {
                if (done) return@perRecord
                if (line.startsWith("Battery History ")) return@perRecord
                if (line.trim().isEmpty()) {
                    done = true
                    return@perRecord
                }

                val trimmed = line.trim()
                val parts = trimmed.split(" ", limit = 2)
                val timeElapsed = parts.firstOrNull() ?: ""
                val event: String
                val uid: String
                var service: String
                val packageName: String

                if (line.contains("+job")) {
                    event = "start_job"
                    val job = parseJobEvent(line, "+job") ?: return@perRecord
                    uid = job[0]
                    service = job[1]
                    packageName = job[2]
                } else if (line.contains("-job")) {
                    event = "end_job"
                    val job = parseJobEvent(line, "-job") ?: return@perRecord
                    uid = job[0]
                    service = job[1]
                    packageName = job[2]
                } else if (line.contains("+running +wake_lock=")) {
                    val start = line.indexOf("+running +wake_lock=") + 21
                    val colon = line.indexOf(':', start)
                    if (colon < 0) return@perRecord
                    uid = line.substring(start, colon)
                    event = "wake"
                    val walarm = line.indexOf("*walarm*:")
                    if (walarm < 0) return@perRecord
                    service = line.substring(walarm + 9).split(" ")[0].replace("\"", "").trim()
                    if (service.isEmpty() || !service.contains("/")) return@perRecord
                    packageName = service.split("/")[0]
                } else if (line.contains("+top=") || line.contains("-top")) {
                    val topPos: Int
                    if (line.contains("+top=")) {
                        event = "start_top"
                        topPos = line.indexOf("+top=")
                    } else {
                        event = "end_top"
                        topPos = line.indexOf("-top")
                    }
                    val colon = line.indexOf(':', topPos)
                    if (colon < 0) return@perRecord
                    uid = line.substring(topPos + 5, colon)
                    packageName = line.substring(colon + 1).replace("\"", "").trim()
                    service = ""
                } else {
                    return@perRecord
                }

                emit(
                    mapOf(
                        "time_elapsed" to timeElapsed,
                        "event" to event,
                        "uid" to uid,
                        "package_name" to packageName,
                        "service" to service,
                    ),
                )
            }
        }
    }

    /*
        Parse a job event in the format: ... +job=u0a284:"org.telegram.messenger/.KeepAliveJob"
    */
    private fun parseJobEvent(line: String, marker: String): Array<String>? {
        val start = line.indexOf(marker) + marker.length + 1
        val colon = line.indexOf(':', start)
        if (colon < 0) return null
        val uid = line.substring(start, colon)
        val service = line.substring(colon + 1).replace("\"", "").trim()
        val packageName = service.split("/")[0]
        return arrayOf(uid, service, packageName)
    }

    override fun checkRecord(record: Any) {
        if (indicators == null) return
        val event = record as? Map<*, *> ?: return
        detected.addAll(indicators!!.matchString(event["package_name"] as? String ?: "", IndicatorType.APP_ID))
    }
}
