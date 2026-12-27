package org.osservatorionessuno.libmvt.android.artifacts

import org.osservatorionessuno.libmvt.common.AbstractInput
import org.osservatorionessuno.libmvt.common.Detection
import org.osservatorionessuno.libmvt.common.DetectionType
import org.osservatorionessuno.libmvt.common.Indicators.IndicatorType

/** Parser for dumpsys receivers information. */
class DumpsysReceivers : DumpsysArtifact() {

    override fun parse(artifactInput: AbstractInput) {
        var inTable = false
        var inNonData = false
        var done = false
        var currentIntent: String? = null

        extractDumpsysSection(artifactInput.inputStream, "package:") { line ->
            perRecord {
                if (done) return@perRecord
                if (line.startsWith("Receiver Resolver Table:")) {
                    inTable = true
                    return@perRecord
                }
                if (!inTable) return@perRecord
                if (line.startsWith("  Non-Data Actions:")) {
                    inNonData = true
                    return@perRecord
                }
                if (!inNonData) return@perRecord
                if (line.trim().isEmpty()) {
                    done = true
                    return@perRecord
                }
                if (line.startsWith("     ") && !line.startsWith("        ") && line.contains(":")) {
                    currentIntent = line.trim().replace(":", "")
                    return@perRecord
                }
                val intent = currentIntent ?: return@perRecord
                if (!line.startsWith("        ")) {
                    currentIntent = null
                    return@perRecord
                }
                val tokens = line.trim().split(" ")
                check(tokens.size >= 2) { "malformed receiver line: $line" }
                val receiver = tokens[1]
                val pkg = receiver.split("/")[0]
                emit(
                    mapOf(
                        "intent" to intent,
                        "package_name" to pkg,
                        "receiver" to receiver,
                    ),
                )
            }
        }
    }

    override fun checkRecord(record: Any) {
        val map = record as? Map<*, *> ?: return

        val intent = map["intent"] as? String
        val receiver = map["receiver"] as? String ?: ""
        when (intent) {
            "android.provider.Telephony.NEW_OUTGOING_SMS" ->
                detected.add(Detection(DetectionType.DUMPSYS_RECEIVERS_OUTGOING_SMS, receiver))

            "android.provider.Telephony.SMS_RECEIVED" ->
                detected.add(Detection(DetectionType.DUMPSYS_RECEIVERS_INCOMING_SMS, receiver))

            "android.intent.action.DATA_SMS_RECEIVED" ->
                detected.add(Detection(DetectionType.DUMPSYS_RECEIVERS_DATA_SMS, receiver))

            "android.intent.action.PHONE_STATE" ->
                detected.add(Detection(DetectionType.DUMPSYS_RECEIVERS_PHONE_STATE, receiver))

            "android.intent.action.NEW_OUTGOING_CALL" ->
                detected.add(Detection(DetectionType.DUMPSYS_RECEIVERS_OUTGOING_CALL, receiver))
        }

        if (indicators == null) return
        detected.addAll(indicators!!.matchString(map["package_name"] as? String ?: "", IndicatorType.APP_ID))
    }
}
