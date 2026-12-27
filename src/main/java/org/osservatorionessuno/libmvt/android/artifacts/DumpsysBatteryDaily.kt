package org.osservatorionessuno.libmvt.android.artifacts

import org.osservatorionessuno.libmvt.common.AbstractInput
import org.osservatorionessuno.libmvt.common.Indicators.IndicatorType

/** Parser for dumpsys battery daily output. */
class DumpsysBatteryDaily : DumpsysArtifact() {

    override fun parse(artifactInput: AbstractInput) {
        var daily: MutableMap<String, String>? = null
        var inPackageChanges = false
        // Dedup buffer, reset at every daily window rather than spanning the whole log.
        val updates = mutableListOf<Map<String, String>>()

        extractDumpsysSection(artifactInput.inputStream, "batterystats:") { line ->
            perRecord {
                if (line.startsWith("  Daily from ")) {
                    flushUpdates(updates)
                    val tf = line.substring(13).trim()
                    val parts = tf.replace(":", "").split(" to ", limit = 2)
                    if (parts.size < 2) {
                        daily = null
                        inPackageChanges = false
                        return@perRecord
                    }
                    daily = hashMapOf(
                        "from" to parts[0].substring(0, 10),
                        "to" to parts[1].substring(0, 10),
                    )
                    inPackageChanges = false
                    return@perRecord
                }
                val currentDaily = daily ?: return@perRecord
                if (line.trim() == "Package changes:") {
                    inPackageChanges = true
                    return@perRecord
                }
                if (!inPackageChanges) return@perRecord
                var trimmed = line.trim()
                if (!trimmed.startsWith("Update ")) return@perRecord
                trimmed = trimmed.substring(7)
                val versIdx = trimmed.indexOf(" vers=")
                if (versIdx < 0) return@perRecord
                val pkg = trimmed.substring(0, versIdx).trim()
                val vers = trimmed.substring(versIdx + " vers=".length).trim()
                if (pkg.isEmpty() || vers.isEmpty()) return@perRecord
                val exists = updates.any { it["package_name"] == pkg && it["vers"] == vers }
                if (!exists) {
                    updates.add(
                        mapOf(
                            "action" to "update",
                            "from" to (currentDaily["from"] ?: ""),
                            "to" to (currentDaily["to"] ?: ""),
                            "package_name" to pkg,
                            "vers" to vers,
                        ),
                    )
                }
            }
        }
        flushUpdates(updates)
    }

    private fun flushUpdates(updates: MutableList<Map<String, String>>) {
        for (update in updates) perRecord { emit(update) }
        updates.clear()
    }

    override fun checkRecord(record: Any) {
        if (indicators == null) return
        val update = record as? Map<*, *> ?: return
        detected.addAll(indicators!!.matchString(update["package_name"] as? String ?: "", IndicatorType.APP_ID))
    }
}
