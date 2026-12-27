package org.osservatorionessuno.libmvt.android.artifacts

import org.osservatorionessuno.libmvt.common.AbstractInput

/** Utility artifact for converting file timestamp records to timeline entries. */
// TODO: Implement this
class FileTimestamps : AndroidArtifact() {

    override fun paths(): List<String> = emptyList()

    override fun parse(artifactInput: AbstractInput) {
        // No parsing implemented; timestamps are expected as structured records.
    }

    /** Serialize a record with access/modified/changed times to timeline entries. */
    fun serialize(record: Map<String, Any?>): List<Map<String, Any?>> {
        val entries = mutableListOf<Map<String, Any?>>()
        val seen = mutableSetOf<Any?>()
        val at = record["access_time"]
        val ct = record["changed_time"]
        val mt = record["modified_time"]
        for (t in listOf(at, ct, mt)) {
            if (t == null || seen.contains(t)) continue
            seen.add(t)
            val macb = buildString {
                append(if (t == mt) 'M' else '-')
                append(if (t == at) 'A' else '-')
                append(if (t == ct) 'C' else '-')
                append('-')
            }
            var msg = record["path"] as? String ?: ""
            val context = record["context"] as? String
            if (!context.isNullOrEmpty()) {
                msg += " ($context)"
            }
            entries.add(
                mapOf(
                    "timestamp" to t,
                    "module" to this::class.java.simpleName,
                    "event" to macb,
                    "data" to msg,
                ),
            )
        }
        return entries
    }
}
