package org.osservatorionessuno.libmvt.android.artifacts

import org.osservatorionessuno.libmvt.common.AbstractInput
import org.osservatorionessuno.libmvt.common.Detection
import org.osservatorionessuno.libmvt.common.DetectionType

/** Parser for SELinux status files. */
class SELinux : AndroidArtifact() {
    override fun paths(): List<String> {
        return listOf("selinux.txt")
    }

    override fun parse(artifactInput: AbstractInput) {
        val content = StringBuilder()
        forEachLine(artifactInput.inputStream) { line ->
            if (content.isNotEmpty()) content.append('\n')
            content.append(line)
        }
        val status = content.toString().trim().lowercase()
        perRecord { emit(mapOf("status" to status)) }
    }

    override fun checkRecord(record: Any) {
        val status = (record as? Map<*, *>)?.get("status") as? String ?: ""
        if (status != "enforcing") {
            detected.add(Detection(DetectionType.SELINUX_STATUS, status))
        }
    }
}
