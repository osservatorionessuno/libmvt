package org.osservatorionessuno.libmvt.ios.sysdiagnose.artifacts

import org.osservatorionessuno.libmvt.common.AbstractInput
import org.osservatorionessuno.libmvt.ios.sysdiagnose.SysdiagnoseArtifact
import org.osservatorionessuno.libmvt.ios.sysdiagnose.parse.SystemVersionRecord
import org.osservatorionessuno.libmvt.ios.sysdiagnose.parse.SystemVersionParser

class SystemVersion : SysdiagnoseArtifact() {
    var parsedRecord: SystemVersionRecord? = null
        private set

    override fun paths(): List<String> = listOf(
        "**/SystemVersion.plist",
        "**/systemversion.plist",
    )

    override fun parse(artifactInput: AbstractInput) {
        // ponytail: XML plist only; binary bplist returns empty record.
        val record = SystemVersionParser.parseXml(artifactInput.readUtf8())
        parsedRecord = record
        emit(record)
    }
}
