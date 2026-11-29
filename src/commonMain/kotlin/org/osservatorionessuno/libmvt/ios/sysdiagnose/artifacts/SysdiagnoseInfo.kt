package org.osservatorionessuno.libmvt.ios.sysdiagnose.artifacts

import org.osservatorionessuno.libmvt.common.AbstractInput
import org.osservatorionessuno.libmvt.ios.sysdiagnose.SysdiagnoseArtifact
import org.osservatorionessuno.libmvt.ios.sysdiagnose.parse.SysdiagnoseInfoParser
import org.osservatorionessuno.libmvt.ios.sysdiagnose.parse.SysdiagnoseInfoRecord

class SysdiagnoseInfo : SysdiagnoseArtifact() {
    var parsedRecord: SysdiagnoseInfoRecord? = null
        private set

    override fun paths(): List<String> = listOf(
        "**/remotectl_dumpstate.txt",
    )

    override fun parse(artifactInput: AbstractInput) {
        val record = SysdiagnoseInfoParser.parse(artifactInput.readUtf8())
        parsedRecord = record
        emit(record)
    }
}
