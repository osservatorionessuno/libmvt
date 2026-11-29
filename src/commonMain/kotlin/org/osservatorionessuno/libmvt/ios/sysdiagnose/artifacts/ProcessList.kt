package org.osservatorionessuno.libmvt.ios.sysdiagnose.artifacts

import org.osservatorionessuno.libmvt.common.AbstractInput
import org.osservatorionessuno.libmvt.common.Indicators.IndicatorType
import org.osservatorionessuno.libmvt.ios.sysdiagnose.SysdiagnoseArtifact
import org.osservatorionessuno.libmvt.ios.sysdiagnose.parse.ProcessListParser
import org.osservatorionessuno.libmvt.ios.sysdiagnose.parse.ProcessListRecord

class ProcessList : SysdiagnoseArtifact() {
    override fun paths(): List<String> = listOf(
        "**/ps.txt",
        "**/ps.log",
        "ps",
    )

    override fun parse(artifactInput: AbstractInput) {
        artifactInput.forEachLine { line ->
            ProcessListParser.parseLine(line)?.let { emit(it) }
        }
    }

    override fun checkRecord(record: Any) {
        val rec = record as? ProcessListRecord ?: return
        val ind = indicators ?: return
        detected.addAll(ind.matchString(rec.name, IndicatorType.PROCESS))
        detected.addAll(ind.matchString(rec.name, IndicatorType.APP_ID))
        rec.path?.let { detected.addAll(ind.matchString(it, IndicatorType.FILE_PATH)) }
    }
}
