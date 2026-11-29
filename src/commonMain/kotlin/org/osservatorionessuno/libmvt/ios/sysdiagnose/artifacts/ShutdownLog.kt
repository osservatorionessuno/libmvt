package org.osservatorionessuno.libmvt.ios.sysdiagnose.artifacts

import org.osservatorionessuno.libmvt.common.AbstractInput
import org.osservatorionessuno.libmvt.common.Indicators.IndicatorType
import org.osservatorionessuno.libmvt.ios.sysdiagnose.SysdiagnoseArtifact
import org.osservatorionessuno.libmvt.ios.sysdiagnose.parse.ShutdownLogParser
import org.osservatorionessuno.libmvt.ios.sysdiagnose.parse.ShutdownLogRecord

class ShutdownLog : SysdiagnoseArtifact() {
    override fun paths(): List<String> = listOf(
        "**/shutdown.log",
        "**/shutdown.*.log",
    )

    override fun parse(artifactInput: AbstractInput) {
        for (record in ShutdownLogParser.parse(artifactInput.readUtf8())) {
            emit(record)
        }
    }

    override fun checkRecord(record: Any) {
        val rec = record as? ShutdownLogRecord ?: return
        val ind = indicators ?: return
        detected.addAll(ind.matchString(rec.client, IndicatorType.FILE_PATH))
        val name = rec.client.substringAfterLast('/')
        detected.addAll(ind.matchString(name, IndicatorType.PROCESS))
        detected.addAll(ind.matchString(name, IndicatorType.FILE_NAME))
    }
}
