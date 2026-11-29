package org.osservatorionessuno.libmvt.ios.sysdiagnose.artifacts

import org.osservatorionessuno.libmvt.common.AbstractInput
import org.osservatorionessuno.libmvt.common.Indicators.IndicatorType
import org.osservatorionessuno.libmvt.ios.sysdiagnose.SysdiagnoseArtifact
import org.osservatorionessuno.libmvt.ios.sysdiagnose.parse.CrashReportRecord
import org.osservatorionessuno.libmvt.ios.sysdiagnose.parse.CrashReportsParser

class CrashReports : SysdiagnoseArtifact() {
    override fun paths(): List<String> = listOf(
        "**/*.ips",
        "**/crashes/**/*.ips",
        "**/*.crash",
    )

    override fun parse(artifactInput: AbstractInput) {
        emit(CrashReportsParser.parse(artifactInput.readUtf8()))
    }

    override fun checkRecord(record: Any) {
        val rec = record as? CrashReportRecord ?: return
        val ind = indicators ?: return
        rec.process?.let {
            detected.addAll(ind.matchString(it, IndicatorType.PROCESS))
            detected.addAll(ind.matchString(it, IndicatorType.APP_ID))
        }
        rec.path?.let {
            detected.addAll(ind.matchString(it, IndicatorType.FILE_PATH))
            detected.addAll(ind.matchString(it.substringAfterLast('/'), IndicatorType.FILE_NAME))
        }
    }
}
