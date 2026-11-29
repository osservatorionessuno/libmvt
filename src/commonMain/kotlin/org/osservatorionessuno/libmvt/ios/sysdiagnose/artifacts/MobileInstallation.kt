package org.osservatorionessuno.libmvt.ios.sysdiagnose.artifacts

import org.osservatorionessuno.libmvt.common.AbstractInput
import org.osservatorionessuno.libmvt.common.Indicators.IndicatorType
import org.osservatorionessuno.libmvt.ios.sysdiagnose.SysdiagnoseArtifact
import org.osservatorionessuno.libmvt.ios.sysdiagnose.parse.MobileInstallationParser
import org.osservatorionessuno.libmvt.ios.sysdiagnose.parse.MobileInstallationRecord

class MobileInstallation : SysdiagnoseArtifact() {
    override fun paths(): List<String> = listOf(
        "**/mobile_installation.log*",
        "**/MobileInstallation/**/*.log*",
    )

    override fun parse(artifactInput: AbstractInput) {
        artifactInput.forEachLine { line ->
            MobileInstallationParser.parseLine(line)?.let { emit(it) }
        }
    }

    override fun checkRecord(record: Any) {
        val rec = record as? MobileInstallationRecord ?: return
        val ind = indicators ?: return
        rec.bundleId?.let { detected.addAll(ind.matchString(it, IndicatorType.APP_ID)) }
        rec.path?.let {
            detected.addAll(ind.matchString(it, IndicatorType.FILE_PATH))
            detected.addAll(ind.matchString(it.substringAfterLast('/'), IndicatorType.FILE_NAME))
        }
        detected.addAll(ind.matchString(rec.line, IndicatorType.DOMAIN))
        detected.addAll(ind.matchString(rec.line, IndicatorType.URL))
    }
}
