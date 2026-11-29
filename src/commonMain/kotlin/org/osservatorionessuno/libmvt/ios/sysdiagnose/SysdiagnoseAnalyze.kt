package org.osservatorionessuno.libmvt.ios.sysdiagnose

import org.osservatorionessuno.libmvt.common.AbstractInput
import org.osservatorionessuno.libmvt.common.Artifact
import org.osservatorionessuno.libmvt.common.Detection
import org.osservatorionessuno.libmvt.common.DetectionType
import org.osservatorionessuno.libmvt.common.Indicators
import org.osservatorionessuno.libmvt.common.StringResolver
import org.osservatorionessuno.libmvt.common.logging.LogUtils

/** Shared per-path module dispatch used by JVM and Native runners. */
internal fun analyzeSysdiagnosePath(
    relative: String,
    input: AbstractInput,
    indices: List<Int>,
    stringResolver: StringResolver,
    indicators: Indicators?,
): Map<String, Artifact> {
    val failures = ArrayList<Detection>()
    var merged: Artifact? = null
    LogUtils.d(TAG, "Parsing $relative with modules $indices")
    for (index in indices) {
        val module = SysdiagnoseModuleRegistry.create(index)
        module.stringResolver = stringResolver
        module.setIndicators(indicators)
        try {
            LogUtils.d(TAG, "Running ${module::class.simpleName ?: "module"} on $relative")
            module.parse(input)
            module.checkIndicators()
        } catch (t: Throwable) {
            LogUtils.e(TAG, "Module failed on $relative: ${t.message}", t)
            failures.add(
                Detection(
                    DetectionType.ARTIFACT_PARSE_FAILED,
                    module::class.simpleName ?: "module",
                    t.message ?: t.toString(),
                ),
            )
        }
        if (merged == null) {
            merged = module
        } else {
            merged.merge(module)
        }
    }
    val carrier = merged ?: SkippedSysdiagnoseArtifact().also { it.setIndicators(indicators) }
    carrier.detected.addAll(failures)
    if (carrier.recordCount == 0L && carrier.detected.isEmpty()) {
        LogUtils.d(TAG, "Parsed $relative with no records or detections")
    }
    return mapOf(relative to carrier)
}

private class SkippedSysdiagnoseArtifact : SysdiagnoseArtifact() {
    override fun paths(): List<String> = emptyList()
    override fun parse(artifactInput: AbstractInput) = Unit
}

internal const val TAG = "SysdiagnoseRunner"
