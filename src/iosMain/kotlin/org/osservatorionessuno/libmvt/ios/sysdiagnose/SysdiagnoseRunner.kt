@file:OptIn(kotlinx.cinterop.ExperimentalForeignApi::class)

package org.osservatorionessuno.libmvt.ios.sysdiagnose

import org.osservatorionessuno.libmvt.common.Artifact
import org.osservatorionessuno.libmvt.common.Indicators
import org.osservatorionessuno.libmvt.common.StringResolver
import platform.Foundation.NSFileManager
import platform.Foundation.NSURL

/**
 * Parse-only runner for an already-unpacked sysdiagnose directory.
 *
 * Threat model: the tree is untrusted. No network, no disk writes, no symlink follow
 * outside [rootPath].
 */
class SysdiagnoseRunner(private val stringResolver: StringResolver) {
    private var indicators: Indicators? = null

    fun setIndicators(indicators: Indicators?) {
        this.indicators = indicators
        this.indicators?.setStringResolver(stringResolver)
    }

    fun analyzeTarGz(archivePath: String): Map<String, Artifact> =
        analyzeTarGzSysdiagnose(
            archivePath = archivePath,
            stringResolver = stringResolver,
            indicators = indicators,
        )

    /**
     * Analyze an unpacked sysdiagnose root. Returns relative-path → merged artifact findings.
     */
    fun analyzeDirectory(rootPath: String): Map<String, Artifact> {
        val fm = NSFileManager.defaultManager
        val attrs = fm.attributesOfItemAtPath(rootPath, error = null)
            ?: throw IllegalArgumentException("Sysdiagnose root does not exist: $rootPath")
        if (attrs["NSFileType"] as? String != "NSFileTypeDirectory") {
            throw IllegalArgumentException("Sysdiagnose root is not a directory: $rootPath")
        }

        val rootAbsolute = NSURL.fileURLWithPath(rootPath, isDirectory = true)
            .URLByResolvingSymlinksInPath
            ?.path
            ?: throw IllegalArgumentException("Cannot resolve sysdiagnose root: $rootPath")

        val results = LinkedHashMap<String, Artifact>()
        for ((relative, absolute) in SafePaths.listFilesRecursively(rootAbsolute)) {
            val indices = SysdiagnoseModuleRegistry.findModuleIndices(relative)
            if (indices.isEmpty()) continue
            results.putAll(
                analyzeSysdiagnosePath(
                    relative = relative,
                    input = FileAbstractInput(relative, absolute),
                    indices = indices,
                    stringResolver = stringResolver,
                    indicators = indicators,
                ),
            )
        }
        return results
    }
}
