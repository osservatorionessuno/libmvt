package org.osservatorionessuno.libmvt.ios.sysdiagnose

import org.osservatorionessuno.libmvt.common.PathGlob
import org.osservatorionessuno.libmvt.ios.sysdiagnose.artifacts.CrashReports
import org.osservatorionessuno.libmvt.ios.sysdiagnose.artifacts.MobileInstallation
import org.osservatorionessuno.libmvt.ios.sysdiagnose.artifacts.ProcessList
import org.osservatorionessuno.libmvt.ios.sysdiagnose.artifacts.ShutdownLog
import org.osservatorionessuno.libmvt.ios.sysdiagnose.artifacts.SysdiagnoseInfo
import org.osservatorionessuno.libmvt.ios.sysdiagnose.artifacts.SystemVersion

/**
 * Registry of sysdiagnose parsers and their declared path patterns (exact or glob).
 */
object SysdiagnoseModuleRegistry {

    private val factories: List<() -> SysdiagnoseArtifact> = listOf(
        { SysdiagnoseInfo() },
        { SystemVersion() },
        { MobileInstallation() },
        { CrashReports() },
        { ShutdownLog() },
        { ProcessList() },
    )

    private val exactPatterns: List<Pair<String, Int>>
    private val globPatterns: List<Pair<String, Int>>

    init {
        val exact = mutableListOf<Pair<String, Int>>()
        val glob = mutableListOf<Pair<String, Int>>()
        for ((index, factory) in factories.withIndex()) {
            for (pattern in factory().paths()) {
                if (PathGlob.isGlobPattern(pattern)) {
                    glob.add(pattern to index)
                } else {
                    exact.add(pattern to index)
                }
            }
        }
        exactPatterns = exact
        globPatterns = glob
    }

    fun create(index: Int): SysdiagnoseArtifact = factories[index]()

    fun findModuleIndices(path: String): List<Int> {
        val normalizedPath = path.replace('\\', '/')
        val fileName = normalizedPath.substringAfterLast('/')
        val indices = LinkedHashSet<Int>()
        for ((pattern, index) in exactPatterns) {
            if (pattern == normalizedPath || pattern == fileName) {
                indices.add(index)
            }
        }
        for ((pattern, index) in globPatterns) {
            if (PathGlob.matches(pattern, normalizedPath) || PathGlob.matches(pattern, fileName)) {
                indices.add(index)
            }
        }
        return indices.toList()
    }
}
