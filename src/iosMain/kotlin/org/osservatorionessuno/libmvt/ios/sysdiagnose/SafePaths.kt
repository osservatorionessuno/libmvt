@file:OptIn(kotlinx.cinterop.ExperimentalForeignApi::class)

package org.osservatorionessuno.libmvt.ios.sysdiagnose

import platform.Foundation.NSFileManager
import platform.Foundation.NSURL

/**
 * Path helpers that keep reads under an acquisition root (no write, no link escape).
 */
internal object SafePaths {
    fun isSafeRelativePath(path: String): Boolean {
        val normalized = path.replace('\\', '/')
        if (normalized.startsWith("/") || normalized.startsWith("~")) return false
        val parts = normalized.split('/').filter { it.isNotEmpty() }
        return parts.none { it == "." || it == ".." }
    }

    fun resolveUnderRoot(rootAbsolute: String, relative: String): String? {
        val normalizedRel = relative.replace('\\', '/')
        if (!isSafeRelativePath(normalizedRel)) return null

        val rootUrl = NSURL.fileURLWithPath(rootAbsolute, isDirectory = true).URLByResolvingSymlinksInPath
            ?: return null
        val childUrl = NSURL.fileURLWithPath(normalizedRel, relativeToURL = rootUrl)
            .URLByResolvingSymlinksInPath ?: return null

        val rootPath = rootUrl.path ?: return null
        val childPath = childUrl.path ?: return null
        if (childPath != rootPath && !childPath.startsWith("$rootPath/")) return null
        return childPath
    }

    fun listFilesRecursively(rootAbsolute: String): List<Pair<String, String>> {
        val fm = NSFileManager.defaultManager
        val rootUrl = NSURL.fileURLWithPath(rootAbsolute, isDirectory = true)
            .URLByResolvingSymlinksInPath ?: return emptyList()
        val rootPath = rootUrl.path ?: return emptyList()
        val out = ArrayList<Pair<String, String>>()
        walk(fm, rootPath, rootPath, out)
        return out
    }

    private fun walk(
        fm: NSFileManager,
        rootPath: String,
        dirPath: String,
        out: MutableList<Pair<String, String>>,
    ) {
        val contents = fm.contentsOfDirectoryAtPath(dirPath, error = null) ?: return
        for (nameObj in contents) {
            val name = nameObj as? String ?: continue
            if (name == ".." || name == ".") continue
            val childPath = "$dirPath/$name"
            val attrs = fm.attributesOfItemAtPath(childPath, error = null) ?: continue
            val type = attrs["NSFileType"] as? String ?: continue
            when (type) {
                "NSFileTypeDirectory" -> walk(fm, rootPath, childPath, out)
                "NSFileTypeRegular" -> {
                    if (!childPath.startsWith("$rootPath/") && childPath != rootPath) continue
                    val relative = childPath.removePrefix(rootPath).trimStart('/')
                    if (relative.isNotEmpty()) out.add(relative to childPath)
                }
                else -> Unit // skip symlinks and specials
            }
        }
    }
}
