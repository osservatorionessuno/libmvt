package org.osservatorionessuno.libmvt.ios.sysdiagnose

import org.osservatorionessuno.libmvt.common.AbstractInput
import org.osservatorionessuno.libmvt.common.Artifact
import org.osservatorionessuno.libmvt.common.Indicators
import org.osservatorionessuno.libmvt.common.StringResolver
import org.osservatorionessuno.libmvt.common.logging.LogUtils
import org.apache.commons.compress.archivers.tar.TarArchiveInputStream
import org.apache.commons.compress.compressors.gzip.GzipCompressorInputStream
import java.io.BufferedInputStream
import java.io.File
import java.io.FileInputStream
import java.io.IOException
import java.io.InputStream
import java.nio.file.FileVisitResult
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.SimpleFileVisitor
import java.nio.file.attribute.BasicFileAttributes

/**
 * Parse-only runner for an already-unpacked sysdiagnose directory (JVM / CLI).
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

    fun analyzeDirectory(root: File): Map<String, Artifact> =
        analyzeDirectory(root.absolutePath)

    fun analyzeTarGz(archive: File): Map<String, Artifact> {
        if (!archive.isFile) {
            throw IllegalArgumentException("Sysdiagnose archive is not a file: ${archive.path}")
        }
        LogUtils.d(TAG, "Scanning sysdiagnose tar.gz: ${archive.absolutePath}")

        val wanted = LinkedHashSet<String>()
        openTarGz(archive).use { tar ->
            while (true) {
                val entry = tar.nextTarEntry ?: break
                val normalized = entry.name.replace('\\', '/')
                if (!entry.isFile || shouldSkip(normalized)) continue
                if (!isSafeRelativePath(normalized)) {
                    LogUtils.d(TAG, "Skipping unsafe tar entry: $normalized")
                    continue
                }
                val indices = SysdiagnoseModuleRegistry.findModuleIndices(normalized)
                if (indices.isNotEmpty()) {
                    LogUtils.d(TAG, "Matched tar entry: $normalized -> modules $indices")
                    wanted.add(normalized)
                }
            }
        }

        val results = LinkedHashMap<String, Artifact>()
        for (relative in wanted) {
            val indices = SysdiagnoseModuleRegistry.findModuleIndices(relative)
            if (indices.isEmpty()) continue
            results.putAll(
                analyzeSysdiagnosePath(
                    relative = relative,
                    input = TarEntryAbstractInput(relative) { openTarEntry(archive, relative) },
                    indices = indices,
                    stringResolver = stringResolver,
                    indicators = indicators,
                ),
            )
        }
        LogUtils.d(TAG, "Sysdiagnose tar.gz matched ${results.size} file(s)")
        return results
    }

    /**
     * Analyze an unpacked sysdiagnose root. Returns relative-path → merged artifact findings.
     */
    fun analyzeDirectory(rootPath: String): Map<String, Artifact> {
        val root = File(rootPath).canonicalFile
        if (!root.isDirectory) {
            throw IllegalArgumentException("Sysdiagnose root is not a directory: $rootPath")
        }
        LogUtils.d(TAG, "Scanning sysdiagnose directory: ${root.absolutePath}")

        val results = LinkedHashMap<String, Artifact>()
        for ((relative, absolute) in listFilesRecursively(root)) {
            val indices = SysdiagnoseModuleRegistry.findModuleIndices(relative)
            if (indices.isEmpty()) continue
            LogUtils.d(TAG, "Matched file: $relative -> modules $indices")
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
        LogUtils.d(TAG, "Sysdiagnose directory matched ${results.size} file(s)")
        return results
    }

    private fun listFilesRecursively(root: File): List<Pair<String, String>> {
        val rootPath = root.toPath()
        val out = ArrayList<Pair<String, String>>()
        Files.walkFileTree(
            rootPath,
            object : SimpleFileVisitor<Path>() {
                override fun visitFile(file: Path, attrs: BasicFileAttributes): FileVisitResult {
                    if (!attrs.isRegularFile) return FileVisitResult.CONTINUE
                    // Do not follow symlinks outside the root: skip symlink files.
                    if (attrs.isSymbolicLink || Files.isSymbolicLink(file)) {
                        return FileVisitResult.CONTINUE
                    }
                    val absolute = file.toAbsolutePath().normalize()
                    if (!absolute.startsWith(rootPath)) return FileVisitResult.CONTINUE
                    val relative = rootPath.relativize(absolute).toString().replace('\\', '/')
                    if (".." in relative.split('/')) return FileVisitResult.CONTINUE
                    out.add(relative to absolute.toString())
                    return FileVisitResult.CONTINUE
                }

                override fun preVisitDirectory(dir: Path, attrs: BasicFileAttributes): FileVisitResult {
                    if (dir != rootPath && Files.isSymbolicLink(dir)) {
                        return FileVisitResult.SKIP_SUBTREE
                    }
                    return FileVisitResult.CONTINUE
                }

                override fun visitFileFailed(file: Path, exc: IOException): FileVisitResult =
                    FileVisitResult.CONTINUE
            },
        )
        return out
    }

    private fun shouldSkip(path: String): Boolean =
        path.split('/').any { it == "." || it == ".." }

    private fun isSafeRelativePath(path: String): Boolean =
        !path.startsWith("/") && !shouldSkip(path)

    private fun openTarGz(file: File): TarArchiveInputStream =
        TarArchiveInputStream(
            GzipCompressorInputStream(
                BufferedInputStream(FileInputStream(file)),
            ),
        )

    private fun openTarEntry(file: File, wantedPath: String): InputStream {
        val tar = openTarGz(file)
        while (true) {
            val entry = tar.nextTarEntry ?: break
            val normalized = entry.name.replace('\\', '/')
            if (entry.isFile && normalized == wantedPath) {
                return tar
            }
        }
        tar.close()
        throw IOException("$wantedPath is no longer in the tar.gz")
    }
}

private const val TAG = "SysdiagnoseRunner"

private class FileAbstractInput(
    relativePath: String,
    private val absolutePath: String,
) : AbstractInput(relativePath) {

    override fun forEachLine(maxLineLength: Int, block: (String) -> Unit) {
        File(absolutePath).bufferedReader(Charsets.UTF_8).useLines { lines ->
            for (line in lines) {
                block(if (line.length > maxLineLength) line.substring(0, maxLineLength) else line)
            }
        }
    }

    override fun readUtf8(maxBytes: Long): String =
        readBytes(maxBytes).toString(Charsets.UTF_8)

    override fun readBytes(maxBytes: Long): ByteArray {
        val file = File(absolutePath)
        val length = file.length()
        if (length > maxBytes) {
            throw IllegalArgumentException(
                "Artifact exceeds max read size of $maxBytes bytes: $path",
            )
        }
        return file.readBytes()
    }
}

private class TarEntryAbstractInput(
    relativePath: String,
    private val openStream: () -> InputStream,
) : AbstractInput(relativePath) {

    override fun forEachLine(maxLineLength: Int, block: (String) -> Unit) {
        openStream().bufferedReader(Charsets.UTF_8).useLines { lines ->
            for (line in lines) {
                block(if (line.length > maxLineLength) line.substring(0, maxLineLength) else line)
            }
        }
    }

    override fun readUtf8(maxBytes: Long): String =
        readBytes(maxBytes).toString(Charsets.UTF_8)

    override fun readBytes(maxBytes: Long): ByteArray =
        openStream().use { stream ->
            val bytes = stream.readBytes()
            if (bytes.size.toLong() > maxBytes) {
                throw IllegalArgumentException(
                    "Artifact exceeds max read size of $maxBytes bytes: $path",
                )
            }
            bytes
        }
}
