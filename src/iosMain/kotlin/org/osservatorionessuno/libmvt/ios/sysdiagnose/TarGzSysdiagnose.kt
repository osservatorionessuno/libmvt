@file:OptIn(kotlinx.cinterop.ExperimentalForeignApi::class)

package org.osservatorionessuno.libmvt.ios.sysdiagnose

import kotlinx.cinterop.ByteVar
import kotlinx.cinterop.addressOf
import kotlinx.cinterop.allocArray
import kotlinx.cinterop.memScoped
import kotlinx.cinterop.usePinned
import org.osservatorionessuno.libmvt.common.AbstractInput
import org.osservatorionessuno.libmvt.common.logging.LogUtils
import platform.posix.memcpy
import platform.zlib.gzFile
import platform.zlib.gzclose
import platform.zlib.gzopen
import platform.zlib.gzread

internal fun analyzeTarGzSysdiagnose(
    archivePath: String,
    stringResolver: org.osservatorionessuno.libmvt.common.StringResolver,
    indicators: org.osservatorionessuno.libmvt.common.Indicators?,
): Map<String, org.osservatorionessuno.libmvt.common.Artifact> {
    val results = LinkedHashMap<String, org.osservatorionessuno.libmvt.common.Artifact>()
    LogUtils.d(TAG, "Scanning sysdiagnose tar.gz: $archivePath")
    val reader = GzipTarReader.open(archivePath)
    try {
        while (true) {
            val entry = reader.nextEntry() ?: break
            if (!entry.isFile) {
                reader.skipEntry()
                continue
            }
            if (!SafePaths.isSafeRelativePath(entry.path)) {
                LogUtils.d(TAG, "Skipping unsafe tar entry: ${entry.path}")
                reader.skipEntry()
                continue
            }
            val indices = SysdiagnoseModuleRegistry.findModuleIndices(entry.path)
            if (indices.isEmpty()) {
                reader.skipEntry()
                continue
            }
            LogUtils.d(TAG, "Matched tar entry: ${entry.path} -> modules $indices")
            val bytes = reader.readEntryBytes(AbstractInput.DEFAULT_MAX_BYTES)
            results.putAll(
                analyzeSysdiagnosePath(
                    relative = entry.path,
                    input = ByteArrayAbstractInput(entry.path, bytes),
                    indices = indices,
                    stringResolver = stringResolver,
                    indicators = indicators,
                ),
            )
        }
    } finally {
        reader.close()
    }
    LogUtils.d(TAG, "Sysdiagnose tar.gz matched ${results.size} file(s)")
    return results
}

private class ByteArrayAbstractInput(
    relativePath: String,
    private val bytes: ByteArray,
) : AbstractInput(relativePath) {
    override fun forEachLine(maxLineLength: Int, block: (String) -> Unit) {
        val text = bytes.decodeToString()
        for (raw in text.split('\n')) {
            val line = if (raw.endsWith('\r')) raw.dropLast(1) else raw
            block(if (line.length > maxLineLength) line.substring(0, maxLineLength) else line)
        }
    }

    override fun readUtf8(maxBytes: Long): String =
        readBytes(maxBytes).decodeToString()

    override fun readBytes(maxBytes: Long): ByteArray {
        if (bytes.size.toLong() > maxBytes) {
            throw IllegalArgumentException(
                "Artifact exceeds max read size of $maxBytes bytes: $path",
            )
        }
        return bytes
    }
}

private data class TarEntry(
    val path: String,
    val size: Long,
    val isFile: Boolean,
)

private class GzipTarReader private constructor(
    private val gz: gzFile?,
) {
    private var remainingEntryBytes: Long = 0
    private var remainingPaddingBytes: Long = 0

    fun nextEntry(): TarEntry? {
        skipEntry()
        val header = readExactly(TAR_BLOCK_SIZE) ?: return null
        if (header.all { it == 0.toByte() }) return null

        val name = parseString(header, 0, 100)
        val prefix = parseString(header, 345, 155)
        val path = if (prefix.isEmpty()) name else "$prefix/$name"
        val size = parseOctal(header, 124, 12)
        val typeFlag = header[156].toInt().toChar()
        val isFile = typeFlag == '\u0000' || typeFlag == '0'

        remainingEntryBytes = size
        remainingPaddingBytes = ((TAR_BLOCK_SIZE - (size % TAR_BLOCK_SIZE)) % TAR_BLOCK_SIZE)
        return TarEntry(path = path, size = size, isFile = isFile)
    }

    fun readEntryBytes(maxBytes: Long): ByteArray {
        if (remainingEntryBytes > maxBytes) {
            skipEntry()
            throw IllegalArgumentException("Tar entry exceeds max read size of $maxBytes bytes")
        }
        val size = remainingEntryBytes.toInt()
        val bytes = if (size == 0) ByteArray(0) else readExactly(size) ?: ByteArray(0)
        remainingEntryBytes = 0
        skipPadding()
        return bytes
    }

    fun skipEntry() {
        if (remainingEntryBytes > 0) {
            discard(remainingEntryBytes)
            remainingEntryBytes = 0
        }
        skipPadding()
    }

    fun close() {
        gz?.let { gzclose(it) }
    }

    private fun skipPadding() {
        if (remainingPaddingBytes > 0) {
            discard(remainingPaddingBytes)
            remainingPaddingBytes = 0
        }
    }

    private fun discard(count: Long) {
        var left = count
        while (left > 0) {
            val chunk = minOf(left, DISCARD_BUFFER_SIZE.toLong()).toInt()
            if (readChunk(chunk) == null) break
            left -= chunk
        }
    }

    private fun readExactly(count: Int): ByteArray? {
        val out = ByteArray(count)
        var offset = 0
        while (offset < count) {
            val chunk = readChunk(count - offset) ?: return null
            chunk.copyInto(out, destinationOffset = offset)
            offset += chunk.size
        }
        return out
    }

    private fun readChunk(count: Int): ByteArray? = memScoped {
        val buffer = allocArray<ByteVar>(count)
        val read = gzread(gz, buffer, count.convert())
        if (read <= 0) {
            null
        } else {
            ByteArray(read).also { out ->
                out.usePinned { pinned ->
                    memcpy(pinned.addressOf(0), buffer, read.toULong())
                }
            }
        }
    }

    companion object {
        fun open(path: String): GzipTarReader {
            val gz = gzopen(path, "rb")
                ?: throw IllegalArgumentException("Cannot open $path")
            return GzipTarReader(gz)
        }

        private fun parseString(header: ByteArray, offset: Int, length: Int): String =
            header.copyOfRange(offset, offset + length)
                .takeWhile { it != 0.toByte() }
                .toByteArray()
                .decodeToString()
                .trim()

        private fun parseOctal(header: ByteArray, offset: Int, length: Int): Long {
            val raw = parseString(header, offset, length).trim().trim('\u0000').trim()
            if (raw.isEmpty()) return 0L
            return raw.toLongOrNull(8) ?: 0L
        }
    }
}

private fun Int.convert(): UInt = toUInt()

private const val TAR_BLOCK_SIZE = 512
private const val DISCARD_BUFFER_SIZE = 8192
