@file:OptIn(kotlinx.cinterop.ExperimentalForeignApi::class)

package org.osservatorionessuno.libmvt.ios.sysdiagnose

import kotlinx.cinterop.addressOf
import kotlinx.cinterop.usePinned
import org.osservatorionessuno.libmvt.common.AbstractInput
import platform.Foundation.NSData
import platform.Foundation.dataWithContentsOfFile
import platform.posix.memcpy

/**
 * Read-only file-backed [AbstractInput]. Never writes; refuses to read past [maxBytes].
 */
class FileAbstractInput(
    relativePath: String,
    private val absolutePath: String,
) : AbstractInput(relativePath) {

    override fun forEachLine(maxLineLength: Int, block: (String) -> Unit) {
        val text = readUtf8()
        for (raw in text.split('\n')) {
            val line = if (raw.endsWith('\r')) raw.dropLast(1) else raw
            block(if (line.length > maxLineLength) line.substring(0, maxLineLength) else line)
        }
    }

    override fun readUtf8(maxBytes: Long): String =
        readBytes(maxBytes).decodeToString()

    override fun readBytes(maxBytes: Long): ByteArray {
        val data = NSData.dataWithContentsOfFile(absolutePath)
            ?: throw IllegalArgumentException("Cannot open $absolutePath")
        val length = data.length.toLong()
        if (length > maxBytes) {
            throw IllegalArgumentException(
                "Artifact exceeds max read size of $maxBytes bytes: $path",
            )
        }
        val size = length.toInt()
        if (size == 0) return ByteArray(0)
        val out = ByteArray(size)
        out.usePinned { pinned ->
            memcpy(pinned.addressOf(0), data.bytes, size.toULong())
        }
        return out
    }
}
