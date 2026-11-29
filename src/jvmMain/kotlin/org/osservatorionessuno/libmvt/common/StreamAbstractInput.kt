package org.osservatorionessuno.libmvt.common

import java.io.ByteArrayOutputStream
import java.io.InputStream

/**
 * JVM [AbstractInput] backed by a single-shot [InputStream].
 * Callers that need the raw stream (APK zip, protobuf) use [inputStream] or [asInputStream].
 */
open class StreamAbstractInput(
    path: String,
    @JvmField val inputStream: InputStream,
) : AbstractInput(path) {

    override fun forEachLine(maxLineLength: Int, block: (String) -> Unit) {
        inputStream.bufferedReader(Charsets.UTF_8).useLines { lines ->
            for (line in lines) {
                block(if (line.length > maxLineLength) line.substring(0, maxLineLength) else line)
            }
        }
    }

    override fun readUtf8(maxBytes: Long): String =
        readBytes(maxBytes).toString(Charsets.UTF_8)

    override fun readBytes(maxBytes: Long): ByteArray {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(8192)
        var total = 0L
        while (true) {
            val n = inputStream.read(buf)
            if (n < 0) break
            total += n
            if (total > maxBytes) {
                throw IllegalArgumentException(
                    "Artifact exceeds max read size of $maxBytes bytes: $path",
                )
            }
            out.write(buf, 0, n)
        }
        return out.toByteArray()
    }
}

/** Resolve the JVM stream from a [AbstractInput] produced by ForensicRunner. */
fun AbstractInput.asInputStream(): InputStream =
    (this as? StreamAbstractInput)?.inputStream
        ?: error("AbstractInput is not stream-backed: $path")
