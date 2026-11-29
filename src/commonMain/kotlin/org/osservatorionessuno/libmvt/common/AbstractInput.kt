package org.osservatorionessuno.libmvt.common

/**
 * One acquisition file: a relative [path] and a reopenable/readable byte source.
 * Peak memory must not scale with unbounded artifact size — prefer [forEachLine].
 */
abstract class AbstractInput(
    @kotlin.jvm.JvmField
    val path: String,
) {
    /**
     * Invokes [block] for each UTF-8 line. Lines longer than [maxLineLength] are truncated
     * (untrusted input ceiling).
     */
    abstract fun forEachLine(
        maxLineLength: Int = DEFAULT_MAX_LINE,
        block: (String) -> Unit,
    )

    /** Reads the whole artifact as UTF-8, refusing payloads larger than [maxBytes]. */
    abstract fun readUtf8(maxBytes: Long = DEFAULT_MAX_BYTES): String

    /** Reads the whole artifact as bytes, refusing payloads larger than [maxBytes]. */
    abstract fun readBytes(maxBytes: Long = DEFAULT_MAX_BYTES): ByteArray

    companion object {
        const val DEFAULT_MAX_BYTES: Long = 32L * 1024 * 1024
        const val DEFAULT_MAX_LINE: Int = 1_000_000
    }
}
