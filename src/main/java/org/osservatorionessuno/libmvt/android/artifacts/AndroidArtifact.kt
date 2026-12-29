package org.osservatorionessuno.libmvt.android.artifacts

import org.osservatorionessuno.libmvt.common.Artifact
import org.osservatorionessuno.libmvt.common.StringResolver
import org.osservatorionessuno.libmvt.common.logging.LogUtils
import java.io.InputStream
import java.io.IOException
import java.util.concurrent.CancellationException
import java.util.function.Consumer

abstract class AndroidArtifact : Artifact() {

    var stringResolver: StringResolver? = null
        @JvmName("setStringResolver") set


    protected fun getString(name: String): String =
        stringResolver?.get(name) ?: ""

    abstract fun paths(): List<String>

    /**
     * Runs [block] for one record (line, row or JSON element). A corrupted record must not
     * abort the artifact: a failure is logged and counted, and parsing continues with the
     * next record. Interruption and cancellation still propagate.
     */
    protected fun perRecord(block: () -> Unit) {
        try {
            block()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            if (Thread.currentThread().isInterrupted) throw e
            skippedRecords++
            LogUtils.w(javaClass.simpleName, "Skipping malformed record: $e")
        }
    }

    @Deprecated("Use forEachLine instead")
    @Throws(IOException::class)
    protected fun collectText(content: InputStream): String {
        return content.bufferedReader(Charsets.UTF_8).use { it.readText() }
    }

    @Deprecated("Use forEachLine instead")
    @Throws(IOException::class)
    protected fun collectLines(content: InputStream): List<String> {
        return content.bufferedReader(Charsets.UTF_8).useLines { it.toList() }
    }

    @Throws(Exception::class)
    protected fun parseByExtension(
        artifactInput: org.osservatorionessuno.libmvt.common.AbstractInput,
        json: StreamParser,
        jsonl: StreamParser,
    ) {
        when {
            artifactInput.path.endsWith(".jsonl") -> jsonl.parse(artifactInput.inputStream)
            artifactInput.path.endsWith(".json") -> json.parse(artifactInput.inputStream)
            else -> throw IOException("Unsupported file type: ${artifactInput.path}")
        }
    }

    fun interface StreamParser {
        @Throws(Exception::class)
        fun parse(input: InputStream)
    }

    // Kotlin version of forEachLine
    @Throws(IOException::class)
    protected fun forEachLine(content: InputStream, block: (String) -> Unit) {
        content.bufferedReader(Charsets.UTF_8).useLines { lines ->
            lines.forEach(block)
        }
    }

    // Java 8 compatible version of forEachLine
    @Throws(IOException::class)
    protected fun forEachLine(content: InputStream, block: Consumer<String>) {
        forEachLine(content) { block.accept(it) }
    }

    /**
     * Invokes [block] for each line in a dumpsys section starting at [startPrefix]
     * until the 79-dash delimiter. Returns whether the section was found.
     */
    @Throws(IOException::class)
    protected fun extractDumpsysSection(content: InputStream, startPrefix: String, block: Consumer<String>): Boolean {
        var inSection = false
        content.bufferedReader(Charsets.UTF_8).useLines { lines ->
            for (line in lines) {
                if (!inSection) {
                    if (line.trimStart().startsWith("DUMP OF SERVICE ") &&
                        line.contains(startPrefix)
                    ) {
                        inSection = true
                        block.accept(line)
                    }
                } else {
                    if (line.contains(SECTION_DELIMITER)) {
                        break
                    }
                    block.accept(line)
                }
            }
        }
        return inSection
    }

    // Kotlin version of extractDumpsysSection
    @Throws(IOException::class)
    protected fun extractDumpsysSection(content: InputStream, startPrefix: String, block: (String) -> Unit): Boolean {
        return extractDumpsysSection(content, startPrefix, Consumer { block(it) })
    }

    private companion object {
        /** The 79-dash delimiter dumpsys prints between service sections. */
        val SECTION_DELIMITER = "-".repeat(79)
    }
}
