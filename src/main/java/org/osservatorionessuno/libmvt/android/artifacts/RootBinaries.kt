package org.osservatorionessuno.libmvt.android.artifacts

import org.json.JSONArray
import org.json.JSONException
import org.json.JSONTokener
import org.osservatorionessuno.libmvt.common.AbstractInput
import org.osservatorionessuno.libmvt.common.Detection
import org.osservatorionessuno.libmvt.common.DetectionType
import org.osservatorionessuno.libmvt.common.Utils
import java.io.IOException
import java.io.InputStream

/**
 * TODO
 */
class RootBinaries : AndroidArtifact() {

    override fun paths(): List<String> = listOf("root_binaries.json", "root_binaries.jsonl")

    override fun parse(artifactInput: AbstractInput) {
        try {
            parseByExtension(artifactInput, ::parseJson, ::parseJsonl)
        } catch (e: JSONException) {
            throw IOException(e)
        } catch (e: IOException) {
            throw e
        } catch (e: Exception) {
            throw IOException(e)
        }
    }

    private fun parseJsonl(input: InputStream) {
        // Stream one JSON string (path) per line; a bad line is skipped.
        forEachLine(input) { line ->
            val trimmed = line.trim()
            if (trimmed.isEmpty()) return@forEachLine
            perRecord {
                val path = JSONTokener(trimmed).nextValue() as String
                if (path.isNotEmpty()) emit(path)
            }
        }
    }

    // A JSON array (androidqf root_binaries.json) has to be read whole; the line-streaming path is parseJsonl.
    @Suppress("DEPRECATION")
    private fun parseJson(input: InputStream) {
        val content = collectText(input)
        if (content.trim().isEmpty()) {
            return
        }
        val entries = try {
            JSONArray(content)
        } catch (e: JSONException) {
            throw IOException(e)
        }
        for (idx in 0 until entries.length()) {
            perRecord { emit(entries.getString(idx)) }
        }
    }

    override fun checkRecord(record: Any) {
        val path = record as? String ?: return
        if (path.trim().isEmpty()) return

        // Extract binary name from path
        val parts = path.replace("\\", "/").split("/")
        val binaryName = parts[parts.size - 1].lowercase()

        // If a description is found, than the binary is known, otherwise it is unknown.
        val description = Utils.ROOT_BINARIES[binaryName] ?: "unknown root file"
        detected.add(Detection(DetectionType.ROOT_BINARIES, path, description))
    }
}
