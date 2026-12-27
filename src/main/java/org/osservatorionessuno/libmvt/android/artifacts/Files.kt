package org.osservatorionessuno.libmvt.android.artifacts

import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject
import org.osservatorionessuno.libmvt.common.AbstractInput
import org.osservatorionessuno.libmvt.common.Detection
import org.osservatorionessuno.libmvt.common.DetectionType
import org.osservatorionessuno.libmvt.common.Indicators.IndicatorType
import java.io.BufferedInputStream
import java.io.IOException
import java.io.InputStream
import java.io.PushbackInputStream

/**
 * Parser for the list of all the files available on the devices
 */
class Files : AndroidArtifact() {

    override fun paths(): List<String> = listOf("files.json", "files.jsonl")

    override fun parse(artifactInput: AbstractInput) {
        try {
            parseByExtension(artifactInput, ::parseJson, ::parseJsonl)
        } catch (e: IOException) {
            throw e
        } catch (e: Exception) {
            throw IOException(e)
        }
    }

    private fun parseJsonl(input: InputStream) {
        streamLines(input)
    }

    private fun parseJson(input: InputStream) {
        // Peek the first non-whitespace byte: '{' is JSON-lines, which we stream since a real
        // device's files.json can be hundreds of MB; '[' is a JSON array (androidqf), read whole.
        val pb = PushbackInputStream(BufferedInputStream(input), 1)
        var b: Int
        do {
            b = pb.read()
        } while (b == ' '.code || b == '\n'.code || b == '\r'.code || b == '\t'.code)
        if (b == -1) return
        pb.unread(b)
        if (b == '{'.code) {
            streamLines(pb)
        } else {
            parseJsonArray(pb)
        }
    }

    private fun streamLines(input: InputStream) {
        forEachLine(input) { line ->
            val trimmed = line.trim()
            if (trimmed.isEmpty()) return@forEachLine
            perRecord { emitObject(JSONObject(trimmed)) }
        }
    }

    // A JSON array (androidqf files.json) has to be read whole; the line-streaming path is parseJsonl.
    @Suppress("DEPRECATION")
    private fun parseJsonArray(input: InputStream) {
        val content = collectText(input)
        val arr = try {
            JSONArray(content)
        } catch (ex: JSONException) {
            // Fallback: a non-array .json may still be JSON lines; skip invalid ones.
            for (line in content.split("\\R")) {
                val trimmed = line.trim()
                if (trimmed.isEmpty()) continue
                perRecord { emitObject(JSONObject(trimmed)) }
            }
            return
        }
        for (i in 0 until arr.length()) {
            perRecord { emitObject(arr.getJSONObject(i)) }
        }
    }

    private fun emitObject(obj: JSONObject) {
        val map = hashMapOf<String, Any?>()
        val keys = obj.keys()
        while (keys.hasNext()) {
            val key = keys.next()
            map[key] = obj.opt(key)
        }
        emit(map)
    }

    override fun checkRecord(record: Any) {
        val file = record as? Map<*, *> ?: return

        val path = file["path"]?.toString() ?: ""
        if (path.isEmpty()) return

        if (indicators != null && detected.addAll(indicators!!.matchString(path, IndicatorType.FILE_PATH))) {
            return // if any indicator matches, skip the rest
        }

        for (suspicious in SUSPICIOUS_PATHS) {
            if (path.startsWith(suspicious)) {
                val fileType = if (isExecutable(file["mode"])) "executable " else ""
                detected.add(Detection(DetectionType.FILES_SUSPICIOUS_PATH, path, fileType))
            }
        }

        if (indicators == null) return

        val sha256 = file["sha256"]?.toString() ?: ""
        if (sha256.isEmpty()) return

        // Check if file hash matches any indicator
        detected.addAll(indicators!!.matchString(sha256, IndicatorType.FILE_HASH_SHA256))
    }

    companion object {
        private val SUSPICIOUS_PATHS = setOf("/data/local/tmp/")

        /**
         * True if any of the owner, group or other execute bits are set.
         *
         * Producers disagree on the encoding: `find -printf '%m'` yields octal digits
         * ("755"), while androidqf's collector yields a symbolic string ("-rwxr-xr-x"). Devices
         * whose find lacks -printf supply no mode at all.
         */
        private fun isExecutable(modeVal: Any?): Boolean {
            if (modeVal is Number) {
                return (modeVal.toLong() and 0b001001001) != 0L
            }
            if (modeVal !is String) return false

            val mode = modeVal.trim()
            if (mode.isEmpty()) return false

            if (isOctalDigits(mode)) {
                return try {
                    (mode.toLong(8) and 0b001001001) != 0L
                } catch (nfe: NumberFormatException) {
                    false
                }
            }

            // Symbolic: an optional leading file-type char then three rwx triads. A lowercase x
            // is plain execute; s and t are setuid/setgid/sticky *with* execute, whereas the
            // uppercase forms mean the bit is set without it.
            val bits = if (mode.length == 10) mode.substring(1) else mode
            if (bits.length != 9) return false
            for (i in 2 until 9 step 3) {
                val c = bits[i]
                if (c == 'x' || c == 's' || c == 't') return true
            }
            return false
        }

        private fun isOctalDigits(s: String): Boolean {
            for (c in s) {
                if (c < '0' || c > '7') return false
            }
            return true
        }
    }
}
