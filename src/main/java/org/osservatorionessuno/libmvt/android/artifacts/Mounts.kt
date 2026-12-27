package org.osservatorionessuno.libmvt.android.artifacts

import org.json.JSONArray
import org.json.JSONException
import org.json.JSONTokener
import org.osservatorionessuno.libmvt.common.AbstractInput
import org.osservatorionessuno.libmvt.common.Detection
import org.osservatorionessuno.libmvt.common.DetectionType
import org.osservatorionessuno.libmvt.common.Indicators.IndicatorType
import java.io.IOException
import java.io.InputStream

/**
 * Parser for the output of the `mount` command.
 */
class Mounts : AndroidArtifact() {

    override fun paths(): List<String> = listOf("mounts.json", "mounts.jsonl")

    override fun parse(artifactInput: AbstractInput) {
        try {
            parseByExtension(artifactInput, ::parseJson, ::parseJsonl)
        } catch (e: IOException) {
            throw e
        } catch (e: Exception) {
            throw IOException(e)
        }
    }

    // A JSON array (androidqf mounts.json) has to be read whole; the line-streaming path is parseJsonl.
    @Suppress("DEPRECATION")
    private fun parseJson(input: InputStream) {
        // Expect input as a JSON string representing an array of mount entry lines (not direct file lines).
        val content = collectText(input)
        if (content.trim().isEmpty()) {
            return
        }
        val entries = try {
            JSONArray(content)
        } catch (ex: Exception) {
            // Not a JSON array: skip the whole file.
            return
        }
        for (idx in 0 until entries.length()) {
            perRecord {
                val entry = entries.getString(idx)
                if (entry.trim().isEmpty()) return@perRecord
                val mountEntry = parseMountEntry(entry)
                if (mountEntry != null) {
                    emit(mountEntry)
                }
            }
        }
    }

    private fun parseJsonl(input: InputStream) {
        // Stream one JSON string (raw mount line) per line; a bad line is skipped.
        forEachLine(input) { line ->
            val trimmed = line.trim()
            if (trimmed.isEmpty()) return@forEachLine
            perRecord {
                val entry = JSONTokener(trimmed).nextValue() as String
                val mount = parseMountEntry(entry)
                if (mount != null) emit(mount)
            }
        }
    }

    private fun parseMountEntry(entry: String): Map<String, Any?>? {
        if (!entry.contains(" on ") || !entry.contains(" type ")) {
            // Skip lines that don't match the expected format
            return null
        }

        try {
            val deviceSplit = entry.split(" on ", limit = 2)
            val device = deviceSplit[0].trim()
            val rest = deviceSplit[1]

            val mountAndFsSplit = rest.split(" type ", limit = 2)
            val mountPoint = mountAndFsSplit[0].trim()
            val fsPart = mountAndFsSplit[1]

            val filesystemType: String
            val mountOptions: String
            if (fsPart.contains("(") && fsPart.endsWith(")")) {
                val parenIdx = fsPart.indexOf('(')
                filesystemType = fsPart.substring(0, parenIdx).trim()
                mountOptions = fsPart.substring(parenIdx + 1, fsPart.length - 1).trim()
            } else {
                filesystemType = fsPart.trim()
                mountOptions = ""
            }

            if (device.isEmpty() || mountPoint.isEmpty() || filesystemType.isEmpty()) {
                return null
            }

            val optionsList = if (mountOptions.isEmpty()) {
                emptyList()
            } else {
                mountOptions.split(",").map { it.trim() }.filter { it.isNotEmpty() }
            }

            val isSystemPartition = isSuspiciousMountPoint(mountPoint)
            val isReadWrite = optionsList.contains("rw")

            return mapOf(
                "device" to device,
                "mount_point" to mountPoint,
                "filesystem_type" to filesystemType,
                "mount_options" to mountOptions,
                "options_list" to optionsList,
                "is_system_partition" to isSystemPartition,
                "is_read_write" to isReadWrite,
            )
        } catch (e: Exception) {
            // parsing failed, skip this line
            return null
        }
    }

    override fun checkRecord(record: Any) {
        val mount = record as? Map<*, *> ?: return
        checkMountOptions(mount)

        // Check indicators if available
        if (indicators == null) return

        // Check if any mount points match indicators
        val mp = mount["mount_point"] as? String ?: ""
        detected.addAll(indicators!!.matchString(mp, IndicatorType.FILE_PATH))

        // Check device paths for indicators
        val dev = mount["device"] as? String ?: ""
        detected.addAll(indicators!!.matchString(dev, IndicatorType.FILE_PATH))
    }

    private fun checkMountOptions(mount: Map<*, *>) {
        val mountPoint = mount["mount_point"] as? String ?: ""

        val options = mount["options_list"] as? List<*> ?: emptyList<Any>()
        val optionNames = options.mapNotNull { it as? String }

        // Check for system partitions mounted as read-write
        if (mount["is_system_partition"] == true && mount["is_read_write"] == true) {
            detected.add(Detection(DetectionType.MOUNTS_SYSTEM, mountPoint))
        }

        // Check for other suspicious mount options
        val suspiciousOpts = optionNames.filter { SUSPICIOUS_OPTIONS.contains(it) }.toMutableList()
        // noatime/nodiratime alone are expected on allowlisted partitions; keep other mount options like remount/rw etc.
        if (isNoatimeAllowlisted(mountPoint)) {
            suspiciousOpts.removeAll { ALLOWLISTED_ATIME_OPTIONS.contains(it) }
        }

        if (suspiciousOpts.isNotEmpty() && mount["is_system_partition"] == true) {
            detected.add(Detection(DetectionType.MOUNTS_SUSPICIOUS, mountPoint, suspiciousOpts.joinToString(", ")))
        }

        // Log interesting mount information (just log - map to LOG detection)
        if ("/data" == mountPoint || mountPoint.startsWith("/sdcard")) {
            detected.add(
                Detection(
                    DetectionType.MOUNTS_DATA,
                    mountPoint,
                    mount["filesystem_type"].toString(),
                    mount["mount_options"].toString(),
                ),
            )
        }
    }

    companion object {
        private val SUSPICIOUS_MOUNT_POINTS =
            setOf("/system", "/vendor", "/product", "/system_ext", "/system_dlkm", "/vendor_dlkm")
        private val SUSPICIOUS_OPTIONS = setOf("rw", "remount", "noatime", "nodiratime")
        private val ALLOWLIST_NOATIME = setOf("/system_dlkm", "/system_ext", "/product", "/vendor", "/vendor_dlkm")
        private val ALLOWLISTED_ATIME_OPTIONS = setOf("noatime", "nodiratime")

        private fun isPathOrBelow(mountPoint: String, root: String): Boolean =
            mountPoint == root || mountPoint.startsWith("$root/")

        private fun isSuspiciousMountPoint(mountPoint: String): Boolean =
            SUSPICIOUS_MOUNT_POINTS.any { root -> isPathOrBelow(mountPoint, root) }

        /** `noatime` is normal on an allowlisted partition and on anything mounted below it, like `/product/app`. */
        private fun isNoatimeAllowlisted(mountPoint: String): Boolean =
            ALLOWLIST_NOATIME.any { allowed -> isPathOrBelow(mountPoint, allowed) }
    }
}
