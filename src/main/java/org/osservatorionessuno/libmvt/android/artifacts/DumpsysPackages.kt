package org.osservatorionessuno.libmvt.android.artifacts

import org.osservatorionessuno.libmvt.common.AbstractInput
import org.osservatorionessuno.libmvt.common.Detection
import org.osservatorionessuno.libmvt.common.DetectionType
import org.osservatorionessuno.libmvt.common.Indicators.IndicatorType
import org.osservatorionessuno.libmvt.common.Utils

/**
 * Parser for dumpsys package information.
 */
class DumpsysPackages : DumpsysArtifact() {

    class PackageDetails {
        var packageName: String = ""
        var uid: String = ""
        var versionName: String = ""
        var versionCode: String = ""
        var timestamp: String = ""
        var firstInstall: String = ""
        var lastUpdate: String = ""
        val permissions: MutableList<Map<String, Any?>> = mutableListOf()
        val requestedPermissions: MutableList<String> = mutableListOf()
    }

    override fun parse(artifactInput: AbstractInput) {
        var inPackageList = false
        var done = false
        var packageName: String? = null
        // Only the block being read is buffered, never the whole package list.
        val block = mutableListOf<String>()

        extractDumpsysSection(artifactInput.inputStream, "package:") { line ->
            perRecord {
                if (done) return@perRecord
                if (line.startsWith("Packages:")) {
                    inPackageList = true
                    return@perRecord
                }
                if (!inPackageList) return@perRecord
                if (line.trim().isEmpty()) {
                    done = true
                    return@perRecord
                }
                if (line.startsWith("  Package [")) {
                    // A block ends where the next one starts, so the previous package flushes here.
                    emitPackage(packageName, block)
                    val m = PACKAGE_RX.find(line)
                    packageName = m?.groupValues?.get(1)
                    return@perRecord
                }
                if (packageName != null) block.add(line)
            }
        }
        emitPackage(packageName, block)
    }

    private fun emitPackage(packageName: String?, block: MutableList<String>) {
        if (packageName != null && block.isNotEmpty()) {
            perRecord {
                val details = parsePackageBlock(block)
                details.packageName = packageName
                emit(toMap(details))
            }
        }
        block.clear()
    }

    override fun checkRecord(record: Any) {
        val pkg = record as? Map<*, *> ?: return
        val name = pkg["package_name"] as? String ?: ""
        if (Utils.ROOT_PACKAGES.contains(name)) {
            detected.add(Detection(DetectionType.PACKAGES_ROOT_PACKAGE, name))
            return
        }
        if (indicators != null) {
            detected.addAll(indicators!!.matchString(name, IndicatorType.APP_ID))
        }
    }

    companion object {
        private val PACKAGE_RX = Regex("  Package \\[(.+?)].*")

        private fun toMap(d: PackageDetails): Map<String, Any?> = mapOf(
            "package_name" to d.packageName,
            "uid" to d.uid,
            "version_name" to d.versionName,
            "version_code" to d.versionCode,
            "timestamp" to d.timestamp,
            "first_install_time" to d.firstInstall,
            "last_update_time" to d.lastUpdate,
            "permissions" to d.permissions,
            "requested_permissions" to d.requestedPermissions,
        )

        private fun parsePermissionLine(line: String, type: String): Map<String, Any?> {
            val lineinfo = line.trim().split(":", limit = 2)
            val permission = lineinfo[0]
            var granted: Boolean? = null
            if (lineinfo.size > 1 && lineinfo[1].contains("granted=")) {
                granted = lineinfo[1].contains("granted=true")
            }
            return mapOf(
                "name" to permission,
                "granted" to granted,
                "type" to type,
            )
        }

        @JvmStatic
        fun parsePackageBlock(lines: List<String>): PackageDetails {
            val d = PackageDetails()
            var inInstall = false
            var inRuntime = false
            var inDeclared = false
            var inRequested = true
            for (line in lines) {
                if (inInstall) {
                    if (line.startsWith("    ") && !line.startsWith("      ")) {
                        inInstall = false
                    } else {
                        d.permissions.add(parsePermissionLine(line, "install"))
                        continue
                    }
                }
                if (inRuntime) {
                    if (!line.startsWith("        ")) {
                        inRuntime = false
                    } else {
                        d.permissions.add(parsePermissionLine(line, "runtime"))
                        continue
                    }
                }
                if (inDeclared) {
                    if (!line.startsWith("      ")) {
                        inDeclared = false
                    } else {
                        val permission = line.trim().split(":")[0]
                        d.permissions.add(mapOf("name" to permission, "type" to "declared"))
                        continue
                    }
                }
                if (inRequested) {
                    if (!line.startsWith("      ")) {
                        inRequested = false
                    } else {
                        d.requestedPermissions.add(line.trim())
                        continue
                    }
                }
                val trimmed = line.trim()
                if (trimmed.startsWith("userId=")) d.uid = trimmed.substring(7).trim()
                else if (trimmed.startsWith("versionName=")) d.versionName = trimmed.substring(12).trim()
                else if (trimmed.startsWith("versionCode=")) d.versionCode = trimmed.substring(12).trim()
                else if (trimmed.startsWith("timeStamp=")) d.timestamp = trimmed.substring(10).trim()
                else if (trimmed.startsWith("firstInstallTime=")) d.firstInstall = trimmed.substring(17).trim()
                else if (trimmed.startsWith("lastUpdateTime=")) d.lastUpdate = trimmed.substring(15).trim()
                else if (trimmed == "install permissions:") inInstall = true
                else if (trimmed == "runtime permissions:") inRuntime = true
                else if (trimmed == "declared permissions:") inDeclared = true
                else if (trimmed == "requested permissions:") inRequested = true
            }
            return d
        }
    }
}
