package org.osservatorionessuno.libmvt.android.artifacts

import org.osservatorionessuno.libmvt.common.AbstractInput
import org.osservatorionessuno.libmvt.common.Detection
import org.osservatorionessuno.libmvt.common.DetectionType
import org.osservatorionessuno.libmvt.common.Indicators.IndicatorType

/** Parser for dumpsys appops output. */
class DumpsysAppops : DumpsysArtifact() {

    /**
     * Risky-permission detections, held back until every package has streamed in: they are
     * reported chronologically, and a package's entries only sort against the other packages'.
     * Holds one entry per risky grant, which a hostile dump can still make arbitrarily long.
     */
    private val riskyPermissions = mutableListOf<Detection>()

    override fun parse(artifactInput: AbstractInput) {
        var pkg: MutableMap<String, Any?>? = null
        var perm: MutableMap<String, Any?>? = hashMapOf()
        var entry: MutableMap<String, Any?>? = hashMapOf()
        var pkgPerms = mutableListOf<Map<String, Any?>>()
        var permEntries = mutableListOf<Map<String, Any?>>()
        var uid: String? = null
        var inPackages = false
        var done = false

        fun addEntry(p: MutableMap<String, Any?>, e: MutableMap<String, Any?>) {
            p["entries"] = permEntries
            permEntries.add(e)
        }

        fun finishPerm(p: MutableMap<String, Any?>?, pe: MutableMap<String, Any?>?) {
            if (p != null && pe != null && pe.isNotEmpty()) {
                p["permissions"] = pkgPerms
                pkgPerms.add(pe)
            }
        }

        extractDumpsysSection(artifactInput.inputStream, "appops:") { line ->
            perRecord {
                if (done) return@perRecord
                if (line.startsWith("  Uid 0:")) inPackages = true
                if (!inPackages) return@perRecord
                if (line.startsWith("  Uid ")) {
                    uid = line.substring(6, line.length - 1)
                    if (!entry.isNullOrEmpty()) {
                        addEntry(perm!!, entry!!)
                        entry = hashMapOf()
                    }
                    pkg?.let {
                        finishPerm(it, perm)
                        emit(it)
                    }
                    pkg = null
                    perm = hashMapOf()
                    permEntries = mutableListOf()
                    return@perRecord
                }
                if (line.startsWith("    Package ")) {
                    if (!entry.isNullOrEmpty()) {
                        addEntry(perm!!, entry!!)
                        entry = hashMapOf()
                    }
                    pkg?.let {
                        finishPerm(it, perm)
                        emit(it)
                    }
                    pkgPerms = mutableListOf()
                    pkg = hashMapOf(
                        "package_name" to line.substring(12, line.length - 1),
                        "permissions" to pkgPerms,
                        "uid" to uid,
                    )
                    perm = hashMapOf()
                    permEntries = mutableListOf()
                    return@perRecord
                }
                if (pkg != null && line.startsWith("      ") && line.length > 6 && line[6] != ' ') {
                    if (!entry.isNullOrEmpty()) {
                        addEntry(perm!!, entry!!)
                        entry = hashMapOf()
                    }
                    finishPerm(pkg, perm)
                    perm = hashMapOf()
                    permEntries = mutableListOf()
                    val parts = line.trim().split(Regex("\\s+"))
                    perm!!["name"] = parts[0]
                    perm!!["entries"] = permEntries
                    if (parts.size > 1) perm!!["access"] = parts[1].substring(1, parts[1].length - 2)
                    return@perRecord
                }
                if (line.startsWith("          ")) {
                    val access = line.split(":")[0].trim()
                    if (access != "Access" && access != "Reject") return@perRecord
                    if (!entry.isNullOrEmpty()) {
                        addEntry(perm!!, entry!!)
                        entry = hashMapOf()
                    }
                    entry!!["access"] = access
                    val l = line.indexOf('[')
                    val r = line.indexOf(']')
                    if (l > 0 && r > l) entry!!["type"] = line.substring(l + 1, r)
                    val lp = line.indexOf(']', r) + 1
                    val lp2 = line.indexOf('(', lp)
                    if (lp > 0 && lp2 > lp) {
                        entry!!["timestamp"] = line.substring(lp, lp2).trim()
                    }
                    return@perRecord
                }
                if (line.trim().isEmpty()) done = true
            }
        }
        if (!entry.isNullOrEmpty()) addEntry(perm!!, entry!!)
        pkg?.let { finishPerm(it, perm) }
        pkg?.let { p -> perRecord { emit(p) } }
    }

    override fun checkRecord(record: Any) {
        if (indicators == null) return
        val map = record as? Map<*, *> ?: return
        val pkgName = map["package_name"] as? String ?: ""
        detected.addAll(indicators!!.matchString(pkgName, IndicatorType.APP_ID))

        val riskyPkg = RISKY_PACKAGES.contains(pkgName)

        val perms = map["permissions"] as? List<*> ?: return

        for (rawPerm in perms) {
            val perm = rawPerm as? Map<*, *> ?: continue
            val permName = perm["name"] as? String
            if (!RISKY_PERMISSIONS.contains(permName) && !riskyPkg) {
                continue
            }

            val entries = (perm["entries"] as? List<*>)?.mapNotNull { it as? Map<*, *> }
            if (entries.isNullOrEmpty()) {
                riskyPermissions.add(
                    Detection(
                        DetectionType.APPOPS_RISKY_PERMISSION,
                        pkgName,
                        permName ?: "",
                        perm["access"]?.toString() ?: "null",
                        "",
                    ),
                )
                continue
            }

            for (entry in entries) {
                val timestamp = entry["timestamp"]
                riskyPermissions.add(
                    Detection(
                        DetectionType.APPOPS_RISKY_PERMISSION,
                        pkgName,
                        permName ?: "",
                        entry["access"]?.toString() ?: "null",
                        timestamp?.toString() ?: "",
                    ),
                )
            }
        }
    }

    override fun checkIndicators() {
        // yyyy-MM-dd HH:mm:ss[.SSS] sorts chronologically as plain strings
        riskyPermissions.sortBy { d -> if (d.value.size > 3) d.value[3] else "" }
        detected.addAll(riskyPermissions)
        riskyPermissions.clear()
    }

    companion object {
        private val RISKY_PERMISSIONS = setOf("REQUEST_INSTALL_PACKAGES")
        private val RISKY_PACKAGES = setOf("com.android.shell")
    }
}
