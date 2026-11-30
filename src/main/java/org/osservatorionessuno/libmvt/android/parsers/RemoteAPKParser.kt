package org.osservatorionessuno.libmvt.android.parsers

import org.osservatorionessuno.libmvt.android.analyzer.APKStaticAnalyzer
import org.osservatorionessuno.libmvt.common.Utils
import org.osservatorionessuno.libmvt.common.logging.LogUtils
import java.io.ByteArrayInputStream
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate

/**
 * Parsers for an APK that stays on another device. The acquirer runs the shell commands and
 * feeds their output here; nothing in this object talks to a device.
 *
 * Limits vs local [APKParser]:
 * - Certificates come from PackageManager's install record, i.e. the framework's own apksig run
 *   at install time, so [APKParser.APKInfo.verified] is true whenever it returned any. Only a
 *   root-level attacker can forge that record, and one that can also owns `adb pull`.
 */
object RemoteAPKParser {
    private const val TAG = "RemoteAPKParser"

    data class PmDumpInfo(
        val versionName: String = "",
        val versionCode: String = "",
        val requestedPermissions: List<String> = emptyList(),
    )

    /**
     * The record of one APK from what the device gave: [entries] from [parseUnzipList],
     * [certificates] from [certificatesFromParcelBytes] (PackageManager's install record,
     * nothing else), [manifest] from `unzip -p <apk> AndroidManifest.xml`, null when unreadable.
     * [pmDump] is called only when the manifest is unusable or lacks a version field;
     * [packageVersion] (code, name) is what another APK of the package gave, for a split
     * whose manifest has the code but not the name.
     * Same gate as the local path: a verified, allowlisted signer skips the heuristic.
     */
    @JvmStatic
    @JvmOverloads
    fun assemble(
        packageName: String,
        entries: List<String>,
        certificates: List<CertificateParser.CertificateInfo>,
        manifest: ByteArray?,
        pmDump: () -> PmDumpInfo,
        packageVersion: Pair<String, String>? = null,
    ): APKParser.APKInfo {
        val info = manifest?.let { bytes ->
            runCatching { ManifestParser().parseManifest(ByteArrayInputStream(bytes), false) }
                .onFailure { LogUtils.w(TAG, "Manifest parse failed for $packageName: ${it.message}") }
                .getOrNull()
        }
        val pm by lazy(pmDump)
        val suspicious = when {
            certificates.any { it.trusted } -> false
            info != null -> APKStaticAnalyzer.analyze(info.manifest)
            else -> APKStaticAnalyzer.permissionsLookSuspicious(pm.requestedPermissions)
        }
        // Per field: a split's manifest has the versionCode but no versionName.
        val versionCode = info?.versionCode?.ifBlank { null } ?: packageVersion?.first?.ifBlank { null } ?: pm.versionCode
        val versionName = info?.versionName?.ifBlank { null } ?: packageVersion?.second?.ifBlank { null } ?: pm.versionName
        return APKParser.APKInfo(
            packageName = info?.packageName?.ifBlank { null } ?: packageName,
            versionCode = versionCode,
            versionName = versionName,
            files = entries,
            certificates = certificates,
            verified = certificates.isNotEmpty(),
            suspicious = suspicious,
        )
    }

    /** `unzip -l` name column, filtered like [Utils.isTrackedApkEntry]; directories dropped like [LenientZipInputStream.fileNames]. */
    @JvmStatic
    fun parseUnzipList(output: String): List<String> =
        output.lineSequence()
            .mapNotNull { UNZIP_LIST_LINE.matchEntire(it)?.groupValues?.get(1) }
            .filter { !it.endsWith("/") && Utils.isTrackedApkEntry(it) }
            .distinct() // a retried command re-streams its output
            .toList()

    /** `  Length  Date  Time  Name`; name may contain spaces. Header/footer rows don't match. */
    private val UNZIP_LIST_LINE = Regex("""^\s*\d+\s+\S+\s+\S+\s+(.+?)\s*$""")

    /**
     * Scan Parcel bytes for X.509 certs. At each ASN.1 SEQUENCE start (`0x30`), let
     * [CertificateFactory] parse — no hand-rolled DER length decoding.
     * Dedupes by SHA-256 of the encoded cert. Only feed this a `getPackageInfo` reply:
     * the certificates are marked signature-verified on PackageManager's word.
     */
    @JvmStatic
    fun certificatesFromParcelBytes(parcel: ByteArray): List<CertificateParser.CertificateInfo> {
        val factory = CertificateFactory.getInstance("X.509")
        val seen = HashSet<String>()
        val result = ArrayList<CertificateParser.CertificateInfo>()
        var i = 0
        while (i < parcel.size) {
            if (parcel[i] != 0x30.toByte()) {
                i++
                continue
            }
            val stream = ByteArrayInputStream(parcel, i, parcel.size - i)
            val cert = runCatching {
                factory.generateCertificate(stream) as X509Certificate
            }.getOrNull()
            if (cert == null) {
                i++
                continue
            }
            // PackageManager verified this signature when it installed the package.
            val info = CertificateParser.fromX509Certificate(cert, true)
            if (seen.add(info.checksums.sha256)) result.add(info)
            // Skip what the factory consumed (junk after a false 0x30 advances by 1 above).
            i += (parcel.size - i) - stream.available()
        }
        return result
    }

    @JvmStatic
    fun parsePmDumpOutput(output: String): PmDumpInfo {
        var versionName = ""
        var versionCode = ""
        val requested = ArrayList<String>()
        var inRequested = false
        var packageBlocks = 0
        for (raw in output.lineSequence()) {
            val line = raw.trimEnd()
            val trimmed = line.trim()
            // Only the first block: updated system apps repeat under "Hidden system packages:".
            if (trimmed.startsWith("Package [") && ++packageBlocks > 1) break
            if (inRequested) {
                // requested permissions are indented with 6 spaces in dumpsys/pm dump
                if (!line.startsWith("      ") || trimmed.isEmpty()) {
                    inRequested = false
                } else {
                    requested.add(trimmed)
                    continue
                }
            }
            when {
                trimmed.startsWith("versionName=") ->
                    versionName = trimmed.removePrefix("versionName=").trim()
                trimmed.startsWith("versionCode=") ->
                    // "versionCode=9 minSdk=30 targetSdk=36" — keep the leading int token
                    versionCode = trimmed.removePrefix("versionCode=").trim()
                        .substringBefore(' ').trim()
                trimmed == "requested permissions:" -> inRequested = true
            }
        }
        return PmDumpInfo(versionName, versionCode, requested)
    }
}
