package org.osservatorionessuno.libmvt.android.parsers

import com.android.apksig.ApkVerifier
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.osservatorionessuno.libmvt.ResourcesUtils
import org.osservatorionessuno.libmvt.android.analyzer.APKStaticAnalyzer
import org.osservatorionessuno.libmvt.common.Utils
import java.io.File
import java.util.zip.ZipFile

class RemoteAPKParserParcelTest {
    @Test
    fun parcelBytesFromServiceCallOutput_extractsAndroidDebugCert() {
        val output = ResourcesUtils.readResourceString("remote_apk/service_call_get_signatures.txt")
        val parcel = Utils.parcelBytesFromServiceCallOutput(output)
        assertTrue(parcel.size > 1000, "expected a PackageInfo-sized parcel, got ${parcel.size}")

        val certs = RemoteAPKParser.certificatesFromParcelBytes(parcel)
        assertEquals(1, certs.size)
        val cert = certs[0]
        assertTrue(cert.subject.contains("Android Debug"), "subject=${cert.subject}")
        assertEquals("8d1db85f19ae87349d423232510710bbe9694c87", cert.checksums.sha1)
        // Attested by PackageManager, but a debug key is not allowlisted.
        assertFalse(cert.trusted)
    }

    @Test
    fun certificatesFromParcelBytes_emptyOrGarbageYieldsNothing() {
        assertTrue(RemoteAPKParser.certificatesFromParcelBytes(ByteArray(0)).isEmpty())
        assertTrue(RemoteAPKParser.certificatesFromParcelBytes(ByteArray(64) { 0x41 }).isEmpty())
    }

    @Test
    fun certificatesFromParcelBytes_extractsSignerDerFromSignedApk() {
        val apk = ResourcesUtils.readResourceFile("apks/signed_test.apk")
        val der = signerDer(apk)
        val certs = RemoteAPKParser.certificatesFromParcelBytes(der)
        assertEquals(1, certs.size)
        assertTrue(certs[0].subject.contains("LibMVT"), "subject=${certs[0].subject}")
        assertFalse(certs[0].trusted)

        val local = APKParser.parseAPK(apk)
        assertEquals(local.certificates[0].checksums.sha1, certs[0].checksums.sha1)
        assertEquals(local.certificates[0].checksums.sha256, certs[0].checksums.sha256)
    }

    @Test
    fun certificatesFromParcelBytes_dedupesRepeatedDer() {
        val der = signerDer(ResourcesUtils.readResourceFile("apks/signed_test.apk"))
        val doubled = der + ByteArray(8) + der
        assertEquals(1, RemoteAPKParser.certificatesFromParcelBytes(doubled).size)
    }

    @Test
    fun certificatesFromParcelBytes_skipsTruncatedSequence() {
        // Claim a long length but only supply a few trailing bytes.
        val truncated = byteArrayOf(0x30, 0x82.toByte(), 0x01, 0x00, 0x01, 0x02, 0x03)
        assertTrue(RemoteAPKParser.certificatesFromParcelBytes(truncated).isEmpty())
    }

    @Test
    fun certificatesFromServiceCallHex_roundTripsSignerDer() {
        val apk = ResourcesUtils.readResourceFile("apks/signed_test.apk")
        val der = signerDer(apk)
        val pkg = "org.osservatorionessuno.libmvt.test"
        val parcelPayload = pkg.toByteArray(Charsets.UTF_8) + der
        val dump = formatServiceCallDump(parcelPayload)
        val certs = RemoteAPKParser.certificatesFromParcelBytes(
            Utils.parcelBytesFromServiceCallOutput(dump),
        )
        assertEquals(1, certs.size)
        assertEquals(APKParser.parseAPK(apk).certificates[0].checksums.sha1, certs[0].checksums.sha1)
    }

    @Test
    fun parseUnzipList_keepsTrackedPrefixesOnly() {
        val listing = """
            Archive:  /data/app/example/base.apk
              Length      Date    Time    Name
            ---------  ---------- -----   ----
                21280  1981-01-01 01:01   AndroidManifest.xml
                    0  1981-01-01 01:01   assets/
                   10  1981-01-01 01:01   assets/foo.bin
                   20  1981-01-01 01:01   res/raw/cfg.xml
                   30  1981-01-01 01:01   res/xml/network.xml
                   40  1981-01-01 01:01   lib/arm64-v8a/libx.so
                   45  1981-01-01 01:01   assets/with space.bin
                   50  1981-01-01 01:01   classes.dex
            ---------                     -------
                21430                     6 files
        """.trimIndent()
        assertEquals(
            listOf(
                "assets/foo.bin",
                "res/raw/cfg.xml",
                "res/xml/network.xml",
                "lib/arm64-v8a/libx.so",
                "assets/with space.bin",
            ),
            RemoteAPKParser.parseUnzipList(listing),
        )
    }

    @Test
    fun parseUnzipList_dedupesRestreamedOutput() {
        val listing = """
               10  1981-01-01 01:01   assets/foo.bin
               10  1981-01-01 01:01   assets/foo.bin
        """.trimIndent()
        assertEquals(listOf("assets/foo.bin"), RemoteAPKParser.parseUnzipList(listing))
    }

    @Test
    fun parsePmDumpOutput_readsVersionAndPermissions() {
        val dump = """
            Packages:
              Package [com.example.app] (abc):
                versionCode=9 minSdk=30 targetSdk=36
                versionName=0.2.3
                signatures=PackageSignatures{aaa version:2, signatures:[ad7d173d], past signatures:[]}
                requested permissions:
                  android.permission.CAMERA
                  android.permission.RECORD_AUDIO
                install permissions:
                  android.permission.INTERNET: granted=true
            Hidden system packages:
              Package [com.example.app] (def):
                versionCode=1 minSdk=30 targetSdk=36
                versionName=0.0.1
                requested permissions:
                  android.permission.READ_SMS
        """.trimIndent()
        val info = RemoteAPKParser.parsePmDumpOutput(dump)
        assertEquals("0.2.3", info.versionName)
        assertEquals("9", info.versionCode)
        assertEquals(
            listOf("android.permission.CAMERA", "android.permission.RECORD_AUDIO"),
            info.requestedPermissions,
        )
    }

    @Test
    fun permissionsLookSuspicious_extraDangerousTriggers() {
        assertTrue(
            APKStaticAnalyzer.permissionsLookSuspicious(
                listOf("android.permission.REQUEST_INSTALL_PACKAGES"),
            ),
        )
        assertFalse(
            APKStaticAnalyzer.permissionsLookSuspicious(
                listOf("android.permission.INTERNET"),
            ),
        )
    }

    @Test
    fun permissionsLookSuspicious_updateOwnershipPermissionsTrigger() {
        for (name in listOf(
            "android.permission.UPDATE_PACKAGES_WITHOUT_USER_ACTION",
            "android.permission.ENFORCE_UPDATE_OWNERSHIP",
        )) {
            assertTrue(APKStaticAnalyzer.permissionsLookSuspicious(listOf(name)), name)
        }
    }

    @Test
    fun isTrackedApkEntry_matchesApkParserPrefixes() {
        assertTrue(Utils.isTrackedApkEntry("assets/x"))
        assertTrue(Utils.isTrackedApkEntry("lib/arm64/lib.so"))
        assertFalse(Utils.isTrackedApkEntry("classes.dex"))
        assertFalse(Utils.isTrackedApkEntry("AndroidManifest.xml"))
    }

    @Test
    fun assembledFromDeviceOutputAgreesWithTheLocalParser() {
        for (resource in listOf("apks/signed_test.apk", "apks/tampered_test.apk")) {
            val apk = ResourcesUtils.readResourceFile(resource)
            val local = APKParser.parseAPK(apk)
            val remote = assembleLikeTheDevice(apk, local.packageName)
            assertEquals(local.packageName, remote.packageName, resource)
            assertEquals(local.versionCode, remote.versionCode, resource)
            assertEquals(local.versionName, remote.versionName, resource)
            assertEquals(local.files.sorted(), remote.files.sorted(), resource)
            assertEquals(local.suspicious, remote.suspicious, resource)
            // PackageManager's install record stands in for apksig.
            assertTrue(remote.verified)
            assertEquals(local.certificates.map { it.checksums.sha256 }, remote.certificates.map { it.checksums.sha256 }, resource)
            assertTrue(remote.certificates.none { it.trusted })
        }
    }

    @Test
    fun pmDumpIsReadOnlyWhenTheManifestFallsShort() {
        val apk = ResourcesUtils.readResourceFile("apks/signed_test.apk")
        val local = APKParser.parseAPK(apk)
        var dumps = 0
        val dump = { dumps++; RemoteAPKParser.PmDumpInfo("from-pm-dump", "0", listOf("android.permission.REQUEST_INSTALL_PACKAGES")) }
        // A good manifest: never.
        assembleLikeTheDevice(apk, local.packageName, pmDump = dump)
        assertEquals(0, dumps)
        // Missing or invalid: version and permissions from pm dump, and the heuristic on them.
        for (manifest in listOf(null, byteArrayOf(3))) {
            val info = assembleLikeTheDevice(apk, local.packageName, manifest = manifest, pmDump = dump)
            assertTrue(info.suspicious)
            assertEquals("from-pm-dump", info.versionName)
            assertEquals("0", info.versionCode)
        }
        assertEquals(2, dumps)
        // A split without a readable manifest: the package version is known, the permissions
        // for the heuristic are not.
        val split = assembleLikeTheDevice(apk, local.packageName, manifest = null, pmDump = dump, packageVersion = local.versionCode to local.versionName)
        assertEquals(local.versionName, split.versionName)
        assertEquals(3, dumps)
    }

    @Test
    fun allowlistedAttestedSignerSkipsTheHeuristicLikeTheLocalPath() {
        val apk = ResourcesUtils.readResourceFile("apks/signed_test.apk")
        val local = APKParser.parseAPK(apk)
        val sha1 = local.certificates[0].checksums.sha1
        Utils.VALID_CERTIFICATES.add(sha1)
        try {
            val remote = assembleLikeTheDevice(apk, local.packageName)
            assertTrue(remote.verified)
            assertTrue(remote.certificates.single().trusted)
            assertFalse(remote.suspicious)
        } finally {
            Utils.VALID_CERTIFICATES.remove(sha1)
        }
        // No certificates from PackageManager: unverified, heuristic decides.
        val unknown = assembleLikeTheDevice(apk, local.packageName, certificates = emptyList())
        assertFalse(unknown.verified)
        assertEquals(local.suspicious, unknown.suspicious)
    }

    /** What the acquirer would feed from `unzip -l`, `service call` and `unzip -p` on the device. */
    private fun assembleLikeTheDevice(
        apk: File,
        packageName: String,
        certificates: List<CertificateParser.CertificateInfo> = RemoteAPKParser.certificatesFromParcelBytes(signerDer(apk)),
        manifest: ByteArray? = manifestOf(apk),
        pmDump: () -> RemoteAPKParser.PmDumpInfo = { RemoteAPKParser.PmDumpInfo() },
        packageVersion: Pair<String, String>? = null,
    ): APKParser.APKInfo =
        RemoteAPKParser.assemble(packageName, RemoteAPKParser.parseUnzipList(unzipListOutput(apk)), certificates, manifest, pmDump, packageVersion)

    private fun manifestOf(apk: File): ByteArray? = ZipFile(apk).use { zip ->
        zip.getEntry("AndroidManifest.xml")?.let { zip.getInputStream(it).use { s -> s.readBytes() } }
    }

    private fun unzipListOutput(apk: File): String {
        val sb = StringBuilder()
        sb.appendLine("Archive:  ${apk.absolutePath}")
        sb.appendLine("  Length      Date    Time    Name")
        sb.appendLine("---------  ---------- -----   ----")
        ZipFile(apk).use { zip ->
            for (entry in zip.entries()) {
                if (entry.isDirectory) continue
                sb.appendLine("%9d  1981-01-01 01:01   %s".format(entry.size, entry.name))
            }
        }
        sb.appendLine("---------                     -------")
        sb.appendLine("        0                     0 files")
        return sb.toString()
    }

    companion object {
        private fun signerDer(apk: File): ByteArray {
            val result = ApkVerifier.Builder(apk).build().verify()
            val cert = result.signerCertificates.firstOrNull()
                ?: result.v2SchemeSigners.firstOrNull()?.certificate
                ?: result.v3SchemeSigners.firstOrNull()?.certificate
                ?: result.v1SchemeSigners.firstOrNull()?.certificate
                ?: error("no signer certificate in ${apk.name}")
            return cert.encoded
        }

        /** Format raw bytes as a `service call` hex dump (`0xADDR: w0 w1 w2 w3`). */
        private fun formatServiceCallDump(payload: ByteArray): String {
            val pad = (4 - payload.size % 4) % 4
            val bytes = if (pad == 0) payload else payload + ByteArray(pad)
            val sb = StringBuilder("Result: Parcel(\n")
            var offset = 0
            while (offset < bytes.size) {
                val end = minOf(offset + 16, bytes.size)
                val words = ArrayList<String>(4)
                var i = offset
                while (i + 3 < end) {
                    val w =
                        (bytes[i].toInt() and 0xff) or
                            ((bytes[i + 1].toInt() and 0xff) shl 8) or
                            ((bytes[i + 2].toInt() and 0xff) shl 16) or
                            ((bytes[i + 3].toInt() and 0xff) shl 24)
                    words.add("%08x".format(w.toLong() and 0xffffffffL))
                    i += 4
                }
                sb.append("0x%08x: %s ''\n".format(offset, words.joinToString(" ")))
                offset = end
            }
            sb.append(")\n")
            return sb.toString()
        }
    }
}
