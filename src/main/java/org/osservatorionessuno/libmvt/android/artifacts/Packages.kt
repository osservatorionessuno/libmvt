package org.osservatorionessuno.libmvt.android.artifacts

import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject
import org.osservatorionessuno.libmvt.common.AbstractInput
import org.osservatorionessuno.libmvt.common.Detection
import org.osservatorionessuno.libmvt.common.DetectionType
import org.osservatorionessuno.libmvt.common.Indicators.IndicatorType
import org.osservatorionessuno.libmvt.common.Utils
import java.io.IOException
import java.io.InputStream

/**
 * Parser for packages.json artifact collected by the `packages` module.
 * This is different from the DumpsysPackages module that use a BugReport artifact instead.
 */
class Packages : AndroidArtifact() {

    private class PackageResult {
        var name: String = ""
        var disabled: Boolean = false
        var installer: String = ""
        var uid: Int? = null
        var system: Boolean = false
        var thirdParty: Boolean = false
        val files: MutableList<Map<String, Any?>> = mutableListOf()

        override fun toString(): String =
            "PackageResult(name=$name, disabled=$disabled, installer=$installer, uid=$uid, system=$system, thirdParty=$thirdParty, files=$files)"
    }

    override fun paths(): List<String> = listOf("packages.json", "packages.jsonl")

    override fun parse(artifactInput: AbstractInput) {
        try {
            parseByExtension(artifactInput, ::parseJson, ::parseJsonl)
        } catch (e: IOException) {
            throw e
        } catch (e: Exception) {
            throw IOException(e)
        }
    }

    // A JSON array (androidqf packages.json) has to be read whole; the line-streaming path is parseJsonl.
    @Suppress("DEPRECATION")
    private fun parseJson(input: InputStream) {
        val arr = try {
            // Try to parse the input as a JSON array
            JSONArray(collectText(input))
        } catch (ex: JSONException) {
            // Not a JSON array: skip the whole file.
            return
        }
        for (i in 0 until arr.length()) {
            perRecord { emit(packageFromJson(arr.getJSONObject(i))) }
        }
    }

    private fun parseJsonl(input: InputStream) {
        // Stream one package object per line; a bad line is skipped.
        forEachLine(input) { line ->
            val trimmed = line.trim()
            if (trimmed.isEmpty()) return@forEachLine
            perRecord { emit(packageFromJson(JSONObject(trimmed))) }
        }
    }

    private fun packageFromJson(obj: JSONObject): PackageResult {
        val result = PackageResult()
        // Optional scalars default like the protobuf parser, so a record that omits
        // a blank field (e.g. installer) or has no files still parses.
        result.name = obj.optString("name", "")
        result.disabled = obj.optBoolean("disabled", false)
        result.installer = obj.optString("installer", "")
        result.uid = obj.optInt("uid", -1)
        result.system = obj.optBoolean("system", false)
        result.thirdParty = obj.optBoolean("third_party", false)

        val filesArray = obj.optJSONArray("files") ?: return result
        for (j in 0 until filesArray.length()) {
            val fileObj = filesArray.getJSONObject(j)
            val certs = mutableListOf<Map<String, String>>()

            // AndroidQF format: { "certificate": { "Md5": "...", "Sha1": "...", "Sha256": "..." } }
            val certificateInfo = fileObj.optJSONObject("certificate")
            if (certificateInfo != null) {
                val md5 = certificateInfo.optString("Md5", null)
                val sha1 = certificateInfo.optString("Sha1", null)
                val sha256 = certificateInfo.optString("Sha256", null)

                val certMap = hashMapOf<String, String>()
                if (md5 != null) certMap["md5"] = md5
                if (sha1 != null) certMap["sha1"] = sha1
                if (sha256 != null) certMap["sha256"] = sha256
                if (certMap.isNotEmpty()) certs.add(certMap)
            }

            // Bugbane format: { "certificates": [ { "md5": "...", "sha1": "...", "sha256": "..." }, ... ] }
            val certificates = fileObj.optJSONArray("certificates")
            if (certificates != null) {
                for (k in 0 until certificates.length()) {
                    val cert = certificates.optJSONObject(k) ?: continue
                    val certMap = hashMapOf<String, String>()
                    val md5 = cert.optString("md5", null)
                    val sha1 = cert.optString("sha1", null)
                    val sha256 = cert.optString("sha256", null)
                    if (md5 != null) certMap["md5"] = md5
                    if (sha1 != null) certMap["sha1"] = sha1
                    if (sha256 != null) certMap["sha256"] = sha256
                    if (certMap.isNotEmpty()) certs.add(certMap)
                }
            }

            result.files.add(
                mapOf(
                    "path" to fileObj.optString("path", ""),
                    "local_name" to fileObj.optString("local_name", ""),
                    "md5" to fileObj.optString("md5", ""),
                    "sha1" to fileObj.optString("sha1", ""),
                    "sha256" to fileObj.optString("sha256", ""),
                    "sha512" to fileObj.optString("sha512", ""),
                    "certificates" to certs,
                ),
            )
        }
        return result
    }

    /**
     * OEM preloads sit at `/data/app/<Name>/<Name>.apk`, a directory named after the APK; the
     * installer puts user installs under random `~~...==` directories as `base.apk`. `pm` lists
     * preloads as third-party with no installer, which would read as a sideload; they are reported
     * as information instead, since only the image or root can put them there.
     */
    private fun isPreloaded(result: PackageResult): Boolean =
        result.files.isNotEmpty() && result.files.all { Utils.isPreloadedApkPath(it["path"].toString()) }

    override fun checkRecord(record: Any) {
        val result = record as? PackageResult ?: return

        if (Utils.ROOT_PACKAGES.contains(result.name)) {
            detected.add(Detection(DetectionType.PACKAGES_ROOT_PACKAGE, result.name))
            return
        }

        if ("null" == result.installer && !result.system) {
            detected.add(
                Detection(
                    if (isPreloaded(result)) DetectionType.PACKAGES_PRELOADED else DetectionType.PACKAGES_ADB_INSTALLED,
                    result.name
                )
            )
        } else if (Utils.THIRD_PARTY_STORE_INSTALLERS.contains(result.installer)) {
            detected.add(Detection(DetectionType.PACKAGES_THIRD_PARTY_STORE_INSTALLED, result.name, result.installer))
        } else if (Utils.BROWSER_INSTALLERS.contains(result.installer)) {
            detected.add(Detection(DetectionType.PACKAGES_BROWSER_INSTALLED, result.name, result.installer))
        }

        if (Utils.SECURITY_PACKAGES.contains(result.name) && result.disabled) {
            detected.add(Detection(DetectionType.PACKAGES_SECURITY_DISABLED, result.name))
        }

        if (Utils.SYSTEM_UPDATE_PACKAGES.contains(result.name) && result.disabled) {
            detected.add(Detection(DetectionType.PACKAGES_SYSTEM_UPDATE_DISABLED, result.name))
        }

        if (indicators == null) return

        detected.addAll(indicators!!.matchString(result.name, IndicatorType.APP_ID))
        for (packageFile in result.files) {
            addPackageIocMatches(result.name, packageFile["path"] as? String, IndicatorType.FILE_PATH)
            addPackageIocMatches(result.name, packageFile["md5"] as? String, IndicatorType.FILE_HASH_MD5)
            addPackageIocMatches(result.name, packageFile["sha1"] as? String, IndicatorType.FILE_HASH_SHA1)
            addPackageIocMatches(result.name, packageFile["sha256"] as? String, IndicatorType.FILE_HASH_SHA256)

            val certList = packageFile["certificates"] as? List<*> ?: continue
            for (certObj in certList) {
                val certAny = certObj as? Map<*, *> ?: continue
                addPackageIocMatches(result.name, certAny["md5"] as? String, IndicatorType.APP_CERT_HASH_MD5)
                addPackageIocMatches(result.name, certAny["sha1"] as? String, IndicatorType.APP_CERT_HASH_SHA1)
                addPackageIocMatches(result.name, certAny["sha256"] as? String, IndicatorType.APP_CERT_HASH_SHA256)
            }
        }
    }

    private fun addPackageIocMatches(packageName: String, matched: String?, type: IndicatorType) {
        if (indicators == null || matched == null || matched.trim().isEmpty()) return
        for (detection in indicators!!.matchString(matched, type)) {
            val value = detection.value.toMutableList()
            value.add(packageName)
            detected.add(Detection(DetectionType.IOC_MATCH, value))
        }
    }
}
