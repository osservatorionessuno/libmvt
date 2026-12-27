package org.osservatorionessuno.libmvt.android.artifacts

import org.osservatorionessuno.libmvt.common.AbstractInput
import org.osservatorionessuno.libmvt.common.Detection
import org.osservatorionessuno.libmvt.common.DetectionType
import org.osservatorionessuno.libmvt.common.Utils
import java.io.ByteArrayInputStream
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.Base64

/** Parser for dumpsys adb output. */
class DumpsysAdb : DumpsysArtifact() {

    private var hostFingerprints: Set<String> = emptySet()

    /**
     * Declare adb keys belonging to the acquiring host (adb_keys lines, e.g. from
     * adb_host_key.pub). Matching keys are reported as [DetectionType.ADB_HOST_FINGERPRINT]
     * instead of [DetectionType.ADB_FINGERPRINT].
     */
    fun setHostKeys(keys: Collection<String>) {
        val fingerprints = mutableSetOf<String>()
        for (key in keys) {
            val fingerprint = fingerprintOf(key)
            if (fingerprint.isNotEmpty()) fingerprints.add(fingerprint)
        }
        hostFingerprints = fingerprints
    }

    override fun parse(artifactInput: AbstractInput) {
        val res = hashMapOf<String, Any?>()
        var inXml = false
        var xmlBuilder: StringBuilder? = null

        extractDumpsysSection(artifactInput.inputStream, "adb:") { rawLine ->
            val line = rawLine.trim()
            if (line.startsWith("user_keys=")) {
                val value = line.substring(10).trim()
                perRecord { res["user_keys"] = mutableListOf(calculateKeyInfo(value)) }
                return@extractDumpsysSection
            }
            if (line.startsWith("keystore=")) {
                val after = line.substring(9).trim()
                if (after.startsWith("<?xml")) {
                    inXml = true
                    xmlBuilder = StringBuilder(after).append('\n')
                    if (after.contains("</keyStore>")) {
                        val xml = xmlBuilder.toString()
                        inXml = false
                        xmlBuilder = null
                        completeKeystore(res, xml)
                    }
                } else {
                    perRecord { res["keystore"] = listOf(after) }
                }
                return@extractDumpsysSection
            }
            if (inXml) {
                xmlBuilder?.append(rawLine)?.append('\n')
                if (rawLine.contains("</keyStore>")) {
                    val xml = xmlBuilder.toString()
                    inXml = false
                    xmlBuilder = null
                    completeKeystore(res, xml)
                }
            }
        }

        // The whole section collapses into a single record: one keystore per device.
        perRecord { emit(res) }
    }

    /**
     * A DOCTYPE in the device-controlled keystore blob is rejected loudly (see
     * [Utils.rejectDoctypeDeclarations]); any other malformed XML only drops the keystore list.
     */
    private fun completeKeystore(res: MutableMap<String, Any?>, xml: String) {
        Utils.rejectDoctypeDeclarations(xml)
        perRecord { res["keystore"] = parseXml(xml) }
    }

    private fun parseXml(xml: String): List<Map<String, String>> {
        // Device-controlled keystore blob: DOCTYPE is rejected before we get here, then the
        // rest is parsed with a hardened factory.
        val doc = Utils.secureDocumentBuilderFactory().newDocumentBuilder()
            .parse(ByteArrayInputStream(xml.toByteArray(StandardCharsets.UTF_8)))
        val list = mutableListOf<Map<String, String>>()
        val nodes = doc.getElementsByTagName("adbKey")
        for (i in 0 until nodes.length) {
            val el = nodes.item(i)
            val key = el.attributes.getNamedItem("key").nodeValue
            val map = calculateKeyInfo(key).toMutableMap()
            val lc = el.attributes.getNamedItem("lastConnection")
            if (lc != null) map["last_connected"] = lc.nodeValue
            list.add(map)
        }
        return list
    }

    private fun calculateKeyInfo(userKey: String): Map<String, String> {
        val keyBase64: String
        var user = ""
        val space = userKey.indexOf(' ')
        if (space >= 0) {
            keyBase64 = userKey.substring(0, space)
            user = userKey.substring(space + 1)
        } else {
            keyBase64 = userKey
        }
        return mapOf(
            "user" to user,
            "fingerprint" to fingerprintOf(keyBase64),
            "key" to keyBase64,
        )
    }

    override fun checkRecord(record: Any) {
        val adb = record as? Map<*, *> ?: return

        val userKeys = adb["user_keys"] as? List<*> ?: return

        for (rawKey in userKeys) {
            val userKey = rawKey as? Map<*, *> ?: continue
            val fingerprint = userKey["fingerprint"] as? String ?: ""
            val type = if (hostFingerprints.contains(fingerprint)) {
                DetectionType.ADB_HOST_FINGERPRINT
            } else {
                DetectionType.ADB_FINGERPRINT
            }
            val user = userKey["user"] as? String ?: ""
            detected.add(
                Detection(
                    type,
                    fingerprint,
                    if (user.isEmpty()) "unknown user" else user,
                ),
            )
        }
    }

    companion object {
        /**
         * MD5 colon-hex fingerprint of an adb public key, given either the base64 blob or a full
         * adb_keys line (base64 followed by a comment). Empty string if the key does not decode.
         */
        @JvmStatic
        fun fingerprintOf(key: String): String {
            var keyBase64 = key.trim()
            val space = keyBase64.indexOf(' ')
            if (space >= 0) keyBase64 = keyBase64.substring(0, space)
            return try {
                val raw = Base64.getDecoder().decode(keyBase64)
                // nosemgrep: java.lang.security.audit.crypto.use-of-md5.use-of-md5 - ADB fingerprints are legacy MD5 identifiers, not signatures.
                val md = MessageDigest.getInstance("MD5")
                val digest = md.digest(raw)
                val col = StringBuilder()
                for (b in digest) {
                    if (col.isNotEmpty()) col.append(':')
                    col.append((b.toInt() and 0xFF).toString(16).uppercase().padStart(2, '0'))
                }
                col.toString()
            } catch (e: IllegalArgumentException) {
                ""
            } catch (e: java.security.NoSuchAlgorithmException) {
                ""
            }
        }
    }
}
