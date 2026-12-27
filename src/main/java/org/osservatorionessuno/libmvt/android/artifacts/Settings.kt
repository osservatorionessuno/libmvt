package org.osservatorionessuno.libmvt.android.artifacts

import org.osservatorionessuno.libmvt.common.AbstractInput
import org.osservatorionessuno.libmvt.common.Detection
import org.osservatorionessuno.libmvt.common.DetectionType

/** Parser for Android settings files. */
class Settings : AndroidArtifact() {

    private class DangerousSetting(val key: String, val safeValue: String, val description: String)

    override fun paths(): List<String> =
        listOf("settings_system.txt", "settings_secure.txt", "settings_global.txt")

    override fun parse(artifactInput: AbstractInput) {
        val map = hashMapOf<String, String>()
        forEachLine(artifactInput.inputStream) { raw ->
            perRecord {
                val line = raw.trim()
                if (line.isEmpty() || !line.contains("=")) return@perRecord
                val parts = line.split("=", limit = 2)
                map[parts[0]] = if (parts.size > 1) parts[1] else ""
            }
        }

        // One record per settings file: a value is only dangerous relative to its key.
        perRecord { emit(map) }
    }

    override fun checkRecord(record: Any) {
        val settings = record as? Map<*, *> ?: return
        for ((key, value) in settings) {
            val ds = DANGEROUS_SETTINGS[key as? String ?: continue] ?: continue
            if (ds.safeValue != value) {
                detected.add(
                    Detection(
                        DetectionType.DANGEROUS_SETTINGS,
                        ds.description,
                        key as String,
                        value?.toString() ?: ""
                    )
                )
            }
        }
    }

    companion object {
        private val DANGEROUS_SETTINGS: Map<String, DangerousSetting> = listOf(
            DangerousSetting("verifier_verify_adb_installs", "1", "disabled Google Play Services apps verification"),
            DangerousSetting("package_verifier_enable", "1", "disabled Google Play Protect"),
            DangerousSetting("package_verifier_state", "1", "disabled APK package verification"),
            DangerousSetting("package_verifier_user_consent", "1", "disabled Google Play Protect"),
            DangerousSetting("upload_apk_enable", "1", "disabled Google Play Protect"),
            DangerousSetting("adb_install_need_confirm", "1", "disabled confirmation of adb apps installation"),
            DangerousSetting("send_security_reports", "1", "disabled sharing of security reports"),
            DangerousSetting("samsung_errorlog_agree", "1", "disabled sharing of crash logs with manufacturer"),
            DangerousSetting("send_action_app_error", "1", "disabled applications errors reports"),
            DangerousSetting("accessibility_enabled", "0", "enabled accessibility services"),
        ).associateBy { it.key }
    }
}
