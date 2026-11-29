package org.osservatorionessuno.libmvt.ios.sysdiagnose.parse

/**
 * Pure parsers for sysdiagnose text/XML snippets. Kept in commonMain so JVM unit tests can
 * exercise them without the iOS toolchain.
 */

data class SystemVersionRecord(
    val productVersion: String? = null,
    val productBuildVersion: String? = null,
    val productName: String? = null,
)

data class SysdiagnoseInfoRecord(
    val productName: String? = null,
    val productType: String? = null,
    val serialNumber: String? = null,
    val osVersion: String? = null,
    val regionCode: String? = null,
    val buildVersion: String? = null,
)

data class MobileInstallationRecord(
    val line: String,
    val bundleId: String? = null,
    val path: String? = null,
)

data class CrashReportRecord(
    val process: String? = null,
    val path: String? = null,
    val rawSnippet: String,
)

data class ShutdownLogRecord(
    val pid: String,
    val client: String,
    val isodate: String = "",
)

data class ProcessListRecord(
    val raw: String,
    val name: String,
    val path: String? = null,
)

object SystemVersionParser {
    private val KEY_TAG = Regex("""<key>\s*([^<]+?)\s*</key>\s*<(string|integer)>\s*([^<]*?)\s*</(?:string|integer)>""")

    /** XML plist only (v1). Binary plist returns empty. */
    fun parseXml(content: String): SystemVersionRecord {
        if (content.startsWith("bplist")) return SystemVersionRecord()
        var productVersion: String? = null
        var productBuildVersion: String? = null
        var productName: String? = null
        for (m in KEY_TAG.findAll(content)) {
            when (m.groupValues[1].trim()) {
                "ProductVersion" -> productVersion = m.groupValues[3].trim()
                "ProductBuildVersion" -> productBuildVersion = m.groupValues[3].trim()
                "ProductName" -> productName = m.groupValues[3].trim()
            }
        }
        return SystemVersionRecord(productVersion, productBuildVersion, productName)
    }
}

object SysdiagnoseInfoParser {
    private val LINE = Regex("""^\s*([A-Za-z0-9]+)\s*=>\s*(.*?)\s*$""")

    fun parse(content: String): SysdiagnoseInfoRecord {
        var productName: String? = null
        var productType: String? = null
        var serialNumber: String? = null
        var osVersion: String? = null
        var regionCode: String? = null
        var buildVersion: String? = null
        for (raw in content.lineSequence()) {
            val match = LINE.matchEntire(raw) ?: continue
            val key = match.groupValues[1]
            val value = match.groupValues[2].trim().trim('"')
            if (value.isEmpty()) continue
            when (key) {
                "ProductName" -> productName = productName ?: value
                "ProductType" -> productType = productType ?: value
                "SerialNumber" -> serialNumber = serialNumber ?: value
                "OSVersion" -> osVersion = osVersion ?: value
                "RegionCode" -> regionCode = regionCode ?: value
                "BuildVersion" -> buildVersion = buildVersion ?: value.removeSuffix(" -")
            }
        }
        return SysdiagnoseInfoRecord(
            productName = productName,
            productType = productType,
            serialNumber = serialNumber,
            osVersion = osVersion,
            regionCode = regionCode,
            buildVersion = buildVersion,
        )
    }
}

object MobileInstallationParser {
    private val BUNDLE = Regex("""(?:com|net|org|io)\.[A-Za-z0-9_.-]+""")
    private val PATH = Regex("""(/private/var/[^\s]+|/var/[^\s]+)""")

    fun parseLine(line: String): MobileInstallationRecord? {
        val trimmed = line.trim()
        if (trimmed.isEmpty()) return null
        return MobileInstallationRecord(
            line = trimmed,
            bundleId = BUNDLE.find(trimmed)?.value,
            path = PATH.find(trimmed)?.value,
        )
    }
}

object CrashReportsParser {
    private val PROC = Regex("""(?i)"procName"\s*:\s*"([^"]+)"""")
    private val PATH = Regex("""(?i)"path"\s*:\s*"([^"]+)"""")
    private val LEGACY_PROCESS = Regex("""(?i)^Process:\s*(\S+)""")

    fun parse(content: String): CrashReportRecord {
        val proc = PROC.find(content)?.groupValues?.get(1)
            ?: LEGACY_PROCESS.find(content.lineSequence().firstOrNull().orEmpty())?.groupValues?.get(1)
        val path = PATH.find(content)?.groupValues?.get(1)
        val snippet = content.lineSequence().take(8).joinToString("\n")
        return CrashReportRecord(process = proc, path = path, rawSnippet = snippet)
    }
}

object ShutdownLogParser {
    /**
     * MVT-compatible extraction of processes present at SIGTERM.
     * Emits one record per process tied to the enclosing SIGTERM timestamp when available.
     */
    fun parse(content: String): List<ShutdownLogRecord> {
        val results = ArrayList<ShutdownLogRecord>()
        val current = ArrayList<Pair<String, String>>() // pid to client
        val recent = ArrayList<Pair<String, String>>()

        for (raw in content.lineSequence()) {
            val line = raw.trim()
            when {
                line.startsWith("remaining client pid:") -> {
                    val pid = line.substringAfter("pid: ").substringBefore(" (").trim()
                    val client = line.substringAfter("(").substringBefore(")").trim()
                    if (pid.isNotEmpty() && client.isNotEmpty()) {
                        current.add(pid to client)
                    }
                }
                line.startsWith("After ") -> {
                    recent.addAll(current)
                    current.clear()
                }
                line.startsWith("SIGTERM:") -> {
                    recent.addAll(current)
                    current.clear()
                    val isodate = extractTimestamp(line)
                    for ((pid, client) in recent) {
                        results.add(ShutdownLogRecord(pid = pid, client = client, isodate = isodate))
                    }
                    recent.clear()
                }
            }
        }
        return results
    }

    private fun extractTimestamp(line: String): String {
        val bracket = Regex("""\[(\d+)\]""").find(line)?.groupValues?.get(1)
        if (bracket != null) return bracket
        val at = Regex("""@(\d{10})""").find(line)?.groupValues?.get(1)
        return at ?: ""
    }
}

object ProcessListParser {
    fun parseLine(line: String): ProcessListRecord? {
        val trimmed = line.trim()
        if (trimmed.isEmpty()) return null
        // Common ps formats: COMMAND at end, or path-like token.
        val tokens = trimmed.split(Regex("\\s+"))
        if (tokens.isEmpty()) return null
        val last = tokens.last()
        val path = tokens.firstOrNull { it.startsWith("/") }
        val name = path?.substringAfterLast('/') ?: last.substringAfterLast('/')
        if (name.isEmpty()) return null
        return ProcessListRecord(raw = trimmed, name = name, path = path)
    }
}
