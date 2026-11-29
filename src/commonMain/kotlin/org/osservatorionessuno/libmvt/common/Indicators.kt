package org.osservatorionessuno.libmvt.common

/**
 * In-memory IOC store and matcher.
 *
 * File / STIX loading is platform-specific ([loadFromDirectory]); Native hosts should
 * call [addKeyword] or load on JVM and pass the instance in.
 *
 * ponytail: substring types use a linear keyword scan (not Aho-Corasick). Fine for
 * typical feeds; upgrade with an expect/actual trie if match time shows up in profiles.
 */
class Indicators {
    enum class IndicatorType {
        OTHER,
        DOMAIN,
        URL,
        PROCESS,
        EMAIL,
        APP_ID,
        PROPERTY,
        FILE_PATH,
        FILE_NAME,
        FILE_HASH_MD5,
        FILE_HASH_SHA1,
        FILE_HASH_SHA256,
        APP_CERT_HASH_MD5,
        APP_CERT_HASH_SHA1,
        APP_CERT_HASH_SHA256,
        IOS_PROFILE_ID,
    }

    private val malwareByKeyword:
        MutableMap<IndicatorType, MutableMap<String, LinkedHashSet<String>>> =
        mutableMapOf()

    private var stringResolver: StringResolver = EmptyStringResolver()

    init {
        for (type in TYPE_BY_KEY.values.toSet()) {
            malwareByKeyword[type] = mutableMapOf()
        }
    }

    fun setStringResolver(resolver: StringResolver?) {
        if (resolver != null) {
            stringResolver = resolver
        }
    }

    /** Host-injected copy resolver (reserved for future IOC message formatting). */
    fun stringResolver(): StringResolver = stringResolver

    /**
     * Load indicators from a folder of `.json` / `.stix2` files.
     * [dir] is a filesystem path [String] on all platforms; on JVM a `java.io.File` is also accepted.
     */
    fun loadFromDirectory(dir: Any) {
        platformLoadIndicatorsFromDirectory(this, dir)
    }

    fun addKeyword(type: IndicatorType, value: String?, malware: String? = null) {
        if (value == null || value.trim().isEmpty()) return
        val byKeyword = malwareByKeyword[type] ?: return
        val keyword = value.lowercase()
        val families = byKeyword.getOrPut(keyword) { LinkedHashSet() }
        if (!malware.isNullOrEmpty()) {
            families.add(malware)
        }
    }

    /** Match string against loaded indicators. */
    fun matchString(s: String?, type: IndicatorType): List<Detection> {
        if (s == null) return emptyList()
        val byKeyword = malwareByKeyword[type] ?: return emptyList()
        return if (type in SUBSTRING_MATCH_TYPES) {
            matchSubstring(s, type, byKeyword)
        } else {
            matchExact(s, type, byKeyword)
        }
    }

    private fun matchSubstring(
        s: String,
        type: IndicatorType,
        byKeyword: Map<String, LinkedHashSet<String>>,
    ): List<Detection> {
        val haystack = s.lowercase()
        val detections = mutableListOf<Detection>()
        for ((keyword, families) in byKeyword) {
            if (isWholeWordMatch(haystack, keyword)) {
                addDetections(detections, families, type, s)
            }
        }
        return detections
    }

    private fun matchExact(
        s: String,
        type: IndicatorType,
        byKeyword: Map<String, LinkedHashSet<String>>,
    ): List<Detection> {
        val haystackLower = s.lowercase()
        val families = byKeyword[haystackLower]
        if (families != null) {
            val detections = ArrayList<Detection>(1)
            addDetections(detections, families, type, s)
            return detections
        }
        if (type != IndicatorType.PROCESS) {
            return emptyList()
        }
        val n = haystackLower.length
        if (n < PROCESS_COMM_TRUNCATED_MIN || n > PROCESS_COMM_TRUNCATED_MAX) {
            return emptyList()
        }
        val detections = mutableListOf<Detection>()
        for ((keyword, fam) in byKeyword) {
            if (keyword.length > n && keyword.startsWith(haystackLower)) {
                addDetections(detections, fam, type, s)
            }
        }
        return detections
    }

    private fun addDetections(
        detections: MutableList<Detection>,
        families: LinkedHashSet<String>?,
        type: IndicatorType,
        s: String,
    ) {
        if (families == null || families.isEmpty()) {
            detections.add(Detection(DetectionType.IOC_MATCH, "", type.name, s))
            return
        }
        for (family in families) {
            detections.add(Detection(DetectionType.IOC_MATCH, family, type.name, s))
        }
    }

    companion object {
        private val TYPE_BY_KEY = HashMap<String, IndicatorType>()

        init {
            register(IndicatorType.DOMAIN, "domain-name:value", "ipv4-addr:value")
            register(IndicatorType.URL, "url:value")
            register(IndicatorType.PROCESS, "process:name")
            register(IndicatorType.EMAIL, "email-addr:value")
            register(IndicatorType.APP_ID, "app:id")
            register(IndicatorType.PROPERTY, "android-property:name")
            register(IndicatorType.FILE_PATH, "file:path")
            register(IndicatorType.FILE_NAME, "file:name")
            register(IndicatorType.FILE_HASH_MD5, "file:hashes.md5")
            register(IndicatorType.FILE_HASH_SHA1, "file:hashes.sha1")
            register(IndicatorType.FILE_HASH_SHA256, "file:hashes.sha256")
            register(IndicatorType.APP_CERT_HASH_MD5, "app:cert.md5")
            register(IndicatorType.APP_CERT_HASH_SHA1, "app:cert.sha1")
            register(IndicatorType.APP_CERT_HASH_SHA256, "app:cert.sha256")
            register(IndicatorType.IOS_PROFILE_ID, "configuration-profile:id")
        }

        private fun register(type: IndicatorType, vararg keys: String) {
            for (key in keys) {
                TYPE_BY_KEY[key] = type
            }
        }

        private val SUBSTRING_MATCH_TYPES = setOf(
            IndicatorType.DOMAIN,
            IndicatorType.URL,
            IndicatorType.FILE_PATH,
            IndicatorType.FILE_NAME,
        )

        private const val PROCESS_COMM_TRUNCATED_MIN = 15
        private const val PROCESS_COMM_TRUNCATED_MAX = 16

        private val STIX_EQUALITY_PATTERN =
            Regex("^\\[\\s*(?<key>[^=\\s]+)\\s*=\\s*'(?<value>(?:\\\\.|[^'])*)'\\s*\\]$")
        private val STIX_STRING_ESCAPE = Regex("\\\\(['\\\\])")

        @kotlin.jvm.JvmStatic
        fun typeForKey(key: String?): IndicatorType? {
            if (key == null) return null
            return TYPE_BY_KEY[normalizeIndicatorKey(key)]
        }

        @kotlin.jvm.JvmStatic
        fun normalizeIndicatorKey(key: String): String {
            val lower = key.trim().lowercase()
            val prefix = when {
                lower.startsWith("file:hashes.") -> "file:hashes."
                lower.startsWith("app:cert.") -> "app:cert."
                else -> null
            } ?: return lower
            return prefix + lower.substring(prefix.length)
                .replace("'", "")
                .replace("\"", "")
                .replace("-", "")
                .trim()
        }

        internal fun parsePattern(pattern: String?): ParsedPattern? {
            if (pattern == null) return null
            val matcher = STIX_EQUALITY_PATTERN.matchEntire(pattern.trim()) ?: return null
            val type = typeForKey(matcher.groups["key"]?.value) ?: return null
            val raw = matcher.groups["value"]?.value ?: return null
            val value = STIX_STRING_ESCAPE.replace(raw, "$1")
            return ParsedPattern(type, value)
        }

        /**
         * Whole-word match in the Aho-Corasick sense: keyword appears bounded by
         * non-alphanumeric edges (or string ends).
         */
        internal fun isWholeWordMatch(haystackLower: String, keywordLower: String): Boolean {
            if (keywordLower.isEmpty()) return false
            var from = 0
            while (from <= haystackLower.length) {
                val idx = haystackLower.indexOf(keywordLower, from)
                if (idx < 0) return false
                val beforeOk = idx == 0 || !haystackLower[idx - 1].isLetterOrDigit()
                val after = idx + keywordLower.length
                val afterOk = after == haystackLower.length || !haystackLower[after].isLetterOrDigit()
                if (beforeOk && afterOk) return true
                from = idx + 1
            }
            return false
        }
    }

    internal data class ParsedPattern(val type: IndicatorType, val value: String)
}

internal expect fun platformLoadIndicatorsFromDirectory(target: Indicators, dir: Any)
