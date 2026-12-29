package org.osservatorionessuno.libmvt.common

import com.google.gson.stream.JsonReader
import com.google.gson.stream.JsonToken
import org.ahocorasick.trie.Emit
import org.ahocorasick.trie.Trie
import java.io.BufferedInputStream
import java.io.File
import java.io.FileInputStream
import java.io.InputStreamReader
import java.nio.charset.StandardCharsets
import java.util.ArrayList
import java.util.EnumMap

/**
 * Loads indicators from .json and .stix2 (JSON) files and matches strings.
 * Files are parsed as a stream (Gson's pull parser), never held in memory.
 * Exact-match types (process names, app IDs, hashes, …) are looked up in a map.
 * Domain/URL/path/name types use Aho-Corasick with whole-word matching.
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

    private val trieBuilders: MutableMap<IndicatorType, Trie.TrieBuilder> = EnumMap(IndicatorType::class.java)
    private val tries: MutableMap<IndicatorType, Trie> = EnumMap(IndicatorType::class.java)
    private val malwareByKeyword: MutableMap<IndicatorType, MutableMap<String, LinkedHashSet<String>>> =
        EnumMap(IndicatorType::class.java)

    /** Apex (`evil.com`) of DOMAIN indicators written as `www.evil.com`: its families. */
    private val wwwApexFamilies = hashMapOf<String, LinkedHashSet<String>>()

    /** Trie of the apexes in [wwwApexFamilies], scanned in one pass over the text. */
    private val wwwApexTrieBuilder = Trie.builder().ignoreCase()
    private var wwwApexTrie: Trie? = null
    private var stringResolver: StringResolver = JvmMapStringResolver()

    init {
        for (type in TYPE_BY_KEY.values.toSet()) {
            malwareByKeyword[type] = hashMapOf()
        }
        for (type in SUBSTRING_MATCH_TYPES) {
            val builder = Trie.builder().ignoreCase()
            // DOMAIN and FILE_PATH apply their own boundary checks in matchString
            // onlyWholeWords would look at the neighbouring text characters without knowing the path shape
            // (e.g. it drops a directory indicator ending in '/' before a file name).
            val ownBoundary = type == IndicatorType.DOMAIN || type == IndicatorType.FILE_PATH
            trieBuilders[type] = if (ownBoundary) builder else builder.onlyWholeWords()
        }
    }

    /**
     * Set the resolver used to obtain human-readable strings.
     * On Android, pass `StringResolver.forAndroid(context)`.
     * On JVM, you may pass `StringResolver.forJvmDefault()` or a custom instance.
     */
    fun setStringResolver(resolver: StringResolver?) {
        if (resolver != null) {
            this.stringResolver = resolver
        }
    }

    /** Load indicators from a folder containing .json or .stix2 files. */
    fun loadFromDirectory(dir: File?) {
        val files = dir?.listFiles { _, name -> name.endsWith(".json") || name.endsWith(".stix2") }
        if (files == null) {
            throw IllegalArgumentException("IOC directory is null or does not exist")
        }

        for (f in files) {
            loadFile(f)
        }
        buildTries()
    }

    /**
     * Streaming parse: only the handful of fields in use are ever materialized, so a file is
     * never held in memory regardless of size or formatting (a DOM parse peaks at ~10x the
     * file size, which for a multi-megabyte feed is a per-scan OOM risk on a phone).
     * Accepts shapes: a STIX 2.x bundle-like object with an "objects" array, an MVT-style
     * object with an "indicators" array, or a bare top-level array treated as a list of STIX
     * objects. Unreadable or malformed files are skipped.
     */
    private fun loadFile(f: File) {
        try {
            JsonReader(
                InputStreamReader(BufferedInputStream(FileInputStream(f)), StandardCharsets.UTF_8),
            ).use { reader ->
                if (reader.peek() == JsonToken.BEGIN_ARRAY) {
                    readStixObjects(reader)
                    return
                }
                reader.beginObject()
                while (reader.hasNext()) {
                    val name = reader.nextName()
                    if ("objects" == name && reader.peek() == JsonToken.BEGIN_ARRAY) {
                        // STIX 2.x bundle-like: { "objects": [ { "type":"indicator", "pattern":"[...]"} ] }
                        readStixObjects(reader)
                    } else if ("indicators" == name && reader.peek() == JsonToken.BEGIN_ARRAY) {
                        // MVT-style: { "indicators": [ { "domain-name:value": ["a.com", ...], ... } ] }
                        readMvtCollections(reader)
                    } else {
                        reader.skipValue()
                    }
                }
                reader.endObject()
            }
        } catch (e: Exception) {
            // skip unreadable or malformed files, as before
        }
    }

    private fun readStixObjects(reader: JsonReader) {
        val state = StixFileState()
        reader.beginArray()
        while (reader.hasNext()) {
            if (reader.peek() != JsonToken.BEGIN_OBJECT) {
                reader.skipValue()
                continue
            }
            ingestStixObject(readStixObject(reader), state)
        }
        reader.endArray()
        addResolvedStixKeywords(state)
    }

    private fun readStixObject(reader: JsonReader): StixFields {
        val fields = StixFields()
        reader.beginObject()
        while (reader.hasNext()) {
            when (reader.nextName()) {
                "type" -> fields.type = nextStringOrSkip(reader)
                "id" -> fields.id = nextStringOrSkip(reader)
                "name" -> fields.name = nextStringOrSkip(reader)
                "pattern" -> fields.pattern = nextStringOrSkip(reader)
                "relationship_type" -> fields.relationshipType = nextStringOrSkip(reader)
                "source_ref" -> fields.sourceRef = nextStringOrSkip(reader)
                "target_ref" -> fields.targetRef = nextStringOrSkip(reader)
                else -> reader.skipValue()
            }
        }
        reader.endObject()
        return fields
    }

    private fun ingestStixObject(fields: StixFields, state: StixFileState) {
        when (fields.type) {
            null -> return
            "malware" -> {
                val id = fields.id ?: return
                val name = fields.name?.trim() ?: ""
                if (name.isNotEmpty()) {
                    state.malwareById[id] = name
                }
            }

            "indicator" -> {
                val parsed = parsePattern(fields.pattern) ?: return
                state.indicators.add(PendingIndicator(fields.id, parsed.type, parsed.value))
            }

            "relationship" -> {
                if ("indicates" != fields.relationshipType) return
                val sourceRef = fields.sourceRef ?: return
                val targetRef = fields.targetRef ?: return
                state.indicates.add(StixIndicates(sourceRef, targetRef))
            }
        }
    }

    private fun addResolvedStixKeywords(state: StixFileState) {
        val fallback = uniqueMalware(state.malwareById)
        val malwareByIndicator = hashMapOf<String, String>()
        for (rel in state.indicates) {
            val name = state.malwareById[rel.malwareId] ?: continue
            malwareByIndicator.putIfAbsent(rel.indicatorId, name)
        }
        for (indicator in state.indicators) {
            var malware = if (indicator.id != null) malwareByIndicator[indicator.id] else null
            if (malware == null) malware = fallback
            addKeyword(indicator.type, indicator.value, malware)
        }
    }

    private fun uniqueMalware(malwareById: Map<String, String>): String? {
        val names = malwareById.values.toSet()
        return if (names.size == 1) names.iterator().next() else null
    }

    private fun readMvtCollections(reader: JsonReader) {
        reader.beginArray()
        while (reader.hasNext()) {
            if (reader.peek() != JsonToken.BEGIN_OBJECT) {
                reader.skipValue()
                continue
            }
            reader.beginObject()
            while (reader.hasNext()) {
                val type = typeForKey(reader.nextName())
                if (type == null) {
                    reader.skipValue()
                } else if (reader.peek() == JsonToken.BEGIN_ARRAY) {
                    reader.beginArray()
                    while (reader.hasNext()) {
                        addKeyword(type, nextScalarOrNull(reader))
                    }
                    reader.endArray()
                } else {
                    addKeyword(type, nextScalarOrNull(reader))
                }
            }
            reader.endObject()
        }
        reader.endArray()
    }

    private fun nextScalarOrNull(reader: JsonReader): String? {
        return when (reader.peek()) {
            JsonToken.STRING, JsonToken.NUMBER -> reader.nextString()
            JsonToken.BOOLEAN -> reader.nextBoolean().toString()
            else -> {
                reader.skipValue()
                null
            }
        }
    }

    private fun addKeyword(type: IndicatorType, value: String?) {
        addKeyword(type, value, null)
    }

    private fun addKeyword(type: IndicatorType, value: String?, malware: String?) {
        if (value == null || value.trim().isEmpty()) return
        val byKeyword = malwareByKeyword[type] ?: return
        val keyword = if (SUBSTRING_MATCH_TYPES.contains(type)) {
            foldPerChar(value)
        } else {
            value.lowercase()
        }
        var key = keyword
        if (type == IndicatorType.FILE_PATH) {
            val stripped = trimTrailingSlashes(key)
            if (stripped.isNotEmpty()) key = stripped
        }
        val families = byKeyword.getOrPut(key) {
            trieBuilders[type]?.addKeyword(key)
            LinkedHashSet()
        }
        if (!malware.isNullOrEmpty()) {
            families.add(malware)
        }
        if (type == IndicatorType.DOMAIN && keyword.startsWith("www.") && keyword.length > 4) {
            val apexFamilies = wwwApexFamilies.getOrPut(keyword.substring(4)) {
                wwwApexTrieBuilder.addKeyword(keyword.substring(4))
                LinkedHashSet()
            }
            if (!malware.isNullOrEmpty()) {
                apexFamilies.add(malware)
            }
        }
    }

    /** Build the Aho-Corasick tries from the builders. */
    private fun buildTries() {
        trieBuilders.forEach { (type, builder) -> tries[type] = builder.build() }
        wwwApexTrie = wwwApexTrieBuilder.build()
    }

    /** Match string against loaded indicators. */
    fun matchString(s: String?, type: IndicatorType): List<Detection> {
        if (s == null) return emptyList()

        val byKeyword = malwareByKeyword[type] ?: return emptyList()

        val trie = tries[type] ?: return matchExact(s, type, byKeyword)

        val detections = mutableListOf<Detection>()
        for (e in trie.parseText(s)) {
            if (type == IndicatorType.DOMAIN && !atHostBoundary(s, e.start, e.end)) continue
            if (type == IndicatorType.FILE_PATH && !atPathBoundary(s, e.start, e.end)) continue
            addDetections(detections, byKeyword[e.keyword], type, s)
        }
        val apexTrie = wwwApexTrie
        if (type == IndicatorType.DOMAIN && apexTrie != null) {
            for (e in apexTrie.parseText(s)) {
                if (atBareHostBoundary(s, e)) {
                    addDetections(detections, wwwApexFamilies[e.keyword], type, s)
                }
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
        for ((keyword, kwFamilies) in byKeyword) {
            if (keyword.length > n && keyword.startsWith(haystackLower)) {
                addDetections(detections, kwFamilies, type, s)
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
        if (families.isNullOrEmpty()) {
            detections.add(Detection(DetectionType.IOC_MATCH, "", type.name, s))
            return
        }
        for (family in families) {
            detections.add(Detection(DetectionType.IOC_MATCH, family, type.name, s))
        }
    }

    private fun nextStringOrSkip(reader: JsonReader): String? {
        if (reader.peek() != JsonToken.STRING) {
            reader.skipValue()
            return null
        }
        return reader.nextString()
    }

    private class StixFileState {
        val malwareById = LinkedHashMap<String, String>()
        val indicators = mutableListOf<PendingIndicator>()
        val indicates = mutableListOf<StixIndicates>()
    }

    private class PendingIndicator(val id: String?, val type: IndicatorType, val value: String)

    private class ParsedPattern(val type: IndicatorType, val value: String)

    private class StixIndicates(val indicatorId: String, val malwareId: String)

    private class StixFields {
        var type: String? = null
        var id: String? = null
        var name: String? = null
        var pattern: String? = null
        var relationshipType: String? = null
        var sourceRef: String? = null
        var targetRef: String? = null
    }

    companion object {
        private val TYPE_BY_KEY: Map<String, IndicatorType> = hashMapOf<String, IndicatorType>().apply {
            register(this, IndicatorType.DOMAIN, "domain-name:value", "ipv4-addr:value")
            register(this, IndicatorType.URL, "url:value")
            register(this, IndicatorType.PROCESS, "process:name")
            register(this, IndicatorType.EMAIL, "email-addr:value")
            register(this, IndicatorType.APP_ID, "app:id")
            register(this, IndicatorType.PROPERTY, "android-property:name")
            register(this, IndicatorType.FILE_PATH, "file:path")
            register(this, IndicatorType.FILE_NAME, "file:name")
            register(this, IndicatorType.FILE_HASH_MD5, "file:hashes.md5")
            register(this, IndicatorType.FILE_HASH_SHA1, "file:hashes.sha1")
            register(this, IndicatorType.FILE_HASH_SHA256, "file:hashes.sha256")
            register(this, IndicatorType.APP_CERT_HASH_MD5, "app:cert.md5")
            register(this, IndicatorType.APP_CERT_HASH_SHA1, "app:cert.sha1")
            register(this, IndicatorType.APP_CERT_HASH_SHA256, "app:cert.sha256")
            register(this, IndicatorType.IOS_PROFILE_ID, "configuration-profile:id")
        }

        private fun register(map: MutableMap<String, IndicatorType>, type: IndicatorType, vararg keys: String) {
            for (key in keys) {
                map[key] = type
            }
        }

        /** Types scanned with Aho-Corasick `ignoreCase().onlyWholeWords()`. Others are exact-match. */
        private val SUBSTRING_MATCH_TYPES = setOf(
            IndicatorType.DOMAIN,
            IndicatorType.URL,
            IndicatorType.FILE_PATH,
            IndicatorType.FILE_NAME,
        )

        /**
         * Linux `TASK_COMM_LEN` is 16 including the NUL, so dumps typically
         * show 15 characters. Some tools keep 16. Match a longer IOC by prefix
         * only when the observed name is exactly that truncated length.
         */
        private const val PROCESS_COMM_TRUNCATED_MIN = 15
        private const val PROCESS_COMM_TRUNCATED_MAX = 16

        /**
         * Single STIX 2 equality observation, compact or spaced:
         * `[url:value='https://example.com/track?id=1']` or
         * `[file:hashes.'SHA-256' = '...']`.
         * The key stops at `=` (so query strings stay in the value).
         * The value is a single-quoted literal; `\\.` is an escape pair so
         * `\'` cannot terminate it.
         */
        private val STIX_EQUALITY_PATTERN = Regex(
            "^\\[\\s*(?<key>[^=\\s]+)\\s*=\\s*'(?<value>(?:\\\\.|[^'])*)'\\s*]$",
        )
        private val STIX_STRING_ESCAPE = Regex("\\\\(['\\\\])")

        /**
         * Map a STIX pattern key (e.g. `domain-name:value`) to its indicator type, or null.
         * Hash keys are normalised so spec-quoted forms match the lowercase MVT spelling.
         */
        @JvmStatic
        fun typeForKey(key: String?): IndicatorType? {
            if (key == null) return null
            return TYPE_BY_KEY[normalizeIndicatorKey(key)]
        }

        /**
         * STIX 2 requires single quotes around hash dictionary keys that contain hyphens
         * (e.g. `file:hashes.'SHA-256'`). MVT historically used the unquoted
         * lowercase form `file:hashes.sha256`. Strip quotes and hyphens from the
         * algorithm portion so all of these resolve to the same type:
         * `file:hashes.'SHA-256'`, `file:hashes.SHA-256`,
         * `file:hashes.SHA256`, `file:hashes.sha256`.
         * The same applies to SHA-1/MD5 and `app:cert.*` keys.
         */
        internal fun normalizeIndicatorKey(key: String): String {
            val lower = key.trim().lowercase()
            val prefix = when {
                lower.startsWith("file:hashes.") -> "file:hashes."
                lower.startsWith("app:cert.") -> "app:cert."
                else -> null
            }
            if (prefix == null) return lower
            return prefix + lower.substring(prefix.length)
                .replace("'", "")
                .replace("\"", "")
                .replace("-", "")
                .trim()
        }

        /** Parse a single STIX comparison like `[domain-name:value = 'evil.com']`. */
        private fun parsePattern(pattern: String?): ParsedPattern? {
            if (pattern == null) return null
            val match = STIX_EQUALITY_PATTERN.matchEntire(pattern.trim()) ?: return null
            val type = typeForKey(match.groups["key"]?.value) ?: return null
            val value = match.groups["value"]?.value?.let { STIX_STRING_ESCAPE.replace(it, "$1") } ?: return null
            return ParsedPattern(type, value)
        }

        /**
         * A domain or IP indicator matches whole labels: `evil.example` matches
         * `more.evil.example`, but not `notevil.example`, `more-evil.example`
         * or `evil.example.org`.
         */
        private fun atHostBoundary(s: String, start: Int, end: Int): Boolean {
            if (start > 0 && isHostChar(s[start - 1])) return false
            val next = end + 1
            if (next >= s.length) return true
            if (isHostChar(s[next])) return false
            return !(s[next] == '.' && next + 1 < s.length && isHostChar(s[next + 1]))
        }

        /**
         * A bare-host match is a whole host name, not a name under another label: the emit
         * starts at a label boundary and is not followed by another label, so an apex
         * `evil.com` hits `visit evil.com now` or `https://evil.com:443/x`,
         * but not `other.evil.com` or `evil.com.attacker.net`. A trailing dot is fine.
         */
        private fun atBareHostBoundary(s: String, e: Emit): Boolean {
            val start = e.start
            if (start > 0 && (isHostChar(s[start - 1]) || s[start - 1] == '.')) return false
            return atHostBoundary(s, start, e.end)
        }

        private fun isHostChar(c: Char): Boolean =
            c.isLetterOrDigit() || c == '-' || c == '_'

        private fun isPathNameChar(c: Char): Boolean =
            c.isLetterOrDigit() || c == '.' || c == '_' || c == '-'

        private fun atPathBoundary(s: String, start: Int, end: Int): Boolean {
            if (start > 0 && isPathNameChar(s[start - 1])) return false
            val next = end + 1
            return next >= s.length || !isPathNameChar(s[next])
        }

        private fun trimTrailingSlashes(s: String): String {
            var end = s.length
            while (end > 0 && s[end - 1] == '/') end--
            return s.substring(0, end)
        }

        /**
         * Lowercase one char at a time, exactly as the Aho-Corasick matcher folds the scanned text.
         * `String.lowercase()` could differ and would make the
         * trie keyword a string the folded text can never produce.
         */
        @JvmStatic
        fun foldPerChar(s: String): String {
            val chars = CharArray(s.length)
            for (i in chars.indices) {
                chars[i] = s[i].lowercaseChar()
            }
            return String(chars)
        }
    }
}
