package org.osservatorionessuno.libmvt.common

import com.google.gson.stream.JsonReader
import com.google.gson.stream.JsonToken
import java.io.BufferedInputStream
import java.io.File
import java.io.FileInputStream
import java.io.InputStreamReader
import java.nio.charset.StandardCharsets

/**
 * JVM STIX / MVT JSON load for [Indicators]. Uses Gson's pull parser (never a full DOM).
 */
internal actual fun platformLoadIndicatorsFromDirectory(target: Indicators, dir: Any) {
    val directory = when (dir) {
        is File -> dir
        is String -> File(dir)
        else -> throw IllegalArgumentException("IOC directory must be a File or path String")
    }
    val files = directory.listFiles { _, name ->
        name.endsWith(".json") || name.endsWith(".stix2")
    } ?: throw IllegalArgumentException("IOC directory is null or does not exist")

    for (f in files) {
        loadFile(target, f)
    }
}

private fun loadFile(target: Indicators, f: File) {
    try {
        JsonReader(
            InputStreamReader(BufferedInputStream(FileInputStream(f)), StandardCharsets.UTF_8),
        ).use { reader ->
            if (reader.peek() == JsonToken.BEGIN_ARRAY) {
                readStixObjects(target, reader)
                return
            }
            reader.beginObject()
            while (reader.hasNext()) {
                when (val name = reader.nextName()) {
                    "objects" -> if (reader.peek() == JsonToken.BEGIN_ARRAY) {
                        readStixObjects(target, reader)
                    } else {
                        reader.skipValue()
                    }
                    "indicators" -> if (reader.peek() == JsonToken.BEGIN_ARRAY) {
                        readMvtCollections(target, reader)
                    } else {
                        reader.skipValue()
                    }
                    else -> reader.skipValue()
                }
            }
            reader.endObject()
        }
    } catch (_: Exception) {
        // skip unreadable or malformed files, as before
    }
}

private fun readStixObjects(target: Indicators, reader: JsonReader) {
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
    addResolvedStixKeywords(target, state)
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
        "malware" -> {
            val id = fields.id ?: return
            val name = fields.name?.trim().orEmpty()
            if (name.isNotEmpty()) {
                state.malwareById[id] = name
            }
        }
        "indicator" -> {
            val parsed = Indicators.parsePattern(fields.pattern) ?: return
            state.indicators.add(PendingIndicator(fields.id, parsed.type, parsed.value))
        }
        "relationship" -> {
            if (fields.relationshipType != "indicates") return
            val source = fields.sourceRef ?: return
            val targetRef = fields.targetRef ?: return
            state.indicates.add(StixIndicates(source, targetRef))
        }
    }
}

private fun addResolvedStixKeywords(target: Indicators, state: StixFileState) {
    val fallback = uniqueMalware(state.malwareById)
    val malwareByIndicator = HashMap<String, String>()
    for (rel in state.indicates) {
        val name = state.malwareById[rel.malwareId] ?: continue
        malwareByIndicator.putIfAbsent(rel.indicatorId, name)
    }
    for (indicator in state.indicators) {
        var malware = indicator.id?.let { malwareByIndicator[it] }
        if (malware == null) {
            malware = fallback
        }
        target.addKeyword(indicator.type, indicator.value, malware)
    }
}

private fun uniqueMalware(malwareById: Map<String, String>): String? {
    val names = HashSet(malwareById.values)
    return if (names.size == 1) names.iterator().next() else null
}

private fun readMvtCollections(target: Indicators, reader: JsonReader) {
    reader.beginArray()
    while (reader.hasNext()) {
        if (reader.peek() != JsonToken.BEGIN_OBJECT) {
            reader.skipValue()
            continue
        }
        reader.beginObject()
        while (reader.hasNext()) {
            val type = Indicators.typeForKey(reader.nextName())
            if (type == null) {
                reader.skipValue()
            } else if (reader.peek() == JsonToken.BEGIN_ARRAY) {
                reader.beginArray()
                while (reader.hasNext()) {
                    target.addKeyword(type, nextScalarOrNull(reader))
                }
                reader.endArray()
            } else {
                target.addKeyword(type, nextScalarOrNull(reader))
            }
        }
        reader.endObject()
    }
    reader.endArray()
}

private fun nextScalarOrNull(reader: JsonReader): String? =
    when (reader.peek()) {
        JsonToken.STRING, JsonToken.NUMBER -> reader.nextString()
        JsonToken.BOOLEAN -> reader.nextBoolean().toString()
        else -> {
            reader.skipValue()
            null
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
    val indicators = ArrayList<PendingIndicator>()
    val indicates = ArrayList<StixIndicates>()
}

private class PendingIndicator(
    val id: String?,
    val type: Indicators.IndicatorType,
    val value: String,
)

private class StixIndicates(
    val indicatorId: String,
    val malwareId: String,
)

private class StixFields {
    var type: String? = null
    var id: String? = null
    var name: String? = null
    var pattern: String? = null
    var relationshipType: String? = null
    var sourceRef: String? = null
    var targetRef: String? = null
}
