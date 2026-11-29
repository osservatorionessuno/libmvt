@file:JvmName("GroupedDetections")

package org.osservatorionessuno.libmvt.common

import org.json.JSONArray
import org.json.JSONObject

/** JVM JSON export for [GroupedDetection] (org.json). */
fun toJsonArray(
    grouped: List<GroupedDetection>,
    resolver: StringResolver,
): JSONArray {
    val array = JSONArray()
    for (group in grouped) {
        val detectionsArray = JSONArray()
        for (entry in group.detections) {
            val valueArray = JSONArray()
            for (part in entry.value) {
                valueArray.put(part)
            }
            val detectionObj = JSONObject()
            detectionObj.put("value", valueArray)
            if (entry.file != null) {
                detectionObj.put("file", entry.file)
            }
            detectionsArray.put(detectionObj)
        }

        val (level, title, context) = GroupedDetection.resolveMetadata(group.id, resolver)
        val obj = JSONObject()
        obj.put("id", group.id)
        obj.put("title", title)
        obj.put("level", level.name)
        obj.put("context", context)
        obj.put("detections", detectionsArray)
        array.put(obj)
    }
    return array
}
