@file:OptIn(kotlinx.cinterop.ExperimentalForeignApi::class)

package org.osservatorionessuno.libmvt.common.logging

import platform.posix.fprintf
import platform.posix.stderr

internal actual fun createDefaultLogger(): LibmvtLogger = object : LibmvtLogger {
    override fun d(tag: String?, msg: String?) = write("D", tag, msg)
    override fun i(tag: String?, msg: String?) = write("I", tag, msg)
    override fun w(tag: String?, msg: String?) = write("W", tag, msg)
    override fun e(tag: String?, msg: String?, t: Throwable?) {
        write("E", tag, msg)
        if (t != null) {
            write("E", tag, t.message)
        }
    }

    private fun write(level: String, tag: String?, msg: String?) {
        if (msg == null) return
        val effectiveTag = if (!tag.isNullOrEmpty()) tag else "libmvt"
        fprintf(stderr, "%s %s: %s\n", effectiveTag, level, msg)
    }
}
