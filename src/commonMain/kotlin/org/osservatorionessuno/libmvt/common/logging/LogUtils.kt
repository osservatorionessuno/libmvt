package org.osservatorionessuno.libmvt.common.logging

object LogUtils {

    private var debugEnabled: Boolean = false

    private var logger: LibmvtLogger = createDefaultLogger()

    fun setDebugEnabled(enabled: Boolean) {
        debugEnabled = enabled
    }

    fun isDebugEnabled(): Boolean = debugEnabled

    fun setLogger(logger: LibmvtLogger?) {
        this.logger = logger ?: createDefaultLogger()
    }

    fun d(tag: String?, msg: String?) {
        if (!debugEnabled) return
        logger.d(tag, msg)
    }

    fun i(tag: String?, msg: String?) {
        logger.i(tag, msg)
    }

    fun w(tag: String?, msg: String?) {
        logger.w(tag, msg)
    }

    fun e(tag: String?, msg: String?, t: Throwable? = null) {
        logger.e(tag, msg, t)
    }
}
