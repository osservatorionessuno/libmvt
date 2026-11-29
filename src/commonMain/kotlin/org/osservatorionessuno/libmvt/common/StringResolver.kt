package org.osservatorionessuno.libmvt.common

interface StringResolver {
    fun get(name: String): String
}

/** Empty resolver for hosts that inject copy themselves. */
class EmptyStringResolver : StringResolver {
    override fun get(name: String): String = ""
}
