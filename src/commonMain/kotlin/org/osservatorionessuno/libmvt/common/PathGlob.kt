package org.osservatorionessuno.libmvt.common

/** Simple glob (`*`, `?`) match for acquisition relative paths. */
object PathGlob {
    fun isGlobPattern(path: String): Boolean =
        path.any { it == '*' || it == '?' || it == '[' || it == '{' }

    fun matches(pattern: String, path: String): Boolean {
        val normalized = path.replace('\\', '/')
        val fileName = normalized.substringAfterLast('/')
        return globMatches(pattern, normalized) || globMatches(pattern, fileName)
    }

    private fun globMatches(pattern: String, text: String): Boolean {
        // ponytail: recursive ** handled as *; fine for sysdiagnose path sets.
        val regex = buildString {
            append('^')
            var i = 0
            while (i < pattern.length) {
                when (val c = pattern[i]) {
                    '*' -> {
                        if (i + 1 < pattern.length && pattern[i + 1] == '*') {
                            append(".*")
                            i++
                        } else {
                            append("[^/]*")
                        }
                    }
                    '?' -> append('.')
                    '.', '(', ')', '+', '|', '^', '$', '@', '%' -> {
                        append('\\'); append(c)
                    }
                    else -> append(c)
                }
                i++
            }
            append('$')
        }
        return Regex(regex, RegexOption.IGNORE_CASE).matches(text)
    }
}
