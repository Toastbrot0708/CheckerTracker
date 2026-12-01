package com.netsentinel.core.util

/**
 * Version comparison tolerant to the many formats found in banners and in NVD CPE data,
 * e.g. "7.4p1", "1.0.2zf", "4.2.8p15", "2.4.49", "10.3.29", "2.0.0-rc1", "1.0.2a".
 */
object Versions {

    /** Always pre-release markers. */
    private val PRE_ALWAYS = mapOf("dev" to 0, "snapshot" to 0, "alpha" to 1, "beta" to 2, "pre" to 3, "rc" to 4, "cr" to 4)

    /** Pre-release only when followed by a number ("2.0a1"); otherwise a post-release letter ("1.0.2a"). */
    private val PRE_IF_NUMBERED = mapOf("a" to 1, "b" to 2, "m" to 3)

    private val UPSTREAM = Regex("^v?(\\d+(?:\\.\\d+)*(?:[a-z]{1,3}\\d*)?(?:[-_.]?(?:rc|beta|alpha)\\d*)?)", RegexOption.IGNORE_CASE)

    /** Extracts the upstream version from strings like "8.0.32-0ubuntu0.20.04.2" → "8.0.32". */
    fun upstream(raw: String?): String? {
        if (raw.isNullOrBlank()) return null
        val m = UPSTREAM.find(raw.trim()) ?: return null
        return m.groupValues[1].trimEnd('.', '-', '_')
    }

    /** Remainder after the upstream part, e.g. "-0ubuntu0.20.04.2". */
    fun suffix(raw: String?): String? {
        if (raw.isNullOrBlank()) return null
        val trimmed = raw.trim().removePrefix("v").removePrefix("V")
        val up = upstream(trimmed) ?: return null
        if (!trimmed.startsWith(up)) return null
        return trimmed.substring(up.length).trim().ifEmpty { null }
    }

    sealed class Token {
        data class Num(val v: Long) : Token()
        data class Alpha(val s: String, val preRank: Int?) : Token()
    }

    fun tokenize(version: String): List<Token> {
        val raw = ArrayList<Any>() // Long or String
        val sb = StringBuilder()
        var mode = 0 // 0 none, 1 digit, 2 alpha
        fun flush() {
            if (sb.isEmpty()) return
            if (mode == 1) raw += sb.toString().take(18).toLong() else raw += sb.toString().lowercase()
            sb.setLength(0)
        }
        for (c in version.trim()) {
            when {
                c.isDigit() -> { if (mode != 1) flush(); mode = 1; sb.append(c) }
                c.isLetter() -> { if (mode != 2) flush(); mode = 2; sb.append(c) }
                else -> { flush(); mode = 0 }
            }
        }
        flush()
        return raw.mapIndexed { i, t ->
            when (t) {
                is Long -> Token.Num(t)
                else -> {
                    val s = t as String
                    val followedByNum = raw.getOrNull(i + 1) is Long
                    val rank = PRE_ALWAYS[s] ?: if (followedByNum && i > 0) PRE_IF_NUMBERED[s] else null
                    Token.Alpha(s, rank)
                }
            }
        }
    }

    private fun preRank(t: Token): Int? = (t as? Token.Alpha)?.preRank

    fun compare(a: String, b: String): Int {
        val ta = tokenize(a)
        val tb = tokenize(b)
        val n = maxOf(ta.size, tb.size)
        for (i in 0 until n) {
            val x = ta.getOrNull(i)
            val y = tb.getOrNull(i)
            if (x == null || y == null) {
                val extra = x ?: y!!
                // A trailing pre-release tag makes the longer version *smaller* (2.0rc1 < 2.0).
                val longerIsSmaller = preRank(extra) != null
                val sign = if (x == null) -1 else 1
                return if (longerIsSmaller) -sign else sign
            }
            val c = compareTokens(x, y)
            if (c != 0) return c
        }
        return 0
    }

    private fun compareTokens(x: Token, y: Token): Int = when {
        x is Token.Num && y is Token.Num -> x.v.compareTo(y.v)
        // A number beats a letter at the same position (1.0.1 > 1.0.beta, 2.4.1 > 2.4.a).
        x is Token.Num -> 1
        y is Token.Num -> -1
        else -> {
            val ax = x as Token.Alpha
            val ay = y as Token.Alpha
            val px = ax.preRank
            val py = ay.preRank
            when {
                px != null && py != null -> px.compareTo(py)
                px != null -> -1
                py != null -> 1
                // OpenSSL style letters: z < za < zb (shorter first, then lexicographic)
                ax.s.length <= 2 && ay.s.length <= 2 && ax.s.length != ay.s.length -> ax.s.length.compareTo(ay.s.length)
                else -> ax.s.compareTo(ay.s)
            }
        }
    }

    /** Number of numeric components – used to judge how precise a detected version is. */
    fun precision(version: String): Int = tokenize(version).count { it is Token.Num }

    /** Checks whether [version] lies within the given NVD range. Null bounds are open. */
    fun inRange(
        version: String,
        startIncluding: String? = null,
        startExcluding: String? = null,
        endIncluding: String? = null,
        endExcluding: String? = null,
    ): Boolean {
        if (startIncluding != null && compare(version, startIncluding) < 0) return false
        if (startExcluding != null && compare(version, startExcluding) <= 0) return false
        if (endIncluding != null && compare(version, endIncluding) > 0) return false
        if (endExcluding != null && compare(version, endExcluding) >= 0) return false
        return true
    }

    /** Strips the OpenSSH portable suffix ("7.4p1" → "7.4"), which is not a patch level. */
    fun stripPortable(v: String): String = v.replace(Regex("p\\d+$"), "")
}
