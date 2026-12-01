package com.netsentinel.core.util

import java.io.ByteArrayOutputStream
import java.security.MessageDigest

/** Little helper for building binary protocol messages without java.nio.ByteBuffer (Android compat). */
class ByteWriter(initial: Int = 64) {
    private val out = ByteArrayOutputStream(initial)

    val size: Int get() = out.size()

    fun u8(v: Int) = apply { out.write(v and 0xFF) }
    fun u16be(v: Int) = apply { out.write((v ushr 8) and 0xFF); out.write(v and 0xFF) }
    fun u16le(v: Int) = apply { out.write(v and 0xFF); out.write((v ushr 8) and 0xFF) }
    fun u24be(v: Int) = apply { out.write((v ushr 16) and 0xFF); u16be(v) }
    fun u32be(v: Long) = apply { u16be((v ushr 16).toInt()); u16be(v.toInt()) }
    fun u32le(v: Long) = apply { u16le(v.toInt()); u16le((v ushr 16).toInt()) }
    fun u64le(v: Long) = apply { u32le(v and 0xFFFFFFFFL); u32le(v ushr 32) }
    fun bytes(b: ByteArray) = apply { out.write(b, 0, b.size) }
    fun ascii(s: String) = apply { bytes(s.toByteArray(Charsets.US_ASCII)) }
    fun utf16le(s: String) = apply { bytes(s.toByteArray(Charsets.UTF_16LE)) }
    fun zeros(n: Int) = apply { repeat(n) { out.write(0) } }
    fun toByteArray(): ByteArray = out.toByteArray()
}

/** Bounds-checked binary reader. Throws [ProtocolException] instead of IndexOutOfBounds. */
class ByteReader(val data: ByteArray, var pos: Int = 0, private val end: Int = data.size) {
    val remaining: Int get() = end - pos

    private fun need(n: Int) {
        if (n < 0 || pos + n > end) throw ProtocolException("truncated message (need $n, have $remaining)")
    }

    fun u8(): Int { need(1); return data[pos++].toInt() and 0xFF }
    fun u16be(): Int { need(2); val v = ((data[pos].toInt() and 0xFF) shl 8) or (data[pos + 1].toInt() and 0xFF); pos += 2; return v }
    fun u16le(): Int { need(2); val v = (data[pos].toInt() and 0xFF) or ((data[pos + 1].toInt() and 0xFF) shl 8); pos += 2; return v }
    fun u24be(): Int { need(3); val v = ((data[pos].toInt() and 0xFF) shl 16) or ((data[pos + 1].toInt() and 0xFF) shl 8) or (data[pos + 2].toInt() and 0xFF); pos += 3; return v }
    fun u32be(): Long { val hi = u16be().toLong(); val lo = u16be().toLong(); return (hi shl 16) or lo }
    fun u32le(): Long { val lo = u16le().toLong(); val hi = u16le().toLong(); return (hi shl 16) or lo }
    fun u64le(): Long { val lo = u32le(); val hi = u32le(); return (hi shl 32) or lo }
    fun bytes(n: Int): ByteArray { need(n); val r = data.copyOfRange(pos, pos + n); pos += n; return r }
    fun skip(n: Int) { need(n); pos += n }
    fun sub(n: Int): ByteReader { need(n); val r = ByteReader(data, pos, pos + n); pos += n; return r }
    fun peek(): Int { need(1); return data[pos].toInt() and 0xFF }
}

class ProtocolException(message: String) : Exception(message)

object Hex {
    private const val DIGITS = "0123456789abcdef"
    fun encode(b: ByteArray, sep: String = ""): String {
        val sb = StringBuilder(b.size * (2 + sep.length))
        b.forEachIndexed { i, v ->
            if (i > 0 && sep.isNotEmpty()) sb.append(sep)
            sb.append(DIGITS[(v.toInt() ushr 4) and 0xF]).append(DIGITS[v.toInt() and 0xF])
        }
        return sb.toString()
    }

    fun decode(s: String): ByteArray {
        val clean = s.filter { !it.isWhitespace() && it != ':' }
        require(clean.length % 2 == 0)
        return ByteArray(clean.length / 2) { i -> clean.substring(i * 2, i * 2 + 2).toInt(16).toByte() }
    }
}

object Hashing {
    fun sha256Hex(s: String): String = Hex.encode(MessageDigest.getInstance("SHA-256").digest(s.toByteArray(Charsets.UTF_8)))
    fun sha256Hex(b: ByteArray): String = Hex.encode(MessageDigest.getInstance("SHA-256").digest(b))
    fun shortId(vararg parts: String?): String = sha256Hex(parts.joinToString("|") { it ?: "" }).substring(0, 16)
}

object Text {
    /** Removes control characters (except \n and \t), collapses CR, truncates. Used for all remote data. */
    fun sanitize(input: String?, max: Int = 512): String? {
        if (input == null) return null
        val sb = StringBuilder(minOf(input.length, max))
        for (c in input) {
            if (sb.length >= max) break
            when {
                c == '\n' || c == '\t' -> sb.append(c)
                c == '\r' -> {}
                c.code < 0x20 || c.code == 0x7F -> sb.append('·')
                c in '\u0080'..'\u009F' -> sb.append('·')
                else -> sb.append(c)
            }
        }
        val r = sb.toString().trim()
        return if (input.length > max) "$r…" else r
    }

    fun printable(bytes: ByteArray, max: Int = 512): String {
        val s = String(bytes, Charsets.ISO_8859_1)
        return sanitize(s, max) ?: ""
    }

    fun firstLine(s: String?): String? = s?.lineSequence()?.firstOrNull { it.isNotBlank() }?.trim()

    fun escapeHtml(s: String): String = buildString(s.length + 16) {
        for (c in s) when (c) {
            '<' -> append("&lt;")
            '>' -> append("&gt;")
            '&' -> append("&amp;")
            '"' -> append("&quot;")
            '\'' -> append("&#39;")
            else -> append(c)
        }
    }

    fun escapeMarkdown(s: String): String = s.replace("|", "\\|").replace("\n", " ")

    fun csv(s: String?): String {
        val v = s ?: ""
        // Prevent CSV/formula injection when opened in spreadsheet software.
        val safe = if (v.isNotEmpty() && v[0] in "=+-@\t\r") "'$v" else v
        return if (safe.any { it == ',' || it == '"' || it == '\n' || it == ';' }) "\"" + safe.replace("\"", "\"\"") + "\"" else safe
    }
}
