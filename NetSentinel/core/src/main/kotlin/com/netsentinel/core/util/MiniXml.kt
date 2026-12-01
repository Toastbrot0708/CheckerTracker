package com.netsentinel.core.util

/**
 * Minimal, safe XML parser for small documents received from network devices
 * (UPnP descriptions, WS-Discovery responses) and nmap output.
 *
 * Security properties: no DTD processing (documents containing <!DOCTYPE / <!ENTITY are rejected),
 * no external entity resolution, only the five predefined entities and numeric character
 * references are decoded, hard limits on size and nesting depth.
 */
class XmlNode(
    val name: String,
    val attributes: Map<String, String>,
    val children: MutableList<XmlNode> = mutableListOf(),
) {
    private val textBuilder = StringBuilder()
    val text: String get() = textBuilder.toString().trim()
    internal fun appendText(s: String) { if (textBuilder.length < 65536) textBuilder.append(s) }

    val localName: String get() = name.substringAfter(':')

    fun attr(key: String): String? = attributes[key] ?: attributes.entries.firstOrNull { it.key.substringAfter(':') == key }?.value

    fun child(local: String): XmlNode? = children.firstOrNull { it.localName.equals(local, ignoreCase = true) }
    fun childrenNamed(local: String): List<XmlNode> = children.filter { it.localName.equals(local, ignoreCase = true) }
    fun childText(local: String): String? = child(local)?.text?.takeIf { it.isNotEmpty() }

    /** Depth-first search for all descendants with the given local name. */
    fun findAll(local: String): List<XmlNode> {
        val out = ArrayList<XmlNode>()
        fun walk(n: XmlNode) {
            for (c in n.children) {
                if (c.localName.equals(local, ignoreCase = true)) out += c
                walk(c)
            }
        }
        walk(this)
        return out
    }

    fun findFirst(local: String): XmlNode? = findAll(local).firstOrNull()
}

object MiniXml {
    const val MAX_SIZE = 4 * 1024 * 1024
    const val MAX_DEPTH = 64

    fun parse(xml: String): XmlNode? {
        if (xml.length > MAX_SIZE) return null
        if (xml.contains("<!DOCTYPE", ignoreCase = true) || xml.contains("<!ENTITY", ignoreCase = true)) return null
        return try {
            Parser(xml).parseDocument()
        } catch (e: Exception) {
            null
        }
    }

    private class Parser(val s: String) {
        var i = 0

        fun parseDocument(): XmlNode? {
            val root = XmlNode("#document", emptyMap())
            val stack = ArrayDeque<XmlNode>()
            stack.addLast(root)
            while (i < s.length) {
                val lt = s.indexOf('<', i)
                if (lt < 0) {
                    stack.last().appendText(decode(s.substring(i)))
                    break
                }
                if (lt > i) stack.last().appendText(decode(s.substring(i, lt)))
                i = lt
                when {
                    s.startsWith("<?", i) -> i = endOf("?>")
                    s.startsWith("<!--", i) -> i = endOf("-->")
                    s.startsWith("<![CDATA[", i) -> {
                        val end = s.indexOf("]]>", i)
                        if (end < 0) throw IllegalStateException("cdata")
                        stack.last().appendText(s.substring(i + 9, end))
                        i = end + 3
                    }
                    s.startsWith("<!", i) -> i = endOf(">")
                    s.startsWith("</", i) -> {
                        val end = s.indexOf('>', i)
                        if (end < 0) throw IllegalStateException("close")
                        val name = s.substring(i + 2, end).trim()
                        // Tolerate mismatched tags: pop until we find the matching element.
                        while (stack.size > 1) {
                            val top = stack.removeLast()
                            if (top.name == name) break
                        }
                        i = end + 1
                    }
                    else -> {
                        val (node, selfClosing) = parseStartTag()
                        stack.last().children += node
                        if (!selfClosing) {
                            if (stack.size >= MAX_DEPTH) throw IllegalStateException("depth")
                            stack.addLast(node)
                        }
                    }
                }
            }
            return root.children.firstOrNull()
        }

        private fun endOf(marker: String): Int {
            val e = s.indexOf(marker, i)
            if (e < 0) throw IllegalStateException("unterminated")
            return e + marker.length
        }

        private fun parseStartTag(): Pair<XmlNode, Boolean> {
            i++ // '<'
            val nameStart = i
            while (i < s.length && !s[i].isWhitespace() && s[i] != '>' && s[i] != '/') i++
            val name = s.substring(nameStart, i)
            if (name.isEmpty()) throw IllegalStateException("name")
            val attrs = LinkedHashMap<String, String>()
            while (i < s.length) {
                while (i < s.length && s[i].isWhitespace()) i++
                if (i >= s.length) throw IllegalStateException("eof")
                if (s[i] == '>') { i++; return XmlNode(name, attrs) to false }
                if (s.startsWith("/>", i)) { i += 2; return XmlNode(name, attrs) to true }
                val ks = i
                while (i < s.length && s[i] != '=' && !s[i].isWhitespace() && s[i] != '>' && s[i] != '/') i++
                val key = s.substring(ks, i)
                while (i < s.length && s[i].isWhitespace()) i++
                if (i < s.length && s[i] == '=') {
                    i++
                    while (i < s.length && s[i].isWhitespace()) i++
                    val q = s[i]
                    if (q == '"' || q == '\'') {
                        val end = s.indexOf(q, i + 1)
                        if (end < 0) throw IllegalStateException("attr")
                        attrs[key] = decode(s.substring(i + 1, end))
                        i = end + 1
                    } else {
                        val vs = i
                        while (i < s.length && !s[i].isWhitespace() && s[i] != '>') i++
                        attrs[key] = decode(s.substring(vs, i))
                    }
                } else if (key.isNotEmpty()) {
                    attrs[key] = ""
                }
                if (attrs.size > 256) throw IllegalStateException("attrs")
            }
            throw IllegalStateException("eof")
        }
    }

    fun decode(t: String): String {
        if (!t.contains('&')) return t
        val sb = StringBuilder(t.length)
        var i = 0
        while (i < t.length) {
            val c = t[i]
            if (c == '&') {
                val semi = t.indexOf(';', i)
                if (semi in (i + 2)..(i + 10)) {
                    val ent = t.substring(i + 1, semi)
                    val rep: String? = when {
                        ent == "lt" -> "<"
                        ent == "gt" -> ">"
                        ent == "amp" -> "&"
                        ent == "quot" -> "\""
                        ent == "apos" -> "'"
                        ent.startsWith("#x") || ent.startsWith("#X") -> ent.substring(2).toIntOrNull(16)?.takeIf { it in 1..0x10FFFF }?.let { String(Character.toChars(it)) }
                        ent.startsWith("#") -> ent.substring(1).toIntOrNull()?.takeIf { it in 1..0x10FFFF }?.let { String(Character.toChars(it)) }
                        else -> null
                    }
                    if (rep != null) {
                        sb.append(rep); i = semi + 1; continue
                    }
                }
            }
            sb.append(c); i++
        }
        return sb.toString()
    }
}
