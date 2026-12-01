package com.netsentinel.core.net.http

import com.netsentinel.core.net.ProbeContext
import com.netsentinel.core.net.indexOfSeq
import com.netsentinel.core.net.readUntil
import com.netsentinel.core.net.writeAscii
import com.netsentinel.core.util.IpUtils
import java.io.ByteArrayOutputStream
import java.net.Socket
import java.net.URI

class HttpResponse(
    val statusCode: Int,
    val statusLine: String,
    val headers: List<Pair<String, String>>,
    val body: ByteArray,
    val truncated: Boolean,
) {
    fun header(name: String): String? = headers.firstOrNull { it.first.equals(name, ignoreCase = true) }?.second
    fun headers(name: String): List<String> = headers.filter { it.first.equals(name, ignoreCase = true) }.map { it.second }
    fun bodyText(): String {
        val ct = header("Content-Type") ?: ""
        val cs = Regex("charset=([A-Za-z0-9_\\-]+)", RegexOption.IGNORE_CASE).find(ct)?.groupValues?.get(1)
        val charset = runCatching { if (cs != null) charset(cs) else Charsets.UTF_8 }.getOrDefault(Charsets.UTF_8)
        return String(body, charset)
    }
}

/**
 * Minimal HTTP/1.1 client on top of raw sockets: no redirects are followed, no cookies stored,
 * bounded body size and time. Used for banner analysis of LAN devices only.
 */
object RawHttp {
    const val USER_AGENT = "NetSentinel/1.0 (authorized security audit; +non-destructive)"
    private val CRLFCRLF = "\r\n\r\n".toByteArray()

    fun request(
        socket: Socket,
        hostHeader: String,
        path: String = "/",
        method: String = "GET",
        extraHeaders: Map<String, String> = emptyMap(),
        maxBytes: Int = 262144,
        timeoutMs: Int = 4000,
    ): HttpResponse? {
        require(method in setOf("GET", "HEAD", "OPTIONS"))
        require(path.startsWith("/") && path.none { it == '\r' || it == '\n' || it == ' ' })
        val req = buildString {
            append(method).append(' ').append(path).append(" HTTP/1.1\r\n")
            append("Host: ").append(hostHeader).append("\r\n")
            append("User-Agent: ").append(USER_AGENT).append("\r\n")
            append("Accept: */*\r\n")
            append("Accept-Encoding: identity\r\n")
            for ((k, v) in extraHeaders) {
                if (k.none { it == '\r' || it == '\n' || it == ':' } && v.none { it == '\r' || it == '\n' }) append(k).append(": ").append(v).append("\r\n")
            }
            append("Connection: close\r\n\r\n")
        }
        socket.writeAscii(req)
        val deadline = System.currentTimeMillis() + timeoutMs
        var contentLength = -1
        var chunked = false
        var headerEnd = -1
        val raw = socket.readUntil(maxBytes, timeoutMs) { data ->
            if (headerEnd < 0) {
                headerEnd = data.indexOfSeq(CRLFCRLF)
                if (headerEnd >= 0) {
                    val head = String(data, 0, headerEnd, Charsets.ISO_8859_1)
                    contentLength = Regex("(?im)^content-length:\\s*(\\d+)").find(head)?.groupValues?.get(1)?.toIntOrNull() ?: -1
                    chunked = Regex("(?im)^transfer-encoding:\\s*chunked").containsMatchIn(head)
                    if (method == "HEAD") return@readUntil true
                    val code = Regex("^HTTP/\\d\\.\\d\\s+(\\d{3})").find(head)?.groupValues?.get(1)?.toIntOrNull()
                    if (code == 204 || code == 304) return@readUntil true
                }
            }
            if (headerEnd >= 0) {
                val bodyLen = data.size - headerEnd - 4
                when {
                    contentLength >= 0 && bodyLen >= contentLength -> true
                    chunked && data.indexOfSeq("\r\n0\r\n\r\n".toByteArray(), headerEnd) >= 0 -> true
                    else -> System.currentTimeMillis() > deadline
                }
            } else false
        }
        return parse(raw, maxBytes)
    }

    fun parse(raw: ByteArray, maxBytes: Int = Int.MAX_VALUE): HttpResponse? {
        val end = raw.indexOfSeq(CRLFCRLF)
        val headEnd = if (end >= 0) end else raw.size
        val head = String(raw, 0, headEnd, Charsets.ISO_8859_1)
        val lines = head.split("\r\n")
        val statusLine = lines.firstOrNull() ?: return null
        val m = Regex("^(HTTP|RTSP)/\\d(\\.\\d)?\\s+(\\d{3})(.*)$").find(statusLine) ?: return null
        val code = m.groupValues[3].toInt()
        val headers = lines.drop(1).mapNotNull { l ->
            val i = l.indexOf(':')
            if (i <= 0) null else l.substring(0, i).trim() to l.substring(i + 1).trim()
        }.take(200)
        var body = if (end >= 0) raw.copyOfRange(end + 4, raw.size) else ByteArray(0)
        val chunked = headers.any { it.first.equals("Transfer-Encoding", true) && it.second.contains("chunked", true) }
        if (chunked) body = dechunk(body)
        return HttpResponse(code, statusLine.trim(), headers, body, raw.size >= maxBytes)
    }

    private fun dechunk(b: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        var pos = 0
        while (pos < b.size) {
            val lineEnd = b.indexOfSeq("\r\n".toByteArray(), pos)
            if (lineEnd < 0) break
            val sizeStr = String(b, pos, lineEnd - pos, Charsets.ISO_8859_1).substringBefore(';').trim()
            val size = sizeStr.toIntOrNull(16) ?: break
            if (size == 0) break
            val start = lineEnd + 2
            val stop = minOf(b.size, start + size)
            out.write(b, start, stop - start)
            pos = stop + 2
        }
        return out.toByteArray()
    }

    /** Performs a GET on an http(s) URL whose host must be an in-scope IP literal. */
    suspend fun fetchUrl(ctx: ProbeContext, url: String, maxBytes: Int = 131072): HttpResponse? {
        val uri = runCatching { URI(url) }.getOrNull() ?: return null
        val host = uri.host?.removePrefix("[")?.removeSuffix("]") ?: return null
        if (!IpUtils.isValidIp(host) || !ctx.guard.isAllowed(host)) return null
        val https = uri.scheme.equals("https", true)
        if (!https && !uri.scheme.equals("http", true)) return null
        val port = if (uri.port > 0) uri.port else if (https) 443 else 80
        val path = (uri.rawPath?.ifEmpty { "/" } ?: "/") + (uri.rawQuery?.let { "?$it" } ?: "")
        return runCatching {
            ctx.tcp(host, port) { s ->
                val sock = if (https) ctx.startTls(s, null, port) else s
                request(sock, if (IpUtils.isValidIpv6(host)) "[$host]:$port" else "$host:$port", path, maxBytes = maxBytes)
            }
        }.getOrNull()
    }
}
