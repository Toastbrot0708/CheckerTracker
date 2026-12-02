package com.netsentinel.core.tools

import com.netsentinel.core.model.CertificateInfo
import com.netsentinel.core.probes.TlsScanner
import com.netsentinel.core.util.IpUtils
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.security.KeyStore
import java.security.SecureRandom
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager

/** Result classes shared by the tool checks. */
enum class CheckStatus(val label: String, val rank: Int) {
    GOOD("in Ordnung", 0),
    INFO("Hinweis", 1),
    WARN("Warnung", 2),
    BAD("kritisch", 3),
}

data class CheckItem(val name: String, val status: CheckStatus, val value: String? = null, val detail: String = "")

data class TlsSessionInfo(
    val protocol: String?,
    val cipherSuite: String?,
    val chain: List<CertificateInfo>,
    /** Chain validated against the system trust store. */
    val trusted: Boolean,
    val trustError: String?,
    val hostnameMatches: Boolean?,
)

/**
 * Records the presented certificate chain and validates it with the platform trust store, but never aborts the
 * handshake: the tools must be able to *show* untrusted or expired certificates. No application data that needs
 * protection is ever sent over these connections.
 */
class RecordingTrustManager(private val delegate: X509TrustManager?) : X509TrustManager {
    @Volatile var chain: List<X509Certificate> = emptyList()
        private set
    @Volatile var error: String? = null
        private set

    override fun checkServerTrusted(chain: Array<out X509Certificate>, authType: String) {
        this.chain = chain.toList()
        if (delegate == null) { error = "Kein System-Truststore verfügbar"; return }
        try {
            delegate.checkServerTrusted(chain, authType)
        } catch (e: CertificateException) {
            error = e.message?.take(300) ?: "Zertifikat ist nicht vertrauenswürdig"
        } catch (e: RuntimeException) {
            error = e.message?.take(300) ?: "Zertifikatsprüfung fehlgeschlagen"
        }
    }

    override fun checkClientTrusted(chain: Array<out X509Certificate>, authType: String) {
        throw CertificateException("client certificates are not accepted")
    }

    override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
}

object ToolNet {
    fun systemTrustManager(): X509TrustManager? = runCatching {
        val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
        tmf.init(null as KeyStore?)
        tmf.trustManagers.filterIsInstance<X509TrustManager>().firstOrNull()
    }.getOrNull()

    /** Resolves a host (system resolver); IPv4 first unless [preferV6]. */
    fun resolve(host: String, preferV6: Boolean = false): List<InetAddress> {
        if (IpUtils.isValidIp(host)) return listOfNotNull(IpUtils.toInetAddress(host))
        val all = InetAddress.getAllByName(host).toList()
        return all.sortedBy { if ((it is Inet4Address) != preferV6) 0 else 1 }
    }

    fun connect(addr: InetAddress, port: Int, timeoutMs: Int): Socket {
        require(port in 1..65535)
        val s = Socket()
        try {
            s.tcpNoDelay = true
            s.soTimeout = timeoutMs
            s.connect(InetSocketAddress(addr, port), timeoutMs)
            return s
        } catch (e: Exception) {
            runCatching { s.close() }
            throw e
        }
    }

    /** Upgrades [socket] to TLS with SNI for [host]; returns the socket and the trust recorder. */
    fun tls(socket: Socket, host: String?, port: Int): Pair<SSLSocket, RecordingTrustManager> {
        val tm = RecordingTrustManager(systemTrustManager())
        val ctx = SSLContext.getInstance("TLS")
        ctx.init(null, arrayOf(tm), SecureRandom())
        val peer = host ?: socket.inetAddress.hostAddress
        val ssl = ctx.socketFactory.createSocket(socket, peer, port, true) as SSLSocket
        if (host != null && !IpUtils.isValidIp(host)) {
            runCatching {
                val p = ssl.sslParameters
                p.serverNames = listOf(SNIHostName(host))
                ssl.sslParameters = p
            }
        }
        ssl.soTimeout = socket.soTimeout
        ssl.startHandshake()
        return ssl to tm
    }

    fun sessionInfo(ssl: SSLSocket, tm: RecordingTrustManager, host: String?): TlsSessionInfo {
        val chain = tm.chain.ifEmpty { ssl.session.peerCertificates.filterIsInstance<X509Certificate>() }
        val leaf = chain.firstOrNull()
        val matches = if (host == null || leaf == null) null else HostnameMatch.matches(host, leaf)
        return TlsSessionInfo(
            protocol = ssl.session.protocol,
            cipherSuite = ssl.session.cipherSuite,
            chain = chain.map { TlsScanner.certificateInfo(it) },
            trusted = tm.error == null && chain.isNotEmpty(),
            trustError = tm.error,
            hostnameMatches = matches,
        )
    }

    /** Evaluates a TLS session the same way for websites, mail servers and the socket tool. */
    fun tlsChecks(t: TlsSessionInfo, now: Long = System.currentTimeMillis()): List<CheckItem> {
        val out = ArrayList<CheckItem>()
        out += when (t.protocol) {
            "TLSv1.3" -> CheckItem("TLS-Version", CheckStatus.GOOD, t.protocol, "Aktuelle Protokollversion.")
            "TLSv1.2" -> CheckItem("TLS-Version", CheckStatus.GOOD, t.protocol, "Sicher bei moderner Konfiguration; TLS 1.3 zusätzlich anbieten.")
            null -> CheckItem("TLS-Version", CheckStatus.INFO, "unbekannt")
            else -> CheckItem("TLS-Version", CheckStatus.BAD, t.protocol, "Veraltete Protokollversion ausgehandelt – TLS 1.0/1.1 und SSL abschalten.")
        }
        t.cipherSuite?.let { cs ->
            val weak = listOf("_RC4_", "_DES_", "3DES", "_NULL_", "_EXPORT_", "_anon_", "_MD5").any { cs.contains(it, true) }
            val noPfs = cs.startsWith("TLS_RSA_", true)
            out += when {
                weak -> CheckItem("Cipher-Suite", CheckStatus.BAD, cs, "Schwaches Verfahren ausgehandelt.")
                noPfs -> CheckItem("Cipher-Suite", CheckStatus.WARN, cs, "Kein Forward Secrecy (statischer RSA-Schlüsselaustausch).")
                else -> CheckItem("Cipher-Suite", CheckStatus.GOOD, cs)
            }
        }
        val leaf = t.chain.firstOrNull()
        if (leaf == null) {
            out += CheckItem("Zertifikat", CheckStatus.BAD, "keines", "Der Server hat kein Zertifikat präsentiert.")
            return out
        }
        out += if (t.trusted) CheckItem("Vertrauenskette", CheckStatus.GOOD, "gültig", "Von einer im System hinterlegten Zertifizierungsstelle ausgestellt.")
        else CheckItem("Vertrauenskette", CheckStatus.BAD, "nicht vertrauenswürdig", t.trustError ?: (if (leaf.selfSigned) "Selbstsigniertes Zertifikat." else ""))
        when (t.hostnameMatches) {
            true -> out += CheckItem("Hostname", CheckStatus.GOOD, "passt", "Der Name steht im Zertifikat (SAN).")
            false -> out += CheckItem("Hostname", CheckStatus.BAD, "passt nicht", "Zertifikat gilt für: ${leaf.subjectAltNames.take(6).joinToString().ifBlank { leaf.subject }}")
            null -> {}
        }
        val days = (leaf.notAfter - now) / 86_400_000L
        out += when {
            leaf.notAfter < now -> CheckItem("Gültigkeit", CheckStatus.BAD, "abgelaufen seit ${TlsScanner.formatDate(leaf.notAfter)}")
            leaf.notBefore > now -> CheckItem("Gültigkeit", CheckStatus.BAD, "erst gültig ab ${TlsScanner.formatDate(leaf.notBefore)}")
            days < 14 -> CheckItem("Gültigkeit", CheckStatus.WARN, "läuft in $days Tagen ab (${TlsScanner.formatDate(leaf.notAfter)})", "Automatische Erneuerung prüfen.")
            days < 30 -> CheckItem("Gültigkeit", CheckStatus.INFO, "läuft in $days Tagen ab (${TlsScanner.formatDate(leaf.notAfter)})")
            else -> CheckItem("Gültigkeit", CheckStatus.GOOD, "bis ${TlsScanner.formatDate(leaf.notAfter)} ($days Tage)")
        }
        val keyWeak = (leaf.publicKeyAlgorithm.equals("RSA", true) && leaf.publicKeyBits in 1 until 2048) ||
            (leaf.publicKeyAlgorithm.startsWith("EC", true) && leaf.publicKeyBits in 1 until 224)
        out += CheckItem("Schlüssel", if (keyWeak) CheckStatus.BAD else CheckStatus.GOOD, "${leaf.publicKeyAlgorithm} ${leaf.publicKeyBits} Bit",
            if (keyWeak) "Zu kurzer Schlüssel – mindestens RSA 2048 bzw. ECDSA P-256 verwenden." else "")
        val sigWeak = leaf.signatureAlgorithm.contains("SHA1", true) || leaf.signatureAlgorithm.contains("MD5", true)
        out += CheckItem("Signaturverfahren", if (sigWeak) CheckStatus.BAD else CheckStatus.GOOD, leaf.signatureAlgorithm,
            if (sigWeak) "SHA-1/MD5-Signaturen gelten als gebrochen." else "")
        return out
    }
}

/** RFC 6125 host name matching against the subject alternative names (fallback: CN). */
object HostnameMatch {
    fun matches(host: String, cert: X509Certificate): Boolean {
        val sans = runCatching { cert.subjectAlternativeNames }.getOrNull().orEmpty()
        val isIp = IpUtils.isValidIp(host)
        val dns = sans.filter { (it.getOrNull(0) as? Int) == 2 }.mapNotNull { it.getOrNull(1) as? String }
        val ips = sans.filter { (it.getOrNull(0) as? Int) == 7 }.mapNotNull { it.getOrNull(1) as? String }
        if (isIp) {
            val canon = IpUtils.canonicalIpv6(host) ?: host
            return ips.any { (IpUtils.canonicalIpv6(it) ?: it).equals(canon, true) }
        }
        val names = dns.ifEmpty {
            listOfNotNull(Regex("CN=([^,]+)").find(cert.subjectX500Principal.name)?.groupValues?.get(1))
        }
        return names.any { matchName(host, it) }
    }

    fun matchName(host: String, pattern: String): Boolean {
        val h = host.lowercase().trimEnd('.')
        val p = pattern.lowercase().trimEnd('.')
        if (!p.contains('*')) return h == p
        // only "*.example.com" style wildcards in the left-most label, matching exactly one label
        if (!p.startsWith("*.") || p.count { it == '*' } != 1) return false
        val suffix = p.substring(1) // ".example.com"
        if (suffix.count { it == '.' } < 2) return false // no "*.com"
        if (!h.endsWith(suffix)) return false
        val label = h.removeSuffix(suffix)
        return label.isNotEmpty() && !label.contains('.')
    }
}
