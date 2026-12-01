package com.netsentinel.core.rules

import com.netsentinel.core.model.AffectedStatus
import com.netsentinel.core.model.Device
import com.netsentinel.core.model.Finding
import com.netsentinel.core.model.FindingCategory
import com.netsentinel.core.model.Reference
import com.netsentinel.core.model.Remediation
import com.netsentinel.core.model.ServiceInfo
import com.netsentinel.core.model.Severity
import com.netsentinel.core.util.Hashing

/** Small DSL to build findings consistently. */
class FindingBuilder(val ruleId: String, val category: FindingCategory, val severity: Severity, val title: String) {
    var description: String = ""
    var status: AffectedStatus = AffectedStatus.CONFIRMED
    var statusReason: String = "Durch eine sichere, nicht-destruktive Protokollprüfung festgestellt."
    val evidence = mutableListOf<String>()
    var summary: String = ""
    val steps = mutableListOf<String>()
    val updates = mutableListOf<String>()
    val config = mutableListOf<String>()
    val alternatives = mutableListOf<String>()
    val verification = mutableListOf<String>()
    val docs = mutableListOf<Reference>()
    var effort: String = "ca. 15–30 Minuten"
    var downtime: String? = null
    var cveId: String? = null
    var cvss: Double? = null
    var cvssVector: String? = null
    val references = mutableListOf<Reference>()
    var detectedProduct: String? = null
    var detectedVersion: String? = null

    fun doc(url: String, title: String) { docs += Reference(url, title) }

    fun build(device: Device?, service: ServiceInfo?, idSuffix: String = ""): Finding = Finding(
        id = Hashing.shortId(device?.key ?: "network", service?.key, ruleId + idSuffix),
        deviceKey = device?.key,
        ip = device?.primaryAddress,
        port = service?.port,
        protocol = service?.protocol,
        service = service?.let { it.name ?: "port ${it.port}" },
        category = category,
        ruleId = ruleId,
        cveId = cveId,
        title = title,
        description = description,
        severity = severity,
        cvssScore = cvss,
        cvssVector = cvssVector,
        status = status,
        statusReason = statusReason,
        evidence = evidence.toList(),
        detectedProduct = detectedProduct ?: service?.product,
        detectedVersion = detectedVersion ?: service?.version,
        remediation = Remediation(
            summary = summary.ifEmpty { title },
            steps = steps.toList(),
            updates = updates.toList(),
            configChanges = config.toList(),
            alternatives = alternatives.toList(),
            verification = verification.toList(),
            documentation = docs.toList(),
            effort = effort,
            downtime = downtime,
        ),
        references = references.toList() + docs.toList(),
    )
}

fun finding(
    ruleId: String,
    category: FindingCategory,
    severity: Severity,
    title: String,
    device: Device?,
    service: ServiceInfo?,
    idSuffix: String = "",
    block: FindingBuilder.() -> Unit,
): Finding = FindingBuilder(ruleId, category, severity, title).apply(block).build(device, service, idSuffix)

/** Official documentation used in remediation texts. */
object Docs {
    const val MOZILLA_TLS = "https://ssl-config.mozilla.org/"
    const val BSI_TLS = "https://www.bsi.bund.de/DE/Themen/Unternehmen-und-Organisationen/Standards-und-Zertifizierung/Technische-Richtlinien/TR-nach-Thema-sortiert/tr02102/tr02102_node.html"
    const val OWASP_HEADERS = "https://owasp.org/www-project-secure-headers/"
    const val MS_SMB1 = "https://learn.microsoft.com/de-de/windows-server/storage/file-server/troubleshoot/detect-enable-and-disable-smbv1-v2-v3"
    const val MS_SMB_SIGNING = "https://learn.microsoft.com/de-de/troubleshoot/windows-server/networking/overview-server-message-block-signing"
    const val MS_RDP_NLA = "https://learn.microsoft.com/de-de/windows-server/remote/remote-desktop-services/clients/remote-desktop-allow-access"
    const val MS_LIFECYCLE = "https://learn.microsoft.com/de-de/lifecycle/"
    const val REDIS_SEC = "https://redis.io/docs/latest/operate/oss_and_stack/management/security/"
    const val MONGO_SEC = "https://www.mongodb.com/docs/manual/administration/security-checklist/"
    const val ELASTIC_SEC = "https://www.elastic.co/guide/en/elasticsearch/reference/current/security-minimal-setup.html"
    const val DOCKER_SEC = "https://docs.docker.com/engine/security/protect-access/"
    const val ADB = "https://developer.android.com/tools/adb"
    const val MOSQUITTO_AUTH = "https://mosquitto.org/documentation/authentication-methods/"
    const val SNMPV3 = "https://datatracker.ietf.org/doc/html/rfc3414"
    const val TERRAPIN = "https://terrapin-attack.com/"
    const val OPENSSH_CFG = "https://man.openbsd.org/sshd_config"
    const val BSI_ROUTER = "https://www.bsi.bund.de/DE/Themen/Verbraucherinnen-und-Verbraucher/Informationen-und-Empfehlungen/Cyber-Sicherheitsempfehlungen/Router-WLAN-VPN/router-wlan-vpn_node.html"
    const val WIFI_SECURITY = "https://www.wi-fi.org/discover-wi-fi/security"
    const val ANDROID_BULLETIN = "https://source.android.com/docs/security/bulletin"
    const val KEV = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
    const val EPSS = "https://www.first.org/epss/"
    const val ENDOFLIFE = "https://endoflife.date/"
    const val MS17_010 = "https://learn.microsoft.com/de-de/security-updates/securitybulletins/2017/ms17-010"
    const val SMBGHOST = "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2020-0796"
    const val BLUEKEEP = "https://msrc.microsoft.com/update-guide/vulnerability/CVE-2019-0708"
    const val INTEL_AMT = "https://www.intel.com/content/www/us/en/security-center/advisory/intel-sa-00075.html"
    const val MIKROTIK = "https://mikrotik.com/supportsec"
    const val CERT_LETSENCRYPT = "https://letsencrypt.org/docs/"
    const val UPNP_BSI = "https://www.bsi.bund.de/DE/Themen/Verbraucherinnen-und-Verbraucher/Informationen-und-Empfehlungen/Cyber-Sicherheitsempfehlungen/Router-WLAN-VPN/Sicherheitstipps-Router/sicherheitstipps-router_node.html"
    const val BSI_GRUNDSCHUTZ = "https://www.bsi.bund.de/DE/Themen/Unternehmen-und-Organisationen/Standards-und-Zertifizierung/IT-Grundschutz/it-grundschutz_node.html"

    fun nvd(cve: String) = "https://nvd.nist.gov/vuln/detail/$cve"
    fun cveOrg(cve: String) = "https://www.cve.org/CVERecord?id=$cve"
}
