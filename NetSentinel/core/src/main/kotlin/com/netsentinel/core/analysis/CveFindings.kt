package com.netsentinel.core.analysis

import com.netsentinel.core.cve.CveDataSource
import com.netsentinel.core.cve.CveMatchResult
import com.netsentinel.core.cve.CveMatcher
import com.netsentinel.core.cve.CvssMetrics
import com.netsentinel.core.cve.DetectedProduct
import com.netsentinel.core.model.AffectedStatus
import com.netsentinel.core.model.Device
import com.netsentinel.core.model.ExploitAssessment
import com.netsentinel.core.model.Finding
import com.netsentinel.core.model.FindingCategory
import com.netsentinel.core.model.Reference
import com.netsentinel.core.model.Remediation
import com.netsentinel.core.model.ServiceInfo
import com.netsentinel.core.model.Severity
import com.netsentinel.core.model.Tri
import com.netsentinel.core.rules.Docs
import com.netsentinel.core.util.Hashing

/** Turns detected product versions into CVE findings including exploit/risk assessment. */
class CveFindings(private val db: CveDataSource) {

    /** Collects all products (main + additional, e.g. OpenSSL/PHP behind Apache) found on a service. */
    fun productsOf(s: ServiceInfo): List<DetectedProduct> {
        val out = ArrayList<DetectedProduct>()
        if (s.productId != null && s.version != null) {
            out += DetectedProduct(s.productId, s.product ?: s.productId, s.version, s.distroHint, "${s.detection}: ${s.banner?.take(80) ?: s.product}")
        }
        s.facts.filterKeys { it.startsWith("product.") && it.removePrefix("product.").all(Char::isDigit) }.values.forEach { v ->
            val parts = v.split('|')
            if (parts.size >= 3 && parts[0].isNotBlank() && parts[1].isNotBlank()) {
                out += DetectedProduct(parts[0], parts[2], parts[1], parts.getOrNull(3)?.ifBlank { null }, "HTTP-Header/Banner")
            }
        }
        return out.distinctBy { it.productId to it.version }
    }

    suspend fun evaluate(d: Device, s: ServiceInfo): List<Finding> {
        val findings = ArrayList<Finding>()
        for (p in productsOf(s)) {
            val records = db.forProduct(p.productId)
            if (records.isEmpty()) continue
            val matches = CveMatcher.match(p, records)
                .sortedWith(compareByDescending<CveMatchResult> { it.record.kev != null }.thenByDescending { it.record.cvssScore ?: 0.0 })
            for (m in matches) findings += toFinding(d, s, p, m)
        }
        return findings
    }

    fun toFinding(d: Device, s: ServiceInfo, p: DetectedProduct, m: CveMatchResult): Finding {
        val r = m.record
        val metrics = CvssMetrics.parse(r.cvssVector)
        val severity = Severity.parse(r.severity) ?: Severity.fromCvss(r.cvssScore)
        val exploitRefs = r.exploitReferences.distinctBy { it.url }.take(10)
        val patchRefs = r.references.filter { ref -> ref.tags.any { it.equals("Patch", true) || it.equals("Vendor Advisory", true) } }
        val patch = when {
            m.fixedVersion != null || patchRefs.isNotEmpty() -> Tri.YES
            else -> Tri.UNKNOWN
        }
        val prerequisites = buildList {
            add("Netzwerkzugriff auf ${d.primaryAddress}:${s.port}/${s.protocol.name.lowercase()} (${s.name ?: "Dienst"})")
            metrics?.let { mt ->
                add("Angriffsvektor: ${mt.attackVectorLabel()}")
                when (mt.privilegesRequired) {
                    "N" -> add("Keine Anmeldung erforderlich")
                    "L" -> add("Gültiges Benutzerkonto mit geringen Rechten erforderlich")
                    "H" -> add("Administrative Rechte erforderlich")
                }
                if (mt.userInteractionRequired == Tri.YES) add("Mitwirkung eines Benutzers erforderlich (z. B. Klick auf Link)")
                if (mt.attackComplexity == "H") add("Hohe Angriffskomplexität – besondere Bedingungen/Konfiguration müssen vorliegen")
                if (mt.attackRequirements == "P") add("Zusätzliche Angriffsvoraussetzungen (CVSS 4: AT:P)")
            }
            r.matches.firstOrNull { it.productId == p.productId && it.context != null }?.context?.let { add("Konfiguration: $it") }
            if (p.backportLikely) add("Version ohne Distributions-Backport des Fixes")
        }
        val impact = buildList {
            metrics?.let { mt ->
                fun lvl(v: String?) = when (v) { "H" -> "hoch"; "L" -> "gering"; "N" -> "keine"; else -> "unbekannt" }
                add("Vertraulichkeit: ${lvl(mt.confidentiality)}")
                add("Integrität: ${lvl(mt.integrity)}")
                add("Verfügbarkeit: ${lvl(mt.availability)}")
                if (mt.scopeChanged == true) add("Auswirkungen über die verwundbare Komponente hinaus möglich (Scope changed)")
            }
            if (isEmpty()) add("Siehe Beschreibung – keine CVSS-Metriken verfügbar")
        }
        val kev = r.kev
        val urgency = when {
            kev != null && m.status != AffectedStatus.UNVERIFIABLE -> "Sehr hoch – aktiv ausgenutzte Schwachstelle (CISA KEV)"
            severity == Severity.CRITICAL && m.status == AffectedStatus.PROBABLE -> "Hoch – kritische Schwachstelle, Version im betroffenen Bereich"
            (r.epss ?: 0.0) >= 0.3 -> "Hoch – hohe Ausnutzungswahrscheinlichkeit (EPSS ${pct(r.epss)})"
            severity >= Severity.HIGH -> "Mittel bis hoch"
            else -> "Normal – im Rahmen der regulären Wartung"
        }
        val reliability = when (m.status) {
            AffectedStatus.PROBABLE -> "Mittel bis hoch: Version eindeutig erkannt und im betroffenen Bereich; Patch-Stand des Herstellers kann trotzdem abweichen."
            AffectedStatus.POTENTIAL -> "Gering bis mittel: ${m.reason}"
            AffectedStatus.UNVERIFIABLE -> "Gering: ${m.reason}"
            AffectedStatus.CONFIRMED -> "Hoch: durch sichere Prüfung bestätigt."
            AffectedStatus.NOT_AFFECTED -> "Nicht betroffen."
        }
        val exploit = ExploitAssessment(
            publicExploitDocumented = exploitRefs.isNotEmpty(),
            exploitReferences = exploitRefs,
            activelyExploited = kev != null,
            ransomwareUse = kev?.ransomware == true,
            remoteExploitable = metrics?.remote ?: Tri.UNKNOWN,
            authenticationRequired = metrics?.authRequired ?: Tri.UNKNOWN,
            userInteractionRequired = metrics?.userInteractionRequired ?: Tri.UNKNOWN,
            versionAffected = m.status,
            prerequisites = prerequisites,
            impact = impact,
            patchAvailable = patch,
            urgency = urgency,
            mappingReliability = reliability,
        )
        val productName = db.productName(p.productId) ?: p.productName
        val advisory = db.advisoryUrl(p.productId)
        val remediation = Remediation(
            summary = m.fixedVersion?.let { "$productName auf Version $it oder neuer aktualisieren." } ?: "$productName auf die aktuelle, vom Hersteller unterstützte Version aktualisieren.",
            steps = buildList {
                add("Backup bzw. Konfigurationsexport des Geräts/Dienstes erstellen.")
                if (p.backportLikely) add("Zunächst den Paket-Patchstand prüfen (z. B. `apt changelog <paket>` bzw. `rpm -q --changelog <paket> | grep ${r.id}`) – die Lücke ist evtl. bereits durch einen Distributions-Backport geschlossen.")
                add(m.fixedVersion?.let { "Update auf $productName ≥ $it einspielen (Herstellerhinweise beachten)." } ?: "Herstellerhinweise zu ${r.id} prüfen und verfügbares Update einspielen.")
                add("Dienst neu starten und Funktion prüfen.")
            },
            updates = listOfNotNull(m.fixedVersion?.let { "$productName ≥ $it (laut NVD-Versionsbereich nicht mehr betroffen)" }),
            configChanges = emptyList(),
            alternatives = buildList {
                add("Falls kein Update möglich: Erreichbarkeit von Port ${s.port} per Firewall/VLAN auf notwendige Clients beschränken.")
                if (metrics?.remote == Tri.YES) add("Den Dienst keinesfalls per Portweiterleitung ins Internet freigeben.")
                add("Nicht benötigte Dienste deaktivieren.")
            },
            verification = listOf(
                "Remediation Scan ausführen: die erkannte Version muss außerhalb des betroffenen Bereichs liegen (${m.matchedRanges.firstOrNull() ?: "siehe NVD"}).",
                "Versionsprüfung direkt am Gerät/Server (z. B. Paketverwaltung oder Weboberfläche).",
            ),
            documentation = listOfNotNull(advisory?.let { Reference(it, "Herstellerhinweise: $productName") }, Reference(Docs.nvd(r.id), "NVD ${r.id}"), Reference(Docs.cveOrg(r.id), "CVE.org ${r.id}")),
            effort = if (p.productId in setOf("fritzos", "routeros")) "ca. 15–30 Minuten (Firmware-Update inkl. Neustart)" else "ca. 30–90 Minuten (Update inkl. Test)",
            downtime = "Neustart des Dienstes/Geräts",
        )
        val evidence = buildList {
            add("Erkannte Software: $productName ${p.rawVersion} (${p.source})")
            p.distroHint?.let { add("Distributionshinweis: $it") }
            add("Betroffene Versionen laut NVD: ${m.matchedRanges.joinToString("; ")}")
            r.cvssScore?.let { add("CVSS ${r.cvssVersion ?: ""}: $it ${r.cvssVector ?: ""}".trim()) }
            r.epss?.let { add("EPSS: ${pct(it)} (Perzentil ${pct(r.epssPercentile)})") }
            kev?.let { add("CISA KEV seit ${it.dateAdded}${if (it.ransomware) " – bekannt aus Ransomware-Kampagnen" else ""}") }
            if (r.exploitDbIds.isNotEmpty()) add("Exploit-DB: ${r.exploitDbIds.take(5).joinToString { "EDB-$it" }}")
        }
        return Finding(
            id = Hashing.shortId(d.key, s.key, r.id),
            deviceKey = d.key,
            ip = d.primaryAddress,
            port = s.port,
            protocol = s.protocol,
            service = s.name,
            category = FindingCategory.CVE,
            cveId = r.id,
            title = "${r.id} in $productName ${p.version}",
            description = r.description,
            severity = severity,
            cvssScore = r.cvssScore,
            cvssVector = r.cvssVector,
            cvssVersion = r.cvssVersion,
            epss = r.epss,
            epssPercentile = r.epssPercentile,
            kev = kev,
            published = r.published,
            status = m.status,
            statusReason = m.reason,
            evidence = evidence,
            detectedProduct = productName,
            detectedVersion = p.rawVersion,
            affectedRanges = m.matchedRanges,
            fixedVersion = m.fixedVersion,
            cwe = r.cwes,
            exploit = exploit,
            remediation = remediation,
            references = (r.references.take(15) + listOfNotNull(kev?.let { Reference(Docs.KEV, "CISA Known Exploited Vulnerabilities") })).distinctBy { it.url },
        )
    }

    companion object {
        fun pct(v: Double?): String = if (v == null) "–" else String.format(java.util.Locale.GERMANY, "%.1f %%", v * 100)
    }
}
