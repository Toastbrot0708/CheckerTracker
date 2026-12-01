package com.netsentinel.core.cve

import com.netsentinel.core.util.Versions
import java.time.LocalDate

/**
 * End-of-life knowledge base (curated, data as of 2026-12). Used to flag unsupported operating systems and
 * software branches. Every finding based on this table is marked as "wahrscheinlich" (derived from banners),
 * never as confirmed.
 */
object Eol {

    data class EolEntry(val name: String, val eol: LocalDate, val note: String = "")

    /** Linux distribution releases (standard/LTS security support end). */
    val DISTROS: Map<String, EolEntry> = mapOf(
        "Debian 7" to EolEntry("Debian 7 (wheezy)", LocalDate.of(2018, 5, 31)),
        "Debian 8" to EolEntry("Debian 8 (jessie)", LocalDate.of(2020, 6, 30)),
        "Debian 9" to EolEntry("Debian 9 (stretch)", LocalDate.of(2022, 6, 30)),
        "Debian 10" to EolEntry("Debian 10 (buster)", LocalDate.of(2024, 6, 30)),
        "Debian 11" to EolEntry("Debian 11 (bullseye)", LocalDate.of(2026, 8, 31), "LTS-Ende"),
        "Debian 12" to EolEntry("Debian 12 (bookworm)", LocalDate.of(2028, 6, 30), "LTS bis 06/2028"),
        "Ubuntu 14.04" to EolEntry("Ubuntu 14.04 LTS", LocalDate.of(2019, 4, 30), "nur noch kostenpflichtiger ESM"),
        "Ubuntu 16.04" to EolEntry("Ubuntu 16.04 LTS", LocalDate.of(2021, 4, 30), "nur noch ESM (Ubuntu Pro)"),
        "Ubuntu 18.04" to EolEntry("Ubuntu 18.04 LTS", LocalDate.of(2023, 5, 31), "nur noch ESM (Ubuntu Pro)"),
        "Ubuntu 20.04" to EolEntry("Ubuntu 20.04 LTS", LocalDate.of(2025, 5, 31), "Standard-Support beendet, nur ESM (Ubuntu Pro)"),
        "Ubuntu 22.04" to EolEntry("Ubuntu 22.04 LTS", LocalDate.of(2027, 6, 1)),
        "Ubuntu 24.04" to EolEntry("Ubuntu 24.04 LTS", LocalDate.of(2029, 5, 31)),
        "CentOS 6" to EolEntry("CentOS 6", LocalDate.of(2020, 11, 30)),
        "CentOS 7" to EolEntry("CentOS 7", LocalDate.of(2024, 6, 30)),
        "CentOS 8" to EolEntry("CentOS 8", LocalDate.of(2021, 12, 31)),
        "Raspbian 9" to EolEntry("Raspbian 9 (stretch)", LocalDate.of(2022, 6, 30)),
        "Raspbian 10" to EolEntry("Raspberry Pi OS 10 (buster)", LocalDate.of(2024, 6, 30)),
        "Raspbian 11" to EolEntry("Raspberry Pi OS 11 (bullseye)", LocalDate.of(2026, 8, 31)),
    )

    /** Windows builds → name + end of (mainstream consumer / extended) support. */
    data class WindowsBuild(val name: String, val eol: LocalDate?, val server: Boolean = false)

    fun windowsByVersion(major: Int, minor: Int, build: Int): WindowsBuild? = when {
        major == 5 && minor == 1 -> WindowsBuild("Windows XP", LocalDate.of(2014, 4, 8))
        major == 5 && minor == 2 -> WindowsBuild("Windows Server 2003 / XP x64", LocalDate.of(2015, 7, 14), true)
        major == 6 && minor == 0 -> WindowsBuild("Windows Vista / Server 2008", LocalDate.of(2020, 1, 14))
        major == 6 && minor == 1 -> WindowsBuild("Windows 7 / Server 2008 R2", LocalDate.of(2020, 1, 14))
        major == 6 && minor == 2 -> WindowsBuild("Windows 8 / Server 2012", LocalDate.of(2023, 10, 10))
        major == 6 && minor == 3 -> WindowsBuild("Windows 8.1 / Server 2012 R2", LocalDate.of(2023, 10, 10))
        major == 10 && minor == 0 -> windows10Build(build)
        else -> null
    }

    private fun windows10Build(build: Int): WindowsBuild = when {
        build >= 26100 -> WindowsBuild("Windows 11 24H2 / Server 2025", LocalDate.of(2027, 10, 12))
        build >= 22631 -> WindowsBuild("Windows 11 23H2", LocalDate.of(2026, 11, 10))
        build >= 22621 -> WindowsBuild("Windows 11 22H2", LocalDate.of(2025, 10, 14))
        build >= 22000 -> WindowsBuild("Windows 11 21H2", LocalDate.of(2024, 10, 8))
        build >= 20348 -> WindowsBuild("Windows Server 2022", LocalDate.of(2031, 10, 14), true)
        build >= 19041 -> WindowsBuild("Windows 10 (20H1–22H2)", LocalDate.of(2025, 10, 14), false)
        build >= 18362 -> WindowsBuild("Windows 10 1903/1909", LocalDate.of(2022, 5, 10))
        build >= 17763 -> WindowsBuild("Windows 10 1809 / Server 2019", LocalDate.of(2029, 1, 9), true)
        build >= 17134 -> WindowsBuild("Windows 10 1803", LocalDate.of(2021, 5, 11))
        build >= 16299 -> WindowsBuild("Windows 10 1709", LocalDate.of(2020, 10, 13))
        build >= 15063 -> WindowsBuild("Windows 10 1703", LocalDate.of(2019, 10, 8))
        build >= 14393 -> WindowsBuild("Windows 10 1607 / Server 2016", LocalDate.of(2027, 1, 12), true)
        build >= 10586 -> WindowsBuild("Windows 10 1511", LocalDate.of(2017, 10, 10))
        build >= 10240 -> WindowsBuild("Windows 10 1507", LocalDate.of(2017, 5, 9))
        else -> WindowsBuild("Windows 10/11 (Build $build)", null)
    }

    /** Software branches that no longer receive security updates. */
    data class BranchEol(val productId: String, val branch: String, val name: String, val eol: LocalDate)

    val SOFTWARE: List<BranchEol> = listOf(
        BranchEol("apache_httpd", "2.2", "Apache HTTP Server 2.2", LocalDate.of(2017, 12, 31)),
        BranchEol("apache_httpd", "2.0", "Apache HTTP Server 2.0", LocalDate.of(2013, 7, 10)),
        BranchEol("openssl", "0.9.8", "OpenSSL 0.9.8", LocalDate.of(2015, 12, 31)),
        BranchEol("openssl", "1.0.0", "OpenSSL 1.0.0", LocalDate.of(2015, 12, 31)),
        BranchEol("openssl", "1.0.1", "OpenSSL 1.0.1", LocalDate.of(2016, 12, 31)),
        BranchEol("openssl", "1.0.2", "OpenSSL 1.0.2", LocalDate.of(2019, 12, 31)),
        BranchEol("openssl", "1.1.0", "OpenSSL 1.1.0", LocalDate.of(2019, 9, 11)),
        BranchEol("openssl", "1.1.1", "OpenSSL 1.1.1", LocalDate.of(2023, 9, 11)),
        BranchEol("openssl", "3.0", "OpenSSL 3.0", LocalDate.of(2026, 9, 7)),
        BranchEol("openssl", "3.1", "OpenSSL 3.1", LocalDate.of(2025, 3, 14)),
        BranchEol("openssl", "3.2", "OpenSSL 3.2", LocalDate.of(2025, 11, 23)),
        BranchEol("php", "5", "PHP 5.x", LocalDate.of(2018, 12, 31)),
        BranchEol("php", "7.0", "PHP 7.0", LocalDate.of(2019, 1, 10)),
        BranchEol("php", "7.1", "PHP 7.1", LocalDate.of(2019, 12, 1)),
        BranchEol("php", "7.2", "PHP 7.2", LocalDate.of(2020, 11, 30)),
        BranchEol("php", "7.3", "PHP 7.3", LocalDate.of(2021, 12, 6)),
        BranchEol("php", "7.4", "PHP 7.4", LocalDate.of(2022, 11, 28)),
        BranchEol("php", "8.0", "PHP 8.0", LocalDate.of(2023, 11, 26)),
        BranchEol("php", "8.1", "PHP 8.1", LocalDate.of(2025, 12, 31)),
        BranchEol("mysql", "5.5", "MySQL 5.5", LocalDate.of(2018, 12, 31)),
        BranchEol("mysql", "5.6", "MySQL 5.6", LocalDate.of(2021, 2, 28)),
        BranchEol("mysql", "5.7", "MySQL 5.7", LocalDate.of(2023, 10, 31)),
        BranchEol("mysql", "8.0", "MySQL 8.0", LocalDate.of(2026, 4, 30)),
        BranchEol("mariadb", "10.3", "MariaDB 10.3", LocalDate.of(2023, 5, 25)),
        BranchEol("mariadb", "10.4", "MariaDB 10.4", LocalDate.of(2024, 6, 18)),
        BranchEol("mariadb", "10.5", "MariaDB 10.5", LocalDate.of(2025, 6, 24)),
        BranchEol("tomcat", "7", "Apache Tomcat 7", LocalDate.of(2021, 3, 31)),
        BranchEol("tomcat", "8.0", "Apache Tomcat 8.0", LocalDate.of(2018, 6, 30)),
        BranchEol("tomcat", "8.5", "Apache Tomcat 8.5", LocalDate.of(2024, 3, 31)),
        BranchEol("redis", "5", "Redis 5", LocalDate.of(2021, 12, 31)),
        BranchEol("redis", "6.0", "Redis 6.0", LocalDate.of(2023, 8, 31)),
        BranchEol("samba", "4.15", "Samba 4.15", LocalDate.of(2022, 9, 13)),
        BranchEol("ntpd", "4.2.6", "ntpd 4.2.6", LocalDate.of(2016, 1, 1)),
        BranchEol("iis", "6.0", "Microsoft IIS 6.0", LocalDate.of(2015, 7, 14)),
        BranchEol("iis", "7.0", "Microsoft IIS 7.0", LocalDate.of(2020, 1, 14)),
        BranchEol("iis", "7.5", "Microsoft IIS 7.5", LocalDate.of(2020, 1, 14)),
        BranchEol("iis", "8.0", "Microsoft IIS 8.0", LocalDate.of(2023, 10, 10)),
        BranchEol("iis", "8.5", "Microsoft IIS 8.5", LocalDate.of(2023, 10, 10)),
        BranchEol("elasticsearch", "6", "Elasticsearch 6.x", LocalDate.of(2022, 2, 10)),
        BranchEol("elasticsearch", "7", "Elasticsearch 7.x", LocalDate.of(2026, 1, 15)),
        BranchEol("mongodb", "4.4", "MongoDB 4.4", LocalDate.of(2024, 2, 29)),
        BranchEol("mongodb", "5.0", "MongoDB 5.0", LocalDate.of(2024, 10, 31)),
        BranchEol("mongodb", "6.0", "MongoDB 6.0", LocalDate.of(2025, 7, 31)),
    )

    fun softwareEol(productId: String, version: String): BranchEol? {
        val v = Versions.upstream(version) ?: return null
        return SOFTWARE.filter { it.productId == productId }
            .filter { v == it.branch || v.startsWith(it.branch + ".") || (it.branch.count { c -> c == '.' } == 0 && v.substringBefore('.') == it.branch) }
            .maxByOrNull { it.branch.length }
    }

    /**
     * Maps distribution package revisions seen in banners to a release, e.g.
     * "Ubuntu-4ubuntu0.5" + OpenSSH 8.2p1 → Ubuntu 20.04; "Debian-10+deb9u7" → Debian 9.
     */
    fun distroFromBanner(text: String, upstreamVersion: String? = null): String? {
        Regex("deb(\\d{1,2})u\\d+").find(text)?.let { m ->
            val base = if (text.contains("Raspbian", true)) "Raspbian" else "Debian"
            return "$base ${m.groupValues[1]}"
        }
        Regex("\\+deb(\\d{1,2})").find(text)?.let { return "Debian ${it.groupValues[1]}" }
        Regex("ubuntu\\d*\\.?(\\d{2}\\.\\d{2})").find(text)?.let { return "Ubuntu ${it.groupValues[1]}" }
        if (text.contains("ubuntu", true)) {
            // OpenSSH package base versions per Ubuntu LTS release
            val v = upstreamVersion ?: ""
            return when {
                v.startsWith("6.6") -> "Ubuntu 14.04"
                v.startsWith("7.2") -> "Ubuntu 16.04"
                v.startsWith("7.6") -> "Ubuntu 18.04"
                v.startsWith("8.2") -> "Ubuntu 20.04"
                v.startsWith("8.9") -> "Ubuntu 22.04"
                v.startsWith("9.6") -> "Ubuntu 24.04"
                else -> "Ubuntu"
            }
        }
        if (text.contains("debian", true)) {
            val v = upstreamVersion ?: ""
            return when {
                v.startsWith("6.7") -> "Debian 8"
                v.startsWith("7.4") -> "Debian 9"
                v.startsWith("7.9") -> "Debian 10"
                v.startsWith("8.4") -> "Debian 11"
                v.startsWith("9.2") -> "Debian 12"
                else -> "Debian"
            }
        }
        if (Regex("\\bel(\\d)\\b|\\.el(\\d)").containsMatchIn(text)) {
            val m = Regex("el(\\d)").find(text)!!
            return "RHEL/CentOS ${m.groupValues[1]}"
        }
        if (text.contains("CentOS", true)) return "CentOS"
        if (text.contains("Red Hat", true)) return "Red Hat Enterprise Linux"
        if (text.contains("Raspbian", true)) return "Raspbian"
        if (text.contains("FreeBSD", true)) return "FreeBSD"
        if (text.contains("Fedora", true)) return "Fedora"
        if (text.contains("SUSE", true)) return "SUSE"
        if (text.contains("Alpine", true)) return "Alpine"
        return null
    }

    fun distroEol(distro: String?): EolEntry? {
        if (distro == null) return null
        DISTROS[distro]?.let { return it }
        Regex("RHEL/CentOS (\\d)").find(distro)?.let { m -> return DISTROS["CentOS ${m.groupValues[1]}"] }
        return null
    }
}
