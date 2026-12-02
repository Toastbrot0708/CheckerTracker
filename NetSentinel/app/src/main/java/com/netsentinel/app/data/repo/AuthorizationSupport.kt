package com.netsentinel.app.data.repo

import com.netsentinel.app.data.db.AuthorizationEntity
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/** Helpers for documented authorisations ("Aufträge & Freigaben"). */
object Authorizations {
    private fun day(ms: Long) = SimpleDateFormat("dd.MM.yyyy", Locale.GERMANY).format(Date(ms))
    private fun stamp(ms: Long) = SimpleDateFormat("dd.MM.yyyy HH:mm", Locale.GERMANY).format(Date(ms))

    /** Targets as entered (line breaks, commas, semicolons or spaces). */
    fun targets(a: AuthorizationEntity): List<String> = a.scope.split(',', ';', ' ', '\n', '\t').map { it.trim() }.filter { it.isNotEmpty() }

    fun isValidAt(a: AuthorizationEntity, now: Long = System.currentTimeMillis()): Boolean =
        (a.validFrom == null || now >= a.validFrom) && (a.validUntil == null || now <= a.validUntil)

    fun validity(a: AuthorizationEntity): String = when {
        a.validFrom != null && a.validUntil != null -> "${day(a.validFrom)} – ${day(a.validUntil)}"
        a.validUntil != null -> "bis ${day(a.validUntil)}"
        a.validFrom != null -> "ab ${day(a.validFrom)}"
        else -> "unbefristet"
    }

    fun state(a: AuthorizationEntity, now: Long = System.currentTimeMillis()): String = when {
        a.validFrom != null && now < a.validFrom -> "noch nicht gültig"
        a.validUntil != null && now > a.validUntil -> "abgelaufen"
        else -> "gültig"
    }

    /** One-line proof that is stored with the scan and printed in every report. */
    fun summary(a: AuthorizationEntity): String = buildList {
        add("Auftrag/Freigabe: ${a.title}")
        a.contact?.takeIf { it.isNotBlank() }?.let { add("Ansprechpartner: $it") }
        a.reference?.takeIf { it.isNotBlank() }?.let { add("Ref. $it") }
        add("Zeitraum: ${validity(a)}")
        a.ssid?.takeIf { it.isNotBlank() }?.let { add("WLAN: $it") }
        add("dokumentiert am ${stamp(a.confirmedAt)}")
    }.joinToString(" · ")

    /** End of the given day (validity "until" includes the whole day). */
    fun endOfDay(utcMidnightMs: Long): Long {
        val cal = java.util.Calendar.getInstance()
        cal.timeInMillis = utcMidnightMs
        val utc = java.util.Calendar.getInstance(java.util.TimeZone.getTimeZone("UTC")).apply { timeInMillis = utcMidnightMs }
        cal.set(utc.get(java.util.Calendar.YEAR), utc.get(java.util.Calendar.MONTH), utc.get(java.util.Calendar.DAY_OF_MONTH), 23, 59, 59)
        cal.set(java.util.Calendar.MILLISECOND, 999)
        return cal.timeInMillis
    }

    /** Start of the given day in local time (the date picker delivers UTC midnight). */
    fun startOfDay(utcMidnightMs: Long): Long {
        val utc = java.util.Calendar.getInstance(java.util.TimeZone.getTimeZone("UTC")).apply { timeInMillis = utcMidnightMs }
        val cal = java.util.Calendar.getInstance()
        cal.clear()
        cal.set(utc.get(java.util.Calendar.YEAR), utc.get(java.util.Calendar.MONTH), utc.get(java.util.Calendar.DAY_OF_MONTH), 0, 0, 0)
        return cal.timeInMillis
    }

    fun dayLabel(ms: Long?) = ms?.let { day(it) }
}
