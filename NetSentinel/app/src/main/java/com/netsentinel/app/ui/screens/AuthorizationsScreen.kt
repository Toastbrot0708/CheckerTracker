package com.netsentinel.app.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.automirrored.rounded.Assignment
import androidx.compose.material.icons.rounded.Delete
import androidx.compose.material.icons.rounded.Edit
import androidx.compose.material.icons.rounded.Event
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.DatePicker
import androidx.compose.material3.DatePickerDialog
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberDatePickerState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.netsentinel.app.data.db.AuthorizationEntity
import com.netsentinel.app.data.repo.Authorizations
import com.netsentinel.app.ui.MainViewModel
import com.netsentinel.app.ui.components.EmptyState
import com.netsentinel.app.ui.components.InfoRow
import com.netsentinel.app.ui.components.NeonCard
import com.netsentinel.app.ui.components.Pill
import com.netsentinel.app.ui.components.SectionTitle
import com.netsentinel.app.ui.theme.NsColors

@Composable
fun AuthorizationsScreen(vm: MainViewModel, prefillSsid: String? = null) {
    val list by vm.authorizations.collectAsStateWithLifecycle()
    val net by vm.network.collectAsStateWithLifecycle()
    var editing by remember { mutableStateOf<AuthorizationEntity?>(null) }
    var deleting by remember { mutableStateOf<AuthorizationEntity?>(null) }
    var creating by rememberSaveable { mutableStateOf(!prefillSsid.isNullOrBlank()) }

    LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        if (creating || editing != null) item(key = "editor-${editing?.id ?: 0}") {
            AuthorizationEditor(
                initial = editing ?: AuthorizationEntity(title = "", scope = net?.ipv4Subnet ?: "", ssid = prefillSsid ?: net?.wifi?.ssid, confirmedAt = 0),
                validate = { vm.validate(it) },
                onDismiss = { creating = false; editing = null },
                onSave = { vm.saveAuthorization(it); creating = false; editing = null },
            )
        }
        item {
            NeonCard(accent = NsColors.Violet) {
                SectionTitle("Aufträge & Freigaben")
                Text(
                    "Dokumentiert, wer die Prüfung eines Netzwerks erlaubt hat – mit Auftraggeber, Referenz, Zielbereich und Zeitraum. " +
                        "Ein ausgewählter Auftrag füllt im Scan-Dialog den Bereich aus und erscheint als Autorisierungsnachweis in jedem Bericht. " +
                        "Abgelaufene Aufträge können nicht für Scans verwendet werden.",
                    style = MaterialTheme.typography.bodySmall, color = NsColors.Muted,
                )
                Spacer(Modifier.width(0.dp))
                if (!creating && editing == null) Button(onClick = { creating = true }, modifier = Modifier.padding(top = 8.dp)) {
                    Icon(Icons.Rounded.Add, null); Spacer(Modifier.width(6.dp)); Text("Auftrag dokumentieren")
                }
            }
        }
        if (list.isEmpty()) item {
            NeonCard { EmptyState(Icons.AutoMirrored.Rounded.Assignment, "Noch keine Aufträge", "Für das eigene Netz genügt die Bestätigung im Scan-Dialog. Für Kundennetze empfiehlt sich ein dokumentierter Auftrag.") }
        }
        items(list, key = { it.id }) { a ->
            val state = Authorizations.state(a)
            NeonCard(accent = if (state == "gültig") NsColors.Green else NsColors.Amber) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text(a.title, fontWeight = FontWeight.SemiBold)
                        Text(Authorizations.validity(a), style = MaterialTheme.typography.bodySmall, color = NsColors.Muted)
                    }
                    Pill(state, if (state == "gültig") NsColors.Green else NsColors.Amber)
                    IconButton(onClick = { editing = a }) { Icon(Icons.Rounded.Edit, "Bearbeiten") }
                    IconButton(onClick = { deleting = a }) { Icon(Icons.Rounded.Delete, "Löschen", tint = NsColors.Red) }
                }
                InfoRow("Bereich", Authorizations.targets(a).joinToString(", "), mono = true)
                a.reference?.let { InfoRow("Referenz", it) }
                a.contact?.let { InfoRow("Ansprechpartner", it) }
                a.ssid?.let { InfoRow("WLAN", it) }
                a.note?.let { InfoRow("Notiz", it) }
                InfoRow("Dokumentiert", Authorizations.summary(a).substringAfter("dokumentiert am "))
            }
        }
    }

    deleting?.let { a ->
        AlertDialog(
            onDismissRequest = { deleting = null },
            title = { Text("Auftrag löschen?") },
            text = { Text("\"${a.title}\" wird entfernt. Bereits erstellte Scans behalten ihren Autorisierungsnachweis.") },
            confirmButton = { TextButton(onClick = { vm.deleteAuthorization(a); deleting = null }) { Text("Löschen", color = NsColors.Red) } },
            dismissButton = { TextButton(onClick = { deleting = null }) { Text("Abbrechen") } },
        )
    }
}

@Composable
private fun AuthorizationEditor(
    initial: AuthorizationEntity,
    validate: (List<String>) -> com.netsentinel.core.net.ScopeValidation,
    onDismiss: () -> Unit,
    onSave: (AuthorizationEntity) -> Unit,
) {
    var title by rememberSaveable { mutableStateOf(initial.title) }
    var contact by rememberSaveable { mutableStateOf(initial.contact.orEmpty()) }
    var reference by rememberSaveable { mutableStateOf(initial.reference.orEmpty()) }
    var scope by rememberSaveable { mutableStateOf(initial.scope) }
    var ssid by rememberSaveable { mutableStateOf(initial.ssid.orEmpty()) }
    var note by rememberSaveable { mutableStateOf(initial.note.orEmpty()) }
    var validFrom by rememberSaveable { mutableStateOf(initial.validFrom) }
    var validUntil by rememberSaveable { mutableStateOf(initial.validUntil) }
    var confirmed by rememberSaveable { mutableStateOf(initial.id != 0L) }
    var picker by remember { mutableStateOf<String?>(null) }

    val targets = scope.split(',', ';', ' ', '\n', '\t').map { it.trim() }.filter { it.isNotEmpty() }
    val validation = remember(scope) { validate(targets) }
    val rangeOk = validFrom == null || validUntil == null || validFrom!! <= validUntil!!
    val canSave = title.isNotBlank() && validation.guard != null && confirmed && rangeOk

    NeonCard(accent = NsColors.Cyan) {
        SectionTitle(if (initial.id == 0L) "Neuer Auftrag" else "Auftrag bearbeiten")
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(title, { title = it.take(120) }, label = { Text("Auftraggeber / Netzbetreiber *") }, singleLine = true, modifier = Modifier.fillMaxWidth())
                OutlinedTextField(contact, { contact = it.take(120) }, label = { Text("Ansprechpartner") }, singleLine = true, modifier = Modifier.fillMaxWidth())
                OutlinedTextField(reference, { reference = it.take(80) }, label = { Text("Auftrags-/Ticketnummer") }, singleLine = true, modifier = Modifier.fillMaxWidth())
                OutlinedTextField(scope, { scope = it.take(500) }, label = { Text("Freigegebener Bereich *") }, modifier = Modifier.fillMaxWidth(),
                    supportingText = { Text("z. B. 192.168.10.0/24, 10.0.5.20-40 – nur private bzw. lokale Bereiche") }, isError = targets.isNotEmpty() && validation.errors.isNotEmpty())
                validation.errors.forEach { Text("• $it", color = NsColors.Red, style = MaterialTheme.typography.bodySmall) }
                OutlinedTextField(ssid, { ssid = it.take(64) }, label = { Text("WLAN (optional)") }, singleLine = true, modifier = Modifier.fillMaxWidth())
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(onClick = { picker = "from" }, modifier = Modifier.weight(1f)) {
                        Icon(Icons.Rounded.Event, null); Spacer(Modifier.width(4.dp)); Text(Authorizations.dayLabel(validFrom) ?: "gültig ab")
                    }
                    OutlinedButton(onClick = { picker = "until" }, modifier = Modifier.weight(1f)) {
                        Icon(Icons.Rounded.Event, null); Spacer(Modifier.width(4.dp)); Text(Authorizations.dayLabel(validUntil) ?: "gültig bis")
                    }
                }
                if (!rangeOk) Text("Das Ende liegt vor dem Beginn.", color = NsColors.Red, style = MaterialTheme.typography.bodySmall)
                OutlinedTextField(note, { note = it.take(500) }, label = { Text("Notiz (z. B. Ausschlüsse, Zeitfenster)") }, modifier = Modifier.fillMaxWidth())
                Row(
                    Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp)).toggleable(value = confirmed, role = Role.Checkbox, onValueChange = { confirmed = it }),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Checkbox(confirmed, onCheckedChange = null)
                    Spacer(Modifier.width(8.dp))
                    Text("Mir liegt eine Beauftragung bzw. Genehmigung des Netzbetreibers für diesen Bereich und Zeitraum vor (oder es ist mein eigenes Netz).",
                        style = MaterialTheme.typography.bodySmall)
                }
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.padding(top = 10.dp)) {
                Button(enabled = canSave, onClick = {
                    onSave(initial.copy(
                        title = title.trim(), contact = contact.trim().ifBlank { null }, reference = reference.trim().ifBlank { null },
                        scope = targets.joinToString(", "), ssid = ssid.trim().ifBlank { null }, note = note.trim().ifBlank { null },
                        validFrom = validFrom, validUntil = validUntil,
                        confirmedAt = if (initial.id == 0L || initial.confirmedAt == 0L) System.currentTimeMillis() else initial.confirmedAt,
                    ))
                }, modifier = Modifier.weight(1f)) { Text("Speichern") }
                OutlinedButton(onClick = onDismiss, modifier = Modifier.weight(1f)) { Text("Abbrechen") }
            }
            if (!canSave) Text(
                when {
                    title.isBlank() -> "Auftraggeber angeben."
                    validation.guard == null -> "Gültigen privaten bzw. lokalen Bereich angeben."
                    !rangeOk -> "Zeitraum prüfen."
                    else -> "Bitte die Beauftragung bestätigen."
                }, style = MaterialTheme.typography.labelSmall, color = NsColors.Muted,
            )
    }

    picker?.let { which ->
        val state = rememberDatePickerState()
        DatePickerDialog(
            onDismissRequest = { picker = null },
            confirmButton = {
                TextButton(onClick = {
                    state.selectedDateMillis?.let { ms ->
                        if (which == "from") validFrom = Authorizations.startOfDay(ms) else validUntil = Authorizations.endOfDay(ms)
                    }
                    picker = null
                }) { Text("Übernehmen") }
            },
            dismissButton = {
                TextButton(onClick = { if (which == "from") validFrom = null else validUntil = null; picker = null }) { Text("Ohne Datum") }
            },
        ) { DatePicker(state) }
    }
}
