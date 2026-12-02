package com.netsentinel.app.ui.tools

import android.app.Application
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.Error
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.PlayArrow
import androidx.compose.material.icons.rounded.Stop
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewModelScope
import com.netsentinel.app.NetSentinelApp
import com.netsentinel.app.data.repo.AuditLogger
import com.netsentinel.app.ui.components.NeonCard
import com.netsentinel.app.ui.components.SectionTitle
import com.netsentinel.app.ui.theme.Mono
import com.netsentinel.app.ui.theme.NsColors
import com.netsentinel.core.tools.CheckItem
import com.netsentinel.core.tools.CheckStatus
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

/** Building blocks of a tool result (rendered uniformly, exportable as plain text). */
sealed class Block {
    data class Heading(val text: String) : Block()
    data class Row(val label: String, val value: String, val status: CheckStatus? = null, val mono: Boolean = false) : Block()
    data class Check(val item: CheckItem) : Block()
    data class Line(val text: String, val tone: Tone = Tone.NORMAL) : Block()
    data class Note(val text: String) : Block()
    data class Error(val text: String) : Block()
    data class Chart(val title: String, val points: List<Pair<String, Double>>, val unit: String) : Block()
}

enum class Tone { NORMAL, GOOD, WARN, BAD, MUTED }

data class ToolState(val running: Boolean = false, val blocks: List<Block> = emptyList(), val progress: Float? = null)

/** Collects result blocks of a running tool; every change is published immediately (live output). */
class ToolSink internal constructor(private val update: ((ToolState) -> ToolState) -> Unit) {
    private val blocks = ArrayList<Block>()

    @Synchronized
    fun add(b: Block) {
        blocks += b
        val snapshot = blocks.toList()
        update { it.copy(blocks = snapshot) }
    }

    @Synchronized
    fun replaceLast(b: Block) {
        if (blocks.isNotEmpty()) blocks[blocks.lastIndex] = b else blocks += b
        val snapshot = blocks.toList()
        update { it.copy(blocks = snapshot) }
    }

    fun heading(t: String) = add(Block.Heading(t))
    fun row(label: String, value: String?, status: CheckStatus? = null, mono: Boolean = false) { if (!value.isNullOrBlank()) add(Block.Row(label, value, status, mono)) }
    fun check(i: CheckItem) = add(Block.Check(i))
    fun checks(list: List<CheckItem>) = list.forEach { check(it) }
    fun line(t: String, tone: Tone = Tone.NORMAL) = add(Block.Line(t, tone))
    fun note(t: String) = add(Block.Note(t))
    fun error(t: String) = add(Block.Error(t))
    fun chart(title: String, points: List<Pair<String, Double>>, unit: String) { if (points.isNotEmpty()) add(Block.Chart(title, points, unit)) }
    fun progress(p: Float?) = update { it.copy(progress = p) }
}

class ToolViewModel(app: Application) : AndroidViewModel(app) {
    val container = (app as NetSentinelApp).container
    private val _state = MutableStateFlow(ToolState())
    val state: StateFlow<ToolState> = _state.asStateFlow()
    private val _messages = MutableSharedFlow<String>(extraBufferCapacity = 4)
    val messages = _messages.asSharedFlow()
    private var job: Job? = null

    /** Runs a tool; every run is written to the transparent audit log (tool + target, no results). */
    fun run(tool: String, detail: String, block: suspend ToolSink.() -> Unit) {
        job?.cancel()
        _state.value = ToolState(running = true)
        container.audit.log(AuditLogger.TOOLS, "$tool: $detail")
        job = viewModelScope.launch(Dispatchers.IO) {
            val sink = ToolSink { f -> _state.update(f) }
            try {
                sink.block()
            } catch (e: CancellationException) {
                sink.note("Abgebrochen.")
                throw e
            } catch (e: Exception) {
                sink.error(e.message ?: e.javaClass.simpleName)
            } finally {
                _state.update { it.copy(running = false, progress = null) }
            }
        }
    }

    fun cancel() { job?.cancel() }

    fun toast(msg: String) { _messages.tryEmit(msg) }

    fun copyResults(title: String) {
        container.exports.copyToClipboard("NetSentinel – $title", plainText(title, _state.value.blocks))
        toast("Ergebnis kopiert")
    }

    companion object {
        fun plainText(title: String, blocks: List<Block>): String = buildString {
            appendLine("NetSentinel – $title")
            appendLine("=".repeat(60))
            blocks.forEach { b ->
                when (b) {
                    is Block.Heading -> { appendLine(); appendLine("## ${b.text}") }
                    is Block.Row -> appendLine("${b.label}: ${b.value}${b.status?.let { " [${it.label}]" } ?: ""}")
                    is Block.Check -> appendLine("[${b.item.status.label}] ${b.item.name}${b.item.value?.let { ": $it" } ?: ""}${if (b.item.detail.isNotBlank()) " – ${b.item.detail}" else ""}")
                    is Block.Line -> appendLine(b.text)
                    is Block.Note -> appendLine("Hinweis: ${b.text}")
                    is Block.Error -> appendLine("FEHLER: ${b.text}")
                    is Block.Chart -> { appendLine(b.title); b.points.forEach { (l, v) -> appendLine("  $l: $v ${b.unit}") } }
                }
            }
        }
    }
}

fun statusColor(s: CheckStatus): Color = when (s) {
    CheckStatus.GOOD -> NsColors.Green
    CheckStatus.INFO -> NsColors.Info
    CheckStatus.WARN -> NsColors.Amber
    CheckStatus.BAD -> NsColors.Red
}

fun toneColor(t: Tone): Color = when (t) {
    Tone.NORMAL -> NsColors.OnSurface
    Tone.GOOD -> NsColors.Green
    Tone.WARN -> NsColors.Amber
    Tone.BAD -> NsColors.Red
    Tone.MUTED -> NsColors.Muted
}

/**
 * Common layout of a tool: description + legal scope, inputs, start/stop, live results. [scopeNote] states which
 * targets the tool may address (diagnostics vs. authorised local network only).
 */
@Composable
fun ToolScaffold(
    vm: ToolViewModel,
    title: String,
    icon: ImageVector,
    description: String,
    scopeNote: String,
    runLabel: String = "Starten",
    runEnabled: Boolean = true,
    onRun: () -> Unit,
    inputs: @Composable ColumnScope.() -> Unit,
) {
    val state by vm.state.collectAsStateWithLifecycle()
    LazyColumn(Modifier.fillMaxSize(), contentPadding = PaddingValues(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        item {
            NeonCard(accent = NsColors.Cyan) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Box(Modifier.size(40.dp).clip(CircleShape).background(NsColors.Cyan.copy(alpha = 0.14f)), contentAlignment = Alignment.Center) {
                        Icon(icon, null, tint = NsColors.Cyan)
                    }
                    Spacer(Modifier.width(12.dp))
                    Column(Modifier.weight(1f)) {
                        Text(title, fontWeight = FontWeight.Bold, style = MaterialTheme.typography.titleMedium)
                        Text(description, style = MaterialTheme.typography.bodySmall, color = NsColors.Muted)
                    }
                }
                Spacer(Modifier.height(6.dp))
                Text(scopeNote, style = MaterialTheme.typography.labelSmall, color = NsColors.Violet)
            }
        }
        item {
            NeonCard {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) { inputs() }
                Spacer(Modifier.height(10.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    if (state.running) {
                        Button(onClick = { vm.cancel() }, colors = ButtonDefaults.buttonColors(containerColor = NsColors.Red), modifier = Modifier.weight(1f)) {
                            Icon(Icons.Rounded.Stop, null); Spacer(Modifier.width(6.dp)); Text("Abbrechen")
                        }
                    } else {
                        Button(onClick = onRun, enabled = runEnabled, colors = ButtonDefaults.buttonColors(containerColor = NsColors.Cyan), modifier = Modifier.weight(1f)) {
                            Icon(Icons.Rounded.PlayArrow, null, tint = Color.Black); Spacer(Modifier.width(6.dp)); Text(runLabel, color = Color.Black, fontWeight = FontWeight.Bold)
                        }
                    }
                    if (state.blocks.isNotEmpty() && !state.running) OutlinedButton(onClick = { vm.copyResults(title) }) {
                        Icon(Icons.Rounded.ContentCopy, "Ergebnis kopieren")
                    }
                }
                if (state.running) {
                    Spacer(Modifier.height(8.dp))
                    val p = state.progress
                    if (p != null) LinearProgressIndicator(progress = { p }, modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(4.dp)))
                    else LinearProgressIndicator(modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(4.dp)))
                }
            }
        }
        if (state.blocks.isNotEmpty()) item {
            NeonCard(accent = NsColors.Outline) { ResultBlocks(state.blocks) }
        }
        item { Spacer(Modifier.height(24.dp)) }
    }
}

@Composable
fun ResultBlocks(blocks: List<Block>) {
    SelectionContainer {
        Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
            blocks.forEach { b ->
                when (b) {
                    is Block.Heading -> SectionTitle(b.text)
                    is Block.Row -> Row(Modifier.fillMaxWidth().padding(vertical = 2.dp)) {
                        Text(b.label, color = NsColors.Muted, style = MaterialTheme.typography.bodySmall, modifier = Modifier.width(128.dp))
                        Text(b.value, style = MaterialTheme.typography.bodySmall.let { if (b.mono) it.copy(fontFamily = Mono) else it },
                            color = b.status?.let { statusColor(it) } ?: NsColors.OnSurface, modifier = Modifier.weight(1f))
                    }
                    is Block.Check -> CheckRow(b.item)
                    is Block.Line -> Text(b.text, style = MaterialTheme.typography.bodySmall.copy(fontFamily = Mono), color = toneColor(b.tone))
                    is Block.Note -> Text(b.text, style = MaterialTheme.typography.bodySmall, color = NsColors.Muted)
                    is Block.Error -> Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(Icons.Rounded.Error, null, tint = NsColors.Red, modifier = Modifier.size(16.dp)); Spacer(Modifier.width(6.dp))
                        Text(b.text, color = NsColors.Red, style = MaterialTheme.typography.bodySmall)
                    }
                    is Block.Chart -> BarChart(b)
                }
            }
        }
    }
}

@Composable
fun CheckRow(item: CheckItem) {
    Row(Modifier.fillMaxWidth().padding(vertical = 3.dp), verticalAlignment = Alignment.Top) {
        val icon = when (item.status) {
            CheckStatus.GOOD -> Icons.Rounded.CheckCircle
            CheckStatus.INFO -> Icons.Rounded.Info
            CheckStatus.WARN -> Icons.Rounded.Warning
            CheckStatus.BAD -> Icons.Rounded.Error
        }
        Icon(icon, item.status.label, tint = statusColor(item.status), modifier = Modifier.size(18.dp).padding(top = 1.dp))
        Spacer(Modifier.width(8.dp))
        Column(Modifier.weight(1f)) {
            Row {
                Text(item.name, fontWeight = FontWeight.SemiBold, style = MaterialTheme.typography.bodySmall)
                item.value?.let { Text("  $it", style = MaterialTheme.typography.bodySmall.copy(fontFamily = Mono), color = NsColors.Muted, maxLines = 3) }
            }
            if (item.detail.isNotBlank()) Text(item.detail, style = MaterialTheme.typography.bodySmall, color = NsColors.Muted)
        }
    }
}

@Composable
fun BarChart(c: Block.Chart) {
    val max = (c.points.maxOfOrNull { it.second } ?: 1.0).coerceAtLeast(0.001)
    Column(Modifier.fillMaxWidth().padding(vertical = 6.dp)) {
        Text(c.title, style = MaterialTheme.typography.labelMedium, color = NsColors.Muted)
        Spacer(Modifier.height(4.dp))
        Canvas(Modifier.fillMaxWidth().height(90.dp)) {
            val n = c.points.size
            val gap = 4f
            val w = ((size.width - gap * (n - 1)) / n).coerceAtLeast(2f)
            c.points.forEachIndexed { i, (_, v) ->
                val h = (v / max * (size.height - 4)).toFloat().coerceAtLeast(2f)
                drawRoundRect(NsColors.Cyan.copy(alpha = 0.85f), topLeft = Offset(i * (w + gap), size.height - h), size = Size(w, h), cornerRadius = CornerRadius(3f, 3f))
            }
        }
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
            Text(c.points.first().first, style = MaterialTheme.typography.labelSmall, color = NsColors.Muted)
            Text("max ${"%.1f".format(max)} ${c.unit}", style = MaterialTheme.typography.labelSmall, color = NsColors.Muted)
            Text(c.points.last().first, style = MaterialTheme.typography.labelSmall, color = NsColors.Muted)
        }
    }
}
