package io.github.wuttttta.blescan

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Card
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.produceState
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.github.wuttttta.blescan.capture.DeviceTimeline
import io.github.wuttttta.blescan.capture.Linkability
import io.github.wuttttta.blescan.capture.Timeline
import io.github.wuttttta.blescan.capture.TimelineResult
import java.io.File
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

// One colour per address, so a rotation shows as a colour change along the strip.
private val ADDR_COLORS = listOf(
    Color(0xFF2E7D32), Color(0xFF1565C0), Color(0xFF6A1B9A), Color(0xFFEF6C00),
    Color(0xFF00838F), Color(0xFFAD1457), Color(0xFF558B2F), Color(0xFF4E342E),
)
private val SILENT = Color(0x22888888)

@Composable
fun TimelineView(file: File, onBack: () -> Unit) {
    val result by produceState<Result<TimelineResult>?>(null, file) {
        value = withContext(Dispatchers.IO) {
            runCatching { file.bufferedReader().useLines { Timeline.parse(it) } }
        }
    }

    Column(Modifier.fillMaxSize().padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Row {
            TextButton(onClick = onBack) { Text("← Back") }
        }
        Text(file.name, fontFamily = FontFamily.Monospace, fontSize = 12.sp)
        val r = result
        when {
            r == null -> Text("Reading…")
            r.isFailure -> Text("Couldn't read this capture: ${r.exceptionOrNull()?.message}")
            else -> TimelineBody(r.getOrThrow())
        }
    }
}

@Composable
private fun TimelineBody(t: TimelineResult) {
    LazyColumn(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        item {
            val m = t.meta
            Text(
                "%.0f s captured · %s · Android %s · %s scan".format(
                    t.durationS, m["model"] ?: "?", m["sdk"] ?: "?", m["scan_type"] ?: "?"
                ) + (t.footer?.let { "\n$it" } ?: "") +
                    (if (t.malformed > 0) "\n${t.malformed} unreadable lines" else "") +
                    "\nEach strip = whole capture, one cell per ${t.bucketS} s; colour = address, grey = silent.",
                fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        item { LinkCard(t.link) }
        items(t.devices, key = { it.label }) { d -> DeviceCard(d, t) }
    }
}

@Composable
private fun LinkCard(r: Linkability.Report) {
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text("Fingerprinting: who links a new address to the right device?", fontWeight = FontWeight.Bold)
            Text("Each method guesses, without the allowlist, which address that went quiet a new address " +
                "continues; the allowlist (IRK) then says if it was right.", fontSize = 11.sp)
            Text("%-10s %4s %4s %4s %4s".format("method", "ok", "bad", "tie", "none"),
                fontFamily = FontFamily.Monospace, fontSize = 12.sp, fontWeight = FontWeight.Bold)
            r.summary.forEach { m ->
                Text("%-10s %4d %4d %4d %4d".format(m.method, m.correct, m.wrong, m.ambiguous, m.none),
                    fontFamily = FontFamily.Monospace, fontSize = 12.sp)
            }
            r.note?.let { Text(it, fontSize = 11.sp, color = Color(0xFFB26A00)) }
            r.transitions.takeLast(30).forEach { tr ->
                Text("+%.0fs %s → %s (%d candidate%s)".format(tr.atS, tr.device, tr.newAddr, tr.candidates,
                    if (tr.candidates == 1) "" else "s"), fontSize = 12.sp, fontWeight = FontWeight.Bold)
                if (tr.trueOld == null) Text("   none of the candidates is ${tr.device}: a link would be wrong", fontSize = 11.sp)
                tr.verdicts.forEach { v ->
                    val mark = when (v.outcome) {
                        Linkability.Outcome.CORRECT -> "✓"
                        Linkability.Outcome.WRONG -> "✗"
                        Linkability.Outcome.AMBIGUOUS -> "≈"
                        Linkability.Outcome.NONE -> "·"
                    }
                    Text("   $mark ${v.method}: ${v.detail}", fontFamily = FontFamily.Monospace, fontSize = 11.sp)
                }
            }
        }
    }
}

@Composable
private fun DeviceCard(d: DeviceTimeline, t: TimelineResult) {
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text(d.label, fontWeight = FontWeight.Bold)
            Text(
                if (d.packets == 0) "no packets"
                else "%d packets · %d address%s · mean %.1f dBm".format(
                    d.packets, d.addrs.size, if (d.addrs.size == 1) "" else "es", d.meanRssi
                ),
                fontSize = 12.sp,
            )
            val maxCount = (d.buckets.maxOfOrNull { it.count } ?: 1).coerceAtLeast(1)
            Canvas(Modifier.fillMaxWidth().height(28.dp)) {
                val n = d.buckets.size.coerceAtLeast(1)
                val w = size.width / n
                d.buckets.forEach { b ->
                    val color = if (b.count == 0 || b.mainAddr == null) SILENT
                    else ADDR_COLORS[d.addrs.indexOf(b.mainAddr).coerceAtLeast(0) % ADDR_COLORS.size]
                        .copy(alpha = 0.35f + 0.65f * b.count / maxCount)
                    drawRect(color, topLeft = Offset(b.index * w, 0f), size = Size(w * 0.92f, size.height))
                }
            }
            Row(horizontalArrangement = Arrangement.SpaceBetween, modifier = Modifier.fillMaxWidth()) {
                Text("0 s", fontSize = 10.sp)
                Text("%.0f s".format(t.durationS), fontSize = 10.sp)
            }
            d.addrs.forEachIndexed { i, a ->
                Text("■ $a", fontFamily = FontFamily.Monospace, fontSize = 12.sp,
                    color = ADDR_COLORS[i % ADDR_COLORS.size])
            }
            d.events.forEach { e ->
                Text("+%.0fs  %s".format(e.atS, e.text), fontSize = 12.sp)
            }
        }
    }
}
