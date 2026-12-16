package io.github.wuttttta.blescan

import android.Manifest
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Switch
import androidx.compose.material3.Tab
import androidx.compose.material3.TabRow
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat
import androidx.core.content.FileProvider
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import io.github.wuttttta.blescan.ble.Addr
import io.github.wuttttta.blescan.ble.Allowlist
import io.github.wuttttta.blescan.ble.Btsnoop
import io.github.wuttttta.blescan.ble.DeviceEntry
import io.github.wuttttta.blescan.capture.AllowlistStore
import io.github.wuttttta.blescan.capture.Captures
import io.github.wuttttta.blescan.capture.NearStat
import io.github.wuttttta.blescan.capture.PassiveScan
import io.github.wuttttta.blescan.capture.ScanService
import io.github.wuttttta.blescan.capture.ScanState
import java.io.File
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            MaterialTheme(colorScheme = if (isSystemInDarkTheme()) darkColorScheme() else lightColorScheme()) {
                val state by ScanService.state.collectAsStateWithLifecycle()
                // Android pauses unfiltered BLE scans while the screen is off: keep it on.
                LaunchedEffect(state.running) {
                    if (state.running) window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
                    else window.clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
                }
                App(state)
            }
        }
    }
}

private fun neededPermissions(): Array<String> = buildList {
    if (Build.VERSION.SDK_INT >= 31) {
        add(Manifest.permission.BLUETOOTH_SCAN)
        add(Manifest.permission.BLUETOOTH_CONNECT)
    }
    add(Manifest.permission.ACCESS_FINE_LOCATION)
    if (Build.VERSION.SDK_INT >= 33) add(Manifest.permission.POST_NOTIFICATIONS)
}.toTypedArray()

private fun missingPermissions(ctx: Context) =
    neededPermissions().filter { ContextCompat.checkSelfPermission(ctx, it) != PackageManager.PERMISSION_GRANTED }

@Composable
private fun App(state: ScanState) {
    var tab by remember { mutableIntStateOf(0) }
    Scaffold { pad ->
        Column(Modifier.padding(pad).fillMaxSize()) {
            TabRow(selectedTabIndex = tab) {
                listOf("Capture", "Devices", "Files").forEachIndexed { i, t ->
                    Tab(selected = tab == i, onClick = { tab = i }, text = { Text(t) })
                }
            }
            when (tab) {
                0 -> CaptureTab(state)
                1 -> DevicesTab(state.running)
                else -> FilesTab(state)
            }
        }
    }
}

// ---------------------------------------------------------------- Capture

@Composable
private fun CaptureTab(state: ScanState) {
    val ctx = LocalContext.current
    var missing by remember { mutableStateOf(missingPermissions(ctx)) }
    val launcher = rememberLauncherForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) {
        missing = missingPermissions(ctx)
    }
    var addTarget by remember { mutableStateOf<NearStat?>(null) }
    var near by remember { mutableIntStateOf(ScanService.NEAR_RSSI) }
    val passive = remember { PassiveScan.supported() }
    val prefs = remember { ctx.getSharedPreferences("settings", Context.MODE_PRIVATE) }
    var active by remember { mutableStateOf(prefs.getBoolean("active_scan", false)) }
    val canScan = (passive || active) && missing.isEmpty()

    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(12.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)) {

        InfoCard(
            when {
                active -> "Active scan ON: the normal Android scan. Also reads scan responses (more data, often " +
                    "louder), but sends a scan request to every device in range, not only ours."
                passive -> "Passive scanning (SDK ${Build.VERSION.SDK_INT}): this app sends no scan requests."
                else -> "No passive scanning on this Android (SDK ${Build.VERSION.SDK_INT}; needs Android 16 QPR2 / " +
                    "API 36.1). Turn on Active scan below to scan the normal Android way."
            },
            warn = active || !passive,
        )
        if (!state.running) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Switch(checked = active, onCheckedChange = {
                    active = it
                    prefs.edit().putBoolean("active_scan", it).apply()
                })
                Spacer(Modifier.width(8.dp))
                Text("Active scan (sends scan requests; off = passive)", fontSize = 13.sp)
            }
        }

        if (missing.isNotEmpty()) {
            InfoCard("Needs permissions: Bluetooth (nearby devices), location (Android only returns every " +
                "advertisement with it), notifications (capture status). Location services must also be on.", warn = true)
            Button(onClick = { launcher.launch(neededPermissions()) }) { Text("Grant permissions") }
        }

        state.error?.let { InfoCard(it, warn = true) }

        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            if (state.running) {
                Button(onClick = { ScanService.stop(ctx) }) { Text(if (state.enroll) "Stop enrolling" else "Stop capture") }
            } else {
                Button(enabled = canScan, onClick = { ScanService.start(ctx, enroll = false, active = active) }) {
                    Text("Start capture")
                }
                OutlinedButton(enabled = canScan, onClick = { ScanService.start(ctx, enroll = true, nearRssi = near, active = active) }) {
                    Text("Enroll a device")
                }
            }
        }
        if (!state.running) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text("Enroll range", fontSize = 13.sp)
                listOf(-40 to "touching", -50 to "≈10 cm", -60 to "≈30 cm").forEach { (v, l) ->
                    RadioButton(selected = near == v, onClick = { near = v })
                    Text("$v ($l)", fontSize = 12.sp)
                }
            }
        }

        if (state.running || state.packets > 0) {
            val secs = ((System.currentTimeMillis() - state.startedMs) / 1000).coerceAtLeast(0)
            Text(
                (if (state.running) "${secs}s  " else "stopped  ") +
                    if (state.enroll) "heard ${state.packets} packets from devices around (scanner works); " +
                        "showing only those at ≥ ${state.nearRssi} dBm"
                    else "packets ${state.packets} · ours ${state.kept} · others dropped ${state.dropped}",
                fontFamily = FontFamily.Monospace, fontSize = 13.sp,
            )
            state.file?.let { Text("file: $it", fontSize = 12.sp) }
            if (state.running && secs >= 10) {
                when {
                    state.packets == 0L -> InfoCard("Hearing nothing at all. Is Location on? (Android returns no " +
                        "Bluetooth scan results without it.) Is Bluetooth on?", warn = true)
                    !state.enroll && state.kept == 0L -> InfoCard("Hearing other devices, but none of yours. Either " +
                        "yours isn't advertising right now (Android only advertises for some features: open its " +
                        "Bluetooth settings or Quick Share to make it), or its address rotated and no longer " +
                        "matches (re-enroll, or use its IRK).", warn = true)
                }
            }
        }

        if (state.running && state.enroll) {
            Text("Hold the other device right against this one. Only devices at ≥ ${state.nearRssi} dBm " +
                "are shown; nothing here is saved.", fontSize = 13.sp)
            if (state.near.isEmpty()) {
                Text("(nothing that close yet)", fontSize = 13.sp)
                Text(state.loudestOther?.let {
                    "Loudest device heard right now: $it dBm. If yours is touching and still below ${state.nearRssi}, " +
                        "stop and pick a wider range; if this barely changes when you bring yours close, it isn't advertising " +
                        "(open its Bluetooth settings to make it)."
                } ?: "No device heard in the last 3 s.", fontSize = 12.sp)
            }
            state.near.forEach { n ->
                Card(Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(10.dp)) {
                        Text("${n.addr}  ${n.kind}", fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold)
                        Text("${n.packets} pkts · max ${n.maxRssi} dBm · ${n.adv}", fontSize = 12.sp)
                        if (n.kind.startsWith("rpa"))
                            Text("Rotating private address: it stops matching after the next rotation (~15 min). " +
                                "For a lasting match, enroll by IRK.", fontSize = 12.sp, color = Color(0xFFB26A00))
                        TextButton(onClick = { addTarget = n }) { Text("Add to allowlist…") }
                    }
                }
            }
        }

        if (!state.enroll && state.devices.isNotEmpty() || (state.running && !state.enroll)) {
            val labels = remember(state.running, state.startedMs) { AllowlistStore.load(ctx).labels }
            (labels + state.devices.keys).distinct().forEach { label ->
                val d = state.devices[label]
                val now = System.currentTimeMillis()
                val on = d != null && now - d.lastSeenMs < 5000
                Card(Modifier.fillMaxWidth(), colors = CardDefaults.cardColors(
                    containerColor = if (on) Color(0x3328A745) else MaterialTheme.colorScheme.surfaceVariant)) {
                    Column(Modifier.padding(10.dp)) {
                        Text(
                            label + when {
                                d == null -> "  — never seen"
                                on -> "  ON"
                                else -> "  — silent ${(now - d.lastSeenMs) / 1000}s"
                            },
                            fontWeight = FontWeight.Bold,
                        )
                        if (d != null) {
                            Text("${d.packets} pkts · last ${d.lastRssi} dBm · ${d.lastAdv}", fontSize = 12.sp)
                            Text(d.addrs.joinToString("  "), fontFamily = FontFamily.Monospace, fontSize = 12.sp)
                        }
                    }
                }
            }
        }

        Text("This lab only records our own devices: anything not in the allowlist is dropped in memory " +
            "and only counted. Keep the screen on during a capture (Android pauses scans when it's off).",
            fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }

    addTarget?.let { n -> AddNearDialog(n) { addTarget = null } }
}

@Composable
private fun AddNearDialog(n: NearStat, onDone: () -> Unit) {
    val ctx = LocalContext.current
    var label by remember { mutableStateOf("") }
    val existing = remember { AllowlistStore.load(ctx) }
    AlertDialog(
        onDismissRequest = onDone,
        title = { Text("Add ${n.addr}") },
        text = {
            Column {
                Text("Label (an existing one adds this address to it):", fontSize = 13.sp)
                OutlinedTextField(label, { label = it.trim() }, singleLine = true,
                    keyboardOptions = KeyboardOptions(capitalization = KeyboardCapitalization.None))
                if (existing.labels.isNotEmpty()) {
                    Row { existing.labels.forEach { l -> TextButton(onClick = { label = l }) { Text(l) } } }
                }
            }
        },
        confirmButton = {
            TextButton(enabled = label.isNotBlank(), onClick = {
                val devs = existing.devices.toMutableList()
                val i = devs.indexOfFirst { it.label == label }
                if (i >= 0) devs[i] = devs[i].copy(macs = (devs[i].macs + n.addr).distinct())
                else devs += DeviceEntry(label = label, macs = listOf(n.addr))
                AllowlistStore.save(ctx, Allowlist(devs))
                onDone()
            }) { Text("Add") }
        },
        dismissButton = { TextButton(onClick = onDone) { Text("Cancel") } },
    )
}

@Composable
private fun InfoCard(text: String, warn: Boolean) {
    Card(Modifier.fillMaxWidth(), colors = CardDefaults.cardColors(
        containerColor = if (warn) Color(0x33FFA000) else MaterialTheme.colorScheme.surfaceVariant)) {
        Text(text, Modifier.padding(10.dp), fontSize = 13.sp)
    }
}

// ---------------------------------------------------------------- Devices

@Composable
private fun DevicesTab(running: Boolean) {
    val ctx = LocalContext.current
    var allow by remember { mutableStateOf(AllowlistStore.load(ctx)) }
    var editing by remember { mutableStateOf<Pair<Int, DeviceEntry>?>(null) }   // index -1 = new
    var msg by remember { mutableStateOf<String?>(null) }

    fun save(a: Allowlist) { AllowlistStore.save(ctx, a); allow = a }

    var keys by remember { mutableStateOf<List<Btsnoop.Key>?>(null) }
    var snoopExport by remember { mutableStateOf<ByteArray?>(null) }   // snoop bytes to offer for sharing
    val scope = rememberCoroutineScope()
    val pickLog = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        msg = "Reading the log… (a bug report can take a few seconds)"
        scope.launch {
            val res = withContext(Dispatchers.IO) {
                runCatching { ctx.contentResolver.openInputStream(uri)!!.use { Btsnoop.scan(it.buffered()) } }
            }
            res.onSuccess { scan ->
                msg = scan.diagnosis
                keys = scan.keys.ifEmpty { null }
                // If we couldn't get a key but did find a snoop log, offer to share just that
                // (small) file, since the whole bug report is too big to attach.
                snoopExport = if (scan.keys.isEmpty()) scan.rawSnoop else null
            }.onFailure { msg = "Couldn't read that file: ${it.message}" }
        }
    }

    Column(Modifier.fillMaxSize().padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text("Our devices. Only these are ever written to a capture.", fontSize = 13.sp)
        if (running) Text("Changes apply from the next capture.", fontSize = 12.sp, color = Color(0xFFB26A00))
        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            Button(onClick = { editing = -1 to DeviceEntry(label = "") }) { Text("Add") }
            OutlinedButton(onClick = {
                val cm = ctx.getSystemService(ClipboardManager::class.java)
                cm.setPrimaryClip(ClipData.newPlainText("blescan allowlist", allow.toJson()))
                msg = "Allowlist copied. Paste it on the other device with \"Paste\"."
            }) { Text("Copy") }
            OutlinedButton(onClick = {
                val cm = ctx.getSystemService(ClipboardManager::class.java)
                val text = cm.primaryClip?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.coerceToText(ctx)?.toString()
                msg = try {
                    val a = Allowlist.fromJson(text ?: "")
                    val bad = a.devices.flatMap { d -> d.problems().map { "${d.label}: $it" } }
                    if (bad.isNotEmpty()) "Not pasted: ${bad.joinToString("; ")}"
                    else { save(a); "Pasted ${a.devices.size} devices." }
                } catch (e: Exception) {
                    "The clipboard doesn't hold an allowlist (copy one with \"Copy\")."
                }
            }) { Text("Paste") }
        }
        OutlinedButton(onClick = { pickLog.launch(arrayOf("*/*")) }) { Text("IRK from Bluetooth log…") }
        snoopExport?.let { bytes ->
            OutlinedButton(onClick = {
                val f = File(Captures.dir(ctx), "btsnoop-export.log")
                f.writeBytes(bytes)
                share(ctx, f)
            }) { Text("Share snoop log (%.1f KB)".format(bytes.size / 1024.0)) }
        }
        msg?.let { Text(it, fontSize = 12.sp) }
        LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            items(allow.devices.size) { i ->
                val d = allow.devices[i]
                Card(Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(10.dp)) {
                        Text(d.label, fontWeight = FontWeight.Bold)
                        if (d.macs.isNotEmpty()) Text(d.macs.joinToString("  "), fontFamily = FontFamily.Monospace, fontSize = 12.sp)
                        if (!d.irk.isNullOrBlank()) Text("IRK ${d.irk.take(4)}… (${d.irkOrder})", fontSize = 12.sp)
                        if (d.notes.isNotBlank()) Text(d.notes, fontSize = 12.sp)
                        d.problems().forEach { Text("⚠ $it", fontSize = 12.sp, color = Color(0xFFB26A00)) }
                        Row {
                            TextButton(onClick = { editing = i to d }) { Text("Edit") }
                            TextButton(onClick = { save(Allowlist(allow.devices.filterIndexed { j, _ -> j != i })) }) { Text("Delete") }
                        }
                    }
                }
            }
        }
    }

    keys?.let { ks ->
        KeysDialog(ks, allow, onDismiss = { keys = null }) { label, key ->
            val list = allow.devices.toMutableList()
            val i = list.indexOfFirst { it.label == label }
            val addr = key.identityAddr?.takeIf { key.identityType == 0 }   // a public identity address is stable too
            if (i >= 0) list[i] = list[i].copy(irk = key.irkLsbHex, irkOrder = "lsb",
                macs = (list[i].macs + listOfNotNull(addr)).distinct())
            else list += DeviceEntry(label = label, irk = key.irkLsbHex, irkOrder = "lsb", macs = listOfNotNull(addr))
            save(Allowlist(list))
            msg = "IRK saved for $label: it now matches every address $label uses."
            keys = null
        }
    }

    editing?.let { (i, d) ->
        EditDeviceDialog(d, others = allow.devices.filterIndexed { j, _ -> j != i }.map { it.label },
            onDismiss = { editing = null }) { nd ->
            val list = allow.devices.toMutableList()
            if (i >= 0) list[i] = nd else list += nd
            save(Allowlist(list))
            editing = null
        }
    }
}

@Composable
private fun KeysDialog(keys: List<Btsnoop.Key>, allow: Allowlist, onDismiss: () -> Unit,
                       onUse: (String, Btsnoop.Key) -> Unit) {
    var chosen by remember { mutableStateOf<Btsnoop.Key?>(null) }
    var label by remember { mutableStateOf("") }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Identity keys found") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text("\"From the other device\" is the one to use on this device. \"This device's own\" is " +
                    "for the other device's allowlist.", fontSize = 12.sp)
                keys.forEach { k ->
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        RadioButton(selected = chosen == k, onClick = { chosen = k })
                        Column {
                            Text(if (k.received) "From the other device" else "This device's own",
                                fontWeight = FontWeight.Bold, fontSize = 13.sp)
                            Text("IRK ${k.irkLsbHex.take(8)}…" + (k.identityAddr?.let { "  id $it" } ?: ""),
                                fontFamily = FontFamily.Monospace, fontSize = 12.sp)
                        }
                    }
                }
                OutlinedTextField(label, { label = it.trim() }, label = { Text("Device label") }, singleLine = true)
                if (allow.labels.isNotEmpty()) Row { allow.labels.forEach { l -> TextButton(onClick = { label = l }) { Text(l) } } }
            }
        },
        confirmButton = {
            TextButton(enabled = chosen != null && label.isNotBlank() &&
                label.none { it == '/' || it == '=' || it == ',' || it.isWhitespace() },
                onClick = { onUse(label, chosen!!) }) { Text("Save") }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } },
    )
}

@Composable
private fun EditDeviceDialog(d: DeviceEntry, others: List<String>, onDismiss: () -> Unit, onSave: (DeviceEntry) -> Unit) {
    var label by remember { mutableStateOf(d.label) }
    var macs by remember { mutableStateOf(d.macs.joinToString("\n")) }
    var irk by remember { mutableStateOf(d.irk ?: "") }
    var order by remember { mutableStateOf(d.irkOrder) }
    var notes by remember { mutableStateOf(d.notes) }

    val entry = DeviceEntry(
        label = label.trim(),
        macs = macs.split(Regex("[\\s,;]+")).filter { it.isNotBlank() }.map { Addr.norm(it) ?: it },
        irk = irk.filter { it.isLetterOrDigit() }.lowercase().ifBlank { null },
        irkOrder = order,
        notes = notes.trim(),
    )
    val problems = entry.problems() + if (entry.label in others) listOf("label already used") else emptyList()

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(if (d.label.isEmpty()) "Add device" else "Edit ${d.label}") },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                OutlinedTextField(label, { label = it }, label = { Text("Label (e.g. phone)") }, singleLine = true)
                OutlinedTextField(macs, { macs = it }, label = { Text("Addresses, one per line") }, minLines = 2)
                OutlinedTextField(irk, { irk = it }, label = { Text("IRK (32 hex, optional)") }, singleLine = true)
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("IRK order", fontSize = 13.sp)
                    Spacer(Modifier.width(4.dp))
                    listOf("auto", "msb", "lsb").forEach { o ->
                        RadioButton(selected = order == o, onClick = { order = o })
                        Text(o, fontSize = 13.sp)
                    }
                }
                OutlinedTextField(notes, { notes = it }, label = { Text("Notes") })
                problems.forEach { Text("⚠ $it", fontSize = 12.sp, color = Color(0xFFB26A00)) }
            }
        },
        confirmButton = { TextButton(enabled = problems.isEmpty(), onClick = { onSave(entry) }) { Text("Save") } },
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } },
    )
}

// ---------------------------------------------------------------- Files

@Composable
private fun FilesTab(state: ScanState) {
    val ctx = LocalContext.current
    var files by remember { mutableStateOf(Captures.list(ctx)) }
    var confirmDelete by remember { mutableStateOf<File?>(null) }
    var viewing by remember { mutableStateOf<File?>(null) }
    LaunchedEffect(state.running, state.file) { files = Captures.list(ctx) }

    val open = viewing
    if (open != null) {
        TimelineView(open) { viewing = null }
        return
    }

    Column(Modifier.fillMaxSize().padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text("Captures hold only allowlisted packets. View shows the timeline here; Share sends the " +
            "file elsewhere (e.g. the Pi: host/ingest.py --android-csv <file>).", fontSize = 13.sp)
        if (files.isEmpty()) Text("No captures yet.", fontSize = 13.sp)
        LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            items(files, key = { it.name }) { f ->
                Card(Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(10.dp)) {
                        Text(f.name, fontFamily = FontFamily.Monospace, fontSize = 12.sp)
                        Text("%.1f KB".format(f.length() / 1024.0) +
                            if (state.running && state.file == f.name) " · recording" else "", fontSize = 12.sp)
                        Row {
                            TextButton(onClick = { viewing = f }) { Text("View") }
                            TextButton(onClick = { share(ctx, f) }) { Text("Share") }
                            TextButton(enabled = !(state.running && state.file == f.name),
                                onClick = { confirmDelete = f }) { Text("Delete") }
                        }
                    }
                }
            }
        }
    }

    confirmDelete?.let { f ->
        AlertDialog(
            onDismissRequest = { confirmDelete = null },
            title = { Text("Delete ${f.name}?") },
            confirmButton = { TextButton(onClick = { f.delete(); files = Captures.list(ctx); confirmDelete = null }) { Text("Delete") } },
            dismissButton = { TextButton(onClick = { confirmDelete = null }) { Text("Cancel") } },
        )
    }
}

private fun share(ctx: Context, f: File) {
    val uri = FileProvider.getUriForFile(ctx, "${ctx.packageName}.files", f)
    val send = Intent(Intent.ACTION_SEND)
        .setType("text/csv")
        .putExtra(Intent.EXTRA_STREAM, uri)
        .putExtra(Intent.EXTRA_SUBJECT, f.name)
        .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
    ctx.startActivity(Intent.createChooser(send, "Share capture"))
}
