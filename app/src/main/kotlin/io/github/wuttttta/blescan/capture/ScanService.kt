package io.github.wuttttta.blescan.capture

import android.annotation.SuppressLint
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothManager
import android.bluetooth.le.BluetoothLeScanner
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.SystemClock
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import io.github.wuttttta.blescan.MainActivity
import io.github.wuttttta.blescan.ble.Addr
import io.github.wuttttta.blescan.ble.AdvData
import io.github.wuttttta.blescan.ble.Allowlist
import java.io.BufferedWriter
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow

data class DeviceStat(
    val label: String,
    val packets: Long,
    val lastSeenMs: Long,       // System.currentTimeMillis()
    val lastRssi: Int,
    val addrs: List<String>,    // most recent last
    val lastAdv: String,
)

data class NearStat(val addr: String, val kind: String, val packets: Int, val maxRssi: Int, val adv: String)

data class ScanState(
    val running: Boolean = false,
    val enroll: Boolean = false,
    val startedMs: Long = 0,
    val packets: Long = 0,
    val kept: Long = 0,
    val dropped: Long = 0,
    val devices: Map<String, DeviceStat> = emptyMap(),
    val near: List<NearStat> = emptyList(),
    val file: String? = null,
    val error: String? = null,
    val nearRssi: Int = -40,
    val active: Boolean = false,
    val loudestOther: Int? = null,   // strongest non-allowlisted signal in the last 3 s (no address kept)
)

/**
 * Passive scanning (no SCAN_REQ is ever sent), via ScanSettings.Builder.setScanType, which exists
 * from Android 16 QPR2 (API 36.1). Looked up by reflection so the app builds against SDK 35 and
 * can report clearly when the OS doesn't have it.
 */
object PassiveScan {
    private val method by lazy {
        runCatching { ScanSettings.Builder::class.java.getMethod("setScanType", Int::class.javaPrimitiveType) }.getOrNull()
    }
    private val value by lazy {
        runCatching { ScanSettings::class.java.getField("SCAN_TYPE_PASSIVE").getInt(null) }.getOrNull()
    }

    fun supported(): Boolean = method != null && value != null

    fun apply(b: ScanSettings.Builder): Boolean {
        val m = method ?: return false
        val v = value ?: return false
        return runCatching { m.invoke(b, v) }.isSuccess
    }
}

/** BluetoothDevice.getAddressType() is public from Android 15; reflection keeps SDK 35 builds simple. */
object AddrTypeCompat {
    private val method by lazy { runCatching { BluetoothDevice::class.java.getMethod("getAddressType") }.getOrNull() }

    fun of(d: BluetoothDevice): Int {
        val v = runCatching { method?.invoke(d) as? Int }.getOrNull() ?: return Addr.TYPE_UNKNOWN
        return when (v) {
            0 -> Addr.TYPE_PUBLIC
            1 -> Addr.TYPE_RANDOM
            else -> Addr.TYPE_UNKNOWN
        }
    }
}

object Captures {
    fun dir(ctx: Context): File = File(ctx.filesDir, "captures").apply { mkdirs() }
    fun list(ctx: Context): List<File> =
        dir(ctx).listFiles { f -> f.isFile && f.name.endsWith(".csv") }?.sortedByDescending { it.name } ?: emptyList()
}

// Permissions are requested by MainActivity before a capture can start; missing ones surface as
// a SecurityException, which is caught and reported.
@SuppressLint("MissingPermission")
class ScanService : Service() {

    companion object {
        const val ACTION_START = "io.github.wuttttta.blescan.START"
        const val ACTION_STOP = "io.github.wuttttta.blescan.STOP"
        const val EXTRA_ENROLL = "enroll"
        const val EXTRA_NEAR = "near_rssi"
        const val EXTRA_ACTIVE = "active"
        /** Enrollment only shows devices this loud (dBm): held right next to this one. */
        const val NEAR_RSSI = -40
        private const val NOTIF_ID = 1
        private const val CHANNEL = "capture"

        private val _state = MutableStateFlow(ScanState())
        val state: StateFlow<ScanState> = _state

        fun start(ctx: Context, enroll: Boolean, nearRssi: Int = NEAR_RSSI, active: Boolean = false) {
            _state.value = _state.value.copy(error = null)
            ContextCompat.startForegroundService(
                ctx, Intent(ctx, ScanService::class.java).setAction(ACTION_START)
                    .putExtra(EXTRA_ENROLL, enroll)
                    // Never wider than -60 dBm: beyond that, other people's devices would show up.
                    .putExtra(EXTRA_NEAR, nearRssi.coerceIn(-60, -30))
                    .putExtra(EXTRA_ACTIVE, active)
            )
        }

        fun stop(ctx: Context) {
            ctx.startService(Intent(ctx, ScanService::class.java).setAction(ACTION_STOP))
        }
    }

    private class MutDev(val label: String) {
        var packets = 0L
        var lastSeenMs = 0L
        var lastRssi = 0
        val addrs = LinkedHashSet<String>()
        var lastAdv = ""
    }

    private class MutNear(val addr: String, val kind: String) {
        var packets = 0
        var maxRssi = -127
        var adv = ""
    }

    private val lock = Any()
    private val handler = Handler(Looper.getMainLooper())
    private var scanner: BluetoothLeScanner? = null
    private var writer: BufferedWriter? = null
    private var file: File? = null
    private var allow = Allowlist(emptyList())
    private var enroll = false
    private var running = false
    private var startedMs = 0L
    private var packets = 0L
    private var kept = 0L
    private var dropped = 0L
    private val devs = HashMap<String, MutDev>()
    private val near = HashMap<String, MutNear>()   // memory only, enrollment view
    private var lastNotifMs = 0L
    private var nearRssi = NEAR_RSSI
    private var activeMode = false
    private var loudestOther = -127
    private var loudestOtherMs = 0L

    private val tick = object : Runnable {
        override fun run() {
            synchronized(lock) { writer?.flush() }
            publish()
            val now = System.currentTimeMillis()
            if (now - lastNotifMs > 5000) { lastNotifMs = now; updateNotification() }
            if (running) handler.postDelayed(this, 500)
        }
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_START -> {
                // Must enter the foreground promptly, even if we are about to refuse.
                if (!enterForeground()) return START_NOT_STICKY
                if (!running) startCapture(
                    intent.getBooleanExtra(EXTRA_ENROLL, false),
                    intent.getIntExtra(EXTRA_NEAR, NEAR_RSSI).coerceIn(-60, -30),
                    intent.getBooleanExtra(EXTRA_ACTIVE, false),
                )
            }
            else -> {
                stopCapture()
                ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
                stopSelf()
            }
        }
        return START_NOT_STICKY
    }

    override fun onDestroy() {
        stopCapture()
        super.onDestroy()
    }

    private fun fail(msg: String) {
        stopCapture()
        _state.value = _state.value.copy(running = false, error = msg)
        ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun enterForeground(): Boolean {
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(NotificationChannel(CHANNEL, "Capture", NotificationManager.IMPORTANCE_LOW))
        return try {
            ServiceCompat.startForeground(
                this, NOTIF_ID, buildNotification("Starting…"),
                if (Build.VERSION.SDK_INT >= 29) ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE else 0
            )
            true
        } catch (e: Exception) {
            _state.value = _state.value.copy(running = false, error = "Could not start: ${e.message} (permissions granted?)")
            stopSelf()
            false
        }
    }

    private fun buildNotification(text: String): Notification {
        val pi = PendingIntent.getActivity(
            this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE
        )
        return Notification.Builder(this, CHANNEL)
            .setSmallIcon(android.R.drawable.stat_sys_data_bluetooth)
            .setContentTitle(if (enroll) "BLE Scan Lab: enrolling" else "BLE Scan Lab: capturing")
            .setContentText(text)
            .setContentIntent(pi)
            .setOngoing(true)
            .build()
    }

    private fun updateNotification() {
        if (!running) return
        val text = if (enroll) "${near.size} devices nearby (not saved)"
        else "$kept packets from our devices, $dropped others dropped"
        getSystemService(NotificationManager::class.java).notify(NOTIF_ID, buildNotification(text))
    }

    private fun startCapture(enrollMode: Boolean, nearDbm: Int, active: Boolean) {
        val adapter = getSystemService(BluetoothManager::class.java)?.adapter
        if (adapter == null || !adapter.isEnabled) return fail("Bluetooth is off.")

        val b = ScanSettings.Builder()
            .setScanMode(ScanSettings.SCAN_MODE_LOW_LATENCY)
            .setCallbackType(ScanSettings.CALLBACK_TYPE_ALL_MATCHES)
            .setReportDelay(0)
        val ext = adapter.isLeExtendedAdvertisingSupported
        if (ext) {
            b.setLegacy(false)
            b.setPhy(ScanSettings.PHY_LE_ALL_SUPPORTED)
        }
        // Default (the lab brief's rule): passive, no scan requests to anyone. Active scanning is the
        // normal Android scan; the user opts in with the "Active scan" switch. It sends a scan
        // request to every scannable device in range and adds their scan responses to the data.
        if (!active && !PassiveScan.apply(b)) {
            return fail(
                "This Android (SDK ${Build.VERSION.SDK_INT}) has no passive BLE scanning " +
                    "(needs Android 16 QPR2 / API 36.1). Turn on \"Active scan\" to scan the normal Android way."
            )
        }
        activeMode = active

        allow = AllowlistStore.load(this)
        if (!enrollMode && allow.devices.isEmpty()) {
            return fail("The allowlist is empty: add your devices in the Devices tab first.")
        }

        synchronized(lock) {
            enroll = enrollMode
            nearRssi = nearDbm
            loudestOther = -127; loudestOtherMs = 0L
            packets = 0; kept = 0; dropped = 0
            devs.clear(); near.clear()
            startedMs = System.currentTimeMillis()
            if (!enrollMode) {
                val iso = SimpleDateFormat("yyyyMMdd'T'HHmmss'Z'", Locale.US).apply { timeZone = TimeZone.getTimeZone("UTC") }
                val model = Build.MODEL.replace(Regex("[^A-Za-z0-9-]"), "")
                val f = File(Captures.dir(this), "blescan-${iso.format(Date(startedMs))}-$model.csv")
                file = f
                writer = f.bufferedWriter().also {
                    val version = runCatching { packageManager.getPackageInfo(packageName, 0).versionName }.getOrNull() ?: "?"
                    it.write(
                        CaptureFormat.header(
                            linkedMapOf(
                                "app" to version,
                                "model" to "${Build.MANUFACTURER} ${Build.MODEL}",
                                "sdk" to Build.VERSION.SDK_INT.toString(),
                                "scan_type" to if (active) "active" else "passive",
                                "extended" to ext.toString(),
                                "devices" to allow.labels.joinToString("+"),
                            )
                        )
                    )
                    it.newLine()
                }
            } else {
                file = null
            }
        }

        val s = adapter.bluetoothLeScanner ?: return fail("No BLE scanner available.")
        try {
            s.startScan(null, b.build(), callback)
        } catch (e: SecurityException) {
            return fail("Missing Bluetooth permission: ${e.message}")
        }
        scanner = s
        running = true
        handler.post(tick)
    }

    private fun stopCapture() {
        val wasRunning = running
        running = false
        handler.removeCallbacks(tick)
        try {
            scanner?.stopScan(callback)
        } catch (_: Exception) {
        }
        scanner = null
        synchronized(lock) {
            writer?.let {
                it.write("# end packets=$packets kept=$kept dropped_not_allowlisted=$dropped")
                it.newLine()
                it.close()
            }
            writer = null
            near.clear()  // enrollment results never outlive the session
        }
        if (wasRunning) publish()
    }

    private val callback = object : ScanCallback() {
        override fun onScanResult(callbackType: Int, result: ScanResult) = handle(result)
        override fun onBatchScanResults(results: MutableList<ScanResult>) = results.forEach { handle(it) }
        override fun onScanFailed(errorCode: Int) {
            handler.post { fail("The scan failed (Android error code $errorCode).") }
        }
    }

    private fun handle(r: ScanResult) {
        val addr = r.device.address.lowercase()
        val type = AddrTypeCompat.of(r.device)
        val tsUs = r.timestampNanos / 1000
        val hostUs = System.currentTimeMillis() * 1000 - (SystemClock.elapsedRealtimeNanos() - r.timestampNanos) / 1000
        val adv = AdvData.trim(r.scanRecord?.bytes ?: ByteArray(0))
        val pdu = CaptureFormat.pduType(r.isLegacy, r.isConnectable)
        synchronized(lock) {
            if (!running) return
            packets++
            val m = allow.match(addr, type)
            if (m == null) {
                // Not ours: counted, and (enrollment only) shown while held right next to us.
                dropped++
                val now = System.currentTimeMillis()
                if (r.rssi > loudestOther || now - loudestOtherMs > 3000) {
                    loudestOther = r.rssi
                    loudestOtherMs = now
                }
                if (enroll && r.rssi >= nearRssi) {
                    val n = near.getOrPut(addr) { MutNear(addr, Addr.kind(addr, type)) }
                    n.packets++
                    n.maxRssi = maxOf(n.maxRssi, r.rssi)
                    n.adv = AdvData.summarize(adv)
                }
                return
            }
            kept++
            writer?.let {
                it.write(CaptureFormat.line(hostUs, tsUs, addr, type, pdu, r.rssi, adv, m.label, m.how))
                it.newLine()
            }
            val d = devs.getOrPut(m.label) { MutDev(m.label) }
            d.packets++
            d.lastSeenMs = System.currentTimeMillis()
            d.lastRssi = r.rssi
            d.addrs.remove(addr)
            d.addrs.add(addr)
            d.lastAdv = AdvData.summarize(adv)
        }
    }

    private fun publish() {
        synchronized(lock) {
            _state.value = ScanState(
                running = running,
                enroll = enroll,
                startedMs = startedMs,
                packets = packets,
                kept = kept,
                dropped = dropped,
                devices = devs.mapValues { (_, d) ->
                    DeviceStat(d.label, d.packets, d.lastSeenMs, d.lastRssi, d.addrs.toList().takeLast(4), d.lastAdv)
                },
                near = near.values.sortedByDescending { it.maxRssi }.take(20)
                    .map { NearStat(it.addr, it.kind, it.packets, it.maxRssi, it.adv) },
                file = file?.name,
                error = _state.value.error,
                nearRssi = nearRssi,
                active = activeMode,
                loudestOther = if (System.currentTimeMillis() - loudestOtherMs <= 3000) loudestOther else null,
            )
        }
    }
}
