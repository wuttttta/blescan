package io.github.wuttttta.blescan.ble

import org.json.JSONArray
import org.json.JSONObject

/**
 * OUR devices. Mirrors bletrack's devices.yaml: a device matches by an exact address
 * (macs) or, for rotating Resolvable Private Addresses, by its IRK.
 *
 * Everything the scanner sees goes through [Allowlist.match]; only matches are ever
 * written to a file. Neighbours' addresses stay in memory and are only counted.
 */
data class DeviceEntry(
    val label: String,
    val macs: List<String> = emptyList(),
    val irk: String? = null,       // 32 hex chars
    val irkOrder: String = "auto", // auto | msb | lsb (BlueZ "info" files are lsb-first)
    val notes: String = "",
) {
    fun problems(): List<String> {
        val p = mutableListOf<String>()
        if (label.isBlank()) p += "label is empty"
        if (label.any { it == '/' || it == '=' || it == ',' || it.isWhitespace() })
            p += "label must not contain spaces, '/', '=' or ','"
        macs.forEach { if (Addr.norm(it) == null) p += "not an address: $it" }
        if (!irk.isNullOrBlank()) {
            val h = irk.filter { it.isLetterOrDigit() }
            if (h.length != 32 || h.any { it.lowercaseChar() !in "0123456789abcdef" })
                p += "IRK must be 32 hex characters"
        }
        if (irkOrder !in listOf("auto", "msb", "lsb")) p += "IRK order must be auto, msb or lsb"
        if (macs.isEmpty() && irk.isNullOrBlank()) p += "needs an address or an IRK to ever match"
        return p
    }

    fun toJson(): JSONObject = JSONObject()
        .put("label", label)
        .put("macs", JSONArray(macs))
        .put("irk", irk ?: JSONObject.NULL)
        .put("irk_order", irkOrder)
        .put("notes", notes)

    companion object {
        fun fromJson(o: JSONObject): DeviceEntry {
            val macs = o.optJSONArray("macs")
            return DeviceEntry(
                label = o.getString("label"),
                macs = if (macs == null) emptyList() else (0 until macs.length()).map { macs.getString(it) },
                irk = if (o.isNull("irk")) null else o.optString("irk").ifBlank { null },
                irkOrder = o.optString("irk_order", "auto"),
                notes = o.optString("notes", ""),
            )
        }
    }
}

data class Match(val label: String, val how: String) // how: mac | irk-msb | irk-lsb

class Allowlist(val devices: List<DeviceEntry>) {
    private val byMac = HashMap<String, String>()
    private val irks = ArrayList<Triple<String, String, ByteArray>>() // label, order, key msb-first
    private val cache = HashMap<String, Match?>()                    // memory only, never saved

    init {
        for (d in devices) {
            for (m in d.macs) Addr.norm(m)?.let { byMac[it] = d.label }
            val h = d.irk?.filter { it.isLetterOrDigit() }?.lowercase()
            if (h != null && h.length == 32) {
                val k = hexToBytes(h)
                if (d.irkOrder == "auto" || d.irkOrder == "msb") irks += Triple(d.label, "msb", k)
                if (d.irkOrder == "auto" || d.irkOrder == "lsb") irks += Triple(d.label, "lsb", k.reversedArray())
            }
        }
    }

    val labels: List<String> get() = devices.map { it.label }

    /** addrType: Addr.TYPE_*; with TYPE_UNKNOWN (Android < 15) RPA resolution is still tried. */
    @Synchronized
    fun match(addr: String, addrType: Int): Match? {
        byMac[addr]?.let { return Match(it, "mac") }
        if (addrType == Addr.TYPE_PUBLIC || irks.isEmpty() || !Rpa.isRpaShape(addr)) return null
        if (cache.containsKey(addr)) return cache[addr]
        var result: Match? = null
        for ((label, order, key) in irks) {
            if (Rpa.matches(addr, key)) { result = Match(label, "irk-$order"); break }
        }
        if (cache.size > 100_000) cache.clear()
        cache[addr] = result
        return result
    }

    fun toJson(): String = JSONObject()
        .put("devices", JSONArray(devices.map { it.toJson() }))
        .toString(2)

    companion object {
        fun fromJson(s: String): Allowlist {
            val arr = JSONObject(s).optJSONArray("devices") ?: JSONArray()
            return Allowlist((0 until arr.length()).map { DeviceEntry.fromJson(arr.getJSONObject(it)) })
        }
    }
}
