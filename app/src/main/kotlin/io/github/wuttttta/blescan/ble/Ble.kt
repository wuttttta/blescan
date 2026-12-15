package io.github.wuttttta.blescan.ble

import javax.crypto.Cipher
import javax.crypto.spec.SecretKeySpec

/** Address helpers. Addresses are "aa:bb:cc:dd:ee:ff", most significant byte first. */
object Addr {
    const val TYPE_UNKNOWN = -1
    const val TYPE_PUBLIC = 0
    const val TYPE_RANDOM = 1

    private val HEX12 = Regex("^[0-9a-f]{12}$")

    /** Normalize "AA-BB-..", "aabb..", "AA:BB:.." to "aa:bb:..", or null if not 48 bits. */
    fun norm(s: String): String? {
        val h = s.lowercase().filter { it.isLetterOrDigit() }
        if (!HEX12.matches(h)) return null
        return h.chunked(2).joinToString(":")
    }

    fun bytes(addr: String): ByteArray = hexToBytes(addr.replace(":", ""))

    /** public | random_static | rpa | nrpa | random_reserved | unknown (+"?" when type unknown) */
    fun kind(addr: String, addrType: Int): String {
        if (addrType == TYPE_PUBLIC) return "public"
        val top = (addr.substring(0, 2).toInt(16) shr 6) and 3
        val k = when (top) {
            3 -> "random_static"
            1 -> "rpa"
            0 -> "nrpa"
            else -> "random_reserved"
        }
        // Without the address type (Android < 15) a public address can look like any of these.
        return if (addrType == TYPE_RANDOM) k else "$k?"
    }
}

fun hexToBytes(h: String): ByteArray {
    require(h.length % 2 == 0) { "odd hex length" }
    return ByteArray(h.length / 2) { i -> h.substring(2 * i, 2 * i + 2).toInt(16).toByte() }
}

fun ByteArray.toHex(): String {
    val digits = "0123456789abcdef"
    val sb = StringBuilder(size * 2)
    for (b in this) {
        val v = b.toInt() and 0xff
        sb.append(digits[v shr 4]).append(digits[v and 0xf])
    }
    return sb.toString()
}

/** Resolvable Private Address check (Core spec Vol 3 Part H 2.2.2). */
object Rpa {
    /** ah(k, r) = e(k, 0^104 || r) mod 2^24; key and prand most significant byte first. */
    fun ah(irkMsb: ByteArray, prand: ByteArray): ByteArray {
        require(irkMsb.size == 16 && prand.size == 3)
        val c = Cipher.getInstance("AES/ECB/NoPadding")
        c.init(Cipher.ENCRYPT_MODE, SecretKeySpec(irkMsb, "AES"))
        val out = c.doFinal(ByteArray(13) + prand)
        return out.copyOfRange(13, 16)
    }

    fun isRpaShape(addr: String): Boolean = ((addr.substring(0, 2).toInt(16) shr 6) and 3) == 1

    fun matches(addr: String, irkMsb: ByteArray): Boolean {
        if (!isRpaShape(addr)) return false
        val b = Addr.bytes(addr)
        return ah(irkMsb, b.copyOfRange(0, 3)).contentEquals(b.copyOfRange(3, 6))
    }
}

/** AdvData (AD structure) helpers. */
object AdvData {
    /**
     * Android hands back the scan record padded with zeros to the buffer size. Keep the
     * well-formed AD structures and drop the padding; if the data is malformed, keep it all.
     */
    fun trim(data: ByteArray): ByteArray {
        var i = 0
        while (i < data.size) {
            val len = data[i].toInt() and 0xff
            if (len == 0) return data.copyOfRange(0, i)
            if (i + 1 + len > data.size) return data
            i += 1 + len
        }
        return data
    }

    fun summarize(data: ByteArray): String {
        val parts = mutableListOf<String>()
        var i = 0
        while (i < data.size) {
            val len = data[i].toInt() and 0xff
            if (len == 0) break
            if (i + 1 + len > data.size) { parts += "MALFORMED"; break }
            val type = data[i + 1].toInt() and 0xff
            val v = data.copyOfRange(i + 2, i + 1 + len)
            parts += when {
                type == 0xff && v.size >= 2 ->
                    "mfr=0x%04x[%dB]".format(((v[1].toInt() and 0xff) shl 8) or (v[0].toInt() and 0xff), v.size - 2)
                type == 0x16 && v.size >= 2 ->
                    "svc=%04x[%dB]".format(((v[1].toInt() and 0xff) shl 8) or (v[0].toInt() and 0xff), v.size - 2)
                type == 0x08 || type == 0x09 -> "name=" + String(v, Charsets.UTF_8)
                type == 0x01 -> "flags"
                type == 0x03 || type == 0x02 -> "uuid16"
                else -> "0x%02x".format(type)
            }
            i += 1 + len
        }
        return if (parts.isEmpty()) "(empty)" else parts.joinToString(" ")
    }
}
