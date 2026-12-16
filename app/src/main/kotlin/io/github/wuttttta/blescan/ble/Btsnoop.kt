package io.github.wuttttta.blescan.ble

import java.io.ByteArrayInputStream
import java.io.InputStream
import java.util.zip.ZipInputStream

/**
 * Finds identity keys (IRKs) in an Android "Bluetooth HCI snoop log" (btsnoop format), or in a
 * bug report zip that contains one.
 *
 * When two of our devices pair, each sends the other its IRK in an SMP "Identity Information"
 * PDU. Over the air that is encrypted, but the snoop log records the host <-> controller
 * traffic, where it is plain. We look for:
 *   SMP code 0x08 Identity Information:         16-byte IRK (least significant byte first)
 *   SMP code 0x09 Identity Address Information: addr type + 6-byte address (lsb first)
 * on L2CAP CID 0x0006 (LE SMP) or 0x0007 (BR/EDR SMP, cross-transport key derivation).
 */
object Btsnoop {

    data class Key(
        val received: Boolean,      // true = sent to this device by the other one (the peer's IRK)
        val irkLsbHex: String,      // as on the wire: store with irk_order = lsb
        val identityAddr: String?,  // aa:bb:.. msb first, if the address PDU followed
        val identityType: Int?,     // 0 public, 1 static random
    )

    private val MAGIC = "btsnoop\u0000".toByteArray(Charsets.ISO_8859_1)

    /** Accepts a btsnoop file or a zip (bug report); returns unique keys found. */
    fun find(input: InputStream, maxBytes: Int = 512 * 1024 * 1024): List<Key> {
        val head = input.readNBytesCompat(MAGIC.size)
        val rest = input
        return when {
            head.contentEquals(MAGIC) -> parse(head + rest.readNBytesCompat(maxBytes))
            head.size >= 2 && head[0] == 'P'.code.toByte() && head[1] == 'K'.code.toByte() ->
                fromZip(java.io.SequenceInputStream(ByteArrayInputStream(head), rest), maxBytes)
            else -> emptyList()
        }.distinct()
    }

    private fun fromZip(input: InputStream, maxBytes: Int): List<Key> {
        val out = mutableListOf<Key>()
        ZipInputStream(input).use { z ->
            while (true) {
                val e = z.nextEntry ?: break
                val n = e.name.lowercase()
                if (e.isDirectory) continue
                when {
                    n.contains("btsnoop") -> {
                        val b = z.readNBytesCompat(maxBytes)
                        if (b.size >= MAGIC.size && b.copyOfRange(0, MAGIC.size).contentEquals(MAGIC)) out += parse(b)
                    }
                    n.endsWith(".zip") -> out += fromZip(ByteArrayInputStream(z.readNBytesCompat(maxBytes)), maxBytes)
                }
            }
        }
        return out
    }

    fun parse(b: ByteArray): List<Key> {
        if (b.size < 16 || !b.copyOfRange(0, 8).contentEquals(MAGIC)) return emptyList()
        val datalink = be32(b, 12)
        val out = mutableListOf<Key>()
        // last IRK per direction, waiting for its identity address PDU
        val pending = HashMap<Boolean, String>()
        var i = 16
        while (i + 24 <= b.size) {
            val incl = be32(b, i + 4)
            val flags = be32(b, i + 8)
            val p = i + 24
            if (incl < 0 || p + incl > b.size) break
            val received = (flags and 1) == 1
            val acl: Int? = when (datalink) {
                1002 -> if (incl > 0 && b[p].toInt() == 0x02) p + 1 else null      // H4: type byte first
                1001 -> if ((flags and 2) == 0) p else null                         // HCI: flags say data
                else -> null
            }
            if (acl != null) smp(b, acl, p + incl)?.let { (code, payload) ->
                when {
                    code == 0x08 && payload.size >= 16 -> {
                        val irk = payload.copyOfRange(0, 16).toHex()
                        pending[received] = irk
                        out += Key(received, irk, null, null)
                    }
                    code == 0x09 && payload.size >= 7 -> {
                        val irk = pending.remove(received)
                        if (irk != null) {
                            val addr = payload.copyOfRange(1, 7).reversedArray().toHex().chunked(2).joinToString(":")
                            out.removeAll { it.irkLsbHex == irk && it.received == received && it.identityAddr == null }
                            out += Key(received, irk, addr, payload[0].toInt() and 0xff)
                        }
                    }
                }
            }
            i = p + incl
        }
        return out
    }

    /** ACL packet at [s] (no type byte) -> SMP (code, payload) if it is one. */
    private fun smp(b: ByteArray, s: Int, end: Int): Pair<Int, ByteArray>? {
        if (s + 8 > end) return null
        val pb = (b[s + 1].toInt() shr 4) and 0x3
        if (pb == 0x1) return null                                  // continuation fragment
        val cid = le16(b, s + 6)
        if (cid != 0x0006 && cid != 0x0007) return null
        val l2len = le16(b, s + 4)
        val start = s + 8
        if (l2len < 1 || start + l2len > end) return null
        return (b[start].toInt() and 0xff) to b.copyOfRange(start + 1, start + l2len)
    }

    private fun be32(b: ByteArray, o: Int) =
        ((b[o].toInt() and 0xff) shl 24) or ((b[o + 1].toInt() and 0xff) shl 16) or
            ((b[o + 2].toInt() and 0xff) shl 8) or (b[o + 3].toInt() and 0xff)

    private fun le16(b: ByteArray, o: Int) = (b[o].toInt() and 0xff) or ((b[o + 1].toInt() and 0xff) shl 8)

    private fun InputStream.readNBytesCompat(max: Int): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        val buf = ByteArray(64 * 1024)
        while (out.size() < max) {
            val n = read(buf, 0, minOf(buf.size, max - out.size()))
            if (n <= 0) break
            out.write(buf, 0, n)
        }
        return out.toByteArray()
    }
}
