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

    /** What a scan saw, so a "no key" result can say why. */
    data class Scan(
        val keys: List<Key>,
        val source: Source,
        val snoopEntries: List<String>, // btsnoop entries seen (names, or "(raw file)")
        val records: Int,               // btsnoop records parsed
        val smpPackets: Int,            // SMP PDUs of any kind
        val identityPdus: Int,          // SMP Identity Information PDUs (code 0x08)
        val rawSnoop: ByteArray?,       // the most relevant snoop bytes, for exporting a small file
    ) {
        val diagnosis: String
            get() = when {
                keys.isNotEmpty() -> "Found ${keys.size} identity key(s)."
                source == Source.NOT_RECOGNISED -> "This file is neither a btsnoop log nor a zip with one."
                snoopEntries.isEmpty() -> "The zip has no Bluetooth snoop log. Samsung bug reports sometimes omit it; " +
                    "try sharing the snoop log file directly, or a different export."
                smpPackets == 0 -> "Snoop log read ($records packets), but no pairing (SMP) traffic in it. " +
                    "The log probably doesn't cover the pairing: enable the snoop log, turn Bluetooth off/on, then pair."
                identityPdus == 0 -> "Pairing traffic is there ($smpPackets SMP packets) but no identity key was sent. " +
                    "That happens when the devices were already paired: unpair BOTH sides, then pair again."
                else -> "Identity key present but couldn't be read; please share the snoop log so it can be checked."
            }
    }

    enum class Source { RAW, ZIP, NOT_RECOGNISED }

    private val MAGIC = "btsnoop\u0000".toByteArray(Charsets.ISO_8859_1)

    /** Back-compat: just the keys. */
    fun find(input: InputStream, maxBytes: Int = 512 * 1024 * 1024): List<Key> = scan(input, maxBytes).keys

    fun scan(input: InputStream, maxBytes: Int = 512 * 1024 * 1024): Scan {
        val head = input.readNBytesCompat(MAGIC.size)
        return when {
            head.contentEquals(MAGIC) -> {
                val b = head + input.readNBytesCompat(maxBytes)
                parse(b).let { r ->
                    Scan(r.keys.distinct(), Source.RAW, listOf("(raw file)"), r.records, r.smp, r.identity, b)
                }
            }
            head.size >= 2 && head[0] == 'P'.code.toByte() && head[1] == 'K'.code.toByte() ->
                fromZip(java.io.SequenceInputStream(ByteArrayInputStream(head), input), maxBytes)
            else -> Scan(emptyList(), Source.NOT_RECOGNISED, emptyList(), 0, 0, 0, null)
        }
    }

    private fun fromZip(input: InputStream, maxBytes: Int): Scan {
        val keys = mutableListOf<Key>()
        val entries = mutableListOf<String>()
        var records = 0
        var smp = 0
        var identity = 0
        var best: ByteArray? = null
        var bestScore = -1
        ZipInputStream(input).use { z ->
            while (true) {
                val e = z.nextEntry ?: break
                if (e.isDirectory) continue
                val n = e.name.lowercase()
                when {
                    n.contains("btsnoop") -> {
                        val b = z.readNBytesCompat(maxBytes)
                        if (b.size >= MAGIC.size && b.copyOfRange(0, MAGIC.size).contentEquals(MAGIC)) {
                            entries += e.name
                            val r = parse(b)
                            keys += r.keys
                            records += r.records; smp += r.smp; identity += r.identity
                            val score = r.identity * 1_000_000 + r.smp * 1000 + r.records
                            if (score > bestScore) { bestScore = score; best = b }
                        }
                    }
                    n.endsWith(".zip") -> {
                        val inner = fromZip(ByteArrayInputStream(z.readNBytesCompat(maxBytes)), maxBytes)
                        keys += inner.keys; entries += inner.snoopEntries
                        records += inner.records; smp += inner.smpPackets; identity += inner.identityPdus
                        val score = inner.identityPdus * 1_000_000 + inner.smpPackets * 1000 + inner.records
                        if (inner.rawSnoop != null && score > bestScore) { bestScore = score; best = inner.rawSnoop }
                    }
                }
            }
        }
        return Scan(keys.distinct(), Source.ZIP, entries, records, smp, identity, best)
    }

    private data class Parsed(val keys: List<Key>, val records: Int, val smp: Int, val identity: Int)

    private fun parse(b: ByteArray): Parsed {
        if (b.size < 16 || !b.copyOfRange(0, 8).contentEquals(MAGIC)) return Parsed(emptyList(), 0, 0, 0)
        val datalink = be32(b, 12)
        val out = mutableListOf<Key>()
        var records = 0
        var smpCount = 0
        var identityCount = 0
        val pending = HashMap<Boolean, String>()   // last IRK per direction, awaiting its address PDU
        var i = 16
        while (i + 24 <= b.size) {
            val incl = be32(b, i + 4)
            val flags = be32(b, i + 8)
            val p = i + 24
            if (incl < 0 || p + incl > b.size) break
            records++
            val received = (flags and 1) == 1
            val acl: Int? = when (datalink) {
                1002 -> if (incl > 0 && b[p].toInt() == 0x02) p + 1 else null      // H4: type byte first
                1001 -> if ((flags and 2) == 0) p else null                         // HCI: flags say data
                else -> null
            }
            if (acl != null) smp(b, acl, p + incl)?.let { (code, payload) ->
                smpCount++
                when {
                    code == 0x08 && payload.size >= 16 -> {
                        identityCount++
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
        return Parsed(out, records, smpCount, identityCount)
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
