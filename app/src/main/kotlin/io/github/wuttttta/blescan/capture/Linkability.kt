package io.github.wuttttta.blescan.capture

import kotlin.math.abs

/**
 * Which fingerprinting method re-identifies a device across an address change?
 *
 * Ground truth is the allowlist label: with an IRK, every address a device uses carries the same
 * label. Each method plays the attacker WITHOUT that label: whenever a new address B appears, the
 * candidates are all addresses that went quiet in the preceding [window] seconds (so a Bluetooth
 * toggle or a quick reboot is covered too). Each method picks the candidate it thinks B continues;
 * the label then says whether that pick was right.
 *
 * Methods (from the papers in the lab's reading list):
 *  - carryover: an AD field value (not flags / TX power) of >= 4 bytes appears identically before and
 *    after (Becker et al., PoPETs 2019)
 *  - shape:     same AD structure layout: field types, lengths, company IDs / service UUIDs
 *    (feature family used by Alghamdi et al., "Learning to Link", 2026)
 *  - handover:  B starts right when A stops, within 3 advertising intervals (Becker et al.)
 *  - interval:  same median advertising interval (±10 %)
 *  - rssi:      same mean RSSI (±3 dB) (Gagnon, Gambs & Cunche, SECRYPT 2023; weak with one receiver)
 */
object Linkability {

    data class Pkt(val us: Long, val addr: String, val device: String, val rssi: Int, val adv: String)

    enum class Outcome { CORRECT, WRONG, AMBIGUOUS, NONE }

    data class Verdict(val method: String, val outcome: Outcome, val detail: String)

    data class Transition(
        val atS: Double,
        val device: String,
        val newAddr: String,
        val trueOld: String?,        // same-device candidate, if any was in the window
        val candidates: Int,
        val verdicts: List<Verdict>,
    )

    data class Summary(val method: String, val correct: Int, val wrong: Int, val ambiguous: Int, val none: Int)

    data class Report(val transitions: List<Transition>, val summary: List<Summary>, val note: String?)

    val METHODS = listOf("carryover", "shape", "handover", "interval", "rssi")

    private class Stream(val addr: String, val device: String, val pk: List<Pkt>) {
        val first = pk.first().us
        val last = pk.last().us
        val meanRssi = pk.map { it.rssi }.average()
        val interval: Double? = pk.zipWithNext { a, b -> (b.us - a.us) / 1e6 }
            .filter { it > 0.0 }.sorted().let { if (it.size < 3) null else it[it.size / 2] }
        val shape: String = pk.groupingBy { Linkability.shapeOf(it.adv) }.eachCount().maxByOrNull { it.value }!!.key
        fun tokens(fromEnd: Boolean): Set<String> =
            (if (fromEnd) pk.takeLast(10) else pk.take(10)).flatMap { Linkability.tokensOf(it.adv) }.toSet()
    }

    /** AD layout without values: "t01:1 tff:13/0075 t03:2/fe9f" */
    fun shapeOf(advHex: String): String = ad(advHex).joinToString(" ") { (t, v) ->
        val id = when (t) {
            0xff, 0x16 -> if (v.length >= 4) "/" + v.substring(2, 4) + v.substring(0, 2) else ""
            0x02, 0x03 -> "/" + v.chunked(4).joinToString("+") { if (it.length == 4) it.substring(2, 4) + it.substring(0, 2) else it }
            else -> ""
        }
        "t%02x:%d%s".format(t, v.length / 2, id)
    }

    /** Field values long enough to be identifying: type + value hex, flags and TX power excluded. */
    fun tokensOf(advHex: String): List<String> =
        ad(advHex).filter { (t, v) -> t != 0x01 && t != 0x0a && v.length >= 8 }.map { (t, v) -> "%02x:%s".format(t, v) }

    private fun ad(hex: String): List<Pair<Int, String>> {
        val out = mutableListOf<Pair<Int, String>>()
        var i = 0
        while (i + 2 <= hex.length) {
            val len = hex.substring(i, i + 2).toIntOrNull(16) ?: break
            if (len == 0 || i + 2 + 2 * len > hex.length) break
            out += hex.substring(i + 2, i + 4).toInt(16) to hex.substring(i + 4, i + 2 + 2 * len)
            i += 2 + 2 * len
        }
        return out
    }

    fun analyze(packets: List<Pkt>, windowS: Double = 120.0, warmupS: Double = 5.0): Report {
        if (packets.isEmpty()) return Report(emptyList(), METHODS.map { Summary(it, 0, 0, 0, 0) }, null)
        val start = packets.minOf { it.us }
        val streams = packets.groupBy { it.addr }.map { (a, pk) ->
            val s = pk.sortedBy { it.us }
            Stream(a, s.first().device, s)
        }
        val transitions = mutableListOf<Transition>()
        for (b in streams.sortedBy { it.first }) {
            if ((b.first - start) / 1e6 < warmupS) continue   // present from the start: not a change
            // Candidates: addresses that stopped within the window before B appeared (2 s slack for
            // scan jitter), and did not keep going alongside B.
            val cands = streams.filter { a ->
                a !== b && a.last <= b.first + 2_000_000 && (b.first - a.last) / 1e6 <= windowS
            }
            if (cands.isEmpty()) continue
            val verdicts = METHODS.map { m -> judge(m, b, cands) }
            transitions += Transition(
                (b.first - start) / 1e6, b.device, b.addr,
                cands.filter { it.device == b.device }.maxByOrNull { it.last }?.addr, cands.size, verdicts,
            )
        }
        val summary = METHODS.map { m ->
            val v = transitions.map { t -> t.verdicts.first { it.method == m }.outcome }
            Summary(m, v.count { it == Outcome.CORRECT }, v.count { it == Outcome.WRONG },
                v.count { it == Outcome.AMBIGUOUS }, v.count { it == Outcome.NONE })
        }
        val labels = streams.map { it.device }.toSet()
        val note = when {
            transitions.isEmpty() -> "No address changes in this capture yet (rotation is ~15 min; toggle Bluetooth or reboot to force one)."
            labels.size < 2 -> "Only one of our devices in this capture, so no method can link to a wrong device: " +
                "'correct' here measures whether the link survives, not whether it is unique."
            else -> null
        }
        return Report(transitions, summary, note)
    }

    /** Score every candidate; link to the single best one that passes the method's threshold. */
    private fun judge(method: String, b: Stream, cands: List<Stream>): Verdict {
        val bTokens by lazy { b.tokens(fromEnd = false) }
        val scored: List<Pair<Stream, Double>> = cands.mapNotNull { a ->
            val s: Double? = when (method) {
                "carryover" -> {
                    val shared = a.tokens(fromEnd = true) intersect bTokens
                    if (shared.isEmpty()) null else shared.maxOf { it.length / 2 - 1 }.toDouble()
                }
                "shape" -> if (a.shape == b.shape) 1.0 else null
                "handover" -> {
                    val gap = (b.first - a.last) / 1e6
                    val iv = a.interval ?: b.interval
                    if (iv != null && gap >= -iv && gap <= 3 * iv + 0.5) -abs(gap) else null
                }
                "interval" -> {
                    val ia = a.interval
                    val ib = b.interval
                    if (ia != null && ib != null && abs(ia - ib) <= 0.10 * maxOf(ia, ib)) -abs(ia - ib) else null
                }
                "rssi" -> abs(a.meanRssi - b.meanRssi).let { if (it <= 3.0) -it else null }
                else -> null
            }
            s?.let { a to it }
        }
        if (scored.isEmpty()) return Verdict(method, Outcome.NONE, "no candidate passes")
        val best = scored.maxOf { it.second }
        val top = scored.filter { it.second >= best - 1e-9 }
        if (top.size > 1) {
            val devs = top.map { it.first.device }.toSet()
            return Verdict(method, Outcome.AMBIGUOUS, "${top.size} candidates tie" +
                if (devs.size == 1) " (all the same device)" else "")
        }
        val pick = top.single().first
        val ok = pick.device == b.device
        val detail = when (method) {
            "carryover" -> "${best.toInt()}-byte field identical"
            "shape" -> "layout ${b.shape}"
            "handover" -> "gap %.2fs".format(-best)
            "interval" -> "Δ %.3fs".format(-best)
            "rssi" -> "Δ %.1f dB".format(-best)
            else -> ""
        } + (if (ok) "" else " → picked ${pick.device} (${pick.addr})")
        return Verdict(method, if (ok) Outcome.CORRECT else Outcome.WRONG, detail)
    }
}
