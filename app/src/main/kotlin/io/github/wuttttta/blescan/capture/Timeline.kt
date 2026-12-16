package io.github.wuttttta.blescan.capture

import kotlin.math.ceil
import kotlin.math.max

/**
 * On-phone version of bletrack's host/timeline.py: per device, when it was on air, under
 * which address, the silences, and what happened to the payload when the address changed
 * (the M2 question: does anything survive the rotation?).
 */
data class Bucket(val index: Int, val count: Int, val meanRssi: Double, val mainAddr: String?)

data class TimelineEvent(val atS: Double, val text: String)

data class DeviceTimeline(
    val label: String,
    val packets: Int,
    val addrs: List<String>,          // in order of first appearance
    val meanRssi: Double,
    val buckets: List<Bucket>,
    val events: List<TimelineEvent>,
)

data class TimelineResult(
    val meta: Map<String, String>,
    val footer: String?,
    val durationS: Double,
    val bucketS: Int,
    val devices: List<DeviceTimeline>,
    val malformed: Int,
    val link: Linkability.Report,
)

object Timeline {
    private class P(val us: Long, val addr: String, val rssi: Int, val adv: String)

    fun parse(lines: Sequence<String>, gapS: Double = 10.0, targetBuckets: Int = 60): TimelineResult {
        val meta = LinkedHashMap<String, String>()
        var footer: String? = null
        var malformed = 0
        val per = LinkedHashMap<String, MutableList<P>>()
        for (raw in lines) {
            val line = raw.trim()
            if (line.isEmpty()) continue
            if (line.startsWith("#")) {
                val body = line.removePrefix("#").trim()
                if (body.startsWith("end ")) footer = body.removePrefix("end ")
                else if (body.startsWith("blescan ")) {
                    body.split(' ').forEach { t ->
                        val i = t.indexOf('=')
                        if (i > 0) meta[t.substring(0, i)] = t.substring(i + 1)
                    }
                }
                continue
            }
            val f = line.split(',')
            val us = f.getOrNull(0)?.toLongOrNull()
            val rssi = f.getOrNull(6)?.toIntOrNull()
            if (f.size != 10 || us == null || rssi == null) { malformed++; continue }
            per.getOrPut(f[8]) { mutableListOf() }.add(P(us, f[3], rssi, f[7]))
        }

        val all = per.values.flatten()
        val start = all.minOfOrNull { it.us } ?: 0L
        val end = all.maxOfOrNull { it.us } ?: 0L
        val durationS = (end - start) / 1e6
        val bucketS = max(5, ceil(durationS / targetBuckets).toInt())
        val nBuckets = (durationS / bucketS).toInt() + 1
        fun rel(us: Long) = (us - start) / 1e6

        val labels = (meta["devices"]?.split('+')?.filter { it.isNotBlank() } ?: emptyList()) + per.keys
        val devices = labels.distinct().map { label ->
            val pk = (per[label] ?: mutableListOf()).sortedBy { it.us }
            val events = mutableListOf<TimelineEvent>()
            if (pk.isEmpty()) {
                events += TimelineEvent(0.0, "never heard in this capture")
            } else {
                if (rel(pk.first().us) > gapS) events += TimelineEvent(0.0, "silent for the first %.0fs".format(rel(pk.first().us)))
                // A device may run several advertising sets under different addresses at once,
                // so report each address the first time it appears, not every alternation.
                val seen = hashSetOf(pk.first().addr)
                for (i in 1 until pk.size) {
                    val a = pk[i - 1]
                    val b = pk[i]
                    val gap = (b.us - a.us) / 1e6
                    if (gap > gapS) events += TimelineEvent(rel(a.us), "silent %.0fs (+%.0fs → +%.0fs)".format(gap, rel(a.us), rel(b.us)))
                    if (seen.add(b.addr)) {
                        events += TimelineEvent(rel(b.us), "new address ${b.addr} (after ${a.addr}): ${compare(a.adv, b.adv)}")
                    }
                }
                val tail = (end - pk.last().us) / 1e6
                if (tail > gapS) events += TimelineEvent(rel(pk.last().us), "silent for the last %.0fs".format(tail))
            }
            val buckets = (0 until nBuckets).map { bi ->
                val inB = pk.filter { ((it.us - start) / 1e6 / bucketS).toInt() == bi }
                Bucket(
                    bi, inB.size,
                    if (inB.isEmpty()) 0.0 else inB.map { it.rssi }.average(),
                    inB.groupingBy { it.addr }.eachCount().maxByOrNull { it.value }?.key,
                )
            }
            DeviceTimeline(
                label, pk.size, pk.map { it.addr }.distinct(),
                if (pk.isEmpty()) 0.0 else pk.map { it.rssi }.average(), buckets, events,
            )
        }
        val link = Linkability.analyze(per.flatMap { (label, l) ->
            l.map { Linkability.Pkt(it.us, it.addr, label, it.rssi, it.adv) }
        })
        return TimelineResult(meta, footer, durationS, bucketS, devices, malformed, link)
    }

    /** What the payload did across an address change: the carry-over signal of Becker et al. */
    fun compare(beforeHex: String, afterHex: String): String {
        if (beforeHex == afterHex) return "payload identical (links old → new address)"
        val n = minOf(beforeHex.length, afterHex.length) / 2
        var same = 0
        for (i in 0 until n) if (beforeHex.regionMatches(2 * i, afterHex, 2 * i, 2)) same++
        val total = max(beforeHex.length, afterHex.length) / 2
        return "payload changed ($same/$total bytes unchanged at the same offset)"
    }
}
