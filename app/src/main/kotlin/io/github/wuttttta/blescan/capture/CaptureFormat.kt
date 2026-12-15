package io.github.wuttttta.blescan.capture

import io.github.wuttttta.blescan.ble.toHex

/**
 * Capture file format, read by bletrack's host/readers.py (AndroidCsvReader):
 *
 *   host_ts_us,ts_us,channel,adv_addr,addr_type,pdu_type,rssi,adv_data_hex,device,match
 *
 * host_ts_us  wall clock (UTC epoch us) of the packet, derived from the scan timestamp
 * ts_us       elapsedRealtime of the packet (monotonic, from the controller report)
 * channel     -1: Android does not say which of 37/38/39
 * addr_type   0 public, 1 random, -1 unknown (Android < 15 does not expose it)
 * pdu_type    0 legacy connectable (ADV_IND), 3 legacy non-connectable (ADV_NONCONN_IND or
 *             ADV_SCAN_IND, Android can't tell), 7 extended advertising (ADV_EXT_IND)
 * device      allowlist label; match: mac | irk-msb | irk-lsb
 *
 * Only allowlisted packets are ever written. Lines starting with '#' are metadata.
 */
object CaptureFormat {
    const val VERSION = 1
    const val FIELDS = "host_ts_us,ts_us,channel,adv_addr,addr_type,pdu_type,rssi,adv_data_hex,device,match"

    const val PDU_ADV_IND = 0
    const val PDU_NONCONN = 3
    const val PDU_EXT = 7

    fun pduType(legacy: Boolean, connectable: Boolean): Int = when {
        !legacy -> PDU_EXT
        connectable -> PDU_ADV_IND
        else -> PDU_NONCONN
    }

    fun header(meta: Map<String, String>): String =
        "# blescan v$VERSION fields=$FIELDS " +
            meta.entries.joinToString(" ") { (k, v) -> "$k=${v.replace(Regex("\\s+"), "_")}" }

    fun line(
        hostTsUs: Long, tsUs: Long, addr: String, addrType: Int, pduType: Int, rssi: Int,
        advData: ByteArray, device: String, match: String,
    ): String = "$hostTsUs,$tsUs,-1,$addr,$addrType,$pduType,$rssi,${advData.toHex()},$device,$match"
}
