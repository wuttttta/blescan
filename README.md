# BLE Scan Lab (Android)

[<img src="https://raw.githubusercontent.com/ImranR98/Obtainium/main/assets/graphics/badge_obtainium.png" alt="Get it on Obtainium" height="60">](https://apps.obtainium.imranr.dev/redirect?r=obtainium://add/https://github.com/wuttttta/blescan)

Tap the badge on your phone to add the app to [Obtainium](https://obtainium.imranr.dev/); it then
updates itself from this repo's [releases](https://github.com/wuttttta/blescan/releases).

A capture tool for a BLE privacy lab: one of **our own** Android devices passively listens to the
Bluetooth Low Energy advertisements of our **other** device (e.g. a tablet listening to a phone),
to measure how trackable that device is (address rotation, payload carry-over, RSSI). It writes
captures in a CSV format that the lab's host pipeline (`host/ingest.py --android-csv`) reads.

## Our devices only

- The app records **only devices in its allowlist** (Devices tab). Every other advertisement is
  dropped in memory and only counted; it never reaches a file.
- Phones change their Bluetooth address about every 15 minutes (Resolvable Private Addresses).
  To keep recognising one, give its entry the device's **IRK** (identity resolving key); the app
  checks each address against it, the way a paired device does. An address alone stops
  matching at the next rotation.
- **Passive by default.** Normal Android scans are *active*: they send a scan request to every
  nearby advertiser, neighbours' devices included. By default this app scans passively
  (`ScanSettings.setScanType(SCAN_TYPE_PASSIVE)`, Android 16 QPR2 / API 36.1 and up), so it sends
  nothing. The **Active scan** switch (off by default) uses the normal Android scan instead: it
  also gets scan responses (often more data, e.g. the name), at the cost of those scan requests.
  Without passive support, scanning needs the switch on. The capture header records `scan_type`.
  It never connects to anything.
- Enrollment ("Enroll a device") shows only devices held right against the phone
  (≥ −40 dBm), on screen only, so you can add your own device's address.

## Use

1. Grant the permissions (Bluetooth, location: Android needs it to return every advertisement,
   and location services must be on; notifications: capture status).
2. **Devices**: add each target. Use *Copy* / *Paste* to move the allowlist between devices.
3. **Capture**: *Start capture*. Each allowlisted device shows **ON** while heard, or how long it
   has been silent. Keep the screen on: Android pauses unfiltered scans while it is off.
4. **Files → View**: the capture's timeline, on the device. One strip per device across the whole
   capture (colour = address, grey = silent), then the events: silences, each new address, and
   whether the payload stayed the same across the address change (if it did, the old and new
   addresses can be linked: the carry-over leak of Becker et al., PoPETs 2019).
   The **Fingerprinting** card on the same screen scores five re-identification methods on the
   capture: whenever a new address appears, each method guesses (without the allowlist) which
   address that went quiet it continues: payload **carryover** (a ≥4-byte field kept), payload
   **shape** (same field layout / company IDs), **handover** (starts as the other stops), same
   advertising **interval**, same **RSSI**. With the device's IRK in the allowlist, every address
   of that device carries its label, so each guess is checked: correct, wrong, tie, or no link.
5. **Files → Share** sends the file elsewhere, e.g. to the lab's host pipeline:
   `python host/ingest.py --android-csv blescan-….csv --devices allowlist.json`

## Capture format

```
# blescan v1 fields=host_ts_us,ts_us,channel,adv_addr,addr_type,pdu_type,rssi,adv_data_hex,device,match app=… model=… sdk=… scan_type=passive
1765000000000000,123456,-1,52:34:56:79:1f:58,1,0,-61,02011a…,phone,irk-msb
# end packets=… kept=… dropped_not_allowlisted=…
```

`channel` is always −1 (Android doesn't report it); `addr_type` is −1 before Android 15;
`pdu_type` is 0 legacy connectable, 3 legacy non-connectable, 7 extended.

## Build

GitHub Actions builds, tests (`testDebugUnitTest`) and publishes a signed APK on every push to
`main`. The signing key in `signing/` is a committed throwaway: it only lets each release install
over the previous one.
