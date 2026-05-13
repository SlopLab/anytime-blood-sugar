# Clean-Room Specification: Yuwell Anytime 5 / CT5 Local BLE Collector

Version: 0.2  
Date: 2026-05-13  
Status: Draft / implementation specification  
Scope: local receiver/collector for a personally owned Yuwell Anytime 5 / CT5 continuous glucose sensor

---

## 1. Source Artifact

This specification is based on behavioral information extracted from static inspection of the following APK and from the supplied device/manual/package photographs. It intentionally does **not** contain copied vendor source code.

| Field | Value |
|---|---|
| Filename | `安耐糖_3.8.9.0_apkcombo.com.apk` |
| SHA-256 | `c4ebc388fd5259b9c25869b179d3482fa4a930ea43cfa875ba516872638e20b6` |
| Size | `126,949,551 bytes` (`121.07 MiB`) |
| Filetype | Android application package (`APK`); installer/archive |

---

## 2. Clean-Room Boundary

The implementation team may use this document as the protocol specification. The implementation team should not inspect, copy, translate, or reuse vendor source/decompiled code.

Permitted inputs for implementation:

- This `SPEC.md` document.
- Over-the-air BLE captures from the implementer's own sensor.
- Linux `btmon` captures from the implementer's own receiver.
- The physical sensor label, QR/manual code, and packaging of the implementer's own device.
- Independently created test vectors.

Excluded from implementation:

- Decompiled Java/Kotlin/smali code.
- Native library disassembly copied into the implementation.
- Vendor UI, assets, text, icons, or resources.
- Vendor cloud APIs unless separately documented or authorized.

This specification describes externally observable behavior, packet shapes, state transitions, and validation requirements only.

---

## 3. Objective

Implement a small local program that can communicate directly with a Yuwell Anytime 5 / CT5 glucose sensor over Bluetooth Low Energy without using the official phone app.

Primary deliverable:

```text
cgm_collector
```

Primary functions:

1. Discover the target BLE sensor.
2. Connect to the proprietary CT5 GATT service.
3. Subscribe to notifications.
4. Send only explicitly enabled control requests.
5. Log all raw frames.
6. Decode known CT5 glucose/status/history frames when enough session key material is available.
7. Mark values stale or invalid when the protocol state is uncertain.

Non-goals:

- No medical treatment automation.
- No insulin dosing advice.
- No vendor-cloud bypass.
- No brute-force key search.
- No unbind/calibration/configuration writes unless the operator explicitly enables an experimental mode.

---

## 4. Target Runtime Environment

Target host:

```text
Linux notebook or Linux single-board computer
```

Preferred Bluetooth setup:

```text
nRF52840 dongle A: passive BLE sniffer
nRF52840 dongle B: BLE HCI controller for Linux host
```

Implementation language:

```text
Ruby (>= 3.2)
```

Final collector dependency policy:

- Do not depend on external BLE client gems or libraries (no `ruby-dbus` BlueZ wrappers, no third-party GATT clients).
- Use Linux Bluetooth sockets and standard system interfaces — open `AF_BLUETOOTH` sockets with `BTPROTO_HCI` and `BTPROTO_L2CAP` via Ruby's stdlib `Socket`, packing the platform sockaddrs (`sockaddr_hci`, `sockaddr_l2`) directly with `String#pack`.
- Ruby standard library is acceptable (`socket`, `json`, `logger`, `minitest`, `optparse`, `fileutils`, etc.).
- BlueZ kernel/userspace support is acceptable as the platform Bluetooth stack.
- `btmon`, Wireshark, and Nordic sniffer tooling may be used during analysis and testing, but are not required by the final collector.

Suggested source layout:

```text
bin/
  cgm_collector
lib/
  cgm_collector.rb
  cgm_collector/
    hci_scan.rb
    l2cap_att.rb
    gatt.rb
    ct5_protocol.rb
    ct5_codec.rb
    store.rb
    log.rb
test/
  test_checksum.rb
  test_ct5_codec.rb
  test_ct5_protocol.rb
  test_glucose_parser.rb
  test_state_machine.rb
Rakefile
```

---

## 5. Device Identification

### 5.1 QR / printed sensor code

The sensor has a printed QR/manual code. For the photographed unit, the visible code was:

```text
B25362010815
```

Do not hard-code this value in a public implementation. Treat it as a private sensor identifier.

### 5.2 BLE advertising name rule

The expected BLE advertising name is derived as:

```text
"Anytime" + sensor_code.substring(2)
```

For example, if the sensor code is:

```text
B25362010815
```

then the expected BLE name is:

```text
Anytime5362010815
```

The scanner shall match devices using the following priority:

1. Exact expected name, if a sensor code was supplied.
2. Name prefix `Anytime`.
3. CT5 service UUID in advertisement data.
4. Operator-selected BLE address.

The scanner shall record:

```text
address
address type
advertised name
RSSI
service UUIDs
manufacturer data
service data
first_seen_time
last_seen_time
```

---

## 6. BLE GATT Profile

The CT5 / Anytime 5 target uses a proprietary 128-bit GATT service.

| Role | UUID |
|---|---|
| CT5 service | `00001000-1212-efde-1523-785feabcd123` |
| Notify/read characteristic | `00001001-1212-efde-1523-785feabcd123` |
| Write/control characteristic | `00001002-1212-efde-1523-785feabcd123` |

Required GATT behavior:

1. Establish BLE LE connection.
2. Open ATT bearer.
3. Exchange ATT MTU. Start with MTU 23 unless larger MTU is negotiated safely.
4. Discover primary services.
5. Discover characteristics under the CT5 service.
6. Discover descriptors under the notify characteristic.
7. Locate the Client Characteristic Configuration Descriptor (`0x2902`).
8. Enable notifications by writing `01 00` to the CCCD.
9. Write CT5 control frames only to the write/control characteristic.
10. Receive all sensor data via notifications or indications from the notify/read characteristic.

The implementation shall not assume fixed ATT handles. Handles must be discovered or loaded from a verified cache bound to the same sensor/service database.

---

## 7. ATT/GATT Implementation Requirements

The collector shall support at least these ATT operations:

| Operation | ATT opcode |
|---|---:|
| Error Response | `0x01` |
| Exchange MTU Request | `0x02` |
| Exchange MTU Response | `0x03` |
| Find Information Request | `0x04` |
| Find Information Response | `0x05` |
| Read By Type Request | `0x08` |
| Read By Type Response | `0x09` |
| Read Request | `0x0A` |
| Read Response | `0x0B` |
| Read By Group Type Request | `0x10` |
| Read By Group Type Response | `0x11` |
| Write Request | `0x12` |
| Write Response | `0x13` |
| Handle Value Notification | `0x1B` |
| Handle Value Indication | `0x1D` |
| Handle Value Confirmation | `0x1E` |

Notifications do not require an ATT acknowledgement. Indications require `Handle Value Confirmation`.

All ATT multi-byte numeric fields are little-endian.

---

## 8. CT5 Frame Model

### 8.1 Frame checksum

All known CT5 control frames end with a one-byte checksum.

Checksum rule:

```text
checksum = sum(frame bytes before checksum) & 0xff
```

Validation rule:

```text
frame[last] == (sum(frame[0 .. last-1]) & 0xff)
```

Reference vectors:

| Frame bytes before checksum | Checksum | Complete frame |
|---|---:|---|
| `05 55 aa` | `04` | `05 55 aa 04` |
| `04 55 aa` | `03` | `04 55 aa 03` |
| `35 55 aa` | `34` | `35 55 aa 34` |
| `3f 55 aa` | `3e` | `3f 55 aa 3e` |
| `37 00 00 01` | `38` | `37 00 00 01 38` |

### 8.2 Endianness

- ATT/GATT fields: little-endian.
- CT5 glucose/sample ID: little-endian two-byte integer.
- CT5 current-like diagnostic values inside decoded glucose frames: big-endian two-byte integers divided by 100, unless later captures disprove this.
- CT5 raw glucose field: packed high nibble + low byte, see Section 13.

---

## 9. CT5 Outbound Requests

All request frames below shall be written to the CT5 write/control characteristic.

### 9.1 Low-risk diagnostic/query requests

These may be implemented in normal analysis mode.

| Purpose | Frame |
|---|---|
| Check request | `05 55 aa 04` |
| Get/date request, CT5 | `04 55 aa 03` |
| Query SSN / sensor information | `3f 55 aa 3e` |
| Live-push ACK | `35 55 aa 34` |

Operational rules:

- Send `35 55 aa 34` only after receiving and classifying a live-push frame that expects acknowledgement.
- Do not send periodic ACKs blindly.
- Record every outbound frame and every following notification.

### 9.2 History pull request

Frame format:

```text
37 <start_lo> <start_hi> <count> <sum>
```

Fields:

| Field | Meaning |
|---|---|
| `0x37` | History pull command |
| `start_lo` | Low byte of start glucose/sample ID |
| `start_hi` | High byte of start glucose/sample ID |
| `count` | Number of requested records; if zero, send one instead |
| `sum` | `sum8` over the first four bytes |

Example:

```text
start_id = 0x0123
count    = 0x05
frame    = 37 23 01 05 60
```

because:

```text
0x37 + 0x23 + 0x01 + 0x05 = 0x60
```

### 9.3 Check-ID request

Frame format:

```text
31 <id0> <id1> <id2> <id3> <sum>
```

Fields:

| Field | Meaning |
|---|---|
| `0x31` | Check-ID command |
| `id0..id3` | Four-byte ID/random material |
| `sum` | `sum8` over first five bytes |

This request is part of the authentication/session flow. It shall be disabled by default until the ID/random source is known.

### 9.4 Cipher/K check request

Frame format:

```text
41 <id0> <id1> <id2> <id3> <sum>
```

Fields:

| Field | Meaning |
|---|---|
| `0x41` | Cipher/K-related check command |
| `id0..id3` | Four ASCII or binary bytes, depending on session flow |
| `sum` | `sum8` over first five bytes |

This request shall be disabled by default.

### 9.5 Dangerous or state-changing requests

The following commands shall not be available in normal mode:

| Purpose | Command byte | Reason |
|---|---:|---|
| Calibration / BGM input | `0x09` | May affect sensor algorithm/state |
| Unbind | `0x0a` | May detach sensor from receiver/session |
| Set ID | `0x30` | Authentication/session mutation |
| Set parameters/config | `0x38` | May change transmitter configuration |
| Reset | `0x11` | May disrupt sensor session |

If implemented for lab work, they must require all of the following:

```text
--experimental-state-changing-writes
--i-understand-this-can-break-the-session
explicit command name
explicit payload
```

The program must never send these by automatic retry or default startup logic.

---

## 10. CT5 Inbound Frame Dispatch

Incoming CT5 application frames are classified by the first byte.

| First byte | Meaning / handler category |
|---:|---|
| `0x01` | Version response |
| `0x02` | BSN / device-name check response |
| `0x03` | Date write/date response |
| `0x05` | Check response |
| `0x06` | Init response |
| `0x07` | Pushed live glucose data |
| `0x0a` | Unbind response |
| `0x0f` | Low-power response |
| `0x11` | Reset response |
| `0x30` | Set-ID response |
| `0x31` | Check-ID response |
| `0x35` | CT5 push/config ACK-related response |
| `0x36` | Fast-pull data |
| `0x37` | Pull/history data |
| `0x38` | Config/pull-related response |
| `0x3f` | SSN / sensor-information response |

Unknown first bytes shall be logged as raw frames and shall not be decoded into glucose values.

---

## 11. CT5 Session Material

A fully usable CT5 session appears to require the following logical material:

```text
id        non-empty identifier string or equivalent bytes
cipher    one-byte non-negative cipher value
randomA   non-null byte/int array
randomB   non-null byte/int array
```

Current status:

- The BLE transport and basic command frames are specified.
- The exact derivation of `id`, `cipher`, `randomA`, and `randomB` is not fully specified in this draft.
- These values may come from one or more of:
  - QR/manual code.
  - Sensor serial/SSN response.
  - Check-ID response.
  - Set-ID response.
  - Local random challenge material.
  - K/R parameter decoding.

Implementation rule:

```text
If cipher/session material is unavailable, the collector may still log raw frames, but it must not present decoded glucose values.
```

---

## 12. CT5 Payload Obfuscation Codec

Certain CT5 payload regions are obfuscated with a one-byte cipher and a reversible bit transform. This is application-layer obfuscation, not BLE link-layer encryption.

### 12.1 Payload region

For CT5 current glucose frames, the first three bytes and the final checksum byte are not transformed.

```text
frame[0]       command byte
frame[1..2]    glucose/sample ID
frame[3..n-2]  obfuscated payload region
frame[n-1]     checksum
```

The receiver shall transform only `frame[3..n-2]`, then rebuild the full logical frame and verify/recompute the checksum as appropriate.

### 12.2 Forward transform

Behavioral definition:

```text
input:  byte array data, one-byte cipher c
output: transformed byte array of same length

1. For each byte b in data:
     x = b XOR c
     append x as 8 bits, most-significant bit first, to bitstream S.

2. For i from 0 to len(S)-2:
     if S[i+1] == 1:
         S[i] = NOT S[i]

3. Repack S into bytes, most-significant bit first.
```

### 12.3 Reverse transform

Behavioral definition:

```text
input:  transformed byte array data, one-byte cipher c
output: original byte array of same length

1. Append each input byte as 8 bits, most-significant bit first, to bitstream S.

2. For i from len(S)-2 down to 0:
     if S[i+1] == 1:
         S[i] = NOT S[i]

3. Repack S into bytes, most-significant bit first.

4. XOR every output byte with c.
```

### 12.4 Direction assignment

Known behavior to implement initially:

- Incoming CT5 glucose/history payloads use the forward transform on the payload region with the current session cipher before field parsing.
- Some outbound configuration/session payloads use the reverse transform before transmission.

Because this part is the most sensitive to naming confusion, the implementation shall include unit tests from real captures. If decoded fields fail range checks, the collector shall try neither automatic alternative nor display a value; it shall log the frame as undecoded.

Required unit-test placeholders:

```text
codec_forward_known_vector
codec_reverse_known_vector
incoming_live_frame_known_vector
history_record_known_vector
```

These vectors must be filled with independently captured data.

---

## 13. Current Glucose Frame

### 13.1 Frame shape

The non-voltage CT5 current glucose path expects a 15-byte logical frame after deobfuscation.

```text
byte 0       command/category, often live/pull family
byte 1       glucose_id low byte
byte 2       glucose_id high byte
byte 3       Ib high byte
byte 4       Ib low byte
byte 5       Iw high byte
byte 6       Iw low byte
byte 7       temperature integer component base
byte 8       temperature fractional component
byte 9       trend/glucose packed high byte
byte 10      glucose low byte
byte 11      status/error code
byte 12      reserved/diagnostic, capture-dependent
byte 13      reserved/diagnostic, capture-dependent
byte 14      checksum
```

### 13.2 Field decoding

Glucose/sample ID:

```text
glucose_id = frame[1] | (frame[2] << 8)
```

Diagnostic currents:

```text
Ib = ((frame[3] << 8) | frame[4]) / 100.0
Iw = ((frame[5] << 8) | frame[6]) / 100.0
```

Temperature:

```text
temperature_c = frame[7] - 40 + (frame[8] / 100.0)
```

Trend code:

```text
trend_code = (frame[9] >> 4) & 0x0f
```

Raw glucose in mg/dL:

```text
glucose_mgdl = ((frame[9] & 0x0f) << 8) | frame[10]
```

Glucose in mmol/L:

```text
glucose_mmol_l = glucose_mgdl / 18.0
```

The displayed mmol/L value should be rounded to one decimal place only at display time. Store full numeric precision in logs.

Status/error:

```text
status_code = frame[11]
```

### 13.3 Trend codes

| Code | Meaning |
|---:|---|
| `0` | none / unavailable |
| `1` | rising fast |
| `2` | rising slowly |
| `3` | steady |
| `4` | dropping slowly |
| `5` | dropping fast |
| `6` | dropping fast / low |
| `7` | none / unavailable |

Unknown trend codes shall be displayed as `unknown` and logged numerically.

### 13.4 Status/error codes

| Code | Meaning |
|---:|---|
| `0` | no error |
| `1` | data error |
| `2` | algorithm data error |
| `4` | initialization complete |
| `5` | sensor/session complete/end |
| `11` | flooding/water-related error |
| `12` | touch/contact error |
| `13` | breakage |
| `14` | take-off / sensor detached |
| `15` | sensitivity attenuation |
| `16` | noise |
| `102` | current too large |
| `103` | current too small |
| `105` | recovery |

Unknown status codes shall be logged and treated as non-normal unless validated later.

### 13.5 Sanity checks

A decoded glucose value is valid only if all checks pass:

```text
checksum_ok == true
session_cipher_available == true
frame_length == expected length for frame type
status_code is known and compatible with display
trend_code is known or safely displayable as unknown
glucose_mgdl is within a plausible physiological/CGM range
received_time is not stale
```

Suggested plausible range for display:

```text
40 mg/dL <= glucose_mgdl <= 400 mg/dL
```

Values outside this range shall be logged but not shown as normal current glucose.

---

## 14. History Frames

### 14.1 Request

Use the history pull request from Section 9.2.

### 14.2 Response category

Known history-related first bytes:

```text
0x36 fast-pull data
0x37 pull/history data
```

### 14.3 Record model

History frames contain sequential glucose/sample records. The observed record size target is:

```text
11 bytes per record
```

Each record is expected to contain fields similar to current glucose:

```text
Ib
Iw
temperature
trend/glucose packed field
status/error
```

The collector shall not assume that history frame payload layout is identical to the 15-byte live frame until confirmed by test vectors.

### 14.4 Gap recovery

If live sample IDs reveal missing samples, the collector may request history with:

```text
start_id = first_missing_glucose_id
count    = number_of_missing_records
```

Limits:

- Do not request more than a conservative count until verified.
- Do not loop indefinitely on failed history responses.
- Do not request history while the sensor is still warming up unless confirmed safe.

---

## 15. State Machine

The collector shall implement explicit states.

```text
OFFLINE
SCANNING
FOUND_SENSOR
CONNECTING
ATT_CONNECTED
GATT_DISCOVERING
GATT_READY
SUBSCRIBING
SUBSCRIBED
SESSION_UNKNOWN
SESSION_AUTH_PENDING
WARMUP
LIVE
HISTORY_SYNC
STALE
ERROR
EXPIRED
```

Required transitions:

```text
OFFLINE -> SCANNING
SCANNING -> FOUND_SENSOR
FOUND_SENSOR -> CONNECTING
CONNECTING -> ATT_CONNECTED
ATT_CONNECTED -> GATT_DISCOVERING
GATT_DISCOVERING -> GATT_READY
GATT_READY -> SUBSCRIBING
SUBSCRIBING -> SUBSCRIBED
SUBSCRIBED -> SESSION_UNKNOWN
SESSION_UNKNOWN -> SESSION_AUTH_PENDING, WARMUP, or LIVE depending on frames
WARMUP -> LIVE after valid glucose/status frames
LIVE -> STALE if no valid sample arrives within threshold
LIVE -> HISTORY_SYNC if sample gap is detected
ANY -> ERROR on unrecoverable protocol error
ANY -> EXPIRED on end-of-session status
```

Sample cadence expectation from the manual/package data:

```text
480 samples/day => one sample approximately every 3 minutes
```

Staleness rule:

```text
If no new valid sample arrives for more than 2 expected sample intervals, mark state STALE.
If no new valid sample arrives for more than 10 minutes, reconnect or re-subscribe.
Never display stale glucose as current glucose.
```

Warm-up expectation:

```text
Anytime 5 warm-up: approximately 60 minutes
```

---

## 16. Logging and Storage

The collector shall log raw data before attempting to decode it.

### 16.1 Raw notification log

Each incoming ATT notification/indication shall be logged as JSON Lines:

```json
{"t_unix_ns":1720000000123456789,"event":"raw_notify","handle":"0x0025","hex":"35...","rssi":-61}
```

Required fields:

```text
t_unix_ns
event
handle
payload_hex
connection_id
sensor_address
address_type
rssi if available
```

### 16.2 Outbound command log

Each outbound write shall be logged:

```json
{"t_unix_ns":1720000001123456789,"event":"write","handle":"0x0028","hex":"3f55aa3e","purpose":"query_ssn"}
```

### 16.3 Decoded glucose log

Decoded records shall be logged separately:

```json
{
  "t_unix_ns": 1720000002123456789,
  "event": "glucose",
  "glucose_id": 1234,
  "glucose_mgdl": 104,
  "glucose_mmol_l": 5.7777777778,
  "trend_code": 3,
  "trend_text": "steady",
  "status_code": 0,
  "status_text": "no_error",
  "ib": 1.23,
  "iw": 1.45,
  "temperature_c": 32.17,
  "checksum_ok": true,
  "decoder_version": "ct5-0.1"
}
```

### 16.4 Raw data retention

The implementation shall preserve raw frames even when decoding succeeds. This permits later re-decoding when protocol details improve.

---

## 17. Command-Line Interface

Suggested CLI:

```text
cgm_collector \
  --sensor-code B25362010815 \
  --adapter hci1 \
  --log-dir ./captures/session_001 \
  --mode passive
```

Modes:

| Mode | Behavior |
|---|---|
| `scan` | Scan only, no connection |
| `discover` | Connect, discover GATT, no proprietary writes |
| `passive` | Connect, subscribe, log notifications only |
| `query` | Passive plus low-risk query requests |
| `collect` | Full collector using known session material and safe ACK/history logic |
| `experimental` | Allows explicitly enabled state-changing writes |

Important flags:

```text
--sensor-code <code>
--expected-name <name>
--address <ble-address>
--address-type public|random
--adapter <hciX>
--log-dir <path>
--mtu <n>
--enable-query-ssn
--enable-live-ack
--enable-history
--session-cipher <0..255>
--experimental-state-changing-writes
```

Default behavior:

```text
mode = passive
no proprietary writes except CCCD notification enable
no glucose display unless decoder state is valid
```

---

## 18. Safety and Data Integrity Requirements

The implementation shall follow these rules:

1. Never present an old value as current.
2. Never present an undecoded or checksum-failed value as glucose.
3. Never hide sensor error/status flags.
4. Never send calibration, unbind, reset, set-ID, or config commands in default mode.
5. Keep raw logs for every displayed glucose value.
6. Display a clear experimental-status warning in the UI/output.
7. Do not use decoded values for treatment decisions unless independently validated.
8. Do not publish full sensor codes, QR values, or session material.

Recommended output labels:

```text
CURRENT       valid fresh decoded value
STALE         last value older than threshold
UNDECODED     raw frame received but no valid decode
SENSOR_ERROR  known sensor error/status code
EXPIRED       sensor/session complete/end
```

---

## 19. Test Plan

### 19.1 Unit tests

Required tests:

```text
sum8_known_vectors
build_query_ssn
build_live_ack
build_history_pull
build_check_id
validate_checksum_ok
validate_checksum_fail
codec_forward_known_vector
codec_reverse_known_vector
parse_current_glucose_known_vector
parse_trend_codes
parse_status_codes
stale_state_transition
```

### 19.2 Integration tests with a non-CGM BLE peripheral

Before connecting to the sensor, verify that the implementation can:

```text
scan advertisements
detect service UUIDs
connect over LE
discover GATT services
discover characteristics
discover CCCD descriptors
enable notifications
log notification payloads
```

### 19.3 Sensor capture tests

For each sensor session, capture:

```text
sniffer.pcapng
btmon.btsnoop
collector_raw.jsonl
collector_decoded.jsonl
operator_notes.tsv
```

Operator notes should include:

```text
sensor activation time
warm-up complete time
meals/exercise/sleep events
finger-prick comparison values if available
observed official-app value if a borrowed phone is used for comparison
```

### 19.4 Acceptance criteria

The collector is minimally acceptable when:

```text
- It consistently discovers the target sensor.
- It connects and subscribes without fixed handles.
- It logs all raw notifications and outbound writes.
- It refuses to decode without session material.
- It decodes known test vectors correctly.
- It marks stale data reliably.
- It never sends dangerous commands by default.
```

The collector is glucose-display acceptable only when:

```text
- The cipher/session flow is fully understood for the tested sensor.
- Current glucose frames decode with valid checksums.
- Decoded values correlate with independent reference measurements.
- Trend/status/error handling has been tested.
- Failure modes produce STALE/ERROR, not false normal values.
```

---

## 20. Open Issues

These items remain unresolved and must be answered by additional captures or independent analysis:

| Issue | Required evidence |
|---|---|
| Exact derivation of session `cipher` | Captured check-ID/set-ID/session sequence or independent derivation test vectors |
| Source and format of `randomA` | Captured request/response plus QR/SSN correlation |
| Source and format of `randomB` | Captured request/response plus QR/SSN correlation |
| Whether `set parameters/config` is mandatory | Full first-session trace from activation through warm-up |
| Exact SSN response layout | Query response captures and decoded field validation |
| Exact history record layout | History request/response captures with known sample IDs |
| Whether notifications require live ACK | Compare behavior with and without ACK under controlled conditions |
| Whether BLE pairing/encryption is required | ATT error codes and HCI traces |
| Whether address rotates | Long passive scan before and after activation |

---

## 21. Implementation Notes

Recommended development sequence:

```text
1. Implement sum8 and request builders.
2. Implement BLE scanner and target matcher.
3. Implement ATT connection and GATT discovery.
4. Implement CCCD subscription.
5. Implement raw notification/write logging.
6. Implement frame classifier by first byte.
7. Implement checksum validation.
8. Implement passive capture mode.
9. Add low-risk query request mode.
10. Add codec primitives with independent test vectors.
11. Add current glucose parser.
12. Add history parser.
13. Add session/cipher flow only after enough evidence exists.
14. Add display/export layer last.
```

Do not optimize the codec or parser until capture-derived tests exist. Correctness and failure behavior are more important than throughput; the expected sample rate is low.

---

## 22. Minimal Data Export Format

A simple downstream format shall be JSON Lines.

Decoded glucose record schema:

```text
t_unix_ns: integer
event: "glucose"
sensor_name: string optional
sensor_address_hash: string optional
glucose_id: integer
glucose_mgdl: integer
glucose_mmol_l: number
trend_code: integer
trend_text: string
status_code: integer
status_text: string
ib: number optional
iw: number optional
temperature_c: number optional
rssi: integer optional
raw_frame_hex: string
decoder_version: string
validity: "current" | "stale" | "error" | "undecoded"
```

Raw frame record schema:

```text
t_unix_ns: integer
event: "raw_notify" | "raw_indicate" | "write"
handle: string
payload_hex: string
purpose: string optional
connection_id: string
```

---

## 23. Required Warnings for Any User-Facing Output

Any UI or terminal display that shows glucose values shall include an experimental warning such as:

```text
Experimental local receiver. Values are decoded from an unofficial implementation.
Confirm abnormal readings with an approved meter. Do not use for treatment decisions without validation.
```

The warning may be shortened for compact displays, but the program must retain a clear non-medical-use indicator.
