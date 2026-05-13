# Clean-Room Specification: Yuwell Anytime 5 / CT5 Local BLE Collector

Version: 0.3  
Date: 2026-05-13  
Status: Draft / implementation specification — first-bind activation and live decode verified against a personally owned sensor  
Scope: local receiver/collector for a personally owned Yuwell Anytime 5 / CT5 continuous glucose sensor

Changes since 0.2:

- §11 Session Material is now resolved (SHA1-derived seed; cipher folded-XOR from set-id response).
- §12 codec bit-flip condition corrected: flip when **next bit is 0**, not 1. Both transforms updated.
- §9 expanded with first-bind activation chain (`0x01 → 0x03 → 0x30 → 0x3f → 0x38 → 0x06 → 0x0f`) and the push-ack frame `35 55 aa 34`.
- §10 disambiguates opcode `0x35`: bare 4-byte form is push-ack echo; longer form is live glucose push.
- §13 adds the 19-byte "ct5_voltage" current-glucose variant carrying electrode voltages and battery mV.
- §13.6 documents that the CHECK response (opcode `0x05`) at bytes `[11..14]` carries the sensor's currently programmed K and R calibration values — the missing input for SET_PARAMETERS (`0x38`) on "calibration-free" units.
- §15 documents the ~9-minute application-layer disconnect cycle observed on bound reconnects and a session-state resume strategy.
- §16.5 documents the JSON session-state file used to persist secrets crash-safely.
- §17 lists the realized CLI surface, including `--bootstrap`, `--send-check`, `--experimental-complete-activation`, `--state`, `--reconnect`.
- §20 closes the previously open session-material questions and records new operational unknowns.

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
| Transmitter Version request (no checksum byte!) | `01` |
| Check request | `05 55 aa 04` |
| Get/date request, CT5 | `04 55 aa 03` |
| Init request (transitions sensor into measurement) | `06 55 aa 05` |
| Low-power mode request | `0f 55 aa 0e` |
| Query SSN / sensor information | `3f 55 aa 3e` |
| Live-push ACK | `35 55 aa 34` |

Notes:

- `01` (transmitter version request) is an exception: it carries **no checksum byte** — the wire frame is a single byte.
- `0x06 init` and `0x0f low_power` are nominally "low-risk" in that they take no parameters, but `0x06` resets the sensor's warm-up timer when issued in isolation. Treat as part of activation flow (§9.6) rather than as a standalone diagnostic.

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
| Reset | `0x11` | May disrupt sensor session |
| Set ID | `0x30` | Authentication/session mutation; **required for first-bind**, see §9.6 |
| Set parameters/config | `0x38` | Programs K/R + flags into the sensor; required for first-bind, see §9.6 |

If implemented for lab work, they must require all of the following:

```text
--experimental-state-changing-writes
--i-understand-this-can-break-the-session
explicit command name
explicit payload
```

The program must never send these by automatic retry or default startup logic.

`0x30 set_id` and `0x38 set_parameters` are state-changing but are unavoidable for first-bind activation. Implementations shall gate them behind dedicated explicit opt-in flags (`--bootstrap` and `--experimental-complete-activation`) and not surface them in the default request menu.

### 9.6 First-bind activation chain

A first-time pairing with the sensor (or a re-bind after `unbind`) requires the following sequence, all writes on the CT5 write characteristic:

| Step | Opcode | Frame | Purpose | Notes |
|---:|---:|---|---|---|
| 1 | `0x01` | `01` (no checksum) | Transmitter version request | Sensor responds with firmware/hardware version frame |
| 2 | `0x03` | `03 <year-1900> <mon> <day> <hr> <min> <sec> <sum>` | Set sensor clock | Idempotent |
| 3 | `0x30` | `30 <random_b[0..3]> <conv(random_b, random_a) & 0xff each> <sum>` | Bind to `auth_id`; cipher derived from response | See §11.2 |
| 4 | `0x3f` | `3f 55 aa 3e` | Query sensor SSN | Response payload is **CT5-cipher-encrypted ASCII** |
| 5 | `0x38` | `38 <encrypt([K_int, K_frac, R_int, R_frac, interval_t, cycle, switch_magnetic, diabetic_type, auth_id[0..3]])>` | Program calibration K/R + measurement flags | Plaintext payload is 12 bytes, encrypted via reverse codec with the bound cipher |
| 6 | `0x06` | `06 55 aa 05` | Begin measurement session | **Resets warm-up timer**; do not re-issue on reconnect to an already-active sensor |
| 7 | `0x0f` | `0f 55 aa 0e` | Enter low-power push mode | After this the sensor pushes glucose frames every ~3 min on the notify char |

SET_PARAMETERS (`0x38`) encoding details:

```text
plain_payload[12] = [
    K_int,                     # whole part of K
    K_frac,                    # round((K - K_int) * 100)
    R_int,
    R_frac,                    # round((R - R_int) * 100)
    interval_t,                # default 0x03  (sample/push interval, ~3 min)
    cycle,                     # default 0x10  (16)
    switch_magnetic_state,     # default 0x55
    diabetic_type,             # default 0x00
    auth_id[0..3]              # 4 ASCII bytes
]
encrypted = reverse_codec(plain_payload, cipher)
wire = [0x38] + encrypted + [sum8([0x38] + encrypted)]
```

Both K and R use `/100` scaling for both request and response on the sensors observed. (HACS reference uses scale=1 for the request-side R; our captures show the response always uses scale=2 for both.)

K and R for "calibration-free" packaged units are observable from a CHECK response — see §13.6.

The SET_PARAMETERS response echoes the encrypted 12-byte payload back. Parsing:

```text
plain = forward_codec(frame[1..-2], cipher)
echoed_K       = plain[0] + plain[1] / 100.0
echoed_R       = plain[2] + plain[3] / 100.0
echoed_auth_id = plain[8..11].as_ascii
```

If the echoed K / R / auth_id do not match what was sent, abort the activation chain (do not send `0x06 init`).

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
| `0x35` | See note below — push-ack echo *or* live glucose push |
| `0x36` | Fast-pull data |
| `0x37` | Pull/history data |
| `0x38` | SET_PARAMETERS response (encrypted echo) |
| `0x3f` | SSN / sensor-information response |

Opcode `0x35` is overloaded:

```text
if frame.length == 4 and frame[1..2] == [0x55, 0xaa]:
    push_ack_response          # sensor's echo of the host's push-ack write
else:
    pushed_live_glucose_v2     # 19-byte "ct5_voltage" current-glucose push, see §13.1
```

Unknown first bytes shall be logged as raw frames and shall not be decoded into glucose values.

---

## 11. CT5 Session Material

A fully usable CT5 session requires the following logical material:

```text
auth_id   4-char ASCII identifier ("device communicate id" prefix)
random_a  4-element array of decimal digits 0..9
random_b  4-element array of decimal digits 0..9
cipher    one-byte session cipher (per-bind, fresh from set-id response)
```

### 11.1 Deterministic derivation from public inputs

Given the sensor's QR/manual code, advertised name, BD address, and optional raw UDI, all session material is deterministic:

```text
addr_no_colons = upper(strip(":", peer_bd_address))
parts          = filter_empty([sensor_code, raw_udi, addr_no_colons, peer_name])
seed           = join("|", parts)
digest         = sha1_hex(seed)            // 40 hex chars
digits         = [int(c, 16) % 10 for c in digest]   // 40 decimal digits
device_id      = digits[0..11].join_as_ascii        // 12-char ASCII string
if device_id[0] == '0': device_id[0] = '1'
auth_id        = device_id[0..3]
random_a       = digits[4..7]              // four 0..9 ints
random_b       = digits[8..11]
```

The substitution `'0' → '1'` for a leading zero matches the reference Android app's `_normalize_auth_id` behavior; the sensor will reject `auth_id` strings beginning with `'0'`.

Worked example (matches a personally-owned sensor):

```text
sensor_code = "B25362010815"
addr        = "C7:EF:F0:82:1A:65"
name        = "Anytime5362010815"
seed        = "B25362010815|C7EFF0821A65|Anytime5362010815"
sha1        = 92cdbb56a2cc92b86bc84ff0f9b2152d3856589e
digits      = 9,2,2,3,1,1,5,6,10%10=0,2,2,2,3,8,5,6,5,8,9,14%10=4,...
device_id   = "922311560222"
auth_id     = "9223"
random_a    = [1, 1, 5, 6]
random_b    = [0, 2, 2, 2]
```

### 11.2 Cipher derivation from the set-id response

The set-id request (§9.6) is:

```text
30 <random_b[0..3]> <(convolve(random_b, random_a) & 0xff each)[0..3]> <sum>
```

Discrete linear convolution truncated to `len(lhs)`:

```text
out[k] = sum(lhs[j] * rhs[k - j] for j = 0..k)
```

The sensor's set-id response is shaped:

```text
30 <random_b[0..3]_echo> <S0> <S1> <S2> <S3> <sum>
```

where `S0..S3` are the sensor's chosen response bytes. The session cipher is then:

```text
cipher = folded_xor(convolve([S0, S1, S2, S3], random_a)) & 0xff
folded_xor(values) = reduce(XOR, values, 0)
```

The cipher is **per-bind**: each `set-id` round produces a new cipher even when `random_a` and `random_b` are unchanged, because the sensor chooses fresh `S0..S3` each round. A previously stored cipher remains valid only until the next `set-id`.

### 11.3 Persistence rules

```text
If cipher/session material is unavailable, the collector may still log raw frames, but it must not present decoded glucose values.
```

Implementations shall persist the most recent `auth_id`, `random_a`, `random_b`, and `cipher` for a given sensor, plus the raw `set-id` response hex from which the cipher was derived, so a follow-up session can reload them without re-running activation. See §16.5.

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
     if S[i+1] == 0:
         S[i] = NOT S[i]

3. Repack S into bytes, most-significant bit first.
```

NOTE on the bit-flip condition: prior drafts of this spec stated `S[i+1] == 1`. The correct condition is `S[i+1] == 0`, verified against decoded live glucose frames from a real bound sensor (`cipher 0x1a`, `auth_id "9223"`).

### 12.3 Reverse transform

Behavioral definition:

```text
input:  transformed byte array data, one-byte cipher c
output: original byte array of same length

1. Append each input byte as 8 bits, most-significant bit first, to bitstream S.

2. For i from len(S)-2 down to 0:
     if S[i+1] == 0:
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

Two logical-frame variants exist; classify by length after deobfuscation:

**15-byte variant** ("ct5", legacy push opcode `0x07`):

```text
byte 0       command/category (0x07 for live, 0x36/0x37 for pull)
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

**19-byte variant** ("ct5_voltage", push opcode `0x35` with `[1..2] != [0x55, 0xaa]`):

```text
byte 0       0x35 (push opcode)
byte 1       glucose_id low byte
byte 2       glucose_id high byte
byte 3..4    Ib (u16 big-endian, /100)
byte 5..6    Iw (u16 big-endian, /100)
byte 7..8    temperature
byte 9       trend/glucose packed high byte
byte 10      glucose low byte
byte 11      status/error code
byte 12      BE electrode voltage (× 6 mV)
byte 13      WE electrode voltage (× 6 mV)
byte 14      RE electrode voltage (× 6 mV)
byte 15      CE electrode voltage (× 6 mV)
byte 16..17  battery_mv (u16 big-endian)
byte 18      checksum
```

The variant emitted by a given sensor is fixed per-firmware; an implementation must support both. Observed sensor (Anytime 5, `B25362010815`) emits only the 19-byte variant.

NOTE on `battery_mv` for the 19-byte variant: the HACS reference treats bytes `[16..17]` as raw u16 big-endian millivolts, but on the observed sensor this gives `~1.58 V` which is implausible for a typical CR2032/CR2025 cell. The correct scaling on this sensor is currently unknown — see §20. Implementations should expose the raw bytes alongside any computed mV.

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
| `103` | current too small — observed during sensor warm-up; `glucose_mgdl` will be reported as `0` until status transitions to `0` |
| `105` | recovery |

Unknown status codes shall be logged and treated as non-normal unless validated later.

Observed warmup behavior on Anytime 5: status `103` persists through warm-up, with `glucose_mgdl = 0` and `Iw` slowly rising. Transition to status `0` indicates the sensor has stabilized and `glucose_mgdl` carries a real value.

### 13.6 CHECK response — K/R recovery for "calibration-free" packaging

The CHECK request (`05 55 aa 04`, §9.1) returns a 20-byte plaintext (un-ciphered) status frame. The reference Android app exposes a parser for it but does not send it during normal first-bind. Empirical observation: bytes `[11..14]` of the response carry the sensor's currently programmed K and R values in the same `[K_int, K_frac, R_int, R_frac]` layout SET_PARAMETERS expects (response-side `/100` scaling for both):

```text
K = frame[11] + frame[12] / 100.0
R = frame[13] + frame[14] / 100.0
```

Worked example from a "calibration-free" Anytime 5:

```text
CHECK response: 05 00 00 00 00 ... 06 30 04 10 04 10 03 e7 03 04 <sum>
bytes[11..14]   = 04 10 04 10
K = 4 + 16/100  = 4.16
R = 4 + 16/100  = 4.16
```

Issuing SET_PARAMETERS with these values is accepted by the sensor and the encrypted echo decodes to the same `K=4.16, R=4.16`, confirming the interpretation.

Implementations targeting "calibration-free" units may offer an interactive CHECK-then-SET_PARAMETERS workflow. The other CHECK fields (bytes `[1..10]` and `[15..18]`) carry firmware/timestamp/limit information that has not been fully decoded.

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
Anytime 5 warm-up: approximately 60 minutes (vendor-stated)
Empirically observed: status_code stays at 103 (current_too_small) with
glucose_mgdl = 0 for longer than 60 min when warm-up is repeatedly
interrupted by re-issuing 0x06 init on each reconnect. The 60-min figure
likely assumes an uninterrupted warm-up.
```

### 15.1 Reconnect strategy

Empirically observed: on a sensor already activated (post §9.6) the BLE link drops on a ~9-minute cycle regardless of application-layer traffic, even when the host is correctly acking pushes. The root cause is unknown — see §20. Implementations need an auto-reconnect strategy that does **not** reset warm-up.

Re-issuing the full §9.6 chain on every reconnect is unsafe because step 6 (`0x06 init`) restarts the warm-up timer. The reconnect strategy shall:

1. Persist `auth_id`, `random_b`, and the most recent `cipher` to a session-state file (§16.5) during initial activation.
2. On reconnect, scan → connect → discover → CCCD-enable, then load the persisted `cipher` into the decoder without re-running set-id or set-parameters.
3. Send a small amount of traffic on the write characteristic to satisfy BLE-layer keepalive (the unanswered `0x01` version request is sufficient in practice; the sensor ignores it on a re-bound connection but the write itself counts).
4. Listen for pushes. Decode using the loaded cipher. Send `push_ack` after each.
5. When `listen_ended` (link drop), sleep briefly and repeat from step 2.

This approach has been verified to decode `0x35` pushes immediately on reconnect (`glucose_id` increments visibly across reconnect gaps). The sensor's pushing state survives the BLE drop on its side.

A proper reconnect-auth flow (lighter than full first-bind, but actively re-establishing the cipher rather than reusing the prior one) appears to exist in the reference app but has not yet been independently characterized — see §20.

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

Decoded records shall be logged separately. The schema covers both glucose-frame variants from §13.1; voltage/battery fields are null for the 15-byte variant:

```json
{
  "t_unix_ns": 1720000002123456789,
  "event": "glucose",
  "variant": "ct5_voltage",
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
  "be_voltage_mv": 1038,
  "we_voltage_mv": 1038,
  "re_voltage_mv": 996,
  "ce_voltage_mv": 786,
  "battery_mv": 1584,
  "logical_checksum_ok": false,
  "wire_checksum_ok": true,
  "raw_frame_hex": "350a004f4f4f748f52b0b0922bd42d31b2a022",
  "validity": "error",
  "decoder_version": "ct5-0.1"
}
```

The `logical_checksum_ok` field is informational only — it compares the wire checksum byte against the recomputed sum of the *decoded* logical frame, which will normally read false because the wire checksum was computed over the obfuscated bytes. The authoritative check is `wire_checksum_ok` (verified before §12 deobfuscation runs).

### 16.4 Raw data retention

The implementation shall preserve raw frames even when decoding succeeds. This permits later re-decoding when protocol details improve.

### 16.5 Session-state file

The collector shall persist long-lived session secrets to a per-sensor JSON file so that activation work is not lost on crash or restart. The file shall be updated incrementally at every significant protocol milestone (after each successful step of §9.6) and shall be written atomically (write-to-temp + rename).

Required schema:

```text
{
  "sensor_code":                "B25362010815",       # QR/manual code
  "peer_bdaddr":                "C7:EF:F0:82:1A:65",  # BLE address
  "peer_name":                  "Anytime5362010815",  # advertised name
  "raw_udi":                    null | "<udi string>",
  "seed":                       "<see §11.1>",
  "sha1_hex":                   "<40-hex>",
  "device_communicate_id":      "922311560222",
  "auth_id":                    "9223",
  "random_a":                   [1, 1, 5, 6],
  "random_b":                   [0, 2, 2, 2],
  "set_id_response_hex":        "<wire bytes>",
  "cipher":                     26,                    # 0..255
  "sensor_bound_to_us":         true,
  "query_ssn_response_hex":     "<wire bytes>",
  "query_ssn_plaintext_hex":    "<decoded>",
  "query_ssn_plaintext_ascii":  "<decoded>",
  "set_parameters_request_k":   4.16,
  "set_parameters_request_r":   4.16,
  "set_parameters_response_hex": "<wire bytes>",
  "set_parameters_response_parsed": { "k": ..., "r": ..., "echoed_auth_id": ... },
  "init_response_hex":          "<wire bytes>",
  "low_power_response_hex":     "<wire bytes>",
  "experimental_activation_complete": true,
  "last_updated_unix_ns":       <integer>
}
```

Optional check-response fields when the §13.6 CHECK probe is sent:

```text
  "check_response_hex":           "<wire bytes>",
  "check_plaintext_field_a":      0.0,
  "check_plaintext_field_b":      88.4,
  "check_plaintext_field_c":      0.63,
  ...
```

The state file is consulted on startup when no fresh activation is being run; if a `cipher` is present the decoder loads it before the listen loop begins. The file shall not be deleted by automatic cleanup; it is the only durable record of cipher and auth_id, both of which are required to decode any frame the sensor has already pushed and any future push from the same bind.

---

## 17. Command-Line Interface

Realized CLI (`bin/cgm_collector`):

```text
cgm_collector \
  --sensor-code B25362010815 \
  --adapter hci1 \
  --log captures/session_NNN.jsonl \
  --state captures/session_NNN.state.json \
  --mode passive
```

Modes:

| Mode | Implemented | Behavior |
|---|:---:|---|
| `scan` | ✓ | Scan only, emit advertising reports; no connection |
| `discover` | ✓ | Connect, exchange MTU, walk GATT, print services/characteristics/descriptors; no proprietary writes |
| `passive` | ✓ | Connect, subscribe, log notifications, optionally run activation chain via opt-in flags |
| `query` | — | Reserved for the curated low-risk query subset |
| `collect` | — | Reserved for the polished long-running collector with history sync |
| `experimental` | — | Reserved umbrella for `0x09` / `0x0a` / `0x11` writes that current flags do not expose |

Flags currently surfaced by `passive`:

```text
--adapter HCIN                          # default 1
--sensor-code CODE                      # QR/manual code, used for name-match and SHA1 seed
--address BDADDR                        # alternate match by BD address
--timeout SECONDS                       # scan window (default 10)
--listen-timeout SECONDS                # cap listen duration (default: forever)
--log PATH                              # JSONL append log; state file path is derived from this
--state PATH                            # override state-file path; loads cipher if present
--mtu N                                 # requested ATT MTU
--active                                # active LE scan (needed for name from scan response)

# Activation/handshake opt-ins (each is explicit):
--send-check-id                         # write 0x31 <random_b> after CCCD enable (§9.3)
--random-b A,B,C,D                      # override default random_b
--bootstrap                             # run §9.6 steps 1-4 (no init / low_power)
--send-check                            # additionally fire CHECK (§13.6); logs K/R candidates
--experimental-complete-activation K,R  # SPEC §9.5 EXPERIMENTAL: run §9.6 steps 5-7 with given K, R
--raw-udi UDI                           # extra string folded into the SHA1 seed
--session-cipher N                      # force a known cipher (testing)

# Operational:
--reconnect                             # re-scan + re-connect after listen_ended, indefinitely
--reconnect-delay SECONDS               # sleep between reconnect attempts (default 5)
```

Default behavior:

```text
mode = passive
no proprietary writes except CCCD notification enable
no glucose display unless decoder state is valid
state file is auto-derived from --log if not specified (suffix .state.json)
```

Recommended invocations:

```text
# 1) Initial scan to find the sensor
cgm_collector --mode scan --adapter hci1 --sensor-code B25362010815

# 2) Activate a freshly-inserted sensor (writes state.json with cipher + auth_id)
cgm_collector --mode passive --adapter hci1 --sensor-code B25362010815 \
              --log captures/session_NNN.jsonl \
              --bootstrap --send-check \
              --experimental-complete-activation 4.16,4.16

# 3) Reconnect to a sensor that's already activated (resume mode)
cgm_collector --mode passive --adapter hci1 --sensor-code B25362010815 \
              --log captures/session_NNN+1.jsonl \
              --state captures/session_NNN.state.json \
              --bootstrap \                  # used purely as keepalive; sensor ignores it
              --reconnect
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

### 20.1 Resolved since v0.2

| Issue | Resolution |
|---|---|
| Exact derivation of session `cipher` | §11.2 — folded XOR of `convolve(set_id_response[5..8], random_a)` |
| Source and format of `randomA` | §11.1 — SHA1 of sensor_code\|UDI\|addr\|name, decimal-mod-10 digits [4..7] |
| Source and format of `randomB` | §11.1 — same SHA1 derivation, digits [8..11] |
| Whether `set parameters/config` is mandatory | §9.6 — yes for first-bind; the sensor will not push live data without `0x38 → 0x06 → 0x0f` |
| Exact SSN response layout | The encrypted payload decrypts to plain ASCII (e.g. `"0055169060074103100I4"`) |
| Whether notifications require live ACK | The sensor pushes regardless; sending `35 55 aa 34` is good citizenship and gives an echo, but absence does not stop the push cadence |
| Whether BLE pairing/encryption is required | No — Just Works / no pairing observed. The cipher in §11.2 is application-layer obfuscation only |
| Whether address rotates | The observed sensor uses a stable random-static address (top two bits `11`); does not rotate |
| Codec bit-flip condition (§12) | `S[i+1] == 0`, not `== 1`. SPEC v0.2 had it inverted |
| K/R for "calibration-free" packaging | §13.6 — derived from CHECK response bytes [11..14] |

### 20.2 Still open

| Issue | What's needed |
|---|---|
| Exact history record layout | Issue `0x37` history-pull on a populated sensor and decode response |
| Battery mV scaling for the 19-byte glucose variant | HACS treats `[16..17]` as raw u16 BE mV, yielding ~1.58 V — implausible. Need either a calibration vector or vendor spec |
| ~9-min link drop on bound reconnect | btmon traces correlated to HCI/L2CAP state to find the disconnect actor (sensor / kernel / adapter) |
| Lighter "reconnect auth" flow than full first-bind | Capture an official-app session showing what it sends on reconnect; characterize the alternate auth that does not reset warm-up |
| Full layout of the CHECK response (§13.6) | Most bytes outside [11..14] are unidentified; useful for sensor diagnostics |
| Layout of pull responses (`0x36 fast_pull`, `0x37 history`) | Request both and compare against `0x35 push_data` |
| Whether `0x09 calibration` is meaningful on a "calibration-free" unit | Test only on a sensor scheduled for disposal — high risk of bricking |
| Real-world warmup duration uninterrupted by reconnect | Run a single uninterrupted bound session and measure time-to-`status=0` |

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
