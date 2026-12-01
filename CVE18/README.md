# TOTOLINK EX200 — Unauthenticated Stack Overflow in `setWiFiRepeaterConfig` (`apcliKey`, WEP branch)

| Field | Value |
|---|---|
| **Product** | TOTOLINK EX200 (300Mbps Wi-Fi range extender) |
| **Firmware** | V5.2.3c.7200_B20190524 |
| **Platform** | MIPS32 little-endian, uClibc; `wireless.so` module of `cstecgi.cgi`/`cste_sub` |
| **Vulnerability class** | CWE-121 — Stack-based Buffer Overflow |
| **Related weakness** | CWE-306 — Missing Authentication for Critical Function |
| **CVSS v3.1** | provisional `CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H` = **6.5** (DoS); PC-control variant would be higher |
| **Authentication required** | None |
| **Attack vector** | Adjacent network (HTTP `cstecgi.cgi` JSON or MQTT topic) |
| **Impact** | Stack corruption in a root component; saved return address reachable with a ≥109-byte key (strcpy path) or ≥218 hex chars (string_to_hex path) |
| **Status** | **Static analysis only — not dynamically reproduced.** The handler did not reach the WEP branch in the lab chroot (it appears to require a live WLAN interface); the control path still crashes as expected, so message delivery was verified |
| **CVE ID** | *Not submitted yet — dynamic proof pending* |
| **Disclosure** | Public advisory (this repository) |

> **Scope note.** This entry is deliberately marked *static only* and is **not**
> submitted to VulDB. The reachability of the vulnerable branch on real hardware was
> not demonstrated; on a device without a configured repeater interface the handler may
> return before the copy.

---

## 0. Repository layout

| Path | Content |
|---|---|
| `README.md` | This advisory |
| `poc/repeater_apclikey.py` | Sends the unauthenticated JSON request (and the MQTT variant) |
| `evidence/static-trace.txt` | Disassembly references and branch conditions |

---

## 1. Summary

`setWiFiRepeaterConfig` (`0x3f48` in `wireless.so`) stores the `apcliKey` value from the
unauthenticated request into a stack buffer at `sp+0x198` inside a `0x208`-byte frame;
the saved return address is at `sp+0x204`, i.e. **108 bytes** past the buffer, and the
saved `s0`–`s7`/`fp` registers occupy `0x1e0`–`0x200` (`0x3f54 addiu sp,sp,-0x208`;
`0x3f58 sw ra,0x204(sp)`; epilogue `0x4bc8 lw ra,0x204(sp)`). There is no canary.

The copy is only reached when `apcliAuthMode` starts with `WEP`
(`0x4738 strncmp(apcliAuthMode,"WEP",4)`); `OPEN`/missing values take a different
branch. Two copy paths exist:

- `apcliKeyFormat != 1` → `0x4864 strcpy(sp+0x198, apcliKey)` (unbounded);
- `apcliKeyFormat == 1` → `0x4820 string_to_hex(apcliKey, sp+0x198, strlen(apcliKey))`,
  which writes `len/2` bytes with no destination bound.

A key of 109+ bytes (strcpy path) or 218+ hex characters (`string_to_hex` path)
overwrites the saved return address.

## 2. Affected components

| Item | Value |
|---|---|
| Firmware image SHA-256 | `9a31393b0009450cc0bdd491a301bd70695b47e4a386c8ac4149e97d4ef38ec4` |
| Module | `lib/cste_modules/wireless.so` (loaded by `cstecgi.cgi` / `cste_sub`) |
| Function | `setWiFiRepeaterConfig` (`0x3f48`) |
| Sinks | `0x4864 strcpy`, `0x4820 string_to_hex` |
| Frame | `0x208`; saved `ra` at `0x204`; destination `sp+0x198` |

## 3. Proof of concept (request shape)

```http
POST /cgi-bin/cstecgi.cgi HTTP/1.1
Content-Type: application/json

{"topicurl":"setting/setWiFiRepeaterConfig","wifiIdx":"0","apcliAuthMode":"WEP",
 "apcliEncrypType":"OPEN","apcliKeyFormat":"0","apcliKey":"<109+ bytes>"}
```

MQTT variant: publish the same JSON to `totolink/router/setting/setWiFiRepeaterConfig`
on the device's broker.

## 4. Impact

- Unauthenticated stack corruption in a root component (`cste_sub`/`cstecgi` context).
- Saved return address is reachable; control-flow hijack is plausible but **not**
  demonstrated.
- Denial of service is the conservative claim.

## 5. Mitigation

- Restrict the management interface and MQTT port to a trusted LAN.
- Vendor fix pending: bound `apcliKey` to the destination size, validate
  `apcliKeyFormat`, and do not pass unbounded strings to `strcpy`/`string_to_hex`.

## 6. Evidence and limitations

- Static: disassembly references above (function `0x3f48`, frame `0x208`, sink
  addresses), branch conditions at `0x46ec`/`0x4738`.
- Dynamic attempt: the unauthenticated request and MQTT variants were sent to the
  emulated `cstecgi.cgi`/`cste_sub`; the process stayed alive with 120/300-byte keys
  and module prefixes `setting`/`wireless`/`wifi`, while the control topic
  (`setCSTEInfo`, long last segment) still produced `SIGSEGV si_addr=0x42424242`.
  The handler therefore returns before the WEP branch in the lab (no WLAN interface).
- Not exercised: physical hardware, WLAN/repeater state, PC control.

## 7. Timeline

- 2026-12-01 — static trace; dynamic attempt (not reproduced); public advisory.

## 8. Credit

Liu Puzhennan (@qwq-nm), Chen Hui.

## 9. License

MIT — see `LICENSE`.
