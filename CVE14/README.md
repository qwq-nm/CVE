# TOTOLINK EX200 — Unauthenticated Stack Buffer Overflow in MQTT Topic Handling (`cste_sub`)

| Field | Value |
|---|---|
| **Product** | TOTOLINK EX200 (300Mbps Wi-Fi range extender) |
| **Firmware** | V5.2.3c.7200_B20190524 |
| **Platform** | MIPS32 little-endian, uClibc; firmware `cs_broker` + `cste_sub` |
| **Vulnerability class** | CWE-121 — Stack-based Buffer Overflow |
| **Related weakness** | CWE-306 — Missing Authentication for Critical Function (anonymous MQTT broker) |
| **CVSS v3.1** | `CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H` = **6.5 (Medium)** |
| **Authentication required** | None |
| **Attack vector** | Adjacent network (TCP 1883 anonymous PUBLISH, or the unauthenticated HTTP topic branch) |
| **Impact** | Unauthenticated denial of service; saved return address / program counter controllable (`0x42424242`); code execution not demonstrated |
| **Status** | Confirmed (crash and PC control in QEMU user-mode emulation) |
| **CVE ID** | *Requested — VulDB submission pending* |
| **Disclosure** | Public advisory (this repository) |

> **Scope note.** The firmware `cs_broker` and `cste_sub` binaries were executed in a
> QEMU MIPS user-mode chroot. The MQTT client and the HTTP client ran on loopback in a
> private network namespace. No physical device and no third-party host was used.

---

## 0. Repository layout

| Path | Content |
|---|---|
| `README.md` | This advisory |
| `poc/topic_overflow.py` | Sends the control and the overflowing topic to the broker |
| `evidence/transcript.txt` | Control / trigger excerpts with saved-RA values |

---

## 1. Summary

The EX200 ships an MQTT broker (`cs_broker`) on TCP 1883 that accepts **anonymous**
connections (`CONNACK rc=0`, `SUBACK granted=[0]`). Messages published to
`totolink/router/...` are dispatched to the `cste_sub` component. Its `get_action`
(`0x4059c8`) copies the **last segment of the topic** with an unbounded string copy into
a 0x40-byte stack buffer in the `mqtt_process_publish_msg` frame (`sp+0x18`); the saved
return address is at `sp+0x6c`, 84 bytes past the buffer.

- Last segment of 32 bytes: saved RA keeps its original value `0x00405da0`, process
  survives.
- Last segment of 88 bytes (84 `A` + `BBBB`): saved RA becomes `0x42424242`, process
  crashes with `pc = 0x42424242` (exit code 139).

The same topic can also be supplied through the unauthenticated HTTP configuration
branch (`POST /cgi-bin/cstecgi.cgi`, JSON `topicurl`), which publishes
`totolink/router/<topicurl>` to the local broker.

## 2. Affected components

| Item | Value |
|---|---|
| Firmware image SHA-256 | `9a31393b0009450cc0bdd491a301bd70695b47e4a386c8ac4149e97d4ef38ec4` |
| Broker | `cs_broker`, TCP 1883, anonymous |
| Consumer | `cste_sub`, `get_action` (`0x4059c8`) |
| Sink | unbounded copy into 0x40-byte stack buffer; saved RA at +84 bytes |

## 3. Proof of concept

```bash
# anonymous connect + publish, last topic segment 88 bytes
mosquitto_pub -h <device> -p 1883 -t "totolink/router/x/$(python3 -c 'print("A"*84+"BBBB")')" -m x
```

- Control: 32-byte last segment → no crash, saved RA `0x00405da0`.
- Trigger: 88-byte last segment → saved RA `0x42424242`, `SIGSEGV pc=0x42424242`.

## 4. Impact

- Unauthenticated remote denial of service of the MQTT message handler.
- Saved return address / program counter control (marker `0x42424242`).
- No code execution was constructed; no leak/ROP chain.

## 5. Mitigation

- Do not expose TCP 1883 to untrusted networks; require authentication on the broker.
- Vendor fix pending: bound the topic-segment copy to the 0x40-byte buffer and reject
  oversized topics before dispatch.

## 6. Evidence and limitations

- Dynamic: control and trigger runs against the emulated broker; crash reproduced 2/2;
  anonymous CONNECT/SUBSCRIBE confirmed 5/5 checks.
- Not exercised: physical hardware, WAN-side reachability, TLS, authenticated brokers.

## 7. Timeline

- 2026-11-27 — finding traced and reproduced.
- 2026-12-01 — public advisory.

## 8. Credit

Liu Puzhennan (@qwq-nm), Chen Hui.

## 9. License

MIT — see `LICENSE`.

## Figures

Dynamic run (vendor `cs_broker` + `cste_sub` under qemu-mips-static with `-strace`, private netns):

![Figure 1](evidence/terminal-cste-sub.png)

*Figure 1 — control (32-byte last segment) leaves `cste_sub` alive; trigger (84×`A` + `BBBB`) kills it with `SIGSEGV, si_addr=0x42424242`. The topic must carry a JSON payload (`{"topicurl":"setting/setCSTEInfo"}`); the overflow happens on the topic last segment.*

Official vendor / product / version pages (captured 2026-11-30):

![Figure 2](evidence/vendor-01-global-home.png)

*Figure 2 — TOTOLINK global site.*

![Figure 3](evidence/vendor-02-ex200-product.png)

*Figure 3 — TOTOLINK EX200 product page.*

![Figure 4](evidence/vendor-03-support-download.png)

*Figure 4 — EX200 support/download page: firmware VN_V5.2.3c.7200_B20190524.*

![Figure 5](evidence/vendor-04-download-center.png)

*Figure 5 — TOTOLINK download center: EX200.*
