# TOTOLINK EX200 — Pre-Authentication Stack Buffer Overflow in `setCSTEInfo` (`aptopicurl`)

| Field | Value |
|---|---|
| **Product** | TOTOLINK EX200 (300Mbps Wi-Fi range extender) |
| **Firmware** | V5.2.3c.7200_B20190524 |
| **Platform** | MIPS32 little-endian, uClibc; `cstecgi.cgi` |
| **Vulnerability class** | CWE-121 — Stack-based Buffer Overflow (`sprintf`) |
| **Related weakness** | CWE-306 — Missing Authentication for Critical Function |
| **CVSS v3.1** | `CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H` = **6.5 (Medium)** (PC-control variant would be higher) |
| **Authentication required** | None |
| **Attack vector** | Adjacent network (HTTP management interface) |
| **Impact** | Saved return address control (`pc = 0x42424242`) and denial of service of the root `cstecgi.cgi` |
| **Status** | Confirmed (vendor binary under qemu-mips-static + gdb) |
| **CVE ID** | *Submitted — VulDB entry (2026-12-17)* |
| **Disclosure** | Public advisory (this repository) |

---

## 0. Repository layout

| Path | Content |
|---|---|
| `README.md` | This advisory |
| `poc/aptopicurl_overflow.py` | Sends the control and overflow requests |
| `evidence/transcript.txt` | Control / trigger saved-RA values |

---

## 1. Summary

`POST /cgi-bin/cstecgi.cgi` with JSON
`{"topicurl":"setting/setCSTEInfo","postapIpAddr":"...","aptopicurl":"..."}` is
processed without a session cookie. `web_getData` (`0x406da4`) builds
`sprintf(fp+0x158, "totolink/router/%s/R", aptopicurl)` at `0x406ec8` into a
0x100-byte stack buffer with no length check.

- 238 bytes overrun; 246 bytes cover the saved `fp`; 256 bytes make the saved `ra`
  fully attacker-controlled (`0x42424242`).
- Control (64 bytes): saved `ra=0x403cf8`, no crash.
- Trigger (256 bytes, `'A'*252 + 'BBBB'`): saved `ra=0x42424242`; on return
  `pc=ra=0x42424242`.

## 2. Affected components

| Item | Value |
|---|---|
| Firmware image SHA-256 | `9a31393b0009450cc0bdd491a301bd70695b47e4a386c8ac4149e97d4ef38ec4` |
| Handler | `web_getData` (`0x406da4`) |
| Sink | `sprintf(fp+0x158, "totolink/router/%s/R", aptopicurl)` (`0x406ec8`) |
| Buffer | 0x100 bytes; saved `ra` at 256 bytes |

## 3. Proof of concept

```http
POST /cgi-bin/cstecgi.cgi HTTP/1.1
Content-Type: application/json

{"topicurl":"setting/setCSTEInfo","postapIpAddr":"127.0.0.3","aptopicurl":"<value>"}
```

- Control: `aptopicurl` 64 bytes → saved `ra=0x403cf8`, no crash.
- Trigger: 256 bytes (`'A'*252+'BBBB'`) → saved `ra=0x42424242`, `pc=0x42424242`.

## 4. Impact

- Unauthenticated stack corruption in the root `cstecgi.cgi` process.
- Saved return address / program counter control.
- Conditional denial of service.
- No ROP, no base leak, no code execution claimed.

## 5. Mitigation

- Restrict the management interface to a trusted LAN.
- Vendor fix pending: bound the `aptopicurl` value, use `snprintf`, and require
  authentication for `setCSTEInfo`.

## 6. Evidence and limitations

- Dynamic: vendor `cstecgi.cgi` under `qemu-mips-static` + gdb; control and trigger
  groups; saved RA values above.
- Not exercised: physical hardware, WAN-side reachability, ROP.

## 7. Timeline

- 2026-11-30 — reproduced (corrected package).
- 2026-12-17 — advisory published and submitted.

## 8. Credit

Liu Puzhennan (@qwq-nm), Chen Hui.

## 9. License

MIT — see `LICENSE`.

## Figures

![Figure 1](evidence/vendor-01-global-home.png)

*Figure 1 — TOTOLINK official page.*

![Figure 2](evidence/vendor-02-ex200-product.png)

*Figure 2 — TOTOLINK official page.*

![Figure 3](evidence/vendor-03-support-download.png)

*Figure 3 — TOTOLINK official page.*

