# Tenda AC18 — Pre-Authentication Stack Buffer Overflow in `formGetSysToolDDNS` (`adv.ddns1.pwd`)

| Field | Value |
|---|---|
| **Product** | Tenda AC18 (AC1900 wireless router) |
| **Firmware** | V15.03.05.19(6318) |
| **Platform** | ARM32 little-endian, uClibc |
| **Vulnerability class** | CWE-121 — Stack-based Buffer Overflow |
| **Related weakness** | CWE-306 — Missing Authentication for Critical Function (pre-auth `setcfm` write + `GetDDNSCfg` read) |
| **CVSS v3.1** | `CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:H` = **8.1 (High)** |
| **Authentication required** | None |
| **Attack vector** | Adjacent network (HTTP management interface) |
| **Impact** | Stack corruption in the root httpd; saved return address reachable; denial of service confirmed |
| **Status** | Confirmed (fixture: vendor `httpd`, libCfm `GetValue` stubbed to the analysed original behaviour) |
| **CVE ID** | *Prepared — submission held to 2026-12-02 (same root cause as CVE19, batch discipline)* |
| **Disclosure** | Public advisory (this repository) |

> **Batch note.** This is another instance of the `libCfm.so GetValue` unbounded-copy
> primitive already reported as CVE19 (`formGetPortStatus`). Per the project's
> same-root-cause batch rule it is **not** submitted on the same day as CVE19.
>
> **Fixture note.** The chroot has no `cfmd`, so `GetValue` is a shim that reimplements
> the analysed original (`libCfm.so 0x3a38` → `0x3c78 strcpy(dest, value)`); the stored
> value is injected as `setcfm` would have written it. The vendor `httpd`, handler,
> stack layout and crash are untouched.

---

## 0. Repository layout

| Path | Content |
|---|---|
| `README.md` | This advisory |
| `poc/getddnscfg_overflow.py` | Sends the pre-auth write and the getter request |
| `evidence/transcript.txt` | Control / trigger status codes and the crash |
| `evidence/terminal-getddnscfg.png` | Terminal capture of the control/trigger run |

---

## 1. Summary

`formGetSysToolDDNS` (`httpd 0x77ec0`) reads `adv.ddns1.pwd` into a stack buffer at
`fp-0x7c` (124 bytes) through `GetValue`. The vendor `libCfm.so` `GetValue` (`0x3a38`)
performs an unbounded `strcpy` into the caller's buffer (`0x3c78`), and the CFM value
limit is 1499 bytes, so a value longer than 124 bytes overflows the buffer; the saved
`lr` is reachable a few dozen bytes later. `httpd` has no stack canary.

The value can be written through the pre-authenticated
`/goform/setcfm/x.jpg?name0=adv.ddns1.pwd&value0=...&save=1` and read back through the
pre-authenticated `/goform/GetDDNSCfg/x.jpg`.

## 2. Affected components

| Item | Value |
|---|---|
| Handler | `formGetSysToolDDNS` (`0x77ec0`) |
| Sink | `libCfm.so GetValue` (`0x3a38`) → `strcpy` (`0x3c78`) |
| Buffer | `fp-0x7c`, 124 bytes |
| Key | `adv.ddns1.pwd` |

## 3. Proof of concept

```
GET /goform/setcfm/x.jpg?name0=adv.ddns1.pwd&value0=<600 bytes>&save=1
GET /goform/GetDDNSCfg/x.jpg
```

- Control: value `"0"` → `GetDDNSCfg` returns `200`, httpd alive.
- Trigger: 600 × `"A"` → connection dies, httpd dies with
  `SIGSEGV, si_addr=0x41414149`.

## 4. Impact

- Unauthenticated stack corruption in the root web server.
- Saved return address reachable; denial of service confirmed.
- No ROP chain or code execution was constructed.

## 5. Mitigation

- Restrict the management interface to a trusted LAN.
- Vendor fix pending: bound `GetValue` to the caller buffer, cap `adv.ddns1.pwd`, and
  require authentication for `setcfm`/`GetDDNSCfg`.

## 6. Evidence and limitations

- Dynamic: control/trigger on the vendor `httpd` under `qemu-arm-static`;
  crash signature `0x41414149`.
- `setcfm` → `cfmd` write path not exercised (no cfmd in the chroot); value injected
  via the `GetValue` shim.
- Not exercised: physical hardware, WAN-side reachability, PC control beyond the crash.

## 7. Timeline

- 2026-12-01 — reproduced in the fixture; advisory prepared; submission held.

## 8. Credit

Liu Puzhennan (@qwq-nm), Chen Hui.

## 9. License

MIT — see `LICENSE`.

## Figures

Dynamic run and official vendor pages:

![Figure 1](evidence/terminal-getddnscfg.png)

*Figure 1 — control keeps httpd alive; 600-byte value kills it at `0x41414149`.*

![Figure 2](evidence/vendor-01-product-page.png)

*Figure 2 — Tenda official page (Tenda官网-AC18产品页-型号AC18).*

![Figure 3](evidence/vendor-02-download-center.png)

*Figure 3 — Tenda official page (Tenda官网-下载中心-搜索AC18-版本V15).*

![Figure 4](evidence/vendor-03-firmware-detail.png)

*Figure 4 — Tenda official page (Tenda官网-AC18下载详情页-版本V15).*

