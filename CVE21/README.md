# Tenda AC18 — Pre-Authentication Stack Buffer Overflow in `formGetDhcpServer` (`dhcps.start`)

| Field | Value |
|---|---|
| **Product** | Tenda AC18 (AC1900 wireless router) |
| **Firmware** | V15.03.05.19(6318) |
| **Platform** | ARM32 little-endian, uClibc |
| **Vulnerability class** | CWE-121 — Stack-based Buffer Overflow |
| **Related weakness** | CWE-306 — Missing Authentication for Critical Function |
| **CVSS v3.1** | `CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:H` = **8.1 (High)** |
| **Authentication required** | None |
| **Attacker vector** | Adjacent network (HTTP management interface) |
| **Impact** | Stack corruption in the root httpd; 48-byte buffer; saved return address reachable |
| **Status** | Confirmed in fixture (vendor httpd; libCfm GetValue stubbed to the analysed behaviour) |
| **CVE ID** | *Prepared — submission blocked by VulDB rate limit (2026-12-01); will submit after moderation clears* |
| **Disclosure** | Public advisory (this repository) |

> **Batch note.** Third instance of the `libCfm.so GetValue` unbounded-copy primitive
> (CVE19 `formGetPortStatus`, CVE20 `formGetSysToolDDNS`). Not submitted: three
> same-root-cause entries on one day would almost certainly be merged as duplicates.
>
> **Fixture note.** No `cfmd` in the chroot; `GetValue` is a shim reimplementing the
> analysed original (`0x3a38` → `0x3c78 strcpy(dest, value)`), with the value injected
> as `setcfm` would have written it.

---

## 0. Repository layout

| Path | Content |
|---|---|
| `README.md` | This advisory |
| `poc/getdhcpserver_overflow.py` | Sends the pre-auth write and getter requests |
| `evidence/transcript.txt` | Control / trigger status and crash |
| `evidence/terminal-getdhcpserver.png` | Terminal capture |

---

## 1. Summary

`formGetDhcpServer` (`httpd 0x886b4`) reads `dhcps.start` into an **48-byte** stack
buffer at `fp-0x30` via `GetValue`. The vendor `libCfm.so` `GetValue` (`0x3a38`)
performs an unbounded `strcpy` (`0x3c78`), and the CFM value limit is 1499 bytes.
A value longer than 48 bytes overwrites the saved frame; `httpd` has no canary.

## 2. Affected components

| Item | Value |
|---|---|
| Handler | `formGetDhcpServer` (`0x886b4`) |
| Sink | `libCfm.so GetValue` (`0x3a38`) → `strcpy` (`0x3c78`) |
| Buffer | `fp-0x30`, 48 bytes |
| Key | `dhcps.start` |

## 3. Proof of concept

```
GET /goform/setcfm/x.jpg?name0=dhcps.start&value0=<600 bytes>&save=1
GET /goform/GetDhcpServer/x.jpg
```

- Control: `"0"` → `200`, httpd alive.
- Trigger: 600 × `"A"` → `200` then httpd dies with `SIGSEGV si_addr=0x41414140`.

## 4. Impact

- Unauthenticated stack corruption in the root web server.
- Saved return address reachable; DoS confirmed.
- No ROP / code execution constructed.

## 5. Mitigation

- Restrict management to a trusted LAN.
- Vendor fix pending: bound `GetValue`, cap `dhcps.start`, require auth for
  `setcfm`/`GetDhcpServer`.

## 6. Evidence and limitations

- Dynamic: vendor httpd under qemu-arm-static; crash `0x41414140`.
- `setcfm` → `cfmd` path stubbed; value injected through the GetValue shim.
- Not exercised: physical device, WAN, PC control.

## 7. Timeline

- 2026-12-01 — reproduced; advisory prepared.

## 8. Credit

Liu Puzhennan (@qwq-nm), Chen Hui.

## 9. License

MIT — see `LICENSE`.

## Figures

![Figure 1](evidence/terminal-getdhcpserver.png)

*Figure 1 — control alive; 600-byte value kills httpd at `0x41414140`.*

![Figure 2](evidence/vendor-01-product-page.png)

*Figure 2 — Tenda official page (Tenda官网-AC18产品页-型号AC18).*

![Figure 3](evidence/vendor-02-download-center.png)

*Figure 3 — Tenda official page (Tenda官网-下载中心-搜索AC18-版本V15).*

![Figure 4](evidence/vendor-03-firmware-detail.png)

*Figure 4 — Tenda official page (Tenda官网-AC18下载详情页-版本V15).*

