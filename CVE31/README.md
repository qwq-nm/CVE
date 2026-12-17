# Tenda AC6 — Pre-Authentication Stack Buffer Overflow in `formGetDhcpServer` (`dhcps.start`)

| Field | Value |
|---|---|
| **Product** | Tenda AC6 (AC1200 wireless router) |
| **Firmware** | V15.03.05.16 (`US_AC6V1.0BR_V15.03.05.16_multi_TD01`) |
| **Platform** | ARM32 little-endian, uClibc |
| **Vulnerability class** | CWE-121 — Stack-based Buffer Overflow |
| **Related weakness** | CWE-306 — Missing Authentication for Critical Function |
| **CVSS v3.1** | `CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:H` = **8.1 (High)** |
| **Authentication required** | None |
| **Attack vector** | Adjacent network (HTTP management interface) |
| **Impact** | Stack corruption in the root httpd; 48-byte buffer; saved return address reachable |
| **Status** | Confirmed in fixture (vendor httpd; libCfm GetValue stubbed to the analysed behaviour) |
| **CVE ID** | *Submitted — VulDB entry (2026-12-17)* |
| **Disclosure** | Public advisory (this repository) |

> **Fixture note.** No `cfmd` in the chroot; `GetValue` is a shim reimplementing the
> analysed original (`libCfm.so` 0x3a38 → `0x3c78 strcpy(dest, value)`), with the value
> injected as `setcfm` would have written it.
>
> **Cross-model note.** Same handler family as CVE21 (AC18); the AC6 build was
> reproduced separately (handler `formGetDhcpServer` at `0x881f4`).

---

## 0. Repository layout

| Path | Content |
|---|---|
| `README.md` | This advisory |
| `poc/getdhcpserver_overflow.py` | Sends the pre-auth write and getter requests |
| `evidence/terminal-ac6-getdhcpserver.png` | Terminal capture |

---

## 1. Summary

`formGetDhcpServer` (`0x881f4`) reads `dhcps.start` into a **48-byte** stack buffer
through `GetValue`. The vendor `libCfm.so` `GetValue` performs an unbounded `strcpy`
into the caller buffer, and the CFM value limit is 1499 bytes. A value longer than
48 bytes overwrites the saved frame; `httpd` has no stack canary. A 600-byte value
kills httpd with `si_addr=0x41414140`.

## 2. Affected components

| Item | Value |
|---|---|
| Handler | `formGetDhcpServer` (`0x881f4`) |
| Sink | `libCfm.so GetValue` → `strcpy` |
| Buffer | 48 bytes |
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
- Not exercised: physical device, WAN, PC control beyond the crash.

## 7. Timeline

- 2026-12-17 — reproduced; advisory prepared and submitted.

## 8. Credit

Liu Puzhennan (@qwq-nm), Chen Hui.

## 9. License

MIT — see `LICENSE`.

## Figures

![Figure 1](evidence/terminal-ac6-getdhcpserver.png)

*Figure 1 — AC6 control alive; 600-byte value kills httpd at `0x41414140`.*

![Figure 2](evidence/vendor-01-product-page.png)

*Figure 2 — Tenda official page (01_Tenda官网_AC6产品支持页_CN).*

![Figure 3](evidence/vendor-02-firmware-v15.03.05.16.png)

*Figure 3 — Tenda official page (02_Tenda官网_AC6_V1).*

![Figure 4](evidence/vendor-03-firmware-detail.png)

*Figure 4 — Tenda official page (03_Tenda官网_AC6v1).*

