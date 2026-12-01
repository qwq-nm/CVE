# Tenda AC18 — Pre-Authentication Stack Buffer Overflow in `formGetPortStatus` (`wan.ipv6.en`)

| Field | Value |
|---|---|
| **Product** | Tenda AC18 (AC1900 wireless router) |
| **Firmware** | V15.03.05.19(6318) |
| **Platform** | ARM32 little-endian, uClibc |
| **Vulnerability class** | CWE-121 — Stack-based Buffer Overflow |
| **Related weakness** | CWE-306 — Missing Authentication for Critical Function (pre-auth `setcfm` write + `getPortStatus` read) |
| **CVSS v3.1** | `CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:H` = **8.1 (High)** (DoS-confirmed; PC control demonstrated with a marker address) |
| **Authentication required** | None |
| **Attack vector** | Adjacent network (HTTP management interface) |
| **Impact** | Stack corruption in the root httpd; saved return address reachable; denial of service confirmed |
| **Status** | Confirmed (fixture: vendor `httpd`, libCfm `GetValue` stubbed to the analysed original behaviour) |
| **CVE ID** | *Requested — VulDB submission pending* |
| **Disclosure** | Public advisory (this repository) |

> **Fixture note.** The chroot has no `cfmd`, so the CFM backend is replaced by a
> shim that reimplements the **analysed** `libCfm.so` `GetValue` (`0x3a38` →
> `0x3c78 strcpy(dest, value)`, no destination bound). The stored value is injected
> as the value `setcfm` would have written. Everything else — the vendor `httpd`,
> the handler, the stack layout and the crash — is the shipped binary.

---

## 0. Repository layout

| Path | Content |
|---|---|
| `README.md` | This advisory |
| `poc/getportstatus_overflow.py` | Sends the pre-auth requests |
| `evidence/transcript.txt` | Control / trigger status codes and the crash |
| `evidence/terminal-getportstatus.png` | Terminal capture of the control/trigger run |

---

## 1. Summary

`formGetPortStatus` (`httpd 0x56a74`) clears a 0x100-byte stack buffer at
`fp-0x244` (`0x56aac`–`0x56cd0`) and then calls `GetValue("wan.ipv6.en", fp-0x244)`
(`0x56cd4`–`0x56ce8`). The vendor `libCfm.so` implements `GetValue` (`0x3a38`) as an
unbounded `strcpy` into the caller's buffer (`0x3c78`). The CFM value limit is 1499
bytes, so a stored value longer than **580 bytes** (the distance from `fp-0x244` to
the saved `lr` at `fp`) overwrites the saved return address before the subsequent
`atoi`.

The value can be written through the pre-authenticated `setcfm` endpoint
(`/goform/setcfm/x.jpg?name0=wan.ipv6.en&value0=...&save=1`) and is read back through
the pre-authenticated getter `/goform/getPortStatus/x.jpg`. `httpd` has no stack canary.

## 2. Affected components

| Item | Value |
|---|---|
| Firmware image | AC18 V15.03.05.19(6318) |
| Handler | `formGetPortStatus` (`0x56a74`) |
| Sink | `libCfm.so GetValue` (`0x3a38`) → `strcpy` (`0x3c78`) |
| Buffer | `fp-0x244`, 0x100 bytes cleared; saved `lr` at `fp` (580 bytes away) |

## 3. Proof of concept

```
GET /goform/setcfm/x.jpg?name0=wan.ipv6.en&value0=<1200 bytes>&save=1   (pre-auth write)
GET /goform/getPortStatus/x.jpg                                        (pre-auth read)
```

- Control: `wan.ipv6.en = "0"` → `getPortStatus` returns `200`, httpd stays alive.
- Trigger: `wan.ipv6.en = 1200 × "A"` → the copy overwrites the saved `lr`; on return
  the process dies with `SIGSEGV, si_addr=0x41414140`.

Observed in the terminal capture (`evidence/terminal-getportstatus.png`):

```
control: getPortStatus=200  httpd_alive=yes
trigger: getPortStatus=200  httpd_alive=no
  --- SIGSEGV {si_signo=SIGSEGV, si_code=1, si_addr=0x41414140} ---
```

## 4. Impact

- Unauthenticated stack overflow in the root web server.
- Saved return address / program counter control with a marker address.
- Denial of service of the management plane.
- No address leak, ROP chain or code execution was constructed.

## 5. Mitigation

- Restrict the management interface to a trusted LAN.
- Vendor fix pending: bound `GetValue` to the caller buffer size, cap the
  `wan.ipv6.en` value, and require authentication for `setcfm`/`getPortStatus`.

## 6. Evidence and limitations

- Dynamic: control/trigger on the vendor `httpd` under `qemu-arm-static`; crash
  signature `0x41414140`.
- The CFM write path itself (`setcfm` → `cfmd`) is not exercised in the chroot; the
  value is injected through the `GetValue` shim. The shim copies the analysed
  original behaviour, so the overflow occurs in the caller's frame.
- Not exercised: physical hardware, WAN-side reachability, ROP/PC control beyond the
  marker address.

## 7. Timeline

- 2026-12-01 — reproduced in the fixture; public advisory.

## 8. Credit

Liu Puzhennan (@qwq-nm), Chen Hui.

## 9. License

MIT — see `LICENSE`.

## Figures

Dynamic run and official vendor pages:

![Figure 1](evidence/terminal-getportstatus.png)

*Figure 1 — control keeps httpd alive; 1200-byte value kills it at `0x41414140`.*

![Figure 2](evidence/vendor-01-product-page.png)

*Figure 2 — Tenda official page (Tenda官网-AC18产品页-型号AC18).*

![Figure 3](evidence/vendor-02-download-center.png)

*Figure 3 — Tenda official page (Tenda官网-下载中心-搜索AC18-版本V15).*

![Figure 4](evidence/vendor-03-firmware-detail.png)

*Figure 4 — Tenda official page (Tenda官网-AC18下载详情页-版本V15).*

