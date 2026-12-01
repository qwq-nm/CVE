# TOTOLINK EX200 — Unauthenticated Global Buffer Overflow in `cstecgi.cgi` (`postapIpAddr`)

| Field | Value |
|---|---|
| **Product** | TOTOLINK EX200 (300Mbps Wi-Fi range extender) |
| **Firmware** | V5.2.3c.7200_B20190524 |
| **Platform** | MIPS32 little-endian, uClibc; `cstecgi.cgi` under lighttpd |
| **Vulnerability class** | CWE-787 — Out-of-bounds Write |
| **Related weakness** | CWE-306 — Missing Authentication for Critical Function |
| **CVSS v3.1** | `CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H` = **6.5 (Medium)** (conditional availability impact; `A:L` = 4.3) |
| **Authentication required** | None |
| **Attack vector** | Adjacent network (HTTP management interface) |
| **Impact** | Out-of-bounds write in a global buffer; conditional denial of service. No PC/RA control, no code execution claimed |
| **Status** | Confirmed (dynamic: allocator-dependent crash inside `strcpy`) |
| **CVE ID** | *Requested — VulDB submission pending* |
| **Disclosure** | Public advisory (this repository) |

> **Scope note.** The vendor `cstecgi.cgi` binary was executed in a QEMU MIPS
> user-mode chroot behind the firmware's own lighttpd. No physical device and no
> third-party host was used.

---

## 0. Repository layout

| Path | Content |
|---|---|
| `README.md` | This advisory |
| `poc/postapipaddr_overflow.py` | Sends the control and overflow requests |
| `evidence/transcript.txt` | Control / partial-overwrite / crash transcripts |

---

## 1. Summary

`cstecgi.cgi` handles the `postapIpAddr` setting without authentication. The handler
copies the supplied value with an unbounded string copy into a **global** buffer
(`mac_md5`), and a second copy writes into the adjacent `upd` structure. Because the
destination is in `.bss` rather than on the stack, the overflow corrupts adjacent
globals first; whether the process crashes depends on the allocator and on how the
corrupted globals are later used.

With a value made of 40 `A` + 40 `M` + 8 `U`, the `M` bytes are observed in `mac_md5`
and the `U` bytes in the first 8 bytes of `upd`, which confirms both copies are
unbounded. A very long value (262144 `Z`) crashes inside the libc `strcpy`
(`SIGSEGV`). The saved return address is not reachable from this buffer, so no control
flow hijack is claimed.

## 2. Affected components

| Item | Value |
|---|---|
| Firmware image SHA-256 | `9a31393b0009450cc0bdd491a301bd70695b47e4a386c8ac4149e97d4ef38ec4` |
| Binary | `web_cste/cgi-bin/cstecgi.cgi` |
| Handler | `postapIpAddr` |
| Destination | global `mac_md5`, adjacent `upd` |

## 3. Proof of concept

```http
POST /cstecgi.cgi HTTP/1.1
Host: <device>
Content-Type: application/x-www-form-urlencoded
Content-Length: <n>

topicurl=setApCfg&postapIpAddr=<value>
```

- Control: `postapIpAddr=127.0.0.3` → normal response, no corruption.
- Partial overwrite: `40*A + 40*M + 8*U` → `mac_md5` fully `M`, `upd[0..7]` = `U`.
- Crash: `262144*Z` → `SIGSEGV` inside libc `strcpy`.

## 4. Impact

- Unauthenticated out-of-bounds write in the device's global state.
- Conditional denial of service (allocator- and state-dependent).
- No saved-return-address control, no code execution.

## 5. Mitigation

- Restrict the management interface to a trusted LAN.
- Vendor fix pending: bound the copy to the size of `mac_md5` / `upd`, validate the
  `postapIpAddr` value length and syntax, and require authentication for
  `cstecgi.cgi` settings.

## 6. Evidence and limitations

- Dynamic: control, partial-overwrite and crash runs in the same emulated
  `lighttpd`/`cstecgi.cgi` environment; crash reproduced 2/2.
- Not exercised: physical hardware, WAN-side reachability, kernel/driver paths.
- The corrupted globals' full effect on device behaviour was not enumerated.

## 7. Timeline

- 2026-11-25 — finding reproduced in local emulation.
- 2026-12-01 — public advisory.

## 8. Credit

Liu Puzhennan (@qwq-nm), Chen Hui.

## 9. License

MIT — see `LICENSE`.

## Figures

Dynamic run (vendor `cstecgi.cgi` under qemu-mips-static with gdb-multiarch, private netns):

![Figure 1](evidence/terminal-postapipaddr.png)

*Figure 1 — control `127.0.0.3` leaves `mac_md5="00"`/`upd=0`; trigger `40*A+40*M+8*U` leaves `mac=0x4d4d4d4d` and `upd=0x55555555`; the 262144-byte value faults in libc `strcpy` (`pc=0x2b31dd0c`, `ra=0x406d64`).*

Official vendor / product / version pages (captured 2026-11-30):

![Figure 2](evidence/vendor-01-global-home.png)

*Figure 2 — TOTOLINK global site.*

![Figure 3](evidence/vendor-02-ex200-product.png)

*Figure 3 — TOTOLINK EX200 product page.*

![Figure 4](evidence/vendor-03-support-download.png)

*Figure 4 — EX200 support/download page: firmware VN_V5.2.3c.7200_B20190524.*

![Figure 5](evidence/vendor-04-download-center.png)

*Figure 5 — TOTOLINK download center: EX200.*
