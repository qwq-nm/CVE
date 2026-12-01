# Tenda AC6 — Unauthenticated OS Command Injection in the ATE Service (UDP 7329)

| Field | Value |
|---|---|
| **Product** | Tenda AC6 (AC1200 wireless router) |
| **Firmware** | V15.03.05.16 (`US_AC6V1.0BR_V15.03.05.16_multi_TD01`) |
| **Platform** | MIPS32 little-endian, uClibc |
| **Vulnerability class** | CWE-78 — Improper Neutralization of Special Elements used in an OS Command |
| **Related weakness** | CWE-306 — Missing Authentication for Critical Function (ATE start + UDP service) |
| **CVSS v3.1** | `CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` = **8.8 (High)** |
| **Authentication required** | None |
| **Attack vector** | Adjacent network (HTTP to start ATE, then UDP/7329) |
| **Impact** | Arbitrary command execution as **root** (httpd context) |
| **Status** | Confirmed (dynamic: `execve` captured, marker file created) |
| **CVE ID** | *Requested — VulDB submission pending* |
| **Disclosure** | Public advisory (this repository) |

> **Scope note.** The vendor `httpd` was executed in a QEMU MIPS user-mode chroot with
> the firmware's own libraries. No physical device and no third-party host was used.
> This is the AC6 variant of the ATE service family; an earlier entry (`cve3`) covers
> the AC10U build, which shares the ATE design but uses a different binary.

---

## 0. Repository layout

| Path | Content |
|---|---|
| `README.md` | This advisory |
| `poc/ate_cmdi.py` | Starts ATE over HTTP and sends the UDP payload |
| `evidence/transcript.txt` | Control / trigger excerpts with `execve` capture |

---

## 1. Summary

`/goform/ate` is reachable **without a session cookie**: `R7WebsSecurityHandler`
(`0x2f1c0`) compares the URL prefix `/goform/ate` (11 bytes) and returns "allowed"
before the cookie/session check. The handler `TendaAte` (`0x6c438`) starts the ATE
manufacturing service, which binds **UDP/7329** on all interfaces
(`ate_main_handle`, `0x6b990`/`0x6ba6c`).

The ATE text protocol tokenises the datagram and dispatches it through a 28-entry
command table (`g_ate_cmds`, stride `0x34`). The `wlctrl set` handler
(`ate_wlctrl_set`, `0x6b1ac`) splits its argument on `;` and runs each segment through
`doSystemCmd` (`0x6b244`), which reaches `system()` in libcommon (`0x45ac`). The httpd
process runs as root inside the firmware chroot.

## 2. Affected components

| Item | Value |
|---|---|
| Firmware image SHA-256 | `3c0168ba8ab89397314f59ae3fc108e25e30d941f7b93c83392e204280c7a8fc` |
| Auth hook | `R7WebsSecurityHandler` (`0x2f1c0`), prefix `/goform/ate` |
| ATE start | `TendaAte` (`0x6c438`) |
| UDP service | `ate_main_handle` (`0x6b990`), bind `INADDR_ANY:7329` |
| Sink | `ate_wlctrl_set` (`0x6b1ac`) → `doSystemCmd` → `system()` |

## 3. Proof of concept

```http
GET /goform/ate HTTP/1.1
Host: <device>
```

Then send a UDP datagram to port 7329:

```
wlctrl set ;touch /tmp/ac6-ate-marker;
```

- Control: without the HTTP request the port is closed and nothing executes; with ATE
  started but no datagram, no marker. A cookie-less request to
  `/goform/AdvGetLanIp` still returns `302`, showing the bypass is specific to
  `/goform/ate`.
- Trigger: the datagram returns `success`, `execve("/bin/sh", {"sh","-c","touch
  /tmp/ac6-ate-marker"})` is captured under `qemu -strace`, and the marker file is
  created. httpd stays alive.

## 4. Impact

- Unauthenticated command execution as root in the httpd context.
- Read files, alter configuration, start/stop services, write persistence locations.
- No reverse shell or persistence was established; a full RCE chain is not claimed.

## 5. Mitigation

- Restrict the management interface and UDP/7329 to a trusted LAN.
- Vendor fix pending: require authentication for `/goform/ate`, bind the ATE service to
  loopback only, and stop passing ATE arguments to `system()`.

## 6. Evidence and limitations

- Dynamic: control 8/8 and trigger 6/6 in the same emulated `httpd`; `execve` capture
  and marker verification.
- Not exercised: physical hardware, WAN-side reachability, kernel/driver paths.

## 7. Timeline

- 2026-11-30 — reproduced in local emulation.
- 2026-12-01 — public advisory.

## 8. Credit

Liu Puzhennan (@qwq-nm), Chen Hui.

## 9. License

MIT — see `LICENSE`.

## Figures

Official vendor / product / version pages (captured 2026-11-30):

![Figure 1](evidence/vendor-01-product-page.png)

*Figure 1 — Tenda official page (01_Tenda官网_AC6产品支持页_CN).*

![Figure 2](evidence/vendor-02-firmware-v15.03.05.16.png)

*Figure 2 — Tenda official page (02_Tenda官网_AC6_V1).*

![Figure 3](evidence/vendor-03-firmware-detail.png)

*Figure 3 — Tenda official page (03_Tenda官网_AC6v1).*

![Figure 4](evidence/vendor-04-download-name.png)

*Figure 4 — Tenda official page (04_Tenda官网_固件详情_下载文件名).*

