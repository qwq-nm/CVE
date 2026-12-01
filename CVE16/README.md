# TOTOLINK EX200 — Unauthenticated Login-State Removal Degrades Page Authentication (`setPasswordCfg`)

| Field | Value |
|---|---|
| **Product** | TOTOLINK EX200 (300Mbps Wi-Fi range extender) |
| **Firmware** | V5.2.3c.7200_B20190524 |
| **Platform** | MIPS32 little-endian, uClibc; `cstecgi.cgi` + lighttpd `userloginAuth` |
| **Vulnerability class** | CWE-306 — Missing Authentication for Critical Function |
| **Related weakness** | CWE-284 — Improper Access Control (login-state file as the only gate) |
| **CVSS v3.1** | `CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` = **6.4 (Medium)** |
| **Authentication required** | None |
| **Attack vector** | Adjacent network (HTTP management interface) |
| **Impact** | The `/tmp/loginAuth` gate file is deleted by an unauthenticated request; the lighttpd auth hook then allows every **existing** `.asp/.htm/.dat` file, exposing the admin pages without login |
| **Status** | **Partially confirmed** — the degradation half is reproduced dynamically; the trigger half is traced statically (the CGI needs device runtime state that the lab chroot does not provide) |
| **CVE ID** | *Requested — VulDB submission pending* |
| **Disclosure** | Public advisory (this repository) |

> **Scope note.** This entry is deliberately marked *partially confirmed*. The
> authentication-hook behaviour was reproduced with the vendor `lighttpd` in a QEMU
> MIPS user-mode chroot (control / degraded / restored). The unauthenticated
> `setPasswordCfg` trigger is a static trace of `system.so`; executing `cstecgi.cgi`
> standalone crashes in the lab because the CGI expects the device's shared-memory
> configuration service, so that half is **not** claimed as dynamically executed.

---

## 0. Repository layout

| Path | Content |
|---|---|
| `README.md` | This advisory |
| `poc/check_degradation.sh` | Control / degraded / restored HTTP checks against a lab instance |
| `evidence/transcript.txt` | Observed status codes and the static trace addresses |

---

## 1. Summary

Page authentication in the EX200 web UI is driven by a single file, `/tmp/loginAuth`.
`userloginAuth` (`0x40eff8`) calls `stat64("/tmp/loginAuth")`:

- **regular file** → `checkLoginUser` → non-whitelisted pages return `302`;
- **missing (or a directory)** → the non-directory branch (`0x40f1c8`) calls
  `0x40ec8c("/web_cste/", 0, <last segment>)`, which walks the document root and
  returns "found" for **any existing file**; the hook then returns 0 (allow).

On the other side, `system.so : setPasswordCfg` (`0x2994`) reads `admuser`, `admpass`
and `oldadmpass` with `websGetVar` and — crucially — the `strcmp(admpass, "admin")`
at `0x2c38` runs on **both** the old-password success path (`0x2b6c`) and the
old-password failure path (`0x2ba0`), both branching to `0x2c3c`:

- `admpass == "admin"` → `0x2c64 CsteSystem("rm -rf /tmp/loginAuth 2>/dev/null")`;
- otherwise → `0x2c80 CsteSystem("echo 0 > /tmp/loginAuth")`.

So a single unauthenticated JSON request with `admpass=admin` and **any** wrong
`oldadmpass` deletes the gate file even though the password change itself fails
(`reserv=0`). When `configFlag` (MIB `0x1778`) is `0`, the old-password check is
skipped and the administrator password is additionally rewritten to `admin`.

## 2. Affected components

| Item | Value |
|---|---|
| Firmware image SHA-256 | `9a31393b0009450cc0bdd491a301bd70695b47e4a386c8ac4149e97d4ef38ec4` |
| Trigger | `system.so setPasswordCfg` (`0x2994`), reachable from `cstecgi.cgi` |
| Gate | `lighttpd userloginAuth` (`0x40eff8`), `stat64("/tmp/loginAuth")` |
| Document-root check | `0x40ec8c` recursive file existence |

## 3. Proof of concept

```
POST /cgi-bin/cstecgi.cgi HTTP/1.1
Content-Type: application/json

{"topicurl":"setting/setPasswordCfg","admuser":"admin","admpass":"admin","oldadmpass":"wrong"}
```

The same topic can be delivered over MQTT to the local broker
(`totolink/router/setting/setPasswordCfg`).

Observed authentication-hook behaviour (vendor `lighttpd`, QEMU MIPS user-mode
chroot, `/tmp/loginAuth` toggled by hand):

| `/tmp/loginAuth` | `GET /home.asp` | `GET /config.dat` |
|---|---|---|
| present | `302` | `302` |
| absent | `200` | `404` (request reached the filesystem; the runtime file is not present in the lab rootfs) |
| restored | `302` | `302` |

## 4. Impact

- Unauthenticated removal of the only page-authentication gate.
- Every existing `.asp/.htm/.dat` file under the document root becomes readable
  without a session (admin UI, and on a real device the runtime `config.dat` symlink
  to `/var/config.dat`, which holds the administrator password, Wi-Fi PSK and WAN
  credentials).
- When `configFlag == 0`, the administrator password is also rewritten to `admin`
  (management-plane takeover).
- No code execution is claimed.

## 5. Mitigation

- Restrict the management interface to a trusted LAN.
- Vendor fix pending: require authentication for `setPasswordCfg`, do not delete the
  login-state file on a failed password change, and stop treating file existence as
  an authentication decision.

## 6. Evidence and limitations

- Dynamic: `lighttpd` control / degraded / restored sequence (status codes above),
  reproduced in a private user+network namespace.
- Static: `system.so` and `lighttpd` disassembly trace (addresses above).
- Not executed: `cstecgi.cgi` end-to-end (the CGI requires the device's shared-memory
  configuration service and crashes in the lab), physical hardware, `/var/config.dat`
  contents.

## 7. Timeline

- 2026-12-01 — degradation reproduced; trigger traced; public advisory.

## 8. Credit

Liu Puzhennan (@qwq-nm), Chen Hui.

## 9. License

MIT — see `LICENSE`.

## Figures

Dynamic run (vendor `lighttpd`, qemu-mips-static, private user+network namespace):

![Figure 1](evidence/terminal-loginauth-gate.png)

*Figure 1 — `/tmp/loginAuth` present → `/home.asp` 302; removed → 200; restored → 302. The `/config.dat` 404 shows the request reached the filesystem after the gate was removed.*

Official vendor / product / version pages (captured 2026-11-30):

![Figure 2](evidence/vendor-01-global-home.png)

*Figure 2 — TOTOLINK global site.*

![Figure 3](evidence/vendor-02-ex200-product.png)

*Figure 3 — TOTOLINK EX200 product page.*

![Figure 4](evidence/vendor-03-support-download.png)

*Figure 4 — EX200 support/download page: firmware VN_V5.2.3c.7200_B20190524.*

![Figure 5](evidence/vendor-04-download-center.png)

*Figure 5 — TOTOLINK download center: EX200.*
