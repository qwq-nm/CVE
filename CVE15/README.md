# Tenda AC18 — Unauthenticated Command Injection via `wans.policy.*` (netctrl)

| Field | Value |
|---|---|
| **Product** | Tenda AC18 (AC1900 wireless router) |
| **Firmware** | V15.03.05.19 |
| **Platform** | MIPS32 little-endian, uClibc |
| **Vulnerability class** | CWE-78 — Improper Neutralization of Special Elements used in an OS Command |
| **Related weakness** | CWE-306 — Missing Authentication for Critical Function (CFM write via `/goform/setcfm`) |
| **CVSS v3.1** | `CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` = **8.8 (High)** |
| **Authentication required** | None |
| **Attack vector** | Adjacent network (HTTP management interface) |
| **Impact** | Command execution as **root** (netctrl context) |
| **Status** | Confirmed (dynamic: `execve` capture and marker file) |
| **CVE ID** | *Requested — VulDB submission pending* |
| **Disclosure** | Public advisory (this repository) |

> **Scope note.** The vendor `httpd`, `cfmd` and `netctrl` binaries were executed in a
> QEMU MIPS user-mode chroot. No physical device and no third-party host was used.

---

## 0. Repository layout

| Path | Content |
|---|---|
| `README.md` | This advisory |
| `poc/policy_injection.py` | Writes the policy fields and triggers netctrl |
| `evidence/transcript.txt` | Control / trigger excerpts with `execve` capture |

---

## 1. Summary

`/goform/setcfm/x.jpg` accepts `nameN`/`valueN` pairs **without a session cookie** and
stores them in the CFM configuration. The policy keys `wans.policy.listnum` and
`wans.policy.listN` are later read by `netctrl` (`0x15a78`), split with `sscanf`
(`0x15d34`/`0x15d50`) into `start`/`end`/`dst`, and copied into the policy array.
`tpi_set_user_policy` (libtpi `0xfaf4`) interpolates the values into an `iptables`
command:

```
iptables -t nat ... --src-range <start>-<end> ...
```

Neither value is validated as an IP address nor shell-escaped, and `doSystemCmd`
(libcommon `0x40f0`) runs the result through `system()`. The `netctrl` process runs as
root.

## 2. Affected components

| Item | Value |
|---|---|
| Entry | `GET /goform/setcfm/x.jpg?name0=wans.policy.listnum&value0=1&name1=wans.policy.list1&value1=<start>,<end>,<dst>` |
| Consumer | `netctrl` `0x15a78` |
| Sink | `tpi_set_user_policy` → `iptables ... --src-range %s-%s` → `doSystemCmd` → `system()` |

## 3. Proof of concept

```
name0=wans.policy.listnum  value0=1
name1=wans.policy.list1    value1=`touch /tmp/ac18-policy`,192.168.0.20,192.168.0.0/24
```

- Control: `192.168.0.10,192.168.0.20,...` → `rc=0`, no marker, `--src-range` is a
  literal IP range.
- Trigger: backtick payload in `start` → `rc=0`, marker created, `execve` line keeps
  the backticks; `iptables` reports `Bad value for --src-range` while the injected
  command has already run.

## 4. Impact

- Unauthenticated command execution as root in the netctrl context.
- Read files, alter configuration, start/stop services.
- The iptables rule itself does not take effect in the L2 emulation (no kernel); RCE
  beyond command execution is not claimed.

## 5. Mitigation

- Restrict the management interface to a trusted LAN.
- Vendor fix pending: validate `start`/`end` as IP addresses, escape shell
  metacharacters, and require authentication for `/goform/setcfm`.

## 6. Evidence and limitations

- Dynamic: control and trigger runs in the same emulated environment; marker created
  2/2; `execve` captured.
- Not exercised: physical hardware, kernel netfilter, WAN-side reachability.

## 7. Timeline

- 2026-11-27 — finding reproduced.
- 2026-12-01 — public advisory.

## 8. Credit

Liu Puzhennan (@qwq-nm), Chen Hui.

## 9. License

MIT — see `LICENSE`.

## Figures

Official vendor / product / version pages (captured 2026-11-30, screenshots keep the browser address bar and page title):

![Figure 1](evidence/vendor-01-product-page.png)

*Figure 1 — Tenda official site: AC18 product page.*

![Figure 2](evidence/vendor-02-download-center.png)

*Figure 2 — Tenda download center: AC18, V15.03.05.19.*

![Figure 3](evidence/vendor-03-firmware-detail.png)

*Figure 3 — Tenda firmware detail page: AC18 V15.03.05.19.*
