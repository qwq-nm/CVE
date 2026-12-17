# Tenda AC9 — Pre-Authentication Stack Buffer Overflow in `WifiWpsOOB` (`index`)

| Field | Value |
|---|---|
| **Product** | Tenda AC9 (AC1200 wireless router) |
| **Firmware** | V15.03.05.14 |
| **Platform** | ARM32 little-endian, uClibc |
| **Vulnerability class** | CWE-121 — Stack-based Buffer Overflow (`sprintf` with attacker string) |
| **Related weakness** | CWE-306 — Missing Authentication for Critical Function |
| **CVSS v3.1** | `CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:H` = **8.1 (High)** |
| **Authentication required** | None |
| **Attack vector** | Adjacent network (HTTP management interface) |
| **Impact** | Saved return address control (`pc = 0x41414140`) and denial of service of the root httpd |
| **Status** | Confirmed (vendor httpd under qemu-arm-static) |
| **CVE ID** | *Submitted — VulDB entry (2026-12-17)* |
| **Disclosure** | Public advisory (this repository) |

> **Cross-model note.** Same `formWifiWpsOOB` handler family as CVE26 (AC15),
> CVE29 (AC18) and CVE30 (AC6); identical 36-byte marker PC.

---

## 0. Repository layout

| Path | Content |
|---|---|
| `README.md` | This advisory |
| `poc/wifiwpsoob_overflow.py` | Sends the control and overflow requests |
| `evidence/transcript.txt` | Control / trigger status and crash |

---

## 1. Summary

`/goform/WifiWpsOOB/x.jpg` is reachable without a session cookie. `formWifiWpsOOB`
builds `sprintf(fp-0x1c, "%s;%s", index, "0")` into a short stack buffer whose saved
`pc` sits at `fp`; no stack canary. Control `index=1` returns 200 with httpd alive; a
36-byte index kills httpd with `SIGSEGV si_addr=0x41414140`.

## 2. Affected components

| Item | Value |
|---|---|
| Handler | `formWifiWpsOOB` (AC9 build) |
| Sink | `sprintf(fp-0x1c, "%s;%s", index, "0")` |
| Saved `pc` | ~32 bytes from the buffer |

## 3. Proof of concept

```
GET /goform/WifiWpsOOB/x.jpg?index=<36 bytes>
```

Observed (vendor httpd, qemu-arm-static):

```
control  index=1    http=200  alive=yes
i36      A*36       http=200  alive=no   si_addr=0x41414140
```

## 4. Impact

- Unauthenticated stack corruption in the root web server.
- Saved return address / program counter control.
- Denial of service of the management plane.
- No ROP chain or code execution was constructed.

## 5. Mitigation

- Restrict the management interface to a trusted LAN.
- Vendor fix pending: bound the `index` parameter, replace `sprintf` with a
  length-limited format, and require authentication for `WifiWpsOOB`.

## 6. Evidence and limitations

- Dynamic: control / trigger runs on the vendor `httpd`.
- Not exercised: physical hardware, WAN-side reachability, ROP beyond the marker PC.

## 7. Timeline

- 2026-12-17 — reproduced; advisory prepared and submitted.

## 8. Credit

Liu Puzhennan (@qwq-nm), Chen Hui.

## 9. License

MIT — see `LICENSE`.
