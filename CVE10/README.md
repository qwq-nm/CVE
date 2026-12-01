# D-Link DIR-820LW REVB — Pre-Authentication Stack Buffer Overflow in HNAP `GetDeviceSettings`

| Field | Value |
|---|---|
| **Product** | D-Link DIR-820LW REVB (DIR-820L family, HNAP stack) |
| **Firmware** | 2.03.B01 |
| **Platform** | MIPS32 little-endian, uClibc, `hnap`/`soap.cgi` HTTP service |
| **Vulnerability class** | CWE-121 — Stack-based Buffer Overflow |
| **Related weakness** | CWE-306 — Missing Authentication for Critical Function (the HNAP `GetDeviceSettings` action is unauthenticated) |
| **CVSS v3.1** | `CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:H` = **8.1 (High)** |
| **Authentication required** | None |
| **Attack vector** | Adjacent network (HTTP, TCP 80) |
| **Impact** | Unauthenticated denial of service; saved return address controllable (`pc = ra = 0x41414141`); code execution not demonstrated |
| **Status** | Confirmed (crash and PC control in QEMU user-mode emulation) |
| **CVE ID** | *Requested — VulDB submission pending* |
| **Disclosure** | Public advisory (this repository) |

> **Scope note.** Only the DIR-820LW REVB / 2.03.B01 image was analysed. The emulation
> ran the vendor `hnap` binary inside a QEMU MIPS user-mode chroot behind a lab HTTP
> bridge; the bridge is not published. On a real device the request is a plain HTTP
> `POST` to `/HNAP1/`.

---

## 0. Repository layout

| Path | Content |
|---|---|
| `README.md` | This advisory |
| `poc/hnap_overflow.py` | Sends the control request and the overflowing element name |
| `evidence/transcript.txt` | Control / trigger / boundary transcript with return-address values |

---

## 1. Summary

The DIR-820LW HNAP endpoint `/HNAP1/` accepts SOAP requests and dispatches on the
`SOAPACTION` header. The `http://purenetworks.com/HNAP1/GetDeviceSettings` action is
processed **before** any authentication check: a request without `Cookie` or
`Authorization` returns `200` and the device settings document. Other actions such as
`GetWanSettings` still return `401`, which shows the authentication layer itself is
present but not applied to this action.

The `GetDeviceSettings` parser copies element names from the SOAP body into a
fixed-size stack buffer without a length check. An element name of 223 bytes already
crashes the process; from 255 bytes the saved return-address slot is overwritten, and
from 264 bytes the saved return address can be filled completely with attacker bytes.
With 300 or 1024 bytes the process returns into `0x41414141` (`pc = ra`), i.e. control
of the saved program counter is demonstrated.

The HTTP body limit is `0x10000` bytes (65507 bytes accepted, 65544 rejected).
`text/xml` and `text/plain` bodies are parsed; `application/xml` is not.

## 2. Affected components

| Item | Value |
|---|---|
| Firmware | DIR-820LW REVB, 2.03.B01 |
| Service | `/HNAP1/` SOAP dispatcher (`GetDeviceSettings`) |
| Authentication | none for `GetDeviceSettings`; `GetWanSettings` returns 401 |

## 3. Root cause

The SOAP element-name token is measured only against the input buffer, not against the
destination. The copy into the stack frame therefore runs past the buffer into the
saved frame pointer and saved return address. There is no stack canary in the binary.

## 4. Proof of concept

```http
POST /HNAP1/? HTTP/1.1
Host: <device>
SOAPACTION: "http://purenetworks.com/HNAP1/GetDeviceSettings"
Content-Type: text/xml
Content-Length: <n>

<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">
  <soap:Body>
    <AAAAAAAA...>   <!-- element name, 264+ bytes -->
  </soap:Body>
</soap:Envelope>
```

- Control: valid `GetDeviceSettings` request → `200`, no crash.
- 223-byte element name → crash.
- 264-byte element name → saved return address fully controlled.
- 300 / 1024-byte element name → `pc = ra = 0x41414141`.

`poc/hnap_overflow.py` reproduces the control and trigger requests against a lab
instance or an authorized device.

## 5. Impact

- Unauthenticated remote denial of service of the HNAP service.
- Saved return address / program counter control (marker address `0x41414141`).
- No address leak, no ROP chain and no code execution were demonstrated.

## 6. Mitigation

- Restrict the management interface to a trusted LAN; do not expose HNAP to WAN.
- Vendor fix pending: enforce authentication before parsing `GetDeviceSettings` and
  bound element-name length at the parser.

## 7. Evidence and limitations

- Dynamic evidence: QEMU MIPS user-mode emulation of the vendor `hnap` binary;
  control request `200`, trigger requests crash with `pc = 0x41414141`.
- Not exercised: physical hardware, WAN-side reachability, kernel/driver paths,
  full boot chain, ASLR behaviour on the device.
- Code execution was not constructed.

## 8. Timeline

- 2026-11-27 — finding traced and reproduced in local emulation.
- 2026-12-01 — public advisory.

## 9. Credit

Liu Puzhennan (@qwq-nm), Chen Hui.

## 10. License

MIT — see `LICENSE`.

## Figures

Official vendor / product / version pages (captured 2026-11-30, screenshots keep the browser address bar and page title):

![Figure 1](evidence/vendor-01-support-version.png)

*Figure 1 — D-Link official support page: DIR-820LW REVB, firmware 2.03.B01 (TC).*

![Figure 2](evidence/vendor-02-product-revb.png)

*Figure 2 — D-Link official support page: DIR-820LW REVB product entry.*

![Figure 3](evidence/vendor-03-cn-product.png)

*Figure 3 — D-Link China support site: DIR-820LW product page.*
