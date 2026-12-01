# TOTOLINK EX200 — Unauthenticated MQTT Broker Redirection with Response Reflection (SSRF)

| Field | Value |
|---|---|
| **Product** | TOTOLINK EX200 (300Mbps Wi-Fi range extender) |
| **Firmware** | V5.2.3c.7200_B20190524 |
| **Platform** | MIPS32 little-endian, uClibc; `cstecgi.cgi` under lighttpd |
| **Vulnerability class** | CWE-918 — Server-Side Request Forgery (SSRF) |
| **Related weakness** | CWE-306 — Missing Authentication for Critical Function; CWE-441 — Unintended Proxy |
| **CVSS v3.1** | `CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N` = **6.1 (Medium)** |
| **Authentication required** | None |
| **Attack vector** | Adjacent network (HTTP management interface); outbound TCP 1883 to an attacker-chosen host |
| **Impact** | The device connects to an attacker-chosen MQTT broker on port 1883 and reflects the broker's response back in the HTTP response body; the device publishes attacker-chosen topics/content under its fixed topic prefix |
| **Status** | Confirmed (reflection observed byte-for-byte in HTTP 200 responses) |
| **CVE ID** | *Requested — VulDB submission pending* |
| **Disclosure** | Public advisory (this repository) |

> **Scope note.** The vendor `cstecgi.cgi` and the firmware's `cs_broker` were executed
> in a QEMU MIPS user-mode chroot; the test broker and the HTTP client ran on loopback
> inside a private network namespace. No physical device and no third-party host was
> used.

---

## 0. Repository layout

| Path | Content |
|---|---|
| `README.md` | This advisory |
| `poc/mqtt_redirect.py` | Sets the broker address and shows the reflected response |
| `evidence/transcript.txt` | Control / reflection / topic-publish excerpts |

---

## 1. Summary

The management CGI `cstecgi.cgi` handles a JSON configuration branch that takes a
broker-address parameter and copies it into a 40-byte global buffer. The value is then
used as the MQTT broker host name and the device opens a TCP connection to **port
1883** of that host. The branch does not require a cookie, a session or any login
state: it is processed before the page authentication check in every login-state file
condition.

Two effects follow:

1. **Broker redirection / reflection.** When the target broker accepts an anonymous
   connection, the device subscribes and publishes under its fixed topic prefix. A
   message published by the broker on the response topic is returned **verbatim as the
   HTTP response body**. The device therefore acts as an MQTT read proxy for port 1883:
   an unauthenticated attacker can read MQTT responses from a host reachable by the
   device.
2. **Publish as the device.** The attacker can make the device publish attacker-chosen
   topics and payloads under `totolink/router/...` with the device's identity.

The reflection was observed in two independent runs (2026-11-26 and 2026-11-30):
HTTP `200`, `text/plain`, response body byte-identical to the injected MQTT message.
This is **not** a blind SSRF.

## 2. Affected components

| Item | Value |
|---|---|
| Firmware image SHA-256 | `9a31393b0009450cc0bdd491a301bd70695b47e4a386c8ac4149e97d4ef38ec4` |
| HTTP entry | `POST /cgi-bin/cstecgi.cgi` (JSON `topicurl`), no cookie |
| Broker client | firmware `cs_broker`; fixed remote port 1883 |
| Topic prefix | `totolink/router/<topicurl>` |

## 3. Proof of concept

```http
POST /cgi-bin/cstecgi.cgi HTTP/1.1
Host: <device>
Content-Type: application/json

{"topicurl":"<broker-host-or-ip>"}
```

The device connects to `<broker-host>:1883`. With an anonymous broker that answers on
the response topic, the HTTP response body contains the broker's message verbatim.

- Control: broker address pointing to the lab broker, no message published → HTTP 200,
  empty/benign body.
- Reflection: broker publishes `HELLO-FROM-BROKER` → HTTP 200, body equals
  `HELLO-FROM-BROKER` byte-for-byte.

## 4. Impact

- Unauthenticated SSRF limited to TCP 1883 (MQTT) of a host reachable from the device.
- Read of MQTT responses (confidentiality, limited by the target broker's policy).
- Publishing attacker-chosen topics/payloads under the device identity (integrity).
- No code execution and no credential theft are claimed; non-1883 protocols were not
  tested.

## 5. Mitigation

- Restrict the management interface to a trusted LAN.
- Vendor fix pending: require authentication for the broker configuration branch,
  validate the broker address against an allow-list, and do not reflect broker
  responses into HTTP output.

## 6. Evidence and limitations

- Dynamic: loopback broker + emulated `cstecgi.cgi`; reflection reproduced 2/2.
- Not exercised: physical hardware, WAN-side reachability, non-1883 protocols,
  authenticated brokers, TLS.

## 7. Timeline

- 2026-11-23 — finding traced; 2026-11-26 and 2026-11-30 — reflection re-tested.
- 2026-12-01 — public advisory.

## 8. Credit

Liu Puzhennan (@qwq-nm), Chen Hui.

## 9. License

MIT — see `LICENSE`.

## Figures

Dynamic run (vendor `cstecgi.cgi` + a loopback broker answering on the response topic):

![Figure 1](evidence/terminal-mqtt-reflect.png)

*Figure 1 — the unauthenticated request makes the device CONNECT/SUBSCRIBE to the attacker-chosen broker (`127.0.0.2:1883`); the broker PUBLISHes `{"proof":"sioth_reflect_20261201"}` on `totolink/router/s5/rce/R` and the device returns it verbatim as the HTTP response body (`Content-Length: 34`).*

Official vendor / product / version pages (captured 2026-11-30):

![Figure 2](evidence/vendor-01-global-home.png)

*Figure 2 — TOTOLINK global site.*

![Figure 3](evidence/vendor-02-ex200-product.png)

*Figure 3 — TOTOLINK EX200 product page.*

![Figure 4](evidence/vendor-03-support-download.png)

*Figure 4 — EX200 support/download page: firmware VN_V5.2.3c.7200_B20190524.*

![Figure 5](evidence/vendor-04-download-center.png)

*Figure 5 — TOTOLINK download center: EX200.*
