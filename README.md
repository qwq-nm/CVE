# CVE advisories

Public advisories for vulnerabilities found during firmware and embedded-device
research. Each directory is self-contained: `README.md` (advisory), `LICENSE`, and —
where the finding was reproduced dynamically — `poc/` and `evidence/`.

| Entry | Product | Firmware / version | Weakness | CVSS v3.1 | Status |
|---|---|---|---|---|---|
| [CVE1](CVE1/) | TOTOLINK EX200 | — | CWE-121 stack buffer overflow, `setStaticDhcpConfig` (`comment`) | — | advisory only |
| [CVE2](CVE2/) | TOTOLINK EX200 | — | CWE-121 stack buffer overflow, `setWiFiAclAddConfig` (`macAddress`) | — | advisory only |
| [cve3](cve3/) | Tenda AC10U V1.0 | V15.03.06.48_multi_TDE01 | CWE-78 unauthenticated command injection, ATE service (UDP 7329) | 8.8 High | confirmed (emulation) |
| [CVE4](CVE4/) | Tenda AC10U V1.0 | V15.03.06.48_multi_TDE01 | CWE-306 / CWE-798 unauthenticated `telnetd` start + shipped root credential | 8.8 High | confirmed (emulation) |
| [CVE5](CVE5/) | TRENDnet TEW-751DR | 1.03B01 | CWE-78 unauthenticated command injection via UPnP GENA `CALLBACK` header | 7.5 High | confirmed on 751DR (script-generation replay); 752DRU shares the PHP files, 733GR shares `cgibin`, neither individually verified |
| [CVE6](CVE6/) | TRENDnet TEW-824DRU | 1.00b18 | CWE-78 stored command injection in System Log settings (+ CWE-121) | 6.8 Medium | confirmed (vendor CGI, emulation) |
| [CVE7](CVE7/) | ASUS RT-AC68U | 3.0.0.4.384_81049 | CWE-22 path traversal in AiDisk `create_sharedfolder` | 2.4 Low | confirmed (vendor httpd, emulation) |
| [CVE8](CVE8/) | TRENDnet TEW-751DR (733GR same binary) | 1.03B01 | CWE-121 unauthenticated stack overflow in `wfadev.cgi` (`SOAPAction`) | 7.5 High | confirmed crash (emulation); code execution not demonstrated |
| [CVE9](CVE9/) | TRENDnet TEW-751DR (733GR same binary) | 1.03B01 | CWE-78 unauthenticated command injection in `soap.cgi` (`service`) | 8.8 High | confirmed (emulation) |
| [CVE10](CVE10/) | D-Link DIR-820LW REVB | 2.03.B01 | CWE-121 pre-auth stack overflow in HNAP `GetDeviceSettings` element name | 8.1 High | confirmed crash + PC control (emulation) |
| [CVE11](CVE11/) | Tenda AC6 | V15.03.05.16 | CWE-78 unauthenticated command injection via `fast_setting_internet_set` (WAN `mac`/`staticIp`) | 8.8 High | confirmed (emulation) |
| [CVE12](CVE12/) | TOTOLINK EX200 | V5.2.3c.7200_B20190524 | CWE-787 unauthenticated global buffer overflow in `cstecgi.cgi` (`postapIpAddr`) | 6.5 Medium | confirmed conditional DoS (emulation) |
| [CVE13](CVE13/) | TOTOLINK EX200 | V5.2.3c.7200_B20190524 | CWE-918 unauthenticated MQTT broker redirection with response reflection (SSRF) | 6.1 Medium | confirmed (emulation) |
| [CVE14](CVE14/) | TOTOLINK EX200 | V5.2.3c.7200_B20190524 | CWE-121 unauthenticated stack overflow in MQTT topic handling (`cste_sub`) | 6.5 Medium | confirmed crash + PC control (emulation) |
| [CVE15](CVE15/) | Tenda AC18 | V15.03.05.19 | CWE-78 unauthenticated command injection via `wans.policy.*` (netctrl → iptables) | 8.8 High | confirmed (emulation) |
| [CVE16](CVE16/) | TOTOLINK EX200 | V5.2.3c.7200_B20190524 | CWE-306 unauthenticated `/tmp/loginAuth` removal degrades page auth (`setPasswordCfg`) | 6.4 Medium | partial: degradation dynamic, trigger static |
| [CVE17](CVE17/) | Tenda AC6 | V15.03.05.16 | CWE-78 unauthenticated command injection in the ATE service (UDP 7329) | 8.8 High | confirmed (emulation) |
| [CVE18](CVE18/) | TOTOLINK EX200 | V5.2.3c.7200_B20190524 | CWE-121 unauthenticated stack overflow in `setWiFiRepeaterConfig` (`apcliKey`, WEP branch) | 6.5 Medium | static only — dynamic not reproduced |
| [CVE19](CVE19/) | Tenda AC18 | V15.03.05.19(6318) | CWE-121 pre-auth stack overflow in `formGetPortStatus` (`wan.ipv6.en`) | 8.1 High | confirmed crash + PC control (fixture) |
| [CVE20](CVE20/) | Tenda AC18 | V15.03.05.19(6318) | CWE-121 pre-auth stack overflow in `formGetSysToolDDNS` (`adv.ddns1.pwd`) | 8.1 High | confirmed crash (fixture); submission held to 2026-12-02 |
| [CVE21](CVE21/) | Tenda AC18 | V15.03.05.19(6318) | CWE-121 pre-auth stack overflow in `formGetDhcpServer` (`dhcps.start`) | 8.1 High | confirmed crash (fixture); not submitted (same root cause) |
| [CVE22](CVE22/) | Tenda AC18 | V15.03.05.19(6318) | CWE-78 pre-auth command injection in `SetIPTVCfg` (`list`/`vlanId`) | 8.8 High | confirmed at sink (fixture); submission blocked by VulDB rate limit |
| [CVE23](CVE23/) | Tenda AC18 | V15.03.05.19(6318) | CWE-78 pre-auth command injection in `WriteFacMac` (`mac`) | 8.8 High | confirmed at sink (fixture); submission blocked by VulDB rate limit |
| [CVE24](CVE24/) | Tenda AC18 | V15.03.05.19(6318) | CWE-121 pre-auth stack overflow in `SetPptpServerCfg` (`startIp`/`endIp`) | 8.1 High | confirmed crash + PC control; queued (one AC18 per day) |
| [CVE25](CVE25/) | Tenda AC6 | V15.03.05.16 | CWE-121 pre-auth stack overflow in `SetPptpServerCfg` (`startIp`/`endIp`) | 8.1 High | confirmed crash + PC control; cross-model variant of CVE24, queued |
| [CVE26](CVE26/) | Tenda AC15 | V15.03.05.19 | CWE-121 pre-auth stack overflow in `WifiWpsOOB` (`index`) | 8.1 High | confirmed crash + PC control; queued |
| [CVE27](CVE27/) | Tenda AC15 | V15.03.05.19 | CWE-121 pre-auth stack overflow in `SetPptpServerCfg` (`startIp`/`endIp`) | 8.1 High | confirmed crash + PC control; submitted 2026-12-17 |
| [CVE28](CVE28/) | Tenda AC6 | V15.03.05.16 | CWE-78 pre-auth command injection in `SetIPTVCfg` (`list`/`vlanId`) | 8.8 High | confirmed at sink; cross-model variant of CVE22; submitted 2026-12-17 |
| [CVE29](CVE29/) | Tenda AC18 | V15.03.05.19(6318) | CWE-121 pre-auth stack overflow in `WifiWpsOOB` (`index`) | 8.1 High | confirmed crash + PC control; cross-model variant of CVE26; submitted 2026-12-17 |
| [CVE30](CVE30/) | Tenda AC6 | V15.03.05.16 | CWE-121 pre-auth stack overflow in `WifiWpsOOB` (`index`) | 8.1 High | confirmed crash + PC control; cross-model variant of CVE26; submitted 2026-12-17 |
| [CVE31](CVE31/) | Tenda AC6 | V15.03.05.16 | CWE-121 pre-auth stack overflow in `formGetDhcpServer` (`dhcps.start`) | 8.1 High | confirmed crash (fixture); cross-model variant of CVE21; submitted 2026-12-17 |
| [CVE32](CVE32/) | Tenda AC6 | V15.03.05.16 | CWE-121 pre-auth stack overflow in `formGetSysToolDDNS` (`adv.ddns1.pwd`) | 8.1 High | confirmed crash (fixture); cross-model variant of CVE20; submitted 2026-12-17 |
| [CVE33](CVE33/) | Tenda AC6 | V15.03.05.16 | CWE-121 pre-auth stack overflow in `formGetPortStatus` (`wan.ipv6.en`) | 8.1 High | confirmed crash (fixture); cross-model variant of CVE19; submitted 2026-12-17 |
| [CVE34](CVE34/) | Tenda AC15 | V15.03.05.19 | CWE-121 pre-auth stack overflow in `formGetDhcpServer` (`dhcps.start`) | 8.1 High | confirmed crash (fixture); cross-model variant of CVE21; submitted 2026-12-17 |
| [CVE35](CVE35/) | Tenda AC15 | V15.03.05.19 | CWE-121 pre-auth stack overflow in `formGetSysToolDDNS` (`adv.ddns1.pwd`) | 8.1 High | confirmed crash (fixture); cross-model variant of CVE20; submitted 2026-12-17 |
| [CVE36](CVE36/) | Tenda AC15 | V15.03.05.19 | CWE-121 pre-auth stack overflow in `formGetPortStatus` (`wan.ipv6.en`) | 8.1 High | confirmed crash (fixture); cross-model variant of CVE19; submitted 2026-12-17 |
| [CVE37](CVE37/) | TOTOLINK EX200 | V5.2.3c.7200_B20190524 | CWE-121 pre-auth stack overflow in `setCSTEInfo` (`aptopicurl`) | 6.5 Medium | confirmed saved-RA control; submitted 2026-12-17 |
| [CVE38](CVE38/) | Tenda AC9 | V15.03.05.14 | CWE-121 pre-auth stack overflow in `WifiWpsOOB` (`index`) | 8.1 High | confirmed crash + PC control; cross-model variant of CVE26; submitted 2026-12-17 |

Notes on evidence levels:

- **confirmed (emulation)** — the vulnerable vendor binary or script was executed in a
  QEMU user-mode chroot and produced the documented effect. Physical hardware was not
  used. Each advisory states exactly which hop was not exercised.
- **script-generation replay** (CVE5) — the vendor's PHP generated the shell script and
  the vendor's shell executed it; the PHP interpreter/timer hop on the device is
  established statically and is not claimed as executed.
- **advisory only** — static analysis without a dynamic reproduction in this repository.

All five advisories added in November 2026 (CVE5–CVE9) were submitted to VulDB between
2026-10-30 and 2026-11-03 (entries 1071896, 1067945, 1071804, 1067949, 1066878).

The December 2026 advisories were submitted to VulDB on 2026-12-01 and are awaiting
moderation: CVE10 → 1129621, CVE11 → 1129626, CVE12 → 1129627, CVE13 → 1129628,
CVE14 → 1129629, CVE15 → 1129630, CVE16 → 1129641 (partial: degradation dynamic, trigger static), CVE17 → 1129666, CVE19 → 1129705, CVE20 → 1129706, CVE21 → 1171325, CVE25 → 1171326, CVE26 → 1171327, CVE22 → 1171339, CVE23 → 1171340, CVE24 → 1171341, CVE18 → 1171348, CVE27 → 1171366, CVE28 → 1171368, CVE29 → 1171369, CVE30 → 1171370, CVE31 → 1171374, CVE32 → 1171375, CVE33 → 1171376, CVE34 → 1171377, CVE35 → 1171378, CVE36 → 1171379, CVE37 → 1171380, CVE38 → 1171381 (CVE18 is static only, not submitted). The 12-01 batch was accepted on 2026-12-16. A seventh entry (TOTOLINK EX200 `formLoginAuth.htm`
stack overflow, repository `totolink-ex200-formlogin-overflow`) was submitted the same
day as entry 1129619.
VulDB moderation takes weeks and entries stay non-public until accepted, so a site
search will not find them yet.

Entries are numbered in publication order. Local submission packages (with the full
Chinese/English report groups and CNVD forms where applicable) are tracked separately;
the advisory here is the authoritative public text.

## Scoring note

CVSS v3.1 base scores are recomputed from the published vector and checked against known
anchor vectors before publication. The `PR:H` weight is `0.27` when `S:U` and `0.50` when
`S:C`; swapping the two silently produces plausible-but-wrong scores.

- CVE6: `AV:A/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H` = **6.8 (Medium)** — re-verified.
- CVE7: impact narrowed to integrity only, because no availability impact was
  demonstrated; vector `C:N/I:L/A:N` = **2.4 (Low)** (an earlier draft used `A:L` and 3.5).

## Disclosure policy

- Findings are published only after the vendor or a CNA has been given the material,
  or after the coordinated-disclosure window has expired.
- No credential, persistence mechanism, or turnkey exploitation payload is published.
- Proof-of-concept code is limited to what is needed to verify the defect, and is
  marked with its authorization requirements.
- No personal information about the researcher is included.

## License

Each directory is released under the MIT License (see the `LICENSE` file in it).
