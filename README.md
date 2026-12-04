# D-Link DIR-1260 anweb sysutils OS Command Injection

Reproduction of **CVE-2026-135788** on D-Link **DIR-1260 4.5.2 (NON4RU)**.

This is an **additional affected product**, not a new vulnerability: the same `anweb` `sysutils` code path was disclosed for DIR-X1860 in CVE-2026-135788 and for DIR-620S in CVE-2026-138102.

- [中文 write-up (README_zh.md)](README_zh.md)
- Firmware: `DIR_1260_MT7621D_NON4RU_4.5.2_release.bin`
- Firmware SHA-256: `a7455b914543860feb722b982a7afc510d3857575acace4774b7801cd037e3a3`
- anweb MD5: `34681cbe17522629f0ac012d14e7f62d`
- CVSS 3.1: 9.9 (`AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H`)

> This is a reproduction write-up for an already-public vulnerability. It does not claim a new CVE for DIR-1260.
