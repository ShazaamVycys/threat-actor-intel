# Vulnerability radar — 2026-12-02T20:07Z


New public PoCs/exploits this run (critical or tied to a tracked actor/incident; critical = CVSS 9+ published in the last year): 2 highlighted CVE(s), 8 other critical. Critical or tracked CVEs newly likely-exploited (EPSS >= 0.5, not on KEV): 0. Not listed: {'critical but published over a year ago, no tracked actor/incident': 9, 'not critical, no tracked actor/incident': 29}.

> PoC repositories are unvetted and are often fake or malicious. They are listed as a signal only: never run them.

## Highlighted (tied to a tracked actor or incident, or critical and actively exploited: CISA KEV or CISA-reported exploitation)

- **[CVE-2026-102895](https://www.cve.org/CVERecord?id=CVE-2026-102895)** gpustack gpustack — GPUStack: Authentication bypass via trusted loopback source (reverse-proxy TCP peer or X-GPUStack-Real-IP header) grants unauthenticated adm · CVSS 9.8 · EPSS 0.2014 · _CISA KEV 2026-11-09; CISA ADP: exploitation active_ — [GitHub](https://github.com/i2319900-netizen/dz10python)
- **[CVE-2026-24858](https://www.cve.org/CVERecord?id=CVE-2026-24858)** Fortinet FortiWeb — An Authentication Bypass Using an Alternate Path or Channel vulnerability [CWE-288] vulnerability in Fortinet FortiAnalyzer 7.6.0 through 7. · CVSS 9.4 · EPSS 0.8659 · _CISA KEV 2026-01-27; CISA ADP: exploitation active_ — [GitHub](https://github.com/PARTSI14/maritime-fortigate-it-ot-detections)

## Other critical CVEs with new PoCs/exploits

- **[CVE-2026-137182](https://www.cve.org/CVERecord?id=CVE-2026-137182)** tinyauthapp tinyauth — Tinyauth: Nginx authentication bypass via spoofed X-Original-URL header · CVSS 9.1 · EPSS 0.0082 — [GitHub](https://github.com/googlesky/CVE-2026-137182)
- **[CVE-2026-140004](https://www.cve.org/CVERecord?id=CVE-2026-140004)** faye websocket-driver-node — websocket-driver: Message corruption and denial of service triggered by crafted client message · CVSS 9.1 · EPSS 0.0064 — [GitHub](https://github.com/googlesky/CVE-2026-140004)
- **[CVE-2026-46495](https://www.cve.org/CVERecord?id=CVE-2026-46495)** OpenIdentityPlatform OpenDJ — OpenDJ Pre-Auth RCE via Java Deserialization in JMX RMI · CVSS 9.2 · EPSS 0.0073 — [GitHub](https://github.com/CXu0630/CVE-2026-46495_OpenDJ_RCE_Proof-of-Concept)
- **[CVE-2026-137189](https://www.cve.org/CVERecord?id=CVE-2026-137189)** datalayer jupyter-mcp-server — Jupyter MCP Server: Host-header spoof bypasses the CVE-2026-77359/GHSA-9x8x-crjq-g64h fix · CVSS 9.3 · EPSS 0.0044 — [GitHub](https://github.com/googlesky/CVE-2026-137189)
- **[CVE-2026-137199](https://www.cve.org/CVERecord?id=CVE-2026-137199)** moxystudio node-cross-spawn — cross-spawn: Command injection on Windows when spawning batch files · CVSS 9.2 · EPSS 0.0109 — [GitHub](https://github.com/googlesky/CVE-2026-137199)
- **[CVE-2026-135388](https://www.cve.org/CVERecord?id=CVE-2026-135388)** pion dtls — Pion DTLS: DTLS handshake signature scheme confusion allows peer impersonation · CVSS 9.1 · EPSS 0.0035 — [GitHub](https://github.com/googlesky/CVE-2026-135388)
- **[CVE-2025-13342](https://www.cve.org/CVERecord?id=CVE-2025-13342)** shabti Frontend Admin by DynamiApps — Frontend Admin by DynamiApps <= 3.28.20 - Unauthenticated Arbitrary Options Update · CVSS 9.8 · EPSS 0.0235 — [GitHub](https://github.com/Jonathan1010/CVE-2025-13342)
- **[CVE-2025-13486](https://www.cve.org/CVERecord?id=CVE-2025-13486)** hwk-fr Advanced Custom Fields: Extended — Advanced Custom Fields: Extended 0.9.0.5 - 0.9.1.1 - Unauthenticated Remote Code Execution in prepare_form · CVSS 9.8 · EPSS 0.6860 — [GitHub](https://github.com/Jonathan1010/CVE-2025-13486)
