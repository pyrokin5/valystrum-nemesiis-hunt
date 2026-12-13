# Sources and how they are checked

This page lists every source behind the indicators and checks in this repository, how each
one is used, and the rules for trusting it. Nothing here was taken from memory or from a
single summary: each page or file was downloaded and compared with the script.

**Last verified: 2026-12-13 (ninth pass, release 2.7.0):** the Sploitus list for CVE-2026-142748 (100 entries of 2026-12-11 and 2026-12-12) was reviewed, and the 13 detection, hunting and lab repositories on it were read through the GitHub API at fixed commits. Four ideas were taken from them (see [Community detection packs](#community-detection-packs)). No new indicator values.

**Last verified: 2026-12-12 (eighth pass, release 2.6.0):** for the indicator export, release checks and deployment notes, Microsoft Learn's pages on Defender for Endpoint indicators (overview, import, IP and domain, file), Intune Win32 apps, Azure Arc Run Command and `Invoke-Command` / `New-PSSessionOption` (5.1), the STIX 2.1 specification, GitHub's pages on immutable releases, release verification, artifact attestations, rulesets, workflow permissions and Dependabot, the README files of `actions/attest`, `actions/attest-build-provenance` and `ossf/scorecard-action`, the `gh` manual pages, the PSScriptAnalyzer compatibility rules, InjectionHunter, the GitHub runner images and the Citation File Format were read on 2026-12-12. The seventh-pass deployment pages were checked again. No indicator changes.

**Last verified: 2026-12-12 (seventh pass, release 2.5.0):** for the fleet options, Microsoft Learn's pages on Intune platform scripts and Remediations, ConfigMgr Run Scripts and Defender Live Response (portal and API), Velociraptor's pages on hunting and resource limits, N-able's script FAQ, the JSON Lines format and GitHub's REST API pages on releases and rate limits were read on 2026-12-12. No indicator changes.

**Last verified: 2026-12-12 (sixth pass, release 2.4.1):** for the workaround, IIS configuration and IIS2Bleed checks, Microsoft's Security blog of 2026-12-11 (workaround 4c), its 2022 posts on IIS modules, five SigmaHQ rules, two Elastic prebuilt rules, Elastic's IIS2Bleed detection and Splunk's 2282 detection were read on 2026-12-12. No new indicator values.

**Last verified: 2026-12-12 (fifth pass, release 2.4.0):** for the new compile-cache, 4663, HTTPERR and 1316 checks, Huntress's Sigma and YARA gists, Elastic's `.compiled` hunt and 1316 advice, OffSeq's log hunter and Microsoft Learn's page on HTTP Server API error logging were read on 2026-12-12. No new indicator values.

**Last verified: 2026-12-12 (fourth pass, release 2.3.1):** Arctic Wolf's report (2026-12-09, updated 2026-12-11) was read in full; on 2026-12-11 it could not be read. It is now a first-hand source: Arctic Wolf saw the exploitation in its own telemetry and analysed the TdAgent backdoor itself. Its five SHA-256 were compared character by character with the page.

**Last verified: 2026-12-12 (third pass, release 2.3.0):** four first-hand reports were added after a fresh read of each page: Elastic Security Labs, Lupovis, Acronis TRU's "48 hours in" post and Cynet, plus Kaseya's 2026-12-11 update. Every SHA-256 taken from them was compared character by character with the page, and the relays and `149.104.111[.]81` with the Sophos CSV.

**Last verified: 2026-12-12 (second pass):** MSRC revision data, the KEV entry, the Huntress, Sophos and Bitdefender CSVs and the vendor pages were re-read. New: Bitdefender CSV rows (two payload IPs, two domains, two SHA-256) and Huntress CSV rows (two C2 IPs, two SHA-256); Field Effect is still at update 9, MSRC rows are unchanged (20 rows; no Win11 23H2 row).

**Last verified: 2026-12-12** for the three sources added in this round: Field Effect update 9 (2026-12-11 23:20 UTC), the Microsoft Security blog on ARTEX (2026-12-11) and N-able MDR (2026-12-09, updated 2026-12-11). Each page was read in full on 2026-12-12; the indicators they add are below and in [IOCS.md](IOCS.md). The other sources were last checked on 2026-12-11:

**Last verified: 2026-12-11** (indicators as shipped in version 2.0.0, no indicator changes since 1.1.6; Sophos CSV rows added after 2026-12-10, Field Effect update 8 and SOCRadar added; MSRC revision 2.1, the CISA KEV entry and the CVE-2026-145705 and CVE-2026-105519 data rechecked; Bitdefender and Rapid7 checked earlier the same day). The 2.0.0 detection-engineering upgrade (behavioural `NEM-HTTP-*` rules, `NEM-CORR-001` correlation, offline log analysis, structured/redacted reporting and per-source coverage states) adds detection logic and two community-observed scanner User-Agents, but no new vendor-validated indicators. Indicators change quickly. Check the vendor
pages below for newer ones, and see [CONTRIBUTING.md](../CONTRIBUTING.md) to add them.

## Trust rules

1. **Patch data comes from Microsoft only.** KB numbers and fixed builds are from the MSRC
   update guide, not from vendor blogs. Where a vendor blog disagrees with MSRC, MSRC wins.
2. **IPs, domains and hashes come only from first-hand vendor lists**: reports from a vendor
   that saw the activity or ran the malware. Every entry in
   [IOCS.md](IOCS.md) names its source. The one exception is the 360 report below, added on request from a
   summary and marked as not independently verified.
3. **Behaviour checks need a vendor that observed or reproduced them.** A check backed by one
   vendor only is reported as **Medium**, not High.
4. **Not used:** honeypot or scanner address lists, unvalidated lists the vendor itself calls
   short-lived, and domains of researchers or legitimate services (for example `watchtowr.com`
   is in Huntress's CSV, but it would only cause false positives). A host that an attacker made on a shared
   service (a `workers.dev` relay, an OSS bucket, an IPFS gateway host) is listed by its exact name; the
   service's own domain never is.
5. **Disagreements stay visible.** They are listed below, not smoothed over.
6. **Behaviour heuristics are labelled as such.** The `NEM-HTTP-*` and `NEM-CORR-001` rules are the
   project's own detection logic, built from publicly reported behaviour, not vendor signatures.
   They report an exploitation *attempt*, never confirmed compromise. Where a rule leans on a
   community-observed, unvalidated artifact (the scanner User-Agents), it runs at **Info / Low
   confidence** and is never used for attribution. Rule purposes, limits and false positives are in
   [IOCS.md](IOCS.md#behavioural-detection-rules-engineering-heuristics).
7. **Community detection packs are not indicator sources.** An idea from one becomes a check only when its logic
   stands on its own (a .NET type name, a folder, a log field). Markers taken from a pack alone are Medium. No address
   or hash is taken from a pack.

## Primary source

| Source | Used for |
|---|---|
| [Microsoft MSRC: CVE-2026-142748](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748) (read through the update guide API, revision 2.1 of 2026-12-09) | CVSS 9.8, CWE-94, **Exploited: Yes** since 2026-12-09, the full list of fix KBs and fixed `System.Web.dll` builds (21 product rows), that .NET 5+ / .NET Core are not affected, that Windows Server 2012 / 2012 R2 have no listed fix, and that Microsoft lists no workaround |

## First-hand vendor sources (indicators)

| Source | Used for |
|---|---|
| [Field Effect: Mass exploitation of NemesIIS](https://fieldeffect.com/blog/mass-exploitation-nemesiis-cve-2026-142748) (2026-12-09, updated 2026-12-11, update 9 at 23:20 UTC) | Update 9: the AD discovery command and its `~~D~~` ... `~~END~~` section labels, output to `%TEMP%\o` and `%TEMP%\e` (described in prose, not as one literal command). Original hashes, IPs, domains, command lines, web shell names, persistence; update 8: the `default_jsbg.ashx` web shell and its hash, the decimal-IP payload download, the `#If+P=0` / `#Const+P=1` request-path strings; guidance that IIS logs can show Unicode as `?`, drop cookieless segments and record spaces as `+`; the warning that an installed update still runs the old `System.Web.dll` until restart |
| [Rapid7: NemesIIS technical analysis](https://www.rapid7.com/blog/post/etr-nemesiis-cve-2026-142748-critical-unauthenticated-remote-code-execution-in-microsoft-net-framework/) (2026-12-09, updated 2026-12-11) | Exploitation source IPs (20 after the 2026-12-11 update, which also corrected `67.220.7[.]79` to `67.220.72[.]79`; fixed in 2.2.2), Cobalt Strike C2 and loader hash, Cobalt Strike URIs, the machine-key command lines |
| [Huntress: Exploitation of NemesIIS](https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet) (updated 2026-12-10) and its [IOC CSV on GitHub](https://github.com/huntresslabs/threat-intel/blob/main/2026/2026-12/20261210_IoC_NemesIIS.csv) | Miner, loader and web shell hosts and hashes; `_vti_<6hex>.aspx` web shells; `MicrosoftEdgeUpdateTask<4hex>` persistence; machine-key discovery commands; the in-memory `m15.dll` module; generated-source markers of the public PoC. Its 4663 Sigma rules ([gist](https://gist.github.com/4ndr3w6/f145c029cba3dadc64c6caeb9c4357f1): carrier read, compiler write, the two within 10 s in one logon session, ASP.NET key registry read) and its YARA rule for the generated VB breakout ([gist](https://gist.github.com/4ndr3w6/d9fbb54f63a38c32ba7817ac47c531b8)), both by Huntress Labs, are behind `NEM-AUDIT-001` to `003` and `NEM-CACHE-001` |
| [Sophos X-Ops: NemesIIS exploitation targets ASP.NET machine keys](https://sophos.com/en-us/blog/nemesiis-exploitation-targets-asp-net-machine-keys) (2026-12-09, updated 2026-12-10) and its [IoC CSV](https://github.com/sophoslabs/IoCs/blob/master/NemesIIS_IOCs_Dec2026.csv) | 33 payload / staging host IPs marked "From Sophos telemetry" and one SHA-256 (`winhost.exe`), read from the original CSV (about 150 rows); on 2026-12-11 19:00 UTC the CSV had 476 rows, and 85 more telemetry IPs and 5 more telemetry SHA-256 hashes were added from the new rows. The CSV is mostly SHA-1 hashes and URLs, so only the IPs and the one SHA-256 are used |
| [Bitdefender: Technical Advisory on NemesIIS](https://www.bitdefender.com/en-us/blog/businessinsights/technical-advisory-nemesiis-rce-in-iis-and-aspnet-framework-cve-2026-142748) (2026-12-09, updated 2026-12-10) and its [IoC CSV](https://github.com/bitdefender/malware-ioc/blob/master/2026_12-nemesiis-iocs.csv) (76 rows, last changed 2026-12-10 23:22 UTC) | 10 stager, payload and source IPs, 3 SHA-256 (Mallox sample, `nvm.exe`, `file.exe`), dropped-file paths, `MARKEROK`. Bitdefender's own telemetry; the Mallox label is a detection name on a sample it did not analyze |
| [Acronis TRU: NemesIIS campaign advisory (PDF)](https://staticfiles.acronis.com/downloads/f4ac6eeae76bb39628ca00a8a0aa0c42) and [blog](https://www.acronis.com/en/blog/posts/critical-nemesiis-vulnerability-in-iis-and-aspnet-what-you-need-to-know/) (2026-12-10) | Extra hashes and C2/payload hosts, the hidden `svc_iis*` administrator, Defender exclusions for `C:\ProgramData\netsvc`, the second-wave and password-stealer indicators |

| [SOCRadar: U.S. Government Hit by NemesIIS](https://socradar.io/blog/us-government-exploitation-nemesiis-cve-2026-142748/) (2026-12-11) | One staging and payload server it examined (198.211.100[.]122) and the SHA-256 of the privilege-escalation tools and the web shell dropper found on it. The exploit scripts, the other eight addresses "flagged by AI Threat Radar" and the host paths with random numbers were left out (see below) |
| [N-able: NemesIIS, what we are seeing in the wild](https://www.n-able.com/blog/nemesiis-what-were-seeing-in-the-wild-what-we-did-and-are-doing-about-it) (2026-12-09, updated 2026-12-11; "what N-able MDR directly observed") | Exploitation sources 64.176.59[.]221 and 23.94.252[.]94; the Python implant's host proxy2.plexmex1bcd[.]tech and its repeated-connection target 68.164.5[.]179 (role not stated, so Moderate confidence); the `svhost.exe` loader and unpacked RAT hashes; the RAT owner GUID, `X-Bot-Secret` header and `bots/*` endpoints; the `X-Cmd` request header; the `WinHealthMonitor` Run value. 43.163.227[.]71:443 (beacon) was already listed from Sophos. The four public Ethereum RPC endpoints it names are real services and are not used (trust rule 4). N-able: "treat them as hunting leads, not a blocklist" |
| [Microsoft Security: Critical ASP.NET and IIS vulnerabilities](https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/) (2026-12-11) | Behaviour only, no IPs, domains or hashes: the ARTEX agentic framework and its `artex-<number>` execution marker (example `cmd /c echo artex-7421`), the `w3wp.exe` -> `vbc.exe` -> `App_Web_*.dll` -> command chain, `srv.exe` writing `sh.aspx` under an Office Web Apps web root, Vault and connection-string searches, `IPC` / `NETLOGON` / `SYSVOL` access, local Azure Arc identity endpoint probes, PrintSpoofer and GodPotato. The page gives no port for the Arc endpoint; the script uses the documented local endpoint `localhost:40342`. Its KQL queries were not read verbatim and are not used |
| [HoneyLabs: NemesIIS (CVE-2026-142748) runs code on IIS from one request](https://honeylabs.net/blog/nemesiis-cve-2026-142748-iis-aspnet) (2026-12-08, live timeline, last entry 2026-12-12 12:15 UTC) and its CSV export of senders | Its own honeypots: 70 sender, payload and C2 IPs (13 that ran commands or hosted payloads; 57 that only sent checks, Low with an expiry date), four domains, two SHA-256, tool User-Agents, the `X-C`, `X-F`, `X-S`, `X-Implant-Token` and `X-NemesIIS` headers, probe and output file names, the quoted certutil form and `AppContextSwitches` reflection. Read from the page and the CSV on 2026-12-12. The JSON export was blocked by Microsoft Defender (`Exploit:Python/CVE-2026-142748.HA!MTB`) because it holds payloads, and was not used. Two of its addresses were already listed from other vendors (87.118.88[.]159, BD; 149.104.111[.]71, SO). The Application 1309 text is quoted from a public IOC set the page cites |
| [Hudson Rock (infostealers.com): Inside a second NemesIIS attack operation](https://www.infostealers.com/article/inside-a-second-nemesiis-attack-operation-527-compromised-hosts-across-273-organizations/) (2026-12-12) | The operator's own exposed workspace: the reply fields of its web shell (`identity=` ... `x64proc=`, `x64os=`, used for `NEM-SHELL-001`), the shell paths under `/owa/auth` and `/Citrix/StoreWeb`, and a script that checked the shells every few minutes and put back any that were gone (used in the README response steps). The article lists no network indicators. Its ten hashes are of the operator's own files, not of files on victim hosts, so they were not added. The article names victims; none were copied |
| [Elastic Security Labs: NemesIIS post-exploitation hunting on IIS](https://www.elastic.co/security-labs/threat-command/nemesiis-post-exploitation-hunting-iis) (2026-12-10; its own telemetry, about 19,000 alerts from 630 IIS servers) | Two payload IPs and `149.104.111[.]81`; `localaiphotoshop[.]com`, the IPFS gateway host `near-copper-alligator.myfilebase[.]com` and `docushare.b-cdn[.]net` (Moderate: the name matches a commercial product); 8 SHA-256; the `WinHostUpdate`, `WinHostBoot` and `WindowsTask` tasks and the `WinHost` Run value; `C:\ProgramData\WinHost\agent.exe`; `settings_prod_*.aspx` web shells; the `__NO_WEBCONFIG__` marker; `wmic process call create`. Left out: the NetExec hash (a public dual-use tool) and the public pool `xmr-eu1.nanopool[.]org` (trust rule 4). Its `.compiled` hunt (a `virtualPath` that closes the VB directive and breaks the line; 8 of 8 exploit artefacts matched, 0 of 8 benign controls; include a custom `tempDirectory`; an empty cache is inconclusive) is behind `NEM-CACHE-001`, and its 1316 advice (some failures right after a planned rotation are expected) behind the per-address rating |
| [Lupovis: an operator's open server and a Notepad++ backdoor](https://www.lupovis.io/blog/nemesiis-operator-open-server-notepad-backdoor) (2026-12-11; one operator's exposed server and Lupovis's sensors) | The panel domain `openclowrestui[.]com`; 9 SHA-256 (7 from the operator, 2 from the WinHost crew); the `npp_<digits>` and `npp_<digits>m` tasks; `C:\ProgramData\MSAgent\npp.nzp`, `C:\tempXLINK` and the LSASS dump path; the `iis-scan/1.0` User-Agent and the `X-C` header; the WMI launch, share sizing, proxy check and upload test. The operator and WinHost server IPs are behind a sign-in and were not read. Left out: the JuicyPotato and mimikatz hashes (public tools) |
| [Acronis TRU: NemesIIS 48 hours in](https://www.acronis.com/en/tru/posts/nemesiis-48-hours-in-who-is-exploiting-cve-2026-142748-and-what-they-want/) (2026-12-10; Acronis telemetry, partner IIS logs, sample analysis) | Five IPs (an exploit source, the `nms` C2, two netsrv miner hosts, a WDSEnum C2); the WDSEnum OSS bucket; the three `nms` / `nc.ps1` relays (also in Kaseya and the Sophos CSV); 4 SHA-256 and the second stage that Elastic also lists; the `ZV7HqjIjz5` tasks, the `suFvKXWtWck` Run value and the `nms` strings. Left out: `Lenovo BootRepair.sys` (the label does not say the driver is malicious) |
| [Arctic Wolf: NemesIIS exploited](https://arcticwolf.com/resources/blog/nemesiis-cve-2026-142748-unauthenticated-remote-code-execution-in-asp-net-on-net-framework-exploited/) (2026-12-09, updated 2026-12-11; Arctic Wolf telemetry, 34,794 HTTP events, and its own analysis of the TdAgent backdoor) | Two exploit sources and the TdAgent stage 1 host; 5 SHA-256 (the `nw2.exe` backdoor, two loaders, a test beacon, a dropped file); the `WinNetCacheSvc` tasks and Run value; `nwt.exe`, `tdup_trace.log` and `.X<hex>-u` files; `resp1a2b3.aspx` and `nms_k7p.aspx`; `ant.aspx` (Medium, "reported"); probe paths; the `X-VulTriggered`, `X-Proof`, `X-Whoami` and `X-Out` headers; `.sorry` and `.tmpab` ransomware extensions; IIS logs the decoded path. Left out: `webhook[.]site` and `ntfy[.]sh` (public services), two shared Cloudflare addresses, `186.190.215[.]154` ("role not established"), `X-Rid` (a common request-id name), random output names (`a.txt`, `o.txt`, `r399db.txt`, `n1407d89c.txt`), the MD5, imphash and JA3 values (the script matches SHA-256 only) |
| [Cynet: Beyond recon](https://www.cynet.com/blog/beyond-recon-what-cynet-telemetry-reveals-about-nemesiis-cve-2026-142748-ransomware-staging-artex-fleet-and-active-post-exploitation/) (2026-12-10, updated 2026-12-11; Cynet telemetry and CyOps investigations) | The `grs.exe` SHA-256, the `nxw3b.aspx` web shell and the `ARTEX-FLEET-` status lines (Cynet calls the ARTEX link suspected). Left out: `foxxdentalpbx.mtechli[.]com` (Cynet calls it a likely compromised third party) and `cversions.2.db` (a normal Windows cache file) |

## Third-party report, not independently verified

| Source | Used for |
|---|---|
| [360 (Qihoo 360 antivirus team), WeChat article](https://mp.weixin.qq.com/s/fqHMaOJucLyu_Optu2w8JQ) (published about 2026-12-11/12) | Weaxor (a Mallox rebrand) and Sorry ransomware cases: seven IPs, the `nemesiis-exec` User-Agent, the `X-P`, `X-Cmd`, `X-Marker` and `X-NT` headers, probe files `n<12 hex>.txt`, `svchost.<random>.exe`, the `.wxx` extension and the ransomware's host behaviour. **The page sits behind WeChat's verification check and could not be read automatically. The values come from a summary of the article supplied by the maintainer on 2026-12-12 and were not compared with the original.** The scanner IPs on cloud and mobile ranges (47.94.191[.]186, 47.76.167[.]113, 111.55.75[.]72) are Low confidence with an expiry date (2027-01-10). The MD5 `c130b2232e6b2370bb7cc4ebbb370421` is documented, not matched (SHA-256 only). |

360's timeline for one Weaxor victim: first probe (a file write) 2026-12-09 15:27; IIS trojan 23:27; SQL trojan (persistence,
C2, database theft) 2026-12-10 00:25; from 08:00 an in-memory .NET assembly sent in the `X-P` header (Base64,
`Reflection.Assembly.Load`, about 50 requests over 35 WinSxS paths); Cobalt Strike 16:00; encryption and log wiping
16:01; database services stopped and files encrypted 16:06. The IIS logs showed mostly HTTP 500 responses although
the host was compromised. 360 puts the ransom at about CNY 8,000-14,000 and advises not to pay (re-extortion is common).
Hunting steps 360 suggests that the script cannot do offline: SQL Server jobs and stored procedures, and Cobalt Strike
beacon persistence.

## Corroborating sources (behaviour, context)

| Source | Used for |
|---|---|
| [Kaseya](https://www.kaseya.com/blog/nemes-iis-cve-2026-142748-active-exploitation-of-iis-servers-running-asp-net/) | `health.aspx` / `svc_<6>.aspx` web shells, `ws.b64` / `pot.ps1` staging, `AutoGenKeys` clean-up. The 2026-12-11 update adds `inject_memshell.aspx`, `NMSXMARK`, paths on `149.104.111[.]81` and `downlsrv[.]com` (Moderate: also in the Sophos telemetry CSV, but Kaseya does not say whether it saw it itself) |
| [Recon InfoSec](https://www.reconinfosec.com/articles/nemesiis-cve-2026-142748-exploited-in-the-wild/) | Machine-key harvesting commands seen in the wild; confirms the fixed `System.Web.dll` builds |
| [TrustedSec](https://trustedsec.com/blog/nemesiis-detection-and-response) | The three compatibility overrides that can disable the fix; the KB table (matches MSRC); detection limits |
| [SRA](https://sra.io/blog/nemesiis-one-unauthenticated-web-request-can-run-code-on-iis-servers/) | Process lineage (`vbc.exe` to shell), IIS-module persistence advice |
| [ThreatDefence](https://threatdefence.com/article/nemesiis-cve-2026-142748-iis-aspnet-rce-patching-hunting) | Cross-checks of Cobalt Strike indicators and patch steps |
| [CERT-EU 2026-024](https://www.cert.europa.eu/publications/security-advisories/2026-024/) | Hunting leads and the warning that request indicators are not validated; WAF notes |
| [CISA KEV](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json) (catalog `2026.12.11`, released 2026-12-11 20:18 UTC) | CVE-2026-142748 added 2026-12-09, `knownRansomwareCampaignUse` = Known; CVE-2026-105519 added 2026-12-10. Both now carry `forensicTriage` = Yes, with a pointer to BOD 26-04 and its forensics triage requirements. Context only |
| [CISA alert: critical vulnerabilities in ASP.NET and .NET Framework](https://www.cisa.gov/news-events/alerts/2026/12/10/critical-vulnerabilities-impacting-aspnet-and-net-framework-require-immediate-patching) (2026-12-10, updated 2026-12-11) | Patch, restart, then rotate the machine keys and restart IIS; search WAF, proxy, IIS and HTTPERR logs for "encoded quotation marks, Unicode punctuation variants, or line separators in URL paths" (the script's quote checks). No indicators |
| [MSRC blog: out-of-band IIS update for CVE-2026-105519](https://www.microsoft.com/en-us/msrc/blog/2026/12/customer-guidance-for-the-out-of-band-iis-security-update-cve-2026-105519) (2026-12-10, revised 2026-12-11) | The out-of-band KBs (KB5143578 to KB5143584, KB5143587 for hotpatch). CVE-2026-142748 is fixed by the .NET update, not by these |
| [Unit 42](https://unit42.paloaltonetworks.com/nemesiis-cve-2026-142748/) | A Mallox ransomware attempt blocked by endpoint protection (Unit 42 links Mallox to the group it calls Eery Scorpius); the IIS2Bleed request pattern (`WEB~1.CON`, then multi-range requests over HTTP/2 or HTTP/3). Context only |
| [Talos](https://blog.talosintelligence.com/cve-2026-142748-nemesiis-exploitation/), [Wiz](https://www.wiz.io/blog/cve-2026-142748-asp-net-framework-remote-code-execution-vulnerability), [Elastic: IIS2Bleed detection](https://www.elastic.co/security-labs/threat-command/nemesiis-iis2bleed-detection) | IIS2Bleed request patterns (no IPs or hashes). `NEM-HTTP-009` follows Elastic's rule: a short-name 404 with Win32 status 0 and a 206 with Win32 status 998 from the same client within 30 s before or after. Elastic: confirming that bytes were returned "requires separate evidence"; its exact short-name pattern is not published, so the script takes any `~` and a digit in the path. Talos: the patterns "can produce false positives and should be correlated with endpoint evidence". Talos's IPs and hashes are not used: it does not say which are its own telemetry |
| [Microsoft Security blog, 2026-12-11](https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/), [Microsoft Security blog, 2022-07-26](https://www.microsoft.com/en-us/security/blog/2022/07/26/malicious-iis-extensions-quietly-open-persistent-backdoors-into-servers/), [Microsoft Security blog, 2022-12-12](https://www.microsoft.com/en-us/security/blog/2022/12/12/iis-modules-the-evolution-of-web-shells-and-how-to-detect-them/) | Defender names for this campaign and for IIS module backdoors (`NEM-AV-001`). The 2026-12-11 post's interim workaround (4c): legacy path handling, `httpRuntime targetFramework` (only the one on `<httpRuntime>` counts), `urlLinePragmas` / `LinePragmas` and Defender exclusions on the compile folders, reported as exposure. The 2022 posts: `appcmd add module`, `gacutil /I`, `System.EnterpriseServices.Internal.Publish`, a handler for image files, and events 29 and 50 (`NEM-IIS-001` to `003`) |
| [OffSeq nemesiis-check](https://github.com/offseq/nemesiis-check) | Its log hunter also matches quotes written as mojibake ("IIS can write mojibake"); the script does the same. It found 12 of 19 attempts only in HTTPERR and reads compressed logs: the script now finds the HTTPERR folder in the registry and reads `.gz` and `.zip` logs |
| [Microsoft Learn: Configuring HTTP Server API Error Logging](https://learn.microsoft.com/en-us/windows/win32/http/configuring-http-server-api-error-logging) | `EnableErrorLogging` and `ErrorLoggingDir` under `HKLM\System\CurrentControlSet\Services\HTTP\Parameters`; HTTP.sys writes to an `HTTPERR` subfolder of that folder |
| SigmaHQ: [IIS configuration rules](https://github.com/SigmaHQ/sigma/tree/master/rules/windows/builtin/iis-configuration) (HTTP logging disabled, module added, module removed), [IIS HTTP logging disabled with appcmd](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_iis_appcmd_http_logging.yml), [IIS log deletion](https://github.com/SigmaHQ/sigma/blob/master/rules/windows/process_creation/proc_creation_win_iis_logs_deletion.yml) | `NEM-IIS-001` to `003`: event 29 fields and levels (logging off high, module added medium, module removed low), the 13 built-in modules that are not reported, the `appcmd` and log-deletion command patterns |
| Elastic prebuilt rules: [IIS HTTP Logging Disabled](https://www.elastic.co/docs/reference/security/prebuilt-rules/rules/windows/defense_evasion_iis_httplogging_disabled), [Microsoft IIS Service Account Password Dumped](https://www.elastic.co/docs/reference/security/prebuilt-rules/rules/windows/credential_access_iis_apppoolsa_pwd_appcmd) | `NEM-IIS-003`: `appcmd ... /dontLog:True` (high) and `appcmd list` with `/text:*`, `password`, `processModel`, `userName`, `/config` or `connectionstring` (low); the app pool account row |
| [Splunk: Windows IIS Components Module Failed to Load](https://research.splunk.com/endpoint/40c2ba5b-dd6a-496b-9e6e-c9524d0be167/) | `NEM-IIS-002`: Application 2282 with the module DLL. The events repeat until the failure is fixed |
| [Tenable FAQ](https://www.tenable.com/blog/cve-2026-142748-nemesiis-faq-remote-code-execution-in-microsoft-iis-asp-net-framework) | Context only (no indicators). Its "not yet exploited" line is out of date: see MSRC |
| [Truesec](https://www.truesec.com/hub/blog/iis2bleed-cve-2026-145705), [Kudelski](https://kudelskisecurity.com/research/iis2bleed) | Context for IIS2Bleed (CVE-2026-145705): leaks `web.config`, including an explicit `machineKey`, over HTTP/2 or HTTP/3; no exploitation reported as of 2026-12-10; no indicators. Not used for the script: the log pattern and registry values come partly from a summary of Kudelski's page |
| [HawkEye](https://hawk-eye.io/2026/12/nemesiis-patching-does-not-close-this-one/), [Prophet Security](https://www.prophetsecurity.ai/blog/nemesiis) | Cross-checks of machine-key theft and patch-then-rotate advice |

## Community detection packs

Repositories on the [Sploitus list for CVE-2026-142748](https://sploitus.com/cve/CVE-2026-142748), read on 2026-12-13
through the GitHub API at the commit shown. Nothing was run. They are not vendor sources (trust rule 7).

| Repository (commit) | Used for |
|---|---|
| [ubais7/NemesIIS-CVE-2026-142748-Windows-Forensics](https://github.com/ubais7/NemesIIS-CVE-2026-142748-Windows-Forensics) (`45cea2f`) | A Defender detection under `inetpub`, `wwwroot` or `Temporary ASP.NET Files`, or in `w3wp.exe`, is High, and Defender's event log 1116 / 1117 is read (`NEM-AV-001`); app pools that run as LocalSystem (exposure); the `@NEM@` and `__nem_` markers (Medium); the `X-Forwarded-For` field. It names no outside sources |
| [Salehswt/Hunt-NemesIISBleedPass](https://github.com/Salehswt/Hunt-NemesIISBleedPass) (`727841b`) | ysoserial.net gadget type names in ASP.NET events as a sign that the machine key is known (`NEM-VS-001`) |
| [Tenrion618/nemesiis-poc-audit](https://github.com/Tenrion618/nemesiis-poc-audit) (`06d0291`) | The `NEMESISEND<4 hex>` output marker, which it attributes to Sophos X-Ops (2026-12-09). Not checked against Sophos's pages, so Medium |
| [merabytes/public-rules](https://github.com/merabytes/public-rules) (`732de98`) | The `X-Forwarded-For` field as the client address behind a proxy |
| [pjcampbe11/nemesiis-detection](https://github.com/pjcampbe11/nemesiis-detection) (`0976f88`) | Nothing new: its log, process and persistence checks were already in the script. Its four Blackpoint addresses are left out (below) |
| romit-on/NemesIIS-CVE-2026-142748-Blue-Team-Threat-Hunting-Lab, m4nbat/iis-exploit-checker-cve-2026-142748-, D1SS0WN/CVE-2026-142748-NemesIIS-Threat-Hunting, Eyoab79/Exploit-NemesIIS-CVE-2026-142748-Prevented-by-Cortex-XDR, Eyoab79/nemesiis-cortex-xdr-guide (empty), hashgraph-online/cve-2026-142748-nemesiis-iis-rce, zake1god/nemesiis-cve-2026-142748-lab | Read; nothing new |

How the ideas were used:
- `X-Forwarded-For` is used only when `c-ip` is a private address, and the right-most public entry is taken: entries to
  its left are whatever the client sent. Neither pack says which entry it takes.
- Of the gadget names, `TypeConfuseDelegate` is ysoserial.net's name for a chain, not a .NET type, so it never shows up
  in an event, and its types also appear in ordinary sort errors. It is not matched.
- Web roots are matched by folder name for `NEM-AV-001`, because the IIS configuration is read later in the run.

## Deployment tools and output formats (fleet options)

These pages set the limits behind `-MaxMinutes`, the summary line, `-JsonLines`, the 64-bit restart and `-CheckUpdate`. They hold no indicators.

| Source | Used for |
|---|---|
| [Microsoft Learn: PowerShell scripts in Intune](https://learn.microsoft.com/en-us/intune/device-management/tools/run-powershell-scripts-windows) | Platform scripts run in a 32-bit PowerShell host unless "Run script in 64-bit PowerShell host" is Yes, time out after 30 minutes and must be under 200 KB: the 64-bit restart |
| [Microsoft Learn: Remediations](https://learn.microsoft.com/en-us/intune/device-management/tools/deploy-remediations) | Output is limited to 2,048 characters, and only exit code 1 means the issue was detected |
| [Microsoft Learn: ConfigMgr Run Scripts](https://learn.microsoft.com/en-us/intune/configmgr/apps/deploy-use/create-deploy-scripts) | Output is truncated to 4 KB and shown as structured JSON when it is JSON; scripts time out after one hour |
| [Microsoft Learn: Defender live response](https://learn.microsoft.com/en-us/defender-endpoint/live-response) and [its API](https://learn.microsoft.com/en-us/defender-endpoint/api/run-live-response) | Commands have a 10-minute limit (getfile, findfile and run 30 minutes in the portal); the API's RunScript times out after 10 minutes |
| [Velociraptor: hunting](https://docs.velociraptor.app/docs/hunting/) and [resource limits](https://docs.velociraptor.app/docs/artifacts/resources/) | A collection times out after 600 seconds by default; offline collections have no timeout by default |
| [N-able N-sight: script FAQs](https://documentation.n-able.com/remote-management/userguide/Content/faqs3.htm) | Standard output is shown up to 255 characters and script output is accepted up to 1,000 characters: the summary line's limit |
| [GitHub REST API: get the latest release](https://docs.github.com/en/rest/releases/releases#get-the-latest-release) | The most recent release that is not a draft or pre-release; works without a login for a public repository: `-CheckUpdate` |
| [GitHub REST API: rate limits](https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api) | 60 requests an hour per IP address without a login: why the README says to check from one machine for a fleet |
| [JSON Lines](https://jsonlines.org/) | UTF-8, one JSON value per line, `\n` as the line end, a newline after the last line recommended |
| [Microsoft Learn: Win32 apps in Intune](https://learn.microsoft.com/en-us/intune/app-management/deployment/win32) and [preparing them](https://learn.microsoft.com/en-us/intune/app-management/deployment/create-win32-package) | An app can be up to 30 GB and is packaged with `IntuneWinAppUtil.exe`: the way past the 200 KB platform-script limit (docs/DEPLOYMENT.md) |
| [Microsoft Learn: Azure Arc Run Command](https://learn.microsoft.com/en-us/azure/azure-arc/servers/run-command) | Scripts from `-SourceScript` or `-ScriptLocalPath`; the instance view keeps the last 4 KB of output; `timeoutInSeconds` |
| [Microsoft Learn: Invoke-Command (5.1)](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/invoke-command?view=powershell-5.1) and [New-PSSessionOption](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/new-pssessionoption?view=powershell-5.1) | `-InDisconnectedSession` with an `IdleTimeout` as a `[timespan]`, results through `Receive-PSSession` |

## Indicator export, releases and CI

These pages set the formats of `tools/Export-Iocs.ps1` and the release and CI checks. They hold no indicators.

| Source | Used for |
|---|---|
| [Microsoft Learn: manage indicators (import)](https://learn.microsoft.com/en-us/defender-endpoint/indicator-manage) | CSV import per indicator type, at most 500 indicators per import, the columns and actions; network indicators do not take BlockAndRemediate |
| [Microsoft Learn: indicators overview](https://learn.microsoft.com/en-us/defender-endpoint/indicators-overview) | At most 15,000 indicators per tenant; Audit raises an alert with the given severity |
| [Microsoft Learn: IP and URL/domain indicators](https://learn.microsoft.com/en-us/defender-endpoint/indicator-ip-domain) and [file indicators](https://learn.microsoft.com/en-us/defender-endpoint/indicator-file) | Only external, single IPs; outside Edge, network protection in block mode; file actions are Allow, Audit and BlockAndRemediate |
| [OASIS: STIX 2.1](https://docs.oasis-open.org/cti/stix/v2.1/os/stix-v2.1-os.html) | Indicator properties, UTC timestamps with millisecond `created` and `modified`, UUIDv5 IDs in a namespace other than the SCO one, `cve` external references, the Low/Med/High confidence scale (15/50/85) |
| [GitHub: immutable releases](https://docs.github.com/en/code-security/concepts/supply-chain-security/immutable-releases) and [verifying a release](https://docs.github.com/en/code-security/how-tos/secure-your-supply-chain/secure-your-dependencies/verify-release-integrity) | Tag and files locked on publish, a release attestation, draft first; `gh release verify` and `verify-asset` |
| [GitHub: artifact attestations](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations), [actions/attest](https://github.com/actions/attest) and [actions/attest-build-provenance](https://github.com/actions/attest-build-provenance) | The release job's permissions; from v4, `attest-build-provenance` wraps `actions/attest` |
| [GitHub CLI: `gh attestation verify`](https://cli.github.com/manual/gh_attestation_verify), [`download`](https://cli.github.com/manual/gh_attestation_download), [`trusted-root`](https://cli.github.com/manual/gh_attestation_trusted-root), [`gh release verify-asset`](https://cli.github.com/manual/gh_release_verify-asset) | Online and offline verification in the README; with `--bundle` a renamed repository cannot be detected |
| [GitHub: workflow syntax](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax), [secure use of Actions](https://docs.github.com/en/actions/reference/security/secure-use), [Dependabot options](https://docs.github.com/en/code-security/reference/supply-chain-security/dependabot-options-reference) | Job permissions (`artifact-metadata`, `attestations`, `id-token`), SHA pinning, weekly `github-actions` updates |
| [GitHub REST API: rulesets](https://docs.github.com/en/rest/repos/rules) and [available rules](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/available-rules-for-rulesets) | The ruleset that blocks force pushes and deletion of `main` and the `v*` tags |
| [OpenSSF Scorecard action](https://github.com/ossf/scorecard-action) | The example workflow and its restrictions when results are published; the badge |
| [PSScriptAnalyzer: UseCompatibleSyntax](https://learn.microsoft.com/en-us/powershell/utility-modules/psscriptanalyzer/rules/usecompatiblesyntax) and [UseCompatibleCommands](https://learn.microsoft.com/en-us/powershell/utility-modules/psscriptanalyzer/rules/usecompatiblecommands) | The 5.1 target and the Windows Server 2016 and 2019 profile names |
| [PowerShell Gallery: InjectionHunter 1.0.0](https://www.powershellgallery.com/packages/InjectionHunter/1.0.0) and [its announcement](https://devblogs.microsoft.com/powershell/powershell-injection-hunter-security-auditing-for-powershell-scripts/) | The injection rules CI runs through `-CustomRulePath` |
| [GitHub runner images](https://github.com/actions/runner-images) | `windows-2022` and `windows-2025` are the Windows runners |
| [GitHub: citation files](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/about-citation-files) and [Citation File Format](https://citation-file-format.github.io/) | `CITATION.cff` |

## What was checked in 1.1.0

- All 7 hashes that were already in the script were found again in the Field Effect and Rapid7
  pages, and every IP listed on the Rapid7 page was already in the script. The `45.248.9.172`
  payload host is in Field Effect's table.
- The fix KBs and builds in the script were compared with the MSRC table (21 rows). The
  script now carries every row, including the Windows 10 / 11 client KBs.
- The Huntress CSV (17 hashes, 15 of them new, and 6 new hosts) and the Acronis advisory
  (5 new hashes and 7 new hosts) were read in the original files, not from summaries. The Acronis hash
  descriptions were read in the PDF's table layout to avoid mislabelling.
- Every new check carries a source in its code comment, and is listed in [IOCS.md](IOCS.md).

## Where sources disagree

| Topic | What differs | What the script does |
|---|---|---|
| Machine-key clean-up | Kaseya: delete the whole `AutoGenKeys` key. Recon: delete only the app pool's SID subkey and restart the pool. | Says to clear `AutoGenKeys` and recycle the app pools, without picking one method |
| `C:\Windows\Temp\svchost.exe` | Kaseya and Acronis: a fake `svchost.exe` carrying `nw.exe`. Huntress: a Rust miner relay run with `--bypass`. Different payloads at one path. | Flags the path, and matches every listed hash |
| Credential theft | Huntress's key takeaways say none was seen; its later updates describe machine-key and secret searches. Field Effect, Rapid7 and Recon report the key searches. | Checks for the searches, and tells you to rotate secrets |
| Windows Server 2012 / 2012 R2 | Acronis and Field Effect treat them as affected. MSRC has no rows for them and lists no fix. | Reports them as unpatchable (High) |
| Legacy path handling as a precondition | Arctic Wolf, Prophet and SRA disagree on whether it must be active. Microsoft's interim workaround (2026-12-11) says to turn it off. | Follows Microsoft: legacy path handling, an old or missing `targetFramework` and line pragmas are exposure (Medium while the .NET fix is missing, Info after it), never an indicator. The TrustedSec overrides are reported as before |
| Win11 23H2 fix KB5137286 | MSRC listed it on 2026-12-09 and no longer lists a Win11 23H2 row on 2026-12-11 (20 rows, was 21). MSRC's revision 2 note (2026-12-09) reads "Removed incorrectly added rows from the Security Updates table" without naming the rows, so this is the likely reason. | Kept in the script: an installed KB5137286 is still a valid fix. Not used to flag anything as missing |
| IIS2Bleed (CVE-2026-145705) disclosure | MSRC revision 1 (2026-12-08): Exploited No, Publicly disclosed No, HTTP.sys information disclosure, 7.5. Truesec (2026-12-10): a public proof of concept on GitHub shows the `web.config` and `machineKey` leak (not the RCE step). The discoverers (Equixly, HWG Sababa) rate the full chain 9.8. No vendor reports exploitation. | Info line in the patch step, and `NEM-HTTP-009` for attempts (Medium / Low). No exposure check |
| Win11 23H2 row, 2026-12-11 19:00 UTC | MSRC still has 20 rows (no `KB5137286`). | Unchanged. |
| IIS2Bleed exploitation, 2026-12-11 | Wiz: the `WEB~1.CON` / 206 sequence "rose sharply after the patch" (attempts). Talos: no exploitation in the wild. MSRC: still Exploited No. | `NEM-HTTP-009` reports the sequence as an attempt (Medium / Low), never as a leak |
| Exploitation status | Tenable (2026-12-09) says Microsoft lists it as not exploited. MSRC revision 2.1 says exploited. | Follows MSRC |
| ARTEX markers | Microsoft: an `artex-` marker "provides direct evidence of its involvement". Field Effect: `ARTEX-P5-` "may come from the ARTEX framework or imitate it" and is not enough for attribution. | Reports both as `NEM-ARTEX-001` execution markers and never as attribution |

## Not used, or not read

- **Added 2026-12-11, left out on purpose:** from the Sophos CSV, `192.0.2.12` (documentation range), `172.67.168.131` (Cloudflare), `52.247.250.166` (Azure; only the site root is listed), the two IPs "found in" one sample whose role is not stated, the SHA-256 of the public `gs-netcat` archive, and a token inside a URL; from Huntress, the token `9bafd615...` in URL paths (not a file hash); from SOCRadar, eight addresses flagged by its automated radar (not validated) and the hashes of two exploit scripts that run on the attacker's side; from Field Effect update 8, the `.q7x` handler, `npp_<number>` tasks, Notepad++ side-loading and Mallox notes (Field Effect cites other researchers for them; the `npp_<number>` tasks were added in 2.3.0 from Lupovis, which saw them itself) and the `X-Correlation-ID` header and embedded secret (not in IIS logs). The generic pattern for decimal, hex or octal IPs in URLs and the `WriteAllBytes` / `FromBase64String` command are one-vendor behaviours and were not added.
- **Sophos blog read on 2026-12-11 (after the host was allowed):** no new indicators and no explanation of the CSV rows; it confirms telemetry on 181+ hosts from 2026-12-09 08:51 UTC.
- **Could not be read on 2026-12-11 (proxy blocked the host):** Acronis blog, Arctic Wolf (read in full on 2026-12-12), ThreatDefence, Truesec, Kudelski, HawkEye, Prophet Security, Previdian, nemesiis.org, GreyNoise, learn.microsoft.com, techcommunity.microsoft.com, msrc.microsoft.com (the MSRC API was read), NVD API, BleepingComputer, The Hacker News, The Record. Their earlier entries are unchanged.

- **Could not be read by automated access:** Akamai and Qualys (both returned HTTP 403), Blackpoint Cyber and BleepingComputer (HTTP 403 on 2026-12-11), and SentinelOne (HTTP 429).
- **Read on 2026-12-11, no new indicators:** Searchlight (advisory and write-up), watchTowr (report and FAQ), VulnCheck and Corelight. They list no public IPs or hashes beyond lab addresses and version numbers, so nothing was added from them.
- **Read on 2026-12-11, nothing added:** [Previdian](https://blog.previdian.com/nemesiis-cve-2026-142748-what-we-know-so-far/) (ten honeypot source IPs and the user agents and headers of public PoCs: left out by the trust rules) and [nemesiis.org](https://nemesiis.org/) (an aggregator with no indicators; its fixed builds match MSRC, except Win11 26H2 where it lists .NET 4.8.1 build 4.8.10011.0, which is above the minimum the script uses).
- **IIS2Bleed fixed builds:** MSRC lists 22 rows for CVE-2026-145705 (Win10 1809/21H2/22H2, Win11 24H2 to 26H2 and 26H1, Server 2019/2022/2025). Server 2016, Server 2012 / 2012 R2 and Win11 23H2 have no row. For every build the script knows, the CVE-2026-105519 fixed revision is above the IIS2Bleed one, so a host that passes the 105519 check also has the IIS2Bleed fix. A test keeps that true.
- **Bitdefender:** the advisory was read in full. Its two hunting-query files were not read. Left out on purpose: the `38.33.137.0/24` range (the script matches single addresses), MD5 hashes, the in-memory `Travel.dll`, and the generic file names `updater.exe` and `client.exe` (new executables in `C:\Users\Public` are already reported as Medium).
- **Added 2026-12-12 from the CSVs, left out on purpose:** Bitdefender's MD5 hashes, the legitimate pool `www.supportxmr[.]com` and the hunting-only markers (`svc32` account, `RDP-3389` rule, `NEMESIIS_OK`, `RDP_READY`, `RDP_FAIL`; one vendor, no detection logic added). The Sophos CSV has more rows since 2026-12-11; only `neme.excellentboy[.]xyz` (already a Bitdefender host) was taken from them. The Huntress CSV now lists 20 SHA-256 values; `9bafd615...` is still a URL token, not a file hash.
- **Not read:** Hudson Rock's companion article [Inside an exposed NemesIIS workspace targeting government systems](https://www.infostealers.com/article/inside-an-exposed-nemesiis-workspace-targeting-government-systems/).
- **Not read:** GreyNoise (its live tracker is dynamic). The Huntress Sigma and YARA gists were read for 2.4.0 (fifth pass, above).
- **Left out of the Sophos CSV on purpose:** SHA-1 hashes (the script matches SHA-256 only), domains and URLs on shared services (pastebin, catbox, filebin, GitHub raw, workers.dev, lhr.life, pinggy, nip.io, sslip.io, webhook.site) or that may be compromised legitimate sites, `169.254.169.254` (a cloud metadata address), and the rows with no note (`149.104.111.71` and `59.96.60.100` are already listed from other vendors; `149.104.111.81`, not marked as telemetry, is listed since 2.3.0 from Elastic and Kaseya). The three `nms` relays on `workers.dev` and `eu.org` are listed since 2.3.0 by exact host, from Acronis TRU. The output-file markers in the Sophos blog table were read in the original text on 2026-12-11; the script already covered all of them except `nem_<8 hex>.txt`.
- **Community-observed scanner User-Agents:** `Nemesis-Killworld-Go` and `nemesiis-cve-2026-142748-weaponized` are matched by rule NEM-HTTP-007 at **Info / Low confidence** as context only (User-Agents are trivially spoofed and are never used for attribution). The other PoC-tool User-Agents Rapid7 added on 2026-12-11 (`NemesIIS-PoC`, `NemesIIS-Key-Go/1.0`) are **left out**: they add nothing the two matched names and the behavioural rules do not already cover.
- **Sploitus review, 2026-12-13, left out on purpose:** the four Blackpoint Cyber addresses pjcampbe11 lists
  (23.95.230[.]28, 134.209.196[.]5, 211.167.32[.]172, 38.91.106[.]5), because Blackpoint's page returned HTTP 403 again
  and no other vendor lists them; the ThreatDefence-only addresses (unchanged); `67.220.7[.]79` (the Rapid7 typo fixed in
  2.2.2); HTTP status 888 and 418 (one tool, one WAF); the Cobalt Strike `/swagger/(display|define)/ver2/` paths
  (requests to the attacker's server, not to IIS); 4663 reads of `web.config` by `w3wp.exe` (it reads them all the
  time); the claim that a compile error shows the exploit reached the compiler (one pack, no vendor); the packs' KB
  lists for CVE-2026-105519 and IIS2Bleed (patch data comes from MSRC only).
- **Sploitus review, not read:** the exploit and scanner repositories on the list (about 35); EynaExp's Nuclei templates
  (flagged by Microsoft Defender as exploit code); the patch checkers and the interim protection tools
  (dnobori/dn_eolpatch_261210_buag84_nemesiis_guard_win2008_to_win2025 "NemesIIS Guard", hasankokk/NemesIISGuard,
  fism/nemesiis-host-mitigation, NinjaMinjax/CVE-2026-142748-NemesIIS-Win2012R2-Fix, centillex-labs/iis-shield); Packet
  Storm (blocks automated access). An interim protection tool that adds an IIS module may be reported by `NEM-IIS-001`
  or `NEM-IIS-002`: this was not checked, so compare such a finding with what you installed.
- **Left out on purpose:** the honeypot addresses in SRA, the scanner addresses in Recon, the
  extra source addresses in ThreatDefence that no other vendor repeats, and the response
  headers of public PoCs (they are not in IIS logs and attackers change them).

## Limits you should know about

- No malware sample was run. Indicators are as reported by the vendors above.
- How IIS writes Unicode and cookieless segments to its logs comes from Field Effect and
  Arctic Wolf. It was not reproduced on a lab server.
- The loaded-module, Temporary ASP.NET Files and IIS-module checks are best-effort. They can
  only find what still exists, and a memory-only implant leaves nothing for them to see.
- The compile-cache (`NEM-CACHE-001`) and 4663 (`NEM-AUDIT-*`) checks follow Huntress's Sigma and
  YARA rules and Elastic's published test results; they were not reproduced on a lab server. The
  compile cache can be cleared, and the 4663 rules need file and registry auditing set up before
  the attack.
- The IIS configuration (`NEM-IIS-*`) and IIS2Bleed (`NEM-HTTP-009`) checks follow the SigmaHQ, Elastic, Splunk and
  Microsoft rules above; they were not reproduced on a lab server.
- Defender detection history and the private IOC file are the user's own data, not sources. `NEM-AV-001` matches the detection names above and, for any name, a file under `inetpub`, `wwwroot` or `Temporary ASP.NET Files` or a detection in `w3wp.exe`; other detections are reported as Medium.
- A clean report is not proof of a clean server. See the Limitations section of the
  [README](../README.md).

## Report a wrong or missing indicator

Open an issue with the *New indicator* template and link the vendor page and its date.
Corrections to this page are welcome.
