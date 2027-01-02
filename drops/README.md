# Daily Drops

Each post in the **Daily Threat Intel Drop** series on X ships with a full CSV and two cards.

## Layout
`drops/YYYY/MM/YYYY-MM-DD-drop-N.csv` · `...-drop-N.png` (summary card) · `...-drop-N-list.png` (full list card)

## CSV format
Line 1 is the header row (no comment lines), so the file imports directly into any CSV tool.

| Column | Description |
|---|---|
| `indicator` | Raw value, ready for import into blocklists / SIEM. **Live indicator, handle with care.** |
| `indicator_defanged` | Safe-to-share form (`[.]`, `hxxp`) |
| `type` | `ip`, `domain`, `url` or `hash` (SHA-256) |
| `family` | Malware family (`Hermes (malware)` is a malware family, unrelated to any AI agent) |
| `confidence` | Score 0–100 (critical ≥ 90, high 75–89, medium 50–74; see [methodology](../docs/methodology.md#score-scale)). Drops published before 2026-10-24 used the older unbounded internal score |
| `first_seen` | First-seen time (UTC) |
| `tags` | Family, type and MITRE ATT&CK technique IDs, `;`-separated |

License: see [LICENSE](../LICENSE).

## Index

| Date | Drop | IOCs | Top families | CSV | Cards |
|---|---|---|---|---|---|
| 2026-10-24 | #1 | 48 | AMOS, ClearFake, RedTail | [CSV](2026/10/2026-10-24-drop-1.csv) | [summary](2026/10/2026-10-24-drop-1.png) · [list](2026/10/2026-10-24-drop-1-list.png) |
| 2026-10-25 | #2 | 50 | Unknown malware, AMOS, StrelaStealer | [CSV](2026/10/2026-10-25-drop-2.csv) | [summary](2026/10/2026-10-25-drop-2.png) · [list](2026/10/2026-10-25-drop-2-list.png) |
| 2026-10-26 | #3 | 50 | Vidar, AMOS, StrelaStealer | [CSV](2026/10/2026-10-26-drop-3.csv) | [summary](2026/10/2026-10-26-drop-3.png) · [list](2026/10/2026-10-26-drop-3-list.png) |
| 2026-10-27 | #4 | 50 | Vidar, AMOS, VShell | [CSV](2026/10/2026-10-27-drop-4.csv) | [summary](2026/10/2026-10-27-drop-4.png) · [list](2026/10/2026-10-27-drop-4-list.png) |
| 2026-10-28 | #5 | 50 | AMOS, Vidar, ClearFake | [CSV](2026/10/2026-10-28-drop-5.csv) | [summary](2026/10/2026-10-28-drop-5.png) · [list](2026/10/2026-10-28-drop-5-list.png) |
| 2026-10-29 | #6 | 50 | AMOS, XMRIG, Vidar | [CSV](2026/10/2026-10-29-drop-6.csv) | [summary](2026/10/2026-10-29-drop-6.png) · [list](2026/10/2026-10-29-drop-6-list.png) |
| 2026-10-30 | #7 | 50 | AMOS, Vidar, ClearFake | [CSV](2026/10/2026-10-30-drop-7.csv) | [summary](2026/10/2026-10-30-drop-7.png) · [list](2026/10/2026-10-30-drop-7-list.png) |
| 2026-10-31 | #8 | 50 | Unknown malware, AMOS, VShell | [CSV](2026/10/2026-10-31-drop-8.csv) | [summary](2026/10/2026-10-31-drop-8.png) · [list](2026/10/2026-10-31-drop-8-list.png) |
| 2026-11-01 | #9 | 50 | Unknown malware, AMOS, VShell | [CSV](2026/11/2026-11-01-drop-9.csv) | [summary](2026/11/2026-11-01-drop-9.png) · [list](2026/11/2026-11-01-drop-9-list.png) |
| 2026-11-02 | #10 | 50 | AMOS, Vidar, VShell | [CSV](2026/11/2026-11-02-drop-10.csv) | [summary](2026/11/2026-11-02-drop-10.png) · [list](2026/11/2026-11-02-drop-10-list.png) |
| 2026-11-03 | #11 | 50 | Vidar, AMOS, ClearFake | [CSV](2026/11/2026-11-03-drop-11.csv) | [summary](2026/11/2026-11-03-drop-11.png) · [list](2026/11/2026-11-03-drop-11-list.png) |
| 2026-11-04 | #12 | 50 | Vidar, AMOS, Remcos | [CSV](2026/11/2026-11-04-drop-12.csv) | [summary](2026/11/2026-11-04-drop-12.png) · [list](2026/11/2026-11-04-drop-12-list.png) |
| 2026-11-05 | #13 | 50 | Unknown malware, AMOS, ACR Stealer | [CSV](2026/11/2026-11-05-drop-13.csv) | [summary](2026/11/2026-11-05-drop-13.png) · [list](2026/11/2026-11-05-drop-13-list.png) |
| 2026-11-06 | #14 | 26 | phishing, multi-blocklist, Cobalt Strike | [CSV](2026/11/2026-11-06-drop-14.csv) | [summary](2026/11/2026-11-06-drop-14.png) · [list](2026/11/2026-11-06-drop-14-list.png) |
| 2026-11-07 | #15 | 26 | phishing, multi-blocklist, Arista VCO exploitation CVE-2026-114625 | [CSV](2026/11/2026-11-07-drop-15.csv) | [summary](2026/11/2026-11-07-drop-15.png) · [list](2026/11/2026-11-07-drop-15-list.png) |
| 2026-11-09 | #16 | 26 | phishing, multi-blocklist, Arista VCO exploitation CVE-2026-114625 | [CSV](2026/11/2026-11-09-drop-16.csv) | [summary](2026/11/2026-11-09-drop-16.png) · [list](2026/11/2026-11-09-drop-16-list.png) |
| 2026-11-10 | #17 | 26 | multi-blocklist, phishing, Arista VCO exploitation CVE-2026-114625 | [CSV](2026/11/2026-11-10-drop-17.csv) | [summary](2026/11/2026-11-10-drop-17.png) · [list](2026/11/2026-11-10-drop-17-list.png) |
| 2026-11-11 | #18 | 26 | phishing, Cobalt Strike, Arista VCO exploitation CVE-2026-114625 | [CSV](2026/11/2026-11-11-drop-18.csv) | [summary](2026/11/2026-11-11-drop-18.png) · [list](2026/11/2026-11-11-drop-18-list.png) |
| 2026-11-12 | #19 | 26 | phishing, Cobalt Strike, Arista VCO exploitation CVE-2026-114625 | [CSV](2026/11/2026-11-12-drop-19.csv) | [summary](2026/11/2026-11-12-drop-19.png) · [list](2026/11/2026-11-12-drop-19-list.png) |
| 2026-11-13 | #20 | 26 | phishing, Cobalt Strike, Arista VCO exploitation CVE-2026-114625 | [CSV](2026/11/2026-11-13-drop-20.csv) | [summary](2026/11/2026-11-13-drop-20.png) · [list](2026/11/2026-11-13-drop-20-list.png) |
| 2026-11-14 | #21 | 26 | Cobalt Strike, phishing, Arista VCO exploitation CVE-2026-114625 | [CSV](2026/11/2026-11-14-drop-21.csv) | [summary](2026/11/2026-11-14-drop-21.png) · [list](2026/11/2026-11-14-drop-21-list.png) |
| 2026-11-15 | #22 | 26 | phishing, multi-blocklist, Cobalt Strike | [CSV](2026/11/2026-11-15-drop-22.csv) | [summary](2026/11/2026-11-15-drop-22.png) · [list](2026/11/2026-11-15-drop-22-list.png) |
| 2026-11-16 | #23 | 26 | phishing, Cobalt Strike, Arista VCO exploitation CVE-2026-114625 | [CSV](2026/11/2026-11-16-drop-23.csv) | [summary](2026/11/2026-11-16-drop-23.png) · [list](2026/11/2026-11-16-drop-23-list.png) |
| 2026-11-17 | #24 | 26 | phishing, Cobalt Strike, Arista VCO exploitation CVE-2026-114625 | [CSV](2026/11/2026-11-17-drop-24.csv) | [summary](2026/11/2026-11-17-drop-24.png) · [list](2026/11/2026-11-17-drop-24-list.png) |
| 2026-11-18 | #25 | 26 | phishing, Cobalt Strike, Arista VCO exploitation CVE-2026-114625 | [CSV](2026/11/2026-11-18-drop-25.csv) | [summary](2026/11/2026-11-18-drop-25.png) · [list](2026/11/2026-11-18-drop-25-list.png) |
| 2026-11-19 | #26 | 26 | phishing, Cobalt Strike, Arista VCO exploitation CVE-2026-114625 | [CSV](2026/11/2026-11-19-drop-26.csv) | [summary](2026/11/2026-11-19-drop-26.png) · [list](2026/11/2026-11-19-drop-26-list.png) |
| 2026-11-20 | #27 | 26 | phishing, Cobalt Strike, Arista VCO exploitation CVE-2026-114625 | [CSV](2026/11/2026-11-20-drop-27.csv) | [summary](2026/11/2026-11-20-drop-27.png) · [list](2026/11/2026-11-20-drop-27-list.png) |
| 2026-11-21 | #28 | 26 | phishing, Cobalt Strike, Arista VCO exploitation CVE-2026-114625 | [CSV](2026/11/2026-11-21-drop-28.csv) | [summary](2026/11/2026-11-21-drop-28.png) · [list](2026/11/2026-11-21-drop-28-list.png) |
| 2026-11-22 | #29 | 26 | phishing, Cobalt Strike, Arista VCO exploitation CVE-2026-114625 | [CSV](2026/11/2026-11-22-drop-29.csv) | [summary](2026/11/2026-11-22-drop-29.png) · [list](2026/11/2026-11-22-drop-29-list.png) |
| 2026-11-23 | #30 | 26 | phishing, Cobalt Strike, Arista VCO exploitation CVE-2026-114625 | [CSV](2026/11/2026-11-23-drop-30.csv) | [summary](2026/11/2026-11-23-drop-30.png) · [list](2026/11/2026-11-23-drop-30-list.png) |
| 2026-11-24 | #31 | 26 | Cobalt Strike, phishing, Arista VCO exploitation CVE-2026-114625 | [CSV](2026/11/2026-11-24-drop-31.csv) | [summary](2026/11/2026-11-24-drop-31.png) · [list](2026/11/2026-11-24-drop-31-list.png) |
| 2026-11-25 | #32 | 24 | phishing, Cobalt Strike | [CSV](2026/11/2026-11-25-drop-32.csv) | [summary](2026/11/2026-11-25-drop-32.png) · [list](2026/11/2026-11-25-drop-32-list.png) |
| 2026-11-26 | #33 | 24 | phishing, Cobalt Strike | [CSV](2026/11/2026-11-26-drop-33.csv) | [summary](2026/11/2026-11-26-drop-33.png) · [list](2026/11/2026-11-26-drop-33-list.png) |
| 2026-11-27 | #34 | 24 | Cobalt Strike, phishing | [CSV](2026/11/2026-11-27-drop-34.csv) | [summary](2026/11/2026-11-27-drop-34.png) · [list](2026/11/2026-11-27-drop-34-list.png) |
| 2026-11-28 | #35 | 24 | phishing, Cobalt Strike | [CSV](2026/11/2026-11-28-drop-35.csv) | [summary](2026/11/2026-11-28-drop-35.png) · [list](2026/11/2026-11-28-drop-35-list.png) |
| 2026-11-29 | #36 | 24 | phishing, Cobalt Strike, multi-blocklist | [CSV](2026/11/2026-11-29-drop-36.csv) | [summary](2026/11/2026-11-29-drop-36.png) · [list](2026/11/2026-11-29-drop-36-list.png) |
| 2026-11-30 | #37 | 24 | phishing, Cobalt Strike | [CSV](2026/11/2026-11-30-drop-37.csv) | [summary](2026/11/2026-11-30-drop-37.png) · [list](2026/11/2026-11-30-drop-37-list.png) |
| 2026-12-01 | #38 | 24 | phishing, Cobalt Strike | [CSV](2026/12/2026-12-01-drop-38.csv) | [summary](2026/12/2026-12-01-drop-38.png) · [list](2026/12/2026-12-01-drop-38-list.png) |
| 2026-12-02 | #39 | 24 | phishing, Cobalt Strike | [CSV](2026/12/2026-12-02-drop-39.csv) | [summary](2026/12/2026-12-02-drop-39.png) · [list](2026/12/2026-12-02-drop-39-list.png) |
| 2026-12-03 | #40 | 24 | phishing, Cobalt Strike | [CSV](2026/12/2026-12-03-drop-40.csv) | [summary](2026/12/2026-12-03-drop-40.png) · [list](2026/12/2026-12-03-drop-40-list.png) |
| 2026-12-04 | #41 | 24 | phishing, multi-blocklist, Cobalt Strike | [CSV](2026/12/2026-12-04-drop-41.csv) | [summary](2026/12/2026-12-04-drop-41.png) · [list](2026/12/2026-12-04-drop-41-list.png) |
| 2026-12-05 | #42 | 24 | phishing, multi-blocklist, Cobalt Strike | [CSV](2026/12/2026-12-05-drop-42.csv) | [summary](2026/12/2026-12-05-drop-42.png) · [list](2026/12/2026-12-05-drop-42-list.png) |
| 2026-12-06 | #43 | 24 | phishing, Cobalt Strike, multi-blocklist | [CSV](2026/12/2026-12-06-drop-43.csv) | [summary](2026/12/2026-12-06-drop-43.png) · [list](2026/12/2026-12-06-drop-43-list.png) |
| 2026-12-07 | #44 | 24 | phishing, Cobalt Strike | [CSV](2026/12/2026-12-07-drop-44.csv) | [summary](2026/12/2026-12-07-drop-44.png) · [list](2026/12/2026-12-07-drop-44-list.png) |
| 2026-12-08 | #45 | 24 | phishing, Cobalt Strike, multi-blocklist | [CSV](2026/12/2026-12-08-drop-45.csv) | [summary](2026/12/2026-12-08-drop-45.png) · [list](2026/12/2026-12-08-drop-45-list.png) |
| 2026-12-09 | #46 | 24 | phishing, Cobalt Strike | [CSV](2026/12/2026-12-09-drop-46.csv) | [summary](2026/12/2026-12-09-drop-46.png) · [list](2026/12/2026-12-09-drop-46-list.png) |
| 2026-12-10 | #47 | 24 | Cobalt Strike, phishing | [CSV](2026/12/2026-12-10-drop-47.csv) | [summary](2026/12/2026-12-10-drop-47.png) · [list](2026/12/2026-12-10-drop-47-list.png) |
| 2026-12-11 | #48 | 24 | phishing, Cobalt Strike | [CSV](2026/12/2026-12-11-drop-48.csv) | [summary](2026/12/2026-12-11-drop-48.png) · [list](2026/12/2026-12-11-drop-48-list.png) |
| 2026-12-12 | #49 | 24 | phishing, Cobalt Strike | [CSV](2026/12/2026-12-12-drop-49.csv) | [summary](2026/12/2026-12-12-drop-49.png) · [list](2026/12/2026-12-12-drop-49-list.png) |
| 2026-12-13 | #50 | 24 | phishing, multi-blocklist, Cobalt Strike | [CSV](2026/12/2026-12-13-drop-50.csv) | [summary](2026/12/2026-12-13-drop-50.png) · [list](2026/12/2026-12-13-drop-50-list.png) |
| 2026-12-14 | #51 | 24 | phishing, Cobalt Strike | [CSV](2026/12/2026-12-14-drop-51.csv) | [summary](2026/12/2026-12-14-drop-51.png) · [list](2026/12/2026-12-14-drop-51-list.png) |
| 2026-12-15 | #52 | 24 | phishing, Cobalt Strike | [CSV](2026/12/2026-12-15-drop-52.csv) | [summary](2026/12/2026-12-15-drop-52.png) · [list](2026/12/2026-12-15-drop-52-list.png) |
| 2026-12-16 | #53 | 24 | phishing, Cobalt Strike | [CSV](2026/12/2026-12-16-drop-53.csv) | [summary](2026/12/2026-12-16-drop-53.png) · [list](2026/12/2026-12-16-drop-53-list.png) |
| 2026-12-17 | #54 | 24 | phishing, Cobalt Strike | [CSV](2026/12/2026-12-17-drop-54.csv) | [summary](2026/12/2026-12-17-drop-54.png) · [list](2026/12/2026-12-17-drop-54-list.png) |
| 2026-12-18 | #55 | 24 | phishing, Cobalt Strike | [CSV](2026/12/2026-12-18-drop-55.csv) | [summary](2026/12/2026-12-18-drop-55.png) · [list](2026/12/2026-12-18-drop-55-list.png) |
| 2026-12-19 | #56 | 24 | phishing, Cobalt Strike, multi-blocklist | [CSV](2026/12/2026-12-19-drop-56.csv) | [summary](2026/12/2026-12-19-drop-56.png) · [list](2026/12/2026-12-19-drop-56-list.png) |
| 2026-12-20 | #57 | 24 | phishing, Cobalt Strike | [CSV](2026/12/2026-12-20-drop-57.csv) | [summary](2026/12/2026-12-20-drop-57.png) · [list](2026/12/2026-12-20-drop-57-list.png) |
| 2026-12-23 | #58 | 24 | phishing, Cobalt Strike | [CSV](2026/12/2026-12-23-drop-58.csv) | [summary](2026/12/2026-12-23-drop-58.png) · [list](2026/12/2026-12-23-drop-58-list.png) |
| 2026-12-24 | #59 | 24 | Cobalt Strike, phishing | [CSV](2026/12/2026-12-24-drop-59.csv) | [summary](2026/12/2026-12-24-drop-59.png) · [list](2026/12/2026-12-24-drop-59-list.png) |
| 2026-12-25 | #60 | 24 | phishing, Cobalt Strike | [CSV](2026/12/2026-12-25-drop-60.csv) | [summary](2026/12/2026-12-25-drop-60.png) · [list](2026/12/2026-12-25-drop-60-list.png) |
| 2026-12-26 | #61 | 24 | phishing, Cobalt Strike | [CSV](2026/12/2026-12-26-drop-61.csv) | [summary](2026/12/2026-12-26-drop-61.png) · [list](2026/12/2026-12-26-drop-61-list.png) |
| 2026-12-27 | #62 | 24 | phishing, Cobalt Strike | [CSV](2026/12/2026-12-27-drop-62.csv) | [summary](2026/12/2026-12-27-drop-62.png) · [list](2026/12/2026-12-27-drop-62-list.png) |
| 2026-12-28 | #63 | 24 | phishing, Cobalt Strike | [CSV](2026/12/2026-12-28-drop-63.csv) | [summary](2026/12/2026-12-28-drop-63.png) · [list](2026/12/2026-12-28-drop-63-list.png) |
| 2026-12-29 | #64 | 24 | phishing, multi-blocklist, Cobalt Strike | [CSV](2026/12/2026-12-29-drop-64.csv) | [summary](2026/12/2026-12-29-drop-64.png) · [list](2026/12/2026-12-29-drop-64-list.png) |
| 2026-12-30 | #65 | 24 | phishing, Cobalt Strike, multi-blocklist | [CSV](2026/12/2026-12-30-drop-65.csv) | [summary](2026/12/2026-12-30-drop-65.png) · [list](2026/12/2026-12-30-drop-65-list.png) |
| 2026-12-31 | #66 | 24 | phishing, Cobalt Strike, multi-blocklist | [CSV](2026/12/2026-12-31-drop-66.csv) | [summary](2026/12/2026-12-31-drop-66.png) · [list](2026/12/2026-12-31-drop-66-list.png) |
| 2027-01-01 | #67 | 24 | phishing, multi-blocklist, Cobalt Strike | [CSV](2027/01/2027-01-01-drop-67.csv) | [summary](2027/01/2027-01-01-drop-67.png) · [list](2027/01/2027-01-01-drop-67-list.png) |
| 2027-01-02 | #68 | 24 | phishing, Cobalt Strike, multi-blocklist | [CSV](2027/01/2027-01-02-drop-68.csv) | [summary](2027/01/2027-01-02-drop-68.png) · [list](2027/01/2027-01-02-drop-68-list.png) |
