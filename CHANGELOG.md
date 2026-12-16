# Changelog

## 1.0.0 (16 December 2026)
- First release for Vairav advisory VTS-SA-2026-1216-FIREFOXBANKING (19 malicious Firefox add-ons posing as Banco do Brasil "diagnostic" tools; Socket Threat Research, 14 December 2026).
- Host mode: every Firefox, LibreWolf, Waterfox and Floorp profile of every user on Windows, Linux (including snap and flatpak) and macOS; `profiles.ini` custom paths; enterprise policies (`policies.json`, registry) and sideload folders.
- Indicators from Socket's report: 20 add-on IDs (19 live listings + 1 Mozilla-blocked sibling) with AMO listing IDs and versions; 54 campaign domains and the 53 C2 API hosts (`api.<domain>`); 89 package hashes, each labelled with its add-on ID and version; C2 headers, the C2 passphrase and the code strings Socket lists for hunting; BB/PJ-branded installed names.
- Any add-on ID under `bb.com.br` or a campaign domain is CRITICAL; `bb.com.br` itself is never treated as a malicious domain.
- Checks Firefox quarantined-domains settings (`extensions.quarantinedDomains.enabled`, `extensions.quarantineIgnoredByUser.<id>`), Mozilla blocklist state, signature, temporary and sideloaded add-ons with all-sites access.
- Bank page markers (`div-senha-conta`, `/cfe-acesso/api/v2/token/`, `cfe-access-token`) are checked inside add-on packages only, never in logs.
- Log mode for proxy, DNS, firewall, EDR and mail exports (plain or `.gz`) with a fast pre-filter; `-IocFile` for later indicators; CSV/JSON reports.
- Read-only; no network traffic. Saved as UTF-8 with BOM for Windows PowerShell 5.1. 31 offline tests.
