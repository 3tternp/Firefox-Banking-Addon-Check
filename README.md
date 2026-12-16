# Firefox Banking Add-on Check

Read-only PowerShell check for the **19 malicious Firefox add-ons** that posed as **Banco do Brasil "diagnostic" tools** to steal corporate-banking passwords, cookies and one-time codes (Socket, 14 December 2026), and for other Firefox add-ons that behave the same way.

Companion to Vairav Technology Security advisory **VTS-SA-2026-1216-FIREFOXBANKING**.

> The script changes nothing, sends no network traffic and needs no internet access. It is a check, not a cleaner.
> "No configured indicator matched" does **not** prove that a computer is clean.

## What it checks

**Host mode** (default). Run as Administrator on Windows, or with `sudo` on Linux and macOS, to see every user.

| Check | Flagged as |
|---|---|
| Add-on ID is one of the 20 published IDs (19 live listings plus 1 sibling Mozilla blocked in August 2026) | CRITICAL |
| Add-on ID ends in `@bb.com.br` (the bank's own domain; Socket advises treating any such ID as suspect) | CRITICAL |
| Add-on ID under one of the campaign's domains (for example `chavejverificacao.com`, `websessiondiagnostic.com`, `chronvera.com`) | CRITICAL |
| Add-on package (`.xpi`) matches one of the **89 published SHA-256 values** (one per add-on version), or contains one of the **53 C2 API hosts** (`api.<domain>`) or **54 campaign domains** | CRITICAL |
| The same IDs in enterprise policies (`policies.json`, registry), sideload folders or registry sideload registrations | CRITICAL |
| Package contains the C2 headers (`X-Transport-Enc`, `X-Cache-Tag`, `X-Poll-Type`), the C2 encryption passphrase or its reversed fragment `spmeTuDnosiaM`, or code markers Socket lists (`AUTOATENDIMENTO_MODAL_SUBMIT`, `DRAW_SURFACE`, `decodeAnchor`, `jarsByPeer`, `extinput_token`), or `diagnosticoweb.com` (seen only in an add-on ID) | HIGH |
| Published listing name on an unknown ID (for example "Gestor Juridica", "BBModulo Gerente"), or a BB/PJ-branded name the installed add-ons show after an update ("Gestor BB PJ", "Atendimento Empresa BB", "Proteção (BB Segurança)", "Operador (PJ)", "Seg Modulo") | HIGH |
| Add-on blocked by Mozilla (`blocklistState` 2) | HIGH |
| Firefox's **quarantined domains** protection switched off (`extensions.quarantinedDomains.enabled = false`). The campaign asked victims to do this so the add-on could run on protected banking sites | HIGH |
| User allowed an add-on to run on quarantined (protected) sites | HIGH if it can read every website, otherwise MEDIUM |
| Sideloaded, temporary or unsigned add-on, or one installed from outside addons.mozilla.org, that can read every website and its cookies or traffic | HIGH |
| Name looks like the campaign's bank "diagnostic" add-ons and the add-on can access every website | MEDIUM |
| Package contains strings seen in the campaign (`UNINSTALL_EXTENSION`, fake dialog text, "Global Route Hub") or the bank page markers the add-ons hook (`div-senha-conta`, `/cfe-acesso/api/v2/token/`, `cfe-access-token`; checked in packages only, because genuine bank traffic contains them) | MEDIUM |

Browsers: **Firefox** (release, ESR, Beta, Developer Edition and Nightly share the same profile folders), **LibreWolf**, **Waterfox** and **Floorp**, on **Windows, Linux (including snap and flatpak) and macOS**. Custom profile paths in `profiles.ini` are followed.

**Log mode** (`-LogPath`; any OS) searches proxy, DNS, firewall, EDR and mail exports (text, CSV or JSON; plain or `.gz`) for the 53 C2 API hosts (CRITICAL), the 54 campaign domains and their other subdomains (HIGH), the 89 package hashes (CRITICAL), the add-on IDs, the header names and the code strings above. A fast pre-filter keeps large logs quick. IDs under `bb.com.br` are only MEDIUM in logs, because the same text can be a genuine bank e-mail address.

## Usage

```powershell
git clone https://github.com/3tternp/Firefox-Banking-Addon-Check.git
cd Firefox-Banking-Addon-Check

# Windows (as Administrator), all users, with CSV/JSON reports
powershell -ExecutionPolicy Bypass -File .\Firefox-Banking-Addon-Check.ps1 -OutDir C:\IR\firefox

# Show every add-on, not only flagged ones
powershell -ExecutionPolicy Bypass -File .\Firefox-Banking-Addon-Check.ps1 -ShowAll

# Linux or macOS (PowerShell 7)
sudo pwsh ./Firefox-Banking-Addon-Check.ps1 -OutDir ./report

# Search exported proxy or DNS logs
pwsh ./Firefox-Banking-Addon-Check.ps1 -LogPath ./export/proxy ./export/dns.log.1.gz -OutDir ./report

# Add indicators published after this version
pwsh ./Firefox-Banking-Addon-Check.ps1 -IocFile ./new-iocs.txt

# Check a mounted disk image or a collected copy of a Windows drive
pwsh ./Firefox-Banking-Addon-Check.ps1 -RootPath /mnt/evidence/C -Platform Windows
```

| Parameter | Meaning |
|---|---|
| `-OutDir` | Write `addons.csv` (every add-on), `findings.csv` and `summary.json` |
| `-ShowAll` | Print every add-on, not only MEDIUM and above |
| `-IncludeBuiltIn` | Also list Firefox built-in and system add-ons |
| `-NoPackageScan` | Do not open `.xpi` packages (skips hash and content checks) |
| `-IocFile` | Extra indicators, one per line: `type,value,comment` with type `id`, `domain`, `sha256` or `string` |
| `-LogPath` | Files or folders of exported logs (switches to log mode) |
| `-HostAndLogs` | With `-LogPath`, also run the host check |
| `-RootPath`, `-Platform` | Check an offline copy laid out like a system drive (`Windows`, `Linux` or `macOS`); the registry is skipped |

### Exit codes

| Code | Meaning |
|---|---|
| 0 | No configured indicator matched in the data read (not proof of a clean computer) |
| 2 | MEDIUM findings: review |
| 3 | HIGH or CRITICAL findings: investigate |
| 4 | Error (bad path, unreadable IOC file, cannot write reports) |

The summary also says how many profiles and packages were read. **"Profiles read: 0"** means Firefox is not used by any user the script could see, not that the computer was checked and found clean.

## Running on many computers

Run it through your EDR, Intune or a GPO startup script with `-OutDir` pointing to a share, then collect `summary.json` (exit code and counts) and `findings.csv`.

## If something is found

1. Disconnect the computer from the network, but do not wipe it yet. Keep the Firefox profile folder (it holds `extensions.json`, `prefs.js` and the `extensions\*.xpi` packages).
2. From a **different, clean device**, change the online-banking, e-mail and Windows passwords of every user of that profile, and end all sessions. The add-ons stole cookies, including `HttpOnly` session cookies, so a password change alone is not enough.
3. Ask the bank to check and, where possible, hold recent transfers and new beneficiaries.
4. Remove the add-on in `about:addons`, turn quarantined-domains protection back on, and rebuild the computer if the add-on came with other software.

## Sources

- **Primary:** Socket Threat Research, *19 Malicious Firefox Add-ons Steal Banking Credentials From Banco do Brasil Corporate Customers* (14 December 2026): https://socket.dev/blog/malicious-firefox-add-ons-banco-do-brasil . Every indicator in the script comes from the IOC section of this report: 19 add-on IDs with AMO listing IDs and versions, 1 Mozilla-blocked sibling, 54 domains in registration order (53 used as C2 at `https://api.<domain>/api/`; `conexaoprotocolo.com` was never used as C2), 89 package hashes mapped to add-on ID and version, and the code strings Socket recommends for hunting.
- Cross-checks (all matched Socket's list): The Hacker News (15 December 2026; 20 IDs), Cybersecurity News (C2 host and two hashes), and the public IOC extractions in [kraven-security/hunting-packages](https://github.com/kraven-security/hunting-packages) and [JZtheHypebeast/TIC](https://github.com/JZtheHypebeast/TIC).

`diagnosticoweb.com` appears only in the add-on ID `empresas@diagnosticoweb.com` and is not in Socket's domain list, so it is a review item, not a block. Add newer indicators with `-IocFile`.

## Testing

```powershell
pwsh ./tests/run-tests.ps1
```

31 offline tests use harmless fixtures (JSON, text and small zip files; no malware and no real add-on code). They were run on PowerShell 7.4 on Linux with Windows, Linux and macOS folder layouts. The Windows registry checks and Windows PowerShell 5.1 are covered by the GitHub Actions workflow, which has **not yet been run**. Run the script on one Windows PC first.

## License

MIT. See [LICENSE](LICENSE).
