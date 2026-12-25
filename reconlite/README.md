# ReconLite

Version 1.2.0

A terminal-only passive OSINT URL and domain information collector written in Python.

## Features

- URL response status, final URL, selected HTTP headers and HTML metadata
- Internal/external links, social links, canonical URL and favicon (links are listed, not crawled)
- `robots.txt` and a limited number of same-origin `sitemap.xml` entries
- Domain registration metadata via RDAP: registrar, registration/update/expiry dates, statuses and nameservers when available
- DNS records: A, AAAA, MX, NS, TXT, CNAME and SOA
- SPF, DMARC and a few common DKIM selectors (`default`, `selector1`, `selector2`)
- Public IP metadata via ipwho.is, plus reverse DNS
- TLS certificate details and negotiated TLS version
- Basic technology hints from public HTTP headers and HTML strings
- License/copyright-related links and text snippets visible on the page
- JSON and HTML reports

## Requirements

- Python 3.10 or newer
- Internet connection
- Windows 10/11 for the Windows Sandbox launcher

## Install on Windows

Open CMD or PowerShell in the project folder:

```powershell
py -m venv .venv
.venv\Scripts\activate
py -m pip install -r requirements.txt
```

## Run normally

```powershell
py main.py
```

Or pass a URL directly:

```powershell
py main.py https://example.com
```

To save reports somewhere else:

```powershell
py main.py example.com --out my_reports
```

To create only JSON:

```powershell
py main.py example.com --no-html
```

Reports are written to `reports/` by default.

## Website request error handling

A website request failure, including an SSL certificate verification error, is recorded in the website section of the report. The remaining RDAP, DNS, IP, TLS, and technology checks continue when possible. Certificate verification is never disabled for website requests.

## Safe Mode protections

ReconLite's application-level Safe Mode is always enabled:

- Only `http://` and `https://` URLs are accepted.
- Only standard web ports 80 and 443 are allowed.
- URL hosts and every redirect destination are checked against public IP ranges.
- Requests do not use system proxy environment variables.
- Redirects are handled manually and limited.
- Response bodies are size-limited; page and auxiliary requests have separate limits.
- JavaScript is never executed; the program does not use a browser engine.
- Links extracted from pages are listed but are never automatically opened.
- Non-HTML responses are not parsed as web pages; downloaded files are never saved or executed.
- TLS checks connect to a public IP that has passed the address check while retaining the hostname for certificate verification.
- Terminal output treats remote page content as plain text and strips terminal control sequences.

These protections reduce common risks such as accidental access to private network addresses and oversized responses. They are **not a complete operating-system sandbox**. DNS rebinding cannot be ruled out completely at application level, and any network request reveals your public IP to the target or intermediary service.

## Stronger isolation: Windows Sandbox (recommended for suspicious URLs)

Windows Sandbox is available on supported editions such as Windows 11 Pro, subject to virtualization being enabled. It is a disposable Windows environment separate from your normal desktop.

1. Enable **Windows Sandbox** in `Turn Windows features on or off`, then restart if Windows asks.
2. Extract this project to a normal folder.
3. Double-click `START_SANDBOX.bat`, or run `start_windows_sandbox.ps1` from PowerShell:

   ```powershell
   powershell -ExecutionPolicy Bypass -File .\start_windows_sandbox.ps1
   ```

4. The launcher creates a clean copy of the project in a temporary folder and mounts it read-only inside the sandbox. Only the dedicated `SandboxResults` folder is writable and shared back to the host.
5. Networking is enabled because ReconLite needs to query public websites. Microsoft notes that enabling Sandbox networking can expose untrusted applications to the internal network, so keep the app in Safe Mode and do not use this as a malware-execution lab. Clipboard, printer, audio and video redirection are disabled; GPU acceleration is disabled and Protected Client mode is enabled.
6. The sandbox script installs Python dependencies inside the sandbox and starts ReconLite. If Python is not present, install Python from the official Python website **inside the sandbox**, then run `C:\ReconLite\run_in_sandbox.cmd` again.
7. Close Windows Sandbox when finished. Its temporary environment is discarded; reports remain in the host project's `SandboxResults` folder.

Do not put personal files in `SandboxResults`. The sandbox can write to that one folder so it can return reports to the host. Treat returned reports as untrusted data.

## Data sources and limitations

- RDAP: `rdap.org` and the registry endpoint it redirects to
- Public IP metadata: `ipwho.is`
- DNS: the DNS resolver configured on your computer
- Website/TLS: the public URL supplied by the user

The IP address is sent to ipwho.is for public network metadata. IP geolocation is approximate and often identifies a hosting provider, CDN, or network exit rather than a physical server location. RDAP may omit registrant details due to privacy rules. A missing DNS or DKIM result does not prove that a record does not exist. Technology detection is heuristic. License/copyright text matching is not legal advice and does not establish ownership or license validity.

## Use responsibly

Use ReconLite only on public resources you are authorized to analyze. Respect site terms and rate limits. This tool does not scan ports, brute-force subdomains or DKIM selectors, attempt logins, exploit vulnerabilities, bypass access controls, or retrieve private account data.
