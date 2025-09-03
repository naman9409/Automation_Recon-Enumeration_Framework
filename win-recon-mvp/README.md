# Windows Automated Recon & Enumeration Framework (MVP)

A clean, Windows-friendly starter you can run with **Python 3.10+** on Windows (no WSL required).  
It does concurrent TCP port scanning, basic DNS queries, lightweight subdomain brute-force, and HTTP probing with titles/headers.  
Outputs JSON/CSV and a simple HTML report.

> **Legal & Ethical**: Only scan assets you own or have explicit permission to test.

## Quick Start (Windows)
1. Install Python 3.10+ from https://python.org (tick "Add Python to PATH").
2. Open **PowerShell** in this folder.
3. Create a venv and install deps:
   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   pip install -r requirements.txt
   ```
4. Run examples:
   ```powershell
   # Single host
   python recon.py --target example.com --out output

   # Multiple targets from file (one per line)
   python recon.py --list targets.txt --out output

   # Customize ports (comma/range)
   python recon.py --target 93.184.216.34 --ports 1-1024,3306,5432 --out output

   # Subdomain brute-force (domain only)
   python recon.py --domain example.com --sub-brute --out output --wordlist wordlists/common-subdomains.txt
   ```

## Features
- Async TCP connect scan (fast, low dependencies)
- DNS: A/AAAA/MX/NS/TXT
- HTTP probe: status, title, server header, redirect chain, content length
- Subdomain brute-force with concurrency
- Outputs: JSON and CSV per target + consolidated HTML report

## Optional Tools (Nice-to-have on Windows)
- **Nmap**: https://nmap.org/download.html (then you can extend this to run service/version scans)
- **gowitness** (site screenshots): https://github.com/sensepost/gowitness/releases
- **ffuf** (directory bruteforce): https://github.com/ffuf/ffuf/releases

## Project Layout
```
win-recon-mvp/
  recon.py
  requirements.txt
  modules/
    dns_utils.py
    portscan.py
    http_probe.py
    subdomains.py
    report.py
  wordlists/
    common-subdomains.txt
  output/
    (results go here)
```

## Notes
- This is a minimal framework to get you productive on Windows. You can plug in other tools (Nmap/ffuf/gowitness) by spawning subprocesses from `recon.py` and parsing their outputs.
- If antivirus flags Python network activity, add an exclusion for this folder (only if you trust your code).

Happy hacking—responsibly!
