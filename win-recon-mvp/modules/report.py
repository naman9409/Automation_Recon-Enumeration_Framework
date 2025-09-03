import argparse
import asyncio
import csv
import json
import os
import sys
import importlib.util
from datetime import datetime
from typing import List, Dict, Any

# ----------------- Dynamic module loader -----------------
def load_module(module_name, file_path):
    if not os.path.exists(file_path):
        raise FileNotFoundError(f"Module not found: {file_path}")
    spec = importlib.util.spec_from_file_location(module_name, file_path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = mod
    spec.loader.exec_module(mod)
    return mod

# Load all modules from "modules" folder
modules_dir = os.path.dirname(__file__)

http_probe = load_module("http_probe", os.path.join(modules_dir, "http_probe.py"))
portscan   = load_module("portscan", os.path.join(modules_dir, "portscan.py"))
dns_utils  = load_module("dns_utils", os.path.join(modules_dir, "dns_utils.py"))
subdomains = load_module("subdomains", os.path.join(modules_dir, "subdomains.py"))

# ----------------- HTML Template -----------------
HTML_TMPL = """
<html>
<head>
<style>
body {{ font-family: Arial, sans-serif; }}
table {{ border-collapse: collapse; width: 100%; }}
th, td {{ border: 1px solid black; padding: 8px; text-align: left; }}
th {{ background-color: #f2f2f2; }}
.badge {{
  display:inline-block;
  padding:4px 8px;
  margin:2px;
  background:#eee;
  border-radius:6px;
  font-size:0.9em;
}}
</style>
</head>
<body>
<h1>Recon Report - {domain}</h1>
<p>Generated: {generated}</p>
{sections}
</body>
</html>
"""

# ----------------- Section Builder -----------------
def sec_target(t: Dict[str, Any]) -> str:
    open_ports = " ".join(str(p) for p in t.get("open_ports", [])) or "—"
    http_rows = ""
    for h in t.get("http", []):
        http_rows += (
            f"<tr><td>{h.get('port','')}</td>"
            f"<td>{h.get('status','')}</td>"
            f"<td>{h.get('title','')}</td>"
            f"<td>{h.get('server','')}</td>"
            f"<td>{' -> '.join(h.get('redirect_chain',[]))}</td>"
            f"<td>{h.get('content_length','')}</td></tr>"
        )
    if not http_rows:
        http_rows = "<tr><td colspan='6' style='text-align:center;color:#777'>No HTTP results</td></tr>"

    dns = t.get("dns", {})
    dns_lines = ""
    for k in ("A","AAAA","MX","NS","TXT","ptr"):
        val = dns.get(k)
        if val:
            if isinstance(val, list):
                val = ", ".join(val)
            dns_lines += f"<div><strong>{k}:</strong> {val}</div>"

    return f"""
<section>
  <h2>{t.get('target','(unknown)')}</h2>
  <div><strong>Open Ports:</strong> {open_ports}</div>
  <div>{dns_lines or ''}</div>
  <h3>HTTP</h3>
  <table>
    <thead><tr><th>Port</th><th>Status</th><th>Title</th><th>Server</th><th>Redirects</th><th>Content Length</th></tr></thead>
    <tbody>{http_rows}</tbody>
  </table>
</section>
"""

# ----------------- HTML Writer -----------------
async def write_html_report(results: List[Dict[str, Any]], path: str, domain: str=None, subdomains_only: bool=False):
    sections = ""
    for t in results:
        sections += sec_target(t)

    if domain and subdomains_only:
        subs = []
        for t in results:
            subs.extend(t.get("subdomains", []))
        subs = sorted(set(subs))
        li = "".join(f"<div class='badge'>{s}</div>" for s in subs) or "<div style='color:#777'>None</div>"
        sections += f"<section><h2>Subdomains for {domain}</h2>{li}</section>"

    html = HTML_TMPL.format(
        domain=domain or "Unknown",
        generated=datetime.utcnow().isoformat() + "Z",
        sections=sections or "<p>No data</p>"
    )

    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(html)
    print(f"[+] HTML report saved -> {path}")

# ----------------- CSV Writer -----------------
def write_csv(results: List[Dict[str, Any]], path: str):
    keys = ["target","open_ports","dns","http","subdomains"]
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=keys)
        writer.writeheader()
        for t in results:
            writer.writerow({
                "target": t.get("target"),
                "open_ports": ", ".join(map(str, t.get("open_ports", []))),
                "dns": json.dumps(t.get("dns", {})),
                "http": json.dumps(t.get("http", [])),
                "subdomains": ", ".join(t.get("subdomains", [])),
            })
    print(f"[+] CSV saved -> {path}")

# ----------------- JSON Writer -----------------
def write_json(results: List[Dict[str, Any]], path: str):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2)
    print(f"[+] JSON saved -> {path}")

# ----------------- Main -----------------
async def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", required=True)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()

    results = []

    # 1. Scan ports
    open_ports = portscan.scan(args.target)
    print("[DEBUG] Open ports:", open_ports)   # 👈 DEBUG PRINT

    # 2. Subdomains
    subdomain_list = subdomains.find_subdomains(args.target)

    # 3. DNS
    dns_records = dns_utils.dns_summary(args.target)

    # 4. HTTP probe (async)
    http_results = await http_probe.scan_ports(args.target, open_ports)
    print("[DEBUG] HTTP results:", http_results)   # 👈 DEBUG PRINT

    results.append({
        "target": args.target,
        "open_ports": open_ports,
        "dns": dns_records,
        "http": http_results,
        "subdomains": subdomain_list
    })

    # Save reports
    json_path = os.path.join(args.out, f"{args.target}.json")
    csv_path  = os.path.join(args.out, f"{args.target}.csv")
    html_path = os.path.join(args.out, f"{args.target}.html")

    write_json(results, json_path)
    write_csv(results, csv_path)
    await write_html_report(results, html_path, domain=args.target)


if __name__ == "__main__":
    asyncio.run(main())
