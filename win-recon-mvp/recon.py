#!/usr/bin/env python
import argparse
import asyncio
import json
import csv
import os
from datetime import datetime

# Import custom modules
from modules.dns_utils import dns_summary
from modules.portscan import scan_ports
from modules.http_probe import probe_http
from modules.subdomains import brute_subdomains
from modules.report import write_html_report


def load_targets(args):
    targets = []
    if args.target:
        targets.append(args.target.strip())
    if args.list:
        with open(args.list, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                s = line.strip()
                if s:
                    targets.append(s)
    return list(dict.fromkeys(targets))  # dedupe, preserve order


def parse_ports(ports_str):
    result = set()
    for chunk in ports_str.split(","):
        chunk = chunk.strip()
        if "-" in chunk:
            a, b = chunk.split("-", 1)
            a, b = int(a), int(b)
            for p in range(min(a, b), max(a, b) + 1):
                result.add(p)
        else:
            result.add(int(chunk))
    return sorted(result)


async def process_target(target, args):
    os.makedirs(args.out, exist_ok=True)
    tstamp = datetime.utcnow().isoformat() + "Z"

    # DNS summary
    dns_info = await dns_summary(target)

    # Ports
    ports = parse_ports(args.ports) if args.ports else list(range(1, 1025))
    open_ports = await scan_ports(target, ports, concurrency=args.port_workers, timeout=args.timeout)

    # HTTP probing
    web_results = []
    for p in [80, 443, 8080, 8443]:
        if p in open_ports:
            scheme = "https" if p in (443, 8443) else "http"
            try:
                res = await probe_http(target, p, scheme=scheme, timeout=args.timeout)
                if res:
                    web_results.append(res)
            except Exception as e:
                web_results.append({"port": p, "error": str(e)})

    # Subdomain brute-force
    subdomains = []
    if args.sub_brute and args.domain:
        wordlist = args.wordlist or "wordlists/common-subdomains.txt"
        subdomains = await brute_subdomains(
            args.domain, wordlist,
            concurrency=args.sub_workers,
            timeout=args.timeout
        )

    data = {
        "target": target,
        "timestamp": tstamp,
        "dns": dns_info,
        "open_ports": open_ports,
        "http": web_results,
        "subdomains": subdomains,
    }

    # JSON output
    json_path = os.path.join(args.out, f"{target.replace(':','_').replace('/','_')}.json")
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)

    # CSV output
    csv_path = os.path.join(args.out, f"{target.replace(':','_').replace('/','_')}.csv")
    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["target", "open_ports", "http_port", "status", "title", "server", "redirects", "content_length"])
        if web_results:
            for wres in web_results:
                w.writerow([
                    target,
                    " ".join(map(str, open_ports)) if open_ports else "",
                    wres.get("port", ""),
                    wres.get("status", ""),
                    wres.get("title", ""),
                    wres.get("server", ""),
                    " -> ".join(wres.get("redirect_chain", [])) if wres.get("redirect_chain") else "",
                    wres.get("content_length", "")
                ])
        else:
            w.writerow([target, " ".join(map(str, open_ports)) if open_ports else "", "", "", "", "", "", ""])

    return data


async def amain():
    ap = argparse.ArgumentParser(description="Windows Recon & Enumeration (MVP)")
    tg = ap.add_mutually_exclusive_group(required=False)
    tg.add_argument("--target", help="Single target (domain or IP)")
    tg.add_argument("--list", help="File with targets (one per line)")
    ap.add_argument("--domain", help="Root domain for subdomain brute-force (e.g. example.com)")
    ap.add_argument("--sub-brute", action="store_true", help="Enable subdomain brute-force for --domain")
    ap.add_argument("--wordlist", help="Wordlist path for subdomain brute-force")
    ap.add_argument("--ports", help="Ports like '1-1024,80,443' (default 1-1024)")
    ap.add_argument("--out", default="output", help="Output folder")
    ap.add_argument("--timeout", type=float, default=2.0, help="Timeout seconds for network ops (default 2.0)")
    ap.add_argument("--port-workers", type=int, default=500, help="Concurrent port scan workers (default 500)")
    ap.add_argument("--sub-workers", type=int, default=200, help="Concurrent subdomain workers (default 200)")

    args = ap.parse_args()

    targets = load_targets(args)
    if not targets and not args.domain:
        ap.error("Provide --target/--list and/or --domain for subdomain brute-force.")

    results = []
    if targets:
        for t in targets:
            try:
                data = await process_target(t, args)
                results.append(data)
                print(f"[+] Completed {t}")
            except Exception as e:
                print(f"[!] Error processing {t}: {e}")

    # Generate HTML report
    report_path = os.path.join(args.out, "report.html")
    await write_html_report(results, report_path, domain=args.domain, subdomains_only=bool(args.sub_brute))
    print(f"[+] Report generated: {report_path}")


if __name__ == "__main__":
    asyncio.run(amain())
