import argparse
import json
import csv
import os
import socket
from datetime import datetime
import dns.resolver  # pip install dnspython

# ---------- Subdomain Enumeration ----------
def enumerate_subdomains(domain, wordlist_path="wordlist.txt"):
    found = []
    if not os.path.exists(wordlist_path):
        print(f"[!] Wordlist {wordlist_path} not found, using default list")
        candidates = ["www", "mail", "ftp", "test"]
    else:
        with open(wordlist_path, "r") as f:
            candidates = [line.strip() for line in f if line.strip()]

    for sub in candidates:
        subdomain = f"{sub}.{domain}"
        try:
            answers = dns.resolver.resolve(subdomain, "A")
            ip = answers[0].to_text()
            cname = ""
            try:
                cname_answers = dns.resolver.resolve(subdomain, "CNAME")
                cname = cname_answers[0].to_text()
            except Exception:
                cname = "-"
            print(f"[+] Found subdomain: {subdomain} -> {ip}")
            found.append({"subdomain": subdomain, "ip": ip, "cname": cname})
        except Exception:
            pass
    return found

# ---------- Port Scanning ----------
def scan_ports(target, ports):
    open_ports = []
    for port in ports:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(1)
            result = sock.connect_ex((target, port))
            service = socket.getservbyport(port, "tcp") if result == 0 else "-"
            status = "Open" if result == 0 else "Closed"
            if result == 0:
                print(f"[+] Open port: {port} ({service})")
                open_ports.append({"port": port, "service": service, "status": status})
            sock.close()
        except Exception:
            pass
    return open_ports

# ---------- Save Report ----------
def save_reports(target, output_dir, result):
    os.makedirs(output_dir, exist_ok=True)

    # JSON
    json_path = os.path.join(output_dir, f"{target}.json")
    with open(json_path, "w") as jf:
        json.dump(result, jf, indent=4)
    print(f"[+] JSON saved -> {json_path}")

    # CSV
    csv_path = os.path.join(output_dir, f"{target}.csv")
    with open(csv_path, "w", newline="") as cf:
        writer = csv.writer(cf)
        writer.writerow(["Subdomain", "IP", "CNAME", "Port", "Service", "Status"])
        max_len = max(len(result["subdomains"]), len(result["open_ports"]))
        for i in range(max_len):
            sub = result["subdomains"][i] if i < len(result["subdomains"]) else {}
            port = result["open_ports"][i] if i < len(result["open_ports"]) else {}
            row = [
                sub.get("subdomain", ""), sub.get("ip", ""), sub.get("cname", ""),
                port.get("port", ""), port.get("service", ""), port.get("status", "")
            ]
            writer.writerow(row)
    print(f"[+] CSV saved -> {csv_path}")

    # HTML (Hacker Theme)
    html_path = os.path.join(output_dir, f"{target}.html")
    with open(html_path, "w") as hf:
        hf.write(f"""
<!DOCTYPE html>
<html>
<head>
    <title>Recon Report - {target}</title>
    <style>
        body {{
            background-color: #0d0d0d;
            color: #00ff00;
            font-family: "Courier New", monospace;
            padding: 20px;
        }}
        h1 {{
            color: #00ff00;
            border-bottom: 2px solid #00ff00;
            padding-bottom: 5px;
        }}
        table {{
            width: 100%;
            border-collapse: collapse;
            margin-top: 20px;
        }}
        th, td {{
            border: 1px solid #00ff00;
            padding: 8px;
            text-align: left;
        }}
        th {{
            background-color: #001a00;
        }}
        tr:hover {{
            background-color: #003300;
        }}
        .timestamp {{
            margin-top: 10px;
            font-size: 14px;
            color: #66ff66;
        }}
    </style>
</head>
<body>
    <h1>Recon Report for {target}</h1>
    <div class="timestamp">Generated: {result['timestamp']}</div>

    <h2>Subdomains</h2>
    <table>
        <tr><th>#</th><th>Subdomain</th><th>IP</th><th>CNAME</th></tr>
""")
        for i, sub in enumerate(result["subdomains"], 1):
            hf.write(f"<tr><td>{i}</td><td>{sub['subdomain']}</td><td>{sub['ip']}</td><td>{sub['cname']}</td></tr>\n")

        hf.write("""</table>

    <h2>Open Ports</h2>
    <table>
        <tr><th>#</th><th>Port</th><th>Service</th><th>Status</th></tr>
""")
        if result["open_ports"]:
            for i, port in enumerate(result["open_ports"], 1):
                hf.write(f"<tr><td>{i}</td><td>{port['port']}</td><td>{port['service']}</td><td>{port['status']}</td></tr>\n")
        else:
            hf.write("<tr><td colspan='4'>No open ports found</td></tr>\n")

        hf.write("""</table>
</body>
</html>
""")
    print(f"[+] HTML report saved -> {html_path}")

# ---------- Main ----------
def run_recon(target, output_dir, subdomains_only=False, ports=None, wordlist="wordlist.txt"):
    # Subdomains
    subdomains = enumerate_subdomains(target, wordlist)

    # Ports
    open_ports = []
    if not subdomains_only and ports:
        try:
            ip = socket.gethostbyname(target)
            open_ports = scan_ports(ip, ports)
        except Exception as e:
            print(f"[!] Port scan failed: {e}")

    # Build Result
    result = {
        "domain": target,
        "timestamp": datetime.utcnow().isoformat() + "Z",
        "subdomains": subdomains,
        "open_ports": open_ports
    }

    save_reports(target, output_dir, result)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", required=True, help="Target domain")
    parser.add_argument("--out", default="output", help="Output directory")
    parser.add_argument("--subdomains-only", action="store_true", help="Only enumerate subdomains")
    parser.add_argument("--ports", help="Ports to scan (comma separated)", default=None)
    parser.add_argument("--wordlist", help="Wordlist for subdomains", default="wordlist.txt")

    args = parser.parse_args()
    ports = [int(p) for p in args.ports.split(",")] if args.ports else []
    run_recon(args.target, args.out, args.subdomains_only, ports, args.wordlist)
