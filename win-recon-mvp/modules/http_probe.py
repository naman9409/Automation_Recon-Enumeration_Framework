# modules/http_probe.py
import aiohttp
import asyncio
from typing import List, Dict


async def probe_http(session: aiohttp.ClientSession, host: str, port: int) -> Dict:
    url = f"http://{host}:{port}"
    try:
        async with session.get(url, timeout=5) as resp:
            text = await resp.text(errors="ignore")
            return {
                "port": port,
                "status": resp.status,
                "title": (text.split("<title>")[1].split("</title>")[0] if "<title>" in text else ""),
                "server": resp.headers.get("Server", ""),
                "redirect_chain": [str(h.url) for h in resp.history] if resp.history else [],
                "content_length": len(text)
            }
    except Exception:
        return {
            "port": port,
            "status": None,
            "title": "",
            "server": "",
            "redirect_chain": [],
            "content_length": 0
        }


async def scan_ports(host: str, ports: List[int]) -> List[Dict]:
    async with aiohttp.ClientSession() as session:
        tasks = [probe_http(session, host, p) for p in ports]
        return await asyncio.gather(*tasks)


# Wrapper: Use only if you are NOT already inside asyncio.run()
def scan(host: str, ports: List[int]):
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        loop = None

    if loop and loop.is_running():
        # If already inside async context → return coroutine
        return scan_ports(host, ports)
    else:
        # Normal sync call
        return asyncio.run(scan_ports(host, ports))
