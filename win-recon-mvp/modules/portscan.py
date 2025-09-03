import asyncio
from typing import List, Set

# ----------------- Async probe for a single port -----------------
async def probe(host: str, port: int, timeout: float = 2.0):
    try:
        conn = asyncio.open_connection(host, port)
        reader, writer = await asyncio.wait_for(conn, timeout=timeout)
        writer.close()
        await writer.wait_closed()
        return port
    except Exception:
        return None

# ----------------- Async port scanner -----------------
async def scan_ports(host: str, ports: List[int], concurrency: int = 500, timeout: float = 2.0) -> List[int]:
    sem = asyncio.Semaphore(concurrency)
    open_ports: Set[int] = set()

    async def worker(p: int):
        async with sem:
            res = await probe(host, p, timeout)
            if res:
                open_ports.add(res)

    await asyncio.gather(*(worker(p) for p in ports))
    return sorted(open_ports)

# ----------------- Sync wrapper for easy use -----------------
def scan(host: str, ports: List[int] = None, concurrency: int = 500, timeout: float = 2.0) -> List[int]:
    """
    Synchronous wrapper for scan_ports.
    If ports is None, it scans 1-1024.
    """
    if ports is None:
        ports = list(range(1, 1025))
    return asyncio.run(scan_ports(host, ports, concurrency, timeout))
