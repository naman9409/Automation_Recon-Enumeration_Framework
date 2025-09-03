import asyncio
import socket
from typing import Dict, Any, List
import dns.resolver

async def resolve_async(name: str, record: str):
    loop = asyncio.get_event_loop()
    resolver = dns.resolver.Resolver(configure=True)
    try:
        answer = await loop.run_in_executor(None, resolver.resolve, name, record)
        return [r.to_text() for r in answer]
    except Exception:
        return []

async def dns_summary(name: str) -> Dict[str, Any]:
    # If 'name' is an IP, skip most records
    is_ip = False
    try:
        socket.inet_aton(name)
        is_ip = True
    except OSError:
        try:
            socket.inet_pton(socket.AF_INET6, name)
            is_ip = True
        except OSError:
            is_ip = False

    result: Dict[str, Any] = {"query": name}
    if is_ip:
        # Reverse lookup
        try:
            host, _, _ = socket.gethostbyaddr(name)
            result["ptr"] = host
        except Exception:
            result["ptr"] = None
        return result

    # Domain: fetch common records
    records = ["A", "AAAA", "MX", "NS", "TXT"]
    tasks = [resolve_async(name, r) for r in records]
    answers: List[List[str]] = await asyncio.gather(*tasks, return_exceptions=False)
    for r, ans in zip(records, answers):
        result[r] = ans
    return result
