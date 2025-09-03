import asyncio
from typing import List
import dns.resolver

async def resolve_domain(name: str, timeout: float):
    resolver = dns.resolver.Resolver(configure=True)
    resolver.lifetime = timeout
    try:
        ans = resolver.resolve(name, "A")
        return True, [r.to_text() for r in ans]
    except Exception:
        return False, []

async def brute_subdomains(domain: str, wordlist_path: str, concurrency: int = 200, timeout: float = 2.0) -> List[str]:
    sem = asyncio.Semaphore(concurrency)
    found: List[str] = []

    with open(wordlist_path, "r", encoding="utf-8", errors="ignore") as f:
        words = [w.strip() for w in f if w.strip() and not w.startswith("#")]

    async def worker(w: str):
        name = f"{w}.{domain}"
        async with sem:
            ok, _ = await resolve_domain(name, timeout)
            if ok:
                found.append(name)

    await asyncio.gather(*(worker(w) for w in words))
    return sorted(found)
