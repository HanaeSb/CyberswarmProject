"""Quick check (seconds, no LLM) that the crawler discovers the inputs by itself,
instead of reading a built-in list of vulnerable URLs.

Needs DVWA (8081) and Juice Shop (3000) running.   Usage: python test_crawl.py
"""
import asyncio

from core.gateway import ToolGateway

# what the crawler MUST discover on each app (the SQL-injectable GET inputs)
MUST_FIND = {
    "http://localhost:8081": [("/vulnerabilities/sqli/", "id"),
                              ("/vulnerabilities/sqli_blind/", "id")],
    "http://localhost:3000": [("/rest/products/search", "q")],
}


async def main():
    g = ToolGateway()
    ok = True
    for url, needed in MUST_FIND.items():
        r = await g.call("crawl", {"url": url})
        gets = {(c["path"], c["param"]) for c in r.get("candidates", []) if c["method"] == "GET"}
        print(f"\n{url}: {r.get('pages_crawled')} pages, {len(gets)} GET inputs found")
        for want in needed:
            hit = want in gets
            ok = ok and hit
            print(f"   {'OK ' if hit else 'BAD'} discovered {want[0]} (parameter {want[1]})")
    print("\nAll required inputs discovered." if ok else "\nSomething was missed.")


if __name__ == "__main__":
    asyncio.run(main())
